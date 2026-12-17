const std = @import("std");
const http = @import("parabellum_http");

pub const DecodedRequest = struct {
    allocator: std.mem.Allocator,
    method: []const u8,
    target: []const u8,
    version: http.Version,
    headers: []http.Header,
    body: []const u8,

    pub fn deinit(self: *DecodedRequest) void {
        self.allocator.free(self.headers);
    }
};

pub const DecodedResponse = struct {
    allocator: std.mem.Allocator,
    version: http.Version,
    status_code: u16,
    reason: []const u8,
    headers: []http.Header,
    body: []const u8,

    pub fn deinit(self: *DecodedResponse) void {
        self.allocator.free(self.headers);
    }
};

/// Serializes an HTTP/1.x request (client side, sans-I/O, no fixed line-buffer limit).
/// Writes `Host` if `req.host.len > 0`, followed by `extra_headers`, `req.headers`, and `Content-Length` if `req.body.len > 0`.
pub fn encodeRequest(allocator: std.mem.Allocator, req: http.RequestHead, extra_headers: []const http.Header) ![]u8 {
    var buf = std.ArrayListUnmanaged(u8).empty;
    errdefer buf.deinit(allocator);

    try buf.appendSlice(allocator, req.method);
    try buf.append(allocator, ' ');
    try buf.appendSlice(allocator, req.target);
    try buf.append(allocator, ' ');
    try buf.appendSlice(allocator, req.version.wireString());
    try buf.appendSlice(allocator, "\r\n");

    if (req.host.len > 0) {
        try buf.appendSlice(allocator, "Host: ");
        try buf.appendSlice(allocator, req.host);
        try buf.appendSlice(allocator, "\r\n");
    }

    for (extra_headers) |h| {
        try buf.appendSlice(allocator, h.name);
        try buf.appendSlice(allocator, ": ");
        try buf.appendSlice(allocator, h.value);
        try buf.appendSlice(allocator, "\r\n");
    }
    for (req.headers) |h| {
        try buf.appendSlice(allocator, h.name);
        try buf.appendSlice(allocator, ": ");
        try buf.appendSlice(allocator, h.value);
        try buf.appendSlice(allocator, "\r\n");
    }
    if (req.body.len > 0) {
        var cl_buf: [64]u8 = undefined;
        const cl = try std.fmt.bufPrint(&cl_buf, "Content-Length: {d}\r\n", .{req.body.len});
        try buf.appendSlice(allocator, cl);
    }
    try buf.appendSlice(allocator, "\r\n");
    try buf.appendSlice(allocator, req.body);
    return try buf.toOwnedSlice(allocator);
}

/// Serializes an HTTP/1.x response (server side, sans-I/O).
pub fn encodeResponse(allocator: std.mem.Allocator, resp: http.ResponseHead) ![]u8 {
    var buf = std.ArrayListUnmanaged(u8).empty;
    errdefer buf.deinit(allocator);

    var sl_buf: [128]u8 = undefined;
    const reason = if (resp.reason.len > 0) resp.reason else http.defaultReason(resp.status_code);
    const sl = try std.fmt.bufPrint(&sl_buf, "{s} {d} {s}\r\n", .{ resp.version.wireString(), resp.status_code, reason });
    try buf.appendSlice(allocator, sl);

    for (resp.headers) |h| {
        try buf.appendSlice(allocator, h.name);
        try buf.appendSlice(allocator, ": ");
        try buf.appendSlice(allocator, h.value);
        try buf.appendSlice(allocator, "\r\n");
    }
    if (resp.body.len > 0 and http.findHeader(resp.headers, "Content-Length") == null) {
        var cl_buf: [64]u8 = undefined;
        const cl = try std.fmt.bufPrint(&cl_buf, "Content-Length: {d}\r\n", .{resp.body.len});
        try buf.appendSlice(allocator, cl);
    }
    try buf.appendSlice(allocator, "\r\n");
    try buf.appendSlice(allocator, resp.body);
    return try buf.toOwnedSlice(allocator);
}

fn parseHeaderLines(allocator: std.mem.Allocator, lines: *std.mem.SplitIterator(u8, .sequence)) ![]http.Header {
    var hdrs = std.ArrayListUnmanaged(http.Header).empty;
    errdefer hdrs.deinit(allocator);

    while (lines.next()) |hline| {
        if (std.mem.indexOfScalar(u8, hline, ':')) |colon| {
            const name = std.mem.trim(u8, hline[0..colon], " ");
            const val = std.mem.trim(u8, hline[colon + 1 ..], " ");
            try hdrs.append(allocator, .{ .name = name, .value = val });
        }
    }
    return try hdrs.toOwnedSlice(allocator);
}

/// Parses an HTTP/1.x request wire buffer (server side, sans-I/O).
pub fn decodeRequest(allocator: std.mem.Allocator, raw: []const u8) !DecodedRequest {
    const hdr_end = std.mem.indexOf(u8, raw, "\r\n\r\n") orelse return error.InvalidHttpRequest;
    const head = raw[0..hdr_end];
    const body = raw[hdr_end + 4 ..];

    var lines = std.mem.splitSequence(u8, head, "\r\n");
    const req_line = lines.next() orelse return error.InvalidHttpRequest;
    var parts = std.mem.splitScalar(u8, req_line, ' ');
    const method = parts.next() orelse return error.InvalidHttpRequest;
    const target = parts.next() orelse return error.InvalidHttpRequest;
    const ver_str = parts.next() orelse return error.InvalidHttpRequest;
    const version = http.Version.parse(ver_str) orelse return error.InvalidHttpRequest;

    const hdrs = try parseHeaderLines(allocator, &lines);
    return .{
        .allocator = allocator,
        .method = method,
        .target = target,
        .version = version,
        .headers = hdrs,
        .body = body,
    };
}

/// Parses an HTTP/1.x response wire buffer (client side, sans-I/O).
pub fn decodeResponse(allocator: std.mem.Allocator, raw: []const u8) !DecodedResponse {
    const hdr_end = std.mem.indexOf(u8, raw, "\r\n\r\n") orelse return error.InvalidHttpResponse;
    const head = raw[0..hdr_end];
    const body = raw[hdr_end + 4 ..];

    var lines = std.mem.splitSequence(u8, head, "\r\n");
    const status_line = lines.next() orelse return error.InvalidHttpResponse;
    var sl_parts = std.mem.splitScalar(u8, status_line, ' ');
    const ver_str = sl_parts.next() orelse return error.InvalidHttpResponse;
    const version = http.Version.parse(ver_str) orelse .http_1_1;
    const code_str = sl_parts.next() orelse return error.InvalidHttpResponse;
    const status_code = std.fmt.parseInt(u16, code_str, 10) catch return error.InvalidHttpResponse;
    const reason = sl_parts.rest();

    const hdrs = try parseHeaderLines(allocator, &lines);
    return .{
        .allocator = allocator,
        .version = version,
        .status_code = status_code,
        .reason = reason,
        .headers = hdrs,
        .body = body,
    };
}

test "HTTP/1.1 request and response codec round-trip" {
    const alloc = std.testing.allocator;

    const wire_req = try encodeRequest(alloc, .{
        .method = "POST",
        .target = "/v1/items",
        .host = "api.example.com",
        .headers = &.{.{ .name = "Content-Type", .value = "application/json" }},
        .body = "{\"ok\":true}",
    }, &.{.{ .name = "X-Default", .value = "1" }});
    defer alloc.free(wire_req);

    var dec_req = try decodeRequest(alloc, wire_req);
    defer dec_req.deinit();
    try std.testing.expectEqualStrings("POST", dec_req.method);
    try std.testing.expectEqualStrings("/v1/items", dec_req.target);
    try std.testing.expectEqualStrings("api.example.com", http.findHeader(dec_req.headers, "Host").?);
    try std.testing.expectEqualStrings("{\"ok\":true}", dec_req.body);

    const wire_resp = try encodeResponse(alloc, .{
        .status_code = 429,
        .headers = &.{.{ .name = "Retry-After", .value = "5" }},
        .body = "slow down",
    });
    defer alloc.free(wire_resp);

    var dec_resp = try decodeResponse(alloc, wire_resp);
    defer dec_resp.deinit();
    try std.testing.expectEqual(@as(u16, 429), dec_resp.status_code);
    try std.testing.expectEqual(@as(u64, 5), http.parseRetryAfter(dec_resp.headers).?);
    try std.testing.expectEqualStrings("slow down", dec_resp.body);
}
