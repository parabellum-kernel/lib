const std = @import("std");

/// Shared HTTP header field (borrowed slices) used across HTTP/1.1, HTTP/2, gRPC, WS upgrade, and SSE.
pub const Header = struct {
    name: []const u8,
    value: []const u8,
};

/// Owned HTTP header field.
pub const OwnedHeader = struct {
    name: []u8,
    value: []u8,

    pub fn deinit(self: OwnedHeader, allocator: std.mem.Allocator) void {
        allocator.free(self.name);
        allocator.free(self.value);
    }
};

/// Frees a slice of `OwnedHeader` entries and the slice itself.
pub fn freeOwnedHeaders(allocator: std.mem.Allocator, headers: []OwnedHeader) void {
    for (headers) |h| h.deinit(allocator);
    allocator.free(headers);
}

pub const Version = enum {
    http_1_0,
    http_1_1,
    http_2_0,
    http_3_0,

    pub fn wireString(self: Version) []const u8 {
        return switch (self) {
            .http_1_0 => "HTTP/1.0",
            .http_1_1 => "HTTP/1.1",
            .http_2_0 => "HTTP/2.0",
            .http_3_0 => "HTTP/3.0",
        };
    }

    pub fn parse(raw: []const u8) ?Version {
        if (std.mem.eql(u8, raw, "HTTP/1.1")) return .http_1_1;
        if (std.mem.eql(u8, raw, "HTTP/1.0")) return .http_1_0;
        if (std.mem.eql(u8, raw, "HTTP/2") or std.mem.eql(u8, raw, "HTTP/2.0")) return .http_2_0;
        if (std.mem.eql(u8, raw, "HTTP/3") or std.mem.eql(u8, raw, "HTTP/3.0")) return .http_3_0;
        return null;
    }
};

/// Protocol-agnostic HTTP request head + optional body (used by both clients and servers).
pub const RequestHead = struct {
    method: []const u8 = "GET",
    target: []const u8 = "/",
    version: Version = .http_1_1,
    host: []const u8 = "",
    headers: []const Header = &.{},
    body: []const u8 = "",
};

/// Protocol-agnostic HTTP response head + optional body (used by both clients and servers).
pub const ResponseHead = struct {
    version: Version = .http_1_1,
    status_code: u16,
    reason: []const u8 = "",
    headers: []const Header = &.{},
    body: []const u8 = "",
};

/// Case-insensitive header lookup returning the first matching value.
pub fn findHeader(headers: []const Header, name: []const u8) ?[]const u8 {
    for (headers) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, name)) return h.value;
    }
    return null;
}

/// Parses an integer `Retry-After` header (in seconds) if present.
pub fn parseRetryAfter(headers: []const Header) ?u64 {
    const val = findHeader(headers, "Retry-After") orelse return null;
    return std.fmt.parseInt(u64, std.mem.trim(u8, val, " "), 10) catch null;
}

/// Returns the standard default reason phrase for common HTTP status codes.
pub fn defaultReason(status_code: u16) []const u8 {
    return switch (status_code) {
        100 => "Continue",
        101 => "Switching Protocols",
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        206 => "Partial Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        else => "",
    };
}

test "http shared helpers perform case-insensitive lookup and Retry-After parsing" {
    const hdrs = [_]Header{
        .{ .name = "Content-Type", .value = "application/json" },
        .{ .name = "retry-after", .value = " 42 " },
    };
    try std.testing.expectEqualStrings("application/json", findHeader(&hdrs, "content-type").?);
    try std.testing.expect(findHeader(&hdrs, "x-missing") == null);
    try std.testing.expectEqual(@as(u64, 42), parseRetryAfter(&hdrs).?);
    try std.testing.expectEqualStrings("OK", defaultReason(200));
    try std.testing.expectEqual(Version.http_2_0, Version.parse("HTTP/2.0").?);
}
