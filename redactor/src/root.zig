const std = @import("std");

const REDACTED_MARKER = "[REDACTED]";

const sensitive_headers = [_][]const u8{
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
};

const sensitive_query_params = [_][]const u8{
    "token",
    "access_token",
    "api_key",
    "key",
    "secret",
    "password",
};

/// Automatic streaming redactor for network captures.
/// Masks structural headers, sensitive query parameters, and registered secrets
/// even when split across consecutive TCP/TLS chunk boundaries.
pub const Redactor = struct {
    allocator: std.mem.Allocator,
    secrets: std.ArrayListUnmanaged([]u8) = .empty,
    max_secret_len: usize = 0,
    overlap: std.ArrayListUnmanaged(u8) = .empty,

    pub fn init(allocator: std.mem.Allocator) Redactor {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *Redactor) void {
        for (self.secrets.items) |s| self.allocator.free(s);
        self.secrets.deinit(self.allocator);
        self.overlap.deinit(self.allocator);
    }

    pub fn addSecret(self: *Redactor, secret: []const u8) !void {
        if (secret.len == 0) return;
        const copy = try self.allocator.dupe(u8, secret);
        try self.secrets.append(self.allocator, copy);
        if (secret.len > self.max_secret_len) {
            self.max_secret_len = secret.len;
        }
    }

    /// Feeds a chunk through the rolling chunk-boundary secret window and structural
    /// header/query redactor. Holds back up to `max_secret_len - 1` trailing bytes
    /// so split secrets cannot leak before the next chunk arrives.
    pub fn feedChunk(self: *Redactor, chunk: []const u8) ![]u8 {
        var combined = std.ArrayListUnmanaged(u8).empty;
        defer combined.deinit(self.allocator);

        try combined.appendSlice(self.allocator, self.overlap.items);
        try combined.appendSlice(self.allocator, chunk);
        self.overlap.clearRetainingCapacity();

        const masked = try self.maskSecrets(combined.items);
        defer self.allocator.free(masked);

        const holdback: usize = if (self.max_secret_len > 1)
            @min(masked.len, self.max_secret_len - 1)
        else
            0;

        const emit_len = masked.len - holdback;
        if (holdback > 0) {
            try self.overlap.appendSlice(self.allocator, masked[emit_len..]);
        }

        return try self.redactHeadersAndQuery(masked[0..emit_len]);
    }

    /// Flushes any remaining held-back overlap bytes at end-of-stream.
    pub fn finish(self: *Redactor) ![]u8 {
        if (self.overlap.items.len == 0) return try self.allocator.alloc(u8, 0);
        const masked = try self.maskSecrets(self.overlap.items);
        defer self.allocator.free(masked);
        self.overlap.clearRetainingCapacity();
        return try self.redactHeadersAndQuery(masked);
    }

    fn maskSecrets(self: *const Redactor, input: []const u8) ![]u8 {
        var out = try self.allocator.dupe(u8, input);
        for (self.secrets.items) |sec| {
            var next_out = std.ArrayListUnmanaged(u8).empty;
            errdefer next_out.deinit(self.allocator);
            var pos: usize = 0;
            while (std.mem.indexOfPos(u8, out, pos, sec)) |match_idx| {
                try next_out.appendSlice(self.allocator, out[pos..match_idx]);
                try next_out.appendSlice(self.allocator, REDACTED_MARKER);
                pos = match_idx + sec.len;
            }
            try next_out.appendSlice(self.allocator, out[pos..]);
            self.allocator.free(out);
            out = try next_out.toOwnedSlice(self.allocator);
        }
        return out;
    }

    fn isSensitiveHeader(name: []const u8) bool {
        for (sensitive_headers) |sh| {
            if (std.ascii.eqlIgnoreCase(name, sh)) return true;
        }
        return false;
    }

    fn isSensitiveParam(name: []const u8) bool {
        for (sensitive_query_params) |sp| {
            if (std.ascii.eqlIgnoreCase(name, sp)) return true;
        }
        return false;
    }

    /// Redacts sensitive HTTP headers and query parameters structurally.
    pub fn redactHeadersAndQuery(self: *const Redactor, input: []const u8) ![]u8 {
        var out = std.ArrayListUnmanaged(u8).empty;
        errdefer out.deinit(self.allocator);

        var pos: usize = 0;
        while (pos < input.len) {
            const line_end_rel = std.mem.indexOfScalarPos(u8, input, pos, '\n');
            const line_end = line_end_rel orelse input.len;
            const has_nl = line_end_rel != null;
            const raw_line = input[pos..line_end];
            const has_cr = raw_line.len > 0 and raw_line[raw_line.len - 1] == '\r';
            const line = if (has_cr) raw_line[0 .. raw_line.len - 1] else raw_line;

            if (std.mem.indexOfScalar(u8, line, ':')) |colon| {
                const hdr_name = std.mem.trim(u8, line[0..colon], " ");
                if (isSensitiveHeader(hdr_name)) {
                    try out.appendSlice(self.allocator, line[0 .. colon + 1]);
                    try out.appendSlice(self.allocator, " " ++ REDACTED_MARKER);
                } else {
                    try self.redactQueryLine(&out, line);
                }
            } else {
                try self.redactQueryLine(&out, line);
            }

            if (has_cr) try out.append(self.allocator, '\r');
            if (has_nl) try out.append(self.allocator, '\n');
            pos = if (has_nl) line_end + 1 else input.len;
        }
        return try out.toOwnedSlice(self.allocator);
    }

    fn redactQueryLine(self: *const Redactor, out: *std.ArrayListUnmanaged(u8), line: []const u8) !void {
        const q_pos = std.mem.indexOfScalar(u8, line, '?') orelse {
            try out.appendSlice(self.allocator, line);
            return;
        };
        try out.appendSlice(self.allocator, line[0 .. q_pos + 1]);

        const rest = line[q_pos + 1 ..];
        const sp_pos = std.mem.indexOfScalar(u8, rest, ' ');
        const query = if (sp_pos) |sp| rest[0..sp] else rest;
        const tail = if (sp_pos) |sp| rest[sp..] else "";

        var it = std.mem.splitScalar(u8, query, '&');
        var first = true;
        while (it.next()) |kv| {
            if (!first) try out.append(self.allocator, '&');
            first = false;
            if (std.mem.indexOfScalar(u8, kv, '=')) |eq| {
                const k = kv[0..eq];
                if (isSensitiveParam(k)) {
                    try out.appendSlice(self.allocator, k);
                    try out.appendSlice(self.allocator, "=" ++ REDACTED_MARKER);
                } else {
                    try out.appendSlice(self.allocator, kv);
                }
            } else {
                try out.appendSlice(self.allocator, kv);
            }
        }
        try out.appendSlice(self.allocator, tail);
    }
};

test "Redactor masks rolling chunk-boundary secrets, headers, and query params" {
    const alloc = std.testing.allocator;
    var r = Redactor.init(alloc);
    defer r.deinit();
    try r.addSecret("s3cr3t_t0k3n_999");

    const c1 = "Authorization: Bearer abc\r\nGET /cb?token=xyz&ok=1 HTTP/1.1\r\nprefix_s3cr3t_";
    const c2 = "t0k3n_999_suffix";

    const out1 = try r.feedChunk(c1);
    defer alloc.free(out1);
    const out2 = try r.feedChunk(c2);
    defer alloc.free(out2);
    const out3 = try r.finish();
    defer alloc.free(out3);

    const full = try std.mem.concat(alloc, u8, &.{ out1, out2, out3 });
    defer alloc.free(full);

    try std.testing.expect(std.mem.indexOf(u8, full, "s3cr3t") == null);
    try std.testing.expect(std.mem.indexOf(u8, full, "t0k3n_999") == null);
    try std.testing.expect(std.mem.indexOf(u8, full, "Bearer abc") == null);
    try std.testing.expect(std.mem.indexOf(u8, full, "token=xyz") == null);
    try std.testing.expect(std.mem.indexOf(u8, full, "ok=1") != null);
    try std.testing.expect(std.mem.indexOf(u8, full, "[REDACTED]") != null);
}
