const std = @import("std");
const osi = @import("parabellum_osi");

/// Returns true if `bytes` matches an HTTP/1.x response line (ingress) or request line (egress).
pub fn probe(dir: osi.Direction, bytes: []const u8) bool {
    if (dir == .ingress and std.mem.startsWith(u8, bytes, "HTTP/1.")) return true;
    if (dir == .egress) {
        for ([_][]const u8{ "GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "PATCH ", "OPTIONS " }) |m| {
            if (std.mem.startsWith(u8, bytes, m)) return true;
        }
    }
    return false;
}

/// Passive sans-I/O HTTP/1.x flow inspector (no EventBus/SDK coupling).
pub const Http1Inspector = struct {
    method_buf: [16]u8 = @splat(0),
    method_len: usize = 0,
    target_buf: [256]u8 = @splat(0),
    target_len: usize = 0,
    status_code: u16 = 0,

    pub fn method(self: *const Http1Inspector) []const u8 {
        return self.method_buf[0..self.method_len];
    }

    pub fn target(self: *const Http1Inspector) []const u8 {
        return self.target_buf[0..self.target_len];
    }

    pub fn feed(self: *Http1Inspector, dir: osi.Direction, chunk: []const u8) void {
        const line_end = std.mem.indexOf(u8, chunk, "\r\n") orelse chunk.len;
        const first_line = chunk[0..line_end];

        if (dir == .egress and self.method_len == 0) {
            var it = std.mem.splitScalar(u8, first_line, ' ');
            const m = it.next() orelse return;
            const t = it.next() orelse return;
            self.method_len = @min(m.len, self.method_buf.len);
            @memcpy(self.method_buf[0..self.method_len], m[0..self.method_len]);
            self.target_len = @min(t.len, self.target_buf.len);
            @memcpy(self.target_buf[0..self.target_len], t[0..self.target_len]);
        } else if (dir == .ingress and self.status_code == 0) {
            var it = std.mem.splitScalar(u8, first_line, ' ');
            _ = it.next() orelse return;
            const code_str = it.next() orelse return;
            self.status_code = std.fmt.parseInt(u16, code_str, 10) catch 0;
        }
    }
};

test "Http1Inspector extracts method, target, and status code" {
    try std.testing.expect(probe(.egress, "GET /items HTTP/1.1\r\n"));
    try std.testing.expect(probe(.ingress, "HTTP/1.1 200 OK\r\n"));
    try std.testing.expect(!probe(.egress, "\x00\x01\x02"));

    var insp = Http1Inspector{};
    insp.feed(.egress, "GET /items HTTP/1.1\r\nHost: example.com\r\n\r\n");
    insp.feed(.ingress, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    try std.testing.expectEqualStrings("GET", insp.method());
    try std.testing.expectEqualStrings("/items", insp.target());
    try std.testing.expectEqual(@as(u16, 200), insp.status_code);
}
