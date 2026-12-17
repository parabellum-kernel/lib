const std = @import("std");

pub const SseEvent = struct {
    event: []const u8 = "message",
    data: []u8,
    id: ?[]const u8 = null,
    retry_ms: ?u64 = null,
    allocator: std.mem.Allocator,

    pub fn deinit(self: *SseEvent) void {
        self.allocator.free(self.data);
    }
};

/// Parses `text/event-stream` (`event:`, `data:`, `id:`, `retry:`) blocks separated by blank lines.
pub fn parseSseStream(allocator: std.mem.Allocator, raw: []const u8) ![]SseEvent {
    var events = std.ArrayListUnmanaged(SseEvent).empty;
    errdefer {
        for (events.items) |*e| e.deinit();
        events.deinit(allocator);
    }

    var data_buf = std.ArrayListUnmanaged(u8).empty;
    defer data_buf.deinit(allocator);

    var cur_event: []const u8 = "message";
    var cur_id: ?[]const u8 = null;
    var cur_retry: ?u64 = null;
    var has_data = false;

    var lines = std.mem.splitScalar(u8, raw, '\n');
    while (lines.next()) |line_raw| {
        const line = std.mem.trimEnd(u8, line_raw, "\r");
        if (line.len == 0) {
            if (has_data) {
                const owned_data = try data_buf.toOwnedSlice(allocator);
                try events.append(allocator, .{
                    .event = cur_event,
                    .data = owned_data,
                    .id = cur_id,
                    .retry_ms = cur_retry,
                    .allocator = allocator,
                });
                cur_event = "message";
                cur_id = null;
                cur_retry = null;
                has_data = false;
            }
            continue;
        }
        if (line[0] == ':') continue;
        if (std.mem.startsWith(u8, line, "event:")) {
            cur_event = std.mem.trim(u8, line[6..], " ");
        } else if (std.mem.startsWith(u8, line, "data:")) {
            const val = std.mem.trimStart(u8, line[5..], " ");
            if (has_data) try data_buf.append(allocator, '\n');
            try data_buf.appendSlice(allocator, val);
            has_data = true;
        } else if (std.mem.startsWith(u8, line, "id:")) {
            cur_id = std.mem.trim(u8, line[3..], " ");
        } else if (std.mem.startsWith(u8, line, "retry:")) {
            const rstr = std.mem.trim(u8, line[6..], " ");
            cur_retry = std.fmt.parseInt(u64, rstr, 10) catch null;
        }
    }
    return try events.toOwnedSlice(allocator);
}

test "SSE event stream parsing" {
    const alloc = std.testing.allocator;
    const sse_raw =
        "event: update\n" ++
        "id: 42\n" ++
        "retry: 3000\n" ++
        "data: line1\n" ++
        "data: line2\n\n";
    const evs = try parseSseStream(alloc, sse_raw);
    defer {
        for (evs) |*e| @constCast(e).deinit();
        alloc.free(evs);
    }
    try std.testing.expectEqual(@as(usize, 1), evs.len);
    try std.testing.expectEqualStrings("update", evs[0].event);
    try std.testing.expectEqualStrings("42", evs[0].id.?);
    try std.testing.expectEqual(@as(u64, 3000), evs[0].retry_ms.?);
    try std.testing.expectEqualStrings("line1\nline2", evs[0].data);
}
