const std = @import("std");

pub const HarEntry = struct {
    started_date_time: []const u8,
    time_ms: u64,
    method: []const u8,
    url: []const u8,
    status: u16,
    status_text: []const u8,
    body_size: usize,

    pub fn jsonStringify(self: HarEntry, jw: anytype) !void {
        try jw.write(.{
            .startedDateTime = self.started_date_time,
            .time = self.time_ms,
            .request = .{
                .method = self.method,
                .url = self.url,
            },
            .response = .{
                .status = self.status,
                .statusText = self.status_text,
                .content = .{
                    .size = self.body_size,
                },
            },
        });
    }
};

/// Serializes redacted HTTP entries into valid HAR 1.2 JSON via `std.json.Stringify`
/// (streaming, no fixed-size buffer limit, and RFC 8259 string escaping).
pub fn exportHarJson(allocator: std.mem.Allocator, entries: []const HarEntry) ![]u8 {
    return std.json.Stringify.valueAlloc(allocator, .{
        .log = .{
            .version = "1.2",
            .creator = .{ .name = "parabellum", .version = "3.14" },
            .entries = entries,
        },
    }, .{});
}

test "HAR 1.2 exporter produces valid JSON and escapes special characters" {
    const alloc = std.testing.allocator;
    const json = try exportHarJson(alloc, &.{.{
        .started_date_time = "2026-11-28T17:00:00Z",
        .time_ms = 12,
        .method = "GET",
        .url = "https://api.example.com/v1?q=\"a\\b\"&token=[REDACTED]",
        .status = 200,
        .status_text = "OK",
        .body_size = 42,
    }});
    defer alloc.free(json);

    const parsed = try std.json.parseFromSlice(std.json.Value, alloc, json, .{});
    defer parsed.deinit();

    const log = parsed.value.object.get("log").?.object;
    try std.testing.expectEqualStrings("1.2", log.get("version").?.string);
    const entry = log.get("entries").?.array.items[0].object;
    try std.testing.expectEqual(@as(i64, 200), entry.get("response").?.object.get("status").?.integer);
    try std.testing.expectEqualStrings(
        "https://api.example.com/v1?q=\"a\\b\"&token=[REDACTED]",
        entry.get("request").?.object.get("url").?.string,
    );
}
