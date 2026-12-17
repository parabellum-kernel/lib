const std = @import("std");
const types = @import("types.zig");

pub const MetricSample = types.MetricSample;
pub const Attribute = types.Attribute;

fn appendEscapedHelp(out: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator, text: []const u8) !void {
    for (text) |ch| {
        switch (ch) {
            '\\' => try out.appendSlice(allocator, "\\\\"),
            '\n' => try out.appendSlice(allocator, "\\n"),
            else => try out.append(allocator, ch),
        }
    }
}

fn appendEscapedLabelValue(out: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator, text: []const u8) !void {
    for (text) |ch| {
        switch (ch) {
            '\\' => try out.appendSlice(allocator, "\\\\"),
            '"' => try out.appendSlice(allocator, "\\\""),
            '\n' => try out.appendSlice(allocator, "\\n"),
            else => try out.append(allocator, ch),
        }
    }
}

/// Exports metrics in Prometheus text exposition format (`0.0.4`) with safe label/help escaping.
pub fn exportText(allocator: std.mem.Allocator, samples: []const MetricSample) ![]u8 {
    var out = std.ArrayListUnmanaged(u8).empty;
    errdefer out.deinit(allocator);

    for (samples) |s| {
        if (s.help) |help| {
            try out.appendSlice(allocator, "# HELP ");
            try out.appendSlice(allocator, s.name);
            try out.append(allocator, ' ');
            try appendEscapedHelp(&out, allocator, help);
            try out.append(allocator, '\n');

            try out.appendSlice(allocator, "# TYPE ");
            try out.appendSlice(allocator, s.name);
            try out.append(allocator, ' ');
            try out.appendSlice(allocator, s.kind.prometheusType());
            try out.append(allocator, '\n');
        }

        try out.appendSlice(allocator, s.name);
        if (s.labels.len > 0) {
            try out.append(allocator, '{');
            for (s.labels, 0..) |lbl, i| {
                if (i > 0) try out.append(allocator, ',');
                try out.appendSlice(allocator, lbl.key);
                try out.appendSlice(allocator, "=\"");
                var num_buf: [64]u8 = undefined;
                switch (lbl.value) {
                    .string => |v| try appendEscapedLabelValue(&out, allocator, v),
                    .int => |v| try out.appendSlice(allocator, try std.fmt.bufPrint(&num_buf, "{d}", .{v})),
                    .uint => |v| try out.appendSlice(allocator, try std.fmt.bufPrint(&num_buf, "{d}", .{v})),
                    .float => |v| try out.appendSlice(allocator, try std.fmt.bufPrint(&num_buf, "{d}", .{v})),
                    .boolean => |v| try out.appendSlice(allocator, if (v) "true" else "false"),
                }
                try out.append(allocator, '"');
            }
            try out.append(allocator, '}');
        }

        try out.append(allocator, ' ');
        var val_buf: [64]u8 = undefined;
        switch (s.value) {
            .int => |v| try out.appendSlice(allocator, try std.fmt.bufPrint(&val_buf, "{d}", .{v})),
            .uint => |v| try out.appendSlice(allocator, try std.fmt.bufPrint(&val_buf, "{d}", .{v})),
            .float => |v| try out.appendSlice(allocator, try std.fmt.bufPrint(&val_buf, "{d}", .{v})),
        }
        try out.append(allocator, '\n');
    }

    return out.toOwnedSlice(allocator);
}

test "prometheus exportText formats HELP/TYPE and escapes label values" {
    const alloc = std.testing.allocator;
    const samples = [_]MetricSample{
        .{
            .name = "http_requests_total",
            .kind = .counter,
            .help = "Total requests\nper route",
            .value = .{ .uint = 42 },
            .labels = &.{
                .{ .key = "tenant_id", .value = .{ .uint = 7 } },
                .{ .key = "path", .value = .{ .string = "/api/\"v1\"" } },
            },
        },
    };
    const text = try exportText(alloc, &samples);
    defer alloc.free(text);
    try std.testing.expectEqualStrings(
        "# HELP http_requests_total Total requests\\nper route\n" ++
            "# TYPE http_requests_total counter\n" ++
            "http_requests_total{tenant_id=\"7\",path=\"/api/\\\"v1\\\"\"} 42\n",
        text,
    );
}
