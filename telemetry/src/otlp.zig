const std = @import("std");
const types = @import("types.zig");

pub const MetricSample = types.MetricSample;
pub const SpanSample = types.SpanSample;
pub const Attribute = types.Attribute;

fn appendJsonString(out: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator, text: []const u8) !void {
    try out.append(allocator, '"');
    for (text) |ch| {
        switch (ch) {
            '"' => try out.appendSlice(allocator, "\\\""),
            '\\' => try out.appendSlice(allocator, "\\\\"),
            '\n' => try out.appendSlice(allocator, "\\n"),
            '\r' => try out.appendSlice(allocator, "\\r"),
            '\t' => try out.appendSlice(allocator, "\\t"),
            else => {
                if (ch < 0x20) {
                    var esc: [6]u8 = undefined;
                    try out.appendSlice(allocator, try std.fmt.bufPrint(&esc, "\\u{x:0>4}", .{ch}));
                } else {
                    try out.append(allocator, ch);
                }
            },
        }
    }
    try out.append(allocator, '"');
}

fn appendAttributesJson(out: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator, attrs: []const Attribute) !void {
    try out.append(allocator, '[');
    var num_buf: [64]u8 = undefined;
    for (attrs, 0..) |a, i| {
        if (i > 0) try out.append(allocator, ',');
        try out.appendSlice(allocator, "{\"key\":");
        try appendJsonString(out, allocator, a.key);
        try out.appendSlice(allocator, ",\"value\":");
        switch (a.value) {
            .string => |s| {
                try out.appendSlice(allocator, "{\"stringValue\":");
                try appendJsonString(out, allocator, s);
                try out.append(allocator, '}');
            },
            .int => |v| {
                try out.appendSlice(allocator, "{\"intValue\":\"");
                try out.appendSlice(allocator, try std.fmt.bufPrint(&num_buf, "{d}", .{v}));
                try out.appendSlice(allocator, "\"}");
            },
            .uint => |v| {
                try out.appendSlice(allocator, "{\"intValue\":\"");
                try out.appendSlice(allocator, try std.fmt.bufPrint(&num_buf, "{d}", .{v}));
                try out.appendSlice(allocator, "\"}");
            },
            .float => |v| {
                try out.appendSlice(allocator, "{\"doubleValue\":");
                try out.appendSlice(allocator, try std.fmt.bufPrint(&num_buf, "{d}", .{v}));
                try out.append(allocator, '}');
            },
            .boolean => |b| {
                try out.appendSlice(allocator, if (b) "{\"boolValue\":true}" else "{\"boolValue\":false}");
            },
        }
        try out.append(allocator, '}');
    }
    try out.append(allocator, ']');
}

/// Serializes metric samples into an OTLP/HTTP-JSON `ExportMetricsServiceRequest` payload.
pub fn exportMetricsJson(allocator: std.mem.Allocator, samples: []const MetricSample) ![]u8 {
    var out = std.ArrayListUnmanaged(u8).empty;
    errdefer out.deinit(allocator);

    try out.appendSlice(allocator, "{\"resourceMetrics\":[{\"scopeMetrics\":[{\"metrics\":[");
    var num_buf: [64]u8 = undefined;
    for (samples, 0..) |s, i| {
        if (i > 0) try out.append(allocator, ',');
        try out.appendSlice(allocator, "{\"name\":");
        try appendJsonString(&out, allocator, s.name);
        switch (s.kind) {
            .gauge => try out.appendSlice(allocator, ",\"gauge\":{\"dataPoints\":[{"),
            .counter => try out.appendSlice(allocator, ",\"sum\":{\"isMonotonic\":true,\"aggregationTemporality\":2,\"dataPoints\":[{"),
        }
        switch (s.value) {
            .int => |v| {
                try out.appendSlice(allocator, "\"asInt\":\"");
                try out.appendSlice(allocator, try std.fmt.bufPrint(&num_buf, "{d}", .{v}));
                try out.append(allocator, '"');
            },
            .uint => |v| {
                try out.appendSlice(allocator, "\"asInt\":\"");
                try out.appendSlice(allocator, try std.fmt.bufPrint(&num_buf, "{d}", .{v}));
                try out.append(allocator, '"');
            },
            .float => |v| {
                try out.appendSlice(allocator, "\"asDouble\":");
                try out.appendSlice(allocator, try std.fmt.bufPrint(&num_buf, "{d}", .{v}));
            },
        }
        if (s.timestamp_ns) |ts| {
            try out.appendSlice(allocator, ",\"timeUnixNano\":\"");
            try out.appendSlice(allocator, try std.fmt.bufPrint(&num_buf, "{d}", .{ts}));
            try out.append(allocator, '"');
        }
        try out.appendSlice(allocator, ",\"attributes\":");
        try appendAttributesJson(&out, allocator, s.labels);
        try out.appendSlice(allocator, "}]}}");
    }
    try out.appendSlice(allocator, "]}]}]}");
    return out.toOwnedSlice(allocator);
}

/// Serializes span samples into an OTLP/HTTP-JSON `ExportTraceServiceRequest` payload.
pub fn exportSpansJson(allocator: std.mem.Allocator, spans: []const SpanSample) ![]u8 {
    var out = std.ArrayListUnmanaged(u8).empty;
    errdefer out.deinit(allocator);

    try out.appendSlice(allocator, "{\"resourceSpans\":[{\"scopeSpans\":[{\"spans\":[");
    var buf: [128]u8 = undefined;
    for (spans, 0..) |sp, i| {
        if (i > 0) try out.append(allocator, ',');
        try out.appendSlice(allocator, try std.fmt.bufPrint(
            &buf,
            "{{\"traceId\":\"{x:0>16}{x:0>16}\",\"spanId\":\"{x:0>16}\"",
            .{ sp.trace.trace_id_hi, sp.trace.trace_id_lo, sp.trace.span_id },
        ));
        if (sp.parent_span_id) |pid| {
            try out.appendSlice(allocator, try std.fmt.bufPrint(&buf, ",\"parentSpanId\":\"{x:0>16}\"", .{pid}));
        }
        try out.appendSlice(allocator, ",\"name\":");
        try appendJsonString(&out, allocator, sp.name);
        try out.appendSlice(allocator, try std.fmt.bufPrint(
            &buf,
            ",\"startTimeUnixNano\":\"{d}\",\"endTimeUnixNano\":\"{d}\",\"status\":{{\"code\":{d}}},\"attributes\":",
            .{ sp.start_ns, sp.end_ns, @intFromEnum(sp.status) },
        ));
        try appendAttributesJson(&out, allocator, sp.attributes);
        try out.append(allocator, '}');
    }
    try out.appendSlice(allocator, "]}]}]}");
    return out.toOwnedSlice(allocator);
}

test "otlp exportMetricsJson and exportSpansJson emit valid JSON with attributes" {
    const alloc = std.testing.allocator;
    const m_json = try exportMetricsJson(alloc, &.{
        .{
            .name = "channel.lag",
            .value = .{ .uint = 12 },
            .labels = &.{
                .{ .key = "tenant", .value = .{ .string = "acme" } },
                .{ .key = "domain_id", .value = .{ .uint = 3 } },
            },
        },
    });
    defer alloc.free(m_json);
    try std.testing.expect(std.mem.indexOf(u8, m_json, "\"name\":\"channel.lag\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, m_json, "\"stringValue\":\"acme\"") != null);

    const s_json = try exportSpansJson(alloc, &.{
        .{
            .name = "db.query \"users\"",
            .trace = .{ .trace_id_hi = 1, .trace_id_lo = 2, .span_id = 3 },
            .parent_span_id = 9,
            .start_ns = 100,
            .end_ns = 250,
            .status = .ok,
            .attributes = &.{.{ .key = "ok", .value = .{ .boolean = true } }},
        },
    });
    defer alloc.free(s_json);
    try std.testing.expect(std.mem.indexOf(u8, s_json, "\"traceId\":\"00000000000000010000000000000002\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, s_json, "\"name\":\"db.query \\\"users\\\"\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, s_json, "\"parentSpanId\":\"0000000000000009\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, s_json, "\"boolValue\":true") != null);
}
