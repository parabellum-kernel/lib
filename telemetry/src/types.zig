const std = @import("std");

/// W3C Trace Context (`traceparent`: `00-<32hex>-<16hex>-<2hex>`).
pub const W3cTraceContext = struct {
    trace_id_hi: u64 = 0,
    trace_id_lo: u64 = 0,
    span_id: u64 = 0,
    trace_flags: u8 = 0x01,

    pub fn isValid(self: W3cTraceContext) bool {
        return (self.trace_id_hi != 0 or self.trace_id_lo != 0) and self.span_id != 0;
    }

    pub fn isSampled(self: W3cTraceContext) bool {
        return (self.trace_flags & 0x01) != 0;
    }

    /// Formats into `00-<trace_id_32hex>-<span_id_16hex>-<flags_2hex>` (55 bytes).
    pub fn formatTraceparent(self: W3cTraceContext, buf: []u8) ![]u8 {
        return std.fmt.bufPrint(buf, "00-{x:0>16}{x:0>16}-{x:0>16}-{x:0>2}", .{
            self.trace_id_hi,
            self.trace_id_lo,
            self.span_id,
            self.trace_flags,
        });
    }

    /// Parses a strict W3C `traceparent` header (version `00`, 55 ASCII chars).
    pub fn parseTraceparent(header: []const u8) error{InvalidTraceparent}!W3cTraceContext {
        if (header.len != 55) return error.InvalidTraceparent;
        if (!std.mem.eql(u8, header[0..3], "00-")) return error.InvalidTraceparent;
        if (header[35] != '-' or header[52] != '-') return error.InvalidTraceparent;

        const hi = std.fmt.parseInt(u64, header[3..19], 16) catch return error.InvalidTraceparent;
        const lo = std.fmt.parseInt(u64, header[19..35], 16) catch return error.InvalidTraceparent;
        const sid = std.fmt.parseInt(u64, header[36..52], 16) catch return error.InvalidTraceparent;
        const flags = std.fmt.parseInt(u8, header[53..55], 16) catch return error.InvalidTraceparent;

        const ctx = W3cTraceContext{
            .trace_id_hi = hi,
            .trace_id_lo = lo,
            .span_id = sid,
            .trace_flags = flags,
        };
        if (!ctx.isValid()) return error.InvalidTraceparent;
        return ctx;
    }
};

pub const AttrValue = union(enum) {
    string: []const u8,
    int: i64,
    uint: u64,
    float: f64,
    boolean: bool,
};

pub const Attribute = struct {
    key: []const u8,
    value: AttrValue,
};

pub const MetricKind = enum(u8) {
    gauge = 0,
    counter = 1,

    pub fn prometheusType(self: MetricKind) []const u8 {
        return switch (self) {
            .gauge => "gauge",
            .counter => "counter",
        };
    }
};

pub const MetricValue = union(enum) {
    int: i64,
    uint: u64,
    float: f64,
};

pub const MetricSample = struct {
    name: []const u8,
    value: MetricValue,
    kind: MetricKind = .gauge,
    help: ?[]const u8 = null,
    labels: []const Attribute = &.{},
    timestamp_ns: ?u64 = null,
};

pub const SpanStatus = enum(u8) {
    unset = 0,
    ok = 1,
    err = 2,
};

pub const SpanSample = struct {
    name: []const u8,
    trace: W3cTraceContext,
    parent_span_id: ?u64 = null,
    start_ns: u64,
    end_ns: u64,
    status: SpanStatus = .unset,
    attributes: []const Attribute = &.{},
};

test "W3cTraceContext formats and parses valid traceparent headers" {
    const ctx = W3cTraceContext{
        .trace_id_hi = 0x4bf92f3577b34da6,
        .trace_id_lo = 0xa3ce929d0e0e4736,
        .span_id = 0x00f067aa0ba902b7,
        .trace_flags = 0x01,
    };
    var buf: [64]u8 = undefined;
    const hdr = try ctx.formatTraceparent(&buf);
    try std.testing.expectEqualStrings("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", hdr);

    const parsed = try W3cTraceContext.parseTraceparent(hdr);
    try std.testing.expectEqual(ctx.trace_id_hi, parsed.trace_id_hi);
    try std.testing.expectEqual(ctx.trace_id_lo, parsed.trace_id_lo);
    try std.testing.expectEqual(ctx.span_id, parsed.span_id);
    try std.testing.expect(parsed.isSampled());

    try std.testing.expectError(error.InvalidTraceparent, W3cTraceContext.parseTraceparent("00-00000000000000000000000000000000-00f067aa0ba902b7-01"));
    try std.testing.expectError(error.InvalidTraceparent, W3cTraceContext.parseTraceparent("bad"));
}
