const std = @import("std");

pub const PriorityClass = enum(u8) {
    control = 0,
    interactive = 1,
    bulk = 2,
};

pub const WIRE_HEADER_SIZE: usize = 20;

/// Little-Endian binary multiplexer frame header with opaque `frame_type: u16`.
pub const MuxHeader = struct {
    stream_id_lo: u64,
    flags_and_priority: u16,
    frame_type: u16,
    payload_len: u32,
    generation: u32,

    pub fn priority(self: MuxHeader) PriorityClass {
        const raw: u8 = @truncate(self.flags_and_priority & 0x3);
        return std.enums.fromInt(PriorityClass, raw) orelse .bulk;
    }

    pub fn packFlags(prio: PriorityClass, flags: u14) u16 {
        return (@as(u16, flags) << 2) | @as(u16, @intFromEnum(prio));
    }
};

pub const QueuedFrame = struct {
    header: MuxHeader,
    payload: []u8,
};

/// Domain-agnostic 3-class priority multiplexer (`control` > bounded-burst `interactive` > `bulk`)
/// with binary framing and bounded starvation prevention.
pub const PriorityMux = struct {
    allocator: std.mem.Allocator,
    queues: [3]std.ArrayListUnmanaged(QueuedFrame) = .{ .empty, .empty, .empty },
    interactive_burst_count: u8 = 0,

    pub const INTERACTIVE_CHUNK_SIZE: u32 = 64 * 1024;
    pub const INTERACTIVE_CREDIT_WINDOW: u32 = 1024 * 1024;
    pub const BULK_CHUNK_SIZE: u32 = 256 * 1024;
    pub const BULK_CREDIT_WINDOW: u32 = 4 * 1024 * 1024;
    pub const MAX_INTERACTIVE_BURST: u8 = 8;

    pub fn init(allocator: std.mem.Allocator) PriorityMux {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *PriorityMux) void {
        for (&self.queues) |*q| {
            for (q.items) |f| self.allocator.free(f.payload);
            q.deinit(self.allocator);
        }
    }

    pub fn enqueue(
        self: *PriorityMux,
        stream_id_lo: u64,
        generation: u32,
        frame_type: u16,
        prio: PriorityClass,
        payload: []const u8,
    ) !void {
        const copy = try self.allocator.dupe(u8, payload);
        errdefer self.allocator.free(copy);

        try self.queues[@intFromEnum(prio)].append(self.allocator, .{
            .header = .{
                .stream_id_lo = stream_id_lo,
                .flags_and_priority = MuxHeader.packFlags(prio, 0),
                .frame_type = frame_type,
                .payload_len = @intCast(payload.len),
                .generation = generation,
            },
            .payload = copy,
        });
    }

    /// Drains `control` completely first, then `interactive` (with bounded burst fairness
    /// so `bulk` makes forward progress when `interactive` is saturated), then `bulk`.
    pub fn dequeueNext(self: *PriorityMux) ?QueuedFrame {
        if (self.queues[@intFromEnum(PriorityClass.control)].items.len > 0) {
            return self.queues[@intFromEnum(PriorityClass.control)].orderedRemove(0);
        }
        const inter_len = self.queues[@intFromEnum(PriorityClass.interactive)].items.len;
        const bulk_len = self.queues[@intFromEnum(PriorityClass.bulk)].items.len;

        if (inter_len > 0 and (self.interactive_burst_count < MAX_INTERACTIVE_BURST or bulk_len == 0)) {
            self.interactive_burst_count += 1;
            return self.queues[@intFromEnum(PriorityClass.interactive)].orderedRemove(0);
        }
        if (bulk_len > 0) {
            self.interactive_burst_count = 0;
            return self.queues[@intFromEnum(PriorityClass.bulk)].orderedRemove(0);
        }
        if (inter_len > 0) {
            self.interactive_burst_count = 0;
            return self.queues[@intFromEnum(PriorityClass.interactive)].orderedRemove(0);
        }
        return null;
    }

    pub fn encodeFrame(allocator: std.mem.Allocator, frame: QueuedFrame) ![]u8 {
        const wire = try allocator.alloc(u8, WIRE_HEADER_SIZE + frame.payload.len);
        std.mem.writeInt(u64, wire[0..8], frame.header.stream_id_lo, .little);
        std.mem.writeInt(u16, wire[8..10], frame.header.flags_and_priority, .little);
        std.mem.writeInt(u16, wire[10..12], frame.header.frame_type, .little);
        std.mem.writeInt(u32, wire[12..16], frame.header.payload_len, .little);
        std.mem.writeInt(u32, wire[16..20], frame.header.generation, .little);
        @memcpy(wire[WIRE_HEADER_SIZE..], frame.payload);
        return wire;
    }

    pub fn decodeFrame(allocator: std.mem.Allocator, plain: []const u8) !QueuedFrame {
        if (plain.len < WIRE_HEADER_SIZE) return error.InvalidMuxPacket;
        const sid = std.mem.readInt(u64, plain[0..8], .little);
        const fp = std.mem.readInt(u16, plain[8..10], .little);
        const ft = std.mem.readInt(u16, plain[10..12], .little);
        const plen = std.mem.readInt(u32, plain[12..16], .little);
        const gen = std.mem.readInt(u32, plain[16..20], .little);
        if (WIRE_HEADER_SIZE + @as(usize, plen) > plain.len) return error.InvalidMuxPacket;

        return .{
            .header = .{
                .stream_id_lo = sid,
                .flags_and_priority = fp,
                .frame_type = ft,
                .payload_len = plen,
                .generation = gen,
            },
            .payload = try allocator.dupe(u8, plain[WIRE_HEADER_SIZE .. WIRE_HEADER_SIZE + plen]),
        };
    }

    pub fn popRawPacket(self: *PriorityMux, allocator: std.mem.Allocator) !?[]u8 {
        const frame = self.dequeueNext() orelse return null;
        defer self.allocator.free(frame.payload);
        return try encodeFrame(allocator, frame);
    }
};

/// Dynamic Bandwidth-Delay Product (BDP) credit-window auto-tuning clamped to `[64 KiB, 16 MiB]`.
pub fn bdpAutoTuneWindow(rtt_ns: u64, throughput_bytes_per_s: u64) u32 {
    const raw: u128 = (@as(u128, rtt_ns) * @as(u128, throughput_bytes_per_s)) / std.time.ns_per_s;
    const min_win: u32 = 64 * 1024;
    const max_win: u32 = 16 * 1024 * 1024;
    if (raw < min_win) return min_win;
    if (raw > max_win) return max_win;
    return @intCast(raw);
}

test "PriorityMux drains control first, enforces burst fairness, and round-trips wire framing" {
    const alloc = std.testing.allocator;
    var mux = PriorityMux.init(alloc);
    defer mux.deinit();

    try mux.enqueue(1, 1, 11, .bulk, "bulk-1");
    for (0..10) |_| {
        try mux.enqueue(2, 1, 1, .interactive, "inter");
    }
    try mux.enqueue(0, 1, 20, .control, "hb");

    // Control comes out first.
    const pkt = (try mux.popRawPacket(alloc)).?;
    defer alloc.free(pkt);
    const dec = try PriorityMux.decodeFrame(alloc, pkt);
    defer alloc.free(dec.payload);
    try std.testing.expectEqual(@as(u16, 20), dec.header.frame_type);
    try std.testing.expectEqual(PriorityClass.control, dec.header.priority());
    try std.testing.expectEqualStrings("hb", dec.payload);

    // Next 8 interactive, then 1 bulk for fairness.
    for (0..PriorityMux.MAX_INTERACTIVE_BURST) |_| {
        const f = mux.dequeueNext().?;
        defer alloc.free(f.payload);
        try std.testing.expectEqual(PriorityClass.interactive, f.header.priority());
    }
    const bf = mux.dequeueNext().?;
    defer alloc.free(bf.payload);
    try std.testing.expectEqual(PriorityClass.bulk, bf.header.priority());

    try std.testing.expectEqual(@as(u32, 64 * 1024), bdpAutoTuneWindow(1, 100));
    try std.testing.expectEqual(@as(u32, 16 * 1024 * 1024), bdpAutoTuneWindow(1_000_000_000, 1_000_000_000));
}
