const std = @import("std");

pub const WsOpcode = enum(u4) {
    continuation = 0x0,
    text = 0x1,
    binary = 0x2,
    close = 0x8,
    ping = 0x9,
    pong = 0xA,
    _,
};

pub const WsFrame = struct {
    fin: bool = true,
    opcode: WsOpcode,
    masked: bool = false,
    mask_key: [4]u8 = .{ 0, 0, 0, 0 },
    payload: []const u8,
};

pub const OwnedWsFrame = struct {
    allocator: std.mem.Allocator,
    frame: WsFrame,
    owned_payload: []u8,

    pub fn deinit(self: *OwnedWsFrame) void {
        self.allocator.free(self.owned_payload);
    }
};

/// Returns true if `bytes` begins with a plausible RFC 6455 WebSocket frame opcode.
pub fn probe(bytes: []const u8) bool {
    return bytes.len >= 2 and (bytes[0] & 0x0F) <= 0xA;
}

/// Encodes an RFC 6455 WebSocket frame (with optional 4-byte client masking).
pub fn encodeWsFrame(allocator: std.mem.Allocator, frame: WsFrame) ![]u8 {
    var hdr_len: usize = 2;
    if (frame.payload.len >= 126 and frame.payload.len <= 65535) {
        hdr_len += 2;
    } else if (frame.payload.len > 65535) {
        hdr_len += 8;
    }
    if (frame.masked) hdr_len += 4;

    const buf = try allocator.alloc(u8, hdr_len + frame.payload.len);
    buf[0] = (@as(u8, if (frame.fin) 0x80 else 0)) | @as(u8, @intFromEnum(frame.opcode));

    var pos: usize = 2;
    const mask_bit: u8 = if (frame.masked) 0x80 else 0;
    if (frame.payload.len < 126) {
        buf[1] = mask_bit | @as(u8, @intCast(frame.payload.len));
    } else if (frame.payload.len <= 65535) {
        buf[1] = mask_bit | 126;
        std.mem.writeInt(u16, buf[2..4], @intCast(frame.payload.len), .big);
        pos = 4;
    } else {
        buf[1] = mask_bit | 127;
        std.mem.writeInt(u64, buf[2..10], frame.payload.len, .big);
        pos = 10;
    }

    if (frame.masked) {
        @memcpy(buf[pos .. pos + 4], &frame.mask_key);
        pos += 4;
        for (frame.payload, 0..) |b, i| {
            buf[pos + i] = b ^ frame.mask_key[i % 4];
        }
    } else {
        @memcpy(buf[pos .. pos + frame.payload.len], frame.payload);
    }
    return buf;
}

/// Decodes an RFC 6455 WebSocket frame and unmasks payload if `masked == true`.
pub fn decodeWsFrame(allocator: std.mem.Allocator, raw: []const u8) !struct { owned: OwnedWsFrame, consumed: usize } {
    if (raw.len < 2) return error.IncompleteFrame;
    const fin = (raw[0] & 0x80) != 0;
    const opcode: WsOpcode = @enumFromInt(@as(u4, @truncate(raw[0] & 0x0F)));
    const masked = (raw[1] & 0x80) != 0;
    const len7 = raw[1] & 0x7F;

    var pos: usize = 2;
    var payload_len: u64 = len7;
    if (len7 == 126) {
        if (raw.len < 4) return error.IncompleteFrame;
        payload_len = std.mem.readInt(u16, raw[2..4], .big);
        pos = 4;
    } else if (len7 == 127) {
        if (raw.len < 10) return error.IncompleteFrame;
        payload_len = std.mem.readInt(u64, raw[2..10], .big);
        pos = 10;
    }

    var mask_key: [4]u8 = .{ 0, 0, 0, 0 };
    if (masked) {
        if (raw.len < pos + 4) return error.IncompleteFrame;
        @memcpy(&mask_key, raw[pos .. pos + 4]);
        pos += 4;
    }

    const total = pos + @as(usize, @intCast(payload_len));
    if (raw.len < total) return error.IncompleteFrame;

    const payload = try allocator.alloc(u8, @intCast(payload_len));
    if (masked) {
        for (raw[pos..total], 0..) |b, i| {
            payload[i] = b ^ mask_key[i % 4];
        }
    } else {
        @memcpy(payload, raw[pos..total]);
    }

    return .{
        .owned = .{
            .allocator = allocator,
            .owned_payload = payload,
            .frame = .{
                .fin = fin,
                .opcode = opcode,
                .masked = masked,
                .mask_key = mask_key,
                .payload = payload,
            },
        },
        .consumed = total,
    };
}

pub const WsFrameEvent = struct {
    opcode: WsOpcode,
    payload_len: usize,
};

/// Passive sans-I/O WebSocket flow inspector (no EventBus/SDK coupling).
pub const WsInspector = struct {
    frames_seen: u64 = 0,
    bytes_seen: u64 = 0,

    pub fn feed(self: *WsInspector, allocator: std.mem.Allocator, chunk: []const u8) ?WsFrameEvent {
        var dec = decodeWsFrame(allocator, chunk) catch return null;
        defer dec.owned.deinit();

        const len = dec.owned.frame.payload.len;
        self.frames_seen += 1;
        self.bytes_seen += len;
        return .{ .opcode = dec.owned.frame.opcode, .payload_len = len };
    }
};

test "WebSocket masked round-trip and passive inspector" {
    const alloc = std.testing.allocator;
    const encoded = try encodeWsFrame(alloc, .{
        .fin = true,
        .opcode = .text,
        .masked = true,
        .mask_key = .{ 0x12, 0x34, 0x56, 0x78 },
        .payload = "hello parabellum ws",
    });
    defer alloc.free(encoded);

    try std.testing.expect(probe(encoded));

    var dec = try decodeWsFrame(alloc, encoded);
    defer dec.owned.deinit();
    try std.testing.expectEqual(WsOpcode.text, dec.owned.frame.opcode);
    try std.testing.expectEqualStrings("hello parabellum ws", dec.owned.frame.payload);

    var insp = WsInspector{};
    const ev = insp.feed(alloc, encoded).?;
    try std.testing.expectEqual(WsOpcode.text, ev.opcode);
    try std.testing.expectEqual(@as(usize, 19), ev.payload_len);
    try std.testing.expectEqual(@as(u64, 1), insp.frames_seen);
}
