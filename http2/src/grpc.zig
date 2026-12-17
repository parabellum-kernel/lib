const std = @import("std");

pub const HEADER_SIZE: usize = 5;

pub const GrpcMessage = struct {
    compressed: bool,
    payload: []const u8,
};

pub const DecodedGrpcMessage = struct {
    message: GrpcMessage,
    consumed: usize,
};

/// Returns true if `bytes` begins with a plausible gRPC 5-byte length-prefixed header.
pub fn probe(bytes: []const u8) bool {
    return bytes.len >= HEADER_SIZE and (bytes[0] == 0 or bytes[0] == 1);
}

/// Encodes a gRPC length-prefixed message (1-byte compressed flag + 4-byte big-endian length + payload).
pub fn encodeMessage(allocator: std.mem.Allocator, compressed: bool, payload: []const u8) ![]u8 {
    const buf = try allocator.alloc(u8, HEADER_SIZE + payload.len);
    buf[0] = if (compressed) 1 else 0;
    std.mem.writeInt(u32, buf[1..5], @intCast(payload.len), .big);
    @memcpy(buf[5..], payload);
    return buf;
}

/// Decodes a single gRPC length-prefixed message from `raw`.
pub fn decodeMessage(raw: []const u8) !DecodedGrpcMessage {
    if (raw.len < HEADER_SIZE) return error.IncompleteMessage;
    const msg_len = std.mem.readInt(u32, raw[1..5], .big);
    const total = HEADER_SIZE + @as(usize, msg_len);
    if (raw.len < total) return error.IncompleteMessage;
    return .{
        .message = .{
            .compressed = raw[0] != 0,
            .payload = raw[HEADER_SIZE..total],
        },
        .consumed = total,
    };
}

/// Passive sans-I/O gRPC flow inspector (counts framed messages without EventBus/SDK coupling).
pub const GrpcInspector = struct {
    messages_seen: u64 = 0,
    last_compressed: u8 = 0,

    pub fn feed(self: *GrpcInspector, chunk: []const u8) bool {
        const dec = decodeMessage(chunk) catch return false;
        self.last_compressed = if (dec.message.compressed) 1 else 0;
        self.messages_seen += 1;
        return true;
    }
};

test "gRPC message framing round-trip and inspector" {
    const alloc = std.testing.allocator;
    const wire = try encodeMessage(alloc, false, "hello");
    defer alloc.free(wire);

    try std.testing.expect(probe(wire));
    const dec = try decodeMessage(wire);
    try std.testing.expect(!dec.message.compressed);
    try std.testing.expectEqualStrings("hello", dec.message.payload);

    var insp = GrpcInspector{};
    try std.testing.expect(insp.feed(wire));
    try std.testing.expectEqual(@as(u64, 1), insp.messages_seen);
}
