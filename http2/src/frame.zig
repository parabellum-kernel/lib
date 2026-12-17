const std = @import("std");

pub const CLIENT_PREFACE: []const u8 = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

pub const FrameType = enum(u8) {
    data = 0x0,
    headers = 0x1,
    priority = 0x2,
    rst_stream = 0x3,
    settings = 0x4,
    push_promise = 0x5,
    ping = 0x6,
    goaway = 0x7,
    window_update = 0x8,
    continuation = 0x9,
    _,
};

pub const FrameHeader = struct {
    length: u24,
    frame_type: FrameType,
    flags: u8,
    stream_id: u31,
};

pub const DecodedFrame = struct {
    header: FrameHeader,
    payload: []const u8,
    consumed: usize,
};

pub const FRAME_HEADER_SIZE: usize = 9;

/// Encodes an RFC 9113 HTTP/2 9-byte binary frame header + payload.
pub fn encodeFrame(allocator: std.mem.Allocator, hdr: FrameHeader, payload: []const u8) ![]u8 {
    if (payload.len != hdr.length) return error.InvalidFrameLength;
    const buf = try allocator.alloc(u8, FRAME_HEADER_SIZE + payload.len);
    buf[0] = @truncate(hdr.length >> 16);
    buf[1] = @truncate(hdr.length >> 8);
    buf[2] = @truncate(hdr.length);
    buf[3] = @intFromEnum(hdr.frame_type);
    buf[4] = hdr.flags;
    std.mem.writeInt(u32, buf[5..9], @as(u32, hdr.stream_id) & 0x7FFF_FFFF, .big);
    @memcpy(buf[9..], payload);
    return buf;
}

/// Decodes an RFC 9113 HTTP/2 binary frame from `raw`.
pub fn decodeFrame(raw: []const u8) !DecodedFrame {
    if (raw.len < FRAME_HEADER_SIZE) return error.IncompleteFrame;
    const len: u24 = (@as(u24, raw[0]) << 16) | (@as(u24, raw[1]) << 8) | @as(u24, raw[2]);
    const total = FRAME_HEADER_SIZE + @as(usize, len);
    if (raw.len < total) return error.IncompleteFrame;
    const stream_id: u31 = @truncate(std.mem.readInt(u32, raw[5..9], .big) & 0x7FFF_FFFF);
    return .{
        .header = .{
            .length = len,
            .frame_type = @enumFromInt(raw[3]),
            .flags = raw[4],
            .stream_id = stream_id,
        },
        .payload = raw[FRAME_HEADER_SIZE..total],
        .consumed = total,
    };
}
