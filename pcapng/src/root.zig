const std = @import("std");
const osi = @import("parabellum_osi");

pub const SHB_TYPE: u32 = 0x0A0D_0D0A;
pub const IDB_TYPE: u32 = 0x0000_0001;
pub const ISB_TYPE: u32 = 0x0000_0005;
pub const EPB_TYPE: u32 = 0x0000_0006;
pub const DSB_TYPE: u32 = 0x0000_000A;

pub const LINKTYPE_ETHERNET: u16 = osi.LinkType.ETHERNET;
pub const LINKTYPE_RAW: u16 = osi.LinkType.RAW_IP;
pub const LINKTYPE_WIRESHARK_UPPER_PDU: u16 = osi.LinkType.UPPER_PDU;
pub const EXP_PDU_TAG_PROTO_NAME: u16 = 12;
pub const EXP_PDU_TAG_END_OF_OPT: u16 = 0;

pub const WireFrameRecord = struct {
    timestamp_ns: u64,
    eth_frame: []const u8,
};

/// Standards-compliant `pcapng` writer built on `parabellum_osi`.
/// Supports both raw L2–L4 wire frames (EPB) and protocol-agnostic Wireshark Upper-PDU (252).
///
/// Privacy invariant: `writeDecryptionSecretsBlock` fails closed with `error.DsbForbidden`
/// unless `allow_dsb == true` (defaults to `false`).
pub const PcapngWriter = struct {
    allocator: std.mem.Allocator,
    allow_dsb: bool = false,
    buf: std.ArrayListUnmanaged(u8) = .empty,

    pub fn init(allocator: std.mem.Allocator, allow_dsb: bool) PcapngWriter {
        return .{
            .allocator = allocator,
            .allow_dsb = allow_dsb,
        };
    }

    pub fn deinit(self: *PcapngWriter) void {
        self.buf.deinit(self.allocator);
    }

    pub fn bytes(self: *const PcapngWriter) []const u8 {
        return self.buf.items;
    }

    pub fn toOwnedSlice(self: *PcapngWriter) ![]u8 {
        return try self.buf.toOwnedSlice(self.allocator);
    }

    fn pad4(len: usize) usize {
        return (len + 3) & ~@as(usize, 3);
    }

    fn appendOption(self: *PcapngWriter, code: u16, value: []const u8) !void {
        var hdr: [4]u8 = undefined;
        std.mem.writeInt(u16, hdr[0..2], code, .little);
        std.mem.writeInt(u16, hdr[2..4], @intCast(value.len), .little);
        try self.buf.appendSlice(self.allocator, &hdr);
        try self.buf.appendSlice(self.allocator, value);
        const padded = pad4(value.len);
        for (value.len..padded) |_| try self.buf.append(self.allocator, 0);
    }

    fn appendEndOfOpt(self: *PcapngWriter) !void {
        const end_opt = [_]u8{ 0, 0, 0, 0 };
        try self.buf.appendSlice(self.allocator, &end_opt);
    }

    fn beginBlock(self: *PcapngWriter, block_type: u32) !usize {
        const start = self.buf.items.len;
        var hdr: [8]u8 = undefined;
        std.mem.writeInt(u32, hdr[0..4], block_type, .little);
        std.mem.writeInt(u32, hdr[4..8], 0, .little);
        try self.buf.appendSlice(self.allocator, &hdr);
        return start;
    }

    fn finishBlock(self: *PcapngWriter, start: usize) !void {
        const total_len: u32 = @intCast(self.buf.items.len - start + 4);
        std.mem.writeInt(u32, self.buf.items[start + 4 ..][0..4], total_len, .little);
        var trailer: [4]u8 = undefined;
        std.mem.writeInt(u32, &trailer, total_len, .little);
        try self.buf.appendSlice(self.allocator, &trailer);
    }

    /// Writes Section Header Block (`0x0A0D0D0A`) with `opt_comment` forensic metadata.
    pub fn writeSectionHeaderBlock(
        self: *PcapngWriter,
        node_id: u64,
        clock_source: []const u8,
        clock_uncertainty_ns: u64,
    ) !void {
        const start = try self.beginBlock(SHB_TYPE);
        var fixed: [16]u8 = undefined;
        std.mem.writeInt(u32, fixed[0..4], 0x1A2B_3C4D, .little); // Byte-Order Magic
        std.mem.writeInt(u16, fixed[4..6], 1, .little); // Major
        std.mem.writeInt(u16, fixed[6..8], 0, .little); // Minor
        std.mem.writeInt(i64, fixed[8..16], -1, .little); // Unspecified section length
        try self.buf.appendSlice(self.allocator, &fixed);

        var comment_buf: [192]u8 = undefined;
        const comment = try std.fmt.bufPrint(
            &comment_buf,
            "node_id={d};clock_source={s};clock_uncertainty_ns={d}",
            .{ node_id, clock_source, clock_uncertainty_ns },
        );
        try self.appendOption(1, comment); // opt_comment
        try self.appendEndOfOpt();
        try self.finishBlock(start);
    }

    /// Writes Interface Description Block (`0x00000001`) with `LINKTYPE_WIRESHARK_UPPER_PDU` (252) and `if_tsresol = 9`.
    pub fn writeInterfaceDescriptionBlock(self: *PcapngWriter, snap_len: u32) !void {
        try self.writeInterfaceDescriptionBlockWithLinkType(LINKTYPE_WIRESHARK_UPPER_PDU, snap_len);
    }

    /// Writes Interface Description Block (`0x00000001`) with an explicit `link_type` and `if_tsresol = 9` (ns).
    pub fn writeInterfaceDescriptionBlockWithLinkType(self: *PcapngWriter, link_type: u16, snap_len: u32) !void {
        const start = try self.beginBlock(IDB_TYPE);
        var fixed: [8]u8 = undefined;
        std.mem.writeInt(u16, fixed[0..2], link_type, .little);
        std.mem.writeInt(u16, fixed[2..4], 0, .little);
        std.mem.writeInt(u32, fixed[4..8], snap_len, .little);
        try self.buf.appendSlice(self.allocator, &fixed);

        const tsresol = [_]u8{9}; // 10^-9 s (nanoseconds)
        try self.appendOption(9, &tsresol); // if_tsresol
        try self.appendEndOfOpt();
        try self.finishBlock(start);
    }

    /// Writes an `osi.Pdu` (L5–L7) as an Upper-PDU Enhanced Packet Block tagged with `EXP_PDU_TAG_PROTO_NAME`.
    pub fn writePdu(self: *PcapngWriter, interface_id: u32, pdu: osi.Pdu) !void {
        return self.writeEnhancedPacketBlock(interface_id, pdu.timestamp_ns, pdu.protocol, pdu.payload);
    }

    /// Writes Enhanced Packet Block (`0x00000006`) wrapping a protocol-agnostic Upper-PDU payload
    /// tagged with `EXP_PDU_TAG_PROTO_NAME` (e.g. `"http"`, `"http2"`, `"grpc"`, `"pgsql"`, `"ssh"`).
    pub fn writeEnhancedPacketBlock(
        self: *PcapngWriter,
        interface_id: u32,
        timestamp_ns: u64,
        proto_name: []const u8,
        payload: []const u8,
    ) !void {
        const start = try self.beginBlock(EPB_TYPE);

        const proto_padded = pad4(proto_name.len);
        const tlv_len = 4 + proto_padded + 4;
        const pkt_len: u32 = @intCast(tlv_len + payload.len);

        var fixed: [20]u8 = undefined;
        std.mem.writeInt(u32, fixed[0..4], interface_id, .little);
        std.mem.writeInt(u32, fixed[4..8], @truncate(timestamp_ns >> 32), .little);
        std.mem.writeInt(u32, fixed[8..12], @truncate(timestamp_ns), .little);
        std.mem.writeInt(u32, fixed[12..16], pkt_len, .little);
        std.mem.writeInt(u32, fixed[16..20], pkt_len, .little);
        try self.buf.appendSlice(self.allocator, &fixed);

        var tag_hdr: [4]u8 = undefined;
        std.mem.writeInt(u16, tag_hdr[0..2], EXP_PDU_TAG_PROTO_NAME, .big);
        std.mem.writeInt(u16, tag_hdr[2..4], @intCast(proto_padded), .big);
        try self.buf.appendSlice(self.allocator, &tag_hdr);
        try self.buf.appendSlice(self.allocator, proto_name);
        for (proto_name.len..proto_padded) |_| try self.buf.append(self.allocator, 0);

        const end_tag = [_]u8{ 0, 0, 0, 0 }; // EXP_PDU_TAG_END_OF_OPT
        try self.buf.appendSlice(self.allocator, &end_tag);
        try self.buf.appendSlice(self.allocator, payload);

        const pkt_padded = pad4(pkt_len);
        for (pkt_len..pkt_padded) |_| try self.buf.append(self.allocator, 0);
        try self.finishBlock(start);
    }

    /// Writes an `osi.Frame` (L2–L4) as a raw Enhanced Packet Block.
    pub fn writeFrame(self: *PcapngWriter, interface_id: u32, frame: osi.Frame) !void {
        return self.writeRawEnhancedPacketBlock(interface_id, frame.timestamp_ns, frame.payload);
    }

    /// Writes Enhanced Packet Block (`0x00000006`) containing a raw L2–L4 frame without EXP_PDU wrapping.
    pub fn writeRawEnhancedPacketBlock(
        self: *PcapngWriter,
        interface_id: u32,
        timestamp_ns: u64,
        frame: []const u8,
    ) !void {
        const start = try self.beginBlock(EPB_TYPE);
        const pkt_len: u32 = @intCast(frame.len);

        var fixed: [20]u8 = undefined;
        std.mem.writeInt(u32, fixed[0..4], interface_id, .little);
        std.mem.writeInt(u32, fixed[4..8], @truncate(timestamp_ns >> 32), .little);
        std.mem.writeInt(u32, fixed[8..12], @truncate(timestamp_ns), .little);
        std.mem.writeInt(u32, fixed[12..16], pkt_len, .little);
        std.mem.writeInt(u32, fixed[16..20], pkt_len, .little);
        try self.buf.appendSlice(self.allocator, &fixed);
        try self.buf.appendSlice(self.allocator, frame);

        const pkt_padded = pad4(frame.len);
        for (frame.len..pkt_padded) |_| try self.buf.append(self.allocator, 0);
        try self.finishBlock(start);
    }

    /// Writes Interface Statistics Block (`0x00000005`) recording `isb_ifdrop = dropped_packets`.
    pub fn writeInterfaceStatisticsBlock(self: *PcapngWriter, interface_id: u32, timestamp_ns: u64, dropped_packets: u64) !void {
        const start = try self.beginBlock(ISB_TYPE);
        var fixed: [12]u8 = undefined;
        std.mem.writeInt(u32, fixed[0..4], interface_id, .little);
        std.mem.writeInt(u32, fixed[4..8], @truncate(timestamp_ns >> 32), .little);
        std.mem.writeInt(u32, fixed[8..12], @truncate(timestamp_ns), .little);
        try self.buf.appendSlice(self.allocator, &fixed);

        var drop_val: [8]u8 = undefined;
        std.mem.writeInt(u64, &drop_val, dropped_packets, .little);
        try self.appendOption(5, &drop_val); // isb_ifdrop
        try self.appendEndOfOpt();
        try self.finishBlock(start);
    }

    /// Writes an `osi.SessionSecret` as a Decryption Secrets Block (`0x0000000A`).
    pub fn writeSessionSecret(self: *PcapngWriter, secret: osi.SessionSecret) !void {
        if (!self.allow_dsb) return error.DsbForbidden;

        const start = try self.beginBlock(DSB_TYPE);
        var fixed: [8]u8 = undefined;
        std.mem.writeInt(u32, fixed[0..4], @intFromEnum(secret.secret_type), .little);
        std.mem.writeInt(u32, fixed[4..8], @intCast(secret.data.len), .little);
        try self.buf.appendSlice(self.allocator, &fixed);
        try self.buf.appendSlice(self.allocator, secret.data);

        const padded = pad4(secret.data.len);
        for (secret.data.len..padded) |_| try self.buf.append(self.allocator, 0);
        try self.finishBlock(start);
    }

    /// Writes Decryption Secrets Block (`0x0000000A`, TLS Key Log `"TLSK"`).
    /// Privacy invariant: rejects with `error.DsbForbidden` unless `allow_dsb == true`.
    pub fn writeDecryptionSecretsBlock(self: *PcapngWriter, nss_key_log: []const u8) !void {
        return self.writeSessionSecret(.{ .data = nss_key_log });
    }
};

/// Pure `pcapng` assembly combining raw L2–L4 wire frames with an NSS Key Log DSB (`TLSK`).
/// Fails closed with `error.DsbForbidden` when `allow_dsb == false`.
pub fn mergeRawFramesWithDsb(
    allocator: std.mem.Allocator,
    allow_dsb: bool,
    node_id: u64,
    clock_source: []const u8,
    clock_uncertainty_ns: u64,
    link_type: u16,
    frames: []const WireFrameRecord,
    nss_key_log: []const u8,
    dropped_packets: u64,
) ![]u8 {
    if (!allow_dsb) return error.DsbForbidden;

    var w = PcapngWriter.init(allocator, true);
    errdefer w.deinit();

    try w.writeSectionHeaderBlock(node_id, clock_source, clock_uncertainty_ns);
    try w.writeInterfaceDescriptionBlockWithLinkType(link_type, 65535);
    try w.writeDecryptionSecretsBlock(nss_key_log);
    for (frames) |f| {
        try w.writeRawEnhancedPacketBlock(0, f.timestamp_ns, f.eth_frame);
    }
    try w.writeInterfaceStatisticsBlock(0, 0, dropped_packets);
    return try w.toOwnedSlice();
}

test "pcapng writer produces valid SHB/IDB/EPB/ISB blocks from OSI PDU and forbids DSB by default" {
    const alloc = std.testing.allocator;
    var w = PcapngWriter.init(alloc, false);
    defer w.deinit();

    try w.writeSectionHeaderBlock(1, "CLOCK_MONOTONIC", 500);
    try w.writeInterfaceDescriptionBlock(65535);
    try w.writePdu(0, .{
        .layer = .l7_application,
        .protocol = "http",
        .direction = .egress,
        .timestamp_ns = 1_000_000_000,
        .payload = "GET / HTTP/1.1\r\nAuthorization: [REDACTED]\r\n\r\n",
    });
    try w.writeInterfaceStatisticsBlock(0, 1_000_000_500, 3);

    try std.testing.expectError(error.DsbForbidden, w.writeDecryptionSecretsBlock("CLIENT_TRAFFIC_SECRET_0 ...\n"));

    const data = w.bytes();
    var off: usize = 0;
    var block_count: usize = 0;
    while (off < data.len) {
        const len_hdr = std.mem.readInt(u32, data[off + 4 ..][0..4], .little);
        try std.testing.expect(len_hdr >= 12);
        const len_trl = std.mem.readInt(u32, data[off + len_hdr - 4 ..][0..4], .little);
        try std.testing.expectEqual(len_hdr, len_trl);
        off += len_hdr;
        block_count += 1;
    }
    try std.testing.expectEqual(data.len, off);
    try std.testing.expectEqual(@as(usize, 4), block_count);
}

test "mergeRawFramesWithDsb fails closed when allow_dsb is false and emits valid TLSK pcapng" {
    const alloc = std.testing.allocator;
    const eth = [_]u8{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x08, 0x00 };
    const frames = [_]WireFrameRecord{.{ .timestamp_ns = 1_000_000, .eth_frame = &eth }};

    try std.testing.expectError(
        error.DsbForbidden,
        mergeRawFramesWithDsb(alloc, false, 1, "CLOCK_BOOTTIME", 100, LINKTYPE_ETHERNET, &frames, "k\n", 0),
    );

    const data = try mergeRawFramesWithDsb(
        alloc,
        true,
        1,
        "CLOCK_BOOTTIME",
        100,
        LINKTYPE_ETHERNET,
        &frames,
        "CLIENT_TRAFFIC_SECRET_0 0011 2233\n",
        2,
    );
    defer alloc.free(data);

    var off: usize = 0;
    var blocks: usize = 0;
    var saw_dsb = false;
    while (off < data.len) {
        const btype = std.mem.readInt(u32, data[off..][0..4], .little);
        const len_hdr = std.mem.readInt(u32, data[off + 4 ..][0..4], .little);
        const len_trl = std.mem.readInt(u32, data[off + len_hdr - 4 ..][0..4], .little);
        try std.testing.expectEqual(len_hdr, len_trl);
        if (btype == DSB_TYPE) saw_dsb = true;
        off += len_hdr;
        blocks += 1;
    }
    try std.testing.expect(saw_dsb);
    try std.testing.expectEqual(@as(usize, 5), blocks);
}
