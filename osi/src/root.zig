const std = @import("std");
const ip_lib = @import("parabellum_ip");

pub const IpAddr = ip_lib.IpAddr;

/// ISO/IEC 7498-1 OSI reference model layers (L1–L7).
pub const Layer = enum(u8) {
    l1_physical = 1,
    l2_data_link = 2,
    l3_network = 3,
    l4_transport = 4,
    l5_session = 5,
    l6_presentation = 6,
    l7_application = 7,
};

/// Traffic direction relative to an observation point.
pub const Direction = enum(u8) {
    unknown = 0,
    ingress = 1,
    egress = 2,
};

/// Standard link-layer header types (pcap/pcapng / Wireshark registry).
pub const LinkType = struct {
    pub const ETHERNET: u16 = 1;
    pub const RAW_IP: u16 = 101;
    pub const LINUX_SLL: u16 = 113;
    pub const UPPER_PDU: u16 = 252;
};

/// Layer 4 transport protocol identifier.
pub const TransportProto = enum(u8) {
    unknown = 0,
    tcp = 1,
    udp = 2,
    icmp = 3,
    quic = 4,
    uds = 5,
};

/// Network endpoint (L3 address + optional L4 port).
pub const Endpoint = struct {
    addr: IpAddr,
    port: u16 = 0,
};

/// Canonical L3/L4 flow 5-tuple.
pub const FiveTuple = struct {
    src: Endpoint,
    dst: Endpoint,
    proto: TransportProto,
};

/// Metadata describing an observed transport flow.
pub const FlowMeta = struct {
    flow_id: u64 = 0,
    tuple: FiveTuple,
    direction: Direction = .unknown,
};

/// L2–L4 raw wire frame / packet.
pub const Frame = struct {
    timestamp_ns: u64,
    link_type: u16,
    direction: Direction = .unknown,
    payload: []const u8,
};

/// L5–L7 protocol data unit (PDU) tagged with a protocol name (e.g. `"http"`, `"http2"`, `"grpc"`, `"pgsql"`, `"ssh"`).
pub const Pdu = struct {
    layer: Layer,
    protocol: []const u8,
    direction: Direction = .unknown,
    timestamp_ns: u64,
    payload: []const u8,
    flow_id: u64 = 0,
};

/// Standard `pcapng` Decryption Secrets Block (DSB) secret type identifiers.
/// Non-exhaustive so custom protocol secret types (e.g. Noise_XX) can also be represented.
pub const SecretType = enum(u32) {
    tls_key_log = 0x544C_534B, // "TLSK" (TLS / DTLS / QUIC, NSS Key Log)
    ssh_key_log = 0x5353_484B, // "SSHK" (SSH Key Log)
    wireguard_key_log = 0x5747_4B4C, // "WGKL" (WireGuard Key Log)
    zigbee_nwk_key = 0x5A57_4B4C, // "ZWKL" (Zigbee NWK Key)
    zigbee_aps_key = 0x5A41_5053, // "ZAPS" (Zigbee APS Key)
    opcua_key_log = 0x4F50_4355, // "OPCU" (OPC UA Key Log)
    _,
};

/// L6 session-layer decryption material (e.g. TLS NSS Key Log, WireGuard, SSH).
pub const SessionSecret = struct {
    secret_type: SecretType = .tls_key_log,
    data: []const u8,
};

test "OSI model primitives represent L2-L7 frames, PDUs, and flows" {
    const flow = FlowMeta{
        .flow_id = 1,
        .tuple = .{
            .src = .{ .addr = .{ .v4 = ip_lib.Ipv4.LOOPBACK }, .port = 54321 },
            .dst = .{ .addr = .{ .v4 = ip_lib.Ipv4.LOOPBACK }, .port = 443 },
            .proto = .tcp,
        },
        .direction = .egress,
    };
    try std.testing.expectEqual(TransportProto.tcp, flow.tuple.proto);
    try std.testing.expectEqual(@as(u16, 443), flow.tuple.dst.port);

    const frame = Frame{
        .timestamp_ns = 1_000,
        .link_type = LinkType.ETHERNET,
        .direction = .ingress,
        .payload = &.{ 0x00, 0x01 },
    };
    try std.testing.expectEqual(@as(u16, 1), frame.link_type);

    const pdu = Pdu{
        .layer = .l7_application,
        .protocol = "http2",
        .direction = .egress,
        .timestamp_ns = 2_000,
        .payload = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
        .flow_id = flow.flow_id,
    };
    try std.testing.expectEqual(@as(u8, 7), @intFromEnum(pdu.layer));
    try std.testing.expectEqualStrings("http2", pdu.protocol);

    const secret = SessionSecret{ .data = "CLIENT_TRAFFIC_SECRET_0 ...\n" };
    try std.testing.expectEqual(SecretType.tls_key_log, secret.secret_type);
    try std.testing.expectEqual(@as(u32, 0x544C_534B), @intFromEnum(secret.secret_type));

    const custom_secret = SessionSecret{
        .secret_type = @enumFromInt(0x4E53_5858), // "NSXX"
        .data = "noise-key",
    };
    try std.testing.expectEqual(@as(u32, 0x4E53_5858), @intFromEnum(custom_secret.secret_type));
}
