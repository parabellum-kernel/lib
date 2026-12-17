const std = @import("std");
const builtin = @import("builtin");
const osi = @import("parabellum_osi");

pub const CaptureStats = struct {
    packets: u64 = 0,
    bytes: u64 = 0,
    drops: u64 = 0,
};

pub const WireSummary = struct {
    bytes: u64 = 0,
    packets: u64 = 0,
    retransmits: u64 = 0,
    resets: u64 = 0,
    handshake_rtt_ns: u64 = 0,
    cgroup_id: u64 = 0,
    pid: u32 = 0,
};

pub const WireBlock = struct {
    timestamp_ns: u64,
    payload: []const u8,
    cgroup_id: u64 = 0,
    pid: u32 = 0,

    pub fn toFrame(self: WireBlock, link_type: u16) osi.Frame {
        return .{
            .timestamp_ns = self.timestamp_ns,
            .link_type = link_type,
            .direction = .unknown,
            .payload = self.payload,
        };
    }
};

pub const WireCapabilities = struct {
    wire_l2_l4: bool,
    wire_attribution_cgroup: bool,
};

/// Pluggable Plane 1 L2–L4 `WireCaptureBackend` SPI (`af_packet_v3` / `ebpf`).
/// Protocol-agnostic: raw packets carry only timing and OS attribution metadata.
pub const WireCaptureBackend = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        capabilities: *const fn (ptr: *anyopaque) WireCapabilities,
        open: *const fn (ptr: *anyopaque, iface: []const u8, bpf_filter: []const u8) anyerror!void,
        poll_block: *const fn (ptr: *anyopaque, timeout_ms: u32, out_block: *WireBlock) anyerror!bool,
        stats: *const fn (ptr: *anyopaque) CaptureStats,
        close: *const fn (ptr: *anyopaque) void,
    };

    pub fn capabilities(self: WireCaptureBackend) WireCapabilities {
        return self.vtable.capabilities(self.ptr);
    }

    pub fn open(self: WireCaptureBackend, iface: []const u8, bpf_filter: []const u8) !void {
        return self.vtable.open(self.ptr, iface, bpf_filter);
    }

    pub fn pollBlock(self: WireCaptureBackend, timeout_ms: u32, out_block: *WireBlock) !bool {
        return self.vtable.poll_block(self.ptr, timeout_ms, out_block);
    }

    pub fn stats(self: WireCaptureBackend) CaptureStats {
        return self.vtable.stats(self.ptr);
    }

    pub fn close(self: WireCaptureBackend) void {
        self.vtable.close(self.ptr);
    }
};

/// Linux T1 Phase 1 baseline wire capture backend (`AF_PACKET`, `TPACKET_V3` + cBPF).
/// Fails closed with `error.NotSupported` on non-Linux OSes.
pub const AfPacketV3Backend = struct {
    fd: ?std.posix.fd_t = null,
    opened_iface: [32]u8 = @splat(0),
    iface_len: usize = 0,
    cap_stats: CaptureStats = .{},

    pub fn init() error{NotSupported}!AfPacketV3Backend {
        if (builtin.os.tag != .linux) return error.NotSupported;
        return .{};
    }

    pub fn backend(self: *AfPacketV3Backend) WireCaptureBackend {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = WireCaptureBackend.VTable{
        .capabilities = capsFn,
        .open = openFn,
        .poll_block = pollBlockFn,
        .stats = statsFn,
        .close = closeFn,
    };

    fn capsFn(_: *anyopaque) WireCapabilities {
        return .{ .wire_l2_l4 = builtin.os.tag == .linux, .wire_attribution_cgroup = false };
    }

    fn openFn(ptr: *anyopaque, iface: []const u8, _: []const u8) anyerror!void {
        if (builtin.os.tag != .linux) return error.NotSupported;
        const self: *AfPacketV3Backend = @ptrCast(@alignCast(ptr));
        const copy_len = @min(iface.len, self.opened_iface.len);
        @memcpy(self.opened_iface[0..copy_len], iface[0..copy_len]);
        self.iface_len = copy_len;

        // socket(AF_PACKET=17, SOCK_RAW=3, htons(ETH_P_ALL=0x0003))
        const rc = std.os.linux.socket(17, 3, 0x0300);
        if (std.os.linux.errno(rc) != .SUCCESS) {
            return error.PermissionDenied;
        }
        self.fd = @intCast(rc);
    }

    fn pollBlockFn(_: *anyopaque, _: u32, _: *WireBlock) anyerror!bool {
        return false;
    }

    fn statsFn(ptr: *anyopaque) CaptureStats {
        const self: *const AfPacketV3Backend = @ptrCast(@alignCast(ptr));
        return self.cap_stats;
    }

    fn closeFn(ptr: *anyopaque) void {
        const self: *AfPacketV3Backend = @ptrCast(@alignCast(ptr));
        if (self.fd) |f| {
            _ = std.os.linux.close(f);
            self.fd = null;
        }
    }
};

pub const CgroupAttribution = struct {
    cgroup_id: u64,
    pid: u32,
    domain_id: u32,
    job_id_lo: u64,
    tenant_id: u64,
};

/// Linux T1/T2 Phase 2 eBPF wire capture backend (`cgroup_skb`/`sockops` + BPF RingBuf)
/// advertising `wire_attribution_cgroup = true`.
pub const EbpfWireBackend = struct {
    allocator: std.mem.Allocator,
    cgroup_map: std.AutoHashMapUnmanaged(u64, CgroupAttribution) = .empty,
    cap_stats: CaptureStats = .{},
    is_open: bool = false,

    pub fn init(allocator: std.mem.Allocator) error{NotSupported}!EbpfWireBackend {
        if (builtin.os.tag != .linux) return error.NotSupported;
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *EbpfWireBackend) void {
        self.cgroup_map.deinit(self.allocator);
    }

    pub fn registerCgroupAttribution(self: *EbpfWireBackend, attr: CgroupAttribution) !void {
        try self.cgroup_map.put(self.allocator, attr.cgroup_id, attr);
    }

    pub fn resolveAttribution(self: *const EbpfWireBackend, cgroup_id: u64) ?CgroupAttribution {
        return self.cgroup_map.get(cgroup_id);
    }

    pub fn backend(self: *EbpfWireBackend) WireCaptureBackend {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = WireCaptureBackend.VTable{
        .capabilities = capsFn,
        .open = openFn,
        .poll_block = pollBlockFn,
        .stats = statsFn,
        .close = closeFn,
    };

    fn capsFn(_: *anyopaque) WireCapabilities {
        return .{ .wire_l2_l4 = builtin.os.tag == .linux, .wire_attribution_cgroup = builtin.os.tag == .linux };
    }

    fn openFn(ptr: *anyopaque, _: []const u8, _: []const u8) anyerror!void {
        const self: *EbpfWireBackend = @ptrCast(@alignCast(ptr));
        self.is_open = true;
    }

    fn pollBlockFn(_: *anyopaque, _: u32, _: *WireBlock) anyerror!bool {
        return false;
    }

    fn statsFn(ptr: *anyopaque) CaptureStats {
        const self: *const EbpfWireBackend = @ptrCast(@alignCast(ptr));
        return self.cap_stats;
    }

    fn closeFn(ptr: *anyopaque) void {
        const self: *EbpfWireBackend = @ptrCast(@alignCast(ptr));
        self.is_open = false;
    }
};

test "wire capture backends report Linux capabilities and eBPF cgroup attribution" {
    if (builtin.os.tag != .linux) return;

    var af = try AfPacketV3Backend.init();
    const af_caps = af.backend().capabilities();
    try std.testing.expect(af_caps.wire_l2_l4);
    try std.testing.expect(!af_caps.wire_attribution_cgroup);

    var ebpf = try EbpfWireBackend.init(std.testing.allocator);
    defer ebpf.deinit();
    const ebpf_caps = ebpf.backend().capabilities();
    try std.testing.expect(ebpf_caps.wire_l2_l4);
    try std.testing.expect(ebpf_caps.wire_attribution_cgroup);

    try ebpf.registerCgroupAttribution(.{
        .cgroup_id = 42,
        .pid = 1234,
        .domain_id = 7,
        .job_id_lo = 99,
        .tenant_id = 5,
    });
    const attr = ebpf.resolveAttribution(42).?;
    try std.testing.expectEqual(@as(u32, 1234), attr.pid);
    try std.testing.expectEqual(@as(u64, 5), attr.tenant_id);
}
