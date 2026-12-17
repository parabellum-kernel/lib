pub const osi = @import("parabellum_osi");
pub const wire_linux = @import("wire_linux.zig");

pub const CaptureStats = wire_linux.CaptureStats;
pub const WireSummary = wire_linux.WireSummary;
pub const WireBlock = wire_linux.WireBlock;
pub const WireCapabilities = wire_linux.WireCapabilities;
pub const WireCaptureBackend = wire_linux.WireCaptureBackend;
pub const AfPacketV3Backend = wire_linux.AfPacketV3Backend;
pub const CgroupAttribution = wire_linux.CgroupAttribution;
pub const EbpfWireBackend = wire_linux.EbpfWireBackend;

test {
    _ = wire_linux;
}
