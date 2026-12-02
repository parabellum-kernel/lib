const std = @import("std");

pub const ThermalReading = struct {
    sensor_name: []const u8,
    temp_millicelsius: i32,
};

/// Parses `/sys/class/hwmon/hwmon*/temp*_input` integer millicelsius strings.
pub fn parseMillicelsius(raw: []const u8) !i32 {
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    return try std.fmt.parseInt(i32, trimmed, 10);
}

/// Formats an `amdgpu` `power1_cap` value in microwatts (`watts * 1_000_000`)
/// for `/sys/class/drm/card*/device/hwmon/hwmon*/power1_cap`.
pub fn formatPower1CapMicrowatts(buf: []u8, watts: u32) ![]const u8 {
    const uw: u64 = @as(u64, watts) * 1_000_000;
    return try std.fmt.bufPrint(buf, "{d}\n", .{uw});
}

test "hwmon_thermal parses millicelsius and formats amdgpu power1_cap" {
    try std.testing.expectEqual(@as(i32, 72500), try parseMillicelsius("72500\n"));
    var buf: [32]u8 = undefined;
    try std.testing.expectEqualStrings("250000000\n", try formatPower1CapMicrowatts(&buf, 250));
}
