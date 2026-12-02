pub const psi = @import("psi.zig");
pub const hwmon = @import("hwmon.zig");
pub const sandbox = @import("sandbox.zig");

test {
    _ = psi;
    _ = hwmon;
    _ = sandbox;
}
