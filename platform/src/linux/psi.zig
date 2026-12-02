const std = @import("std");

pub const PsiResourceMetrics = struct {
    some_avg10_bps: u32 = 0, // basis points (e.g. 1250 = 12.50%)
    some_avg60_bps: u32 = 0,
    full_avg10_bps: u32 = 0,
    full_avg60_bps: u32 = 0,
};

pub const HostPsiSnapshot = struct {
    cpu: PsiResourceMetrics = .{},
    memory: PsiResourceMetrics = .{},
    io: PsiResourceMetrics = .{},
};

/// Parses a Linux `/proc/pressure/*` or cgroup v2 `*.pressure` line:
/// `some avg10=12.50 avg60=5.00 avg300=1.00 total=12345`
pub fn parsePsiLine(line: []const u8) struct { is_full: bool, avg10_bps: u32, avg60_bps: u32 } {
    const is_full = std.mem.startsWith(u8, line, "full ");
    var avg10: u32 = 0;
    var avg60: u32 = 0;

    var it = std.mem.splitScalar(u8, line, ' ');
    while (it.next()) |tok| {
        if (std.mem.startsWith(u8, tok, "avg10=")) {
            avg10 = parsePercentToBps(tok[6..]);
        } else if (std.mem.startsWith(u8, tok, "avg60=")) {
            avg60 = parsePercentToBps(tok[6..]);
        }
    }
    return .{ .is_full = is_full, .avg10_bps = avg10, .avg60_bps = avg60 };
}

fn parsePercentToBps(s: []const u8) u32 {
    if (std.mem.indexOfScalar(u8, s, '.')) |dot| {
        const whole = std.fmt.parseInt(u32, s[0..dot], 10) catch 0;
        const frac_str = s[dot + 1 ..];
        var frac: u32 = 0;
        if (frac_str.len >= 2) {
            frac = std.fmt.parseInt(u32, frac_str[0..2], 10) catch 0;
        } else if (frac_str.len == 1) {
            frac = (std.fmt.parseInt(u32, frac_str, 10) catch 0) * 10;
        }
        return whole * 100 + frac;
    }
    const whole = std.fmt.parseInt(u32, s, 10) catch 0;
    return whole * 100;
}

pub fn parsePsiContent(content: []const u8) PsiResourceMetrics {
    var res = PsiResourceMetrics{};
    var lines = std.mem.splitScalar(u8, content, '\n');
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        const p = parsePsiLine(line);
        if (p.is_full) {
            res.full_avg10_bps = p.avg10_bps;
            res.full_avg60_bps = p.avg60_bps;
        } else if (std.mem.startsWith(u8, line, "some ")) {
            res.some_avg10_bps = p.avg10_bps;
            res.some_avg60_bps = p.avg60_bps;
        }
    }
    return res;
}

test "HostPsiCollector parses Linux cgroup v2 PSI lines" {
    const sample =
        "some avg10=12.50 avg60=3.25 avg300=0.00 total=999\n" ++
        "full avg10=1.75 avg60=0.50 avg300=0.00 total=100\n";
    const m = parsePsiContent(sample);
    try std.testing.expectEqual(@as(u32, 1250), m.some_avg10_bps);
    try std.testing.expectEqual(@as(u32, 325), m.some_avg60_bps);
    try std.testing.expectEqual(@as(u32, 175), m.full_avg10_bps);
    try std.testing.expectEqual(@as(u32, 50), m.full_avg60_bps);
}
