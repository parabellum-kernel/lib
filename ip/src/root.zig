const std = @import("std");

pub const ParseError = error{
    InvalidIp,
};

/// IPv4 address with strict RFC parsing, canonical formatting, arithmetic,
/// and IANA / RFC 6890 classification.
pub const Ipv4 = struct {
    bytes: [4]u8,

    pub const UNSPECIFIED: Ipv4 = .{ .bytes = .{ 0, 0, 0, 0 } };
    pub const LOOPBACK: Ipv4 = .{ .bytes = .{ 127, 0, 0, 1 } };
    pub const BROADCAST: Ipv4 = .{ .bytes = .{ 255, 255, 255, 255 } };

    pub fn fromBytes(b: [4]u8) Ipv4 {
        return .{ .bytes = b };
    }

    pub fn fromU32(v: u32) Ipv4 {
        var b: [4]u8 = undefined;
        std.mem.writeInt(u32, &b, v, .big);
        return .{ .bytes = b };
    }

    pub fn toU32(self: Ipv4) u32 {
        return std.mem.readInt(u32, &self.bytes, .big);
    }

    /// Strict RFC dotted-quad parser (rejects leading zeros, signs, whitespace, or extra octets).
    pub fn parse(text: []const u8) ParseError!Ipv4 {
        if (text.len < 7 or text.len > 15) return error.InvalidIp;
        var out: [4]u8 = undefined;
        var it = std.mem.splitScalar(u8, text, '.');
        var idx: usize = 0;
        while (it.next()) |part| {
            if (idx >= 4 or part.len == 0 or part.len > 3) return error.InvalidIp;
            if (part.len > 1 and part[0] == '0') return error.InvalidIp; // reject octal/leading zero
            var acc: u16 = 0;
            for (part) |ch| {
                if (ch < '0' or ch > '9') return error.InvalidIp;
                acc = acc * 10 + (ch - '0');
            }
            if (acc > 255) return error.InvalidIp;
            out[idx] = @intCast(acc);
            idx += 1;
        }
        if (idx != 4) return error.InvalidIp;
        return .{ .bytes = out };
    }

    pub fn formatBuf(self: Ipv4, buf: []u8) ![]u8 {
        return std.fmt.bufPrint(buf, "{d}.{d}.{d}.{d}", .{
            self.bytes[0],
            self.bytes[1],
            self.bytes[2],
            self.bytes[3],
        });
    }

    pub fn eql(a: Ipv4, b: Ipv4) bool {
        return a.toU32() == b.toU32();
    }

    pub fn order(a: Ipv4, b: Ipv4) std.math.Order {
        return std.math.order(a.toU32(), b.toU32());
    }

    pub fn next(self: Ipv4) ?Ipv4 {
        const v = self.toU32();
        if (v == std.math.maxInt(u32)) return null;
        return fromU32(v + 1);
    }

    pub fn prev(self: Ipv4) ?Ipv4 {
        const v = self.toU32();
        if (v == 0) return null;
        return fromU32(v - 1);
    }

    /// `0.0.0.0` (exact unspecified)
    pub fn isUnspecified(self: Ipv4) bool {
        return self.toU32() == 0;
    }

    /// `0.0.0.0/8` ("This host on this network", RFC 1122 / RFC 6890)
    pub fn isThisNetwork(self: Ipv4) bool {
        return self.bytes[0] == 0;
    }

    /// `127.0.0.0/8`
    pub fn isLoopback(self: Ipv4) bool {
        return self.bytes[0] == 127;
    }

    /// RFC 1918: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`
    pub fn isPrivate(self: Ipv4) bool {
        const b = self.bytes;
        return b[0] == 10 or
            (b[0] == 172 and (b[1] >= 16 and b[1] <= 31)) or
            (b[0] == 192 and b[1] == 168);
    }

    /// `169.254.0.0/16` (RFC 3927)
    pub fn isLinkLocal(self: Ipv4) bool {
        return self.bytes[0] == 169 and self.bytes[1] == 254;
    }

    /// `100.64.0.0/10` (RFC 6598 Shared Address Space / CGNAT)
    pub fn isCgnat(self: Ipv4) bool {
        return self.bytes[0] == 100 and (self.bytes[1] & 0xC0) == 64;
    }

    /// `224.0.0.0/4` (RFC 5771)
    pub fn isMulticast(self: Ipv4) bool {
        return (self.bytes[0] & 0xF0) == 224;
    }

    /// RFC 5737: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`
    pub fn isDocumentation(self: Ipv4) bool {
        const b = self.bytes;
        return (b[0] == 192 and b[1] == 0 and b[2] == 2) or
            (b[0] == 198 and b[1] == 51 and b[2] == 100) or
            (b[0] == 203 and b[1] == 0 and b[2] == 113);
    }

    /// `255.255.255.255`
    pub fn isBroadcast(self: Ipv4) bool {
        return self.toU32() == 0xFFFF_FFFF;
    }

    /// `240.0.0.0/4` (Reserved for future use, includes broadcast)
    pub fn isReserved(self: Ipv4) bool {
        return (self.bytes[0] & 0xF0) == 240;
    }

    /// `198.18.0.0/15` (RFC 2544 Benchmarking)
    pub fn isBenchmarking(self: Ipv4) bool {
        return self.bytes[0] == 198 and (self.bytes[1] & 0xFE) == 18;
    }

    /// `192.0.0.0/24` (IETF Protocol Assignments)
    pub fn isIetfProtocol(self: Ipv4) bool {
        return self.bytes[0] == 192 and self.bytes[1] == 0 and self.bytes[2] == 0;
    }

    /// True iff globally reachable per IANA IPv4 Special-Purpose Address Registry (RFC 6890).
    pub fn isGloballyReachable(self: Ipv4) bool {
        return !self.isThisNetwork() and
            !self.isLoopback() and
            !self.isPrivate() and
            !self.isLinkLocal() and
            !self.isCgnat() and
            !self.isMulticast() and
            !self.isDocumentation() and
            !self.isReserved() and
            !self.isBenchmarking() and
            !self.isIetfProtocol();
    }
};

/// IPv6 address with strict RFC 4291 parsing, canonical RFC 5952 formatting,
/// arithmetic, and IANA / RFC 6890 classification.
pub const Ipv6 = struct {
    bytes: [16]u8,

    pub const UNSPECIFIED: Ipv6 = .{ .bytes = @splat(0) };
    pub const LOOPBACK: Ipv6 = .{ .bytes = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } };

    pub fn fromBytes(b: [16]u8) Ipv6 {
        return .{ .bytes = b };
    }

    pub fn fromU128(v: u128) Ipv6 {
        var b: [16]u8 = undefined;
        std.mem.writeInt(u128, &b, v, .big);
        return .{ .bytes = b };
    }

    pub fn toU128(self: Ipv6) u128 {
        return std.mem.readInt(u128, &self.bytes, .big);
    }

    pub fn fromIpv4Mapped(v4: Ipv4) Ipv6 {
        var b: [16]u8 = @splat(0);
        b[10] = 0xFF;
        b[11] = 0xFF;
        @memcpy(b[12..16], &v4.bytes);
        return .{ .bytes = b };
    }

    pub fn toIpv4Mapped(self: Ipv6) ?Ipv4 {
        if (self.bytes[10] != 0xFF or self.bytes[11] != 0xFF) return null;
        for (self.bytes[0..10]) |byte| {
            if (byte != 0) return null;
        }
        return .{ .bytes = self.bytes[12..16].* };
    }

    fn parseHexGroup(g: []const u8) ParseError!u16 {
        if (g.len == 0 or g.len > 4) return error.InvalidIp;
        var val: u16 = 0;
        for (g) |ch| {
            const d: u16 = switch (ch) {
                '0'...'9' => ch - '0',
                'a'...'f' => ch - 'a' + 10,
                'A'...'F' => ch - 'A' + 10,
                else => return error.InvalidIp,
            };
            val = (val << 4) | d;
        }
        return val;
    }

    /// Strict RFC 4291 IPv6 parser supporting `::` compression and embedded trailing IPv4.
    pub fn parse(text: []const u8) ParseError!Ipv6 {
        if (text.len < 2 or text.len > 45) return error.InvalidIp;

        // Check for embedded trailing IPv4 (e.g., `::ffff:127.0.0.1` or `64:ff9b::192.0.2.1`).
        var work = text;
        var embedded_v4: ?Ipv4 = null;
        if (std.mem.indexOfScalar(u8, text, '.') != null) {
            const last_colon = std.mem.lastIndexOfScalar(u8, text, ':') orelse return error.InvalidIp;
            embedded_v4 = try Ipv4.parse(text[last_colon + 1 ..]);
            if (last_colon > 0 and text[last_colon - 1] == ':') {
                work = text[0 .. last_colon + 1]; // keep `::`
            } else {
                work = text[0..last_colon];
            }
        }

        const target_groups: usize = if (embedded_v4 != null) 6 else 8;
        var groups: [8]u16 = @splat(0);

        if (std.mem.indexOf(u8, work, "::")) |pos| {
            if (std.mem.indexOf(u8, work[pos + 2 ..], "::") != null) return error.InvalidIp;
            const left_str = work[0..pos];
            const right_str = work[pos + 2 ..];

            var left_groups: [8]u16 = @splat(0);
            var left_len: usize = 0;
            if (left_str.len > 0) {
                var it = std.mem.splitScalar(u8, left_str, ':');
                while (it.next()) |g| {
                    if (left_len >= target_groups) return error.InvalidIp;
                    left_groups[left_len] = try parseHexGroup(g);
                    left_len += 1;
                }
            }

            var right_groups: [8]u16 = @splat(0);
            var right_len: usize = 0;
            if (right_str.len > 0) {
                var it = std.mem.splitScalar(u8, right_str, ':');
                while (it.next()) |g| {
                    if (right_len >= target_groups) return error.InvalidIp;
                    right_groups[right_len] = try parseHexGroup(g);
                    right_len += 1;
                }
            }

            // `::` must compress at least 1 group.
            if (left_len + right_len >= target_groups) return error.InvalidIp;

            for (0..left_len) |i| groups[i] = left_groups[i];
            const right_start = target_groups - right_len;
            for (0..right_len) |i| groups[right_start + i] = right_groups[i];
        } else {
            var it = std.mem.splitScalar(u8, work, ':');
            var idx: usize = 0;
            while (it.next()) |g| {
                if (idx >= target_groups) return error.InvalidIp;
                groups[idx] = try parseHexGroup(g);
                idx += 1;
            }
            if (idx != target_groups) return error.InvalidIp;
        }

        if (embedded_v4) |v4| {
            groups[6] = (@as(u16, v4.bytes[0]) << 8) | v4.bytes[1];
            groups[7] = (@as(u16, v4.bytes[2]) << 8) | v4.bytes[3];
        }

        var out: [16]u8 = undefined;
        for (0..8) |i| {
            std.mem.writeInt(u16, out[i * 2 ..][0..2], groups[i], .big);
        }
        return .{ .bytes = out };
    }

    /// Canonical RFC 5952 IPv6 formatter (lowercase, longest zero-run >= 2 compressed,
    /// IPv4-mapped formatted as `::ffff:a.b.c.d`).
    pub fn formatBuf(self: Ipv6, buf: []u8) ![]u8 {
        if (self.toIpv4Mapped()) |v4| {
            return std.fmt.bufPrint(buf, "::ffff:{d}.{d}.{d}.{d}", .{
                v4.bytes[0],
                v4.bytes[1],
                v4.bytes[2],
                v4.bytes[3],
            });
        }

        var groups: [8]u16 = undefined;
        for (0..8) |i| {
            groups[i] = std.mem.readInt(u16, self.bytes[i * 2 ..][0..2], .big);
        }

        // Find longest run of consecutive zero groups (must be length >= 2 per RFC 5952 §4.2.2).
        var best_start: usize = 8;
        var best_len: usize = 0;
        var cur_start: usize = 0;
        var cur_len: usize = 0;
        for (0..8) |i| {
            if (groups[i] == 0) {
                if (cur_len == 0) cur_start = i;
                cur_len += 1;
                if (cur_len > best_len) {
                    best_len = cur_len;
                    best_start = cur_start;
                }
            } else {
                cur_len = 0;
            }
        }
        if (best_len < 2) {
            best_start = 8;
            best_len = 0;
        }

        var pos: usize = 0;
        var i: usize = 0;
        while (i < 8) {
            if (i == best_start) {
                if (pos + 2 > buf.len) return error.NoSpaceLeft;
                buf[pos] = ':';
                buf[pos + 1] = ':';
                pos += 2;
                i += best_len;
                continue;
            }
            if (i > 0 and i != best_start + best_len) {
                if (pos + 1 > buf.len) return error.NoSpaceLeft;
                buf[pos] = ':';
                pos += 1;
            }
            const written = try std.fmt.bufPrint(buf[pos..], "{x}", .{groups[i]});
            pos += written.len;
            i += 1;
        }
        return buf[0..pos];
    }

    pub fn eql(a: Ipv6, b: Ipv6) bool {
        return a.toU128() == b.toU128();
    }

    pub fn order(a: Ipv6, b: Ipv6) std.math.Order {
        return std.math.order(a.toU128(), b.toU128());
    }

    pub fn next(self: Ipv6) ?Ipv6 {
        const v = self.toU128();
        if (v == std.math.maxInt(u128)) return null;
        return fromU128(v + 1);
    }

    pub fn prev(self: Ipv6) ?Ipv6 {
        const v = self.toU128();
        if (v == 0) return null;
        return fromU128(v - 1);
    }

    /// `::`
    pub fn isUnspecified(self: Ipv6) bool {
        return self.toU128() == 0;
    }

    /// `::1`
    pub fn isLoopback(self: Ipv6) bool {
        return self.toU128() == 1;
    }

    /// `fc00::/7` (RFC 4193 Unique Local Addresses)
    pub fn isPrivate(self: Ipv6) bool {
        if (self.toIpv4Mapped()) |v4| return v4.isPrivate();
        return (self.bytes[0] & 0xFE) == 0xFC;
    }

    /// `fe80::/10` (RFC 4291 Link-Local Unicast)
    pub fn isLinkLocal(self: Ipv6) bool {
        if (self.toIpv4Mapped()) |v4| return v4.isLinkLocal();
        return self.bytes[0] == 0xFE and (self.bytes[1] & 0xC0) == 0x80;
    }

    /// `ff00::/8`
    pub fn isMulticast(self: Ipv6) bool {
        return self.bytes[0] == 0xFF;
    }

    /// `2001:db8::/32` (RFC 3849)
    pub fn isDocumentation(self: Ipv6) bool {
        return self.bytes[0] == 0x20 and self.bytes[1] == 0x01 and
            self.bytes[2] == 0x0D and self.bytes[3] == 0xB8;
    }

    /// `100::/64` (RFC 6666 Discard-Only)
    pub fn isDiscardOnly(self: Ipv6) bool {
        return self.bytes[0] == 0x01 and self.bytes[1] == 0x00 and
            std.mem.eql(u8, self.bytes[2..8], &.{ 0, 0, 0, 0, 0, 0 });
    }

    /// True iff globally reachable per IANA IPv6 Special-Purpose Registry (RFC 6890).
    pub fn isGloballyReachable(self: Ipv6) bool {
        if (self.toIpv4Mapped()) |v4| return v4.isGloballyReachable();
        return !self.isUnspecified() and
            !self.isLoopback() and
            !self.isPrivate() and
            !self.isLinkLocal() and
            !self.isMulticast() and
            !self.isDocumentation() and
            !self.isDiscardOnly();
    }
};

/// Tagged union over IPv4 and IPv6 addresses.
pub const IpAddr = union(enum) {
    v4: Ipv4,
    v6: Ipv6,

    pub fn parse(text: []const u8) ParseError!IpAddr {
        if (Ipv4.parse(text)) |v4| {
            return .{ .v4 = v4 };
        } else |_| {}
        if (Ipv6.parse(text)) |v6| {
            return .{ .v6 = v6 };
        } else |_| {}
        return error.InvalidIp;
    }

    pub fn formatBuf(self: IpAddr, buf: []u8) ![]u8 {
        return switch (self) {
            .v4 => |v4| v4.formatBuf(buf),
            .v6 => |v6| v6.formatBuf(buf),
        };
    }

    pub fn eql(a: IpAddr, b: IpAddr) bool {
        return switch (a) {
            .v4 => |av4| switch (b) {
                .v4 => |bv4| av4.eql(bv4),
                .v6 => false,
            },
            .v6 => |av6| switch (b) {
                .v4 => false,
                .v6 => |bv6| av6.eql(bv6),
            },
        };
    }

    pub fn order(a: IpAddr, b: IpAddr) std.math.Order {
        return switch (a) {
            .v4 => |av4| switch (b) {
                .v4 => |bv4| av4.order(bv4),
                .v6 => .lt,
            },
            .v6 => |av6| switch (b) {
                .v4 => .gt,
                .v6 => |bv6| av6.order(bv6),
            },
        };
    }

    pub fn next(self: IpAddr) ?IpAddr {
        return switch (self) {
            .v4 => |v4| if (v4.next()) |n| .{ .v4 = n } else null,
            .v6 => |v6| if (v6.next()) |n| .{ .v6 = n } else null,
        };
    }

    pub fn prev(self: IpAddr) ?IpAddr {
        return switch (self) {
            .v4 => |v4| if (v4.prev()) |p| .{ .v4 = p } else null,
            .v6 => |v6| if (v6.prev()) |p| .{ .v6 = p } else null,
        };
    }

    pub fn isLoopback(self: IpAddr) bool {
        return switch (self) {
            .v4 => |v4| v4.isLoopback(),
            .v6 => |v6| if (v6.toIpv4Mapped()) |v4| v4.isLoopback() else v6.isLoopback(),
        };
    }

    pub fn isPrivate(self: IpAddr) bool {
        return switch (self) {
            .v4 => |v4| v4.isPrivate(),
            .v6 => |v6| v6.isPrivate(),
        };
    }

    pub fn isLinkLocal(self: IpAddr) bool {
        return switch (self) {
            .v4 => |v4| v4.isLinkLocal(),
            .v6 => |v6| v6.isLinkLocal(),
        };
    }

    pub fn isCgnat(self: IpAddr) bool {
        return switch (self) {
            .v4 => |v4| v4.isCgnat(),
            .v6 => |v6| if (v6.toIpv4Mapped()) |v4| v4.isCgnat() else false,
        };
    }

    pub fn isMulticast(self: IpAddr) bool {
        return switch (self) {
            .v4 => |v4| v4.isMulticast(),
            .v6 => |v6| if (v6.toIpv4Mapped()) |v4| v4.isMulticast() else v6.isMulticast(),
        };
    }

    pub fn isDocumentation(self: IpAddr) bool {
        return switch (self) {
            .v4 => |v4| v4.isDocumentation(),
            .v6 => |v6| if (v6.toIpv4Mapped()) |v4| v4.isDocumentation() else v6.isDocumentation(),
        };
    }

    pub fn isBroadcast(self: IpAddr) bool {
        return switch (self) {
            .v4 => |v4| v4.isBroadcast(),
            .v6 => |v6| if (v6.toIpv4Mapped()) |v4| v4.isBroadcast() else false,
        };
    }

    pub fn isUnspecified(self: IpAddr) bool {
        return switch (self) {
            .v4 => |v4| v4.isUnspecified(),
            .v6 => |v6| if (v6.toIpv4Mapped()) |v4| v4.isUnspecified() else v6.isUnspecified(),
        };
    }

    pub fn isGloballyReachable(self: IpAddr) bool {
        return switch (self) {
            .v4 => |v4| v4.isGloballyReachable(),
            .v6 => |v6| v6.isGloballyReachable(),
        };
    }
};

test "Ipv4 strict parsing, formatting, arithmetic, and RFC 6890 classification" {
    const ip = try Ipv4.parse("93.184.216.34");
    var buf: [32]u8 = undefined;
    try std.testing.expectEqualStrings("93.184.216.34", try ip.formatBuf(&buf));
    try std.testing.expect(ip.isGloballyReachable());
    try std.testing.expect(!ip.isPrivate());

    // Strict rejections (leading zeros, out of range, bad format)
    try std.testing.expectError(error.InvalidIp, Ipv4.parse("01.2.3.4"));
    try std.testing.expectError(error.InvalidIp, Ipv4.parse("256.0.0.1"));
    try std.testing.expectError(error.InvalidIp, Ipv4.parse("1.2.3"));

    // Arithmetic
    try std.testing.expect(Ipv4.BROADCAST.next() == null);
    try std.testing.expect(Ipv4.UNSPECIFIED.prev() == null);
    try std.testing.expectEqualStrings("93.184.216.35", try ip.next().?.formatBuf(&buf));
    try std.testing.expectEqualStrings("93.184.216.33", try ip.prev().?.formatBuf(&buf));

    // Special ranges
    try std.testing.expect((try Ipv4.parse("127.0.0.1")).isLoopback());
    try std.testing.expect((try Ipv4.parse("10.0.0.1")).isPrivate());
    try std.testing.expect((try Ipv4.parse("172.16.0.1")).isPrivate());
    try std.testing.expect((try Ipv4.parse("192.168.1.1")).isPrivate());
    try std.testing.expect((try Ipv4.parse("169.254.169.254")).isLinkLocal());
    try std.testing.expect((try Ipv4.parse("100.64.0.1")).isCgnat());
    try std.testing.expect((try Ipv4.parse("224.0.0.1")).isMulticast());
    try std.testing.expect((try Ipv4.parse("198.51.100.1")).isDocumentation());
    try std.testing.expect(!(try Ipv4.parse("169.254.169.254")).isGloballyReachable());
    try std.testing.expect(!(try Ipv4.parse("100.64.0.1")).isGloballyReachable());
}

test "Ipv6 RFC 4291 parsing, RFC 5952 canonical formatting, and classification" {
    var buf: [64]u8 = undefined;

    // Canonical RFC 5952 compression (longest run >= 2, lowercase, no leading zeros)
    const a = try Ipv6.parse("2001:0DB8:0000:0000:0001:0000:0000:0001");
    try std.testing.expectEqualStrings("2001:db8::1:0:0:1", try a.formatBuf(&buf));
    try std.testing.expect(a.isDocumentation());
    try std.testing.expect(!a.isGloballyReachable());

    // Single zero group MUST NOT be compressed (RFC 5952 §4.2.2)
    const single_zero = try Ipv6.parse("2001:db8:0:1:1:1:1:1");
    try std.testing.expectEqualStrings("2001:db8:0:1:1:1:1:1", try single_zero.formatBuf(&buf));

    // Loopback, unspecified, ULA, link-local, IPv4-mapped
    try std.testing.expectEqualStrings("::1", try (try Ipv6.parse("0:0:0:0:0:0:0:1")).formatBuf(&buf));
    try std.testing.expectEqualStrings("::", try (try Ipv6.parse("::")).formatBuf(&buf));
    try std.testing.expect((try Ipv6.parse("fc00::1")).isPrivate());
    try std.testing.expect((try Ipv6.parse("fe80::1")).isLinkLocal());

    const mapped = try Ipv6.parse("::FFFF:127.0.0.1");
    try std.testing.expectEqualStrings("::ffff:127.0.0.1", try mapped.formatBuf(&buf));
    try std.testing.expect(!mapped.isGloballyReachable());
    try std.testing.expect((try IpAddr.parse("::ffff:127.0.0.1")).isLoopback());

    // Invalid IPv6
    try std.testing.expectError(error.InvalidIp, Ipv6.parse("2001::db8::1"));
    try std.testing.expectError(error.InvalidIp, Ipv6.parse("1:2:3:4:5:6:7:8::"));
}
