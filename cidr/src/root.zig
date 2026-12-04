const std = @import("std");
const ip_mod = @import("parabellum_ip");

pub const Ipv4 = ip_mod.Ipv4;
pub const Ipv6 = ip_mod.Ipv6;
pub const IpAddr = ip_mod.IpAddr;

pub const CidrError = error{
    InvalidCidr,
    InvalidPrefixLength,
};

fn v4Mask(prefix_len: u6) u32 {
    if (prefix_len == 0) return 0;
    if (prefix_len >= 32) return 0xFFFF_FFFF;
    return ~(@as(u32, 0xFFFF_FFFF) >> @intCast(prefix_len));
}

fn v6Mask(prefix_len: u8) u128 {
    if (prefix_len == 0) return 0;
    if (prefix_len >= 128) return std.math.maxInt(u128);
    const shift: u7 = @intCast(prefix_len);
    return ~(@as(u128, std.math.maxInt(u128)) >> shift);
}

pub const Ipv4Cidr = struct {
    addr: Ipv4,
    prefix_len: u6,

    /// Initializes a canonicalized IPv4 CIDR (host bits cleared).
    pub fn init(addr: Ipv4, prefix_len: u8) CidrError!Ipv4Cidr {
        if (prefix_len > 32) return error.InvalidPrefixLength;
        const p: u6 = @intCast(prefix_len);
        return .{
            .addr = Ipv4.fromU32(addr.toU32() & v4Mask(p)),
            .prefix_len = p,
        };
    }

    pub fn parse(text: []const u8) CidrError!Ipv4Cidr {
        const slash = std.mem.indexOfScalar(u8, text, '/') orelse return error.InvalidCidr;
        const ip = Ipv4.parse(text[0..slash]) catch return error.InvalidCidr;
        const p_str = text[slash + 1 ..];
        if (p_str.len == 0 or (p_str.len > 1 and p_str[0] == '0')) return error.InvalidPrefixLength;
        const p = std.fmt.parseInt(u8, p_str, 10) catch return error.InvalidPrefixLength;
        return init(ip, p);
    }

    pub fn formatBuf(self: Ipv4Cidr, buf: []u8) ![]u8 {
        var ip_buf: [16]u8 = undefined;
        const ip_s = try self.addr.formatBuf(&ip_buf);
        return std.fmt.bufPrint(buf, "{s}/{d}", .{ ip_s, self.prefix_len });
    }

    pub fn eql(a: Ipv4Cidr, b: Ipv4Cidr) bool {
        return a.prefix_len == b.prefix_len and a.networkAddress().eql(b.networkAddress());
    }

    pub fn netmask(self: Ipv4Cidr) Ipv4 {
        return Ipv4.fromU32(v4Mask(self.prefix_len));
    }

    pub fn hostmask(self: Ipv4Cidr) Ipv4 {
        return Ipv4.fromU32(~v4Mask(self.prefix_len));
    }

    pub fn networkAddress(self: Ipv4Cidr) Ipv4 {
        return Ipv4.fromU32(self.addr.toU32() & v4Mask(self.prefix_len));
    }

    pub fn broadcastAddress(self: Ipv4Cidr) Ipv4 {
        return Ipv4.fromU32(self.networkAddress().toU32() | ~v4Mask(self.prefix_len));
    }

    pub fn firstHost(self: Ipv4Cidr) Ipv4 {
        if (self.prefix_len >= 31) return self.networkAddress();
        return Ipv4.fromU32(self.networkAddress().toU32() + 1);
    }

    pub fn lastHost(self: Ipv4Cidr) Ipv4 {
        if (self.prefix_len >= 31) return self.broadcastAddress();
        return Ipv4.fromU32(self.broadcastAddress().toU32() - 1);
    }

    pub fn hostCount(self: Ipv4Cidr) u64 {
        const shift: u6 = @intCast(32 - @as(u8, self.prefix_len));
        return @as(u64, 1) << shift;
    }

    pub fn contains(self: Ipv4Cidr, ip: Ipv4) bool {
        const m = v4Mask(self.prefix_len);
        return (ip.toU32() & m) == (self.addr.toU32() & m);
    }

    pub fn containsCidr(self: Ipv4Cidr, other: Ipv4Cidr) bool {
        return self.prefix_len <= other.prefix_len and self.contains(other.networkAddress());
    }

    pub fn overlaps(self: Ipv4Cidr, other: Ipv4Cidr) bool {
        return self.containsCidr(other) or other.containsCidr(self);
    }

    /// Splits a CIDR into two equal `/prefix_len + 1` subnets. Returns `null` for `/32`.
    pub fn split(self: Ipv4Cidr) ?[2]Ipv4Cidr {
        if (self.prefix_len >= 32) return null;
        const next_p: u6 = self.prefix_len + 1;
        const bit: u32 = @as(u32, 1) << @intCast(32 - @as(u8, next_p));
        const base = self.networkAddress().toU32();
        return .{
            .{ .addr = Ipv4.fromU32(base), .prefix_len = next_p },
            .{ .addr = Ipv4.fromU32(base | bit), .prefix_len = next_p },
        };
    }

    /// Merges two adjacent sibling CIDRs of equal prefix length into a single `/prefix_len - 1` supernet.
    pub fn merge(a: Ipv4Cidr, b: Ipv4Cidr) ?Ipv4Cidr {
        if (a.prefix_len != b.prefix_len or a.prefix_len == 0) return null;
        const parent_p: u6 = a.prefix_len - 1;
        const parent_mask = v4Mask(parent_p);
        const a_net = a.networkAddress().toU32();
        const b_net = b.networkAddress().toU32();
        if (a_net == b_net) return null;
        if ((a_net & parent_mask) != (b_net & parent_mask)) return null;
        return .{
            .addr = Ipv4.fromU32(a_net & parent_mask),
            .prefix_len = parent_p,
        };
    }
};

/// Aggregates a slice of IPv4 CIDRs by sorting, dropping covered subnets, and merging adjacent siblings.
pub fn aggregateV4(allocator: std.mem.Allocator, input: []const Ipv4Cidr) ![]Ipv4Cidr {
    if (input.len == 0) return try allocator.alloc(Ipv4Cidr, 0);

    const sorted = try allocator.dupe(Ipv4Cidr, input);
    defer allocator.free(sorted);
    for (sorted) |*c| c.addr = c.networkAddress();

    std.mem.sort(Ipv4Cidr, sorted, {}, struct {
        fn lessThan(_: void, a: Ipv4Cidr, b: Ipv4Cidr) bool {
            const ord = a.addr.order(b.addr);
            if (ord != .eq) return ord == .lt;
            return a.prefix_len < b.prefix_len;
        }
    }.lessThan);

    var stack = std.ArrayListUnmanaged(Ipv4Cidr).empty;
    errdefer stack.deinit(allocator);

    for (sorted) |item| {
        if (stack.items.len > 0 and stack.items[stack.items.len - 1].containsCidr(item)) {
            continue;
        }
        try stack.append(allocator, item);
        while (stack.items.len >= 2) {
            const top = stack.items[stack.items.len - 1];
            const prev = stack.items[stack.items.len - 2];
            if (Ipv4Cidr.merge(prev, top)) |merged| {
                stack.items.len -= 2;
                try stack.append(allocator, merged);
            } else {
                break;
            }
        }
    }

    return stack.toOwnedSlice(allocator);
}

pub const Ipv6Cidr = struct {
    addr: Ipv6,
    prefix_len: u8,

    pub fn init(addr: Ipv6, prefix_len: u8) CidrError!Ipv6Cidr {
        if (prefix_len > 128) return error.InvalidPrefixLength;
        return .{
            .addr = Ipv6.fromU128(addr.toU128() & v6Mask(prefix_len)),
            .prefix_len = prefix_len,
        };
    }

    pub fn parse(text: []const u8) CidrError!Ipv6Cidr {
        const slash = std.mem.indexOfScalar(u8, text, '/') orelse return error.InvalidCidr;
        const ip = Ipv6.parse(text[0..slash]) catch return error.InvalidCidr;
        const p_str = text[slash + 1 ..];
        if (p_str.len == 0 or (p_str.len > 1 and p_str[0] == '0')) return error.InvalidPrefixLength;
        const p = std.fmt.parseInt(u8, p_str, 10) catch return error.InvalidPrefixLength;
        return init(ip, p);
    }

    pub fn formatBuf(self: Ipv6Cidr, buf: []u8) ![]u8 {
        var ip_buf: [64]u8 = undefined;
        const ip_s = try self.addr.formatBuf(&ip_buf);
        return std.fmt.bufPrint(buf, "{s}/{d}", .{ ip_s, self.prefix_len });
    }

    pub fn eql(a: Ipv6Cidr, b: Ipv6Cidr) bool {
        return a.prefix_len == b.prefix_len and a.networkAddress().eql(b.networkAddress());
    }

    pub fn netmask(self: Ipv6Cidr) Ipv6 {
        return Ipv6.fromU128(v6Mask(self.prefix_len));
    }

    pub fn hostmask(self: Ipv6Cidr) Ipv6 {
        return Ipv6.fromU128(~v6Mask(self.prefix_len));
    }

    pub fn networkAddress(self: Ipv6Cidr) Ipv6 {
        return Ipv6.fromU128(self.addr.toU128() & v6Mask(self.prefix_len));
    }

    pub fn broadcastAddress(self: Ipv6Cidr) Ipv6 {
        return Ipv6.fromU128(self.networkAddress().toU128() | ~v6Mask(self.prefix_len));
    }

    pub fn contains(self: Ipv6Cidr, ip: Ipv6) bool {
        const m = v6Mask(self.prefix_len);
        return (ip.toU128() & m) == (self.addr.toU128() & m);
    }

    pub fn containsCidr(self: Ipv6Cidr, other: Ipv6Cidr) bool {
        return self.prefix_len <= other.prefix_len and self.contains(other.networkAddress());
    }

    pub fn overlaps(self: Ipv6Cidr, other: Ipv6Cidr) bool {
        return self.containsCidr(other) or other.containsCidr(self);
    }

    pub fn split(self: Ipv6Cidr) ?[2]Ipv6Cidr {
        if (self.prefix_len >= 128) return null;
        const next_p: u8 = self.prefix_len + 1;
        const bit: u128 = @as(u128, 1) << @intCast(128 - next_p);
        const base = self.networkAddress().toU128();
        return .{
            .{ .addr = Ipv6.fromU128(base), .prefix_len = next_p },
            .{ .addr = Ipv6.fromU128(base | bit), .prefix_len = next_p },
        };
    }

    pub fn merge(a: Ipv6Cidr, b: Ipv6Cidr) ?Ipv6Cidr {
        if (a.prefix_len != b.prefix_len or a.prefix_len == 0) return null;
        const parent_p: u8 = a.prefix_len - 1;
        const parent_mask = v6Mask(parent_p);
        const a_net = a.networkAddress().toU128();
        const b_net = b.networkAddress().toU128();
        if (a_net == b_net) return null;
        if ((a_net & parent_mask) != (b_net & parent_mask)) return null;
        return .{
            .addr = Ipv6.fromU128(a_net & parent_mask),
            .prefix_len = parent_p,
        };
    }
};

pub const Cidr = union(enum) {
    v4: Ipv4Cidr,
    v6: Ipv6Cidr,

    pub fn parse(text: []const u8) CidrError!Cidr {
        if (Ipv4Cidr.parse(text)) |c4| {
            return .{ .v4 = c4 };
        } else |_| {}
        if (Ipv6Cidr.parse(text)) |c6| {
            return .{ .v6 = c6 };
        } else |_| {}
        return error.InvalidCidr;
    }

    pub fn formatBuf(self: Cidr, buf: []u8) ![]u8 {
        return switch (self) {
            .v4 => |c4| c4.formatBuf(buf),
            .v6 => |c6| c6.formatBuf(buf),
        };
    }

    pub fn contains(self: Cidr, ip: IpAddr) bool {
        return switch (self) {
            .v4 => |c4| switch (ip) {
                .v4 => |v4| c4.contains(v4),
                .v6 => |v6| if (v6.toIpv4Mapped()) |v4| c4.contains(v4) else false,
            },
            .v6 => |c6| switch (ip) {
                .v4 => false,
                .v6 => |v6| c6.contains(v6),
            },
        };
    }

    pub fn overlaps(self: Cidr, other: Cidr) bool {
        return switch (self) {
            .v4 => |a| switch (other) {
                .v4 => |b| a.overlaps(b),
                .v6 => false,
            },
            .v6 => |a| switch (other) {
                .v4 => false,
                .v6 => |b| a.overlaps(b),
            },
        };
    }
};

/// Binary prefix trie for O(prefix_bits) Longest Prefix Match (LPM) across IPv4 and IPv6.
pub fn PrefixTree(comptime Value: type) type {
    return struct {
        const Self = @This();
        const Node = struct {
            children: [2]?usize = .{ null, null },
            value: ?Value = null,
        };

        allocator: std.mem.Allocator,
        v4_nodes: std.ArrayListUnmanaged(Node) = .empty,
        v6_nodes: std.ArrayListUnmanaged(Node) = .empty,

        pub fn init(allocator: std.mem.Allocator) !Self {
            var self = Self{ .allocator = allocator };
            errdefer self.deinit();
            try self.v4_nodes.append(allocator, .{});
            try self.v6_nodes.append(allocator, .{});
            return self;
        }

        pub fn deinit(self: *Self) void {
            self.v4_nodes.deinit(self.allocator);
            self.v6_nodes.deinit(self.allocator);
        }

        pub fn insertV4(self: *Self, cidr: Ipv4Cidr, val: Value) !void {
            var cur: usize = 0;
            const bits = cidr.networkAddress().toU32();
            for (0..cidr.prefix_len) |i| {
                const shift: u5 = @intCast(31 - i);
                const b: usize = @intCast((bits >> shift) & 1);
                if (self.v4_nodes.items[cur].children[b]) |next_idx| {
                    cur = next_idx;
                } else {
                    const next_idx = self.v4_nodes.items.len;
                    try self.v4_nodes.append(self.allocator, .{});
                    self.v4_nodes.items[cur].children[b] = next_idx;
                    cur = next_idx;
                }
            }
            self.v4_nodes.items[cur].value = val;
        }

        pub fn insertV6(self: *Self, cidr: Ipv6Cidr, val: Value) !void {
            var cur: usize = 0;
            const bits = cidr.networkAddress().toU128();
            for (0..cidr.prefix_len) |i| {
                const shift: u7 = @intCast(127 - i);
                const b: usize = @intCast((bits >> shift) & 1);
                if (self.v6_nodes.items[cur].children[b]) |next_idx| {
                    cur = next_idx;
                } else {
                    const next_idx = self.v6_nodes.items.len;
                    try self.v6_nodes.append(self.allocator, .{});
                    self.v6_nodes.items[cur].children[b] = next_idx;
                    cur = next_idx;
                }
            }
            self.v6_nodes.items[cur].value = val;
        }

        pub fn insert(self: *Self, cidr: Cidr, val: Value) !void {
            return switch (cidr) {
                .v4 => |c4| self.insertV4(c4, val),
                .v6 => |c6| self.insertV6(c6, val),
            };
        }

        /// Zero-allocation Longest Prefix Match lookup for IPv4.
        pub fn lookupV4(self: *const Self, ip: Ipv4) ?Value {
            var cur: usize = 0;
            var best: ?Value = self.v4_nodes.items[0].value;
            const bits = ip.toU32();
            for (0..32) |i| {
                const shift: u5 = @intCast(31 - i);
                const b: usize = @intCast((bits >> shift) & 1);
                cur = self.v4_nodes.items[cur].children[b] orelse break;
                if (self.v4_nodes.items[cur].value) |v| best = v;
            }
            return best;
        }

        /// Zero-allocation Longest Prefix Match lookup for IPv6.
        pub fn lookupV6(self: *const Self, ip: Ipv6) ?Value {
            var cur: usize = 0;
            var best: ?Value = self.v6_nodes.items[0].value;
            const bits = ip.toU128();
            for (0..128) |i| {
                const shift: u7 = @intCast(127 - i);
                const b: usize = @intCast((bits >> shift) & 1);
                cur = self.v6_nodes.items[cur].children[b] orelse break;
                if (self.v6_nodes.items[cur].value) |v| best = v;
            }
            return best;
        }

        pub fn lookup(self: *const Self, ip: IpAddr) ?Value {
            return switch (ip) {
                .v4 => |v4| self.lookupV4(v4),
                .v6 => |v6| self.lookupV6(v6),
            };
        }
    };
}

test "Ipv4Cidr parsing, netmask, host bounds, split, merge, and aggregateV4" {
    const alloc = std.testing.allocator;
    const net = try Ipv4Cidr.parse("192.168.1.42/24");
    var buf: [32]u8 = undefined;
    try std.testing.expectEqualStrings("192.168.1.0/24", try net.formatBuf(&buf));
    try std.testing.expectEqualStrings("255.255.255.0", try net.netmask().formatBuf(&buf));
    try std.testing.expectEqualStrings("0.0.0.255", try net.hostmask().formatBuf(&buf));
    try std.testing.expectEqualStrings("192.168.1.1", try net.firstHost().formatBuf(&buf));
    try std.testing.expectEqualStrings("192.168.1.254", try net.lastHost().formatBuf(&buf));
    try std.testing.expectEqualStrings("192.168.1.255", try net.broadcastAddress().formatBuf(&buf));
    try std.testing.expectEqual(@as(u64, 256), net.hostCount());

    try std.testing.expect(net.contains(try Ipv4.parse("192.168.1.200")));
    try std.testing.expect(!net.contains(try Ipv4.parse("192.168.2.1")));

    const halves = net.split().?;
    try std.testing.expectEqualStrings("192.168.1.0/25", try halves[0].formatBuf(&buf));
    try std.testing.expectEqualStrings("192.168.1.128/25", try halves[1].formatBuf(&buf));
    try std.testing.expect(net.eql(Ipv4Cidr.merge(halves[0], halves[1]).?));

    const agg = try aggregateV4(alloc, &.{
        try Ipv4Cidr.parse("10.0.1.0/24"),
        try Ipv4Cidr.parse("10.0.0.0/24"),
        try Ipv4Cidr.parse("10.0.0.128/25"), // covered
    });
    defer alloc.free(agg);
    try std.testing.expectEqual(@as(usize, 1), agg.len);
    try std.testing.expectEqualStrings("10.0.0.0/23", try agg[0].formatBuf(&buf));
}

test "PrefixTree Longest Prefix Match across IPv4 and IPv6" {
    const alloc = std.testing.allocator;
    var tree = try PrefixTree(u32).init(alloc);
    defer tree.deinit();

    try tree.insert(try Cidr.parse("0.0.0.0/0"), 1);
    try tree.insert(try Cidr.parse("10.0.0.0/8"), 2);
    try tree.insert(try Cidr.parse("10.20.0.0/16"), 3);
    try tree.insert(try Cidr.parse("2001:db8::/32"), 10);
    try tree.insert(try Cidr.parse("2001:db8:1::/48"), 20);

    try std.testing.expectEqual(@as(?u32, 3), tree.lookup(try IpAddr.parse("10.20.30.40")));
    try std.testing.expectEqual(@as(?u32, 2), tree.lookup(try IpAddr.parse("10.99.1.1")));
    try std.testing.expectEqual(@as(?u32, 1), tree.lookup(try IpAddr.parse("93.184.216.34")));
    try std.testing.expectEqual(@as(?u32, 20), tree.lookup(try IpAddr.parse("2001:db8:1::5")));
    try std.testing.expectEqual(@as(?u32, 10), tree.lookup(try IpAddr.parse("2001:db8:2::5")));
    try std.testing.expectEqual(@as(?u32, null), tree.lookup(try IpAddr.parse("2606:4700::1")));
}
