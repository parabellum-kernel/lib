const std = @import("std");
const ip_mod = @import("parabellum_ip");
const cidr_mod = @import("parabellum_cidr");

pub const IpAddr = ip_mod.IpAddr;
pub const Cidr = cidr_mod.Cidr;

pub const NetworkEffect = enum(u8) {
    allow = 1,
    deny = 2,
};

pub const PortRange = struct {
    min: u16,
    max: u16,

    pub fn exact(port: u16) PortRange {
        return .{ .min = port, .max = port };
    }

    pub fn contains(self: PortRange, port: u16) bool {
        return port >= self.min and port <= self.max;
    }
};

pub const NetworkTarget = struct {
    scheme: []const u8 = "",
    host: []const u8 = "",
    resolved_ip: ?IpAddr = null,
    port: u16 = 0,
    method: []const u8 = "",
};

pub const NetworkRule = struct {
    effect: NetworkEffect = .allow,
    scheme: ?[]const u8 = null,
    host_glob: ?[]const u8 = null,
    cidr: ?Cidr = null,
    port_range: ?PortRange = null,
    methods: []const []const u8 = &.{},
};

pub const NetworkCombiningMode = enum(u8) {
    deny_overrides = 0,
    first_match = 1,
};

pub const NetworkEvalOptions = struct {
    combining_mode: NetworkCombiningMode = .deny_overrides,
    /// SSRF guard: rejects non-globally-reachable resolved IPs (loopback, RFC 1918, ULA,
    /// link-local / cloud metadata 169.254.0.0/16, unspecified, CGNAT, IPv4-mapped private).
    block_non_global_ips: bool = true,
};

pub const NetworkDecision = enum {
    allowed,
    denied_private_ip,
    denied_by_rule,
    denied_implicit,
};

/// Matches exact hostname or `*.domain` wildcard (ASCII case-insensitive).
pub fn matchHostGlob(glob: []const u8, host: []const u8) bool {
    if (std.mem.startsWith(u8, glob, "*.")) {
        const suffix = glob[1..]; // ".domain"
        if (host.len <= suffix.len) return false;
        return std.ascii.eqlIgnoreCase(host[host.len - suffix.len ..], suffix);
    }
    return std.ascii.eqlIgnoreCase(glob, host);
}

fn matchMethod(methods: []const []const u8, method: []const u8) bool {
    if (methods.len == 0) return true;
    for (methods) |m| {
        if (std.ascii.eqlIgnoreCase(m, method)) return true;
    }
    return false;
}

pub fn ruleMatches(rule: NetworkRule, target: NetworkTarget) bool {
    if (rule.scheme) |sch| {
        if (!std.ascii.eqlIgnoreCase(sch, target.scheme)) return false;
    }
    if (rule.host_glob) |glob| {
        if (!matchHostGlob(glob, target.host)) return false;
    }
    if (rule.cidr) |c| {
        const ip = target.resolved_ip orelse return false;
        if (!c.contains(ip)) return false;
    }
    if (rule.port_range) |pr| {
        if (!pr.contains(target.port)) return false;
    }
    if (!matchMethod(rule.methods, target.method)) return false;
    return true;
}

/// Zero-allocation, fail-closed network ACL evaluator (ACL-NET-04).
pub fn evaluateNetworkAcl(
    rules: []const NetworkRule,
    target: NetworkTarget,
    options: NetworkEvalOptions,
) NetworkDecision {
    if (options.block_non_global_ips) {
        if (target.resolved_ip) |ip| {
            if (!ip.isGloballyReachable()) {
                return .denied_private_ip;
            }
        }
    }

    switch (options.combining_mode) {
        .deny_overrides => {
            var matched_allow = false;
            for (rules) |rule| {
                if (!ruleMatches(rule, target)) continue;
                if (rule.effect == .deny) return .denied_by_rule;
                matched_allow = true;
            }
            return if (matched_allow) .allowed else .denied_implicit;
        },
        .first_match => {
            for (rules) |rule| {
                if (!ruleMatches(rule, target)) continue;
                return if (rule.effect == .allow) .allowed else .denied_by_rule;
            }
            return .denied_implicit;
        },
    }
}

test "network ACL evaluates CIDR, host globs, port ranges, methods, deny_overrides, and SSRF guard" {
    const rules = [_]NetworkRule{
        .{
            .effect = .allow,
            .scheme = "https",
            .host_glob = "*.example.com",
            .port_range = PortRange.exact(443),
            .methods = &.{"GET"},
        },
        .{
            .effect = .deny,
            .cidr = try Cidr.parse("93.184.216.0/24"),
            .host_glob = "blocked.example.com",
        },
    };

    const public_ip = try IpAddr.parse("93.184.216.34");
    const metadata_ip = try IpAddr.parse("169.254.169.254");

    try std.testing.expectEqual(
        NetworkDecision.allowed,
        evaluateNetworkAcl(&rules, .{ .scheme = "https", .host = "api.example.com", .resolved_ip = public_ip, .port = 443, .method = "GET" }, .{}),
    );
    try std.testing.expectEqual(
        NetworkDecision.denied_by_rule,
        evaluateNetworkAcl(&rules, .{ .scheme = "https", .host = "blocked.example.com", .resolved_ip = public_ip, .port = 443, .method = "GET" }, .{}),
    );
    try std.testing.expectEqual(
        NetworkDecision.denied_private_ip,
        evaluateNetworkAcl(&rules, .{ .scheme = "https", .host = "api.example.com", .resolved_ip = metadata_ip, .port = 443, .method = "GET" }, .{}),
    );
    try std.testing.expectEqual(
        NetworkDecision.denied_implicit,
        evaluateNetworkAcl(&rules, .{ .scheme = "https", .host = "api.example.com", .resolved_ip = public_ip, .port = 443, .method = "POST" }, .{}),
    );
}
