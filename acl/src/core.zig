const std = @import("std");

pub const PermissionMask = u64;

pub const SubjectContext = struct {
    principal_id: []const u8,
    group_ids: []const []const u8 = &.{},
    is_authenticated: bool = true,
    custom_tags: []const []const u8 = &.{},
};

pub const ResourceMeta = struct {
    owner_id: ?[]const u8 = null,
    owner_group_id: ?[]const u8 = null,
};

pub const PermissionDef = struct {
    bit: u6,
    name: []const u8,
    implies: PermissionMask = 0,
};

pub const PermissionSchema = struct {
    name: []const u8,
    defs: []const PermissionDef,

    pub fn bitByName(self: PermissionSchema, perm_name: []const u8) ?PermissionMask {
        for (self.defs) |d| {
            if (std.mem.eql(u8, d.name, perm_name)) {
                return @as(PermissionMask, 1) << d.bit;
            }
        }
        return null;
    }

    /// Expands composite permission implications in a single fixed-point pass (allocation-free).
    pub fn expandImplications(self: PermissionSchema, mask: PermissionMask) PermissionMask {
        var cur = mask;
        var changed = true;
        var rounds: usize = 0;
        while (changed and rounds < 64) : (rounds += 1) {
            changed = false;
            for (self.defs) |d| {
                const bit_mask = @as(PermissionMask, 1) << d.bit;
                if ((cur & bit_mask) != 0 and (cur & d.implies) != d.implies) {
                    cur |= d.implies;
                    changed = true;
                }
            }
        }
        return cur;
    }
};

pub const GenericCrudSchema = PermissionSchema{
    .name = "generic_crud",
    .defs = &.{
        .{ .bit = 0, .name = "read" },
        .{ .bit = 1, .name = "write" },
        .{ .bit = 2, .name = "create" },
        .{ .bit = 3, .name = "delete" },
        .{ .bit = 4, .name = "write_acl" },
        .{ .bit = 5, .name = "admin", .implies = 0b1_1111 },
    },
};

pub const ContainerTreeSchema = PermissionSchema{
    .name = "container_tree",
    .defs = &.{
        .{ .bit = 0, .name = "read" },
        .{ .bit = 1, .name = "write" },
        .{ .bit = 2, .name = "list" },
        .{ .bit = 3, .name = "delete" },
        .{ .bit = 4, .name = "share" },
        .{ .bit = 5, .name = "write_acl" },
        .{ .bit = 6, .name = "admin", .implies = 0b11_1111 },
    },
};

pub const NetworkTrafficSchema = PermissionSchema{
    .name = "network_traffic",
    .defs = &.{
        .{ .bit = 0, .name = "connect" },
        .{ .bit = 1, .name = "bind" },
        .{ .bit = 2, .name = "http_get" },
        .{ .bit = 3, .name = "http_post" },
        .{ .bit = 4, .name = "http_put" },
        .{ .bit = 5, .name = "http_delete" },
        .{ .bit = 6, .name = "dns_resolve" },
    },
};

pub const Effect = enum(u8) {
    allow = 1,
    deny = 2,
};

pub const AceSubject = union(enum) {
    principal: []const u8,
    group: []const u8,
    owner,
    owning_group,
    authenticated,
    everyone,
    tag: []const u8,

    pub fn matches(self: AceSubject, subject: SubjectContext, resource: ResourceMeta) bool {
        return switch (self) {
            .principal => |id| std.mem.eql(u8, subject.principal_id, id),
            .group => |gid| blk: {
                for (subject.group_ids) |g| {
                    if (std.mem.eql(u8, g, gid)) break :blk true;
                }
                break :blk false;
            },
            .owner => if (resource.owner_id) |oid| std.mem.eql(u8, subject.principal_id, oid) else false,
            .owning_group => if (resource.owner_group_id) |ogid| blk: {
                for (subject.group_ids) |g| {
                    if (std.mem.eql(u8, g, ogid)) break :blk true;
                }
                break :blk false;
            } else false,
            .authenticated => subject.is_authenticated,
            .everyone => true,
            .tag => |tid| blk: {
                for (subject.custom_tags) |t| {
                    if (std.mem.eql(u8, t, tid)) break :blk true;
                }
                break :blk false;
            },
        };
    }
};

pub const InheritanceFlags = packed struct(u8) {
    inherit_objects: bool = false,
    inherit_containers: bool = false,
    no_propagate: bool = false,
    inherit_only: bool = false,
    inherited: bool = false,
    _reserved: u3 = 0,
};

pub const Ace = struct {
    effect: Effect,
    subject: AceSubject,
    permissions: PermissionMask,
    flags: InheritanceFlags = .{},
    expires_at: ?i64 = null,

    pub fn isExpired(self: Ace, now_s: i64) bool {
        if (self.expires_at) |exp| {
            return now_s >= exp;
        }
        return false;
    }
};

pub const Acl = struct {
    entries: []const Ace,
    protected: bool = false,
    schema_version: u16 = 1,
};

pub const CombiningMode = enum(u8) {
    deny_overrides = 0,
    canonical_ordered = 1,
};

pub const EvalOptions = struct {
    combining_mode: CombiningMode = .deny_overrides,
    is_container: bool = false,
    schema: ?PermissionSchema = null,
};

pub const EffectivePermissions = struct {
    allowed_mask: PermissionMask = 0,
    denied_mask: PermissionMask = 0,
    effective_mask: PermissionMask = 0,

    pub fn isAllowed(self: EffectivePermissions, requested_mask: PermissionMask) bool {
        return (self.effective_mask & requested_mask) == requested_mask;
    }
};

pub const TraceEntry = struct {
    ace_index: usize,
    ancestor_depth: ?usize, // null = explicit on resource, 0 = immediate parent, ...
    effect: Effect,
    matched_mask: PermissionMask,
};

pub const AclEvalTrace = struct {
    allocator: std.mem.Allocator,
    records: std.ArrayListUnmanaged(TraceEntry) = .empty,

    pub fn init(allocator: std.mem.Allocator) AclEvalTrace {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *AclEvalTrace) void {
        self.records.deinit(self.allocator);
    }
};

fn expandMask(mask: PermissionMask, schema: ?PermissionSchema) PermissionMask {
    return if (schema) |s| s.expandImplications(mask) else mask;
}

/// Computes effective permissions (allocation-free when `trace == null`).
/// `ancestor_acls` is ordered nearest-parent first (`[parent, grandparent, ..., root]`).
pub fn computeEffectivePermissions(
    subject_ctx: SubjectContext,
    resource_meta: ResourceMeta,
    resource_acl: Acl,
    ancestor_acls: []const Acl,
    now_s: i64,
    options: EvalOptions,
    trace: ?*AclEvalTrace,
) EffectivePermissions {
    switch (options.combining_mode) {
        .deny_overrides => {
            var exp_allow: PermissionMask = 0;
            var exp_deny: PermissionMask = 0;
            var inh_allow: PermissionMask = 0;
            var inh_deny: PermissionMask = 0;

            for (resource_acl.entries, 0..) |ace, idx| {
                if (ace.flags.inherit_only) continue;
                if (ace.isExpired(now_s)) continue;
                if (!ace.subject.matches(subject_ctx, resource_meta)) continue;

                const mask = expandMask(ace.permissions, options.schema);
                if (ace.flags.inherited) {
                    if (ace.effect == .deny) inh_deny |= mask else inh_allow |= mask;
                } else {
                    if (ace.effect == .deny) exp_deny |= mask else exp_allow |= mask;
                }
                if (trace) |t| {
                    t.records.append(t.allocator, .{
                        .ace_index = idx,
                        .ancestor_depth = null,
                        .effect = ace.effect,
                        .matched_mask = mask,
                    }) catch {};
                }
            }

            if (!resource_acl.protected) {
                for (ancestor_acls, 0..) |anc, depth| {
                    for (anc.entries, 0..) |ace, idx| {
                        if (ace.isExpired(now_s)) continue;
                        if (depth > 0 and ace.flags.no_propagate) continue;
                        const applies = if (options.is_container)
                            ace.flags.inherit_containers
                        else
                            ace.flags.inherit_objects;
                        if (!applies) continue;
                        if (!ace.subject.matches(subject_ctx, resource_meta)) continue;

                        const mask = expandMask(ace.permissions, options.schema);
                        if (ace.effect == .deny) inh_deny |= mask else inh_allow |= mask;
                        if (trace) |t| {
                            t.records.append(t.allocator, .{
                                .ace_index = idx,
                                .ancestor_depth = depth,
                                .effect = ace.effect,
                                .matched_mask = mask,
                            }) catch {};
                        }
                    }
                    if (anc.protected) break;
                }
            }

            // Precedence: explicit deny > explicit allow > inherited deny > inherited allow > implicit deny.
            const explicit_decided = exp_deny | exp_allow;
            const inherited_effective_allow = inh_allow & ~inh_deny;
            const effective = (exp_allow & ~exp_deny) | (inherited_effective_allow & ~explicit_decided);
            const total_allow = exp_allow | inh_allow;
            const total_deny = exp_deny | (inh_deny & ~exp_allow);
            return .{
                .allowed_mask = total_allow,
                .denied_mask = total_deny,
                .effective_mask = effective,
            };
        },
        .canonical_ordered => {
            var decided: PermissionMask = 0;
            var allowed: PermissionMask = 0;
            var denied: PermissionMask = 0;

            for (resource_acl.entries, 0..) |ace, idx| {
                if (ace.flags.inherit_only) continue;
                if (ace.isExpired(now_s)) continue;
                if (!ace.subject.matches(subject_ctx, resource_meta)) continue;

                const mask = expandMask(ace.permissions, options.schema) & ~decided;
                if (mask == 0) continue;
                decided |= mask;
                if (ace.effect == .deny) denied |= mask else allowed |= mask;
                if (trace) |t| {
                    t.records.append(t.allocator, .{
                        .ace_index = idx,
                        .ancestor_depth = null,
                        .effect = ace.effect,
                        .matched_mask = mask,
                    }) catch {};
                }
            }

            if (!resource_acl.protected) {
                for (ancestor_acls, 0..) |anc, depth| {
                    for (anc.entries, 0..) |ace, idx| {
                        if (ace.isExpired(now_s)) continue;
                        if (depth > 0 and ace.flags.no_propagate) continue;
                        const applies = if (options.is_container)
                            ace.flags.inherit_containers
                        else
                            ace.flags.inherit_objects;
                        if (!applies) continue;
                        if (!ace.subject.matches(subject_ctx, resource_meta)) continue;

                        const mask = expandMask(ace.permissions, options.schema) & ~decided;
                        if (mask == 0) continue;
                        decided |= mask;
                        if (ace.effect == .deny) denied |= mask else allowed |= mask;
                        if (trace) |t| {
                            t.records.append(t.allocator, .{
                                .ace_index = idx,
                                .ancestor_depth = depth,
                                .effect = ace.effect,
                                .matched_mask = mask,
                            }) catch {};
                        }
                    }
                    if (anc.protected) break;
                }
            }

            return .{
                .allowed_mask = allowed,
                .denied_mask = denied,
                .effective_mask = allowed & ~denied,
            };
        },
    }
}

/// Evaluates whether `requested_mask` is fully allowed (allocation-free when `trace == null`).
pub fn evaluate(
    subject_ctx: SubjectContext,
    resource_meta: ResourceMeta,
    resource_acl: Acl,
    ancestor_acls: []const Acl,
    requested_mask: PermissionMask,
    now_s: i64,
    options: EvalOptions,
    trace: ?*AclEvalTrace,
) bool {
    const eff = computeEffectivePermissions(
        subject_ctx,
        resource_meta,
        resource_acl,
        ancestor_acls,
        now_s,
        options,
        trace,
    );
    return eff.isAllowed(requested_mask);
}

/// Materializes inherited ACEs for a newly created child resource (ACL-12).
pub fn deriveChildAcl(allocator: std.mem.Allocator, parent_acl: Acl, is_container: bool) ![]Ace {
    var out = std.ArrayListUnmanaged(Ace).empty;
    errdefer out.deinit(allocator);

    for (parent_acl.entries) |ace| {
        const applies = if (is_container) ace.flags.inherit_containers else ace.flags.inherit_objects;
        if (!applies) continue;

        var child = ace;
        child.flags.inherited = true;
        child.flags.inherit_only = false;
        if (ace.flags.no_propagate) {
            child.flags.inherit_objects = false;
            child.flags.inherit_containers = false;
            child.flags.no_propagate = false;
        }
        try out.append(allocator, child);
    }
    return out.toOwnedSlice(allocator);
}

/// Sorts ACEs in canonical order: explicit deny -> explicit allow -> inherited deny -> inherited allow (ACL-13).
pub fn canonicalize(entries: []Ace) void {
    const rank = struct {
        fn of(a: Ace) u8 {
            if (!a.flags.inherited and a.effect == .deny) return 0;
            if (!a.flags.inherited and a.effect == .allow) return 1;
            if (a.flags.inherited and a.effect == .deny) return 2;
            return 3;
        }
        fn lessThan(_: void, a: Ace, b: Ace) bool {
            return of(a) < of(b);
        }
    };
    std.mem.sort(Ace, entries, {}, rank.lessThan);
}

pub const MAX_ACE_COUNT: usize = 1024;

pub const ValidationError = error{
    TooManyAces,
    ZeroPermissionMask,
    EmptySubjectId,
};

pub fn validate(acl: Acl) ValidationError!void {
    if (acl.entries.len > MAX_ACE_COUNT) return error.TooManyAces;
    for (acl.entries) |ace| {
        if (ace.permissions == 0) return error.ZeroPermissionMask;
        switch (ace.subject) {
            .principal => |id| if (id.len == 0) return error.EmptySubjectId,
            .group => |id| if (id.len == 0) return error.EmptySubjectId,
            .tag => |id| if (id.len == 0) return error.EmptySubjectId,
            else => {},
        }
    }
}

/// Optional hexagonal resolver port for lazy ancestor traversal (ACL-15).
pub const AclStorePort = struct {
    ptr: *anyopaque,
    get_parent_acl_fn: *const fn (ptr: *anyopaque, resource_id: []const u8) ?struct { parent_id: ?[]const u8, acl: Acl },
};

const CODEC_MAGIC: [4]u8 = .{ 'P', 'A', 'C', 'L' };
const CODEC_VERSION: u8 = 1;

pub const OwnedAcl = struct {
    allocator: std.mem.Allocator,
    entries: []Ace,
    owned_strings: [][]u8,
    protected: bool,
    schema_version: u16,

    pub fn asAcl(self: *const OwnedAcl) Acl {
        return .{
            .entries = self.entries,
            .protected = self.protected,
            .schema_version = self.schema_version,
        };
    }

    pub fn deinit(self: *OwnedAcl) void {
        for (self.owned_strings) |s| self.allocator.free(s);
        self.allocator.free(self.owned_strings);
        self.allocator.free(self.entries);
    }
};

/// Deterministic canonical binary encoder (ACL-14).
pub fn encode(allocator: std.mem.Allocator, acl: Acl) ![]u8 {
    var out = std.ArrayListUnmanaged(u8).empty;
    errdefer out.deinit(allocator);

    try out.appendSlice(allocator, &CODEC_MAGIC);
    try out.append(allocator, CODEC_VERSION);
    try out.append(allocator, if (acl.protected) 1 else 0);
    var u16_buf: [2]u8 = undefined;
    std.mem.writeInt(u16, &u16_buf, acl.schema_version, .little);
    try out.appendSlice(allocator, &u16_buf);
    var u32_buf: [4]u8 = undefined;
    std.mem.writeInt(u32, &u32_buf, @intCast(acl.entries.len), .little);
    try out.appendSlice(allocator, &u32_buf);

    for (acl.entries) |ace| {
        try out.append(allocator, @intFromEnum(ace.effect));
        try out.append(allocator, @bitCast(ace.flags));
        var u64_buf: [8]u8 = undefined;
        std.mem.writeInt(u64, &u64_buf, ace.permissions, .little);
        try out.appendSlice(allocator, &u64_buf);
        if (ace.expires_at) |exp| {
            try out.append(allocator, 1);
            var i64_buf: [8]u8 = undefined;
            std.mem.writeInt(i64, &i64_buf, exp, .little);
            try out.appendSlice(allocator, &i64_buf);
        } else {
            try out.append(allocator, 0);
        }

        const tag: u8 = switch (ace.subject) {
            .principal => 1,
            .group => 2,
            .owner => 3,
            .owning_group => 4,
            .authenticated => 5,
            .everyone => 6,
            .tag => 7,
        };
        try out.append(allocator, tag);
        const maybe_id: ?[]const u8 = switch (ace.subject) {
            .principal => |s| s,
            .group => |s| s,
            .tag => |s| s,
            else => null,
        };
        if (maybe_id) |id| {
            std.mem.writeInt(u16, &u16_buf, @intCast(id.len), .little);
            try out.appendSlice(allocator, &u16_buf);
            try out.appendSlice(allocator, id);
        }
    }

    return out.toOwnedSlice(allocator);
}

/// Deterministic canonical binary decoder (ACL-14).
pub fn decode(allocator: std.mem.Allocator, bytes: []const u8) !OwnedAcl {
    if (bytes.len < 12 or !std.mem.eql(u8, bytes[0..4], &CODEC_MAGIC)) return error.InvalidAclBlob;
    if (bytes[4] != CODEC_VERSION) return error.UnsupportedAclVersion;
    const protected = bytes[5] != 0;
    const schema_version = std.mem.readInt(u16, bytes[6..8], .little);
    const count = std.mem.readInt(u32, bytes[8..12], .little);
    if (count > MAX_ACE_COUNT) return error.TooManyAces;

    var entries = try allocator.alloc(Ace, count);
    errdefer allocator.free(entries);
    var strings = std.ArrayListUnmanaged([]u8).empty;
    errdefer {
        for (strings.items) |s| allocator.free(s);
        strings.deinit(allocator);
    }

    var pos: usize = 12;
    for (0..count) |i| {
        if (pos + 12 > bytes.len) return error.InvalidAclBlob;
        const effect = std.enums.fromInt(Effect, bytes[pos]) orelse return error.InvalidAclBlob;
        const flags: InheritanceFlags = @bitCast(bytes[pos + 1]);
        const perms = std.mem.readInt(u64, bytes[pos + 2 ..][0..8], .little);
        const has_exp = bytes[pos + 10];
        pos += 11;

        var expires_at: ?i64 = null;
        if (has_exp != 0) {
            if (pos + 8 > bytes.len) return error.InvalidAclBlob;
            expires_at = std.mem.readInt(i64, bytes[pos..][0..8], .little);
            pos += 8;
        }
        if (pos >= bytes.len) return error.InvalidAclBlob;
        const subj_tag = bytes[pos];
        pos += 1;

        const subject: AceSubject = switch (subj_tag) {
            1, 2, 7 => blk: {
                if (pos + 2 > bytes.len) return error.InvalidAclBlob;
                const slen = std.mem.readInt(u16, bytes[pos..][0..2], .little);
                pos += 2;
                if (pos + slen > bytes.len) return error.InvalidAclBlob;
                const duped = try allocator.dupe(u8, bytes[pos .. pos + slen]);
                errdefer allocator.free(duped);
                try strings.append(allocator, duped);
                pos += slen;
                break :blk switch (subj_tag) {
                    1 => .{ .principal = duped },
                    2 => .{ .group = duped },
                    7 => .{ .tag = duped },
                    else => unreachable,
                };
            },
            3 => .owner,
            4 => .owning_group,
            5 => .authenticated,
            6 => .everyone,
            else => return error.InvalidAclBlob,
        };

        entries[i] = .{
            .effect = effect,
            .subject = subject,
            .permissions = perms,
            .flags = flags,
            .expires_at = expires_at,
        };
    }

    return .{
        .allocator = allocator,
        .entries = entries,
        .owned_strings = try strings.toOwnedSlice(allocator),
        .protected = protected,
        .schema_version = schema_version,
    };
}

test "ACL deny_overrides, inheritance, expiry, schema implications, and binary codec" {
    const alloc = std.testing.allocator;
    const READ = GenericCrudSchema.bitByName("read").?;
    const WRITE = GenericCrudSchema.bitByName("write").?;
    const ADMIN = GenericCrudSchema.bitByName("admin").?;

    const parent_acl = Acl{
        .entries = &.{
            .{
                .effect = .allow,
                .subject = .{ .group = "editors" },
                .permissions = READ | WRITE,
                .flags = .{ .inherit_objects = true, .inherit_containers = true },
            },
        },
    };
    const child_acl = Acl{
        .entries = &.{
            .{
                .effect = .deny,
                .subject = .{ .principal = "bob" },
                .permissions = WRITE,
            },
            .{
                .effect = .allow,
                .subject = .owner,
                .permissions = ADMIN,
                .expires_at = 2000,
            },
        },
    };

    const bob = SubjectContext{ .principal_id = "bob", .group_ids = &.{"editors"} };
    const alice = SubjectContext{ .principal_id = "alice", .group_ids = &.{} };
    const meta = ResourceMeta{ .owner_id = "alice" };

    // Bob inherits READ|WRITE, explicit deny blocks WRITE -> READ allowed, WRITE denied.
    try std.testing.expect(evaluate(bob, meta, child_acl, &.{parent_acl}, READ, 1000, .{ .schema = GenericCrudSchema }, null));
    try std.testing.expect(!evaluate(bob, meta, child_acl, &.{parent_acl}, WRITE, 1000, .{ .schema = GenericCrudSchema }, null));

    // Alice is owner with ADMIN (implies READ|WRITE) before expiry, denied after expiry.
    try std.testing.expect(evaluate(alice, meta, child_acl, &.{parent_acl}, WRITE, 1500, .{ .schema = GenericCrudSchema }, null));
    try std.testing.expect(!evaluate(alice, meta, child_acl, &.{parent_acl}, READ, 2500, .{ .schema = GenericCrudSchema }, null));

    // Child derivation & canonicalization.
    const derived = try deriveChildAcl(alloc, parent_acl, false);
    defer alloc.free(derived);
    try std.testing.expectEqual(@as(usize, 1), derived.len);
    try std.testing.expect(derived[0].flags.inherited);

    // Binary codec round-trip.
    const encoded = try encode(alloc, child_acl);
    defer alloc.free(encoded);
    var decoded = try decode(alloc, encoded);
    defer decoded.deinit();
    try std.testing.expectEqual(child_acl.entries.len, decoded.entries.len);
    try std.testing.expect(evaluate(bob, meta, decoded.asAcl(), &.{parent_acl}, READ, 1000, .{ .schema = GenericCrudSchema }, null));
}
