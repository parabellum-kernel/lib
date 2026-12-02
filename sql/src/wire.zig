const std = @import("std");
const fingerprint_mod = @import("fingerprint.zig");

pub const DbSystem = enum {
    postgresql,
    mysql,

    pub fn name(self: DbSystem) []const u8 {
        return switch (self) {
            .postgresql => "postgresql",
            .mysql => "mysql",
        };
    }
};

pub const WireQuery = struct {
    system: DbSystem,
    raw_sql: []const u8,
};

pub const SqlWireEvent = struct {
    system: DbSystem,
    statement_fingerprint: []u8,

    pub fn deinit(self: *SqlWireEvent, allocator: std.mem.Allocator) void {
        allocator.free(self.statement_fingerprint);
    }
};

/// Lightweight probe for PostgreSQL SimpleQuery ('Q') and MySQL COM_QUERY (0x03) egress packets.
pub fn probe(bytes: []const u8) ?DbSystem {
    if (bytes.len >= 6 and bytes[0] == 'Q') return .postgresql;
    if (bytes.len >= 5 and bytes[4] == 0x03) return .mysql;
    return null;
}

/// Passively parses a PostgreSQL SimpleQuery ('Q') or MySQL COM_QUERY (0x03) packet into a `WireQuery`.
pub fn parseQuery(chunk: []const u8) ?WireQuery {
    if (chunk.len >= 6 and chunk[0] == 'Q') {
        const len = std.mem.readInt(u32, chunk[1..5], .big);
        if (len >= 5 and 1 + @as(usize, len) <= chunk.len) {
            const raw_sql = std.mem.trimEnd(u8, chunk[5 .. 1 + len], "\x00");
            return .{ .system = .postgresql, .raw_sql = raw_sql };
        }
    } else if (chunk.len >= 6 and chunk[4] == 0x03) {
        return .{ .system = .mysql, .raw_sql = chunk[5..] };
    }
    return null;
}

/// Parses a SQL wire query packet and immediately canonicalizes it via `fingerprint`
/// so raw literals never leak to observability sinks.
pub fn parseAndFingerprint(allocator: std.mem.Allocator, chunk: []const u8) !?SqlWireEvent {
    const q = parseQuery(chunk) orelse return null;
    const fp = try fingerprint_mod.fingerprint(allocator, q.raw_sql);
    return .{
        .system = q.system,
        .statement_fingerprint = fp,
    };
}

test "parseAndFingerprint decodes PostgreSQL SimpleQuery and strips literals" {
    const alloc = std.testing.allocator;
    const sql = "SELECT * FROM users WHERE id = 42 AND email = 'alice@example.com'\x00";
    var pkt: [1 + 4 + sql.len]u8 = undefined;
    pkt[0] = 'Q';
    std.mem.writeInt(u32, pkt[1..5], @intCast(4 + sql.len), .big);
    @memcpy(pkt[5..], sql);

    try std.testing.expectEqual(@as(?DbSystem, .postgresql), probe(&pkt));
    var ev = (try parseAndFingerprint(alloc, &pkt)).?;
    defer ev.deinit(alloc);

    try std.testing.expectEqual(DbSystem.postgresql, ev.system);
    try std.testing.expectEqualStrings("SELECT * FROM users WHERE id = ? AND email = ?", ev.statement_fingerprint);
}

test "parseAndFingerprint decodes MySQL COM_QUERY and strips literals" {
    const alloc = std.testing.allocator;
    const sql = "SELECT name FROM items WHERE id IN (1, 2, 3)";
    var pkt: [5 + sql.len]u8 = undefined;
    pkt[0] = @intCast(sql.len + 1);
    pkt[1] = 0;
    pkt[2] = 0;
    pkt[3] = 0;
    pkt[4] = 0x03;
    @memcpy(pkt[5..], sql);

    try std.testing.expectEqual(@as(?DbSystem, .mysql), probe(&pkt));
    var ev = (try parseAndFingerprint(alloc, &pkt)).?;
    defer ev.deinit(alloc);

    try std.testing.expectEqual(DbSystem.mysql, ev.system);
    try std.testing.expectEqualStrings("SELECT name FROM items WHERE id IN (?)", ev.statement_fingerprint);
}
