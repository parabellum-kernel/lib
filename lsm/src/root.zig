const std = @import("std");

pub const DEFAULT_KEY_GROUPS: u32 = 128;
pub const SSTABLE_FORMAT_TAG: u64 = 0x5353_5431; // "SST1"

pub fn keyGroupFor(key: []const u8, num_key_groups: u32) u32 {
    const k = @max(@as(u32, 1), num_key_groups);
    return @intCast(std.hash.Wyhash.hash(0, key) % k);
}

pub const SstEntry = struct {
    key: []u8,
    value: ?[]u8, // null = tombstone
    key_group: u32,
};

pub const SsTable = struct {
    allocator: std.mem.Allocator,
    entries: []SstEntry,

    pub fn deinit(self: *SsTable) void {
        for (self.entries) |e| {
            self.allocator.free(e.key);
            if (e.value) |v| self.allocator.free(v);
        }
        self.allocator.free(self.entries);
    }
};

pub const KvPair = struct {
    key: []const u8,
    value: []const u8,
};

const PendingWrite = struct {
    key: []u8,
    value: ?[]u8,
};

/// Domain-agnostic key-group partitioned LSM/KV store with ordered `scanRange`,
/// transactional write batches, binary SSTable snapshots, and elastic key-group restore.
pub const KeyGroupLsm = struct {
    allocator: std.mem.Allocator,
    num_key_groups: u32 = DEFAULT_KEY_GROUPS,
    owned_groups: std.AutoHashMapUnmanaged(u32, void) = .empty,
    memtable: std.StringHashMapUnmanaged(?[]u8) = .empty,
    sstables: std.ArrayListUnmanaged(SsTable) = .empty,
    pending_batch: std.ArrayListUnmanaged(PendingWrite) = .empty,

    pub fn init(allocator: std.mem.Allocator, num_key_groups: u32) KeyGroupLsm {
        return .{
            .allocator = allocator,
            .num_key_groups = num_key_groups,
        };
    }

    pub fn deinit(self: *KeyGroupLsm) void {
        self.clearBatch();
        self.pending_batch.deinit(self.allocator);

        var mit = self.memtable.iterator();
        while (mit.next()) |e| {
            self.allocator.free(e.key_ptr.*);
            if (e.value_ptr.*) |v| self.allocator.free(v);
        }
        self.memtable.deinit(self.allocator);

        for (self.sstables.items) |*sst| sst.deinit();
        self.sstables.deinit(self.allocator);

        self.owned_groups.deinit(self.allocator);
    }

    fn clearBatch(self: *KeyGroupLsm) void {
        for (self.pending_batch.items) |w| {
            self.allocator.free(w.key);
            if (w.value) |v| self.allocator.free(v);
        }
        self.pending_batch.clearRetainingCapacity();
    }

    pub fn assignKeyGroupRange(self: *KeyGroupLsm, start_group: u32, end_group_exclusive: u32) !void {
        self.owned_groups.clearRetainingCapacity();
        var g = start_group;
        while (g < end_group_exclusive) : (g += 1) {
            try self.owned_groups.put(self.allocator, g, {});
        }
    }

    pub fn get(self: *const KeyGroupLsm, key: []const u8) ?[]const u8 {
        if (self.memtable.get(key)) |maybe_val| {
            return maybe_val;
        }
        var i: usize = self.sstables.items.len;
        while (i > 0) {
            i -= 1;
            const sst = &self.sstables.items[i];
            for (sst.entries) |e| {
                if (std.mem.eql(u8, e.key, key)) return e.value;
            }
        }
        return null;
    }

    pub fn putDirect(self: *KeyGroupLsm, key: []const u8, val: []const u8) !void {
        const v_copy = try self.allocator.dupe(u8, val);
        errdefer self.allocator.free(v_copy);
        if (self.memtable.getPtr(key)) |existing| {
            if (existing.*) |old_v| self.allocator.free(old_v);
            existing.* = v_copy;
        } else {
            const k_copy = try self.allocator.dupe(u8, key);
            errdefer self.allocator.free(k_copy);
            try self.memtable.put(self.allocator, k_copy, v_copy);
        }
    }

    pub fn delDirect(self: *KeyGroupLsm, key: []const u8) !void {
        if (self.memtable.getPtr(key)) |existing| {
            if (existing.*) |old_v| self.allocator.free(old_v);
            existing.* = null;
        } else {
            const k_copy = try self.allocator.dupe(u8, key);
            errdefer self.allocator.free(k_copy);
            try self.memtable.put(self.allocator, k_copy, null);
        }
    }

    pub fn batchPut(self: *KeyGroupLsm, key: []const u8, val: []const u8) !void {
        const kc = try self.allocator.dupe(u8, key);
        errdefer self.allocator.free(kc);
        const vc = try self.allocator.dupe(u8, val);
        errdefer self.allocator.free(vc);
        try self.pending_batch.append(self.allocator, .{ .key = kc, .value = vc });
    }

    pub fn batchDel(self: *KeyGroupLsm, key: []const u8) !void {
        const kc = try self.allocator.dupe(u8, key);
        errdefer self.allocator.free(kc);
        try self.pending_batch.append(self.allocator, .{ .key = kc, .value = null });
    }

    pub fn commitBatch(self: *KeyGroupLsm) !void {
        for (self.pending_batch.items) |w| {
            if (w.value) |v| {
                try self.putDirect(w.key, v);
            } else {
                try self.delDirect(w.key);
            }
        }
        self.clearBatch();
    }

    pub fn abortBatch(self: *KeyGroupLsm) void {
        self.clearBatch();
    }

    /// Returns up to `limit` live entries in `[start_key, end_key)` sorted lexicographically.
    /// An empty `end_key` means unbounded upper range.
    /// Returned key/value slices borrow from the LSM; caller owns the returned slice.
    pub fn scanRange(
        self: *const KeyGroupLsm,
        allocator: std.mem.Allocator,
        start_key: []const u8,
        end_key: []const u8,
        limit: usize,
    ) ![]KvPair {
        var merged = std.StringHashMapUnmanaged(?[]const u8).empty;
        defer merged.deinit(allocator);

        for (self.sstables.items) |sst| {
            for (sst.entries) |e| {
                try merged.put(allocator, e.key, e.value);
            }
        }
        var mit = self.memtable.iterator();
        while (mit.next()) |e| {
            try merged.put(allocator, e.key_ptr.*, e.value_ptr.*);
        }

        var keys_list = std.ArrayListUnmanaged([]const u8).empty;
        defer keys_list.deinit(allocator);
        var m_it = merged.iterator();
        while (m_it.next()) |e| {
            if (e.value_ptr.* == null) continue; // tombstone
            const k = e.key_ptr.*;
            if (std.mem.order(u8, k, start_key) == .lt) continue;
            if (end_key.len > 0 and std.mem.order(u8, k, end_key) != .lt) continue;
            try keys_list.append(allocator, k);
        }

        std.mem.sort([]const u8, keys_list.items, {}, struct {
            fn lessThan(_: void, a: []const u8, b: []const u8) bool {
                return std.mem.order(u8, a, b) == .lt;
            }
        }.lessThan);

        const n = @min(limit, keys_list.items.len);
        const out = try allocator.alloc(KvPair, n);
        for (0..n) |i| {
            const k = keys_list.items[i];
            out[i] = .{ .key = k, .value = merged.get(k).?.? };
        }
        return out;
    }

    /// Flushes the current MemTable to an immutable in-memory SSTable and returns its
    /// deterministic binary encoding (caller owns returned slice). Returns `null` if empty.
    pub fn flushToEncodedSstable(self: *KeyGroupLsm, out_allocator: std.mem.Allocator) !?[]u8 {
        if (self.memtable.count() == 0) return null;

        var list = std.ArrayListUnmanaged(SstEntry).empty;
        errdefer list.deinit(self.allocator);

        var it = self.memtable.iterator();
        while (it.next()) |e| {
            const k = e.key_ptr.*;
            const v = e.value_ptr.*;
            try list.append(self.allocator, .{
                .key = @constCast(k),
                .value = v,
                .key_group = keyGroupFor(k, self.num_key_groups),
            });
        }
        self.memtable.clearRetainingCapacity();

        std.mem.sort(SstEntry, list.items, {}, struct {
            fn lessThan(_: void, a: SstEntry, b: SstEntry) bool {
                return std.mem.order(u8, a.key, b.key) == .lt;
            }
        }.lessThan);

        var wire = std.ArrayListUnmanaged(u8).empty;
        errdefer wire.deinit(out_allocator);

        var hdr: [4]u8 = undefined;
        std.mem.writeInt(u32, &hdr, @intCast(list.items.len), .little);
        try wire.appendSlice(out_allocator, &hdr);

        for (list.items) |ent| {
            var meta: [12]u8 = undefined;
            std.mem.writeInt(u32, meta[0..4], ent.key_group, .little);
            std.mem.writeInt(u32, meta[4..8], @intCast(ent.key.len), .little);
            const vlen: i32 = if (ent.value) |v| @intCast(v.len) else -1;
            std.mem.writeInt(i32, meta[8..12], vlen, .little);
            try wire.appendSlice(out_allocator, &meta);
            try wire.appendSlice(out_allocator, ent.key);
            if (ent.value) |v| try wire.appendSlice(out_allocator, v);
        }

        const encoded = try wire.toOwnedSlice(out_allocator);
        errdefer out_allocator.free(encoded);

        try self.sstables.append(self.allocator, .{
            .allocator = self.allocator,
            .entries = try list.toOwnedSlice(self.allocator),
        });
        return encoded;
    }

    /// Decodes a binary SSTable snapshot and restores ONLY keys in `[start_group, end_group_exclusive)`.
    pub fn restoreKeyGroupsFromBytes(
        self: *KeyGroupLsm,
        raw: []const u8,
        start_group: u32,
        end_group_exclusive: u32,
    ) !void {
        if (raw.len < 4) return error.CorruptSstable;
        const count = std.mem.readInt(u32, raw[0..4], .little);
        var pos: usize = 4;
        for (0..count) |_| {
            if (pos + 12 > raw.len) return error.CorruptSstable;
            const kg = std.mem.readInt(u32, raw[pos..][0..4], .little);
            const klen = std.mem.readInt(u32, raw[pos + 4 ..][0..4], .little);
            const vlen = std.mem.readInt(i32, raw[pos + 8 ..][0..4], .little);
            pos += 12;
            if (pos + klen > raw.len) return error.CorruptSstable;
            const k = raw[pos .. pos + klen];
            pos += klen;

            if (vlen >= 0) {
                const uvlen: usize = @intCast(vlen);
                if (pos + uvlen > raw.len) return error.CorruptSstable;
                const v = raw[pos .. pos + uvlen];
                pos += uvlen;
                if (kg >= start_group and kg < end_group_exclusive) {
                    try self.putDirect(k, v);
                }
            } else {
                if (kg >= start_group and kg < end_group_exclusive) {
                    try self.delDirect(k);
                }
            }
        }
    }
};

test "KeyGroupLsm batch commit/abort, tombstones, and ordered scanRange" {
    const alloc = std.testing.allocator;
    var lsm = KeyGroupLsm.init(alloc, 16);
    defer lsm.deinit();

    try lsm.batchPut("k3", "v3");
    try lsm.batchPut("k1", "v1");
    try lsm.batchPut("k2", "v2");
    try lsm.commitBatch();

    try lsm.batchPut("k4", "aborted");
    lsm.abortBatch();
    try std.testing.expect(lsm.get("k4") == null);

    // Flush to SSTable, then overwrite k2 and delete k1 in memtable.
    const blob = (try lsm.flushToEncodedSstable(alloc)).?;
    defer alloc.free(blob);

    try lsm.putDirect("k2", "v2-updated");
    try lsm.delDirect("k1");

    const rows = try lsm.scanRange(alloc, "k1", "k4", 10);
    defer alloc.free(rows);
    try std.testing.expectEqual(@as(usize, 2), rows.len);
    try std.testing.expectEqualStrings("k2", rows[0].key);
    try std.testing.expectEqualStrings("v2-updated", rows[0].value);
    try std.testing.expectEqualStrings("k3", rows[1].key);
    try std.testing.expectEqualStrings("v3", rows[1].value);
}

test "KeyGroupLsm SSTable snapshot restore filters by key-group range" {
    const alloc = std.testing.allocator;
    var src = KeyGroupLsm.init(alloc, 16);
    defer src.deinit();

    var expected_in_range: usize = 0;
    for (0..32) |i| {
        var kbuf: [16]u8 = undefined;
        const k = try std.fmt.bufPrint(&kbuf, "user:{d}", .{i});
        try src.putDirect(k, "payload");
        if (keyGroupFor(k, 16) < 8) expected_in_range += 1;
    }

    const encoded = (try src.flushToEncodedSstable(alloc)).?;
    defer alloc.free(encoded);

    var dst = KeyGroupLsm.init(alloc, 16);
    defer dst.deinit();
    try dst.assignKeyGroupRange(0, 8);
    try dst.restoreKeyGroupsFromBytes(encoded, 0, 8);

    const restored = try dst.scanRange(alloc, "", "", 64);
    defer alloc.free(restored);
    try std.testing.expectEqual(expected_in_range, restored.len);
    for (restored) |kv| {
        try std.testing.expect(keyGroupFor(kv.key, 16) < 8);
    }

    try std.testing.expectError(error.CorruptSstable, dst.restoreKeyGroupsFromBytes(&.{ 1, 2 }, 0, 8));
}
