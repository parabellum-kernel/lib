const std = @import("std");

pub const Digest = [32]u8;

pub const DEFAULT_CHUNK_SIZE: usize = 1 * 1024 * 1024;
pub const MAX_CHUNK_SIZE: usize = 4 * 1024 * 1024;

pub const DiskPressurePolicy = enum(u8) {
    reject_writes = 0,
    evict_replicated_cache_only = 1,
};

pub const Config = struct {
    chunk_size: usize = DEFAULT_CHUNK_SIZE,
    max_bytes: usize = 256 * 1024 * 1024,
    upload_grace_ttl_ns: u64 = 300 * std.time.ns_per_s,
    disk_pressure_policy: DiskPressurePolicy = .reject_writes,
};

pub const OwnerLease = struct {
    fencing_token: u64 = 0,
    owner_id: u64 = 0,
    expires_at_ns: u64 = 0,
};

pub const ObjectMeta = struct {
    digest: Digest,
    size_bytes: u64,
    media_type_hash: u64 = 0,
};

pub const SweepStats = struct {
    deleted_chunks: usize = 0,
    reclaimed_bytes: usize = 0,
};

pub const SweepResult = union(enum) {
    paused_partitioned,
    completed: SweepStats,
};

pub const LegalHoldAuditEntry = struct {
    digest: Digest,
    reason: []u8,
    cleared_at_ns: u64,
};

const StoredChunk = struct {
    data: []u8,
    created_at_ns: u64,
    pin_expires_at_ns: ?u64 = null,
    pinned_forever: bool = false,
    legal_hold: bool = false,
    replicated: bool = false,
};

pub const UploadPin = struct {
    pin_id: u64,
    owner_lease: OwnerLease,
    upload_grace_ttl_ns: u64,
    last_renewed_ns: u64,
    chunks: std.ArrayListUnmanaged(Digest) = .empty,
    total_bytes: u64 = 0,
    finalized: bool = false,

    fn deinit(self: *UploadPin, allocator: std.mem.Allocator) void {
        self.chunks.deinit(allocator);
    }
};

pub fn computeSha256(data: []const u8) Digest {
    var out: Digest = undefined;
    std.crypto.hash.sha2.Sha256.hash(data, &out, .{});
    return out;
}

pub fn digestEql(a: Digest, b: Digest) bool {
    return std.mem.eql(u8, &a, &b);
}

/// Domain-agnostic Content-Addressed Store with SHA-256 verification on read,
/// upload pin leases, legal holds, and fail-closed `gc_epoch` sweeping.
/// All timestamps (`now_ns`) are explicitly injected by the caller.
pub const CasStore = struct {
    allocator: std.mem.Allocator,
    config: Config,
    chunks: std.AutoHashMapUnmanaged(Digest, StoredChunk) = .empty,
    upload_pins: std.AutoHashMapUnmanaged(u64, UploadPin) = .empty,
    audit_log: std.ArrayListUnmanaged(LegalHoldAuditEntry) = .empty,
    next_pin_id: u64 = 1,
    last_gc_epoch: u64 = 0,
    used_bytes: usize = 0,

    pub fn init(allocator: std.mem.Allocator, config: Config) !CasStore {
        if (config.chunk_size == 0 or config.chunk_size > MAX_CHUNK_SIZE) {
            return error.InvalidChunkSize;
        }
        return .{
            .allocator = allocator,
            .config = config,
        };
    }

    pub fn deinit(self: *CasStore) void {
        var cit = self.chunks.iterator();
        while (cit.next()) |entry| {
            self.allocator.free(entry.value_ptr.data);
        }
        self.chunks.deinit(self.allocator);

        var pit = self.upload_pins.iterator();
        while (pit.next()) |entry| {
            entry.value_ptr.deinit(self.allocator);
        }
        self.upload_pins.deinit(self.allocator);

        for (self.audit_log.items) |entry| {
            self.allocator.free(entry.reason);
        }
        self.audit_log.deinit(self.allocator);
    }

    pub fn beginUpload(self: *CasStore, owner_lease: OwnerLease, upload_grace_ttl_ns: u64, now_ns: u64) !u64 {
        const pin_id = self.next_pin_id;
        self.next_pin_id += 1;

        try self.upload_pins.put(self.allocator, pin_id, .{
            .pin_id = pin_id,
            .owner_lease = owner_lease,
            .upload_grace_ttl_ns = upload_grace_ttl_ns,
            .last_renewed_ns = now_ns,
        });
        return pin_id;
    }

    pub fn renewUploadPin(self: *CasStore, pin_id: u64, now_ns: u64) !void {
        const pin = self.upload_pins.getPtr(pin_id) orelse return error.PinNotFound;
        if (pin.finalized) return error.PinAlreadyFinalized;
        pin.last_renewed_ns = now_ns;
    }

    pub fn putChunk(self: *CasStore, pin_id: ?u64, data: []const u8, replicated: bool, now_ns: u64) !Digest {
        if (data.len > self.config.chunk_size) return error.ChunkTooLarge;

        const digest = computeSha256(data);
        if (self.chunks.getPtr(digest)) |existing| {
            if (replicated) existing.replicated = true;
            if (pin_id) |pid| {
                const pin = self.upload_pins.getPtr(pid) orelse return error.PinNotFound;
                try pin.chunks.append(self.allocator, digest);
                pin.total_bytes += data.len;
            }
            return digest;
        }

        if (self.used_bytes + data.len > self.config.max_bytes) {
            switch (self.config.disk_pressure_policy) {
                .reject_writes => return error.ResourceExhausted,
                .evict_replicated_cache_only => {
                    const needed = (self.used_bytes + data.len) - self.config.max_bytes;
                    const freed = try self.evictReplicatedUnpinned(needed, now_ns);
                    if (freed < needed) return error.ResourceExhausted;
                },
            }
        }

        if (pin_id) |pid| {
            const pin = self.upload_pins.getPtr(pid) orelse return error.PinNotFound;
            if (pin.finalized) return error.PinAlreadyFinalized;
            try pin.chunks.append(self.allocator, digest);
            pin.total_bytes += data.len;
        }

        const copy = try self.allocator.dupe(u8, data);
        errdefer self.allocator.free(copy);

        try self.chunks.put(self.allocator, digest, .{
            .data = copy,
            .created_at_ns = now_ns,
            .replicated = replicated,
        });
        self.used_bytes += data.len;
        return digest;
    }

    pub fn finalizeArtifact(self: *CasStore, pin_id: u64, media_type_hash: u64) !ObjectMeta {
        const pin = self.upload_pins.getPtr(pin_id) orelse return error.PinNotFound;
        if (pin.finalized) return error.PinAlreadyFinalized;

        var hasher = std.crypto.hash.sha2.Sha256.init(.{});
        for (pin.chunks.items) |chunk_digest| {
            hasher.update(&chunk_digest);
        }
        var root_bytes: Digest = undefined;
        hasher.final(&root_bytes);

        pin.finalized = true;
        return .{
            .digest = root_bytes,
            .size_bytes = pin.total_bytes,
            .media_type_hash = media_type_hash,
        };
    }

    /// Always re-verifies SHA-256 on read, returning `error.DigestMismatch` on corruption.
    pub fn get(self: *const CasStore, digest: Digest) ![]const u8 {
        const chunk = self.chunks.get(digest) orelse return error.NotFound;
        const actual = computeSha256(chunk.data);
        if (!digestEql(actual, digest)) {
            return error.DigestMismatch;
        }
        return chunk.data;
    }

    pub fn setPin(self: *CasStore, digest: Digest, ttl_ns: ?u64, legal_hold: bool, now_ns: u64) !void {
        const chunk = self.chunks.getPtr(digest) orelse return error.NotFound;
        if (legal_hold) {
            chunk.legal_hold = true;
        }
        if (ttl_ns) |ttl| {
            chunk.pin_expires_at_ns = now_ns + ttl;
            chunk.pinned_forever = false;
        } else {
            chunk.pinned_forever = true;
            chunk.pin_expires_at_ns = null;
        }
    }

    pub fn clearLegalHold(self: *CasStore, digest: Digest, audit_reason: []const u8, now_ns: u64) !void {
        if (audit_reason.len == 0) return error.InvalidArgument;
        const chunk = self.chunks.getPtr(digest) orelse return error.NotFound;
        chunk.legal_hold = false;
        const reason_copy = try self.allocator.dupe(u8, audit_reason);
        errdefer self.allocator.free(reason_copy);
        try self.audit_log.append(self.allocator, .{
            .digest = digest,
            .reason = reason_copy,
            .cleared_at_ns = now_ns,
        });
    }

    fn isUnderActivePin(self: *const CasStore, key: Digest, active_pin_digests: []const Digest, now_ns: u64) bool {
        for (active_pin_digests) |d| {
            if (digestEql(d, key)) return true;
        }
        var pit = self.upload_pins.iterator();
        while (pit.next()) |entry| {
            const pin = entry.value_ptr;
            if (pin.finalized) continue;
            if (pin.last_renewed_ns + pin.upload_grace_ttl_ns >= now_ns) {
                for (pin.chunks.items) |d| {
                    if (digestEql(d, key)) return true;
                }
            }
        }
        return false;
    }

    fn isChunkPinned(self: *const CasStore, key: Digest, chunk: StoredChunk, active_pin_digests: []const Digest, now_ns: u64) bool {
        if (chunk.legal_hold) return true;
        if (chunk.pinned_forever) return true;
        if (chunk.pin_expires_at_ns) |exp| {
            if (exp >= now_ns) return true;
        }
        return self.isUnderActivePin(key, active_pin_digests, now_ns);
    }

    fn evictReplicatedUnpinned(self: *CasStore, target_bytes: usize, now_ns: u64) !usize {
        var to_delete: std.ArrayListUnmanaged(Digest) = .empty;
        defer to_delete.deinit(self.allocator);

        var freed: usize = 0;
        var it = self.chunks.iterator();
        while (it.next()) |entry| {
            if (freed >= target_bytes) break;
            const c = entry.value_ptr.*;
            if (!c.replicated) continue;
            if (self.isChunkPinned(entry.key_ptr.*, c, &.{}, now_ns)) continue;
            try to_delete.append(self.allocator, entry.key_ptr.*);
            freed += c.data.len;
        }

        for (to_delete.items) |k| {
            if (self.chunks.fetchRemove(k)) |removed| {
                self.used_bytes -= removed.value.data.len;
                self.allocator.free(removed.value.data);
            }
        }
        return freed;
    }

    /// Fail-closed garbage collection. Aborts immediately with `.paused_partitioned`
    /// if `control_plane_connected == false` and rejects stale `gc_epoch`.
    pub fn sweep(
        self: *CasStore,
        gc_epoch: u64,
        control_plane_connected: bool,
        active_pin_digests: []const Digest,
        now_ns: u64,
    ) !SweepResult {
        if (!control_plane_connected) {
            return .paused_partitioned;
        }
        if (gc_epoch <= self.last_gc_epoch) {
            return error.StaleGcEpoch;
        }
        self.last_gc_epoch = gc_epoch;

        var to_delete: std.ArrayListUnmanaged(Digest) = .empty;
        defer to_delete.deinit(self.allocator);

        var it = self.chunks.iterator();
        while (it.next()) |entry| {
            const c = entry.value_ptr.*;
            if (self.isChunkPinned(entry.key_ptr.*, c, active_pin_digests, now_ns)) continue;
            if (c.created_at_ns + self.config.upload_grace_ttl_ns < now_ns) {
                try to_delete.append(self.allocator, entry.key_ptr.*);
            }
        }

        var stats = SweepStats{};
        for (to_delete.items) |k| {
            if (self.chunks.fetchRemove(k)) |removed| {
                stats.deleted_chunks += 1;
                stats.reclaimed_bytes += removed.value.data.len;
                self.used_bytes -= removed.value.data.len;
                self.allocator.free(removed.value.data);
            }
        }
        return .{ .completed = stats };
    }

    /// Test-only helper to simulate bit-rot in a stored chunk.
    pub fn corruptChunkByteForTest(self: *CasStore, digest: Digest, offset: usize) !void {
        const chunk = self.chunks.getPtr(digest) orelse return error.NotFound;
        if (offset >= chunk.data.len) return error.OutOfBounds;
        chunk.data[offset] ^= 0x01;
    }
};

test "CAS integrity check detects 1-byte corruption on get" {
    const alloc = std.testing.allocator;
    var cas = try CasStore.init(alloc, .{});
    defer cas.deinit();

    const d = try cas.putChunk(null, "parabellum-chunk-payload", false, 1_000_000);
    const got = try cas.get(d);
    try std.testing.expectEqualStrings("parabellum-chunk-payload", got);

    try cas.corruptChunkByteForTest(d, 4);
    try std.testing.expectError(error.DigestMismatch, cas.get(d));
}

test "CAS fail-closed GC: partition pause, upload pin, legal hold, and stale epoch" {
    const alloc = std.testing.allocator;
    var cas = try CasStore.init(alloc, .{
        .upload_grace_ttl_ns = 1_000,
    });
    defer cas.deinit();

    const t0: u64 = 100;
    const d_unpinned = try cas.putChunk(null, "ephemeral-chunk", false, t0);
    const d_legal = try cas.putChunk(null, "legal-hold-chunk", false, t0);
    try cas.setPin(d_legal, 100, true, t0); // legal_hold overrides TTL

    const pin_id = try cas.beginUpload(.{ .fencing_token = 1, .owner_id = 1, .expires_at_ns = 10_000 }, 5_000, t0);
    const d_uploading = try cas.putChunk(pin_id, "in-flight-chunk", false, t0);

    // Advance past grace TTL and legal_hold TTL.
    const now: u64 = t0 + 2_000;

    // 1. Partitioned -> paused_partitioned, deletes 0 chunks.
    const r1 = try cas.sweep(1, false, &.{}, now);
    try std.testing.expect(r1 == .paused_partitioned);
    _ = try cas.get(d_unpinned);

    // 2. Connected -> reclaims only d_unpinned; d_legal and d_uploading survive.
    const r2 = try cas.sweep(1, true, &.{}, now);
    try std.testing.expect(r2 == .completed);
    try std.testing.expectEqual(@as(usize, 1), r2.completed.deleted_chunks);
    try std.testing.expectError(error.NotFound, cas.get(d_unpinned));
    _ = try cas.get(d_legal);
    _ = try cas.get(d_uploading);

    // 3. Stale gc_epoch rejected.
    try std.testing.expectError(error.StaleGcEpoch, cas.sweep(1, true, &.{}, now));

    // 4. Clear legal hold with audit reason, then sweep with epoch 2 reclaims it.
    try cas.clearLegalHold(d_legal, "retention-expired-ticket-42", now);
    const r3 = try cas.sweep(2, true, &.{}, now);
    try std.testing.expectEqual(@as(usize, 1), r3.completed.deleted_chunks);
    try std.testing.expectError(error.NotFound, cas.get(d_legal));
    _ = try cas.get(d_uploading);
}
