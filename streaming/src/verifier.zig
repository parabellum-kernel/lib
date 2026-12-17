const std = @import("std");
const crypto = @import("parabellum_crypto");

pub const Digest = [32]u8;
pub const ZERO_DIGEST: Digest = @splat(0);

pub fn digestEql(a: Digest, b: Digest) bool {
    return crypto.ctEql32(&a, &b);
}

/// Linear end-of-stream SHA-256 verifier.
pub const Sha256Linear = struct {
    hasher: crypto.Sha256,

    pub fn init() Sha256Linear {
        return .{ .hasher = crypto.Sha256.init() };
    }

    pub fn update(self: *Sha256Linear, chunk: []const u8) void {
        self.hasher.update(chunk);
    }

    pub fn finalize(self: *const Sha256Linear) Digest {
        var copy = self.hasher;
        return copy.final();
    }

    pub fn verifyFinal(self: *const Sha256Linear, expected: Digest) bool {
        return digestEql(self.finalize(), expected);
    }

    pub fn reset(self: *Sha256Linear) void {
        self.hasher = crypto.Sha256.init();
    }
};

/// High-throughput linear end-of-stream BLAKE3 verifier.
pub const Blake3Linear = struct {
    hasher: crypto.Blake3,

    pub fn init() Blake3Linear {
        return .{ .hasher = crypto.Blake3.init() };
    }

    pub fn update(self: *Blake3Linear, chunk: []const u8) void {
        self.hasher.update(chunk);
    }

    pub fn finalize(self: *const Blake3Linear) Digest {
        var copy = self.hasher;
        return copy.final();
    }

    pub fn verifyFinal(self: *const Blake3Linear, expected: Digest) bool {
        return digestEql(self.finalize(), expected);
    }

    pub fn reset(self: *Blake3Linear) void {
        self.hasher = crypto.Blake3.init();
    }
};

/// Incremental chunk-tree verifier using BLAKE3 (per-chunk digest + root hash).
pub const Blake3Bao = struct {
    allocator: std.mem.Allocator,
    chunk_digests: std.ArrayListUnmanaged(Digest) = .empty,

    pub fn init(allocator: std.mem.Allocator) Blake3Bao {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *Blake3Bao) void {
        self.chunk_digests.deinit(self.allocator);
    }

    pub fn verifyChunkImmediate(chunk: []const u8, expected: Digest) bool {
        return digestEql(crypto.Blake3.hash(chunk), expected);
    }

    pub fn update(self: *Blake3Bao, chunk: []const u8) void {
        self.chunk_digests.append(self.allocator, crypto.Blake3.hash(chunk)) catch {};
    }

    pub fn finalize(self: *const Blake3Bao) Digest {
        var h = crypto.Blake3.init();
        for (self.chunk_digests.items) |d| h.update(&d);
        return h.final();
    }

    pub fn verifyFinal(self: *const Blake3Bao, expected: Digest) bool {
        return digestEql(self.finalize(), expected);
    }

    pub fn reset(self: *Blake3Bao) void {
        self.chunk_digests.clearRetainingCapacity();
    }
};

/// Incremental binary SHA-256 Merkle-tree verifier reusing `parabellum_crypto.hash_chain`.
pub const MerkleSha256 = struct {
    allocator: std.mem.Allocator,
    chunk_digests: std.ArrayListUnmanaged(Digest) = .empty,

    pub fn init(allocator: std.mem.Allocator) MerkleSha256 {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *MerkleSha256) void {
        self.chunk_digests.deinit(self.allocator);
    }

    pub fn verifyChunkImmediate(chunk: []const u8, expected: Digest) bool {
        return digestEql(crypto.Sha256.hash(chunk), expected);
    }

    pub fn update(self: *MerkleSha256, chunk: []const u8) void {
        self.chunk_digests.append(self.allocator, crypto.Sha256.hash(chunk)) catch {};
    }

    pub fn finalize(self: *const MerkleSha256) Digest {
        return crypto.hash_chain.computeMerkleRoot(self.allocator, self.chunk_digests.items) catch ZERO_DIGEST;
    }

    pub fn verifyFinal(self: *const MerkleSha256, expected: Digest) bool {
        return digestEql(self.finalize(), expected);
    }

    pub fn reset(self: *MerkleSha256) void {
        self.chunk_digests.clearRetainingCapacity();
    }
};

test "streaming verifiers (SHA-256, BLAKE3, Blake3Bao, MerkleSha256)" {
    const alloc = std.testing.allocator;

    var sha = Sha256Linear.init();
    sha.update("hello ");
    sha.update("world");
    const d_sha = sha.finalize();
    try std.testing.expect(sha.verifyFinal(d_sha));
    sha.reset();
    sha.update("hello world");
    try std.testing.expect(sha.verifyFinal(d_sha));

    var b3 = Blake3Linear.init();
    b3.update("hello world");
    const d_b3 = b3.finalize();
    try std.testing.expect(b3.verifyFinal(d_b3));
    try std.testing.expect(!digestEql(d_sha, d_b3));

    var bao = Blake3Bao.init(alloc);
    defer bao.deinit();
    bao.update("chunk-1");
    bao.update("chunk-2");
    try std.testing.expect(Blake3Bao.verifyChunkImmediate("chunk-1", crypto.Blake3.hash("chunk-1")));
    try std.testing.expect(bao.verifyFinal(bao.finalize()));

    var merkle = MerkleSha256.init(alloc);
    defer merkle.deinit();
    merkle.update("chunk-1");
    merkle.update("chunk-2");
    try std.testing.expect(MerkleSha256.verifyChunkImmediate("chunk-1", crypto.Sha256.hash("chunk-1")));
    try std.testing.expect(merkle.verifyFinal(merkle.finalize()));
}
