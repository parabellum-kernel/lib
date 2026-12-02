const std = @import("std");
const hash = @import("hash.zig");
const hygiene = @import("hygiene.zig");

pub const Digest = [32]u8;
pub const ZERO_DIGEST: Digest = @splat(0);

/// Computes the next SHA-256 hash-chain link: `SHA-256(prev_hash || parts...)`.
pub fn chainNext(prev_hash: Digest, parts: []const []const u8) Digest {
    var h = hash.Sha256.init();
    h.update(&prev_hash);
    for (parts) |p| h.update(p);
    return h.final();
}

/// Constant-time verification of a single hash-chain link.
pub fn verifyLink(prev_hash: Digest, expected_hash: Digest, parts: []const []const u8) bool {
    const actual = chainNext(prev_hash, parts);
    return hygiene.ctEql32(&actual, &expected_hash);
}

/// Computes a binary SHA-256 Merkle root over a slice of 32-byte leaf hashes.
/// Odd layers duplicate their last element. Returns `ZERO_DIGEST` for an empty slice.
pub fn computeMerkleRoot(allocator: std.mem.Allocator, leaves: []const Digest) !Digest {
    if (leaves.len == 0) return ZERO_DIGEST;
    var layer = try allocator.dupe(Digest, leaves);
    defer allocator.free(layer);

    var cur_len = layer.len;
    while (cur_len > 1) {
        var next_len: usize = 0;
        var i: usize = 0;
        while (i < cur_len) : (i += 2) {
            const left = layer[i];
            const right = if (i + 1 < cur_len) layer[i + 1] else left;
            var h = hash.Sha256.init();
            h.update(&left);
            h.update(&right);
            layer[next_len] = h.final();
            next_len += 1;
        }
        cur_len = next_len;
    }
    return layer[0];
}

test "hash_chain computes chain links, Merkle roots, and detects tampering" {
    const alloc = std.testing.allocator;

    const h1 = chainNext(ZERO_DIGEST, &.{ "seq1", "action-a" });
    const h2 = chainNext(h1, &.{ "seq2", "action-b" });
    const h3 = chainNext(h2, &.{ "seq3", "action-c" });

    try std.testing.expect(verifyLink(ZERO_DIGEST, h1, &.{ "seq1", "action-a" }));
    try std.testing.expect(verifyLink(h1, h2, &.{ "seq2", "action-b" }));
    try std.testing.expect(!verifyLink(h1, h2, &.{ "seq2", "tampered" }));

    try std.testing.expectEqual(ZERO_DIGEST, try computeMerkleRoot(alloc, &.{}));
    try std.testing.expectEqual(h1, try computeMerkleRoot(alloc, &.{h1}));

    const root_a = try computeMerkleRoot(alloc, &.{ h1, h2, h3 });
    var tampered_h2 = h2;
    tampered_h2[0] ^= 0x01;
    const root_b = try computeMerkleRoot(alloc, &.{ h1, tampered_h2, h3 });
    try std.testing.expect(!hygiene.ctEql32(&root_a, &root_b));
}
