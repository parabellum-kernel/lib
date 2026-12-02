const std = @import("std");
const aead = @import("aead.zig");
const hash = @import("hash.zig");
const kem = @import("kem.zig");
const hygiene = @import("hygiene.zig");

pub const XChaCha = aead.XChaCha20Poly1305;
pub const X25519 = kem.X25519;

/// Ephemeral X25519 + SHA-256 KDF + XChaCha20-Poly1305 sealed box.
pub const SealedBox = struct {
    allocator: std.mem.Allocator,
    ephemeral_pub: [32]u8,
    nonce: [24]u8,
    ciphertext: []u8,
    tag: [16]u8,
    aad: []u8,

    pub fn deinit(self: *SealedBox) void {
        self.allocator.free(self.ciphertext);
        self.allocator.free(self.aad);
    }
};

/// Seals `plaintext` to `recipient_x25519_pub` using caller-supplied ephemeral seed and 24-byte nonce.
pub fn sealWithEntropy(
    allocator: std.mem.Allocator,
    recipient_x25519_pub: [32]u8,
    plaintext: []const u8,
    aad: []const u8,
    ephemeral_seed: [32]u8,
    nonce: [24]u8,
) !SealedBox {
    var seed_copy = ephemeral_seed;
    defer hygiene.secureZero(&seed_copy);

    const eph_kp = X25519.KeyPair.generateDeterministic(seed_copy);
    var shared = try X25519.scalarmult(eph_kp.secret_key, recipient_x25519_pub);
    defer hygiene.secureZero(&shared);

    var seal_key = hash.Sha256.hash(&shared);
    defer hygiene.secureZero(&seal_key);

    const aad_copy = try allocator.dupe(u8, aad);
    errdefer allocator.free(aad_copy);

    const ct = try allocator.alloc(u8, plaintext.len);
    errdefer allocator.free(ct);

    var tag: [16]u8 = undefined;
    XChaCha.encrypt(ct, &tag, plaintext, aad_copy, nonce, seal_key);

    return .{
        .allocator = allocator,
        .ephemeral_pub = eph_kp.public_key,
        .nonce = nonce,
        .ciphertext = ct,
        .tag = tag,
        .aad = aad_copy,
    };
}

/// Seals `plaintext` to `recipient_x25519_pub` drawing ephemeral key seed and nonce from `random`.
pub fn seal(
    allocator: std.mem.Allocator,
    recipient_x25519_pub: [32]u8,
    plaintext: []const u8,
    aad: []const u8,
    random: std.Random,
) !SealedBox {
    var eph_seed: [32]u8 = undefined;
    var nonce: [24]u8 = undefined;
    random.bytes(&eph_seed);
    random.bytes(&nonce);
    defer hygiene.secureZero(&eph_seed);
    return sealWithEntropy(allocator, recipient_x25519_pub, plaintext, aad, eph_seed, nonce);
}

/// Unseals a `SealedBox` using `recipient_x25519_priv`. Caller owns the returned plaintext slice
/// and should zeroize it before freeing.
pub fn unseal(
    allocator: std.mem.Allocator,
    ephemeral_pub: [32]u8,
    nonce: [24]u8,
    ciphertext: []const u8,
    tag: [16]u8,
    aad: []const u8,
    recipient_x25519_priv: [32]u8,
) ![]u8 {
    var shared = try X25519.scalarmult(recipient_x25519_priv, ephemeral_pub);
    defer hygiene.secureZero(&shared);

    var seal_key = hash.Sha256.hash(&shared);
    defer hygiene.secureZero(&seal_key);

    const pt = try allocator.alloc(u8, ciphertext.len);
    errdefer {
        hygiene.secureZero(pt);
        allocator.free(pt);
    }
    try XChaCha.decrypt(pt, ciphertext, tag, aad, nonce, seal_key);
    return pt;
}

test "sealed_box seals to recipient, rejects wrong key and tampered AAD" {
    const alloc = std.testing.allocator;
    const recipient_b = X25519.KeyPair.generateDeterministic(@splat(0x22));
    const recipient_c = X25519.KeyPair.generateDeterministic(@splat(0x33));

    var prng = std.Random.DefaultPrng.init(0xABCD);
    var box = try seal(alloc, recipient_b.public_key, "tok_live_987654321", "tenant:1:api_token", prng.random());
    defer box.deinit();

    // Wrong recipient rejected.
    try std.testing.expectError(
        error.AuthenticationFailed,
        unseal(alloc, box.ephemeral_pub, box.nonce, box.ciphertext, box.tag, box.aad, recipient_c.secret_key),
    );

    // Tampered AAD rejected.
    try std.testing.expectError(
        error.AuthenticationFailed,
        unseal(alloc, box.ephemeral_pub, box.nonce, box.ciphertext, box.tag, "wrong-aad", recipient_b.secret_key),
    );

    // Correct recipient succeeds.
    const pt = try unseal(alloc, box.ephemeral_pub, box.nonce, box.ciphertext, box.tag, box.aad, recipient_b.secret_key);
    defer {
        hygiene.secureZero(pt);
        alloc.free(pt);
    }
    try std.testing.expectEqualStrings("tok_live_987654321", pt);
}
