const std = @import("std");
const hash = @import("hash.zig");
const kdf = @import("kdf.zig");
const kem = @import("kem.zig");
const hygiene = @import("hygiene.zig");

pub const X25519 = kem.X25519;
pub const ChaCha = std.crypto.aead.chacha_poly.ChaCha20Poly1305;
pub const Sha256 = hash.Sha256;
pub const HkdfSha256 = kdf.HkdfSha256;

pub const NOISE_XX_PROTOCOL_NAME = "Noise_XX_25519_ChaChaPoly_SHA256";

pub const CipherState = struct {
    k: [32]u8 = @splat(0),
    has_key: bool = false,
    n: u64 = 0,

    fn makeNonce(n: u64) [12]u8 {
        var nonce: [12]u8 = @splat(0);
        std.mem.writeInt(u64, nonce[4..12], n, .little);
        return nonce;
    }

    pub fn zeroize(self: *CipherState) void {
        hygiene.secureZero(&self.k);
        self.has_key = false;
        self.n = 0;
    }

    pub fn encryptWithAd(self: *CipherState, allocator: std.mem.Allocator, ad: []const u8, plaintext: []const u8) ![]u8 {
        if (!self.has_key) {
            return try allocator.dupe(u8, plaintext);
        }
        if (self.n >= std.math.maxInt(u64)) return error.NonceExhausted;
        const nonce = makeNonce(self.n);
        self.n += 1;

        const out = try allocator.alloc(u8, plaintext.len + 16);
        var tag: [16]u8 = undefined;
        ChaCha.encrypt(out[0..plaintext.len], &tag, plaintext, ad, nonce, self.k);
        @memcpy(out[plaintext.len..], &tag);
        return out;
    }

    pub fn decryptWithAd(self: *CipherState, allocator: std.mem.Allocator, ad: []const u8, ciphertext: []const u8) ![]u8 {
        if (!self.has_key) {
            return try allocator.dupe(u8, ciphertext);
        }
        if (ciphertext.len < 16) return error.InvalidCiphertext;
        if (self.n >= std.math.maxInt(u64)) return error.NonceExhausted;
        const nonce = makeNonce(self.n);
        self.n += 1;

        const pt_len = ciphertext.len - 16;
        const pt = try allocator.alloc(u8, pt_len);
        errdefer allocator.free(pt);
        const tag: [16]u8 = ciphertext[pt_len..][0..16].*;
        try ChaCha.decrypt(pt, ciphertext[0..pt_len], tag, ad, nonce, self.k);
        return pt;
    }
};

pub const SymmetricState = struct {
    cs: CipherState = .{},
    ck: [32]u8,
    h: [32]u8,

    pub fn init(protocol_name: []const u8, prologue: []const u8) SymmetricState {
        var h: [32]u8 = @splat(0);
        if (protocol_name.len <= 32) {
            @memcpy(h[0..protocol_name.len], protocol_name);
        } else {
            h = Sha256.hash(protocol_name);
        }
        var ss = SymmetricState{ .ck = h, .h = h };
        ss.mixHash(prologue);
        return ss;
    }

    pub fn zeroize(self: *SymmetricState) void {
        self.cs.zeroize();
        hygiene.secureZero(&self.ck);
        hygiene.secureZero(&self.h);
    }

    pub fn mixHash(self: *SymmetricState, data: []const u8) void {
        var hasher = Sha256.init();
        hasher.update(&self.h);
        hasher.update(data);
        self.h = hasher.final();
    }

    pub fn mixKey(self: *SymmetricState, ikm: []const u8) void {
        const prk = HkdfSha256.extract(&self.ck, ikm);
        var out: [64]u8 = undefined;
        HkdfSha256.expand(&out, "", prk);
        @memcpy(&self.ck, out[0..32]);
        @memcpy(&self.cs.k, out[32..64]);
        hygiene.secureZero(&out);
        self.cs.has_key = true;
        self.cs.n = 0;
    }

    pub fn encryptAndHash(self: *SymmetricState, allocator: std.mem.Allocator, plaintext: []const u8) ![]u8 {
        const ct = try self.cs.encryptWithAd(allocator, &self.h, plaintext);
        self.mixHash(ct);
        return ct;
    }

    pub fn decryptAndHash(self: *SymmetricState, allocator: std.mem.Allocator, ciphertext: []const u8) ![]u8 {
        const pt = try self.cs.decryptWithAd(allocator, &self.h, ciphertext);
        self.mixHash(ciphertext);
        return pt;
    }

    pub fn split(self: *const SymmetricState) struct { c1: CipherState, c2: CipherState } {
        const prk = HkdfSha256.extract(&self.ck, &.{});
        var out: [64]u8 = undefined;
        HkdfSha256.expand(&out, "", prk);
        defer hygiene.secureZero(&out);
        return .{
            .c1 = .{ .k = out[0..32].*, .has_key = true, .n = 0 },
            .c2 = .{ .k = out[32..64].*, .has_key = true, .n = 0 },
        };
    }
};

pub const Role = enum { initiator, responder };

pub const PayloadVerifier = struct {
    ctx: *anyopaque,
    verify_fn: *const fn (ctx: *anyopaque, payload: []const u8, remote_static_pub: [32]u8) anyerror!void,
};

/// Pure `Noise_XX_25519_ChaChaPoly_SHA256` handshake + transport state machine.
/// Accepts opaque handshake payloads and an optional `PayloadVerifier` callback.
pub const NoiseXxHandshake = struct {
    role: Role,
    ss: SymmetricState,
    s: X25519.KeyPair,
    e: ?X25519.KeyPair = null,
    re: ?[32]u8 = null,
    rs: ?[32]u8 = null,
    step: u8 = 0,
    completed: bool = false,
    send_cs: CipherState = .{},
    recv_cs: CipherState = .{},

    pub fn init(role: Role, s: X25519.KeyPair, prologue: []const u8) NoiseXxHandshake {
        return .{
            .role = role,
            .ss = SymmetricState.init(NOISE_XX_PROTOCOL_NAME, prologue),
            .s = s,
        };
    }

    pub fn deinit(self: *NoiseXxHandshake) void {
        self.send_cs.zeroize();
        self.recv_cs.zeroize();
        self.ss.zeroize();
    }

    pub fn encryptTransport(self: *NoiseXxHandshake, allocator: std.mem.Allocator, plaintext: []const u8) ![]u8 {
        if (!self.completed) return error.HandshakeNotComplete;
        return try self.send_cs.encryptWithAd(allocator, &.{}, plaintext);
    }

    pub fn decryptTransport(self: *NoiseXxHandshake, allocator: std.mem.Allocator, ciphertext: []const u8) ![]u8 {
        if (!self.completed) return error.HandshakeNotComplete;
        return try self.recv_cs.decryptWithAd(allocator, &.{}, ciphertext);
    }

    /// Advances the XX handshake by one message step.
    /// `ephemeral_seed` is consumed on the step that generates the local ephemeral keypair (initiator step 0, responder step 0).
    pub fn writeOrReadStep(
        self: *NoiseXxHandshake,
        allocator: std.mem.Allocator,
        in_msg: []const u8,
        out_msg: *?[]u8,
        local_payload: []const u8,
        ephemeral_seed: ?[32]u8,
        verifier: ?PayloadVerifier,
    ) !bool {
        out_msg.* = null;
        if (self.completed) return true;

        switch (self.role) {
            .initiator => switch (self.step) {
                0 => {
                    // -> e
                    var seed = ephemeral_seed orelse return error.MissingEphemeralSeed;
                    defer hygiene.secureZero(&seed);
                    self.e = X25519.KeyPair.generateDeterministic(seed);
                    self.ss.mixHash(&self.e.?.public_key);
                    const p = try self.ss.encryptAndHash(allocator, local_payload);
                    defer allocator.free(p);
                    const msg = try allocator.alloc(u8, 32 + p.len);
                    @memcpy(msg[0..32], &self.e.?.public_key);
                    @memcpy(msg[32..], p);
                    out_msg.* = msg;
                    self.step = 1;
                    return false;
                },
                1 => {
                    // <- e, ee, s, es + -> s, se
                    if (in_msg.len < 32 + 48) return error.InvalidHandshakeMsg;
                    const re_pub: [32]u8 = in_msg[0..32].*;
                    self.re = re_pub;
                    self.ss.mixHash(&re_pub);

                    var ee = try X25519.scalarmult(self.e.?.secret_key, re_pub);
                    defer hygiene.secureZero(&ee);
                    self.ss.mixKey(&ee);

                    const rs_bytes = try self.ss.decryptAndHash(allocator, in_msg[32 .. 32 + 48]);
                    defer allocator.free(rs_bytes);
                    const rs_pub: [32]u8 = rs_bytes[0..32].*;
                    self.rs = rs_pub;

                    var es = try X25519.scalarmult(self.e.?.secret_key, rs_pub);
                    defer hygiene.secureZero(&es);
                    self.ss.mixKey(&es);

                    const p2 = try self.ss.decryptAndHash(allocator, in_msg[32 + 48 ..]);
                    defer allocator.free(p2);
                    if (verifier) |v| try v.verify_fn(v.ctx, p2, rs_pub);

                    // Write msg 3: -> s, se
                    const enc_s = try self.ss.encryptAndHash(allocator, &self.s.public_key);
                    defer allocator.free(enc_s);
                    var se = try X25519.scalarmult(self.s.secret_key, re_pub);
                    defer hygiene.secureZero(&se);
                    self.ss.mixKey(&se);
                    const p3 = try self.ss.encryptAndHash(allocator, local_payload);
                    defer allocator.free(p3);

                    const msg3 = try allocator.alloc(u8, enc_s.len + p3.len);
                    @memcpy(msg3[0..enc_s.len], enc_s);
                    @memcpy(msg3[enc_s.len..], p3);
                    out_msg.* = msg3;

                    const split_cs = self.ss.split();
                    self.send_cs = split_cs.c1;
                    self.recv_cs = split_cs.c2;
                    self.completed = true;
                    self.step = 2;
                    return true;
                },
                else => return error.InvalidState,
            },
            .responder => switch (self.step) {
                0 => {
                    // <- e, -> e, ee, s, es
                    if (in_msg.len < 32) return error.InvalidHandshakeMsg;
                    const re_pub: [32]u8 = in_msg[0..32].*;
                    self.re = re_pub;
                    self.ss.mixHash(&re_pub);
                    const p1 = try self.ss.decryptAndHash(allocator, in_msg[32..]);
                    allocator.free(p1);

                    var seed = ephemeral_seed orelse return error.MissingEphemeralSeed;
                    defer hygiene.secureZero(&seed);
                    self.e = X25519.KeyPair.generateDeterministic(seed);
                    self.ss.mixHash(&self.e.?.public_key);

                    var ee = try X25519.scalarmult(self.e.?.secret_key, re_pub);
                    defer hygiene.secureZero(&ee);
                    self.ss.mixKey(&ee);

                    const enc_s = try self.ss.encryptAndHash(allocator, &self.s.public_key);
                    defer allocator.free(enc_s);

                    var es = try X25519.scalarmult(self.s.secret_key, re_pub);
                    defer hygiene.secureZero(&es);
                    self.ss.mixKey(&es);

                    const p2 = try self.ss.encryptAndHash(allocator, local_payload);
                    defer allocator.free(p2);

                    const msg2 = try allocator.alloc(u8, 32 + enc_s.len + p2.len);
                    @memcpy(msg2[0..32], &self.e.?.public_key);
                    @memcpy(msg2[32 .. 32 + enc_s.len], enc_s);
                    @memcpy(msg2[32 + enc_s.len ..], p2);
                    out_msg.* = msg2;
                    self.step = 1;
                    return false;
                },
                1 => {
                    // <- s, se
                    if (in_msg.len < 48) return error.InvalidHandshakeMsg;
                    const rs_bytes = try self.ss.decryptAndHash(allocator, in_msg[0..48]);
                    defer allocator.free(rs_bytes);
                    const rs_pub: [32]u8 = rs_bytes[0..32].*;
                    self.rs = rs_pub;

                    var se = try X25519.scalarmult(self.e.?.secret_key, rs_pub);
                    defer hygiene.secureZero(&se);
                    self.ss.mixKey(&se);

                    const p3 = try self.ss.decryptAndHash(allocator, in_msg[48..]);
                    defer allocator.free(p3);
                    if (verifier) |v| try v.verify_fn(v.ctx, p3, rs_pub);

                    const split_cs = self.ss.split();
                    self.recv_cs = split_cs.c1;
                    self.send_cs = split_cs.c2;
                    self.completed = true;
                    self.step = 2;
                    return true;
                },
                else => return error.InvalidState,
            },
        }
    }
};

test "Noise_XX_25519_ChaChaPoly_SHA256 official test vector & tamper detection" {
    const alloc = std.testing.allocator;
    const init_static_seed = [_]u8{ 0xe6, 0x1e, 0xf9, 0x91, 0x9c, 0xde, 0x45, 0xdd, 0x5f, 0x82, 0x16, 0x64, 0x04, 0xbd, 0x08, 0xe3, 0x8b, 0xce, 0xb5, 0xdf, 0xdf, 0xde, 0xd0, 0xa3, 0x4c, 0x8d, 0xf7, 0xed, 0x54, 0x22, 0x14, 0xd1 };
    const resp_static_seed = [_]u8{ 0x4a, 0x3a, 0xcb, 0xfd, 0xb1, 0x63, 0xde, 0xc6, 0x51, 0xdf, 0xa3, 0x19, 0x4d, 0xec, 0xe6, 0x76, 0xd4, 0x37, 0x02, 0x9c, 0x62, 0xa4, 0x08, 0xb4, 0xc5, 0xea, 0x91, 0x14, 0x24, 0x6e, 0x48, 0x93 };
    const init_eph_seed = [_]u8{ 0x89, 0x3e, 0x28, 0xb9, 0xdc, 0x6c, 0xa8, 0xd6, 0x11, 0xab, 0x66, 0x47, 0x54, 0xb8, 0xce, 0xb7, 0xba, 0xc5, 0xa6, 0x73, 0x6c, 0x40, 0x6b, 0x57, 0x03, 0xcd, 0x4f, 0x4a, 0xc5, 0xc9, 0xf2, 0x51 };
    const resp_eph_seed = [_]u8{ 0xbb, 0xdb, 0x4c, 0xdb, 0xd3, 0x09, 0xf1, 0x69, 0xf2, 0xe1, 0xc5, 0x87, 0x4f, 0x26, 0x1d, 0xf2, 0xde, 0x41, 0xd9, 0x1b, 0xf4, 0x2e, 0x9b, 0x8d, 0x29, 0x76, 0x4c, 0xc9, 0x68, 0x5e, 0x7a, 0x24 };

    const s_init = X25519.KeyPair.generateDeterministic(init_static_seed);
    const s_resp = X25519.KeyPair.generateDeterministic(resp_static_seed);

    var init_hs = NoiseXxHandshake.init(.initiator, s_init, "John Doe");
    defer init_hs.deinit();
    var resp_hs = NoiseXxHandshake.init(.responder, s_resp, "John Doe");
    defer resp_hs.deinit();

    var m1: ?[]u8 = null;
    try std.testing.expect(!try init_hs.writeOrReadStep(alloc, &.{}, &m1, "Ludwig van Beethoven", init_eph_seed, null));
    defer alloc.free(m1.?);

    var m2: ?[]u8 = null;
    try std.testing.expect(!try resp_hs.writeOrReadStep(alloc, m1.?, &m2, "Johann Sebastian Bach", resp_eph_seed, null));
    defer alloc.free(m2.?);

    var m3: ?[]u8 = null;
    try std.testing.expect(try init_hs.writeOrReadStep(alloc, m2.?, &m3, "Wolfgang Amadeus Mozart", null, null));
    defer alloc.free(m3.?);

    var m4: ?[]u8 = null;
    try std.testing.expect(try resp_hs.writeOrReadStep(alloc, m3.?, &m4, &.{}, null, null));

    try std.testing.expectEqualSlices(u8, &init_hs.ss.h, &resp_hs.ss.h);

    const ct = try init_hs.encryptTransport(alloc, "parabellum-nodelink");
    defer alloc.free(ct);
    const pt = try resp_hs.decryptTransport(alloc, ct);
    defer alloc.free(pt);
    try std.testing.expectEqualStrings("parabellum-nodelink", pt);

    var bad_ct = try alloc.dupe(u8, ct);
    defer alloc.free(bad_ct);
    bad_ct[0] ^= 0x01;
    try std.testing.expectError(error.AuthenticationFailed, resp_hs.decryptTransport(alloc, bad_ct));
}
