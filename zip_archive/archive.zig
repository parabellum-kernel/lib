const std = @import("std");

pub const ArchiveEntry = struct {
    name: []const u8,
    data: []const u8,
};

pub const OwnedArchiveEntry = struct {
    allocator: std.mem.Allocator,
    name: []u8,
    data: []u8,

    pub fn deinit(self: *OwnedArchiveEntry) void {
        self.allocator.free(self.name);
        self.allocator.free(self.data);
    }
};

pub const ArchiveLimits = struct {
    max_uncompressed_bytes: u64 = 64 * 1024 * 1024,
    max_entry_count: usize = 4096,
};

pub const ArchiveError = error{
    PathTraversal,
    ZipBombExceeded,
    TooManyEntries,
    CorruptArchive,
    UnsupportedCompression,
    CrcMismatch,
    OutOfMemory,
};

/// Rejects absolute paths, backslashes, NUL bytes, and `..` traversal segments.
pub fn validateArchivePath(path: []const u8) bool {
    if (path.len == 0) return false;
    if (path[0] == '/' or path[0] == '\\') return false;
    if (std.mem.indexOfScalar(u8, path, 0) != null) return false;
    if (std.mem.indexOfScalar(u8, path, '\\') != null) return false;

    var it = std.mem.splitScalar(u8, path, '/');
    while (it.next()) |seg| {
        if (std.mem.eql(u8, seg, "..")) return false;
    }
    return true;
}

const LOCAL_FILE_SIG: u32 = 0x0403_4B50;
const CENTRAL_DIR_SIG: u32 = 0x0201_4B50;
const EOCD_SIG: u32 = 0x0605_4B50;

/// Pure-Zig T0 ZIP/CBZ writer (Stored method 0 with CRC-32).
pub fn writeZip(allocator: std.mem.Allocator, entries: []const ArchiveEntry) ArchiveError![]u8 {
    var out = std.ArrayListUnmanaged(u8).empty;
    errdefer out.deinit(allocator);

    const CdMeta = struct {
        offset: u32,
        crc: u32,
        size: u32,
        name: []const u8,
    };
    var cd_list = std.ArrayListUnmanaged(CdMeta).empty;
    defer cd_list.deinit(allocator);

    for (entries) |entry| {
        if (!validateArchivePath(entry.name)) return error.PathTraversal;
        const offset: u32 = @intCast(out.items.len);
        const crc = std.hash.Crc32.hash(entry.data);
        const sz: u32 = @intCast(entry.data.len);

        var lfh: [30]u8 = @splat(0);
        std.mem.writeInt(u32, lfh[0..4], LOCAL_FILE_SIG, .little);
        std.mem.writeInt(u16, lfh[4..6], 20, .little); // version needed
        std.mem.writeInt(u16, lfh[8..10], 0, .little); // stored
        std.mem.writeInt(u32, lfh[14..18], crc, .little);
        std.mem.writeInt(u32, lfh[18..22], sz, .little);
        std.mem.writeInt(u32, lfh[22..26], sz, .little);
        std.mem.writeInt(u16, lfh[26..28], @intCast(entry.name.len), .little);

        try out.appendSlice(allocator, &lfh);
        try out.appendSlice(allocator, entry.name);
        try out.appendSlice(allocator, entry.data);

        try cd_list.append(allocator, .{
            .offset = offset,
            .crc = crc,
            .size = sz,
            .name = entry.name,
        });
    }

    const cd_offset: u32 = @intCast(out.items.len);
    for (cd_list.items) |cd| {
        var hdr: [46]u8 = @splat(0);
        std.mem.writeInt(u32, hdr[0..4], CENTRAL_DIR_SIG, .little);
        std.mem.writeInt(u16, hdr[4..6], 20, .little);
        std.mem.writeInt(u16, hdr[6..8], 20, .little);
        std.mem.writeInt(u16, hdr[10..12], 0, .little);
        std.mem.writeInt(u32, hdr[16..20], cd.crc, .little);
        std.mem.writeInt(u32, hdr[20..24], cd.size, .little);
        std.mem.writeInt(u32, hdr[24..28], cd.size, .little);
        std.mem.writeInt(u16, hdr[28..30], @intCast(cd.name.len), .little);
        std.mem.writeInt(u32, hdr[42..46], cd.offset, .little);

        try out.appendSlice(allocator, &hdr);
        try out.appendSlice(allocator, cd.name);
    }
    const cd_size: u32 = @intCast(out.items.len - cd_offset);

    var eocd: [22]u8 = @splat(0);
    std.mem.writeInt(u32, eocd[0..4], EOCD_SIG, .little);
    std.mem.writeInt(u16, eocd[8..10], @intCast(cd_list.items.len), .little);
    std.mem.writeInt(u16, eocd[10..12], @intCast(cd_list.items.len), .little);
    std.mem.writeInt(u32, eocd[12..16], cd_size, .little);
    std.mem.writeInt(u32, eocd[16..20], cd_offset, .little);
    try out.appendSlice(allocator, &eocd);

    return try out.toOwnedSlice(allocator);
}

/// Pure-Zig T0 ZIP/CBZ reader enforcing zip-bomb limits, path-traversal checks, and CRC-32.
pub fn readZip(allocator: std.mem.Allocator, raw: []const u8, limits: ArchiveLimits) ArchiveError![]OwnedArchiveEntry {
    var entries = std.ArrayListUnmanaged(OwnedArchiveEntry).empty;
    errdefer {
        for (entries.items) |*e| e.deinit();
        entries.deinit(allocator);
    }

    var pos: usize = 0;
    var total_uncompressed: u64 = 0;

    while (pos + 4 <= raw.len) {
        const sig = std.mem.readInt(u32, raw[pos..][0..4], .little);
        if (sig != LOCAL_FILE_SIG) break;
        if (pos + 30 > raw.len) return error.CorruptArchive;

        if (entries.items.len >= limits.max_entry_count) return error.TooManyEntries;

        const method = std.mem.readInt(u16, raw[pos + 8 ..][0..2], .little);
        if (method != 0) return error.UnsupportedCompression;
        const expected_crc = std.mem.readInt(u32, raw[pos + 14 ..][0..4], .little);
        const comp_size = std.mem.readInt(u32, raw[pos + 18 ..][0..4], .little);
        const uncomp_size = std.mem.readInt(u32, raw[pos + 22 ..][0..4], .little);
        const name_len = std.mem.readInt(u16, raw[pos + 26 ..][0..2], .little);
        const extra_len = std.mem.readInt(u16, raw[pos + 28 ..][0..2], .little);

        total_uncompressed +|= uncomp_size;
        if (total_uncompressed > limits.max_uncompressed_bytes) return error.ZipBombExceeded;

        const name_start = pos + 30;
        const data_start = name_start + name_len + extra_len;
        const data_end = data_start + comp_size;
        if (data_end > raw.len) return error.CorruptArchive;

        const name = raw[name_start .. name_start + name_len];
        if (!validateArchivePath(name)) return error.PathTraversal;

        const data = raw[data_start..data_end];
        if (std.hash.Crc32.hash(data) != expected_crc) return error.CrcMismatch;

        const name_copy = try allocator.dupe(u8, name);
        errdefer allocator.free(name_copy);
        const data_copy = try allocator.dupe(u8, data);
        errdefer allocator.free(data_copy);

        try entries.append(allocator, .{
            .allocator = allocator,
            .name = name_copy,
            .data = data_copy,
        });
        pos = data_end;
    }

    return try entries.toOwnedSlice(allocator);
}

/// Pure-Zig T0 POSIX ustar TAR writer.
pub fn writeTar(allocator: std.mem.Allocator, entries: []const ArchiveEntry) ArchiveError![]u8 {
    var out = std.ArrayListUnmanaged(u8).empty;
    errdefer out.deinit(allocator);

    for (entries) |entry| {
        if (!validateArchivePath(entry.name)) return error.PathTraversal;
        if (entry.name.len > 100) return error.CorruptArchive;

        var hdr: [512]u8 = @splat(0);
        @memcpy(hdr[0..entry.name.len], entry.name);
        @memcpy(hdr[100..108], "0000644\x00");
        @memcpy(hdr[108..116], "0000000\x00");
        @memcpy(hdr[116..124], "0000000\x00");
        _ = std.fmt.bufPrint(hdr[124..136], "{o:0>11}\x00", .{entry.data.len}) catch return error.CorruptArchive;
        @memcpy(hdr[136..148], "00000000000\x00");
        @memset(hdr[148..156], ' ');
        hdr[156] = '0';
        @memcpy(hdr[257..263], "ustar\x00");
        @memcpy(hdr[263..265], "00");

        var cksum: u32 = 0;
        for (hdr) |b| cksum += b;
        _ = std.fmt.bufPrint(hdr[148..156], "{o:0>6}\x00 ", .{cksum}) catch return error.CorruptArchive;

        try out.appendSlice(allocator, &hdr);
        try out.appendSlice(allocator, entry.data);
        const rem = entry.data.len % 512;
        if (rem != 0) {
            for (rem..512) |_| try out.append(allocator, 0);
        }
    }

    // Two 512-byte zero EOF blocks.
    const eof: [1024]u8 = @splat(0);
    try out.appendSlice(allocator, &eof);
    return try out.toOwnedSlice(allocator);
}

test "archive ZIP/CBZ round-trip, path traversal rejection, and zip-bomb guard" {
    const alloc = std.testing.allocator;

    try std.testing.expectError(error.PathTraversal, writeZip(alloc, &.{.{ .name = "../evil.txt", .data = "x" }}));

    const entries = [_]ArchiveEntry{
        .{ .name = "001.png", .data = "png-bytes-1" },
        .{ .name = "ComicInfo.xml", .data = "<ComicInfo/>" },
    };
    const zip_bytes = try writeZip(alloc, &entries);
    defer alloc.free(zip_bytes);

    const decoded = try readZip(alloc, zip_bytes, .{});
    defer {
        for (decoded) |*e| @constCast(e).deinit();
        alloc.free(decoded);
    }
    try std.testing.expectEqual(@as(usize, 2), decoded.len);
    try std.testing.expectEqualStrings("001.png", decoded[0].name);
    try std.testing.expectEqualStrings("png-bytes-1", decoded[0].data);

    try std.testing.expectError(error.ZipBombExceeded, readZip(alloc, zip_bytes, .{ .max_uncompressed_bytes = 10 }));
    try std.testing.expectError(error.TooManyEntries, readZip(alloc, zip_bytes, .{ .max_entry_count = 1 }));

    const tar_bytes = try writeTar(alloc, &entries);
    defer alloc.free(tar_bytes);
    try std.testing.expect(tar_bytes.len >= 2048);
}
