const std = @import("std");

pub const MAGIC: u32 = 0x5042574C; // "PBWL"
pub const HEADER_SIZE: usize = 4 + 8 + 2 + 4 + 4; // 22 bytes

pub const SyncMode = enum {
    sync,
    buffered,
};

pub const ReplayStats = struct {
    frames_replayed: u64 = 0,
    last_seq: u64 = 0,
    valid_bytes: usize = 0,
    truncated_tail_bytes: usize = 0,
};

/// Abstract storage backend for the WAL so unit tests and DST can inject
/// `SimWalBacking` (simulating torn writes and partial fsyncs) while
/// production uses OS file I/O.
pub const WalBacking = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        append: *const fn (ptr: *anyopaque, data: []const u8) anyerror!void,
        sync: *const fn (ptr: *anyopaque) anyerror!void,
        readAll: *const fn (ptr: *anyopaque, allocator: std.mem.Allocator) anyerror![]u8,
        truncate: *const fn (ptr: *anyopaque, new_len: usize) anyerror!void,
        deinit: *const fn (ptr: *anyopaque) void,
    };

    pub fn append(self: WalBacking, data: []const u8) !void {
        return self.vtable.append(self.ptr, data);
    }

    pub fn sync(self: WalBacking) !void {
        return self.vtable.sync(self.ptr);
    }

    pub fn readAll(self: WalBacking, allocator: std.mem.Allocator) ![]u8 {
        return self.vtable.readAll(self.ptr, allocator);
    }

    pub fn truncate(self: WalBacking, new_len: usize) !void {
        return self.vtable.truncate(self.ptr, new_len);
    }

    pub fn deinit(self: WalBacking) void {
        self.vtable.deinit(self.ptr);
    }
};

/// In-memory deterministic WAL backing for unit tests and DST fault injection.
pub const SimWalBacking = struct {
    allocator: std.mem.Allocator,
    buf: std.ArrayListUnmanaged(u8) = .empty,
    sync_count: u64 = 0,

    pub fn init(allocator: std.mem.Allocator) !*SimWalBacking {
        const self = try allocator.create(SimWalBacking);
        self.* = .{ .allocator = allocator };
        return self;
    }

    pub fn deinit(self: *SimWalBacking) void {
        self.buf.deinit(self.allocator);
        self.allocator.destroy(self);
    }

    pub fn backing(self: *SimWalBacking) WalBacking {
        return .{ .ptr = self, .vtable = &vtable };
    }

    pub fn appendCorruptBytes(self: *SimWalBacking, bytes: []const u8) !void {
        try self.buf.appendSlice(self.allocator, bytes);
    }

    const vtable = WalBacking.VTable{
        .append = appendImpl,
        .sync = syncImpl,
        .readAll = readAllImpl,
        .truncate = truncateImpl,
        .deinit = deinitImpl,
    };

    fn appendImpl(ptr: *anyopaque, data: []const u8) !void {
        const self: *SimWalBacking = @ptrCast(@alignCast(ptr));
        try self.buf.appendSlice(self.allocator, data);
    }

    fn syncImpl(ptr: *anyopaque) !void {
        const self: *SimWalBacking = @ptrCast(@alignCast(ptr));
        self.sync_count += 1;
    }

    fn readAllImpl(ptr: *anyopaque, allocator: std.mem.Allocator) ![]u8 {
        const self: *SimWalBacking = @ptrCast(@alignCast(ptr));
        return allocator.dupe(u8, self.buf.items);
    }

    fn truncateImpl(ptr: *anyopaque, new_len: usize) !void {
        const self: *SimWalBacking = @ptrCast(@alignCast(ptr));
        if (new_len < self.buf.items.len) {
            self.buf.shrinkRetainingCapacity(new_len);
        }
    }

    fn deinitImpl(ptr: *anyopaque) void {
        const self: *SimWalBacking = @ptrCast(@alignCast(ptr));
        self.deinit();
    }
};

/// POSIX file-backed WAL storage for production durability.
pub const FileWalBacking = struct {
    allocator: std.mem.Allocator,
    fd: std.posix.fd_t,

    pub fn open(allocator: std.mem.Allocator, path: []const u8) !*FileWalBacking {
        const fd = try std.posix.open(path, .{
            .ACCMODE = .RDWR,
            .CREAT = true,
            .APPEND = false,
        }, 0o644);
        errdefer std.posix.close(fd);
        const self = try allocator.create(FileWalBacking);
        self.* = .{ .allocator = allocator, .fd = fd };
        return self;
    }

    pub fn deinit(self: *FileWalBacking) void {
        std.posix.close(self.fd);
        self.allocator.destroy(self);
    }

    pub fn backing(self: *FileWalBacking) WalBacking {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable = WalBacking.VTable{
        .append = appendImpl,
        .sync = syncImpl,
        .readAll = readAllImpl,
        .truncate = truncateImpl,
        .deinit = deinitImpl,
    };

    fn appendImpl(ptr: *anyopaque, data: []const u8) !void {
        const self: *FileWalBacking = @ptrCast(@alignCast(ptr));
        _ = try std.posix.lseek_SET(self.fd, 0);
        const st = try std.posix.fstat(self.fd);
        const end_off: u64 = @intCast(st.size);
        try std.posix.lseek_SET(self.fd, end_off);
        var written: usize = 0;
        while (written < data.len) {
            written += try std.posix.write(self.fd, data[written..]);
        }
    }

    fn syncImpl(ptr: *anyopaque) !void {
        const self: *FileWalBacking = @ptrCast(@alignCast(ptr));
        try std.posix.fsync(self.fd);
    }

    fn readAllImpl(ptr: *anyopaque, allocator: std.mem.Allocator) ![]u8 {
        const self: *FileWalBacking = @ptrCast(@alignCast(ptr));
        const st = try std.posix.fstat(self.fd);
        const size: usize = @intCast(st.size);
        const buf = try allocator.alloc(u8, size);
        errdefer allocator.free(buf);
        try std.posix.lseek_SET(self.fd, 0);
        var off: usize = 0;
        while (off < size) {
            const n = try std.posix.read(self.fd, buf[off..]);
            if (n == 0) break;
            off += n;
        }
        return buf[0..off];
    }

    fn truncateImpl(ptr: *anyopaque, new_len: usize) !void {
        const self: *FileWalBacking = @ptrCast(@alignCast(ptr));
        try std.posix.ftruncate(self.fd, @intCast(new_len));
    }

    fn deinitImpl(ptr: *anyopaque) void {
        const self: *FileWalBacking = @ptrCast(@alignCast(ptr));
        self.deinit();
    }
};

pub fn computeFrameCrc(seq: u64, record_type: u16, payload_len: u32, payload: []const u8) u32 {
    var hasher = std.hash.crc.@"CRC-32/ISCSI".init();
    var hdr_fields: [14]u8 = undefined;
    std.mem.writeInt(u64, hdr_fields[0..8], seq, .little);
    std.mem.writeInt(u16, hdr_fields[8..10], record_type, .little);
    std.mem.writeInt(u32, hdr_fields[10..14], payload_len, .little);
    hasher.update(&hdr_fields);
    hasher.update(payload);
    return hasher.final();
}

pub const ParsedFrame = struct {
    seq: u64,
    record_type: u16,
    payload: []const u8,
    total_len: usize,
};

pub fn tryParseFrame(slice: []const u8, expected_magic: u32) ?ParsedFrame {
    if (slice.len < HEADER_SIZE) return null;
    const magic = std.mem.readInt(u32, slice[0..4], .little);
    if (magic != expected_magic) return null;

    const seq = std.mem.readInt(u64, slice[4..12], .little);
    const rt_raw = std.mem.readInt(u16, slice[12..14], .little);
    const payload_len = std.mem.readInt(u32, slice[14..18], .little);
    const expected_crc = std.mem.readInt(u32, slice[18..22], .little);

    const total_len = HEADER_SIZE + @as(usize, payload_len);
    if (total_len > slice.len) return null;

    const payload = slice[HEADER_SIZE..total_len];
    const actual_crc = computeFrameCrc(seq, rt_raw, payload_len, payload);
    if (actual_crc != expected_crc) return null;

    return .{
        .seq = seq,
        .record_type = rt_raw,
        .payload = payload,
        .total_len = total_len,
    };
}

fn hasLaterValidFrame(data: []const u8, from_offset: usize, expected_magic: u32) bool {
    var scan = from_offset + 1;
    while (scan + HEADER_SIZE <= data.len) : (scan += 1) {
        if (tryParseFrame(data[scan..], expected_magic) != null) return true;
    }
    return false;
}

/// Domain-agnostic checksummed append-only Write-Ahead Log with torn-tail recovery.
pub const Wal = struct {
    allocator: std.mem.Allocator,
    backing: WalBacking,
    magic: u32 = MAGIC,
    next_seq: u64 = 1,

    pub fn init(allocator: std.mem.Allocator, backing: WalBacking) Wal {
        return .{
            .allocator = allocator,
            .backing = backing,
        };
    }

    pub fn initWithMagic(allocator: std.mem.Allocator, backing: WalBacking, magic: u32) Wal {
        return .{
            .allocator = allocator,
            .backing = backing,
            .magic = magic,
        };
    }

    pub fn append(self: *Wal, record_type: u16, payload: []const u8, sync_mode: SyncMode) !u64 {
        const seq = self.next_seq;
        const payload_len: u32 = @intCast(payload.len);
        const crc = computeFrameCrc(seq, record_type, payload_len, payload);

        const frame = try self.allocator.alloc(u8, HEADER_SIZE + payload.len);
        defer self.allocator.free(frame);

        std.mem.writeInt(u32, frame[0..4], self.magic, .little);
        std.mem.writeInt(u64, frame[4..12], seq, .little);
        std.mem.writeInt(u16, frame[12..14], record_type, .little);
        std.mem.writeInt(u32, frame[14..18], payload_len, .little);
        std.mem.writeInt(u32, frame[18..22], crc, .little);
        @memcpy(frame[HEADER_SIZE..], payload);

        try self.backing.append(frame);
        if (sync_mode == .sync) {
            try self.backing.sync();
        }
        self.next_seq += 1;
        return seq;
    }

    pub fn replay(
        self: *Wal,
        ctx: *anyopaque,
        visitor_fn: *const fn (ctx: *anyopaque, seq: u64, record_type: u16, payload: []const u8) anyerror!void,
    ) !ReplayStats {
        const data = try self.backing.readAll(self.allocator);
        defer self.allocator.free(data);

        var stats = ReplayStats{};
        var offset: usize = 0;

        while (offset < data.len) {
            if (tryParseFrame(data[offset..], self.magic)) |frame| {
                try visitor_fn(ctx, frame.seq, frame.record_type, frame.payload);
                stats.frames_replayed += 1;
                stats.last_seq = frame.seq;
                offset += frame.total_len;
                stats.valid_bytes = offset;
            } else {
                if (hasLaterValidFrame(data, offset, self.magic)) {
                    return error.CorruptMiddleFrame;
                }
                const tail_bytes = data.len - offset;
                try self.backing.truncate(offset);
                stats.truncated_tail_bytes = tail_bytes;
                break;
            }
        }

        if (stats.last_seq >= self.next_seq) {
            self.next_seq = stats.last_seq + 1;
        }
        return stats;
    }
};

test "WAL torn-write recovery preserves 50 frames and truncates 11 corrupt tail bytes" {
    const alloc = std.testing.allocator;
    const sim = try SimWalBacking.init(alloc);
    defer sim.deinit();

    var wal = Wal.init(alloc, sim.backing());
    var i: usize = 0;
    while (i < 50) : (i += 1) {
        var msg: [32]u8 = undefined;
        const slice = try std.fmt.bufPrint(&msg, "frame-{d}", .{i});
        const seq = try wal.append(1, slice, .sync);
        try std.testing.expectEqual(@as(u64, i + 1), seq);
    }
    try std.testing.expectEqual(@as(u64, 50), sim.sync_count);

    // Simulate mid-write crash with 11 corrupt tail bytes.
    try sim.appendCorruptBytes(&[_]u8{ 0x4C, 0x57, 0x42, 0x50, 0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03 });

    const VisitorCtx = struct {
        count: usize = 0,
        fn visit(ptr: *anyopaque, seq: u64, rt: u16, payload: []const u8) !void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.count += 1;
            try std.testing.expectEqual(@as(u64, self.count), seq);
            try std.testing.expectEqual(@as(u16, 1), rt);
            try std.testing.expect(std.mem.startsWith(u8, payload, "frame-"));
        }
    };

    var vctx = VisitorCtx{};
    const stats = try wal.replay(&vctx, VisitorCtx.visit);
    try std.testing.expectEqual(@as(u64, 50), stats.frames_replayed);
    try std.testing.expectEqual(@as(usize, 50), vctx.count);
    try std.testing.expectEqual(@as(usize, 11), stats.truncated_tail_bytes);

    // Replaying again should see 0 truncated tail bytes.
    var vctx2 = VisitorCtx{};
    const stats2 = try wal.replay(&vctx2, VisitorCtx.visit);
    try std.testing.expectEqual(@as(u64, 50), stats2.frames_replayed);
    try std.testing.expectEqual(@as(usize, 0), stats2.truncated_tail_bytes);
}

test "WAL corrupt middle frame returns error.CorruptMiddleFrame" {
    const alloc = std.testing.allocator;
    const sim = try SimWalBacking.init(alloc);
    defer sim.deinit();

    var wal = Wal.init(alloc, sim.backing());
    _ = try wal.append(2, "first", .buffered);
    _ = try wal.append(3, "second", .buffered);
    _ = try wal.append(5, "third", .sync);

    // Flip 1 byte in the middle frame payload.
    sim.buf.items[HEADER_SIZE + 5 + HEADER_SIZE] ^= 0xFF;

    const Dummy = struct {
        fn visit(_: *anyopaque, _: u64, _: u16, _: []const u8) !void {}
    };
    var dummy: u8 = 0;
    try std.testing.expectError(error.CorruptMiddleFrame, wal.replay(&dummy, Dummy.visit));
}
