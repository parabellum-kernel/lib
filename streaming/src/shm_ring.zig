const std = @import("std");
const builtin = @import("builtin");

pub const SHM_RING_MAGIC: u32 = 0x50425352; // "PBSR"
pub const HEADER_SIZE: usize = 128;

pub const RingEvents = struct {
    pub const READABLE: u32 = 1 << 0;
    pub const WRITABLE: u32 = 1 << 1;
    pub const EOS: u32 = 1 << 2;
    pub const CANCELLED: u32 = 1 << 3;
    pub const ABORTED: u32 = 1 << 4;
};

pub const ProducerState = enum(u32) {
    open = 0,
    eos = 1,
    aborted = 2,
};

pub const ConsumerState = enum(u32) {
    open = 0,
    cancelled = 1,
};

pub const StreamPriority = enum(u8) {
    interactive = 0,
    bulk = 1,
};

pub const SizingDefaults = struct {
    chunk_size: u32,
    ring_capacity: u32,
};

pub fn defaultSizing(priority: StreamPriority) SizingDefaults {
    return switch (priority) {
        .interactive => .{ .chunk_size = 64 * 1024, .ring_capacity = 1024 * 1024 },
        .bulk => .{ .chunk_size = 256 * 1024, .ring_capacity = 4 * 1024 * 1024 },
    };
}

/// Cache-line separated shared-memory ring header (128 bytes total).
/// Cache line 0 (0..63) is producer-owned; Cache line 1 (64..127) is consumer/control.
pub const ShmRingHeader = extern struct {
    // Cache line 0 (0..63)
    magic: u32 = SHM_RING_MAGIC,
    capacity: u32 = 0,
    generation: u32 = 0,
    flags: u32 = 0,
    write_head: u64 = 0,
    _pad0: [40]u8 = @splat(0),

    // Cache line 1 (64..127)
    read_tail: u64 = 0,
    producer_closed: u32 = 0,
    consumer_cancelled: u32 = 0,
    abort_error_code: i32 = 0,
    cancel_reason: u32 = 0,
    _pad1: [40]u8 = @splat(0),
};

comptime {
    std.debug.assert(@sizeOf(ShmRingHeader) == HEADER_SIZE);
    std.debug.assert(@offsetOf(ShmRingHeader, "write_head") == 16);
    std.debug.assert(@offsetOf(ShmRingHeader, "read_tail") == 64);
    std.debug.assert(@offsetOf(ShmRingHeader, "producer_closed") == 72);
    std.debug.assert(@offsetOf(ShmRingHeader, "consumer_cancelled") == 76);
    std.debug.assert(@offsetOf(ShmRingHeader, "abort_error_code") == 80);
    std.debug.assert(@offsetOf(ShmRingHeader, "cancel_reason") == 84);
}

pub const WriteOutcome = union(enum) {
    wrote: usize,
    would_block,
    cancelled: u32,
    closed,
    corrupted,
};

pub const ReadOutcome = union(enum) {
    read: usize,
    would_block,
    eos,
    aborted: i32,
    cancelled: u32,
    corrupted,
};

const Backing = union(enum) {
    in_memory: struct {
        allocator: std.mem.Allocator,
        buf: []align(64) u8,
    },
    memfd: struct {
        fd: std.posix.fd_t,
        mapped: []align(std.heap.page_size_min) u8,
        owns_fd: bool,
    },
};

/// Hardened SPSC lock-free shared-memory ring buffer.
/// Supports Linux `memfd_create` with mandatory sealing (`F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`)
/// and in-memory backing for cross-OS / deterministic simulation.
pub const ShmRing = struct {
    header: *ShmRingHeader,
    data: []u8,
    capacity: u32,
    backing: Backing,

    pub fn initInMemory(allocator: std.mem.Allocator, capacity: u32, generation: u32) !ShmRing {
        if (capacity == 0 or !std.math.isPowerOfTwo(capacity)) {
            return error.InvalidCapacity;
        }
        const total_len = HEADER_SIZE + @as(usize, capacity);
        const buf = try allocator.alignedAlloc(u8, .@"64", total_len);
        @memset(buf, 0);

        const hdr: *ShmRingHeader = @ptrCast(buf.ptr);
        hdr.* = .{
            .magic = SHM_RING_MAGIC,
            .capacity = capacity,
            .generation = generation,
        };

        return .{
            .header = hdr,
            .data = buf[HEADER_SIZE..total_len],
            .capacity = capacity,
            .backing = .{
                .in_memory = .{
                    .allocator = allocator,
                    .buf = buf,
                },
            },
        };
    }

    /// Allocates a sealed Linux `memfd_create` shared-memory ring.
    /// Applies `F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL` before returning.
    pub fn initMemfd(capacity: u32, generation: u32) !ShmRing {
        if (builtin.os.tag != .linux) return error.NotSupported;
        if (capacity == 0 or !std.math.isPowerOfTwo(capacity)) {
            return error.InvalidCapacity;
        }

        const total_len = HEADER_SIZE + @as(usize, capacity);
        const mfd_flags: u32 = std.os.linux.MFD.CLOEXEC | std.os.linux.MFD.ALLOW_SEALING;
        const fd = try std.posix.memfd_create("pb_shm_ring", mfd_flags);
        errdefer _ = std.os.linux.close(fd);

        const ftrunc_rc = std.os.linux.ftruncate(fd, @intCast(total_len));
        if (std.os.linux.errno(ftrunc_rc) != .SUCCESS) {
            return error.FtruncateFailed;
        }

        const seals: usize = std.os.linux.F.SEAL_SHRINK | std.os.linux.F.SEAL_GROW | std.os.linux.F.SEAL_SEAL;
        const seal_rc = std.os.linux.fcntl(fd, std.os.linux.F.ADD_SEALS, seals);
        if (std.os.linux.errno(seal_rc) != .SUCCESS) {
            return error.SealFailed;
        }

        const mapped = try std.posix.mmap(
            null,
            total_len,
            .{ .READ = true, .WRITE = true },
            .{ .TYPE = .SHARED },
            fd,
            0,
        );
        errdefer std.posix.munmap(mapped);

        const hdr: *ShmRingHeader = @ptrCast(@alignCast(mapped.ptr));
        hdr.* = .{
            .magic = SHM_RING_MAGIC,
            .capacity = capacity,
            .generation = generation,
        };

        return .{
            .header = hdr,
            .data = mapped[HEADER_SIZE..total_len],
            .capacity = capacity,
            .backing = .{
                .memfd = .{
                    .fd = fd,
                    .mapped = mapped,
                    .owns_fd = true,
                },
            },
        };
    }

    pub fn getFd(self: *const ShmRing) ?std.posix.fd_t {
        return switch (self.backing) {
            .memfd => |m| m.fd,
            .in_memory => null,
        };
    }

    pub fn getMemfdSeals(fd: std.posix.fd_t) !usize {
        if (builtin.os.tag != .linux) return error.NotSupported;
        const rc = std.os.linux.fcntl(fd, std.os.linux.F.GET_SEALS, 0);
        if (std.os.linux.errno(rc) != .SUCCESS) return error.FcntlFailed;
        return rc;
    }

    pub fn deinit(self: *ShmRing) void {
        switch (self.backing) {
            .in_memory => |m| m.allocator.free(m.buf),
            .memfd => |m| {
                std.posix.munmap(m.mapped);
                if (m.owns_fd and builtin.os.tag == .linux) {
                    _ = std.os.linux.close(m.fd);
                }
            },
        }
    }

    /// TOCTOU-safe producer write: loads `read_tail` once into a local register
    /// and signals abort if an untrusted peer corrupted the index (`used > capacity`).
    pub fn write(self: *ShmRing, bytes: []const u8, corrupt_abort_code: i32) WriteOutcome {
        if (@atomicLoad(u32, &self.header.consumer_cancelled, .acquire) != 0) {
            const reason = @atomicLoad(u32, &self.header.cancel_reason, .acquire);
            return .{ .cancelled = reason };
        }
        if (@atomicLoad(u32, &self.header.producer_closed, .acquire) != 0) {
            return .closed;
        }

        const cap: u64 = self.capacity;
        const head = @atomicLoad(u64, &self.header.write_head, .monotonic);
        const tail = @atomicLoad(u64, &self.header.read_tail, .acquire);

        const used = head -% tail;
        if (used > cap) {
            self.signalAbort(corrupt_abort_code);
            return .corrupted;
        }

        const free = cap - used;
        if (free == 0) return .would_block;
        if (bytes.len == 0) return .{ .wrote = 0 };

        const to_write: usize = @intCast(@min(@as(u64, bytes.len), free));
        const mask: u64 = cap - 1;
        const start_idx: usize = @intCast(head & mask);
        const first_part = @min(to_write, @as(usize, self.capacity) - start_idx);
        @memcpy(self.data[start_idx .. start_idx + first_part], bytes[0..first_part]);
        if (to_write > first_part) {
            const rem = to_write - first_part;
            @memcpy(self.data[0..rem], bytes[first_part..to_write]);
        }

        @atomicStore(u64, &self.header.write_head, head +% to_write, .release);
        return .{ .wrote = to_write };
    }

    /// TOCTOU-safe consumer read: loads `write_head` once into a local register
    /// and signals abort if an untrusted peer corrupted the index (`avail > capacity`).
    pub fn read(self: *ShmRing, out_buf: []u8, corrupt_abort_code: i32) ReadOutcome {
        const cap: u64 = self.capacity;
        const tail = @atomicLoad(u64, &self.header.read_tail, .monotonic);
        const head = @atomicLoad(u64, &self.header.write_head, .acquire);

        const avail = head -% tail;
        if (avail > cap) {
            self.signalAbort(corrupt_abort_code);
            return .corrupted;
        }

        if (avail == 0) {
            const p_state = @atomicLoad(u32, &self.header.producer_closed, .acquire);
            if (p_state == @intFromEnum(ProducerState.eos)) return .eos;
            if (p_state == @intFromEnum(ProducerState.aborted)) {
                const raw_code = @atomicLoad(i32, &self.header.abort_error_code, .acquire);
                return .{ .aborted = raw_code };
            }
            if (@atomicLoad(u32, &self.header.consumer_cancelled, .acquire) != 0) {
                const reason = @atomicLoad(u32, &self.header.cancel_reason, .acquire);
                return .{ .cancelled = reason };
            }
            return .would_block;
        }

        if (out_buf.len == 0) return .{ .read = 0 };

        const to_read: usize = @intCast(@min(@as(u64, out_buf.len), avail));
        const mask: u64 = cap - 1;
        const start_idx: usize = @intCast(tail & mask);
        const first_part = @min(to_read, @as(usize, self.capacity) - start_idx);
        @memcpy(out_buf[0..first_part], self.data[start_idx .. start_idx + first_part]);
        if (to_read > first_part) {
            const rem = to_read - first_part;
            @memcpy(out_buf[first_part..to_read], self.data[0..rem]);
        }

        @atomicStore(u64, &self.header.read_tail, tail +% to_read, .release);
        return .{ .read = to_read };
    }

    pub fn signalEos(self: *ShmRing) void {
        _ = @cmpxchgStrong(
            u32,
            &self.header.producer_closed,
            @intFromEnum(ProducerState.open),
            @intFromEnum(ProducerState.eos),
            .acq_rel,
            .acquire,
        );
    }

    pub fn signalAbort(self: *ShmRing, err_code: i32) void {
        @atomicStore(i32, &self.header.abort_error_code, err_code, .release);
        @atomicStore(u32, &self.header.producer_closed, @intFromEnum(ProducerState.aborted), .release);
    }

    pub fn signalCancel(self: *ShmRing, reason: u32) void {
        @atomicStore(u32, &self.header.cancel_reason, reason, .release);
        @atomicStore(u32, &self.header.consumer_cancelled, @intFromEnum(ConsumerState.cancelled), .release);
    }

    pub fn lagBytes(self: *const ShmRing) u64 {
        const head = @atomicLoad(u64, &self.header.write_head, .acquire);
        const tail = @atomicLoad(u64, &self.header.read_tail, .acquire);
        const diff = head -% tail;
        return if (diff > self.capacity) self.capacity else diff;
    }

    pub fn pollEvents(self: *const ShmRing) u32 {
        var events: u32 = 0;
        const head = @atomicLoad(u64, &self.header.write_head, .acquire);
        const tail = @atomicLoad(u64, &self.header.read_tail, .acquire);
        const diff = head -% tail;

        if (diff <= self.capacity) {
            if (diff > 0) events |= RingEvents.READABLE;
            if (diff < self.capacity) events |= RingEvents.WRITABLE;
        } else {
            events |= RingEvents.ABORTED;
        }

        const p_state = @atomicLoad(u32, &self.header.producer_closed, .acquire);
        if (p_state == @intFromEnum(ProducerState.eos)) events |= RingEvents.EOS;
        if (p_state == @intFromEnum(ProducerState.aborted)) events |= RingEvents.ABORTED;
        if (@atomicLoad(u32, &self.header.consumer_cancelled, .acquire) != 0) events |= RingEvents.CANCELLED;
        return events;
    }
};

/// Multi-cursor 1-to-N ring buffer supporting up to `MAX_CONSUMERS` independent readers.
pub const Shared1toNRing = struct {
    pub const MAX_CONSUMERS: usize = 8;

    allocator: std.mem.Allocator,
    data: []u8,
    capacity: u32,
    write_head: u64 = 0,
    read_tails: [MAX_CONSUMERS]u64 = @splat(0),
    consumer_count: usize,

    pub fn init(allocator: std.mem.Allocator, capacity: u32, consumer_count: usize) !Shared1toNRing {
        if (consumer_count == 0 or consumer_count > MAX_CONSUMERS) return error.InvalidConsumerCount;
        if (capacity == 0 or !std.math.isPowerOfTwo(capacity)) return error.InvalidCapacity;
        return .{
            .allocator = allocator,
            .data = try allocator.alloc(u8, capacity),
            .capacity = capacity,
            .consumer_count = consumer_count,
        };
    }

    pub fn deinit(self: *Shared1toNRing) void {
        self.allocator.free(self.data);
    }

    pub fn write(self: *Shared1toNRing, bytes: []const u8) usize {
        var min_tail: u64 = self.write_head;
        for (0..self.consumer_count) |i| {
            min_tail = @min(min_tail, self.read_tails[i]);
        }
        const used = self.write_head - min_tail;
        const free = self.capacity - used;
        const n: usize = @intCast(@min(@as(u64, bytes.len), free));
        const mask: u64 = self.capacity - 1;
        for (0..n) |i| {
            self.data[@intCast((self.write_head + i) & mask)] = bytes[i];
        }
        self.write_head += n;
        return n;
    }

    pub fn readForConsumer(self: *Shared1toNRing, consumer_idx: usize, out: []u8) usize {
        const tail = self.read_tails[consumer_idx];
        const avail = self.write_head - tail;
        const n: usize = @intCast(@min(@as(u64, out.len), avail));
        const mask: u64 = self.capacity - 1;
        for (0..n) |i| {
            out[i] = self.data[@intCast((tail + i) & mask)];
        }
        self.read_tails[consumer_idx] += n;
        return n;
    }
};

test "ShmRing in-memory wrap-around read/write and lag" {
    const alloc = std.testing.allocator;
    var ring = try ShmRing.initInMemory(alloc, 64, 1);
    defer ring.deinit();

    const msg1 = "0123456789abcdef0123456789abcdef0123456789abcdef"; // 48 bytes
    try std.testing.expectEqual(WriteOutcome{ .wrote = 48 }, ring.write(msg1, -1));
    try std.testing.expectEqual(@as(u64, 48), ring.lagBytes());

    var out: [32]u8 = undefined;
    try std.testing.expectEqual(ReadOutcome{ .read = 32 }, ring.read(&out, -1));
    try std.testing.expectEqualStrings(msg1[0..32], &out);
    try std.testing.expectEqual(@as(u64, 16), ring.lagBytes());

    const msg2 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcd";
    try std.testing.expectEqual(WriteOutcome{ .wrote = 40 }, ring.write(msg2, -1));
    try std.testing.expectEqual(@as(u64, 56), ring.lagBytes());

    var out2: [56]u8 = undefined;
    try std.testing.expectEqual(ReadOutcome{ .read = 56 }, ring.read(&out2, -1));
    try std.testing.expectEqualStrings(msg1[32..48], out2[0..16]);
    try std.testing.expectEqualStrings(msg2, out2[16..56]);
    try std.testing.expectEqual(@as(u64, 0), ring.lagBytes());
}

test "ShmRing Linux memfd_create sealing" {
    if (builtin.os.tag != .linux) return;

    var ring = try ShmRing.initMemfd(4096, 1);
    defer ring.deinit();

    const fd = ring.getFd().?;
    const seals = try ShmRing.getMemfdSeals(fd);
    const expected = std.os.linux.F.SEAL_SHRINK | std.os.linux.F.SEAL_GROW | std.os.linux.F.SEAL_SEAL;
    try std.testing.expect((seals & expected) == expected);

    try std.testing.expectEqual(WriteOutcome{ .wrote = 5 }, ring.write("hello", -1));
    var buf: [5]u8 = undefined;
    try std.testing.expectEqual(ReadOutcome{ .read = 5 }, ring.read(&buf, -1));
    try std.testing.expectEqualStrings("hello", &buf);
}
