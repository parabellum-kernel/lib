const std = @import("std");
const http = @import("parabellum_http");
const frame = @import("frame.zig");

pub const HeaderField = http.Header;
pub const OwnedHeaderField = http.OwnedHeader;

/// RFC 7541 Appendix A Static Table subset (1-indexed).
const static_table = [_]HeaderField{
    .{ .name = ":authority", .value = "" }, // 1
    .{ .name = ":method", .value = "GET" }, // 2
    .{ .name = ":method", .value = "POST" }, // 3
    .{ .name = ":path", .value = "/" }, // 4
    .{ .name = ":path", .value = "/index.html" }, // 5
    .{ .name = ":scheme", .value = "http" }, // 6
    .{ .name = ":scheme", .value = "https" }, // 7
    .{ .name = ":status", .value = "200" }, // 8
    .{ .name = ":status", .value = "204" }, // 9
    .{ .name = ":status", .value = "206" }, // 10
    .{ .name = ":status", .value = "304" }, // 11
    .{ .name = ":status", .value = "400" }, // 12
    .{ .name = ":status", .value = "404" }, // 13
    .{ .name = ":status", .value = "500" }, // 14
    .{ .name = "accept-charset", .value = "" }, // 15
    .{ .name = "accept-encoding", .value = "gzip, deflate" }, // 16
    .{ .name = "accept-language", .value = "" }, // 17
    .{ .name = "accept-ranges", .value = "" }, // 18
    .{ .name = "accept", .value = "" }, // 19
    .{ .name = "access-control-allow-origin", .value = "" }, // 20
    .{ .name = "age", .value = "" }, // 21
    .{ .name = "allow", .value = "" }, // 22
    .{ .name = "authorization", .value = "" }, // 23
    .{ .name = "cache-control", .value = "" }, // 24
    .{ .name = "content-disposition", .value = "" }, // 25
    .{ .name = "content-encoding", .value = "" }, // 26
    .{ .name = "content-language", .value = "" }, // 27
    .{ .name = "content-length", .value = "" }, // 28
    .{ .name = "content-location", .value = "" }, // 29
    .{ .name = "content-range", .value = "" }, // 30
    .{ .name = "content-type", .value = "" }, // 31
};

/// RFC 7541 HPACK encoder/decoder with static & dynamic table support.
pub const HpackContext = struct {
    allocator: std.mem.Allocator,
    dynamic_table: std.ArrayListUnmanaged(OwnedHeaderField) = .empty,
    dynamic_bytes: usize = 0,
    max_dynamic_bytes: usize = 4096,

    pub fn init(allocator: std.mem.Allocator, max_dynamic_bytes: usize) HpackContext {
        return .{
            .allocator = allocator,
            .max_dynamic_bytes = max_dynamic_bytes,
        };
    }

    pub fn deinit(self: *HpackContext) void {
        for (self.dynamic_table.items) |entry| entry.deinit(self.allocator);
        self.dynamic_table.deinit(self.allocator);
    }

    fn insertDynamic(self: *HpackContext, name: []const u8, value: []const u8) !void {
        const entry_size = name.len + value.len + 32;
        while (self.dynamic_bytes + entry_size > self.max_dynamic_bytes and self.dynamic_table.items.len > 0) {
            const evicted = self.dynamic_table.pop().?;
            self.dynamic_bytes -= (evicted.name.len + evicted.value.len + 32);
            evicted.deinit(self.allocator);
        }
        if (entry_size > self.max_dynamic_bytes) return;
        const n_copy = try self.allocator.dupe(u8, name);
        errdefer self.allocator.free(n_copy);
        const v_copy = try self.allocator.dupe(u8, value);
        errdefer self.allocator.free(v_copy);
        try self.dynamic_table.insert(self.allocator, 0, .{ .name = n_copy, .value = v_copy });
        self.dynamic_bytes += entry_size;
    }

    fn lookupIndex(self: *const HpackContext, idx: usize) ?HeaderField {
        if (idx == 0) return null;
        if (idx <= static_table.len) return static_table[idx - 1];
        const dyn_idx = idx - static_table.len - 1;
        if (dyn_idx >= self.dynamic_table.items.len) return null;
        const d = self.dynamic_table.items[dyn_idx];
        return .{ .name = d.name, .value = d.value };
    }

    fn encodeInt(buf: *std.ArrayListUnmanaged(u8), alloc: std.mem.Allocator, prefix_bits: u4, prefix_mask: u8, val: usize) !void {
        const max_prefix: usize = (@as(usize, 1) << prefix_bits) - 1;
        if (val < max_prefix) {
            try buf.append(alloc, prefix_mask | @as(u8, @intCast(val)));
            return;
        }
        try buf.append(alloc, prefix_mask | @as(u8, @intCast(max_prefix)));
        var rem = val - max_prefix;
        while (rem >= 128) {
            try buf.append(alloc, @as(u8, @intCast((rem & 0x7F) | 0x80)));
            rem >>= 7;
        }
        try buf.append(alloc, @as(u8, @intCast(rem)));
    }

    fn decodeInt(raw: []const u8, pos: *usize, prefix_bits: u4) !usize {
        if (pos.* >= raw.len) return error.InvalidHpack;
        const max_prefix: usize = (@as(usize, 1) << prefix_bits) - 1;
        var val: usize = raw[pos.*] & @as(u8, @intCast(max_prefix));
        pos.* += 1;
        if (val < max_prefix) return val;
        var shift: u6 = 0;
        while (pos.* < raw.len) {
            const b = raw[pos.*];
            pos.* += 1;
            val += (@as(usize, b & 0x7F) << shift);
            if ((b & 0x80) == 0) return val;
            shift +|= 7;
        }
        return error.InvalidHpack;
    }

    fn encodeString(buf: *std.ArrayListUnmanaged(u8), alloc: std.mem.Allocator, s: []const u8) !void {
        try encodeInt(buf, alloc, 7, 0x00, s.len);
        try buf.appendSlice(alloc, s);
    }

    fn decodeString(raw: []const u8, pos: *usize) ![]const u8 {
        if (pos.* >= raw.len) return error.InvalidHpack;
        const huffman = (raw[pos.*] & 0x80) != 0;
        if (huffman) return error.HuffmanNotSupported;
        const len = try decodeInt(raw, pos, 7);
        if (pos.* + len > raw.len) return error.InvalidHpack;
        const s = raw[pos.* .. pos.* + len];
        pos.* += len;
        return s;
    }

    pub fn encodeHeaders(self: *HpackContext, headers: []const HeaderField) ![]u8 {
        var out = std.ArrayListUnmanaged(u8).empty;
        errdefer out.deinit(self.allocator);

        for (headers) |h| {
            var matched_exact: ?usize = null;
            for (static_table, 0..) |st, i| {
                if (std.mem.eql(u8, st.name, h.name) and std.mem.eql(u8, st.value, h.value)) {
                    matched_exact = i + 1;
                    break;
                }
            }
            if (matched_exact) |idx| {
                try encodeInt(&out, self.allocator, 7, 0x80, idx);
                continue;
            }
            // Literal Header Field with Incremental Indexing (prefix 0x40, 6-bit index 0).
            try out.append(self.allocator, 0x40);
            try encodeString(&out, self.allocator, h.name);
            try encodeString(&out, self.allocator, h.value);
            try self.insertDynamic(h.name, h.value);
        }
        return try out.toOwnedSlice(self.allocator);
    }

    pub fn decodeHeaders(self: *HpackContext, raw: []const u8) ![]OwnedHeaderField {
        var out = std.ArrayListUnmanaged(OwnedHeaderField).empty;
        errdefer {
            for (out.items) |h| h.deinit(self.allocator);
            out.deinit(self.allocator);
        }

        var pos: usize = 0;
        while (pos < raw.len) {
            const b = raw[pos];
            if ((b & 0x80) != 0) {
                const idx = try decodeInt(raw, &pos, 7);
                const field = self.lookupIndex(idx) orelse return error.InvalidHpackIndex;
                const n_copy = try self.allocator.dupe(u8, field.name);
                errdefer self.allocator.free(n_copy);
                const v_copy = try self.allocator.dupe(u8, field.value);
                errdefer self.allocator.free(v_copy);
                try out.append(self.allocator, .{ .name = n_copy, .value = v_copy });
            } else if ((b & 0x40) != 0) {
                const name_idx = try decodeInt(raw, &pos, 6);
                const name = if (name_idx == 0)
                    try decodeString(raw, &pos)
                else
                    (self.lookupIndex(name_idx) orelse return error.InvalidHpackIndex).name;
                const val = try decodeString(raw, &pos);
                try self.insertDynamic(name, val);
                const n_copy = try self.allocator.dupe(u8, name);
                errdefer self.allocator.free(n_copy);
                const v_copy = try self.allocator.dupe(u8, val);
                errdefer self.allocator.free(v_copy);
                try out.append(self.allocator, .{ .name = n_copy, .value = v_copy });
            } else {
                // Literal without indexing / never indexed.
                const name_idx = try decodeInt(raw, &pos, 4);
                const name = if (name_idx == 0)
                    try decodeString(raw, &pos)
                else
                    (self.lookupIndex(name_idx) orelse return error.InvalidHpackIndex).name;
                const val = try decodeString(raw, &pos);
                const n_copy = try self.allocator.dupe(u8, name);
                errdefer self.allocator.free(n_copy);
                const v_copy = try self.allocator.dupe(u8, val);
                errdefer self.allocator.free(v_copy);
                try out.append(self.allocator, .{ .name = n_copy, .value = v_copy });
            }
        }
        return try out.toOwnedSlice(self.allocator);
    }
};

test "HTTP/2 frame and HPACK header round-trip" {
    const alloc = std.testing.allocator;

    var enc_ctx = HpackContext.init(alloc, 4096);
    defer enc_ctx.deinit();
    var dec_ctx = HpackContext.init(alloc, 4096);
    defer dec_ctx.deinit();

    const headers = [_]HeaderField{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/v1/manga" },
        .{ .name = "x-custom", .value = "parabellum" },
    };

    const hpack_bytes = try enc_ctx.encodeHeaders(&headers);
    defer alloc.free(hpack_bytes);

    const frame_bytes = try frame.encodeFrame(alloc, .{
        .length = @intCast(hpack_bytes.len),
        .frame_type = .headers,
        .flags = 0x05, // END_STREAM | END_HEADERS
        .stream_id = 1,
    }, hpack_bytes);
    defer alloc.free(frame_bytes);

    const dec_frame = try frame.decodeFrame(frame_bytes);
    try std.testing.expectEqual(frame.FrameType.headers, dec_frame.header.frame_type);
    try std.testing.expectEqual(@as(u31, 1), dec_frame.header.stream_id);

    const dec_headers = try dec_ctx.decodeHeaders(dec_frame.payload);
    defer http.freeOwnedHeaders(alloc, dec_headers);

    try std.testing.expectEqual(@as(usize, 4), dec_headers.len);
    try std.testing.expectEqualStrings(":path", dec_headers[2].name);
    try std.testing.expectEqualStrings("/v1/manga", dec_headers[2].value);
    try std.testing.expectEqualStrings("x-custom", dec_headers[3].name);
    try std.testing.expectEqualStrings("parabellum", dec_headers[3].value);
}
