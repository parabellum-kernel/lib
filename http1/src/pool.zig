/// Metadata for an HTTP/1.1 keep-alive connection pool slot.
pub const PoolEntry = struct {
    host: []const u8,
    port: u16,
    in_use: bool = false,
};
