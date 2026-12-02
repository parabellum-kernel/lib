pub const writer = @import("writer.zig");
pub const reader = @import("reader.zig");
pub const archive = @import("archive.zig");
pub const c = @import("c.zig").c;

pub const CompressionLevel = writer.CompressionLevel;
pub const ZipError = writer.ZipError;
pub const ZipArchiveWriter = writer.ZipArchiveWriter;
pub const ZipArchiveReader = reader.ZipArchiveReader;

pub const ArchiveEntry = archive.ArchiveEntry;
pub const OwnedArchiveEntry = archive.OwnedArchiveEntry;
pub const ArchiveLimits = archive.ArchiveLimits;
pub const ArchiveError = archive.ArchiveError;
pub const validateArchivePath = archive.validateArchivePath;
pub const writeZipStored = archive.writeZip;
pub const readZipStored = archive.readZip;
pub const writeTar = archive.writeTar;

test {
    _ = archive;
}
