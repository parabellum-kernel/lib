const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const sql_mod = b.addModule("parabellum_sql", .{
        .root_source_file = b.path("sql/src/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    const sqlite_c = b.addTranslateC(.{
        .root_source_file = b.path("sqlite/c/sqlite3_c.h"),
        .target = target,
        .optimize = optimize,
    });
    sqlite_c.linkSystemLibrary("sqlite3", .{});

    const sqlite_mod = b.addModule("parabellum_sqlite", .{
        .root_source_file = b.path("sqlite/src/root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    sqlite_mod.addImport("parabellum_sql", sql_mod);
    sqlite_mod.addImport("sqlite_c", sqlite_c.createModule());
    sqlite_mod.linkSystemLibrary("sqlite3", .{});

    const zip_cflags = &.{ "-std=c99", "-O3", "-D_GNU_SOURCE" };
    const miniz_c = b.addTranslateC(.{
        .root_source_file = b.path("zip_archive/c/miniz.h"),
        .target = target,
        .optimize = optimize,
    });

    const zip_mod = b.addModule("parabellum_zip_archive", .{
        .root_source_file = b.path("zip_archive/mod.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    zip_mod.addImport("miniz_c", miniz_c.createModule());
    zip_mod.addIncludePath(b.path("zip_archive/c"));
    zip_mod.addCSourceFile(.{
        .file = b.path("zip_archive/c/miniz.c"),
        .flags = zip_cflags,
    });

    const archive_mod = b.addModule("parabellum_archive", .{
        .root_source_file = b.path("zip_archive/archive.zig"),
        .target = target,
        .optimize = optimize,
    });

    const media_ir_mod = b.addModule("media_ir", .{
        .root_source_file = b.path("media_ir/mod.zig"),
        .target = target,
        .optimize = optimize,
    });
    const isobmff_mod = b.addModule("isobmff", .{
        .root_source_file = b.path("isobmff/mod.zig"),
        .target = target,
        .optimize = optimize,
    });
    const ebml_mod = b.addModule("ebml", .{
        .root_source_file = b.path("ebml/mod.zig"),
        .target = target,
        .optimize = optimize,
    });
    const riff_mod = b.addModule("riff", .{
        .root_source_file = b.path("riff/mod.zig"),
        .target = target,
        .optimize = optimize,
    });
    const tika_mod = b.addModule("tika", .{
        .root_source_file = b.path("tika/mod.zig"),
        .target = target,
        .optimize = optimize,
    });
    const comicinfo_mod = b.addModule("comicinfo", .{
        .root_source_file = b.path("comicinfo/mod.zig"),
        .target = target,
        .optimize = optimize,
    });
    const vfs_mod = b.addModule("vfs", .{
        .root_source_file = b.path("vfs/src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    const yaml_mod = b.addModule("parabellum_yaml", .{
        .root_source_file = b.path("yaml/mod.zig"),
        .target = target,
        .optimize = optimize,
    });
    const platform_mod = b.addModule("parabellum_platform", .{
        .root_source_file = b.path("platform/src/mod.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    const platform_linux_mod = b.addModule("parabellum_platform_linux", .{
        .root_source_file = b.path("platform/src/linux/mod.zig"),
        .target = target,
        .optimize = optimize,
    });
    const crypto_mod = b.addModule("parabellum_crypto", .{
        .root_source_file = b.path("crypto/src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    vfs_mod.addImport("parabellum_crypto", crypto_mod);

    const otp_mod = b.addModule("otp", .{
        .root_source_file = b.path("otp/src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    otp_mod.addImport("parabellum_crypto", crypto_mod);

    const mfa_mod = b.addModule("parabellum_mfa", .{
        .root_source_file = b.path("mfa/src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    mfa_mod.addImport("parabellum_crypto", crypto_mod);

    const wal_mod = b.addModule("parabellum_wal", .{
        .root_source_file = b.path("wal/src/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    const cas_mod = b.addModule("parabellum_cas", .{
        .root_source_file = b.path("cas/src/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    const lsm_mod = b.addModule("parabellum_lsm", .{
        .root_source_file = b.path("lsm/src/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    const ip_mod = b.addModule("parabellum_ip", .{
        .root_source_file = b.path("ip/src/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    const cidr_mod = b.addModule("parabellum_cidr", .{
        .root_source_file = b.path("cidr/src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    cidr_mod.addImport("parabellum_ip", ip_mod);

    const acl_mod = b.addModule("parabellum_acl", .{
        .root_source_file = b.path("acl/src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    acl_mod.addImport("parabellum_ip", ip_mod);
    acl_mod.addImport("parabellum_cidr", cidr_mod);

    const telemetry_mod = b.addModule("parabellum_telemetry", .{
        .root_source_file = b.path("telemetry/src/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    const streaming_mod = b.addModule("parabellum_streaming", .{
        .root_source_file = b.path("streaming/src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    streaming_mod.addImport("parabellum_crypto", crypto_mod);

    const osi_mod = b.addModule("parabellum_osi", .{
        .root_source_file = b.path("osi/src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    osi_mod.addImport("parabellum_ip", ip_mod);

    const redactor_mod = b.addModule("parabellum_redactor", .{
        .root_source_file = b.path("redactor/src/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    const pcapng_mod = b.addModule("parabellum_pcapng", .{
        .root_source_file = b.path("pcapng/src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    pcapng_mod.addImport("parabellum_osi", osi_mod);

    const har_mod = b.addModule("parabellum_har", .{
        .root_source_file = b.path("har/src/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    const net_capture_mod = b.addModule("parabellum_net_capture", .{
        .root_source_file = b.path("net_capture/src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    net_capture_mod.addImport("parabellum_osi", osi_mod);

    const http_mod = b.addModule("parabellum_http", .{
        .root_source_file = b.path("http/src/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    const http1_mod = b.addModule("parabellum_http1", .{
        .root_source_file = b.path("http1/src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    http1_mod.addImport("parabellum_osi", osi_mod);
    http1_mod.addImport("parabellum_http", http_mod);

    const http2_mod = b.addModule("parabellum_http2", .{
        .root_source_file = b.path("http2/src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    http2_mod.addImport("parabellum_osi", osi_mod);
    http2_mod.addImport("parabellum_http", http_mod);

    const ws_sse_mod = b.addModule("parabellum_ws_sse", .{
        .root_source_file = b.path("ws_sse/src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    ws_sse_mod.addImport("parabellum_osi", osi_mod);

    const test_step = b.step("test", "Run all parabellum-libs unit tests");
    const mods = [_]*std.Build.Module{
        sql_mod,
        sqlite_mod,
        zip_mod,
        archive_mod,
        media_ir_mod,
        isobmff_mod,
        ebml_mod,
        riff_mod,
        tika_mod,
        comicinfo_mod,
        vfs_mod,
        yaml_mod,
        platform_mod,
        platform_linux_mod,
        crypto_mod,
        otp_mod,
        mfa_mod,
        wal_mod,
        cas_mod,
        lsm_mod,
        ip_mod,
        cidr_mod,
        acl_mod,
        telemetry_mod,
        streaming_mod,
        osi_mod,
        redactor_mod,
        pcapng_mod,
        har_mod,
        net_capture_mod,
        http_mod,
        http1_mod,
        http2_mod,
        ws_sse_mod,
    };
    for (mods) |m| {
        const t = b.addTest(.{ .root_module = m });
        test_step.dependOn(&b.addRunArtifact(t).step);
    }

    const vfs_tests = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("vfs/tests/root.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "vfs", .module = vfs_mod },
            },
        }),
    });
    test_step.dependOn(&b.addRunArtifact(vfs_tests).step);
}

