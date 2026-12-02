const std = @import("std");
const builtin = @import("builtin");

pub const LinuxL1Config = struct {
    network_isolated: bool = true,
    mem_max_bytes: u64 = 256 * 1024 * 1024,
    cpu_quota_us: u64 = 50_000,
    enable_namespaces: bool = true,
    enable_seccomp: bool = true,
};

pub const ConfinementReport = struct {
    namespaces_applied: bool = false,
    netns_isolated: bool = false,
    no_new_privs_applied: bool = false,
    seccomp_applied: bool = false,
};

/// Applies Linux `L1` kernel confinement inside the child process (`unshare` namespaces
/// + `PR_SET_NO_NEW_PRIVS` + `seccomp-bpf` blocking `socket`/`connect`/`ptrace` under `isolated`).
pub fn applyChildConfinement(cfg: LinuxL1Config) ConfinementReport {
    var report = ConfinementReport{};
    if (builtin.os.tag != .linux) return report;

    if (cfg.enable_namespaces) {
        var ns_flags: usize = std.os.linux.CLONE.NEWUSER | std.os.linux.CLONE.NEWNS | std.os.linux.CLONE.NEWPID;
        if (cfg.network_isolated) {
            ns_flags |= std.os.linux.CLONE.NEWNET;
        }
        const rc = std.os.linux.unshare(ns_flags);
        if (std.os.linux.errno(rc) == .SUCCESS) {
            report.namespaces_applied = true;
            report.netns_isolated = cfg.network_isolated;
        } else if (cfg.network_isolated) {
            // Fallback: try at least CLONE_NEWUSER | CLONE_NEWNET if PID/NS is restricted.
            const net_rc = std.os.linux.unshare(std.os.linux.CLONE.NEWUSER | std.os.linux.CLONE.NEWNET);
            if (std.os.linux.errno(net_rc) == .SUCCESS) {
                report.netns_isolated = true;
            }
        }
    }

    // PR_SET_NO_NEW_PRIVS = 38
    const nnp_rc = std.os.linux.prctl(38, 1, 0, 0, 0);
    if (std.os.linux.errno(nnp_rc) == .SUCCESS) {
        report.no_new_privs_applied = true;
    }

    if (cfg.enable_seccomp and cfg.network_isolated and report.no_new_privs_applied) {
        // Classic BPF seccomp filter blocking socket(41), connect(42), ptrace(101) with EPERM (0x00050001).
        const arch = builtin.cpu.arch;
        if (arch == .x86_64) {
            const SockFilter = extern struct {
                code: u16,
                jt: u8,
                jf: u8,
                k: u32,
            };
            const SockFprog = extern struct {
                len: u16,
                _pad: [6]u8 = @splat(0),
                filter: [*]const SockFilter,
            };
            // BPF_LD|BPF_W|BPF_ABS = 0x20, offset 0 = nr
            // BPF_JMP|BPF_JEQ|BPF_K = 0x15
            // BPF_RET|BPF_K = 0x06
            const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;
            const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0001;
            const filter = [_]SockFilter{
                .{ .code = 0x20, .jt = 0, .jf = 0, .k = 0 }, // load syscall nr
                .{ .code = 0x15, .jt = 3, .jf = 0, .k = 41 }, // socket
                .{ .code = 0x15, .jt = 2, .jf = 0, .k = 42 }, // connect
                .{ .code = 0x15, .jt = 1, .jf = 0, .k = 101 }, // ptrace
                .{ .code = 0x06, .jt = 0, .jf = 0, .k = SECCOMP_RET_ALLOW },
                .{ .code = 0x06, .jt = 0, .jf = 0, .k = SECCOMP_RET_ERRNO_EPERM },
            };
            const prog = SockFprog{ .len = filter.len, .filter = &filter };
            // PR_SET_SECCOMP = 22, SECCOMP_MODE_FILTER = 2
            const sc_rc = std.os.linux.prctl(22, 2, @intFromPtr(&prog), 0, 0);
            if (std.os.linux.errno(sc_rc) == .SUCCESS) {
                report.seccomp_applied = true;
            }
        }
    }

    return report;
}
