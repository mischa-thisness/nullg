//! Isolated, strictly audited Linux classic-BPF seccomp syscall filter for Stage 2
//! of `nullg-confinement`.
//!
//! Applied inside the `bwrap` namespace strictly after `prctl(PR_SET_NO_NEW_PRIVS, 1)`
//! and `landlock_restrict_self()`. Blocks high-risk kernel attack surfaces not needed
//! by agent coding/build/network workflows:
//! - `io_uring_setup`, `io_uring_enter`, `io_uring_register`
//! - `userfaultfd`
//! - `bpf`, `perf_event_open`
//! - `process_vm_readv`, `process_vm_writev`
//! - `socket(AF_NETLINK, *, proto)` for every netlink protocol except `NETLINK_ROUTE` (0)
//!   (blocking `NETLINK_AUDIT`, `NETLINK_KOBJECT_UEVENT`, `NETLINK_NETFILTER`,
//!   `NETLINK_CRYPTO`, `NETLINK_XFRM` while preserving `glibc` DNS / `getaddrinfo`).
//! - Foreign/compat syscall ABIs (`arch != EXPECTED_AUDIT_ARCH`) -> `SECCOMP_RET_KILL_PROCESS`.

#![allow(unsafe_code)]

use std::io;

// Classic BPF opcodes (Linux `include/uapi/linux/bpf_common.h`).
const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;

// Seccomp return actions (Linux `include/uapi/linux/seccomp.h`).
pub const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
pub const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
pub const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;

// Offsets into `struct seccomp_data` (little-endian `aarch64` / `x86_64`).
const OFF_NR: u32 = 0;
const OFF_ARCH: u32 = 4;
const OFF_ARG0_LO: u32 = 16;
const OFF_ARG2_LO: u32 = 32;

const AF_NETLINK_U32: u32 = libc::AF_NETLINK as u32;
const NETLINK_ROUTE_U32: u32 = libc::NETLINK_ROUTE as u32;

#[cfg(target_arch = "aarch64")]
pub const EXPECTED_AUDIT_ARCH: u32 = 0xC000_00B7; // AUDIT_ARCH_AARCH64

#[cfg(target_arch = "x86_64")]
pub const EXPECTED_AUDIT_ARCH: u32 = 0xC000_003E; // AUDIT_ARCH_X86_64

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

const fn bpf_stmt(code: u16, k: u32) -> SockFilter {
    SockFilter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

const fn bpf_jump(code: u16, k: u32, jt: u8, jf: u8) -> SockFilter {
    SockFilter { code, jt, jf, k }
}

/// Builds the deterministic 19-instruction classic-BPF seccomp filter for `aarch64`/`x86_64`.
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
pub fn build_seccomp_filter() -> [SockFilter; 19] {
    let eperm = SECCOMP_RET_ERRNO | (libc::EPERM as u32 & 0xFFFF);
    // Index 17 = RET_EPERM, Index 18 = RET_ALLOW.
    [
        // 0: load seccomp_data.arch
        bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFF_ARCH),
        // 1: if arch == EXPECTED_AUDIT_ARCH -> jump to 3; else 2 (KILL_PROCESS)
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, EXPECTED_AUDIT_ARCH, 1, 0),
        // 2: kill foreign/compat ABI syscall smuggling
        bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        // 3: load seccomp_data.nr
        bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFF_NR),
        // 4..11: unconditionally deny high-risk kernel attack surface syscalls (jump -> 17)
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, libc::SYS_io_uring_setup as u32, 12, 0),
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, libc::SYS_io_uring_enter as u32, 11, 0),
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, libc::SYS_io_uring_register as u32, 10, 0),
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, libc::SYS_userfaultfd as u32, 9, 0),
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, libc::SYS_bpf as u32, 8, 0),
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, libc::SYS_perf_event_open as u32, 7, 0),
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, libc::SYS_process_vm_readv as u32, 6, 0),
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, libc::SYS_process_vm_writev as u32, 5, 0),
        // 12: inspect socket(domain, type, protocol) -> if not socket, jump -> 18 (ALLOW)
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, libc::SYS_socket as u32, 0, 5),
        // 13: load domain (args[0])
        bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFF_ARG0_LO),
        // 14: if domain != AF_NETLINK -> jump -> 18 (ALLOW)
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, AF_NETLINK_U32, 0, 3),
        // 15: load protocol (args[2])
        bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFF_ARG2_LO),
        // 16: allow strictly NETLINK_ROUTE (0) -> jump -> 18; deny all other netlink -> 17
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, NETLINK_ROUTE_U32, 1, 0),
        // 17: deny with EPERM
        bpf_stmt(BPF_RET | BPF_K, eperm),
        // 18: allow
        bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    ]
}

/// Installs the Stage 2 seccomp-BPF filter on the calling process.
///
/// Precondition: `PR_SET_NO_NEW_PRIVS` is already set to `1`.
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
pub fn apply_stage2_seccomp_filter() -> io::Result<()> {
    let filter = build_seccomp_filter();
    let prog = SockFprog {
        len: filter.len() as u16,
        filter: filter.as_ptr(),
    };
    let rc = unsafe {
        // SAFETY: `prog` points to stack-allocated `SockFilter` array of length `prog.len`,
        // which the kernel copies synchronously before returning from `prctl`.
        // `PR_SET_NO_NEW_PRIVS` was already enforced prior to calling this function.
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER as libc::c_ulong,
            (&prog as *const SockFprog) as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    };
    if rc != 0 {
        let err = io::Error::last_os_error();
        // Gracefully skip only if kernel lacks CONFIG_SECCOMP_FILTER (`ENOSYS`).
        if matches!(err.raw_os_error(), Some(libc::ENOSYS)) {
            return Ok(());
        }
        return Err(err);
    }
    Ok(())
}

#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub fn apply_stage2_seccomp_filter() -> io::Result<()> {
    Ok(())
}

#[cfg(all(test, any(target_arch = "aarch64", target_arch = "x86_64")))]
mod tests {
    use super::*;

    /// Pure-Rust cBPF interpreter verifying every branch & jump target of `build_seccomp_filter`.
    fn eval_bpf(filter: &[SockFilter], arch: u32, nr: u32, arg0: u32, arg2: u32) -> u32 {
        let mut pc: usize = 0;
        let mut acc: u32 = 0;
        for _ in 0..64 {
            let ins = filter[pc];
            match ins.code {
                c if c == (BPF_LD | BPF_W | BPF_ABS) => {
                    acc = match ins.k {
                        OFF_NR => nr,
                        OFF_ARCH => arch,
                        OFF_ARG0_LO => arg0,
                        OFF_ARG2_LO => arg2,
                        other => panic!("unexpected seccomp_data offset {other}"),
                    };
                    pc += 1;
                }
                c if c == (BPF_JMP | BPF_JEQ | BPF_K) => {
                    let jump = if acc == ins.k { ins.jt } else { ins.jf } as usize;
                    pc += 1 + jump;
                }
                c if c == (BPF_RET | BPF_K) => return ins.k,
                other => panic!("unexpected BPF opcode {other:#x}"),
            }
        }
        panic!("BPF program did not terminate");
    }

    #[test]
    fn seccomp_bpf_filter_blocks_attack_surface_and_allows_normal_syscalls() {
        let f = build_seccomp_filter();
        let eperm = SECCOMP_RET_ERRNO | (libc::EPERM as u32 & 0xFFFF);

        // Foreign ABI kills process.
        assert_eq!(
            eval_bpf(&f, 0x4000_0003, libc::SYS_read as u32, 0, 0),
            SECCOMP_RET_KILL_PROCESS
        );

        // Blocked syscalls return EPERM.
        for blocked_nr in [
            libc::SYS_io_uring_setup,
            libc::SYS_io_uring_enter,
            libc::SYS_io_uring_register,
            libc::SYS_userfaultfd,
            libc::SYS_bpf,
            libc::SYS_perf_event_open,
            libc::SYS_process_vm_readv,
            libc::SYS_process_vm_writev,
        ] {
            assert_eq!(
                eval_bpf(&f, EXPECTED_AUDIT_ARCH, blocked_nr as u32, 0, 0),
                eperm,
                "syscall {blocked_nr} must return EPERM"
            );
        }

        // Netlink policy: NETLINK_ROUTE allowed, AUDIT / KOBJECT_UEVENT / NETFILTER denied.
        assert_eq!(
            eval_bpf(
                &f,
                EXPECTED_AUDIT_ARCH,
                libc::SYS_socket as u32,
                AF_NETLINK_U32,
                NETLINK_ROUTE_U32
            ),
            SECCOMP_RET_ALLOW
        );
        for denied_proto in [9u32, 12, 15, 21] {
            assert_eq!(
                eval_bpf(
                    &f,
                    EXPECTED_AUDIT_ARCH,
                    libc::SYS_socket as u32,
                    AF_NETLINK_U32,
                    denied_proto
                ),
                eperm
            );
        }

        // Normal sockets & syscalls allowed.
        assert_eq!(
            eval_bpf(
                &f,
                EXPECTED_AUDIT_ARCH,
                libc::SYS_socket as u32,
                libc::AF_INET as u32,
                0
            ),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            eval_bpf(
                &f,
                EXPECTED_AUDIT_ARCH,
                libc::SYS_socket as u32,
                libc::AF_UNIX as u32,
                0
            ),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            eval_bpf(&f, EXPECTED_AUDIT_ARCH, libc::SYS_read as u32, 0, 0),
            SECCOMP_RET_ALLOW
        );
    }
}
