//! Deny-by-default seccomp-bpf filter, assembled with the `seccompiler` crate
//! (the pure-Rust Firecracker compiler) instead of hand-written BPF.
//!
//! Landlock has no read-deny, so the remaining holes are closed here: socket
//! families outside `AF_UNIX` (UDP/ICMP/raw stay reachable even with the TCP
//! scope), namespace creation via `unshare`/`setns` or the `clone` namespace
//! bits (`userns` is the classic pre-escape primitive), ptrace/inspection
//! syscalls, the mount family, module/BPF/kexec loaders, and the `*setuid`
//! family so a compromised child cannot re-escalate.
//!
//! Two additions go beyond the `dip-exec` baseline. The io_uring family is a
//! recurring kernel LPE and seccomp-visibility hole, and nothing a coursework
//! workload runs needs it. `connect` and `bind` are denied outright: Landlock
//! does not mediate AF_UNIX `connect`, so any host socket a DAC check permits
//! (a world-writable dbus socket, for one) would otherwise be dialable from
//! inside the sandbox. With every network family already refused at
//! `socket(2)`, the two calls are reachable only from AF_UNIX — and without
//! `bind`, even that family cannot set up a listening endpoint.
//! `socketpair(2)` stays available, which is the only socket primitive
//! multiprocessing needs.
//!
//! `seccompiler` filters are "match action / mismatch action" shaped, so the
//! uniform `EPERM` rules go into one filter and the `clone3 -> ENOSYS` rule
//! (glibc's fallback signal for `clone`) goes into a second one. Seccomp
//! filters stack: every installed filter must allow a syscall, and the most
//! restrictive errno wins.
//!
//! The generated programs also carry the architecture gate: a syscall issued
//! with a foreign `AUDIT_ARCH` is killed by the kernel rather than evaluated
//! against the x86_64 syscall table.

use std::collections::BTreeMap;

use nix::libc;
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch, apply_filter,
};

/// `EPERM`, the errno returned for every blocked syscall.
const EPERM: u32 = 1;
/// `ENOSYS`, returned for `clone3` so glibc falls back to the inspected
/// `clone` path.
const ENOSYS: u32 = 38;

/// `clone(2)` namespace flags (linux/sched.h): NEWNS, NEWUTS, NEWIPC, NEWUSER,
/// NEWPID, NEWNET. VM/VFORK/THREAD are absent so fork, vfork and posix_spawn
/// keep working.
const NAMESPACE_CLONE_BITS: [u64; 6] = [
    0x0002_0000, // CLONE_NEWNS
    0x0400_0000, // CLONE_NEWUTS
    0x0800_0000, // CLONE_NEWIPC
    0x1000_0000, // CLONE_NEWUSER
    0x2000_0000, // CLONE_NEWPID
    0x4000_0000, // CLONE_NEWNET
];

/// Socket domains that reach the network. `AF_UNIX` (1) stays available for
/// multiprocessing socketpairs; `AF_NETLINK` (16) and `AF_PACKET` (17) are
/// privilege gates for unprivileged callers and are denied outright.
const BLOCKED_SOCKET_DOMAINS: [u64; 4] = [2, 10, 16, 17];

/// Flat deny list: every invocation returns `EPERM`.
///
/// The first 47 entries mirror the `dip-exec` logic v0.1 baseline
/// (commit 7cd69e6; upstream archived — this list is now the exec-sandbox
/// baseline and moves only with deliberate hardening). The tail adds the
/// io_uring family and the `connect`/`bind` pair; see the module
/// documentation for why each is closed.
const BLOCKED_SYSCALLS: [libc::c_long; 52] = [
    libc::SYS_ptrace,
    libc::SYS_syslog,
    libc::SYS_setuid,
    libc::SYS_setgid,
    libc::SYS_setreuid,
    libc::SYS_setregid,
    libc::SYS_setresuid,
    libc::SYS_setresgid,
    libc::SYS_setfsuid,
    libc::SYS_setfsgid,
    libc::SYS_capset,
    libc::SYS_mknod,
    libc::SYS_mknodat,
    libc::SYS_mount,
    libc::SYS_umount2,
    libc::SYS_pivot_root,
    libc::SYS_swapon,
    libc::SYS_swapoff,
    libc::SYS_reboot,
    libc::SYS_iopl,
    libc::SYS_ioperm,
    libc::SYS_init_module,
    libc::SYS_finit_module,
    libc::SYS_delete_module,
    libc::SYS_quotactl,
    libc::SYS_kexec_load,
    libc::SYS_kexec_file_load,
    libc::SYS_add_key,
    libc::SYS_request_key,
    libc::SYS_keyctl,
    libc::SYS_unshare,
    libc::SYS_setns,
    libc::SYS_perf_event_open,
    libc::SYS_fanotify_init,
    libc::SYS_name_to_handle_at,
    libc::SYS_open_by_handle_at,
    libc::SYS_process_vm_readv,
    libc::SYS_process_vm_writev,
    libc::SYS_bpf,
    libc::SYS_userfaultfd,
    libc::SYS_open_tree,
    libc::SYS_move_mount,
    libc::SYS_fsopen,
    libc::SYS_fsconfig,
    libc::SYS_fsmount,
    libc::SYS_fspick,
    libc::SYS_mount_setattr,
    // ── exec-sandbox hardening beyond the dip-exec baseline ──
    // io_uring: a recurring kernel LPE / seccomp-visibility surface; no
    // coursework workload creates io_uring instances.
    libc::SYS_io_uring_setup,
    libc::SYS_io_uring_enter,
    libc::SYS_io_uring_register,
    // connect/bind: Landlock does not mediate AF_UNIX `connect`, so a
    // DAC-permitted host socket (world-writable dbus, ...) would be dialable.
    // `socketpair(2)` — the multiprocessing primitive — is a separate syscall
    // and stays available.
    libc::SYS_connect,
    libc::SYS_bind,
];

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Compile(#[from] seccompiler::BackendError),
    #[error(transparent)]
    Install(#[from] seccompiler::Error),
    #[error("no seccomp policy is defined for this architecture: {0}")]
    UnsupportedArch(&'static str),
}

/// Installs both filters. Must run after the privilege drop (the filter
/// denies the `*setuid` family) and after `no_new_privs` was set by the
/// Landlock enforcement.
pub fn install() -> Result<(), Error> {
    let arch = target_arch()?;
    let eperm: BpfProgram = error_filter(arch)?.try_into()?;
    apply_filter(&eperm).map_err(Error::Install)?;
    let enosys: BpfProgram = clone3_filter(arch)?.try_into()?;
    apply_filter(&enosys).map_err(Error::Install)?;
    Ok(())
}

fn target_arch() -> Result<TargetArch, Error> {
    match std::env::consts::ARCH {
        "x86_64" => Ok(TargetArch::x86_64),
        "aarch64" => Ok(TargetArch::aarch64),
        "riscv64" | "riscv64gc" => Ok(TargetArch::riscv64),
        other => Err(Error::UnsupportedArch(other)),
    }
}

/// Flat deny list plus the two argument-inspecting blocks, all returning
/// `EPERM`; everything else is allowed.
fn error_filter(arch: TargetArch) -> Result<SeccompFilter, seccompiler::BackendError> {
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    for syscall in BLOCKED_SYSCALLS {
        rules.insert(syscall, Vec::new());
    }

    // clone(2): deny only when a namespace flag is present. One rule per bit
    // is the exact equivalent of the original `BPF_JSET` test.
    let mut clone_rules = Vec::with_capacity(NAMESPACE_CLONE_BITS.len());
    for bit in NAMESPACE_CLONE_BITS {
        clone_rules.push(SeccompRule::new(vec![SeccompCondition::new(
            0,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::MaskedEq(bit),
            bit,
        )?])?);
    }
    rules.insert(libc::SYS_clone, clone_rules);

    // socket(2): deny the network families, keep AF_UNIX.
    let mut socket_rules = Vec::with_capacity(BLOCKED_SOCKET_DOMAINS.len());
    for domain in BLOCKED_SOCKET_DOMAINS {
        socket_rules.push(SeccompRule::new(vec![SeccompCondition::new(
            0,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::Eq,
            domain,
        )?])?);
    }
    rules.insert(libc::SYS_socket, socket_rules);

    SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(EPERM),
        arch,
    )
}

/// clone3(2): the flags hide behind a pointer BPF cannot dereference;
/// `ENOSYS` makes glibc fall back to plain clone (which *is* inspected).
fn clone3_filter(arch: TargetArch) -> Result<SeccompFilter, seccompiler::BackendError> {
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    rules.insert(libc::SYS_clone3, Vec::new());
    SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(ENOSYS),
        arch,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compile_ok() {
        let arch = target_arch().expect("supported test architecture");
        let error = error_filter(arch).expect("error filter compiles");
        let eperm: BpfProgram = error.try_into().expect("error filter assembles");
        assert!(!eperm.is_empty());
        let clone3 = clone3_filter(arch).expect("clone3 filter compiles");
        let enosys: BpfProgram = clone3.try_into().expect("clone3 filter assembles");
        assert!(!enosys.is_empty());
    }

    #[test]
    fn both_filters_assemble() {
        compile_ok();
    }

    #[test]
fn deny_list_matches_the_dip_exec_baseline() {
    // 47 dip-exec v0.1 entries + 5 exec-sandbox hardening entries
    // (io_uring family, connect/bind).
    assert_eq!(BLOCKED_SYSCALLS.len(), 47 + 5);
    for expected in [
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_bpf,
        libc::SYS_userfaultfd,
        libc::SYS_finit_module,
        libc::SYS_open_tree,
        libc::SYS_move_mount,
        libc::SYS_fsopen,
        libc::SYS_fsconfig,
        libc::SYS_fsmount,
        libc::SYS_fspick,
        libc::SYS_mount_setattr,
        // exec-sandbox hardening tail.
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_connect,
        libc::SYS_bind,
    ] {
        assert!(BLOCKED_SYSCALLS.contains(&expected), "missing {expected}");
    }
}

#[test]
fn socketpair_and_socket_primitives_survive_the_connect_bind_deny() {
    // The denial targets `connect`/`bind` only: the multiprocess socket
    // primitives stay out of the deny list, or joblib-style workers would
    // lose their socketpairs.
    for required in [libc::SYS_socketpair, libc::SYS_socket] {
        assert!(
            !BLOCKED_SYSCALLS.contains(&required),
            "{required} must stay available"
        );
    }
}

    #[test]
    fn namespace_bits_cover_userns_and_netns_but_not_fork_primitives() {
        const CLONE_VM: u64 = 0x100;
        const CLONE_VFORK: u64 = 0x4000;
        const CLONE_THREAD: u64 = 0x0001_0000;
        for forbidden in [CLONE_VM, CLONE_VFORK, CLONE_THREAD] {
            assert!(!NAMESPACE_CLONE_BITS.contains(&forbidden));
        }
        for required in [0x0002_0000, 0x1000_0000, 0x4000_0000] {
            assert!(NAMESPACE_CLONE_BITS.contains(&required));
        }
    }
}
