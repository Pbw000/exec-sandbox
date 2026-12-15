//! `exec-sandbox` -- a fail-closed Landlock + seccomp sandbox wrapper.
//!
//! Spawned once per untrusted execution by the host server. It applies a
//! compile-time-baked Landlock policy (plus the mandatory writable `--cwd`
//! root) to itself, then `exec`s the target program. The command is taken as
//! an explicit argv vector; no shell is ever involved, so shell
//! metacharacters in arguments are inert.
//!
//! ```text
//! exec-sandbox --cwd <DIR> [--env KEY=VALUE]... [--kill-after SECS] -- <PROGRAM> [ARGS...]
//! exec-sandbox --policy
//! exec-sandbox --help
//! ```
//!
//! Exit codes: 2 usage, 125 Landlock unavailable, 126 sandbox setup failed,
//! 127 exec failed; otherwise the target program's own status.
//!
//! In addition to the Landlock filesystem policy the wrapper, when the baked
//! policy asks for it, denies all TCP bind/connect through the Landlock
//! network scope, installs a deny-by-default seccomp filter over the kernel
//! attack surface (namespace creation, ptrace, BPF, mounts, the socket
//! families outside AF_UNIX, the *setuid family, ...), applies the configured
//! rlimits, and drops to the configured unprivileged account before exec'ing
//! the target program. With `--kill-after` the wrapper forks a root watchdog
//! that SIGKILLs the student process group when the deadline expires, so the
//! server can enforce timeouts without holding root itself. The seccomp
//! filter also closes the io_uring family and denies `connect`/`bind` so
//! DAC-permitted host AF_UNIX sockets (dbus, ...) stay unreachable;
//! `socketpair(2)` remains available for multiprocessing.

mod args;
mod policy;

#[cfg(target_os = "linux")]
mod sandbox;

use std::process::ExitCode;

use policy::{
    CONFIG_DIGEST, DEFAULT_PATH, DENY_NETWORK, RLIMITS, RO_PATHS, RW_PATHS, RX_PATHS, STUDENT_USER,
    X_PATHS,
};

/// Usage error.
const EXIT_USAGE: u8 = 2;

fn main() -> ExitCode {
    let mut argv = std::env::args_os();
    let _argv0 = argv.next();
    match args::parse(argv) {
        Ok(args::Action::Help) => {
            args::print_help();
            ExitCode::SUCCESS
        }
        Ok(args::Action::Policy) => {
            print_policy();
            ExitCode::SUCCESS
        }
        Ok(args::Action::Run(invocation)) => sandbox::run(invocation),
        Err(error) => {
            let _ = error.print();
            ExitCode::from(EXIT_USAGE)
        }
    }
}

fn print_policy() {
    println!("exec-sandbox policy (config/sandbox.toml)");
    println!("  config-digest: 0x{CONFIG_DIGEST:016x}");
    println!("  landlock-abi: {}", sandbox::abi_label());
    for (class, paths) in [
        ("rw", RW_PATHS),
        ("rx", RX_PATHS),
        ("ro", RO_PATHS),
        ("x", X_PATHS),
    ] {
        for path in paths {
            println!("  {class}: {path}");
        }
    }
    println!("  symlink-create: denied (no MakeSym on any granted path)");
    println!(
        "  network: {}",
        if DENY_NETWORK {
            "deny (landlock tcp bind/connect + seccomp socket families)"
        } else {
            "unrestricted"
        }
    );
    println!(
        "  student-user: {}",
        if STUDENT_USER.is_empty() {
            "none (inherit the caller)"
        } else {
            STUDENT_USER
        }
    );
    for (resource, soft, hard) in RLIMITS {
        println!(
            "  rlimit {resource:?}: {}/{}",
            policy::format_limit(*soft),
            policy::format_limit(*hard)
        );
    }
    println!("  default-path: {DEFAULT_PATH}");
    println!("  seccomp: deny-by-default kernel attack surface filter");
}

#[cfg(not(target_os = "linux"))]
mod sandbox {
    use std::process::ExitCode;

    use crate::args::Invocation;

    /// The running kernel cannot provide Landlock (fail-closed).
    const EXIT_UNAVAILABLE: u8 = 125;

    pub fn run(_invocation: Invocation) -> ExitCode {
        eprintln!("exec-sandbox: only supported on Linux (fail-closed)");
        ExitCode::from(EXIT_UNAVAILABLE)
    }

    pub fn abi_label() -> &'static str {
        "unsupported (non-linux build)"
    }
}
