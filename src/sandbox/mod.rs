//! Linux sandbox orchestration: environment, writable tree, rlimits,
//! Landlock, privilege drop, seccomp, exec.
//!
//! This module replaces the original wrapper's raw `libc` calls with
//! higher-level crates: `landlock` for the ruleset, `seccompiler` for the BPF
//! filter, `nix` for the POSIX process/credential/resource calls, and `std`
//! for filesystem and process launching. The only remaining `unsafe` blocks
//! are `fork(2)` (documented single-threaded) and the failure paths that
//! `std` marks unsafe in edition 2024.

mod filter;
mod ruleset;

use std::convert::Infallible;
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{Duration, Instant};

use landlock::ABI;
use nix::errno::Errno;
use nix::sys::resource::{Resource, setrlimit};
use nix::sys::signal::{Signal, kill};
use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
use nix::unistd::{
    AccessFlags, ForkResult, Gid, Pid, Uid, User, access, chown, close, fork, geteuid, setgid,
    setgroups, setpgid, setuid,
};

use crate::args::Invocation;
use crate::policy::{DEFAULT_PATH, DENY_NETWORK, RLIMITS, RlimitResource, STUDENT_USER};

/// Set (to anything) before starting the wrapper to log skipped rule paths.
const DEBUG_ENV: &str = "EXEC_SANDBOX_DEBUG";

/// The running kernel cannot provide Landlock (fail-closed).
const EXIT_UNAVAILABLE: u8 = 125;
/// The sandbox policy could not be applied (fail-closed).
const EXIT_SANDBOX: u8 = 126;
/// `exec` of the target program failed.
const EXIT_EXEC: u8 = 127;
/// Scratch directories pre-created inside the writable root.
const SCRATCH_DIRS: [&str; 4] = [".tmp", ".cache", ".config", ".pycache"];

/// One failure of the setup path, with the exit code the wrapper reports.
#[derive(Debug, thiserror::Error)]
enum RunError {
    #[error("cannot resolve the student account {name:?}: {source}")]
    AccountLookup {
        name: &'static str,
        source: nix::Error,
    },
    #[error("no such account: {0}")]
    AccountNotFound(&'static str),
    #[error("cannot prepare the student directory {path:?}: {source}")]
    StudentTree {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("cannot apply the {resource:?} rlimit: {source}")]
    Rlimit {
        resource: RlimitResource,
        source: nix::Error,
    },
    #[error(transparent)]
    Landlock(#[from] ruleset::Error),
    #[error("cannot change into {path:?}: {source}")]
    Chdir {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("cannot drop privileges: {0}")]
    Privileges(nix::Error),
    #[error(transparent)]
    Filter(#[from] filter::Error),
    #[error("cannot exec {program:?}: {source}")]
    Exec {
        program: OsString,
        source: std::io::Error,
    },
}

impl RunError {
    fn exit_code(&self) -> u8 {
        match self {
            Self::Exec { .. } => EXIT_EXEC,
            _ => EXIT_SANDBOX,
        }
    }
}

/// The account sandboxed code runs as after the privilege drop.
#[derive(Clone, Copy)]
struct Account {
    uid: Uid,
    gid: Gid,
}

pub fn run(invocation: Invocation) -> ExitCode {
    // Read the debug flag before the environment is replaced.
    let debug = std::env::var_os(DEBUG_ENV).is_some();

    // Resolve the account before anything else: the lookup walks /etc/passwd
    // (possibly through NSS), which is cheapest while this process still runs
    // as root and outside the Landlock scope.
    let account = match resolve_account() {
        Ok(account) => account,
        Err(error) => {
            report(&error);
            return ExitCode::from(error.exit_code());
        }
    };
    // Test the *effective* uid: the wrapper is installed setuid-root and is
    // launched by the unprivileged server account, so the real uid is not root
    // even though the process holds root privilege to perform the drop.
    if account.is_some() && geteuid() != Uid::from_raw(0) {
        eprintln!(
            "exec-sandbox: policy requires a privilege drop to {STUDENT_USER:?} but the wrapper \
             did not start as root (fail-closed)"
        );
        return ExitCode::from(EXIT_SANDBOX);
    }

    let abi = ruleset::probe_abi();
    if abi == ABI::Unsupported {
        eprintln!("exec-sandbox: Landlock is unavailable on this kernel (fail-closed)");
        return ExitCode::from(EXIT_UNAVAILABLE);
    }
    if DENY_NETWORK && abi < ABI::V4 {
        eprintln!(
            "exec-sandbox: `network.deny` needs the Landlock network scope (kernel ABI 4, \
             Linux 6.7+); this kernel reports ABI {abi} (fail-closed)"
        );
        return ExitCode::from(EXIT_UNAVAILABLE);
    }

    // Watchdog: fork once. The parent stays root and waits on the child;
    // SIGKILLing an unprivileged tree needs privileges the child itself must
    // not hold, so the killer remains root while the killed side continues
    // into the sandbox below.
    if let Some(secs) = invocation.kill_after {
        // SAFETY: the process is single-threaded here; fork's
        // async-signal-safety hazards only apply with concurrent threads.
        match unsafe { fork() } {
            Ok(ForkResult::Child) => {
                // Move into our own process group so one kill(-pgid) can reap
                // the whole tree later. The parent performs the same call to
                // close the race window.
                let _ = setpgid(Pid::from_raw(0), Pid::from_raw(0));
            }
            Ok(ForkResult::Parent { child }) => {
                let _ = setpgid(child, child);
                return watch(child, secs);
            }
            Err(error) => {
                eprintln!("exec-sandbox: cannot fork the watchdog: {error}");
                return ExitCode::from(EXIT_SANDBOX);
            }
        }
    }

    match enter(&invocation, account, abi, debug) {
        Ok(never) => match never {},
        Err(error) => {
            report(&error);
            ExitCode::from(error.exit_code())
        }
    }
}

fn report(error: &RunError) {
    eprintln!("exec-sandbox: {error}");
}

fn enter(
    invocation: &Invocation,
    account: Option<Account>,
    abi: ABI,
    debug: bool,
) -> Result<Infallible, RunError> {
    let environment = build_environment(invocation);
    prepare_student_tree(&invocation.cwd, account, debug)?;
    apply_rlimits()?;

    // Rules first, then chdir (the pre-restriction view), then enforce.
    let ruleset = ruleset::build(abi, &invocation.cwd, debug)?;
    std::env::set_current_dir(&invocation.cwd).map_err(|source| RunError::Chdir {
        path: invocation.cwd.clone(),
        source,
    })?;
    ruleset::enforce(ruleset)?;

    // Drop privileges after Landlock: setuid(2) is not Landlock-gated, and
    // the read rules above already took effect, so the DAC checks below apply
    // as the student account.
    if let Some(account) = account {
        drop_privileges(account)?;
    }

    // Install seccomp last: the filter denies the *setuid family, so the
    // privilege transition above must already have happened. Filters are
    // inherited across execve and cannot be removed.
    filter::install()?;

    Err(RunError::Exec {
        program: invocation.program.clone(),
        source: exec(invocation, &environment),
    })
}

fn resolve_account() -> Result<Option<Account>, RunError> {
    if STUDENT_USER.is_empty() {
        return Ok(None);
    }
    let user = User::from_name(STUDENT_USER).map_err(|source| RunError::AccountLookup {
        name: STUDENT_USER,
        source,
    })?;
    match user {
        Some(user) => Ok(Some(Account {
            uid: user.uid,
            gid: user.gid,
        })),
        None => Err(RunError::AccountNotFound(STUDENT_USER)),
    }
}

/// Root -> student transition. Order matters: supplementary groups first,
/// then the group, then the user (dropping root last keeps the earlier steps
/// privileged).
fn drop_privileges(account: Account) -> Result<(), RunError> {
    setgroups(&[]).map_err(RunError::Privileges)?;
    setgid(account.gid).map_err(RunError::Privileges)?;
    setuid(account.uid).map_err(RunError::Privileges)?;
    Ok(())
}

fn apply_rlimits() -> Result<(), RunError> {
    for &(resource, soft, hard) in RLIMITS {
        let mapped = match resource {
            RlimitResource::Cpu => Resource::RLIMIT_CPU,
            RlimitResource::Fsize => Resource::RLIMIT_FSIZE,
            RlimitResource::Core => Resource::RLIMIT_CORE,
            RlimitResource::Nproc => Resource::RLIMIT_NPROC,
            RlimitResource::NoFile => Resource::RLIMIT_NOFILE,
            RlimitResource::MemLock => Resource::RLIMIT_MEMLOCK,
            RlimitResource::As => Resource::RLIMIT_AS,
        };
        setrlimit(mapped, soft, hard).map_err(|source| RunError::Rlimit { resource, source })?;
    }
    Ok(())
}

/// Create the scratch subdirectories and, when a student account is
/// configured, hand the writable tree to that account so sandboxed code can
/// write into it after the privilege drop. Only the top-level directories are
/// transferred here; long-lived files are migrated once by the deploy step
/// (`chown -R`), while anything a run creates afterwards is owned by the
/// student naturally.
fn prepare_student_tree(cwd: &Path, account: Option<Account>, debug: bool) -> Result<(), RunError> {
    for name in SCRATCH_DIRS {
        let path = cwd.join(name);
        if let Err(source) = std::fs::create_dir_all(&path) {
            if debug {
                eprintln!("exec-sandbox: cannot create scratch dir {path:?}: {source}");
            }
        }
    }
    if let Some(account) = account {
        transfer_ownership(cwd, account)?;
        for name in SCRATCH_DIRS {
            transfer_ownership(&cwd.join(name), account)?;
        }
    }
    Ok(())
}

fn transfer_ownership(path: &Path, account: Account) -> Result<(), RunError> {
    chown(path, Some(account.uid), Some(account.gid)).map_err(|source| RunError::StudentTree {
        path: path.to_path_buf(),
        source: std::io::Error::other(source),
    })
}

/// Final child environment: the inherited one is dropped entirely (server
/// secrets never leak into sandboxed code), the wrapper defaults are applied,
/// then the `--env` overrides win.
fn build_environment(invocation: &Invocation) -> Vec<(OsString, OsString)> {
    let cwd = invocation.cwd.as_os_str();
    let mut environment: Vec<(OsString, OsString)> = Vec::with_capacity(8 + invocation.env.len());
    set(
        &mut environment,
        OsStr::new("PATH"),
        OsStr::new(DEFAULT_PATH),
    );
    set(&mut environment, OsStr::new("HOME"), cwd);
    for (name, subdir) in [
        ("TMPDIR", ".tmp"),
        ("XDG_CACHE_HOME", ".cache"),
        ("XDG_CONFIG_HOME", ".config"),
        ("PYTHONPYCACHEPREFIX", ".pycache"),
    ] {
        set(
            &mut environment,
            OsStr::new(name),
            invocation.cwd.join(subdir).as_os_str(),
        );
    }
    // joblib probes /dev/shm, which the sandbox deliberately does not grant
    // (it is a multi-tenant shared page cache). Without this the first
    // scikit-learn import prints a PermissionError warning; serial mode is
    // the intended behaviour for student-sized workloads.
    set(
        &mut environment,
        OsStr::new("JOBLIB_MULTIPROCESSING"),
        OsStr::new("0"),
    );
    for (key, value) in &invocation.env {
        set(&mut environment, key, value);
    }
    environment
}

fn set(environment: &mut Vec<(OsString, OsString)>, key: &OsStr, value: &OsStr) {
    match environment.iter_mut().find(|(existing, _)| existing == key) {
        Some(entry) => entry.1 = value.to_os_string(),
        None => environment.push((key.to_os_string(), value.to_os_string())),
    }
}

/// Root-side watchdog: reap the child, SIGKILL its whole process group when
/// the deadline expires. The sandboxed tree cannot revoke the killer's
/// privileges; the same process-group caveat as the original wrapper applies
/// (a child that calls `setpgid` itself can leave the group -- see README).
fn watch(child: Pid, kill_after_secs: u64) -> ExitCode {
    // Close the inherited stdio pipes first: the server's readers must see
    // EOF exactly when the sandboxed tree dies, not when the watchdog does.
    for fd in 0..=2 {
        let _ = close(fd);
    }
    let deadline = Instant::now() + Duration::from_secs(kill_after_secs);
    loop {
        match waitpid(child, Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::StillAlive) => {}
            Ok(status) => return wait_status_to_exit_code(status),
            Err(Errno::EINTR) => continue,
            Err(error) => {
                eprintln!("exec-sandbox: watchdog waitpid failed: {error}");
                return ExitCode::from(EXIT_SANDBOX);
            }
        }
        if Instant::now() >= deadline {
            let _ = kill(Pid::from_raw(-child.as_raw()), Signal::SIGKILL);
            loop {
                match waitpid(child, None) {
                    Ok(status) => return wait_status_to_exit_code(status),
                    Err(Errno::EINTR) => continue,
                    Err(error) => {
                        eprintln!("exec-sandbox: watchdog reaping failed: {error}");
                        return ExitCode::from(EXIT_SANDBOX);
                    }
                }
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Decode a `waitpid` status into the wrapper's exit-code convention (`code`
/// for normal exits, `128+signal` for signals).
fn wait_status_to_exit_code(status: WaitStatus) -> ExitCode {
    match status {
        WaitStatus::Exited(_, code) => ExitCode::from(u8::try_from(code).unwrap_or(EXIT_SANDBOX)),
        WaitStatus::Signaled(_, signal, _) => {
            let code = 128_i32 + signal as i32;
            ExitCode::from(u8::try_from(code).unwrap_or(EXIT_SANDBOX))
        }
        _ => ExitCode::from(EXIT_SANDBOX),
    }
}

/// Resolves the program the way `execvp` did (PATH from the final child
/// environment) and execs it with `argv[0]` verbatim, so scripts observe the
/// same argument vector as with the original wrapper.
fn exec(invocation: &Invocation, environment: &[(OsString, OsString)]) -> std::io::Error {
    let program = match resolve_program(&invocation.program, environment) {
        Ok(path) => path,
        Err(error) => return error,
    };
    let mut command = Command::new(&program);
    command.arg0(&invocation.program);
    command.args(&invocation.argv);
    command.env_clear();
    for (key, value) in environment {
        command.env(key, value);
    }
    command.exec()
}

fn resolve_program(
    program: &OsStr,
    environment: &[(OsString, OsString)],
) -> Result<PathBuf, std::io::Error> {
    if program.as_bytes().contains(&b'/') {
        return Ok(PathBuf::from(program));
    }
    let search = environment
        .iter()
        .find(|(key, _)| key == "PATH")
        .map(|(_, value)| value.as_os_str())
        .unwrap_or(OsStr::new(DEFAULT_PATH));
    for directory in search.as_bytes().split(|byte| *byte == b':') {
        let directory = if directory.is_empty() {
            OsStr::new(".")
        } else {
            OsStr::from_bytes(directory)
        };
        let candidate = Path::new(directory).join(program);
        if is_executable(&candidate) {
            return Ok(candidate);
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        format!("program {program:?} not found in PATH"),
    ))
}

fn is_executable(path: &Path) -> bool {
    access(path, AccessFlags::X_OK).is_ok()
        && std::fs::metadata(path).is_ok_and(|metadata| metadata.is_file())
}

/// `--policy` rendering of the effective Landlock ABI.
pub fn abi_label() -> String {
    ruleset::probe_abi().to_string()
}
