//! End-to-end tests for the `exec-sandbox` binary.
//!
//! Linux-only: they exercise the real Landlock + seccomp path. Each test is
//! skipped (with a note on stderr) when the kernel cannot provide Landlock.

#![cfg(target_os = "linux")]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

/// `true` when python3 is available (used to exercise real library stacks).
fn python3_available() -> bool {
    Command::new("python3")
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success())
}

const BIN: &str = env!("CARGO_BIN_EXE_exec-sandbox");

fn landlock_abi() -> Option<i32> {
    let output = Command::new(BIN).arg("--policy").output().ok()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    stdout
        .lines()
        .find_map(|line| line.trim().strip_prefix("landlock-abi: "))
        .and_then(|value| value.trim().parse().ok())
}

fn sandbox_root(tag: &str) -> Option<PathBuf> {
    if landlock_abi().is_none() {
        eprintln!("skipping {tag}: Landlock unavailable on this kernel");
        return None;
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root =
        std::env::temp_dir().join(format!("exec-sandbox-{tag}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(root.join("student")).unwrap();
    Some(root)
}

fn run(cwd: &Path, argv: &[&str]) -> Output {
    Command::new(BIN)
        .arg("--cwd")
        .arg(cwd)
        .arg("--")
        .args(argv)
        .output()
        .expect("spawn exec-sandbox")
}

fn describe(output: &Output) -> String {
    format!(
        "status={:?} stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn writes_inside_cwd_are_allowed() {
    let Some(root) = sandbox_root("inside") else {
        return;
    };
    let student = root.join("student");
    let output = run(&student, &["/bin/sh", "-c", "printf hi > inside.txt"]);
    assert!(output.status.success(), "{}", describe(&output));
    assert_eq!(
        fs::read_to_string(student.join("inside.txt")).unwrap(),
        "hi"
    );
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn writes_outside_cwd_are_denied() {
    let Some(root) = sandbox_root("outside") else {
        return;
    };
    let student = root.join("student");
    let output = run(&student, &["/bin/sh", "-c", "printf hi > ../outside.txt"]);
    assert!(!output.status.success(), "{}", describe(&output));
    assert!(!root.join("outside.txt").exists());
    fs::remove_dir_all(&root).unwrap();
}

/// Creating a symbolic link is denied everywhere (`MakeSym` is handled but
/// granted on no path): Landlock judges a link by its name, never its target,
/// so a planted link could steer any name-following reader — the dip server
/// opens model-controlled names (prompt sources, uploads) in this very
/// directory. A regular file stays writable (see
/// `writes_inside_cwd_are_allowed`).
#[test]
fn symbolic_links_cannot_be_created_in_the_writable_root() {
    let Some(root) = sandbox_root("symlink") else {
        return;
    };
    let student = root.join("student");
    let output = run(
        &student,
        &[
            "/bin/sh",
            "-c",
            "if ln -s /etc/passwd planted; then echo CREATED; else echo DENIED; fi",
        ],
    );
    assert!(output.status.success(), "{}", describe(&output));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        "DENIED",
        "{}",
        describe(&output)
    );
    assert!(
        !root.join("student/planted").exists(),
        "a symbolic link was created in the writable root"
    );

    if python3_available() {
        let output = run(
            &student,
            &[
                "python3",
                "-c",
                "import os\ntry:\n    os.symlink('/etc/passwd', 'planted.py')\n    print('created')\nexcept OSError as error:\n    print(f'errno={error.errno}')",
            ],
        );
        assert!(output.status.success(), "{}", describe(&output));
        assert_eq!(
            String::from_utf8_lossy(&output.stdout).trim(),
            "errno=13",
            "{}",
            describe(&output)
        );
        assert!(!root.join("student/planted.py").exists());
    }
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn shared_read_only_paths_are_readable() {
    let Some(root) = sandbox_root("read") else {
        return;
    };
    let student = root.join("student");
    // READ_FILE on listed /etc entries must work, while listing /etc itself
    // must be denied: the whole directory is deliberately NOT granted, so
    // shadow/ssh/network dotfiles are invisible (they are not in the policy).
    let output = run(
        &student,
        &[
            "/bin/sh",
            "-c",
            "head -c 1 /etc/passwd >/dev/null && ls /etc/ld.so.cache >/dev/null && ! ls /etc >/dev/null 2>&1",
        ],
    );
    assert!(output.status.success(), "{}", describe(&output));
    fs::remove_dir_all(&root).unwrap();
}

/// Sandboxed code must land unprivileged. As root (CI, production server) the
/// wrapper drops to the configured account; as any other caller the policy
/// forces exit 126 (fail-closed), because the drop is mandatory.
#[test]
fn student_code_runs_unprivileged() {
    let Some(root) = sandbox_root("drop") else {
        return;
    };
    let student = root.join("student");
    let output = run(&student, &["/bin/sh", "-c", "id -u"]);
    if output.status.code() == Some(126) {
        // Not started as root: fail-closed is the documented behaviour.
        fs::remove_dir_all(&root).unwrap();
        return;
    }
    assert!(output.status.success(), "{}", describe(&output));
    let uid = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    assert_ne!(uid, "0", "student code ran as root: uid={uid}");
    fs::remove_dir_all(&root).unwrap();
}

/// Outbound TCP must be denied by the Landlock network scope (kernel ABI 4+):
/// connect fails with EACCES (PermissionError), not ECONNREFUSED, which
/// distinguishes the sandbox from an empty port.
#[test]
fn outbound_tcp_is_denied() {
    if !python3_available() {
        eprintln!("skipping outbound_tcp_is_denied: no python3");
        return;
    }
    let Some(root) = sandbox_root("net") else {
        return;
    };
    let student = root.join("student");
    let output = run(
        &student,
        &[
            "python3",
            "-c",
            "import socket; socket.create_connection((\"127.0.0.1\", 1), 1)",
        ],
    );
    assert!(!output.status.success(), "{}", describe(&output));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("PermissionError"), "stderr: {stderr}");
    fs::remove_dir_all(&root).unwrap();
}

/// The seccomp filter must deny the classic pre-escape primitives: user
/// namespace creation (unshare -Ur) and ptrace. Both fail with EPERM.
#[test]
fn kernel_attack_surface_is_blocked() {
    let Some(root) = sandbox_root("seccomp") else {
        return;
    };
    let student = root.join("student");

    let unshare = run(&student, &["/usr/bin/unshare", "-Ur", "true"]);
    assert!(
        !unshare.status.success(),
        "unshare -Ur unexpectedly succeeded: {}",
        describe(&unshare)
    );

    if python3_available() {
        let ptrace = run(
            &student,
            &[
                "python3",
                "-c",
                "import ctypes; libc=ctypes.CDLL(\"libc.so.6\", use_errno=True); \
                 libc.ptrace(16, 1, 0, 0); \
                 raise SystemExit(f\"errno={ctypes.get_errno()}\")",
            ],
        );
        let stderr = String::from_utf8_lossy(&ptrace.stderr);
        assert!(stderr.contains("errno=1"), "ptrace errno: {stderr}");
    }
    fs::remove_dir_all(&root).unwrap();
}

/// The 47-entry flat deny list must cover the ctypes-reachable kernel
/// primitives added on top of the original baseline (process_vm_*, bpf,
/// userfaultfd, the fsopen mount family, finit_module).
#[test]
fn ctypes_kernel_primitives_are_blocked() {
    if std::env::consts::ARCH != "x86_64" {
        eprintln!(
            "skipping ctypes_kernel_primitives_are_blocked: syscall numbers are x86_64-specific"
        );
        return;
    }
    if !python3_available() {
        eprintln!("skipping ctypes_kernel_primitives_are_blocked: no python3");
        return;
    }
    let Some(root) = sandbox_root("ctypes") else {
        return;
    };
    let student = root.join("student");
    let script = r#"import ctypes
libc = ctypes.CDLL("libc.so.6", use_errno=True)
checks = {
    "process_vm_readv": 310,
    "process_vm_writev": 311,
    "finit_module": 313,
    "bpf": 321,
    "userfaultfd": 323,
    "open_tree": 428,
    "move_mount": 429,
    "fsopen": 430,
    "fsconfig": 431,
    "fsmount": 432,
    "fspick": 433,
    "mount_setattr": 442,
}
bad = []
for name, nr in checks.items():
    ctypes.set_errno(0)
    libc.syscall(nr, 0, 0, 0, 0, 0, 0)
    errno = ctypes.get_errno()
    if errno != 1:
        bad.append((name, errno))
print("bad=%r" % bad if bad else "ok")
raise SystemExit(0 if not bad else 1)
"#;
    let output = run(&student, &["python3", "-c", script]);
    assert!(output.status.success(), "{}", describe(&output));
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "ok");
    fs::remove_dir_all(&root).unwrap();
}

/// The baked rlimits must be visible inside the sandbox (bash `ulimit`
/// reports soft limits): nproc 32, nofile 256, core 0 per sandbox.toml.
#[test]
fn rlimits_are_applied() {
    let Some(root) = sandbox_root("rlimit") else {
        return;
    };
    let student = root.join("student");
    // bash, not dash: dash's ulimit builtin does not understand `-u`.
    let output = run(
        &student,
        &[
            "/bin/bash",
            "-c",
            r#"echo "$(ulimit -u) $(ulimit -n) $(ulimit -c)""#,
        ],
    );
    assert!(output.status.success(), "{}", describe(&output));
    let values = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    assert_eq!(values, "32 256 0", "soft limits inside the sandbox");
    fs::remove_dir_all(&root).unwrap();
}

/// `--kill-after` must SIGKILL the hung sandboxed tree from the root watchdog
/// and surface it as exit 137 (128+SIGKILL), well below the 60 s sleep.
#[test]
fn kill_after_terminates_hung_students() {
    let Some(root) = sandbox_root("watchdog") else {
        return;
    };
    let student = root.join("student");
    let started = Instant::now();
    let output = Command::new(BIN)
        .arg("--cwd")
        .arg(&student)
        .arg("--kill-after")
        .arg("2")
        .arg("--")
        .arg("/bin/sleep")
        .arg("60")
        .output()
        .expect("spawn exec-sandbox with --kill-after");
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(15),
        "watchdog took {elapsed:?} to kill a 60 s sleep"
    );
    assert_eq!(output.status.code(), Some(137), "{}", describe(&output));
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn arguments_are_passed_verbatim() {
    let Some(root) = sandbox_root("argv") else {
        return;
    };
    let student = root.join("student");
    let output = run(&student, &["/bin/echo", "a b", "$HOME;echo injected"]);
    assert!(output.status.success(), "{}", describe(&output));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "a b $HOME;echo injected\n"
    );
    fs::remove_dir_all(&root).unwrap();
}

/// `argv[0]` must be the program name exactly as given, not the resolved
/// absolute path (this is what `execvp` did in the original wrapper).
#[test]
fn argv0_is_the_program_as_given() {
    let Some(root) = sandbox_root("argv0") else {
        return;
    };
    let student = root.join("student");
    let output = run(&student, &["bash", "-c", r#"printf '%s' "$0""#]);
    assert!(output.status.success(), "{}", describe(&output));
    assert_eq!(String::from_utf8_lossy(&output.stdout), "bash");
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn home_and_tmpdir_point_into_cwd() {
    let Some(root) = sandbox_root("env") else {
        return;
    };
    let student = root.join("student");
    let output = run(&student, &["/bin/sh", "-c", "printf '%s' \"$HOME\""]);
    assert!(output.status.success(), "{}", describe(&output));
    let expected = fs::canonicalize(&student).unwrap();
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        expected.to_str().unwrap()
    );
    let output = run(&student, &["/bin/sh", "-c", "printf '%s' \"$TMPDIR\""]);
    assert!(output.status.success(), "{}", describe(&output));
    assert!(String::from_utf8_lossy(&output.stdout).ends_with("/.tmp"));
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn missing_program_exits_127() {
    let Some(root) = sandbox_root("exec") else {
        return;
    };
    let student = root.join("student");
    let output = run(&student, &["/definitely/not/a/program"]);
    assert_eq!(output.status.code(), Some(127), "{}", describe(&output));
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn usage_errors_exit_2() {
    for argv in [
        vec!["--cwd", "relative", "--", "true"],
        vec!["--cwd", "/", "--", "true"],
        vec!["--", "true"],
    ] {
        let output = Command::new(BIN).args(&argv).output().unwrap();
        assert_eq!(
            output.status.code(),
            Some(2),
            "{argv:?}: {}",
            describe(&output)
        );
    }
}
