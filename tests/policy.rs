//! Platform-neutral checks of the compiled-in policy and `--policy` output.

use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_exec-sandbox");

fn policy() -> String {
    let output = Command::new(BIN)
        .arg("--policy")
        .output()
        .expect("spawn exec-sandbox --policy");
    assert!(
        output.status.success(),
        "--policy failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("policy output is UTF-8")
}

#[test]
fn policy_dump_contains_the_baked_config() {
    let text = policy();
    assert!(text.contains("config-digest: 0x"), "{text}");
    assert!(text.contains("student-user: dip-student"), "{text}");
    assert!(
        text.contains("rx: /usr/bin"),
        "rx class must be baked in: {text}"
    );
    assert!(text.contains("ro: /etc/passwd"), "{text}");
    assert!(text.contains("x: /"), "{text}");
    assert!(text.contains("rw: /dev/null"), "{text}");
    assert!(!text.lines().any(|line| line.trim() == "rw: /"), "{text}");
    assert!(
        text.contains("symlink-create: denied"),
        "the shipped policy denies symlink creation: {text}"
    );
    assert!(text.contains("rlimit Nproc: 32/48"), "{text}");
    assert!(text.contains("rlimit As: 1073741824/1073741824"), "{text}");
    assert!(
        text.contains("network: deny"),
        "the shipped policy denies TCP: {text}"
    );
    assert!(text.contains("seccomp:"), "{text}");
}

#[test]
fn help_documents_the_fail_closed_exit_codes() {
    let output = Command::new(BIN)
        .arg("--help")
        .output()
        .expect("spawn exec-sandbox --help");
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).expect("help is UTF-8");
    for code in ["2    usage error", "125", "126", "127"] {
        assert!(text.contains(code), "help misses {code:?}: {text}");
    }
}
