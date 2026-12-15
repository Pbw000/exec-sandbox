# exec-sandbox

Fail-closed **Landlock + seccomp** sandbox wrapper for per-execution untrusted
code. One process per execution, spawned by the host server, sandboxed by the
kernel before the target command ever runs.

This is a rewrite of `dip-exec` on high-level, memory-safe abstractions:

| Concern | Hand-written original | This crate |
|---|---|---|
| Landlock ruleset | raw `landlock_*` syscalls, manual ABI masking | [`landlock`](https://crates.io/crates/landlock) 0.4 (safe API, ABI compatibility built in) |
| seccomp-bpf | hand-assembled BPF + `prctl` | [`seccompiler`](https://crates.io/crates/seccompiler) 0.5 (pure-Rust compiler used by Firecracker) |
| credentials, rlimits, fork/wait/kill, chown | `libc` directly | [`nix`](https://crates.io/crates/nix) 0.32 wrappers |
| exec / PATH lookup | `execvp` + `CString` arrays | `std::process::Command` + explicit PATH resolution |
| CLI parsing | hand-written argv loop | [`clap`](https://crates.io/crates/clap) 4 derive (semantic checks still return exit 2) |
| policy file | custom line-oriented `sandbox.conf` | `config/sandbox.toml` |

The **policy semantics are identical**: same rule classes, same rights gated by
the same ABI levels, same rlimit defaults, same privilege drop order, same
seccomp deny list, same exit-code contract, same `--cwd`/`--env`/`--kill-after`
contract.

- **Compile-time policy.** `config/sandbox.toml` is parsed by `build.rs` and
  baked into the binary as `&'static` path lists plus a config digest. Changing
  the policy requires a rebuild; `exec-sandbox --policy` prints what is baked
  in.
- **Runtime writable root.** The only writable location is the mandatory
  `--cwd <DIR>` argument (the caller-provided directory).
- **No shell.** The target command is handed over as an explicit argv vector;
  shell metacharacters in arguments are inert by construction.
- **Fail-closed.** If Landlock is unavailable, the policy is not
  `FullyEnforced`, or any rule cannot be applied, the wrapper refuses to
  execute (exit 125/126) instead of degrading.

## Usage

```text
exec-sandbox --cwd <DIR> [--env KEY=VALUE]... [--kill-after SECS] -- <PROGRAM> [ARGS...]
exec-sandbox --policy
exec-sandbox --help
```

| Exit code | Meaning |
|---|---|
| target's own | execution finished |
| 2 | usage error |
| 125 | Landlock unavailable on this kernel (or `network.deny` without ABI 4) |
| 126 | sandbox setup failed (fail-closed) |
| 127 | exec of the target program failed |

Typical server-side invocation:

```rust
let child = Command::new("/opt/dip_agent/exec-sandbox")
    .arg("--cwd").arg(student_dir)
    .arg("--")
    .arg("bash").arg("-c").arg(script)
    .stdout(Stdio::piped())
    .spawn()?;
```

`--cwd` is canonicalized once and must be an absolute, existing directory other
than `/`.

`--kill-after SECS` forks a root watchdog that `SIGKILL`s the child's process
group when the deadline expires, so the server can enforce timeouts without
holding root itself. The killed status surfaces as `128+SIGKILL` (137).

## Environment

The inherited environment is **cleared** before exec (server secrets never
reach sandboxed code). The wrapper then sets:

| Variable | Value |
|---|---|
| `PATH` | `environment.path` from the policy (`/opt/dip/py/bin:/usr/local/bin:/usr/bin:/bin` in the shipped config) — the shared read-only Python venv first, so `python3` is the warmed scientific/office stack |
| `HOME` | `<cwd>` |
| `TMPDIR` | `<cwd>/.tmp` |
| `XDG_CACHE_HOME` / `XDG_CONFIG_HOME` | `<cwd>/.cache` / `<cwd>/.config` |
| `PYTHONPYCACHEPREFIX` | `<cwd>/.pycache` (keeps shared site-packages read-only) |
| `JOBLIB_MULTIPROCESSING` | `0` (no `/dev/shm` grant: joblib/sklearn stay serial) |

Scratch directories are created (best effort) before the rules are applied.
`--env KEY=VALUE` overrides any of the defaults above.

## Policy file

`config/sandbox.toml` is validated at build time: unknown keys, relative or
non-normalized paths, duplicate paths across classes, `rw = ["/"]`, unknown
limit resources and `soft > hard` all fail the build.

```toml
[network]
deny = true                 # Landlock TCP scope (ABI >= 4) + seccomp sockets

[privileges]
user = "dip-student"        # mandatory privilege drop; wrapper must start as root

[environment]
path = "/opt/dip/py/bin:/usr/local/bin:/usr/bin:/bin"

[[limits]]                  # RLIMIT_* applied before exec
resource = "as"             # cpu/fsize/core/nproc/nofile/memlock/as
soft = "1GiB"
hard = "1GiB"

[paths]
ro = ["/etc/passwd", ...]   # read_file + read_dir
rx = ["/bin", ...]          # ro + execute
x  = ["/"]                  # execute only (directory traversal / exec)
rw = ["/dev/null"]          # read/write, except creating symbolic links
```

`soft`/`hard` accept a decimal value, `inf`, or a `K`/`M`/`G`
(`KiB`/`MiB`/`GiB`) binary suffix.

Landlock only reaches a path if every ancestor directory carries the EXECUTE
right, which is why the shipped config grants `x = ["/"]` (traverse + exec
anywhere, reads still restricted to the rules below).

Missing rule paths on the deployed host are skipped (they cannot leak
anything); set `EXEC_SANDBOX_DEBUG=1` to see them.

Landlock rights are negotiated against the detected ABI exactly like the
original wrapper (v1 core, `REFER` at v2 / Linux 5.19, `TRUNCATE` at v3 / 6.2,
`IOCTL_DEV` at v5 / 6.10). Newer rights (`RESOLVE_UNIX` on v9, the UDP network
scope on v10) are deliberately left unhandled so older and newer kernels behave
the same way.

Creating a symbolic link is denied everywhere (`MakeSym` is handled but granted
on no path): Landlock judges a link by its name, never its target, so a granted
`MakeSym` would let sandboxed code plant a link to any host path without
breaking a rule — and the dip server opens model-controlled names in the same
workspace (prompt sources, uploads) and follows them. Links that predate the
policy still work, subject to the rights of whatever they point at.

`--policy` prints the digest (`0x...` FNV-1a of the raw TOML bytes), the
detected ABI, every rule and the limits, so a deployment can be verified
byte for byte against the source config.

## Seccomp

A deny-by-default filter is installed after the privilege drop and cannot be
removed:

- flat `EPERM` list (52 syscalls: the 47 of the dip-exec baseline plus the
  exec-sandbox hardening tail below): ptrace,
  syslog, the `*setuid` family, `capset`, mknod, the mount family
  (`mount`/`umount2`/`pivot_root`/`open_tree`/`move_mount`/`fsopen`/`fsconfig`/
  `fsmount`/`fspick`/`mount_setattr`), swap*, reboot, iopl/ioperm,
  `init_module`/`finit_module`/`delete_module`, quotactl, kexec, the keyring
  family, `unshare`, `setns`, `perf_event_open`, `fanotify_init`,
  `name_to_handle_at`/`open_by_handle_at`, `process_vm_readv`/
  `process_vm_writev`, `bpf`, `userfaultfd`;
- `clone` with any namespace flag (`NEWNS`/`NEWUTS`/`NEWIPC`/`NEWUSER`/
  `NEWPID`/`NEWNET`) → `EPERM`, while fork/vfork/threads keep working;
- `socket` with any family other than `AF_UNIX` → `EPERM`
  (`AF_INET`, `AF_INET6`, netlink, packet);
- `clone3` → `ENOSYS`, so glibc falls back to the inspected `clone` path.
- the io_uring family (`io_uring_setup`/`enter`/`register`) → `EPERM`:
  a recurring kernel LPE and seccomp-visibility surface; nothing a
  coursework workload runs creates io_uring instances;
- `connect`/`bind` → `EPERM`: Landlock does not mediate AF_UNIX `connect`,
  so a DAC-permitted host socket (a world-writable dbus socket, for one)
  would otherwise be dialable from inside the sandbox. `socketpair(2)` — the
  only socket primitive multiprocessing needs — is a separate syscall and
  stays available.

Both filters carry seccompiler's architecture gate: a syscall issued with a
foreign `AUDIT_ARCH` kills the process instead of being evaluated against the
wrong syscall table.

## Building

```bash
cargo build --release
cargo test            # unit tests everywhere; integration tests on Linux only
```

Linux `x86_64` and `aarch64` are supported; any other architecture builds but
fails closed at setup (no seccomp policy is defined for it).

Integration tests need a kernel with Landlock enabled (5.13+, ABI 4 for the
network test) and, for the privilege-drop test, root. Without root the test
observes the documented fail-closed exit 126; without Landlock the tests skip.

Deploy: the policy sets `privileges.user`, so the wrapper must start as root
and drop to the student account; install it as `4750 root:<server-group>`
(setuid root, executable only by the server's group) next to the server
binary. Without the privilege drop, every world-readable host file the policy
lists under `ro` remains readable; the drop is what turns DAC into the read
boundary, so a non-root start fails closed with exit 126.

## Security model / residual risks

- Kernel-enforced path boundary; the application-level path guard remains the
  first layer (per-tenant routing, fail-closed on its own).
- Landlock does not mediate CPU/memory/IO quotas (use cgroup v2) or ptrace
  (the seccomp filter denies it; `kernel.yama.ptrace_scope` remains useful).
- The network scope covers TCP only; UDP/ICMP/raw are cut by the seccomp
  socket-family rule. `AF_UNIX` stays available for `multiprocessing`
  socketpairs — the same trade-off as the original wrapper.
- The watchdog kills the child's process group; a child that calls `setpgid`
  itself can leave the group and escape `--kill-after` (it cannot escape the
  Landlock/seccomp layers). Use cgroup-level kill or trust the server's own
  timeout as a backstop when that matters.
- Landlock restrictions are irreversible and per-process; the server process is
  never restricted — only the spawned wrapper is.
- Landlock has no read-deny: read access is a whitelist of paths, so anything
  not granted is unreadable, but nothing inside a granted directory can be
  hidden.

## License

AGPL-3.0-or-later — see [LICENSE](LICENSE).
