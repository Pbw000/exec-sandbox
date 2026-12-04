//! Compiled-in sandbox policy.
//!
//! `build.rs` parses `config/sandbox.toml` and emits `sandbox_policy.rs` into
//! `OUT_DIR`; it is `include!`d here so the `RlimitResource` tag stays in the
//! crate (the generated `RLIMITS` table refers to it).

/// Resource tag for the baked `[[limits]]` entries. The numeric mapping to
/// `RLIMIT_*` lives in the Linux sandbox module; this enum exists on every
/// target because the generated policy file references it unconditionally.
#[derive(Debug, Clone, Copy)]
pub enum RlimitResource {
    /// `RLIMIT_CPU`, seconds.
    Cpu,
    /// `RLIMIT_FSIZE`, bytes.
    Fsize,
    /// `RLIMIT_CORE`, bytes.
    Core,
    /// `RLIMIT_NPROC`, processes.
    Nproc,
    /// `RLIMIT_NOFILE`, descriptors.
    NoFile,
    /// `RLIMIT_MEMLOCK`, bytes.
    MemLock,
    /// `RLIMIT_AS`, bytes of virtual address space.
    As,
}

include!(concat!(env!("OUT_DIR"), "/sandbox_policy.rs"));

/// `--policy` rendering of a limit: `inf` for `RLIM_INFINITY`, raw otherwise.
pub fn format_limit(value: u64) -> String {
    if value == u64::MAX {
        "inf".to_owned()
    } else {
        value.to_string()
    }
}
