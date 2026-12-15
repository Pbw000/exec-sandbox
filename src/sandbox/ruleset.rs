//! Landlock ruleset construction on top of the safe `landlock` crate.
//!
//! The crate owns every `landlock_*` system call and the ABI compatibility
//! bookkeeping; this module only decides *what* to restrict:
//!
//! * the handled filesystem rights are gated by the running ABI exactly like
//!   the historical hand-written wrapper (V1 rights, `+Refer` on V2,
//!   `+Truncate` on V3, `+IoctlDev` on V5). Newer rights (`ResolveUnix`, the
//!   UDP network scope, ...) are deliberately *not* handled so the policy
//!   semantics stay identical to the original wrapper;
//! * the writable root (`--cwd`) and the `rw` class get the handled mask
//!   *except* `MakeSym` — see "Why symlink creation is denied" below;
//! * `ro` / `rx` / `x` classes get the corresponding subsets;
//! * the network scope handles TCP bind/connect only when `network.deny` is
//!   set (the TCP-only mask, not `AccessNet::from_all`, which would also
//!   handle UDP on ABI v10).
//!
//! Everything must end up `FullyEnforced` with `no_new_privs`; anything less
//! is a setup failure (the caller exits 126).
//!
//! # Why symlink creation is denied
//!
//! Landlock judges a symbolic link by its *name*, never by its target:
//! granting `MakeSym` on the workspace would let sandboxed code plant a link
//! to any path on the host — including files the sandbox itself may not read —
//! without breaking a single rule. The dip server opens model-controlled
//! names in that same workspace (prompt sources, uploads), and a write or a
//! read through such a name would follow the link. The writable rules below
//! therefore grant every handled right *except* `MakeSym`; a link that
//! predates this policy still obeys the rights of whatever it points at.

use std::path::{Path, PathBuf};

use landlock::{
    ABI, Access, AccessFs, AccessNet, BitFlags, CompatLevel, Compatible, PathBeneath, PathFd,
    Ruleset, RulesetAttr, RulesetCreated, RulesetCreatedAttr, RulesetError, RulesetStatus,
};

use crate::policy::{DENY_NETWORK, RO_PATHS, RW_PATHS, RX_PATHS, X_PATHS};

/// Every Landlock ABI known at compile time, newest first. Keep in sync with
/// the `landlock` crate when it learns a new ABI version.
const KNOWN_ABIS: [ABI; 10] = [
    ABI::V10,
    ABI::V9,
    ABI::V8,
    ABI::V7,
    ABI::V6,
    ABI::V5,
    ABI::V4,
    ABI::V3,
    ABI::V2,
    ABI::V1,
];

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("cannot create the Landlock ruleset: {0}")]
    Create(RulesetError),
    #[error("cannot enforce the Landlock ruleset: {0}")]
    Enforce(RulesetError),
    #[error("cannot inspect rule path {path:?}: {source}")]
    Stat {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("cannot open rule path {path:?}: {source}")]
    Open {
        path: PathBuf,
        source: landlock::PathFdError,
    },
    #[error("cannot add the rule for {path:?}: {source}")]
    AddRule { path: PathBuf, source: RulesetError },
    #[error(
        "the Landlock policy is not fully enforced (status: {status:?}, no_new_privs: {no_new_privs})"
    )]
    NotEnforced {
        status: RulesetStatus,
        no_new_privs: bool,
    },
}

/// Probes the effective Landlock ABI through the public builder API: the
/// newest ABI whose complete filesystem and network access sets are accepted
/// under `HardRequirement`. `ABI::Unsupported` means the kernel has no
/// usable Landlock (or it is disabled at boot).
pub fn probe_abi() -> ABI {
    for abi in KNOWN_ABIS {
        let probed = Ruleset::default()
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(AccessFs::from_all(abi))
            .and_then(|ruleset| {
                if abi < ABI::V4 {
                    Ok(ruleset)
                } else {
                    // ABI 4 added the network scope; ABI 10 added the UDP
                    // rights, which is what distinguishes V10 from V9.
                    ruleset.handle_access(AccessNet::from_all(abi))
                }
            });
        if probed.is_ok() {
            return abi;
        }
    }
    ABI::Unsupported
}

/// Builds the ruleset and installs every policy rule, without enforcing it
/// yet. The caller changes into the writable root before [`enforce`] so the
/// `chdir` observes the pre-restriction filesystem view.
pub fn build(abi: ABI, writable_root: &Path, debug: bool) -> Result<RulesetCreated, Error> {
    let handled = fs_access(abi);
    let mut ruleset = Ruleset::default()
        .handle_access(handled)
        .map_err(Error::Create)?;
    if DENY_NETWORK {
        // TCP only: `AccessNet::from_all` would also handle the ABI-10 UDP
        // rights, changing the policy semantics.
        ruleset = ruleset
            .handle_access(AccessNet::BindTcp | AccessNet::ConnectTcp)
            .map_err(Error::Create)?;
    }
    let mut created = ruleset.create().map_err(Error::Create)?;

    // Writing: everything the ABI can handle except creating a symbolic link
    // (see "Why symlink creation is denied" above). `MakeSym` stays *handled*
    // — removing it from the handled mask would allow links, not deny them.
    let grant = handled & !AccessFs::MakeSym;

    created = add_path(created, writable_root, grant, debug)?;

    let read_only = AccessFs::ReadFile | AccessFs::ReadDir;
    let read_exec = read_only | AccessFs::Execute;
    let groups: [(&[&str], BitFlags<AccessFs>); 4] = [
        (RW_PATHS, grant),
        (RX_PATHS, read_exec),
        (RO_PATHS, read_only),
        (X_PATHS, AccessFs::Execute.into()),
    ];
    for (paths, access) in groups {
        for path in paths {
            created = add_path(created, Path::new(path), access & handled, debug)?;
        }
    }
    Ok(created)
}

/// `landlock_restrict_self` plus the fail-closed status check.
pub fn enforce(created: RulesetCreated) -> Result<(), Error> {
    let status = created.restrict_self().map_err(Error::Enforce)?;
    if status.ruleset == RulesetStatus::FullyEnforced && status.no_new_privs {
        Ok(())
    } else {
        Err(Error::NotEnforced {
            status: status.ruleset,
            no_new_privs: status.no_new_privs,
        })
    }
}

/// Handled filesystem rights for the running ABI: exactly the mask the
/// original hand-written wrapper used, so older and newer kernels behave the
/// same way.
fn fs_access(abi: ABI) -> BitFlags<AccessFs> {
    let mut access = AccessFs::from_all(ABI::V1);
    if abi >= ABI::V2 {
        access |= AccessFs::Refer;
    }
    if abi >= ABI::V3 {
        access |= AccessFs::Truncate;
    }
    if abi >= ABI::V5 {
        access |= AccessFs::IoctlDev;
    }
    access
}

fn add_path(
    created: RulesetCreated,
    path: &Path,
    access: BitFlags<AccessFs>,
    debug: bool,
) -> Result<RulesetCreated, Error> {
    let metadata = match std::fs::metadata(path) {
        Ok(metadata) => metadata,
        // A rule path that does not exist (e.g. /lib64 on some images) is
        // skipped, exactly like the original wrapper.
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
            if debug {
                eprintln!("exec-sandbox: skipping missing rule path {path:?}");
            }
            return Ok(created);
        }
        Err(source) => {
            return Err(Error::Stat {
                path: path.into(),
                source,
            });
        }
    };
    let access = applicable_access(&metadata.file_type(), access);
    if access.is_empty() {
        return Ok(created);
    }
    let fd = PathFd::new(path).map_err(|source| Error::Open {
        path: path.into(),
        source,
    })?;
    created
        .add_rule(PathBeneath::new(fd, access))
        .map_err(|source| Error::AddRule {
            path: path.into(),
            source,
        })
}

/// Rights the kernel accepts for a rule on a file of this type; a rule with
/// e.g. `MAKE_REG` on a character device is rejected with `EINVAL`, so the
/// mask is filtered before it reaches the kernel.
fn applicable_access(
    file_type: &std::fs::FileType,
    access: BitFlags<AccessFs>,
) -> BitFlags<AccessFs> {
    use std::os::unix::fs::FileTypeExt;

    if file_type.is_dir() {
        // Directory rules may carry every right; entries are covered through
        // the parent directory rule.
        access
    } else if file_type.is_file() {
        access & (AccessFs::ReadFile | AccessFs::WriteFile | AccessFs::Execute | AccessFs::Truncate)
    } else if file_type.is_char_device() || file_type.is_block_device() {
        access & (AccessFs::ReadFile | AccessFs::WriteFile | AccessFs::IoctlDev)
    } else if file_type.is_fifo() || file_type.is_socket() {
        access & (AccessFs::ReadFile | AccessFs::WriteFile)
    } else {
        BitFlags::EMPTY
    }
}
