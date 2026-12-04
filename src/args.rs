//! Command-line parsing (platform-neutral, unit-tested).
//!
//! ```text
//! exec-sandbox --cwd <DIR> [--env KEY=VALUE]... [--kill-after SECS] -- <PROGRAM> [ARGS...]
//! exec-sandbox --policy
//! exec-sandbox --help
//! ```
//!
//! The command is taken as an explicit argv vector; no shell is ever
//! involved, so shell metacharacters in arguments are inert.

use std::ffi::OsString;
use std::fmt;
use std::path::{Path, PathBuf};

#[derive(Debug)]
pub enum Action {
    Run(Invocation),
    Policy,
    Help,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Invocation {
    /// Canonical absolute path of the only writable root.
    pub cwd: PathBuf,
    /// Extra environment variables, applied after the wrapper defaults.
    pub env: Vec<(OsString, OsString)>,
    /// Watchdog deadline in seconds (`--kill-after`); `None` disables it.
    pub kill_after: Option<u64>,
    /// Target program (`argv[0]` of the child).
    pub program: OsString,
    /// Remaining arguments, passed verbatim.
    pub argv: Vec<OsString>,
}

#[derive(Debug)]
pub enum UsageError {
    MissingOptionValue(&'static str),
    DuplicateOption(&'static str),
    UnknownOption(OsString),
    UnexpectedArgument(OsString),
    MalformedEnv(OsString),
    MissingCwd,
    MissingProgram,
    MalformedKillAfter(OsString),
    CwdNotAbsolute(PathBuf),
    CwdUnresolvable {
        path: PathBuf,
        source: std::io::Error,
    },
    CwdNotDirectory(PathBuf),
    CwdIsFilesystemRoot,
}

impl fmt::Display for UsageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingOptionValue(option) => write!(f, "option {option} requires a value"),
            Self::DuplicateOption(option) => write!(f, "option {option} given more than once"),
            Self::UnknownOption(argument) => write!(f, "unknown option {argument:?}"),
            Self::UnexpectedArgument(argument) => {
                write!(f, "unexpected argument {argument:?} (options end at `--`)")
            }
            Self::MalformedEnv(argument) => write!(
                f,
                "malformed --env value {argument:?} (expected KEY=VALUE with a POSIX name)"
            ),
            Self::MissingCwd => write!(f, "missing mandatory option --cwd"),
            Self::MissingProgram => {
                write!(f, "missing program (expected `-- <PROGRAM> [ARGS...]`)")
            }
            Self::MalformedKillAfter(argument) => write!(
                f,
                "malformed --kill-after value {argument:?} (expected a positive integer)"
            ),
            Self::CwdNotAbsolute(path) => write!(f, "--cwd must be absolute: {path:?}"),
            Self::CwdUnresolvable { path, source } => {
                write!(f, "--cwd {path:?} cannot be resolved: {source}")
            }
            Self::CwdNotDirectory(path) => write!(f, "--cwd is not a directory: {path:?}"),
            Self::CwdIsFilesystemRoot => {
                write!(f, "refusing the filesystem root as the writable --cwd")
            }
        }
    }
}

impl std::error::Error for UsageError {}

pub fn parse(mut arguments: impl Iterator<Item = OsString>) -> Result<Action, UsageError> {
    let mut cwd: Option<PathBuf> = None;
    let mut env: Vec<(OsString, OsString)> = Vec::new();
    let mut kill_after: Option<u64> = None;

    loop {
        let Some(argument) = arguments.next() else {
            return Err(if cwd.is_none() {
                UsageError::MissingCwd
            } else {
                UsageError::MissingProgram
            });
        };

        match argument.to_str() {
            Some("--help" | "-h") => return Ok(Action::Help),
            Some("--policy") => return Ok(Action::Policy),
            Some("--cwd") => {
                if cwd.is_some() {
                    return Err(UsageError::DuplicateOption("--cwd"));
                }
                let value = arguments
                    .next()
                    .ok_or(UsageError::MissingOptionValue("--cwd"))?;
                if value.is_empty() {
                    return Err(UsageError::MissingOptionValue("--cwd"));
                }
                cwd = Some(PathBuf::from(value));
            }
            Some("--env") => {
                let value = arguments
                    .next()
                    .ok_or(UsageError::MissingOptionValue("--env"))?;
                env.push(parse_env(value)?);
            }
            Some(flag) if flag.starts_with("--env=") => {
                env.push(parse_env(OsString::from(&flag["--env=".len()..]))?);
            }
            Some("--kill-after") => {
                if kill_after.is_some() {
                    return Err(UsageError::DuplicateOption("--kill-after"));
                }
                let value = arguments
                    .next()
                    .ok_or(UsageError::MissingOptionValue("--kill-after"))?;
                kill_after = Some(parse_kill_after(value)?);
            }
            Some(flag) if flag.starts_with("--kill-after=") => {
                let text = flag["--kill-after=".len()..].to_string();
                match text.parse::<u64>() {
                    Ok(secs) if secs >= 1 => kill_after = Some(secs),
                    _ => {
                        return Err(UsageError::MalformedKillAfter(OsString::from(text)));
                    }
                }
            }
            Some("--") => {
                let program = arguments.next().ok_or(UsageError::MissingProgram)?;
                let argv: Vec<OsString> = arguments.collect();
                let cwd = cwd.ok_or(UsageError::MissingCwd)?;
                return Ok(Action::Run(Invocation {
                    cwd: validate_cwd(cwd)?,
                    env,
                    kill_after,
                    program,
                    argv,
                }));
            }
            Some(flag) if flag.starts_with("--") => {
                return Err(UsageError::UnknownOption(argument));
            }
            Some(_) | None => return Err(UsageError::UnexpectedArgument(argument)),
        }
    }
}

fn parse_env(value: OsString) -> Result<(OsString, OsString), UsageError> {
    let malformed = || UsageError::MalformedEnv(value.clone());
    let text = value.to_str().ok_or_else(malformed)?;
    let (key, val) = text.split_once('=').ok_or_else(malformed)?;
    let mut bytes = key.bytes();
    let valid = match bytes.next() {
        Some(first) if first.is_ascii_alphabetic() || first == b'_' => {
            bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        }
        _ => false,
    };
    if !valid {
        return Err(malformed());
    }
    Ok((OsString::from(key), OsString::from(val)))
}

fn parse_kill_after(value: OsString) -> Result<u64, UsageError> {
    let malformed = || UsageError::MalformedKillAfter(value.clone());
    let text = value.to_str().ok_or_else(malformed)?;
    text.parse::<u64>()
        .ok()
        .filter(|secs| *secs >= 1)
        .ok_or_else(malformed)
}

fn validate_cwd(path: PathBuf) -> Result<PathBuf, UsageError> {
    if !path.is_absolute() {
        return Err(UsageError::CwdNotAbsolute(path));
    }
    let canonical = std::fs::canonicalize(&path).map_err(|source| UsageError::CwdUnresolvable {
        path: path.clone(),
        source,
    })?;
    if canonical == Path::new("/") {
        return Err(UsageError::CwdIsFilesystemRoot);
    }
    if !canonical.is_dir() {
        return Err(UsageError::CwdNotDirectory(canonical));
    }
    Ok(canonical)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    fn parse_args(items: &[&str]) -> Result<Action, UsageError> {
        parse(items.iter().map(OsString::from))
    }

    fn existing_dir() -> String {
        std::env::temp_dir()
            .to_str()
            .expect("temp dir is UTF-8")
            .to_owned()
    }

    fn run_of(action: Action) -> Invocation {
        match action {
            Action::Run(invocation) => invocation,
            Action::Policy | Action::Help => panic!("expected Run"),
        }
    }

    #[test]
    fn parses_minimal_invocation() {
        let dir = existing_dir();
        let invocation =
            run_of(parse_args(&["--cwd", &dir, "--", "bash", "-c", "echo hi"]).unwrap());
        assert!(invocation.cwd.is_absolute());
        assert_eq!(invocation.program, OsStr::new("bash"));
        assert_eq!(
            invocation.argv,
            vec![OsString::from("-c"), OsString::from("echo hi")]
        );
        assert!(invocation.env.is_empty());
    }

    #[test]
    fn requires_mandatory_separator() {
        let dir = existing_dir();
        let error = parse_args(&["--cwd", &dir, "bash"]).unwrap_err();
        assert!(
            matches!(error, UsageError::UnexpectedArgument(_)),
            "{error}"
        );
    }

    #[test]
    fn rejects_unknown_option() {
        let error = parse_args(&["--nope", "x"]).unwrap_err();
        assert!(matches!(error, UsageError::UnknownOption(_)), "{error}");
    }

    #[test]
    fn rejects_duplicate_cwd() {
        let dir = existing_dir();
        let error = parse_args(&["--cwd", &dir, "--cwd", &dir, "--", "true"]).unwrap_err();
        assert!(
            matches!(error, UsageError::DuplicateOption("--cwd")),
            "{error}"
        );
    }

    #[test]
    fn rejects_missing_program() {
        let dir = existing_dir();
        let error = parse_args(&["--cwd", &dir, "--"]).unwrap_err();
        assert!(matches!(error, UsageError::MissingProgram), "{error}");
    }

    #[test]
    fn requires_cwd() {
        let error = parse_args(&["--", "true"]).unwrap_err();
        assert!(matches!(error, UsageError::MissingCwd), "{error}");
    }

    #[test]
    fn parses_env_pairs() {
        let dir = existing_dir();
        let invocation = run_of(
            parse_args(&[
                "--env",
                "FOO=1",
                "--env=BAR=two=2",
                "--cwd",
                &dir,
                "--",
                "true",
            ])
            .unwrap(),
        );
        assert_eq!(
            invocation.env,
            vec![
                (OsString::from("FOO"), OsString::from("1")),
                (OsString::from("BAR"), OsString::from("two=2")),
            ]
        );
    }

    #[test]
    fn rejects_malformed_env() {
        let dir = existing_dir();
        for bad in ["NOEQUALS", "1BAD=x", "=x", "BAD-NAME=x"] {
            let error = parse_args(&["--env", bad, "--cwd", &dir, "--", "true"]).unwrap_err();
            assert!(
                matches!(error, UsageError::MalformedEnv(_)),
                "{bad}: {error}"
            );
        }
    }

    #[test]
    fn rejects_relative_cwd() {
        let error = parse_args(&["--cwd", "relative/dir", "--", "true"]).unwrap_err();
        assert!(matches!(error, UsageError::CwdNotAbsolute(_)), "{error}");
    }

    #[test]
    fn rejects_unresolvable_cwd() {
        let missing = std::env::temp_dir()
            .join("exec-sandbox-definitely-not-here")
            .to_str()
            .expect("temp dir is UTF-8")
            .to_owned();
        let error = parse_args(&["--cwd", &missing, "--", "true"]).unwrap_err();
        assert!(
            matches!(error, UsageError::CwdUnresolvable { .. }),
            "{error}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn rejects_filesystem_root_cwd() {
        let error = parse_args(&["--cwd", "/", "--", "true"]).unwrap_err();
        assert!(matches!(error, UsageError::CwdIsFilesystemRoot), "{error}");
    }

    #[test]
    fn parses_help_and_policy() {
        assert!(matches!(parse_args(&["--help"]).unwrap(), Action::Help));
        assert!(matches!(parse_args(&["--policy"]).unwrap(), Action::Policy));
    }

    #[test]
    fn parses_kill_after() {
        let dir = existing_dir();
        let invocation =
            run_of(parse_args(&["--kill-after", "30", "--cwd", &dir, "--", "true"]).unwrap());
        assert_eq!(invocation.kill_after, Some(30));
        let invocation =
            run_of(parse_args(&["--kill-after=600", "--cwd", &dir, "--", "true"]).unwrap());
        assert_eq!(invocation.kill_after, Some(600));
    }

    #[test]
    fn rejects_malformed_kill_after() {
        let dir = existing_dir();
        for bad in ["0", "-1", "abc", ""] {
            let error =
                parse_args(&["--kill-after", bad, "--cwd", &dir, "--", "true"]).unwrap_err();
            assert!(
                matches!(error, UsageError::MalformedKillAfter(_)),
                "{bad}: {error}"
            );
        }
        let error = parse_args(&[
            "--kill-after",
            "1",
            "--kill-after",
            "2",
            "--cwd",
            &dir,
            "--",
            "true",
        ])
        .unwrap_err();
        assert!(matches!(error, UsageError::DuplicateOption("--kill-after")));
    }

    #[test]
    fn kill_after_is_none_by_default() {
        let dir = existing_dir();
        let invocation = run_of(parse_args(&["--cwd", &dir, "--", "true"]).unwrap());
        assert_eq!(invocation.kill_after, None);
    }
}
