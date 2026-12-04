//! Command-line parsing.
//!
//! The CLI shape is declared with `clap` (derive); the semantic validation
//! that used to live in hand-written parsing (canonicalizing `--cwd`,
//! validating `--env KEY=VALUE`, rejecting `--kill-after 0`) runs right after
//! the clap parse and is reported through `clap::Error`, so every usage
//! failure still exits 2 with a clap-style diagnostic.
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
use std::path::{Path, PathBuf};

use clap::{CommandFactory, Parser, error::ErrorKind};

/// Exit-code contract, rendered under `--help` (and part of the documented
/// contract that the server relies on).
const EXIT_CODES_HELP: &str = "\
EXIT CODES:
  2    usage error
  125  Landlock unavailable on this kernel (fail-closed)
  126  sandbox setup failed (fail-closed)
  127  exec of the target program failed";

/// Declarative CLI definition; every field is validated further below where
/// the check needs real filesystem access or non-UTF-8 values.
#[derive(Debug, Parser)]
#[command(
    name = "exec-sandbox",
    about = "Fail-closed Landlock + seccomp sandbox wrapper",
    after_help = EXIT_CODES_HELP,
    disable_version_flag = true
)]
struct Cli {
    /// Print the baked policy (digest, ABI, rule paths) and exit.
    #[arg(long, exclusive = true)]
    policy: bool,

    /// Mandatory. Absolute path of the only writable root. Canonicalized
    /// once; must exist and must not be `/`.
    #[arg(
        long,
        value_name = "DIR",
        required_unless_present = "policy",
        help = "Mandatory. Absolute path of the only writable root. Canonicalized once; \
                must exist and must not be `/`."
    )]
    cwd: Option<PathBuf>,

    /// Repeatable environment override, applied after the wrapper defaults.
    /// The inherited environment is cleared first (no server secrets leak
    /// into sandboxed code).
    #[arg(
        long = "env",
        value_name = "KEY=VALUE",
        help = "Repeatable. Applied after the wrapper defaults; KEY must be a POSIX \
                environment name. The inherited environment is cleared first."
    )]
    env: Vec<OsString>,

    /// Fork a root watchdog that SIGKILLs the child process group after SECS
    /// seconds.
    #[arg(
        long = "kill-after",
        value_name = "SECS",
        value_parser = parse_kill_after,
        help = "Optional. Fork a root watchdog that SIGKILLs the child process group \
                after SECS seconds, regardless of what the child does."
    )]
    kill_after: Option<u64>,

    /// Everything after `--` is the exact argv of the target program.
    #[arg(
        last = true,
        allow_hyphen_values = true,
        num_args = 1..,
        value_name = "PROGRAM",
        required_unless_present = "policy",
        help = "Mandatory separator. Everything after `--` is the exact argv of the \
                target program; no shell is involved."
    )]
    command: Vec<OsString>,
}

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

/// Parses the wrapper's own CLI. `--help`/`-h` become [`Action::Help`] so the
/// caller controls the output stream; every other failure is a `clap::Error`
/// whose `exit_code()` is 2.
pub fn parse(arguments: impl IntoIterator<Item = OsString>) -> Result<Action, clap::Error> {
    // `try_parse_from` expects `argv[0]`; the caller passes only the options
    // (it strips the real `argv[0]`), so supply the program name here.
    let argv = std::iter::once(OsString::from("exec-sandbox")).chain(arguments);
    let cli = match Cli::try_parse_from(argv) {
        Ok(cli) => cli,
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) =>
        {
            return Ok(Action::Help);
        }
        Err(error) => return Err(error),
    };
    if cli.policy {
        return Ok(Action::Policy);
    }

    let cwd = validate_cwd(cli.cwd.ok_or_else(missing_cwd)?).map_err(usage)?;
    let env = cli
        .env
        .into_iter()
        .map(parse_env)
        .collect::<Result<Vec<_>, _>>()
        .map_err(usage)?;

    let mut command = cli.command.into_iter();
    let program = command
        .next()
        .ok_or_else(|| usage("missing program (expected `-- <PROGRAM> [ARGS...]`)"))?;
    Ok(Action::Run(Invocation {
        cwd,
        env,
        kill_after: cli.kill_after,
        program,
        argv: command.collect(),
    }))
}

/// Renders the clap help (used for `--help`/`-h`).
pub fn print_help() {
    let mut command = Cli::command();
    let _ = command.print_help();
    println!();
}

fn usage(message: impl Into<String>) -> clap::Error {
    Cli::command().error(ErrorKind::ValueValidation, message.into())
}

fn missing_cwd() -> clap::Error {
    usage("missing mandatory option --cwd")
}

/// Positive integer seconds, matching the original parser's contract.
fn parse_kill_after(text: &str) -> Result<u64, String> {
    match text.parse::<u64>() {
        Ok(secs) if secs >= 1 => Ok(secs),
        _ => Err(format!(
            "malformed --kill-after value {text:?} (expected a positive integer)"
        )),
    }
}

fn parse_env(value: OsString) -> Result<(OsString, OsString), String> {
    let malformed =
        || format!("malformed --env value {value:?} (expected KEY=VALUE with a POSIX name)");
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

fn validate_cwd(path: PathBuf) -> Result<PathBuf, String> {
    if !path.is_absolute() {
        return Err(format!("--cwd must be absolute: {path:?}"));
    }
    let canonical = std::fs::canonicalize(&path)
        .map_err(|source| format!("--cwd {path:?} cannot be resolved: {source}"))?;
    if canonical == Path::new("/") {
        return Err("refusing the filesystem root as the writable --cwd".to_owned());
    }
    if !canonical.is_dir() {
        return Err(format!("--cwd is not a directory: {canonical:?}"));
    }
    Ok(canonical)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    fn parse_args(items: &[&str]) -> Result<Action, clap::Error> {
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

    #[track_caller]
    fn assert_usage_error(error: &clap::Error) {
        assert_eq!(error.exit_code(), 2, "{error}");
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
        assert_usage_error(&parse_args(&["--cwd", &dir, "bash"]).unwrap_err());
    }

    #[test]
    fn rejects_unknown_option() {
        assert_usage_error(&parse_args(&["--nope", "x"]).unwrap_err());
    }

    #[test]
    fn rejects_duplicate_cwd() {
        let dir = existing_dir();
        assert_usage_error(&parse_args(&["--cwd", &dir, "--cwd", &dir, "--", "true"]).unwrap_err());
    }

    #[test]
    fn rejects_missing_program() {
        let dir = existing_dir();
        assert_usage_error(&parse_args(&["--cwd", &dir, "--"]).unwrap_err());
    }

    #[test]
    fn requires_cwd() {
        assert_usage_error(&parse_args(&["--", "true"]).unwrap_err());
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
            assert_usage_error(&error);
        }
    }

    #[test]
    fn rejects_relative_cwd() {
        let error = parse_args(&["--cwd", "relative/dir", "--", "true"]).unwrap_err();
        assert_usage_error(&error);
        assert!(error.to_string().contains("must be absolute"), "{error}");
    }

    #[test]
    fn rejects_unresolvable_cwd() {
        let missing = std::env::temp_dir()
            .join("exec-sandbox-definitely-not-here")
            .to_str()
            .expect("temp dir is UTF-8")
            .to_owned();
        let error = parse_args(&["--cwd", &missing, "--", "true"]).unwrap_err();
        assert_usage_error(&error);
        assert!(error.to_string().contains("cannot be resolved"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn rejects_filesystem_root_cwd() {
        let error = parse_args(&["--cwd", "/", "--", "true"]).unwrap_err();
        assert_usage_error(&error);
        assert!(error.to_string().contains("filesystem root"), "{error}");
    }

    #[test]
    fn parses_help_and_policy() {
        assert!(matches!(parse_args(&["--help"]).unwrap(), Action::Help));
        assert!(matches!(parse_args(&["-h"]).unwrap(), Action::Help));
        assert!(matches!(parse_args(&["--policy"]).unwrap(), Action::Policy));
    }

    #[test]
    fn policy_is_exclusive() {
        let dir = existing_dir();
        assert_usage_error(&parse_args(&["--policy", "--cwd", &dir]).unwrap_err());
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
        for bad in ["0", "abc", ""] {
            let error =
                parse_args(&["--kill-after", bad, "--cwd", &dir, "--", "true"]).unwrap_err();
            assert_usage_error(&error);
        }
        let error = parse_args(&["--kill-after", "-1", "--cwd", &dir, "--", "true"]).unwrap_err();
        assert_usage_error(&error);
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
        assert_usage_error(&error);
    }

    #[test]
    fn kill_after_is_none_by_default() {
        let dir = existing_dir();
        let invocation = run_of(parse_args(&["--cwd", &dir, "--", "true"]).unwrap());
        assert_eq!(invocation.kill_after, None);
    }
}
