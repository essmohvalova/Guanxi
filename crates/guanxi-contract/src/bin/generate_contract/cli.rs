//! Command-line argument parser for `generate_contract`.

use std::path::{Path, PathBuf};

pub(crate) const USAGE: &str = "Usage: generate_contract (--write | --check) [--root <dir>]";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    Write,
    Check,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CliArgs {
    pub(crate) mode: Mode,
    pub(crate) root: PathBuf,
}

pub(crate) fn default_repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

pub(crate) fn parse_args<I>(args: I) -> Result<CliArgs, String>
where
    I: IntoIterator<Item = String>,
{
    let mut mode: Option<Mode> = None;
    let mut root: Option<PathBuf> = None;
    let mut iter = args.into_iter();

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--write" => {
                if mode.is_some() {
                    return Err(format!(
                        "conflicting or duplicate mode flag `--write` (pass exactly one of --write or --check)\n{USAGE}"
                    ));
                }
                mode = Some(Mode::Write);
            }
            "--check" => {
                if mode.is_some() {
                    return Err(format!(
                        "conflicting or duplicate mode flag `--check` (pass exactly one of --write or --check)\n{USAGE}"
                    ));
                }
                mode = Some(Mode::Check);
            }
            "--root" => {
                if root.is_some() {
                    return Err(format!("duplicate `--root` flag\n{USAGE}"));
                }
                let val = iter
                    .next()
                    .ok_or_else(|| format!("missing directory argument for `--root`\n{USAGE}"))?;
                if val.is_empty() {
                    return Err(format!("empty directory argument for `--root`\n{USAGE}"));
                }
                if val.starts_with("--") {
                    return Err(format!(
                        "missing directory after --root (use --root= for names starting with --)\n{USAGE}"
                    ));
                }
                root = Some(PathBuf::from(val));
            }
            other => {
                if let Some(val) = other.strip_prefix("--root=") {
                    if root.is_some() {
                        return Err(format!("duplicate `--root` flag\n{USAGE}"));
                    }
                    if val.is_empty() {
                        return Err(format!("empty directory argument for `--root`\n{USAGE}"));
                    }
                    root = Some(PathBuf::from(val));
                } else {
                    return Err(format!("unknown argument `{other}`\n{USAGE}"));
                }
            }
        }
    }

    let mode = mode.ok_or_else(|| {
        format!("missing required mode flag (pass exactly one of --write or --check)\n{USAGE}")
    })?;

    Ok(CliArgs {
        mode,
        root: root.unwrap_or_else(default_repo_root),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parser_enforces_exact_single_mode_and_optional_root() {
        assert!(parse_args(Vec::<String>::new()).is_err());
        assert!(parse_args(["--write", "--check"].map(str::to_owned)).is_err());
        assert!(parse_args(["--write", "--write"].map(str::to_owned)).is_err());
        assert!(parse_args(["--bogus"].map(str::to_owned)).is_err());
        assert!(parse_args(["--check", "--root"].map(str::to_owned)).is_err());
        assert!(parse_args(["--check", "--root="].map(str::to_owned)).is_err());

        for flag in ["--check", "--write", "--unknown", "--root"] {
            assert!(
                parse_args(["--write", "--root", flag].map(str::to_owned)).is_err(),
                "expected --root {flag} to fail without --root= prefix"
            );
        }
        let literal = parse_args(["--write", "--root=--check"].map(str::to_owned)).unwrap();
        assert_eq!(literal.root, PathBuf::from("--check"));

        let parsed = parse_args(["--check", "--root", "/tmp/x"].map(str::to_owned)).unwrap();
        assert_eq!(parsed.mode, Mode::Check);
        assert_eq!(parsed.root, PathBuf::from("/tmp/x"));

        let parsed_eq = parse_args(["--write", "--root=/tmp/y"].map(str::to_owned)).unwrap();
        assert_eq!(parsed_eq.mode, Mode::Write);
        assert_eq!(parsed_eq.root, PathBuf::from("/tmp/y"));
    }
}
