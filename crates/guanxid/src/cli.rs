//! Manual CLI parser for `guanxid --mock` and `--local-test-profile`.

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;

use guanxi_contract::CONTRACT_VERSION;

/// Selected local IPC transport for `guanxid --mock`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportMode {
    /// NDJSON JSON-RPC 2.0 over `stdin`/`stdout` (default when no transport flag is given).
    Stdio,
    /// Unix domain socket path (`#[cfg(unix)]` only).
    UnixSocket(PathBuf),
    /// Loopback-only TCP address (`127.0.0.1:0`, `[::1]:0`, etc.).
    Tcp(SocketAddr),
}

/// Validated runtime configuration produced by [`parse_args`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliConfig {
    pub transport: TransportMode,
    pub ready_file: Option<PathBuf>,
}

/// Top-level CLI action returned by [`parse_args`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliCommand {
    Help,
    Version,
    Run(CliConfig),
    /// Isolated Unix-only test profile entrypoint (`--local-test-profile`).
    RunLocalTestProfile,
}

/// CLI validation error mapped to process exit code `2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliError {
    message: String,
}

impl CliError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CliError {}

/// Returns the formatted `--version` output line.
pub fn version_text() -> String {
    format!(
        "guanxid {} (contract {})",
        env!("CARGO_PKG_VERSION"),
        CONTRACT_VERSION
    )
}

/// Returns the formatted `--help` usage text.
pub fn help_text() -> String {
    format!(
        "\
guanxid {} — Guanxi Tier-0 TCB microkernel daemon (Gate 1 / v0.9.0 mock mode)

USAGE:
    guanxid --mock [--stdio | --socket <path> | --tcp <loopback:port>] [--ready-file <path>]
    guanxid --local-test-profile
    guanxid --help | --version

OPTIONS:
    --mock                  Run deterministic in-memory mock daemon for all 8 contract ports
                            (required in Gate 1 / v0.9.0; production SQLCipher + AWS Cedar TCB is #32)
    --local-test-profile    Unix-only isolated local test profile (no mock fallback, no listeners);
                            must be the only argument and is not production identity
    --stdio                 Serve NDJSON JSON-RPC 2.0 over stdin/stdout (default transport)
    --socket <path>         Serve over a 0600 Unix domain socket (Unix only, canonical sun_path < 104/108 bytes)
    --tcp <ip:port>         Serve over a strictly loopback TCP socket (e.g. 127.0.0.1:0, [::1]:0)
    --ready-file <path>     Atomically write readiness JSON to <path> after signal & listener setup
    -h, --help              Print this help message and exit 0
    -V, --version           Print version information and exit 0
",
        env!("CARGO_PKG_VERSION")
    )
}

/// Parses command-line arguments (including `argv[0]`) for `guanxid`.
///
/// `--help` and `--version` are evaluated before enforcing `--mock` (exit `0`).
/// Any unknown flag, missing/empty value, duplicate/conflicting transport flag,
/// non-loopback `--tcp` address, or missing `--mock` returns [`CliError`] (exit `2`).
pub fn parse_args<I, S>(args: I) -> Result<CliCommand, CliError>
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    let args: Vec<OsString> = args.into_iter().map(Into::into).collect();
    let local_flag = OsStr::new("--local-test-profile");
    if args.len() > 1 && args.iter().skip(1).any(|arg| arg.as_os_str() == local_flag) {
        if args.len() != 2 {
            return Err(CliError::new(
                "--local-test-profile must be used alone and is incompatible with any other flag or argument",
            ));
        }
        #[cfg(not(unix))]
        {
            return Err(CliError::new(
                "--local-test-profile is only supported on Unix platforms",
            ));
        }
        #[cfg(unix)]
        {
            return Ok(CliCommand::RunLocalTestProfile);
        }
    }

    // Skip argv[0] (program name).
    let mut iter = args.into_iter().skip(1);

    let mut show_help = false;
    let mut show_version = false;
    let mut mock_mode = false;
    let mut transport: Option<TransportMode> = None;
    let mut ready_file: Option<PathBuf> = None;

    while let Some(arg_os) = iter.next() {
        let arg = match arg_os.to_str() {
            Some(s) => s,
            None => {
                // Report per-flag UTF-8 errors consistently for `--flag=value` and `--flag value`.
                let raw = arg_os.as_encoded_bytes();
                for flag in ["--socket", "--tcp", "--ready-file"] {
                    let prefix_bytes = flag.as_bytes();
                    if raw.len() > prefix_bytes.len()
                        && raw.starts_with(prefix_bytes)
                        && raw[prefix_bytes.len()] == b'='
                    {
                        return Err(CliError::new(format!("{flag} value must be valid UTF-8")));
                    }
                }
                return Err(CliError::new(
                    "non-UTF-8 command-line argument is not supported",
                ));
            }
        };

        if arg == "--help" || arg == "-h" {
            show_help = true;
            continue;
        }
        if arg == "--version" || arg == "-V" {
            show_version = true;
            continue;
        }
        if arg == "--mock" {
            if mock_mode {
                return Err(CliError::new("duplicate flag: --mock"));
            }
            mock_mode = true;
            continue;
        }
        if arg == "--stdio" {
            set_transport(&mut transport, TransportMode::Stdio)?;
            continue;
        }

        if let Some(val) = split_flag_value(arg, "--socket", &mut iter)? {
            let path = parse_socket_value(val)?;
            set_transport(&mut transport, TransportMode::UnixSocket(path))?;
            continue;
        }

        if let Some(val) = split_flag_value(arg, "--tcp", &mut iter)? {
            let addr = parse_loopback_tcp(val)?;
            set_transport(&mut transport, TransportMode::Tcp(addr))?;
            continue;
        }

        if let Some(val) = split_flag_value(arg, "--ready-file", &mut iter)? {
            if ready_file.is_some() {
                return Err(CliError::new("duplicate flag: --ready-file"));
            }
            if val.is_empty() {
                return Err(CliError::new("--ready-file requires a non-empty path"));
            }
            ready_file = Some(PathBuf::from(val));
            continue;
        }

        return Err(CliError::new(format!(
            "unknown or unexpected argument: {arg:?} (pass --help for usage)"
        )));
    }

    if show_help {
        return Ok(CliCommand::Help);
    }
    if show_version {
        return Ok(CliCommand::Version);
    }
    if !mock_mode {
        return Err(CliError::new(
            "production Tier-0 TCB (SQLCipher + AWS Cedar) is not implemented in Gate 1 / v0.9.0 (tracked in #32); pass --mock to run the in-memory mock daemon",
        ));
    }

    Ok(CliCommand::Run(CliConfig {
        transport: transport.unwrap_or(TransportMode::Stdio),
        ready_file,
    }))
}

fn split_flag_value<I>(arg: &str, flag: &str, iter: &mut I) -> Result<Option<String>, CliError>
where
    I: Iterator<Item = OsString>,
{
    if arg == flag {
        let next = iter
            .next()
            .ok_or_else(|| CliError::new(format!("{flag} requires a value")))?;
        let s = next
            .into_string()
            .map_err(|_| CliError::new(format!("{flag} value must be valid UTF-8")))?;
        return Ok(Some(s));
    }
    if let Some(rest) = arg.strip_prefix(flag) {
        if let Some(eq_val) = rest.strip_prefix('=') {
            return Ok(Some(eq_val.to_owned()));
        }
    }
    Ok(None)
}

fn set_transport(slot: &mut Option<TransportMode>, next: TransportMode) -> Result<(), CliError> {
    if slot.is_some() {
        return Err(CliError::new(
            "conflicting transport flags: specify at most one of --stdio, --socket, or --tcp",
        ));
    }
    *slot = Some(next);
    Ok(())
}

fn parse_socket_value(val: String) -> Result<PathBuf, CliError> {
    #[cfg(not(unix))]
    {
        let _ = val;
        Err(CliError::new(
            "--socket is only supported on Unix platforms (use --tcp or --stdio on this OS)",
        ))
    }
    #[cfg(unix)]
    {
        if val.is_empty() {
            return Err(CliError::new("--socket requires a non-empty path"));
        }
        Ok(PathBuf::from(val))
    }
}

fn parse_loopback_tcp(val: String) -> Result<SocketAddr, CliError> {
    if val.is_empty() {
        return Err(CliError::new("--tcp requires a non-empty loopback ip:port"));
    }
    let addr: SocketAddr = val.parse().map_err(|e| {
        CliError::new(format!(
            "invalid --tcp address {val:?}: expected numeric ip:port ({e})"
        ))
    })?;
    if !addr.ip().is_loopback() {
        return Err(CliError::new(format!(
            "refusing non-loopback --tcp address {addr}: only loopback addresses (127.0.0.0/8, ::1) are permitted"
        )));
    }
    Ok(addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<CliCommand, CliError> {
        parse_args(args.iter().copied())
    }

    #[test]
    fn help_and_version_work_without_mock_flag() {
        assert_eq!(parse(&["guanxid", "--help"]).unwrap(), CliCommand::Help);
        assert_eq!(parse(&["guanxid", "-h"]).unwrap(), CliCommand::Help);
        assert_eq!(
            parse(&["guanxid", "--version"]).unwrap(),
            CliCommand::Version
        );
        assert_eq!(parse(&["guanxid", "-V"]).unwrap(), CliCommand::Version);
        assert_eq!(
            parse(&["guanxid", "--mock", "--help"]).unwrap(),
            CliCommand::Help
        );
        assert!(help_text().contains("--stdio"));
        assert!(help_text().contains("default"));
        assert!(version_text().contains(CONTRACT_VERSION));
    }

    #[test]
    fn missing_mock_fails_with_clear_gate1_message() {
        let err = parse(&["guanxid"]).unwrap_err();
        assert!(err.to_string().contains("--mock"));
        assert!(err.to_string().contains("#32"));
        assert!(err.to_string().contains("Gate 1"));
        assert!(!help_text().contains("S0"));
        assert!(help_text().contains("Gate 1"));

        let err2 = parse(&["guanxid", "--stdio"]).unwrap_err();
        assert!(err2.to_string().contains("--mock"));
    }

    #[test]
    fn default_transport_is_stdio() {
        assert_eq!(
            parse(&["guanxid", "--mock"]).unwrap(),
            CliCommand::Run(CliConfig {
                transport: TransportMode::Stdio,
                ready_file: None,
            })
        );
    }

    #[test]
    fn accepts_loopback_tcp_and_rejects_non_loopback() {
        assert_eq!(
            parse(&["guanxid", "--mock", "--tcp", "127.0.0.1:0"]).unwrap(),
            CliCommand::Run(CliConfig {
                transport: TransportMode::Tcp("127.0.0.1:0".parse().unwrap()),
                ready_file: None,
            })
        );
        assert_eq!(
            parse(&["guanxid", "--mock", "--tcp=[::1]:0"]).unwrap(),
            CliCommand::Run(CliConfig {
                transport: TransportMode::Tcp("[::1]:0".parse().unwrap()),
                ready_file: None,
            })
        );

        for bad in [
            "0.0.0.0:0",
            "0.0.0.0:9000",
            "[::]:9000",
            "192.168.1.10:9000",
            "localhost:9000",
            "",
        ] {
            assert!(
                parse(&["guanxid", "--mock", "--tcp", bad]).is_err(),
                "expected rejection for --tcp {bad:?}"
            );
        }
    }

    #[test]
    fn rejects_conflicting_unknown_missing_and_empty_flags() {
        assert!(parse(&["guanxid", "--mock", "--stdio", "--tcp", "127.0.0.1:0"]).is_err());
        assert!(parse(&["guanxid", "--mock", "--stdio", "--stdio"]).is_err());
        assert!(parse(&["guanxid", "--mock", "--unknown"]).is_err());
        assert!(parse(&["guanxid", "--mock", "positional"]).is_err());
        assert!(parse(&["guanxid", "--mock", "--socket"]).is_err());
        assert!(parse(&["guanxid", "--mock", "--socket", ""]).is_err());
        assert!(parse(&["guanxid", "--mock", "--socket="]).is_err());
        assert!(parse(&["guanxid", "--mock", "--ready-file"]).is_err());
        assert!(parse(&["guanxid", "--mock", "--ready-file", ""]).is_err());
        assert!(parse(&["guanxid", "--mock", "--ready-file="]).is_err());
        assert!(parse(&["guanxid", "--mock", "--tcp"]).is_err());
        assert!(parse(&[
            "guanxid",
            "--mock",
            "--ready-file",
            "a",
            "--ready-file",
            "b"
        ])
        .is_err());
        assert!(parse(&["guanxid", "--mock", "--mock"]).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_non_utf8_flag_values_consistently() {
        use std::os::unix::ffi::OsStringExt;

        for flag in ["--socket", "--tcp", "--ready-file"] {
            let separate = vec![
                OsString::from("guanxid"),
                OsString::from("--mock"),
                OsString::from(flag),
                OsString::from_vec(vec![0xff, 0xfe]),
            ];
            let mut eq_bytes = format!("{flag}=").into_bytes();
            eq_bytes.extend_from_slice(&[0xff, 0xfe]);
            let inline = vec![
                OsString::from("guanxid"),
                OsString::from("--mock"),
                OsString::from_vec(eq_bytes),
            ];
            let err_sep = parse_args(separate).unwrap_err().to_string();
            let err_eq = parse_args(inline).unwrap_err().to_string();
            assert_eq!(err_sep, err_eq, "mismatch for {flag}");
            assert!(err_sep.contains("UTF-8"));
        }
    }

    #[cfg(unix)]
    #[test]
    fn accepts_unix_socket_and_ready_file() {
        assert_eq!(
            parse(&[
                "guanxid",
                "--mock",
                "--socket",
                "/tmp/gx.sock",
                "--ready-file",
                "/tmp/gx.ready"
            ])
            .unwrap(),
            CliCommand::Run(CliConfig {
                transport: TransportMode::UnixSocket(PathBuf::from("/tmp/gx.sock")),
                ready_file: Some(PathBuf::from("/tmp/gx.ready")),
            })
        );
        assert!(parse(&[
            "guanxid",
            "--mock",
            "--socket",
            "/tmp/a.sock",
            "--tcp",
            "127.0.0.1:0"
        ])
        .is_err());
    }

    #[cfg(unix)]
    #[test]
    fn local_test_profile_flag_must_be_standalone() {
        assert_eq!(
            parse(&["guanxid", "--local-test-profile"]).unwrap(),
            CliCommand::RunLocalTestProfile
        );
        assert!(help_text().contains("--local-test-profile"));
        for bad in [
            vec!["guanxid", "--local-test-profile", "--mock"],
            vec!["guanxid", "--mock", "--local-test-profile"],
            vec!["guanxid", "--local-test-profile", "--stdio"],
            vec![
                "guanxid",
                "--local-test-profile",
                "--socket",
                "/tmp/gx.sock",
            ],
            vec![
                "guanxid",
                "--local-test-profile",
                "--ready-file",
                "/tmp/gx.ready",
            ],
            vec!["guanxid", "--local-test-profile", "--help"],
            vec!["guanxid", "--local-test-profile", "--local-test-profile"],
            vec!["guanxid", "--local-test-profile", "positional"],
        ] {
            let err = parse_args(bad).unwrap_err().to_string();
            assert!(
                err.contains("--local-test-profile"),
                "unexpected error: {err}"
            );
        }
    }

    #[cfg(not(unix))]
    #[test]
    fn rejects_unix_socket_on_non_unix_platforms() {
        let err = parse(&["guanxid", "--mock", "--socket", "/tmp/gx.sock"]).unwrap_err();
        assert!(err.to_string().contains("--socket"));
        let local_err = parse(&["guanxid", "--local-test-profile"]).unwrap_err();
        assert!(local_err.to_string().contains("Unix"));
    }
}
