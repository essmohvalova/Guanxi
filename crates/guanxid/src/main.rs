//! Thin executable entrypoint for `guanxid --mock` and `--local-test-profile`.
//!
//! Follows two-phase startup so listener binding and socket lock validation complete strictly
//! before `Runtime::build()` (with zero process-global `umask` mutation), and returns
//! [`ExitCode`] without calling `std::process::exit()` so RAII socket cleanup guards always run.

use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use guanxid::cli::{help_text, parse_args, version_text, CliCommand};
use guanxid::engine::{MockEngine, MockServerConfig};
use guanxid::transport::{prepare_transport, run_server};

fn main() -> ExitCode {
    let config = match parse_args(std::env::args_os()) {
        Ok(CliCommand::Help) => {
            print!("{}", help_text());
            return ExitCode::SUCCESS;
        }
        Ok(CliCommand::Version) => {
            println!("{}", version_text());
            return ExitCode::SUCCESS;
        }
        Ok(CliCommand::Run(cfg)) => cfg,
        Ok(CliCommand::RunLocalTestProfile) => {
            #[cfg(unix)]
            {
                return guanxid::local_profile::run_local_test_profile();
            }
            #[cfg(not(unix))]
            {
                eprintln!("guanxid: --local-test-profile is only supported on Unix platforms");
                return ExitCode::from(2);
            }
        }
        Err(err) => {
            eprintln!("guanxid: {err}");
            return ExitCode::from(2);
        }
    };

    // Phase 1 (single-threaded, strictly before Runtime::build()).
    let (prepared, _cleanup_guard) =
        match prepare_transport(&config.transport, config.ready_file.as_deref()) {
            Ok(ok) => ok,
            Err(err) => {
                eprintln!("guanxid: failed to initialize transport: {err}");
                return ExitCode::FAILURE;
            }
        };

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("guanxid: failed to build Tokio runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    // Phase 2: signal registration, from_std, ready-file + stderr ready-JSON, serve loop.
    let engine = Arc::new(MockEngine::new(MockServerConfig::default()));
    let run_result = runtime.block_on(run_server(prepared, engine, config.ready_file));

    runtime.shutdown_timeout(Duration::from_millis(500));

    match run_result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("guanxid: server error: {err}");
            ExitCode::FAILURE
        }
    }
}
