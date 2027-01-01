//! Deterministic offline contract code generator for Guanxi v0.9 (`#56`).
//!
//! Emits two byte-for-byte deterministic artifacts from `crates/guanxi-contract`:
//! - `fixtures/schema/guanxi-contract-v0.9.schema.json` (Draft 2020-12 JSON Schema)
//! - `packages/contract-ts/src/index.ts` (strictly erasable TypeScript, zero `any`)

mod cli;
mod fs_io;
mod ts_check;
mod ts_emitter;

use std::env;
use std::process::ExitCode;

use guanxi_contract::artifact_paths::{SCHEMA_REL, TS_REL};
use serde_json::Value;

use crate::cli::{parse_args, CliArgs, Mode};
use crate::fs_io::{check_artifacts, write_artifacts};
use crate::ts_check::verify_emitted_ts;
use crate::ts_emitter::{emit_typescript, normalize_lf, CanonicalJson};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GeneratedArtifacts {
    pub(crate) schema_json: String,
    pub(crate) contract_ts: String,
}

fn generate_artifacts() -> Result<GeneratedArtifacts, String> {
    let schema = schemars::schema_for!(guanxi_contract::ContractSchemaRoot);
    let schema_value =
        serde_json::to_value(&schema).map_err(|e| format!("failed to convert schema: {e}"))?;
    generate_artifacts_from_schema_value(&schema_value)
}

fn generate_artifacts_from_schema_value(
    schema_value: &Value,
) -> Result<GeneratedArtifacts, String> {
    let pretty_json = serde_json::to_string_pretty(&CanonicalJson(schema_value))
        .map_err(|e| format!("failed to serialize canonical JSON Schema: {e}"))?;
    let schema_json = normalize_lf(&pretty_json);

    let contract_ts = emit_typescript(schema_value)?;
    verify_emitted_ts(&contract_ts)?;

    Ok(GeneratedArtifacts {
        schema_json,
        contract_ts,
    })
}

fn run(cli: CliArgs) -> Result<(), Vec<String>> {
    let artifacts = generate_artifacts().map_err(|e| vec![e])?;
    match cli.mode {
        Mode::Write => {
            write_artifacts(&cli.root, &artifacts).map_err(|e| vec![e])?;
            println!(
                "WROTE canonical contract artifacts (v{}): {}, {}",
                guanxi_contract::CONTRACT_VERSION,
                SCHEMA_REL,
                TS_REL
            );
            Ok(())
        }
        Mode::Check => {
            check_artifacts(&cli.root, &artifacts)?;
            println!(
                "OK: 0 drift (v{}, verified {} and {})",
                guanxi_contract::CONTRACT_VERSION,
                SCHEMA_REL,
                TS_REL
            );
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    let cli = match parse_args(env::args().skip(1)) {
        Ok(args) => args,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(2);
        }
    };

    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(errors) => {
            for err in errors {
                eprintln!("error: {err}");
            }
            eprintln!(
                "hint: regenerate canonical contract artifacts with:\n  cargo run -p guanxi-contract --bin generate_contract -- --write"
            );
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn real_contract_schema_emits_deterministically_with_zero_any_and_clean_rpc_response() {
        let a1 = generate_artifacts().expect("first generation");
        let a2 = generate_artifacts().expect("second generation");
        assert_eq!(a1, a2, "generation must be byte-for-byte deterministic");
        assert!(a1.schema_json.ends_with('\n') && !a1.schema_json.ends_with("\n\n"));
        assert!(a1.contract_ts.ends_with('\n') && !a1.contract_ts.ends_with("\n\n"));
        assert!(!a1.schema_json.contains('\r'));
        assert!(!a1.contract_ts.contains('\r'));
        assert!(!a1.contract_ts.contains("ContractSchemaRoot"));
        assert!(
            !a1.contract_ts.contains("export interface "),
            "DTOs must emit `export type` aliases (not `export interface`) for JsonValue assignability"
        );
        assert_eq!(a1.contract_ts.matches("export type JsonValue").count(), 1);
        assert!(
            a1.contract_ts.contains(
                "export type RpcResponse = (RpcSuccessResponse & {\n  error?: never;\n}) | (RpcErrorResponse & {\n  result?: never;\n});"
            ),
            "expected strict XOR RpcResponse in TS"
        );
    }
}
