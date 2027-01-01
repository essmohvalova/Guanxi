//! Frozen 21-method JSON-RPC 2.0 enum generated from a single source-of-truth table.

use std::fmt;
use std::str::FromStr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::REDACTED_DEBUG;

/// Error returned when parsing an unknown `RpcMethod` wire string.
///
/// The custom `Debug` implementation redacts `method` so untrusted wire values never leak into
/// diagnostic logs or panic output.
#[derive(Clone, PartialEq, Eq)]
pub struct UnknownRpcMethodError {
    pub method: String,
}

impl fmt::Debug for UnknownRpcMethodError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnknownRpcMethodError")
            .field("method", &REDACTED_DEBUG)
            .finish()
    }
}

impl fmt::Display for UnknownRpcMethodError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("unknown RPC method")
    }
}

impl std::error::Error for UnknownRpcMethodError {}

macro_rules! define_rpc_methods {
    ($( $variant:ident => ($wire:literal, read_only: $ro:literal) ),+ $(,)?) => {
        /// Complete frozen set of 21 JSON-RPC 2.0 methods for Contract v0.9.0.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
        pub enum RpcMethod {
            $(
                #[serde(rename = $wire)]
                $variant,
            )+
        }

        impl RpcMethod {
            /// All 21 methods in deterministic contract order.
            pub const ALL: [Self; 21] = [
                $( Self::$variant, )+
            ];

            /// Returns the canonical wire method string.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $( Self::$variant => $wire, )+
                }
            }

            /// Returns `true` for pure read-only introspection/query methods that never mutate
            /// daemon state and may safely short-circuit JSON-RPC Notifications before locking.
            pub const fn is_read_only(self) -> bool {
                match self {
                    $( Self::$variant => $ro, )+
                }
            }
        }

        impl fmt::Display for RpcMethod {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl FromStr for RpcMethod {
            type Err = UnknownRpcMethodError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                match s {
                    $( $wire => Ok(Self::$variant), )+
                    other => Err(UnknownRpcMethodError {
                        method: other.to_owned(),
                    }),
                }
            }
        }
    };
}

define_rpc_methods! {
    SystemHealth          => ("system.health",             read_only: true),
    SystemVersion         => ("system.version",            read_only: true),
    SystemShutdown        => ("system.shutdown",           read_only: false),
    PolicyEvaluate        => ("policy.evaluate",           read_only: false),
    PolicyMintSubgrant    => ("policy.mint_subgrant",      read_only: false),
    VaultResolveRef       => ("vault.resolve_ref",         read_only: false),
    TaskCreate            => ("task.create",               read_only: false),
    TaskAppendJournal     => ("task.append_journal",       read_only: false),
    TaskGetHandoff        => ("task.get_handoff",          read_only: true),
    TaskAcquireLease      => ("task.acquire_lease",        read_only: false),
    MemoryPut             => ("memory.put",                read_only: false),
    MemoryQueryPrompt     => ("memory.query_prompt",       read_only: true),
    MemoryConfirmT2       => ("memory.confirm_t2",         read_only: false),
    GovernorPauseAll      => ("governor.pause_all",        read_only: false),
    GovernorResume        => ("governor.resume",           read_only: false),
    GovernorSnapshot      => ("governor.snapshot",         read_only: true),
    CapabilityList        => ("capability.list",           read_only: true),
    CapabilityInvoke      => ("capability.invoke",         read_only: false),
    MeshRevokePeer        => ("mesh.revoke_peer",          read_only: false),
    AgUiPollEvents        => ("agui.poll_events",          read_only: true),
    AgUiSubmitPanelAction => ("agui.submit_panel_action",  read_only: false),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_21_rpc_methods_round_trip_wire_from_str_and_read_only() {
        assert_eq!(RpcMethod::ALL.len(), 21);
        let mut read_only_count = 0usize;
        for method in RpcMethod::ALL {
            let wire = serde_json::to_string(&method).unwrap();
            assert_eq!(wire, format!("\"{}\"", method.as_str()));
            let parsed_serde: RpcMethod = serde_json::from_str(&wire).unwrap();
            assert_eq!(parsed_serde, method);
            let parsed_str: RpcMethod = method.as_str().parse().unwrap();
            assert_eq!(parsed_str, method);
            if method.is_read_only() {
                read_only_count += 1;
            }
        }
        assert_eq!(read_only_count, 7);
        assert!(RpcMethod::SystemHealth.is_read_only());
        assert!(RpcMethod::SystemVersion.is_read_only());
        assert!(RpcMethod::TaskGetHandoff.is_read_only());
        assert!(RpcMethod::MemoryQueryPrompt.is_read_only());
        assert!(RpcMethod::GovernorSnapshot.is_read_only());
        assert!(RpcMethod::CapabilityList.is_read_only());
        assert!(RpcMethod::AgUiPollEvents.is_read_only());
        assert!(!RpcMethod::SystemShutdown.is_read_only());

        let canary = "UNKNOWN_METHOD_CANARY_4111";
        let err = canary.parse::<RpcMethod>().unwrap_err();
        assert!(!err.to_string().contains(canary));
        assert!(!format!("{err:?}").contains(canary));
        assert!(!format!("{err:#?}").contains(canary));
        assert!(format!("{err:?}").contains("<redacted>"));
        assert_eq!(err.method, canary);
    }
}
