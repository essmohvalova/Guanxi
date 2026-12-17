//! Guanxi unified agent orchestrator (`guanxi-orchestrator`) — S0 workspace foundation.

pub mod rpc_client;

pub use rpc_client::{ClientError, GuanxidRpcClient};

use guanxi_contract::{CONTRACT_VERSION, MemoryTier};

/// Returns the contract version supported by this orchestrator build.
pub fn supported_contract_version() -> &'static str {
    CONTRACT_VERSION
}

/// Checks whether a memory tier may be included in the Gen-1 prompt context.
pub fn include_in_context(tier: MemoryTier) -> bool {
    tier.visible_in_prompt()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn orchestrator_binds_to_shared_contract() {
        assert_eq!(supported_contract_version(), CONTRACT_VERSION);
        assert!(!include_in_context(MemoryTier::T2Proposed));
        assert!(include_in_context(MemoryTier::T1));
    }
}
