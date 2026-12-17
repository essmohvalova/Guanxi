//! Guanxi Tier-0 microkernel daemon (`guanxid`) — Gate 1 mock daemon foundation.

pub mod cli;
pub mod engine;
pub mod rpc;
pub mod transport;

use guanxi_contract::{LeaseScope, TrustLevel};

/// Evaluates whether a parent grant may mint a narrower subgrant (`mint_subgrant`).
pub fn allow_subgrant(parent: TrustLevel, requested: TrustLevel) -> bool {
    parent.can_delegate_to(requested)
}

/// Returns the default offline-capable lease scope for local `L2` worktree tasks.
pub fn default_offline_lease_scope() -> LeaseScope {
    LeaseScope::LocalSingleNode
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subgrant_rejects_escalation() {
        assert!(allow_subgrant(TrustLevel::L3, TrustLevel::L2));
        assert!(!allow_subgrant(TrustLevel::L1, TrustLevel::L4));
    }

    #[test]
    fn offline_tasks_use_local_single_node_lease() {
        assert_eq!(default_offline_lease_scope(), LeaseScope::LocalSingleNode);
    }
}
