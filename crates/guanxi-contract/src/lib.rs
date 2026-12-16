//! Shared cross-module contract for Guanxi v3.1 (S0 foundation).
//!
//! Full `serde` + `schemars` wire ports are added in Gate 1 (`Contract v0.9`).

pub const CONTRACT_VERSION: &str = "0.1.0-alpha";
pub const SCHEMA_NAMESPACE: &str = "guanxi.v1";

/// Monotonic action trust levels (`L0` read-only .. `L4` biometric approval).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TrustLevel {
    L0 = 0,
    L1 = 1,
    L2 = 2,
    L3 = 3,
    L4 = 4,
}

impl TrustLevel {
    /// Monotonic attenuation: a subgrant can only keep or lower the parent's trust level.
    pub fn can_delegate_to(self, child: TrustLevel) -> bool {
        child <= self
    }
}

/// Lease scope separating offline single-node execution from fleet-wide linearizable CAS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseScope {
    LocalSingleNode,
    FleetLinearizable,
}

/// Memory admission tiers (`T2Proposed` is quarantined and invisible to LLM prompts).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryTier {
    T0,
    T1,
    T2Proposed,
    T2Confirmed,
}

impl MemoryTier {
    /// `T2_PROPOSED` hypotheses must never leak into prompts before human approval.
    pub fn visible_in_prompt(self) -> bool {
        !matches!(self, MemoryTier::T2Proposed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trust_delegation_is_monotonic() {
        assert!(TrustLevel::L3.can_delegate_to(TrustLevel::L2));
        assert!(TrustLevel::L2.can_delegate_to(TrustLevel::L2));
        assert!(!TrustLevel::L2.can_delegate_to(TrustLevel::L3));
        assert!(!TrustLevel::L0.can_delegate_to(TrustLevel::L4));
    }

    #[test]
    fn proposed_memory_is_invisible_in_prompt() {
        assert!(MemoryTier::T0.visible_in_prompt());
        assert!(MemoryTier::T1.visible_in_prompt());
        assert!(!MemoryTier::T2Proposed.visible_in_prompt());
        assert!(MemoryTier::T2Confirmed.visible_in_prompt());
    }

    #[test]
    fn golden_fixture_matches_contract_constants() {
        let fixture = include_str!("../../../fixtures/golden/contract_v0_1_smoke.json");
        assert!(fixture.contains(CONTRACT_VERSION));
        assert!(fixture.contains(SCHEMA_NAMESPACE));
        assert!(fixture.contains("T2_PROPOSED"));
        assert!(fixture.contains("LocalSingleNode"));
    }
}
