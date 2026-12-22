//! Guanxi local memory store (`guanxi-dendrem`) — Gate 1 `v0.9.0` stub (`S1 #33` planned).

use guanxi_contract::MemoryTier;

/// Maximum active warm vector window for `Dendrem` (`Warm < 30 ms` target).
pub use guanxi_contract::memory_otel::MAX_ACTIVE_VECTORS;

/// Filters whether a stored memory entry can be injected into an LLM prompt.
pub fn is_prompt_eligible(tier: MemoryTier) -> bool {
    tier.visible_in_prompt()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_vector_cap_is_50k() {
        assert_eq!(MAX_ACTIVE_VECTORS, 50_000);
    }

    #[test]
    fn quarantined_hypotheses_do_not_enter_prompt() {
        assert!(!is_prompt_eligible(MemoryTier::T2Proposed));
        assert!(is_prompt_eligible(MemoryTier::T2Confirmed));
    }
}
