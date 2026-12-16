// Temporary manual contract types stub for S0 foundation (not auto-generated yet).
// Full Rust -> JSON Schema/TS generation and automated 0-drift checks are added in Gate 1 (#30).

export const CONTRACT_VERSION = "0.1.0-alpha" as const;
export const SCHEMA_NAMESPACE = "guanxi.v1" as const;

export type TrustLevel = "L0" | "L1" | "L2" | "L3" | "L4";
export type LeaseScope = "LocalSingleNode" | "FleetLinearizable";
export type MemoryTier = "T0" | "T1" | "T2_PROPOSED" | "T2_CONFIRMED";
