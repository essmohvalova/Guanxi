//! Thin synchronous NDJSON JSON-RPC 2.0 client for `guanxid` (`Contract v0.9.0`).
//!
//! Strictly depends only on `guanxi-contract` and `serde_json` (zero `guanxid` or async runtime
//! dependencies), enforces bounded `<= 1 MiB` streaming frame reads and single-pass bounded
//! outbound encoding, rejects duplicate JSON keys at all nesting depths, enforces response
//! shape/tier/correlation-ID invariants, and poisons the connection on unrecoverable transport or
//! protocol desynchronization while keeping it reusable after application-level
//! [`ClientError::Rpc`] and [`ClientError::Serialization`] responses.

mod client;
mod error;
mod framing;
mod transport;
mod validation;

pub use client::GuanxidRpcClient;
pub use error::ClientError;

#[cfg(test)]
mod tests;
