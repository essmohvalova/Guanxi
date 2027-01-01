//! Thin client-side delegation to shared `guanxi-contract` wire-shape validators.

use guanxi_contract::rpc::{validate_method_result_shape, RpcMethod};

use super::error::ClientError;

/// Validates that the decoded JSON-RPC `result` value conforms to strict object/string-enum wire
/// shapes defined by `guanxi-contract` (ignoring additive unknown `N-1` fields).
pub(crate) fn validate_result_shape(
    method: RpcMethod,
    result: &serde_json::Value,
) -> Result<(), ClientError> {
    validate_method_result_shape(method, result)
        .map_err(|reason| ClientError::Serialization(reason.to_owned()))
}
