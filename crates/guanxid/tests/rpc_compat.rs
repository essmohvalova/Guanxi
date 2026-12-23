//! Reference dialogue captured on Gate 1 (4d41058), before separating the executor.
use guanxid::engine::{MockEngine, MockServerConfig};
use guanxid::rpc::dispatch_frame_encoded;
use serde_json::{json, Value};

#[test]
fn gate1_dialogue_keeps_wire_responses_and_effects() {
    let engine = MockEngine::new(MockServerConfig::default());
    let send = |input: Value| {
        let out = dispatch_frame_encoded(&engine, &serde_json::to_vec(&input).unwrap());
        assert!(!out.shutdown_requested);
        out.frame.map(|bytes| {
            assert_eq!(bytes.last(), Some(&b'\n'));
            let mut response: Value = serde_json::from_slice(&bytes).unwrap();
            for key in ["uptime_ms", "gate_latency_ms"] {
                if let Some(ms) = response.get_mut("result").and_then(|v| v.get_mut(key)) {
                    assert!(ms.is_u64());
                    *ms = json!(0);
                }
            }
            response
        })
    };
    let health = |paused| {
        assert_eq!(
            send(json!({"jsonrpc":"2.0","id":null,"method":"system.health"})),
            Some(json!({"jsonrpc":"2.0","id":null,"result":{
                "ok":true,"mock_mode":true,"contract_version":"0.9.0",
                "schema_namespace":"guanxi.v1","governor_paused":paused,"uptime_ms":0
            }}))
        );
    };
    health(false);
    assert_eq!(
        send(
            json!({"jsonrpc":"2.0","id":"r","method":"governor.pause_all",
            "params":{"reason":"test","requested_by":"test","unload_vram":false,"issued_at_ms":1}})
        ),
        Some(json!({"jsonrpc":"2.0","id":"r","result":{
            "paused":true,"phase_reached":"gate","gate_latency_ms":0,"active_leases_parked":0
        }}))
    );
    health(true);
    // Reusing a JSON-RPC id correlates the next reply, it does not replay the previous one.
    assert_eq!(
        send(json!({"jsonrpc":"2.0","id":"r","method":"nope"})),
        Some(
            json!({"jsonrpc":"2.0","id":"r","error":{"code":-32601,"message":"method not found"}})
        )
    );
    let resume = json!({"jsonrpc":"2.0","method":"governor.resume"});
    assert_eq!(
        send(json!([resume,{"jsonrpc":"2.0","id":1,"method":"system.shutdown"}])),
        Some(json!({"jsonrpc":"2.0","id":null,"error":{"code":-32600,
            "message":"JSON-RPC request must be a JSON object (batch arrays and primitives are rejected)"}}))
    );
    health(true);
    assert_eq!(
        send(json!({"jsonrpc":"2.0","method":"system.health"})),
        None
    );
    assert_eq!(send(resume), None);
    health(false);
}
