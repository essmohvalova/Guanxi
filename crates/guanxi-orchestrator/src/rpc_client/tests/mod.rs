//! Shared scripted-server harness and fixtures for `rpc_client` unit tests.

mod dto_tests;
mod framing_tests;
mod transport_tests;

use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::thread;

use guanxi_contract::mesh_ops::{LeaseScope, TaskLocality};
use guanxi_contract::policy::{
    ActionClass, ActionEnvelope, BudgetEnvelope, EgressZone, PolicyRequestContext, TaintLevel,
    TrustLevel,
};
use guanxi_contract::task_handoff::{TaskId, TaskSpec};

pub(super) fn spawn_scripted_tcp_server<F>(handler: F) -> (SocketAddr, thread::JoinHandle<()>)
where
    F: FnOnce(TcpStream) + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let addr = listener.local_addr().expect("listener local_addr");
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept client");
        handler(stream);
    });
    (addr, handle)
}

pub(super) fn spawn_scripted_results(
    payloads: Vec<serde_json::Value>,
) -> (SocketAddr, thread::JoinHandle<()>) {
    spawn_scripted_tcp_server(move |stream| {
        let mut reader = BufReader::new(stream.try_clone().expect("clone"));
        let mut writer = stream;
        for (idx, result_val) in payloads.into_iter().enumerate() {
            let mut line = String::new();
            reader.read_line(&mut line).expect("read req");
            let env = serde_json::json!({
                "jsonrpc": "2.0",
                "id": (idx as u64) + 1,
                "result": result_val,
            });
            let encoded = serde_json::to_string(&env).expect("encode resp");
            writer.write_all(encoded.as_bytes()).expect("write resp");
            writer.write_all(b"\n").expect("write nl");
            writer.flush().expect("flush");
        }
    })
}

pub(super) fn read_one_line(stream: &mut TcpStream) -> String {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).expect("read request line");
    line
}

pub(super) fn sample_budget() -> BudgetEnvelope {
    BudgetEnvelope {
        max_usd_micros: 100,
        max_tokens: 10,
        max_wall_time_ms: 50,
        max_steps: 2,
    }
}

pub(super) fn sample_task_spec(id: &str) -> TaskSpec {
    TaskSpec {
        task_id: TaskId::new(id).expect("task id"),
        parent_task_id: None,
        goal: "g".into(),
        acceptance_criteria: vec![],
        constraints: vec![],
        locality: TaskLocality::LocalBound,
        lease_scope: LeaseScope::LocalSingleNode,
        budget: sample_budget(),
    }
}

pub(super) fn sample_action_envelope(action_id: &str, task_id: &str) -> ActionEnvelope {
    ActionEnvelope {
        action_id: action_id.into(),
        task_id: TaskId::new(task_id).expect("task id"),
        action_class: ActionClass::ReversibleWorktree,
        required_trust: TrustLevel::L2,
        target_resource: "/workspace/README.md".into(),
        vault_refs: vec![],
        context: PolicyRequestContext {
            grant_id: None,
            web_tainted: false,
            taint_level: TaintLevel::CleanUserIntent,
            egress_zone: EgressZone::ZeroEgress,
            worktree_path: None,
            canonical_target_path: None,
            peer_id: None,
            target_origin: None,
            sensitivity_class: None,
            input_field_hint: None,
            input_text_preview: None,
        },
        action_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into(),
    }
}
