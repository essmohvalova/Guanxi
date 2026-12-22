//! DTO shape validation, linear HTML safety, quarantine, limit, and correlation-ID tests.

use std::time::{Duration, Instant};

use guanxi_contract::agui::{AgUiEnvelope, AgUiEvent, StructuredPanel};
use guanxi_contract::capability::CapabilityInvocation;
use guanxi_contract::memory_otel::{MemoryDecayClass, MemoryEntry, MemoryTier};
use guanxi_contract::mesh_ops::{FencingEpoch, LeaseScope, PeerRevokeCommand};
use guanxi_contract::policy::{
    allowed_paths_are_attenuated, is_non_root_posix_path, is_path_within_allowed, BudgetEnvelope,
    SubgrantRequest, TrustLevel,
};
use guanxi_contract::rpc::{
    AcquireLeaseRequest, ConfirmT2Request, MemoryQueryRequest, MintSubgrantParams,
    PollEventsRequest, RpcMethod, ShutdownRequest,
};
use guanxi_contract::task_handoff::{ActorRole, TaskId, TaskJournalEntry};
use guanxi_contract::vault_ipc::{VaultMode, VaultRef, VaultResolveRequest};
use guanxi_contract::MAX_SAFE_JS_INT;

use super::{sample_action_envelope, sample_task_spec, spawn_scripted_results};
use crate::rpc_client::error::ClientError;
use crate::rpc_client::validation::validate_result_shape;
use crate::rpc_client::GuanxidRpcClient;

#[test]
fn structured_panel_linear_html_scan_accepts_benign_and_rejects_oncustom() {
    let benign_cases = [
        ("benign-600", "a<b c ".repeat(600)),
        ("eq-50k", "<a x=".repeat(50_000)),
        ("name-50k", "<a b".repeat(50_000)),
        ("autolinks", "<https://example.com/doc> ".repeat(2_000)),
    ];
    for (id, title) in benign_cases {
        let panel = StructuredPanel {
            panel_id: id.into(),
            title,
            nodes: vec![],
        };
        let start = Instant::now();
        panel
            .validate()
            .unwrap_or_else(|e| panic!("benign panel {id} must pass O(N) validate(): {e}"));
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "benign panel {id} exceeded 500ms budget: {:?}",
            start.elapsed()
        );
    }

    // 3 panels of `"<a x=".repeat(400)` all pass swiftly in linear time.
    let start_multi = Instant::now();
    for idx in 0..3 {
        let env = AgUiEnvelope {
            seq: idx + 1,
            timestamp_ms: 40 + idx,
            event: AgUiEvent::StructuredPanelRendered {
                panel: StructuredPanel {
                    panel_id: format!("p-multi-{idx}"),
                    title: "<a x=".repeat(400),
                    nodes: vec![],
                },
            },
        };
        env.validate().expect("multi-panel benign title must pass");
    }
    assert!(start_multi.elapsed() < Duration::from_millis(500));

    // Adversarial embedded `oncustom=1` is rejected swiftly in linear time.
    for adv in [
        format!("{}<img oncustom=1>", "<a x=".repeat(400)),
        format!("{}<img oncustom=1>", "<a b".repeat(400)),
        "<a x=\"<img oncustom=1>".to_owned(),
    ] {
        let panel = StructuredPanel {
            panel_id: "p-adv".into(),
            title: adv,
            nodes: vec![],
        };
        let start = Instant::now();
        assert!(panel.validate().is_err(), "embedded oncustom=1 must fail");
        assert!(start.elapsed() < Duration::from_millis(500));
    }
}

#[test]
fn shape_validator_rejects_all_8_nested_methods_agui_variants_and_button_style() {
    // 1. PolicyEvaluate
    assert!(validate_result_shape(
        RpcMethod::PolicyEvaluate,
        &serde_json::json!({"effect": {"allow": null}, "reason_code": "OK", "explanation": "ok"})
    )
    .is_err());

    // 2. PolicyMintSubgrant
    assert!(validate_result_shape(
        RpcMethod::PolicyMintSubgrant,
        &serde_json::json!({"grant_id": "g", "max_trust": "L2", "budget": [1, 2, 3, 4]})
    )
    .is_err());
    assert!(validate_result_shape(
        RpcMethod::PolicyMintSubgrant,
        &serde_json::json!({"grant_id": "g", "max_trust": {"L2": null}, "budget": {}})
    )
    .is_err());

    // 3. TaskCreate
    assert!(validate_result_shape(
        RpcMethod::TaskCreate,
        &serde_json::json!({"state": "pending", "spec": []})
    )
    .is_err());
    assert!(validate_result_shape(
        RpcMethod::TaskCreate,
        &serde_json::json!({"state": "pending", "spec": {"budget": [1, 2, 3, 4]}})
    )
    .is_err());
    assert!(validate_result_shape(
        RpcMethod::TaskCreate,
        &serde_json::json!({"state": "pending", "spec": {"budget": {}, "locality": {"local_bound": null}}})
    )
    .is_err());
    assert!(validate_result_shape(
        RpcMethod::TaskCreate,
        &serde_json::json!({"state": "pending", "spec": {"budget": {}, "lease_scope": {"LocalSingleNode": null}}})
    )
    .is_err());

    // 4. TaskGetHandoff (`compaction` is now strictly required as an object!)
    for bad_handoff in [
        serde_json::json!({"task_id": "t1"}),
        serde_json::json!({"task_id": "t1", "compaction": null}),
        serde_json::json!({"task_id": "t1", "compaction": [1, 2, 0, []]}),
    ] {
        assert!(
            validate_result_shape(RpcMethod::TaskGetHandoff, &bad_handoff).is_err(),
            "TaskGetHandoff must reject {bad_handoff}"
        );
    }

    // 5. MemoryQueryPrompt
    assert!(validate_result_shape(
        RpcMethod::MemoryQueryPrompt,
        &serde_json::json!({"entries": [["m1"]]})
    )
    .is_err());
    assert!(validate_result_shape(
        RpcMethod::MemoryQueryPrompt,
        &serde_json::json!({"entries": [{"tier": {"T1": null}, "decay_class": "semantic"}]})
    )
    .is_err());
    assert!(validate_result_shape(
        RpcMethod::MemoryQueryPrompt,
        &serde_json::json!({"entries": [{"tier": "T1", "decay_class": {"semantic": null}}]})
    )
    .is_err());

    // 6. MemoryConfirmT2
    assert!(validate_result_shape(
        RpcMethod::MemoryConfirmT2,
        &serde_json::json!({"tier": {"T2_CONFIRMED": null}, "decay_class": "semantic"})
    )
    .is_err());
    assert!(validate_result_shape(
        RpcMethod::MemoryConfirmT2,
        &serde_json::json!({"tier": "T2_CONFIRMED", "decay_class": {"semantic": null}})
    )
    .is_err());

    // 7. CapabilityList
    assert!(validate_result_shape(
        RpcMethod::CapabilityList,
        &serde_json::json!({"capabilities": [["mock.echo"]]})
    )
    .is_err());
    assert!(validate_result_shape(
        RpcMethod::CapabilityList,
        &serde_json::json!({"capabilities": [{"scope": {"user": null}, "required_trust": "L1"}]})
    )
    .is_err());
    assert!(validate_result_shape(
        RpcMethod::CapabilityList,
        &serde_json::json!({"capabilities": [{"scope": "user", "required_trust": {"L1": null}}]})
    )
    .is_err());

    // 8. AgUiPollEvents: all 8 AgUiEvent variants + ActionButton.style
    let wrap_event = |event: serde_json::Value| {
        serde_json::json!({
            "events": [{"seq": 1, "timestamp_ms": 1, "event": event}],
            "next_seq": 2
        })
    };
    let bad_events = [
        serde_json::json!({"event_type": "task_status_updated", "state": {"pending": null}}),
        serde_json::json!({"event_type": "agent_action_logged", "entry": []}),
        serde_json::json!({
            "event_type": "agent_action_logged",
            "entry": {"actor_role": "executor", "verdict": {"outcome": {"pass": null}}}
        }),
        serde_json::json!({"event_type": "verifier_verdict_emitted", "verdict": {"outcome": {"pass": null}}}),
        serde_json::json!({"event_type": "resource_snapshot_updated", "snapshot": []}),
        serde_json::json!({"event_type": "approval_requested", "trust_level": {"L4": null}}),
        serde_json::json!({"event_type": "t2_proposal_queued", "entry": {"tier": {"T2_PROPOSED": null}}}),
        serde_json::json!({"event_type": "peer_quota_updated", "entry": {"state": {"active": null}}}),
        serde_json::json!({
            "event_type": "structured_panel_rendered",
            "panel": {
                "panel_id": "p",
                "title": "t",
                "nodes": [{"node_type": "action_button", "action_id": "a", "label": "b", "style": {"danger": null}}]
            }
        }),
        serde_json::json!({
            "event_type": "structured_panel_rendered",
            "panel": {
                "panel_id": "p",
                "title": "t",
                "nodes": [{"node_type": "form", "form_id": "f", "submit_label": "s", "fields": [{"field_type": {"text": null}}]}]
            }
        }),
    ];
    for event in bad_events {
        assert!(
            validate_result_shape(RpcMethod::AgUiPollEvents, &wrap_event(event.clone())).is_err(),
            "AgUiPollEvents must reject malformed event {event}"
        );
    }
}

#[test]
fn tcp_rejects_array_shaped_typed_dto_responses_but_allows_call_raw() {
    let (addr, handle) = spawn_scripted_results(vec![
        serde_json::json!(["allow", "OK", "accepted", null]),
        serde_json::json!([true]),
        serde_json::json!([true, true, "0.9.0", "guanxi.v0_9", false, 1]),
        serde_json::json!([1, 2, 3]),
    ]);

    let mut client = GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");

    let envelope = sample_action_envelope("act-arr-1", "task-arr-1");
    assert!(matches!(
        client.evaluate_policy(&envelope),
        Err(ClientError::Serialization(_))
    ));
    assert!(client.is_open());

    assert!(matches!(
        client.shutdown(&ShutdownRequest {
            reason: Some("test".into()),
        }),
        Err(ClientError::Serialization(_))
    ));
    assert!(client.is_open());

    assert!(matches!(
        client.health(),
        Err(ClientError::Serialization(_))
    ));
    assert!(client.is_open());

    let raw = client
        .call_raw("custom.array", None)
        .expect("call_raw must remain unrestricted for non-object results");
    assert_eq!(raw, serde_json::json!([1, 2, 3]));

    handle.join().expect("server thread join");
}

#[test]
fn tcp_rejects_nested_array_shaped_dto_fields_and_map_enums_while_preserving_unknown_fields() {
    let valid_grant = serde_json::json!({
        "grant_id": "g",
        "parent_grant_id": "root",
        "max_trust": "L2",
        "allowed_paths": ["/workspace"],
        "budget": {
            "max_usd_micros": 100,
            "max_tokens": 10,
            "max_wall_time_ms": 50,
            "max_steps": 2
        },
        "expires_at_ms": null
    });
    let mut grant_arr_budget = valid_grant.clone();
    grant_arr_budget["budget"] = serde_json::json!([100, 10, 50, 2]);
    let mut grant_map_trust = valid_grant.clone();
    grant_map_trust["max_trust"] = serde_json::json!({"L2": null});
    let mut grant_n1 = valid_grant;
    grant_n1["future_grant_field"] = serde_json::json!("ignored");
    grant_n1["budget"]["future_budget_flag"] = serde_json::json!(true);

    let task_arr_budget = serde_json::json!({
        "spec": {
            "task_id": "task-1",
            "parent_task_id": null,
            "goal": "g",
            "acceptance_criteria": [],
            "constraints": [],
            "locality": "local_bound",
            "lease_scope": "LocalSingleNode",
            "budget": [100, 10, 50, 2]
        },
        "state": "pending",
        "fencing_epoch": 1,
        "created_at_ms": 1_700_000_000_000u64
    });

    let snap_arr_poll = serde_json::json!({
        "events": [{
            "seq": 1,
            "timestamp_ms": 10,
            "event": {
                "event_type": "resource_snapshot_updated",
                "snapshot": [12.5, 100, 1000, 0, 0, 1, false, 10]
            }
        }],
        "next_seq": 2
    });

    let card_kv_arr_poll = serde_json::json!({
        "events": [{
            "seq": 2,
            "timestamp_ms": 20,
            "event": {
                "event_type": "structured_panel_rendered",
                "panel": {
                    "panel_id": "p1",
                    "title": "T",
                    "nodes": [{
                        "node_type": "card",
                        "title": "Outer",
                        "children": [{
                            "node_type": "key_value",
                            "items": [["k", "v"]]
                        }]
                    }]
                }
            }
        }],
        "next_seq": 3
    });

    let card_form_arr_poll = serde_json::json!({
        "events": [{
            "seq": 3,
            "timestamp_ms": 30,
            "event": {
                "event_type": "structured_panel_rendered",
                "panel": {
                    "panel_id": "p2",
                    "title": "FormPanel",
                    "nodes": [{
                        "node_type": "card",
                        "title": "OuterForm",
                        "children": [{
                            "node_type": "form",
                            "form_id": "f1",
                            "submit_label": "Go",
                            "fields": [["q", "Query", "text", true, null, null, []]]
                        }]
                    }]
                }
            }
        }],
        "next_seq": 4
    });

    let action_btn_map_style_poll = serde_json::json!({
        "events": [{
            "seq": 4,
            "timestamp_ms": 40,
            "event": {
                "event_type": "structured_panel_rendered",
                "panel": {
                    "panel_id": "p-btn",
                    "title": "Btn",
                    "nodes": [{
                        "node_type": "action_button",
                        "action_id": "a1",
                        "label": "Go",
                        "style": {"danger": null}
                    }]
                }
            }
        }],
        "next_seq": 5
    });

    let handoff_missing_compaction = serde_json::json!({
        "task_id": "task-1",
        "from_cycle": 0,
        "to_cycle": 1,
        "fencing_epoch": 1
    });

    let policy_map_effect = serde_json::json!({
        "effect": {"allow": null},
        "reason_code": "OK",
        "explanation": "ok",
        "matched_rule": null
    });

    let n1_unrelated_variant_poll = serde_json::json!({
        "events": [
            {
                "seq": 4,
                "timestamp_ms": 40,
                "event": {
                    "event_type": "task_status_updated",
                    "task_id": "task-1",
                    "state": "pending",
                    "fencing_epoch": 1,
                    "snapshot": "v2-additive-string"
                }
            },
            {
                "seq": 5,
                "timestamp_ms": 50,
                "event": {
                    "event_type": "structured_panel_rendered",
                    "panel": {
                        "panel_id": "p3",
                        "title": "MarkdownPanel",
                        "nodes": [{
                            "node_type": "markdown",
                            "text": "hello",
                            "items": ["additive-string"]
                        }]
                    }
                }
            }
        ],
        "next_seq": 6
    });

    let (addr, handle) = spawn_scripted_results(vec![
        grant_arr_budget,
        grant_map_trust,
        task_arr_budget,
        snap_arr_poll,
        card_kv_arr_poll,
        card_form_arr_poll,
        action_btn_map_style_poll,
        handoff_missing_compaction,
        policy_map_effect,
        n1_unrelated_variant_poll,
        grant_n1,
    ]);

    let mut client = GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");

    let mint_params = MintSubgrantParams {
        parent_grant_id: "root".into(),
        request: SubgrantRequest {
            requested_grant_id: "g".into(),
            max_trust: TrustLevel::L2,
            allowed_paths: vec!["/workspace".into()],
            budget: BudgetEnvelope {
                max_usd_micros: 100,
                max_tokens: 10,
                max_wall_time_ms: 50,
                max_steps: 2,
            },
            expires_at_ms: None,
        },
    };
    assert!(matches!(
        client.mint_subgrant(&mint_params),
        Err(ClientError::Serialization(_))
    ));
    assert!(matches!(
        client.mint_subgrant(&mint_params),
        Err(ClientError::Serialization(_))
    ));
    assert!(matches!(
        client.create_task(&sample_task_spec("task-1")),
        Err(ClientError::Serialization(_))
    ));

    let poll_req = PollEventsRequest {
        since_seq: 0,
        limit: Some(10),
    };
    for _ in 0..4 {
        assert!(matches!(
            client.poll_agui_events(&poll_req),
            Err(ClientError::Serialization(_))
        ));
    }
    assert!(matches!(
        client.get_handoff(&TaskId::new("task-1").expect("task id")),
        Err(ClientError::Serialization(_))
    ));
    assert!(matches!(
        client.evaluate_policy(&sample_action_envelope("act-enum-1", "task-1")),
        Err(ClientError::Serialization(_))
    ));

    let ok_poll = client
        .poll_agui_events(&poll_req)
        .expect("additive unknown fields on unrelated variants must remain N-1 compatible");
    assert_eq!(ok_poll.events.len(), 2);

    let ok_grant = client
        .mint_subgrant(&mint_params)
        .expect("valid object DTO with unknown extra fields must succeed");
    assert_eq!(ok_grant.grant_id, "g");
    assert_eq!(ok_grant.budget.max_steps, 2);

    handle.join().expect("server thread join");
}

#[test]
fn tcp_rejects_oversized_or_deeply_nested_structured_panel_while_keeping_call_raw_open() {
    let nodes_513: Vec<serde_json::Value> = (0..513)
        .map(|i| serde_json::json!({"node_type": "markdown", "text": format!("n{i}")}))
        .collect();
    let oversized_poll = serde_json::json!({
        "events": [{
            "seq": 1,
            "timestamp_ms": 10,
            "event": {
                "event_type": "structured_panel_rendered",
                "panel": {
                    "panel_id": "p-513",
                    "title": "TooManyNodes",
                    "nodes": nodes_513
                }
            }
        }],
        "next_seq": 2
    });

    let mut deep_node = serde_json::json!({"node_type": "markdown", "text": "leaf"});
    for d in 0..33 {
        deep_node = serde_json::json!({
            "node_type": "card",
            "title": format!("c{d}"),
            "children": [deep_node]
        });
    }
    let deep_poll = serde_json::json!({
        "events": [{
            "seq": 2,
            "timestamp_ms": 20,
            "event": {
                "event_type": "structured_panel_rendered",
                "panel": {
                    "panel_id": "p-deep",
                    "title": "TooDeep",
                    "nodes": [deep_node]
                }
            }
        }],
        "next_seq": 3
    });
    let unsafe_seq_poll = serde_json::json!({
        "events": [{
            "seq": MAX_SAFE_JS_INT + 1,
            "timestamp_ms": 20,
            "event": {
                "event_type": "task_status_updated",
                "task_id": "task-1",
                "state": "pending",
                "fencing_epoch": 1
            }
        }],
        "next_seq": 4
    });

    let (addr, handle) = spawn_scripted_results(vec![
        oversized_poll.clone(),
        deep_poll,
        unsafe_seq_poll,
        oversized_poll,
    ]);

    let mut client = GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");
    let req = PollEventsRequest {
        since_seq: 0,
        limit: Some(10),
    };
    for _ in 0..3 {
        assert!(matches!(
            client.poll_agui_events(&req),
            Err(ClientError::Serialization(_))
        ));
        assert!(client.is_open());
    }

    let raw = client
        .call_raw(
            "agui.poll_events",
            Some(serde_json::json!({"since_seq": 0})),
        )
        .expect("call_raw must remain unrestricted");
    assert_eq!(
        raw["events"][0]["event"]["panel"]["nodes"]
            .as_array()
            .map(Vec::len),
        Some(513)
    );

    handle.join().expect("server thread join");
}

#[test]
fn tcp_poll_agui_events_accepts_benign_and_rejects_oncustom_in_linear_time() {
    let benign_600_poll = serde_json::json!({
        "events": [{
            "seq": 1,
            "timestamp_ms": 10,
            "event": {
                "event_type": "structured_panel_rendered",
                "panel": {
                    "panel_id": "p-benign-600",
                    "title": "a<b c ".repeat(600),
                    "nodes": []
                }
            }
        }],
        "next_seq": 2
    });

    let three_panel_poll = serde_json::json!({
        "events": (0..3u64).map(|idx| serde_json::json!({
            "seq": 2 + idx,
            "timestamp_ms": 20 + idx,
            "event": {
                "event_type": "structured_panel_rendered",
                "panel": {
                    "panel_id": format!("p-multi-{idx}"),
                    "title": "<a x=".repeat(400),
                    "nodes": []
                }
            }
        })).collect::<Vec<_>>(),
        "next_seq": 5
    });

    let eq_50k_poll = serde_json::json!({
        "events": [{
            "seq": 5,
            "timestamp_ms": 30,
            "event": {
                "event_type": "structured_panel_rendered",
                "panel": {
                    "panel_id": "p-eq-50k",
                    "title": "<a x=".repeat(50_000),
                    "nodes": []
                }
            }
        }],
        "next_seq": 6
    });

    let adv_oncustom_poll = serde_json::json!({
        "events": [{
            "seq": 6,
            "timestamp_ms": 40,
            "event": {
                "event_type": "structured_panel_rendered",
                "panel": {
                    "panel_id": "p-adv-oncustom",
                    "title": format!("{}<img oncustom=1>", "<a x=".repeat(400)),
                    "nodes": []
                }
            }
        }],
        "next_seq": 7
    });

    let (addr, handle) = spawn_scripted_results(vec![
        benign_600_poll,
        three_panel_poll,
        eq_50k_poll,
        adv_oncustom_poll.clone(),
        adv_oncustom_poll,
    ]);

    let mut client = GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");
    let req = PollEventsRequest {
        since_seq: 0,
        limit: Some(10),
    };

    let t1 = Instant::now();
    let r1 = client
        .poll_agui_events(&req)
        .expect("benign `a<b c `.repeat(600) must pass with O(N) contract sanitizer");
    assert_eq!(r1.events.len(), 1);
    assert!(t1.elapsed() < Duration::from_millis(500));

    let t2 = Instant::now();
    let r2 = client
        .poll_agui_events(&req)
        .expect("3 panels of `<a x=`.repeat(400) must pass in linear time");
    assert_eq!(r2.events.len(), 3);
    assert!(t2.elapsed() < Duration::from_millis(500));

    let t3 = Instant::now();
    let r3 = client
        .poll_agui_events(&req)
        .expect("benign `<a x=`.repeat(50_000) must pass in linear time");
    assert_eq!(r3.events.len(), 1);
    assert!(t3.elapsed() < Duration::from_millis(500));

    let t4 = Instant::now();
    assert!(matches!(
        client.poll_agui_events(&req),
        Err(ClientError::Serialization(_))
    ));
    assert!(t4.elapsed() < Duration::from_millis(500));
    assert!(client.is_open());

    let raw = client
        .call_raw(
            "agui.poll_events",
            Some(serde_json::json!({"since_seq": 0})),
        )
        .expect("call_raw must remain unrestricted");
    assert_eq!(
        raw["events"][0]["event"]["panel"]["panel_id"].as_str(),
        Some("p-adv-oncustom")
    );

    handle.join().expect("server thread join");
}

#[test]
fn tcp_query_prompt_memory_rejects_quarantined_t2_proposed_and_limit_overflow() {
    let mixed_resp = serde_json::json!({
        "entries": [
            {
                "memory_id": "m-t1",
                "tier": "T1",
                "decay_class": "semantic",
                "content": "CANARY-T1-CONTENT",
                "confidence": 0.9,
                "created_at_ms": 100
            },
            {
                "memory_id": "m-t2-prop",
                "tier": "T2_PROPOSED",
                "decay_class": "episodic",
                "content": "CANARY-QUARANTINE-SECRET",
                "confidence": 0.9,
                "created_at_ms": 200
            }
        ]
    });
    let over_limit_resp = serde_json::json!({
        "entries": [
            {
                "memory_id": "m-1",
                "tier": "T1",
                "decay_class": "semantic",
                "content": "one",
                "confidence": 0.9,
                "created_at_ms": 100
            },
            {
                "memory_id": "m-2",
                "tier": "T1",
                "decay_class": "semantic",
                "content": "two",
                "confidence": 0.9,
                "created_at_ms": 101
            }
        ]
    });
    let confirmed_resp = serde_json::json!({
        "entries": [{
            "memory_id": "m-t2-conf",
            "tier": "T2_CONFIRMED",
            "decay_class": "semantic",
            "content": "confirmed-fact",
            "confidence": 0.95,
            "created_at_ms": 300,
            "confirmed_by": "owner-local"
        }]
    });

    let (addr, handle) = spawn_scripted_results(vec![mixed_resp, over_limit_resp, confirmed_resp]);
    let mut client = GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");

    let err = client
        .query_prompt_memory(&MemoryQueryRequest {
            query: String::new(),
            limit: Some(10),
        })
        .expect_err("quarantined T2_PROPOSED must be rejected");
    assert!(matches!(err, ClientError::Serialization(_)));
    let rendered = format!("{err} | {err:?}");
    assert!(!rendered.contains("CANARY-QUARANTINE-SECRET"));
    assert!(!rendered.contains("CANARY-T1-CONTENT"));
    assert!(client.is_open());

    let limit_err = client
        .query_prompt_memory(&MemoryQueryRequest {
            query: String::new(),
            limit: Some(1),
        })
        .expect_err("entries.len() > limit must be rejected");
    assert!(matches!(limit_err, ClientError::Serialization(_)));
    assert!(client.is_open());

    let ok = client
        .query_prompt_memory(&MemoryQueryRequest {
            query: String::new(),
            limit: Some(1),
        })
        .expect("valid confirmed response must succeed");
    assert_eq!(ok.entries.len(), 1);
    assert_eq!(ok.entries[0].memory_id, "m-t2-conf");
    assert_eq!(ok.entries[0].tier, MemoryTier::T2Confirmed);

    handle.join().expect("server thread join");
}

#[test]
fn tcp_put_memory_validates_before_wire_and_checks_ack_invariants() {
    let (addr, handle) = spawn_scripted_results(vec![
        serde_json::json!({"memory_id": "wrong-id", "tier": "T2_PROPOSED", "quarantined": true}),
        serde_json::json!({"memory_id": "m-t2", "tier": "T1", "quarantined": true}),
        serde_json::json!({"memory_id": "m-t2", "tier": "T2_PROPOSED", "quarantined": false}),
        serde_json::json!({"memory_id": "m-t2", "tier": "T2_PROPOSED", "quarantined": true}),
        serde_json::json!({"memory_id": "raw-invalid", "tier": "T1", "quarantined": false}),
    ]);

    let mut client = GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");

    // Client-side pre-validation rejects confidence: 2.0 BEFORE sending bytes or advancing next_id.
    let invalid_entry = MemoryEntry {
        memory_id: "m-invalid".into(),
        tier: MemoryTier::T1,
        decay_class: MemoryDecayClass::Semantic,
        content: "CANARY-PREVALID".into(),
        source_task_id: None,
        confidence: 2.0,
        created_at_ms: 100,
        confirmed_by: None,
    };
    let pre_err = client
        .put_memory(&invalid_entry)
        .expect_err("invalid confidence must fail before wire send");
    assert!(matches!(pre_err, ClientError::InvalidConfig(_)));
    assert!(!format!("{pre_err} | {pre_err:?}").contains("CANARY-PREVALID"));
    assert!(client.is_open());
    assert_eq!(client.next_id, Some(1));

    let valid_t2 = MemoryEntry {
        memory_id: "m-t2".into(),
        tier: MemoryTier::T2Proposed,
        decay_class: MemoryDecayClass::Episodic,
        content: "proposal".into(),
        source_task_id: None,
        confidence: 0.8,
        created_at_ms: 100,
        confirmed_by: None,
    };
    for _ in 0..3 {
        assert!(matches!(
            client.put_memory(&valid_t2),
            Err(ClientError::Serialization(_))
        ));
        assert!(client.is_open());
    }

    let ok = client
        .put_memory(&valid_t2)
        .expect("matching quarantined T2_PROPOSED ack must pass");
    assert_eq!(ok.memory_id, "m-t2");
    assert!(ok.quarantined);

    // call_raw stays completely unrestricted even for invalid MemoryEntry.
    let raw = client
        .call_raw(
            "memory.put",
            Some(serde_json::to_value(&invalid_entry).expect("serialize raw invalid")),
        )
        .expect("call_raw must remain unrestricted");
    assert_eq!(raw["memory_id"], "raw-invalid");

    handle.join().expect("server thread join");
}

#[test]
fn tcp_confirm_t2_memory_checks_tier_and_id_allowing_idempotent_reviewer() {
    let wrong_tier = serde_json::json!({
        "memory_id": "m-t2",
        "tier": "T2_PROPOSED",
        "decay_class": "episodic",
        "content": "CANARY-WRONG-TIER",
        "confidence": 0.9,
        "created_at_ms": 100
    });
    let wrong_id = serde_json::json!({
        "memory_id": "other-id",
        "tier": "T2_CONFIRMED",
        "decay_class": "episodic",
        "content": "CANARY-WRONG-ID",
        "confidence": 0.9,
        "created_at_ms": 100,
        "confirmed_by": "owner"
    });
    let idempotent_ok = serde_json::json!({
        "memory_id": "m-t2",
        "tier": "T2_CONFIRMED",
        "decay_class": "episodic",
        "content": "confirmed",
        "confidence": 0.9,
        "created_at_ms": 100,
        "confirmed_by": "first-reviewer"
    });

    let (addr, handle) = spawn_scripted_results(vec![wrong_tier, wrong_id, idempotent_ok]);
    let mut client = GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");

    let req = ConfirmT2Request {
        memory_id: "m-t2".into(),
        confirmed_by: "second-reviewer".into(),
    };
    let e1 = client
        .confirm_t2_memory(&req)
        .expect_err("T2_PROPOSED must be rejected");
    assert!(matches!(e1, ClientError::Serialization(_)));
    assert!(!format!("{e1} | {e1:?}").contains("CANARY-WRONG-TIER"));
    assert!(client.is_open());

    let e2 = client
        .confirm_t2_memory(&req)
        .expect_err("mismatched memory_id must be rejected");
    assert!(matches!(e2, ClientError::Serialization(_)));
    assert!(!format!("{e2} | {e2:?}").contains("CANARY-WRONG-ID"));
    assert!(client.is_open());

    let ok = client
        .confirm_t2_memory(&req)
        .expect("idempotent confirmation with different confirmed_by must succeed");
    assert_eq!(ok.memory_id, "m-t2");
    assert_eq!(ok.tier, MemoryTier::T2Confirmed);
    assert_eq!(ok.confirmed_by.as_deref(), Some("first-reviewer"));

    handle.join().expect("server thread join");
}

#[test]
fn tcp_poll_agui_events_rejects_wrong_t2_proposal_queued_tier() {
    let make_poll = |tier: &str| {
        serde_json::json!({
            "events": [{
                "seq": 1,
                "timestamp_ms": 10,
                "event": {
                    "event_type": "t2_proposal_queued",
                    "entry": {
                        "memory_id": "m-agui",
                        "tier": tier,
                        "decay_class": "episodic",
                        "content": "CANARY-AGUI-TIER",
                        "confidence": 0.9,
                        "created_at_ms": 100
                    }
                }
            }],
            "next_seq": 2
        })
    };

    let (addr, handle) = spawn_scripted_results(vec![
        make_poll("T1"),
        make_poll("T2_CONFIRMED"),
        make_poll("T2_PROPOSED"),
    ]);
    let mut client = GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");
    let req = PollEventsRequest {
        since_seq: 0,
        limit: Some(10),
    };

    for _ in 0..2 {
        let err = client
            .poll_agui_events(&req)
            .expect_err("non-T2_PROPOSED tier in T2ProposalQueued must be rejected");
        assert!(matches!(err, ClientError::Serialization(_)));
        assert!(!format!("{err} | {err:?}").contains("CANARY-AGUI-TIER"));
        assert!(client.is_open());
    }

    let ok = client
        .poll_agui_events(&req)
        .expect("T2_PROPOSED must succeed");
    assert_eq!(ok.events.len(), 1);
    handle.join().expect("server thread join");
}

#[test]
fn tcp_typed_methods_reject_mismatched_correlation_ids_without_poisoning() {
    let (addr, handle) = spawn_scripted_results(vec![
        // resolve_vault_ref
        serde_json::json!({
            "handle_id": "h1",
            "vault_ref": "vault://other/key",
            "mode": "reverse_proxy_oauth2",
            "egress_allowlist": [],
            "redacted_hint": "***"
        }),
        // create_task
        serde_json::json!({
            "spec": {
                "task_id": "other-task",
                "goal": "g",
                "locality": "local_bound",
                "lease_scope": "LocalSingleNode",
                "budget": {"max_usd_micros": 1, "max_tokens": 1, "max_wall_time_ms": 1, "max_steps": 1}
            },
            "state": "pending",
            "fencing_epoch": 1,
            "created_at_ms": 1
        }),
        // append_journal
        serde_json::json!({"task_id": "other-task", "step_index": 1, "fencing_epoch": 1}),
        // get_handoff
        serde_json::json!({
            "task_id": "other-task",
            "from_cycle": 0,
            "to_cycle": 1,
            "compaction": {"original_tokens": 0, "compacted_tokens": 0, "preserved_requirements_count": 0},
            "fencing_epoch": 1
        }),
        // acquire_lease
        serde_json::json!({
            "task_id": "other-task",
            "scope": "LocalSingleNode",
            "fencing_epoch": 1,
            "granted_at_ms": 1
        }),
        // invoke_capability (TypedInvoke)
        serde_json::json!({"capability_id": "other.cap", "ok": true, "output": {}}),
        // invoke_capability (CapCliRun)
        serde_json::json!({"capability_id": "other.cap", "ok": true, "output": {}}),
        // revoke_peer
        serde_json::json!({"peer_endpoint_id": "other-peer", "revoked": true, "elapsed_ms": 1}),
    ]);

    let mut client = GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");
    let task_id = TaskId::new("task-expected").expect("task id");

    assert!(matches!(
        client.resolve_vault_ref(&VaultResolveRequest {
            vault_ref: VaultRef::parse("vault://github/pat").expect("vault ref"),
            requested_mode: VaultMode::ReverseProxyOAuth2,
            target_host: None,
            target_origin: None,
            sensitivity_class: None,
        }),
        Err(ClientError::Serialization(_))
    ));
    assert!(matches!(
        client.create_task(&sample_task_spec("task-expected")),
        Err(ClientError::Serialization(_))
    ));
    assert!(matches!(
        client.append_journal(&TaskJournalEntry {
            entry_id: "e1".into(),
            task_id: task_id.clone(),
            step_index: 1,
            fencing_epoch: FencingEpoch::new(1),
            actor_role: ActorRole::Executor,
            summary: "s".into(),
            artifacts: vec![],
            verdict: None,
            timestamp_ms: 1,
        }),
        Err(ClientError::Serialization(_))
    ));
    assert!(matches!(
        client.get_handoff(&task_id),
        Err(ClientError::Serialization(_))
    ));
    assert!(matches!(
        client.acquire_lease(&AcquireLeaseRequest {
            task_id,
            scope: LeaseScope::LocalSingleNode,
            expected_epoch: None,
        }),
        Err(ClientError::Serialization(_))
    ));
    assert!(matches!(
        client.invoke_capability(&CapabilityInvocation::TypedInvoke {
            capability_id: "mock.echo".into(),
            payload: serde_json::json!({}),
        }),
        Err(ClientError::Serialization(_))
    ));
    assert!(matches!(
        client.invoke_capability(&CapabilityInvocation::CapCliRun {
            capability_id: "mock.echo".into(),
            args_json: "{}".into(),
        }),
        Err(ClientError::Serialization(_))
    ));
    assert!(matches!(
        client.revoke_peer(&PeerRevokeCommand {
            peer_endpoint_id: "peer-expected".into(),
            reason: "r".into(),
            issued_at_ms: 1,
            sla_ms: 500,
        }),
        Err(ClientError::Serialization(_))
    ));
    assert!(client.is_open());

    handle.join().expect("server thread join");
}

#[test]
fn tcp_typed_methods_enforce_contract_value_validators_without_leaking_or_poisoning() {
    let bad_query = serde_json::json!({
        "entries": [{
            "memory_id": "m-bad-conf",
            "tier": "T1",
            "decay_class": "semantic",
            "content": "CANARY-BAD-CONF-QUERY",
            "confidence": 2.0,
            "created_at_ms": 100
        }]
    });
    let bad_confirm = serde_json::json!({
        "memory_id": "m-bad-confirm",
        "tier": "T2_CONFIRMED",
        "decay_class": "semantic",
        "content": "CANARY-BAD-CONF-CONFIRM",
        "confidence": 2.0,
        "created_at_ms": 100,
        "confirmed_by": "owner"
    });
    let bad_snapshot = serde_json::json!({
        "cpu_percent": -1.0,
        "ram_used_mb": 1024,
        "ram_total_mb": 16384,
        "vram_used_mb": 512,
        "vram_limit_mb": 8192,
        "active_workers": 1,
        "governor_paused": false,
        "captured_at_ms": 100
    });
    let bad_agui_t2 = serde_json::json!({
        "events": [{
            "seq": 1,
            "timestamp_ms": 10,
            "event": {
                "event_type": "t2_proposal_queued",
                "entry": {
                    "memory_id": "m-agui-bad",
                    "tier": "T2_PROPOSED",
                    "decay_class": "episodic",
                    "content": "CANARY-AGUI-BAD-CONF",
                    "confidence": 2.0,
                    "created_at_ms": 100
                }
            }
        }],
        "next_seq": 2
    });
    let bad_agui_snap = serde_json::json!({
        "events": [{
            "seq": 2,
            "timestamp_ms": 20,
            "event": {
                "event_type": "resource_snapshot_updated",
                "snapshot": {
                    "cpu_percent": -1.0,
                    "ram_used_mb": 1024,
                    "ram_total_mb": 16384,
                    "vram_used_mb": 512,
                    "vram_limit_mb": 8192,
                    "active_workers": 1,
                    "governor_paused": false,
                    "captured_at_ms": 100
                }
            }
        }],
        "next_seq": 3
    });
    let valid_agui_t2 = serde_json::json!({
        "events": [{
            "seq": 3,
            "timestamp_ms": 30,
            "event": {
                "event_type": "t2_proposal_queued",
                "entry": {
                    "memory_id": "m-agui-ok",
                    "tier": "T2_PROPOSED",
                    "decay_class": "episodic",
                    "content": "awaiting human confirmation",
                    "confidence": 0.9,
                    "created_at_ms": 100
                }
            }
        }],
        "next_seq": 4
    });
    let ok_health = serde_json::json!({
        "ok": true,
        "mock_mode": true,
        "contract_version": "0.9.0",
        "schema_namespace": "guanxi.v1",
        "governor_paused": false,
        "uptime_ms": 42
    });

    let (addr, handle) = spawn_scripted_results(vec![
        bad_query.clone(),
        bad_confirm,
        bad_snapshot,
        bad_agui_t2,
        bad_agui_snap,
        valid_agui_t2,
        ok_health,
        bad_query,
    ]);

    let mut client = GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");

    let e1 = client
        .query_prompt_memory(&MemoryQueryRequest {
            query: String::new(),
            limit: Some(5),
        })
        .expect_err("confidence 2.0 must fail validation");
    assert!(matches!(e1, ClientError::Serialization(_)));
    let r1 = format!("{e1} | {e1:?}");
    assert!(!r1.contains("CANARY-BAD-CONF-QUERY"));
    assert!(!r1.contains("2.0"));
    assert!(client.is_open());

    let e2 = client
        .confirm_t2_memory(&ConfirmT2Request {
            memory_id: "m-bad-confirm".into(),
            confirmed_by: "owner".into(),
        })
        .expect_err("confirm_t2 confidence 2.0 must fail validation");
    assert!(matches!(e2, ClientError::Serialization(_)));
    assert!(!format!("{e2} | {e2:?}").contains("CANARY-BAD-CONF-CONFIRM"));
    assert!(client.is_open());

    let e3 = client
        .resource_snapshot()
        .expect_err("cpu_percent -1.0 must fail validation");
    assert!(matches!(e3, ClientError::Serialization(_)));
    assert!(!format!("{e3} | {e3:?}").contains("-1"));
    assert!(client.is_open());

    let poll_req = PollEventsRequest {
        since_seq: 0,
        limit: Some(10),
    };
    let e4 = client
        .poll_agui_events(&poll_req)
        .expect_err("T2ProposalQueued confidence 2.0 must fail validation");
    assert!(matches!(e4, ClientError::Serialization(_)));
    assert!(!format!("{e4} | {e4:?}").contains("CANARY-AGUI-BAD-CONF"));
    assert!(client.is_open());

    let e5 = client
        .poll_agui_events(&poll_req)
        .expect_err("ResourceSnapshotUpdated cpu_percent -1.0 must fail validation");
    assert!(matches!(e5, ClientError::Serialization(_)));
    assert!(!format!("{e5} | {e5:?}").contains("-1"));
    assert!(client.is_open());

    let agui_ok = client
        .poll_agui_events(&poll_req)
        .expect("valid T2ProposalQueued must be accepted in AG-UI");
    assert_eq!(agui_ok.events.len(), 1);
    assert!(client.is_open());

    let health = client.health().expect("connection must remain open");
    assert!(health.ok);

    let raw = client
        .call_raw(
            "memory.query_prompt",
            Some(serde_json::json!({"query": ""})),
        )
        .expect("call_raw must stay unrestricted");
    assert_eq!(raw["entries"][0]["confidence"], serde_json::json!(2.0));

    handle.join().expect("server thread join");
}

#[test]
fn tcp_mint_subgrant_and_poll_agui_events_enforce_response_invariants() {
    let make_grant = |id: &str, parent: serde_json::Value, trust: &str| {
        serde_json::json!({
            "grant_id": id,
            "parent_grant_id": parent,
            "max_trust": trust,
            "allowed_paths": ["/workspace"],
            "budget": {
                "max_usd_micros": 100,
                "max_tokens": 10,
                "max_wall_time_ms": 50,
                "max_steps": 2
            },
            "expires_at_ms": null
        })
    };
    let make_event = |seq: u64| {
        serde_json::json!({
            "seq": seq,
            "timestamp_ms": 100 + seq,
            "event": {
                "event_type": "task_status_updated",
                "task_id": "task-1",
                "state": "pending",
                "fencing_epoch": 1
            }
        })
    };

    let (addr, handle) = spawn_scripted_results(vec![
        // Wrong grant_id
        make_grant("wrong-id", serde_json::json!("root"), "L2"),
        // Wrong parent_grant_id (different string)
        make_grant("child-g", serde_json::json!("other-parent"), "L2"),
        // Missing parent_grant_id (null)
        make_grant("child-g", serde_json::Value::Null, "L2"),
        // Escalated max_trust (L3 > requested L2)
        make_grant("child-g", serde_json::json!("root"), "L3"),
        // Valid attenuated grant (L1 <= requested L2)
        make_grant("child-g", serde_json::json!("root"), "L1"),
        // poll_agui_events: limit=0 violated by 1 event
        serde_json::json!({
            "events": [make_event(1)],
            "next_seq": 1
        }),
        // poll_agui_events: limit=1 violated by 2 events
        serde_json::json!({
            "events": [make_event(1), make_event(2)],
            "next_seq": 2
        }),
        // poll_agui_events: limit=1 satisfied by 1 event
        serde_json::json!({
            "events": [make_event(1)],
            "next_seq": 1
        }),
    ]);

    let mut client = GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");
    let mint_params = MintSubgrantParams {
        parent_grant_id: "root".into(),
        request: SubgrantRequest {
            requested_grant_id: "child-g".into(),
            max_trust: TrustLevel::L2,
            allowed_paths: vec!["/workspace".into()],
            budget: BudgetEnvelope {
                max_usd_micros: 100,
                max_tokens: 10,
                max_wall_time_ms: 50,
                max_steps: 2,
            },
            expires_at_ms: None,
        },
    };

    for _ in 0..4 {
        assert!(matches!(
            client.mint_subgrant(&mint_params),
            Err(ClientError::Serialization(_))
        ));
        assert!(client.is_open());
    }

    let ok_grant = client
        .mint_subgrant(&mint_params)
        .expect("matching attenuated GrantToken must succeed");
    assert_eq!(ok_grant.grant_id, "child-g");
    assert_eq!(ok_grant.parent_grant_id.as_deref(), Some("root"));
    assert_eq!(ok_grant.max_trust, TrustLevel::L1);

    assert!(matches!(
        client.poll_agui_events(&PollEventsRequest {
            since_seq: 0,
            limit: Some(0),
        }),
        Err(ClientError::Serialization(_))
    ));
    assert!(client.is_open());

    assert!(matches!(
        client.poll_agui_events(&PollEventsRequest {
            since_seq: 0,
            limit: Some(1),
        }),
        Err(ClientError::Serialization(_))
    ));
    assert!(client.is_open());

    let ok_poll = client
        .poll_agui_events(&PollEventsRequest {
            since_seq: 0,
            limit: Some(1),
        })
        .expect("events.len() <= limit must succeed");
    assert_eq!(ok_poll.events.len(), 1);
    assert!(client.is_open());

    handle.join().expect("server thread join");
}

#[test]
fn tcp_mint_subgrant_rejects_widened_budget_paths_and_expiry_without_poisoning() {
    let make_grant =
        |paths: serde_json::Value, budget: serde_json::Value, expires_at_ms: serde_json::Value| {
            serde_json::json!({
                "grant_id": "child-g",
                "parent_grant_id": "root",
                "max_trust": "L2",
                "allowed_paths": paths,
                "budget": budget,
                "expires_at_ms": expires_at_ms
            })
        };
    let req_budget_json = serde_json::json!({
        "max_usd_micros": 100,
        "max_tokens": 10,
        "max_wall_time_ms": 50,
        "max_steps": 2
    });
    let req_paths_json = serde_json::json!(["/workspace"]);

    let (addr, handle) = spawn_scripted_results(vec![
        // 1. Widened max_usd_micros
        make_grant(
            req_paths_json.clone(),
            serde_json::json!({"max_usd_micros": 101, "max_tokens": 10, "max_wall_time_ms": 50, "max_steps": 2}),
            serde_json::json!(1_000),
        ),
        // 2. Widened max_tokens
        make_grant(
            req_paths_json.clone(),
            serde_json::json!({"max_usd_micros": 100, "max_tokens": 11, "max_wall_time_ms": 50, "max_steps": 2}),
            serde_json::json!(1_000),
        ),
        // 3. Widened max_wall_time_ms
        make_grant(
            req_paths_json.clone(),
            serde_json::json!({"max_usd_micros": 100, "max_tokens": 10, "max_wall_time_ms": 51, "max_steps": 2}),
            serde_json::json!(1_000),
        ),
        // 4. Widened max_steps
        make_grant(
            req_paths_json.clone(),
            serde_json::json!({"max_usd_micros": 100, "max_tokens": 10, "max_wall_time_ms": 50, "max_steps": 3}),
            serde_json::json!(1_000),
        ),
        // 5. Widened allowed_paths (/etc)
        make_grant(
            serde_json::json!(["/etc"]),
            req_budget_json.clone(),
            serde_json::json!(1_000),
        ),
        // 6. Prefix-confused allowed_paths (/workspace-evil)
        make_grant(
            serde_json::json!(["/workspace-evil"]),
            req_budget_json.clone(),
            serde_json::json!(1_000),
        ),
        // 7. Root allowed_paths (/)
        make_grant(
            serde_json::json!(["/"]),
            req_budget_json.clone(),
            serde_json::json!(1_000),
        ),
        // 8. Traversal allowed_paths (/workspace/../etc)
        make_grant(
            serde_json::json!(["/workspace/../etc"]),
            req_budget_json.clone(),
            serde_json::json!(1_000),
        ),
        // 9. Extended expires_at_ms (2000 > 1000)
        make_grant(
            req_paths_json.clone(),
            req_budget_json.clone(),
            serde_json::json!(2_000),
        ),
        // 10. Omitted expires_at_ms (null when request required Some(1000))
        make_grant(req_paths_json, req_budget_json, serde_json::Value::Null),
        // 11. JS-unsafe budget (when request had None expiry)
        make_grant(
            serde_json::json!(["/workspace"]),
            serde_json::json!({"max_usd_micros": MAX_SAFE_JS_INT + 1, "max_tokens": 10, "max_wall_time_ms": 50, "max_steps": 2}),
            serde_json::Value::Null,
        ),
        // 12. JS-unsafe expires_at_ms (when request had None expiry)
        make_grant(
            serde_json::json!(["/workspace"]),
            serde_json::json!({"max_usd_micros": 100, "max_tokens": 10, "max_wall_time_ms": 50, "max_steps": 2}),
            serde_json::json!(MAX_SAFE_JS_INT + 1),
        ),
        // 13. Non-empty allowed_paths when request allowed_paths was empty
        make_grant(
            serde_json::json!(["/workspace"]),
            serde_json::json!({"max_usd_micros": 100, "max_tokens": 10, "max_wall_time_ms": 50, "max_steps": 2}),
            serde_json::Value::Null,
        ),
        // 14. Self-delegation (grant_id == parent_grant_id == requested_grant_id == "root")
        serde_json::json!({
            "grant_id": "root",
            "parent_grant_id": "root",
            "max_trust": "L2",
            "allowed_paths": ["/workspace"],
            "budget": {
                "max_usd_micros": 100,
                "max_tokens": 10,
                "max_wall_time_ms": 50,
                "max_steps": 2
            },
            "expires_at_ms": null
        }),
        // 15. Valid strictly attenuated grant
        make_grant(
            serde_json::json!(["/workspace/sub"]),
            serde_json::json!({"max_usd_micros": 50, "max_tokens": 5, "max_wall_time_ms": 25, "max_steps": 1}),
            serde_json::json!(500),
        ),
    ]);

    let mut client = GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");
    let bounded_params = MintSubgrantParams {
        parent_grant_id: "root".into(),
        request: SubgrantRequest {
            requested_grant_id: "child-g".into(),
            max_trust: TrustLevel::L2,
            allowed_paths: vec!["/workspace".into()],
            budget: BudgetEnvelope {
                max_usd_micros: 100,
                max_tokens: 10,
                max_wall_time_ms: 50,
                max_steps: 2,
            },
            expires_at_ms: Some(1_000),
        },
    };
    for case in 1..=10 {
        let err = client
            .mint_subgrant(&bounded_params)
            .expect_err("widened attenuation response must be rejected");
        assert!(
            matches!(err, ClientError::Serialization(_)),
            "case {case} must return ClientError::Serialization, got {err:?}"
        );
        assert!(client.is_open(), "case {case} must not poison client");
    }

    let unsafe_budget_params = MintSubgrantParams {
        parent_grant_id: "root".into(),
        request: SubgrantRequest {
            requested_grant_id: "child-g".into(),
            max_trust: TrustLevel::L2,
            allowed_paths: vec!["/workspace".into()],
            budget: BudgetEnvelope {
                max_usd_micros: MAX_SAFE_JS_INT + 1,
                max_tokens: 10,
                max_wall_time_ms: 50,
                max_steps: 2,
            },
            expires_at_ms: None,
        },
    };
    assert!(matches!(
        client.mint_subgrant(&unsafe_budget_params),
        Err(ClientError::Serialization(_))
    ));
    assert!(client.is_open());

    let no_expiry_params = MintSubgrantParams {
        parent_grant_id: "root".into(),
        request: SubgrantRequest {
            requested_grant_id: "child-g".into(),
            max_trust: TrustLevel::L2,
            allowed_paths: vec!["/workspace".into()],
            budget: BudgetEnvelope {
                max_usd_micros: 100,
                max_tokens: 10,
                max_wall_time_ms: 50,
                max_steps: 2,
            },
            expires_at_ms: None,
        },
    };
    assert!(matches!(
        client.mint_subgrant(&no_expiry_params),
        Err(ClientError::Serialization(_))
    ));
    assert!(client.is_open());

    let empty_paths_params = MintSubgrantParams {
        parent_grant_id: "root".into(),
        request: SubgrantRequest {
            requested_grant_id: "child-g".into(),
            max_trust: TrustLevel::L2,
            allowed_paths: vec![],
            budget: BudgetEnvelope {
                max_usd_micros: 100,
                max_tokens: 10,
                max_wall_time_ms: 50,
                max_steps: 2,
            },
            expires_at_ms: None,
        },
    };
    assert!(matches!(
        client.mint_subgrant(&empty_paths_params),
        Err(ClientError::Serialization(_))
    ));
    assert!(client.is_open());

    let self_delegation_params = MintSubgrantParams {
        parent_grant_id: "root".into(),
        request: SubgrantRequest {
            requested_grant_id: "root".into(),
            max_trust: TrustLevel::L2,
            allowed_paths: vec!["/workspace".into()],
            budget: BudgetEnvelope {
                max_usd_micros: 100,
                max_tokens: 10,
                max_wall_time_ms: 50,
                max_steps: 2,
            },
            expires_at_ms: None,
        },
    };
    assert!(matches!(
        client.mint_subgrant(&self_delegation_params),
        Err(ClientError::Serialization(_))
    ));
    assert!(client.is_open());

    let ok = client
        .mint_subgrant(&bounded_params)
        .expect("strictly attenuated grant must succeed");
    assert_eq!(ok.allowed_paths, vec!["/workspace/sub".to_owned()]);
    assert_eq!(ok.budget.max_usd_micros, 50);
    assert_eq!(ok.expires_at_ms, Some(500));

    handle.join().expect("server thread join");
}

#[test]
fn allowed_path_trie_matches_reference_edge_cases_and_scales_linearly() {
    let reference = |granted: &[String], requested: &[String]| {
        granted.iter().all(|p| {
            is_non_root_posix_path(p)
                && requested
                    .iter()
                    .any(|req_p| is_path_within_allowed(p, req_p))
        })
    };

    let corpus: Vec<String> = [
        "",
        "/",
        "///",
        "relative/path",
        "/a/../b",
        "/a/./b",
        "/a\\b",
        "/a\nb",
        "/a\x7fb",
        "/a",
        "/a/",
        "//a/",
        "/a/b",
        "/a//b/",
        "/a/b/c",
        "/a-evil",
        "/ab",
        "/b",
        "/workspace",
        "/workspace/sub",
        "/workspace-evil",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();

    let empty: Vec<String> = vec![];
    assert_eq!(
        allowed_paths_are_attenuated(&empty, &empty),
        reference(&empty, &empty)
    );
    assert_eq!(
        allowed_paths_are_attenuated(&empty, &corpus),
        reference(&empty, &corpus)
    );
    for cand in &corpus {
        let granted = std::slice::from_ref(cand);
        assert_eq!(
            allowed_paths_are_attenuated(granted, &empty),
            reference(granted, &empty),
            "mismatch for granted={cand:?} vs empty requested"
        );
        for req in &corpus {
            let requested = std::slice::from_ref(req);
            assert_eq!(
                allowed_paths_are_attenuated(granted, requested),
                reference(granted, requested),
                "mismatch for granted={cand:?} vs requested={req:?}"
            );
        }
    }

    let request_sets: Vec<Vec<String>> = vec![
        vec!["/a".into(), "/a/b".into()],
        vec!["/a/b".into(), "/a".into()],
        vec!["/a".into(), "/a/".into(), "//a/".into()],
        vec![
            "/".into(),
            "///".into(),
            "/a/../b".into(),
            "//workspace/".into(),
        ],
        vec!["/".into(), "/a/../b".into()],
    ];
    let granted_sets: Vec<Vec<String>> = vec![
        vec!["/a".into(), "/a//b/".into()],
        vec!["/a/b".into(), "/a-evil".into()],
        vec!["/workspace/sub".into(), "/".into()],
        vec!["/workspace/sub".into(), "/workspace/../etc".into()],
        vec!["/workspace".into(), "/workspace/sub".into()],
    ];
    for req_set in &request_sets {
        for grant_set in &granted_sets {
            assert_eq!(
                allowed_paths_are_attenuated(grant_set, req_set),
                reference(grant_set, req_set),
                "mismatch for granted={grant_set:?} vs requested={req_set:?}"
            );
        }
    }

    // Iterative insert, lookup, and drop on a very deep path must not recurse or overflow stack.
    let deep = "/a".repeat(20_000);
    let deeper = format!("{deep}/leaf");
    let shallower = "/a".repeat(19_999);
    let deep_req = vec![deep.clone()];
    assert!(allowed_paths_are_attenuated(
        std::slice::from_ref(&deep),
        &deep_req
    ));
    assert!(allowed_paths_are_attenuated(&[deeper], &deep_req));
    assert!(!allowed_paths_are_attenuated(&[shallower], &deep_req));

    // Worst-case O(M * N) pattern: 2,000 request paths x 50,000 response paths hitting the last entry.
    let req_2k: Vec<String> = (0..2_000)
        .map(|i| format!("/workspace/svc-{i:04}"))
        .collect();
    let mut granted_50k: Vec<String> = vec!["/workspace/svc-1999/sub/file".to_owned(); 50_000];
    let start_ok = Instant::now();
    assert!(allowed_paths_are_attenuated(&granted_50k, &req_2k));
    let elapsed_ok = start_ok.elapsed();
    assert!(
        elapsed_ok < Duration::from_secs(2),
        "2k x 50k allowed_paths_are_attenuated took too long: {elapsed_ok:?}"
    );

    if let Some(last) = granted_50k.last_mut() {
        *last = "/workspace/svc-2000/sub/file".to_owned();
    }
    let start_err = Instant::now();
    assert!(!allowed_paths_are_attenuated(&granted_50k, &req_2k));
    let elapsed_err = start_err.elapsed();
    assert!(
        elapsed_err < Duration::from_secs(2),
        "2k x 50k negative allowed_paths_are_attenuated took too long: {elapsed_err:?}"
    );
}

#[test]
fn tcp_get_handoff_and_list_capabilities_enforce_contract_validators() {
    let valid_equal_cycles = serde_json::json!({
        "task_id": "task-cycles",
        "from_cycle": 2,
        "to_cycle": 2,
        "compaction": {"original_tokens": 100, "compacted_tokens": 50, "preserved_requirements_count": 1},
        "fencing_epoch": 1
    });
    let valid_increasing_cycles = serde_json::json!({
        "task_id": "task-cycles",
        "from_cycle": 2,
        "to_cycle": 3,
        "compaction": {"original_tokens": 100, "compacted_tokens": 50, "preserved_requirements_count": 1},
        "fencing_epoch": 1
    });
    let invalid_decreasing_cycles = serde_json::json!({
        "task_id": "task-cycles",
        "from_cycle": 3,
        "to_cycle": 2,
        "compaction": {"original_tokens": 100, "compacted_tokens": 50, "preserved_requirements_count": 1},
        "fencing_epoch": 1
    });
    let invalid_cap_id = serde_json::json!({
        "capabilities": [{
            "capability_id": "--exec-CANARY-CAP",
            "version": "0.9.0",
            "description": "bad flag-like id",
            "scope": "user_plugin",
            "required_trust": "L0",
            "egress_allowlist": [],
            "entrypoint": "guanxi cap run bad"
        }]
    });
    let invalid_cap_egress = serde_json::json!({
        "capabilities": [{
            "capability_id": "mock.ok",
            "version": "0.9.0",
            "description": "bad egress entry",
            "scope": "user_plugin",
            "required_trust": "L0",
            "egress_allowlist": ["  CANARY-EGRESS  "],
            "entrypoint": "guanxi cap run mock.ok"
        }]
    });
    let valid_caps = serde_json::json!({
        "capabilities": [{
            "capability_id": "mock.echo",
            "version": "0.9.0",
            "description": "valid cap",
            "scope": "user_plugin",
            "required_trust": "L0",
            "egress_allowlist": ["api.example.com"],
            "entrypoint": "guanxi cap run mock.echo --json"
        }]
    });

    let (addr, handle) = spawn_scripted_results(vec![
        valid_equal_cycles,
        valid_increasing_cycles,
        invalid_decreasing_cycles,
        invalid_cap_id,
        invalid_cap_egress,
        valid_caps,
    ]);

    let mut client = GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");
    let task_id = TaskId::new("task-cycles").expect("task id");

    let eq = client
        .get_handoff(&task_id)
        .expect("from_cycle == to_cycle must be accepted");
    assert_eq!(eq.from_cycle, 2);
    assert_eq!(eq.to_cycle, 2);

    let inc = client
        .get_handoff(&task_id)
        .expect("from_cycle < to_cycle must be accepted");
    assert_eq!(inc.from_cycle, 2);
    assert_eq!(inc.to_cycle, 3);

    let err_cycles = client
        .get_handoff(&task_id)
        .expect_err("from_cycle > to_cycle must be rejected by HandoffEnvelope::validate()");
    assert!(matches!(err_cycles, ClientError::Serialization(_)));
    assert!(client.is_open());

    let err_cap_id = client
        .list_capabilities()
        .expect_err("flag-like capability_id must fail CapabilityManifest::validate()");
    assert!(matches!(err_cap_id, ClientError::Serialization(_)));
    assert!(!format!("{err_cap_id} | {err_cap_id:?}").contains("CANARY-CAP"));
    assert!(client.is_open());

    let err_cap_egress = client
        .list_capabilities()
        .expect_err("untrimmed egress_allowlist entry must fail CapabilityManifest::validate()");
    assert!(matches!(err_cap_egress, ClientError::Serialization(_)));
    assert!(!format!("{err_cap_egress} | {err_cap_egress:?}").contains("CANARY-EGRESS"));
    assert!(client.is_open());

    let ok_caps = client
        .list_capabilities()
        .expect("valid capabilities list must succeed");
    assert_eq!(ok_caps.capabilities.len(), 1);
    assert_eq!(ok_caps.capabilities[0].capability_id, "mock.echo");
    assert!(client.is_open());

    handle.join().expect("server thread join");
}
