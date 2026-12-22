//! Wire framing, `BoundedWriter`, duplicate-key, ID validation, and lifecycle tests.

use std::io::{BufRead, BufReader, Write};
use std::time::Duration;

use guanxi_contract::rpc::{RpcErrorCode, ShutdownRequest, MAX_FRAME_BYTES};

use super::{read_one_line, spawn_scripted_tcp_server};
use crate::rpc_client::error::ClientError;
use crate::rpc_client::framing::{
    encode_no_params_frame, strip_crlf, BorrowedRpcRequest, BoundedWriter,
};
use crate::rpc_client::GuanxidRpcClient;

#[test]
fn bounded_writer_aborts_at_max_frame_bytes_plus_one_without_large_alloc() {
    let mut writer = BoundedWriter::new(16);
    assert!(writer.write_bytes(b"0123456789abcdef").is_ok());
    assert!(!writer.is_overflowed());
    assert!(writer.write_bytes(b"x").is_err());
    assert!(writer.is_overflowed());
    assert_eq!(writer.into_inner().len(), 16);

    // Oversized 100 MiB slice aborts immediately without growing the internal buffer.
    let mut huge_writer = BoundedWriter::new(MAX_FRAME_BYTES);
    let huge_chunk = vec![b'a'; 1024 * 1024 * 8];
    assert!(huge_writer.write_bytes(&huge_chunk).is_err());
    assert!(huge_writer.is_overflowed());
    assert!(huge_writer.into_inner().is_empty());
}

#[test]
fn borrowed_request_encodes_exact_max_frame_and_rejects_overflow_and_u64_max() {
    let empty_param_len = (BorrowedRpcRequest {
        id: 1,
        method: "memory.put",
        params: Some(""),
    })
    .encode_to_bounded_frame(MAX_FRAME_BYTES, |w, p| serde_json::to_writer(w, p))
    .expect("empty param frame")
    .len();

    let exact_pad = "x".repeat(MAX_FRAME_BYTES - empty_param_len);
    let exact_wire = (BorrowedRpcRequest {
        id: 1,
        method: "memory.put",
        params: Some(exact_pad.as_str()),
    })
    .encode_to_bounded_frame(MAX_FRAME_BYTES, |w, p| serde_json::to_writer(w, p))
    .expect("exact MAX_FRAME_BYTES outbound request must succeed");
    assert_eq!(exact_wire.len(), MAX_FRAME_BYTES);
    assert!(exact_wire.ends_with(b"}\n"));

    let over_pad = "x".repeat(MAX_FRAME_BYTES - empty_param_len + 1);
    let err = (BorrowedRpcRequest {
        id: 1,
        method: "memory.put",
        params: Some(over_pad.as_str()),
    })
    .encode_to_bounded_frame(MAX_FRAME_BYTES, |w, p| serde_json::to_writer(w, p))
    .expect_err("MAX_FRAME_BYTES + 1 outbound request must fail");
    assert!(matches!(err, ClientError::Protocol(_)));

    // Verify u64::MAX id encoding.
    let max_id_wire =
        encode_no_params_frame(u64::MAX, "system.health", MAX_FRAME_BYTES).expect("u64::MAX frame");
    let max_id_str = std::str::from_utf8(&max_id_wire).expect("utf8");
    assert!(max_id_str.contains(&format!("\"id\":{}", u64::MAX)));
}

#[test]
fn strip_crlf_handles_lf_crlf_and_raw() {
    assert_eq!(strip_crlf(b"{}\n"), b"{}");
    assert_eq!(strip_crlf(b"{}\r\n"), b"{}");
    assert_eq!(strip_crlf(b"{}"), b"{}");
}

#[test]
fn tcp_outbound_max_frame_bytes_rejection_keeps_open_and_next_id_unchanged() {
    let (addr, handle) = spawn_scripted_tcp_server(|mut stream| {
        let req = read_one_line(&mut stream);
        let parsed: serde_json::Value = serde_json::from_str(&req).expect("parse req");
        assert_eq!(
            parsed["id"], 1,
            "rejected outbound oversize request must not advance next_id"
        );
        stream
            .write_all(br#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#)
            .expect("write");
        stream.write_all(b"\n").expect("write nl");
        stream.flush().expect("flush");
    });

    let mut client = GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");
    let oversize = serde_json::json!({"pad": "x".repeat(MAX_FRAME_BYTES)});
    let err = client
        .call_raw("system.health", Some(oversize))
        .expect_err("outbound oversize frame must be rejected");
    assert!(matches!(err, ClientError::Protocol(_)));
    assert!(client.is_open());
    assert_eq!(client.next_id, Some(1));

    let ok = client
        .call_raw("system.health", None)
        .expect("subsequent valid call must reuse id=1");
    assert_eq!(ok["ok"], true);
    assert_eq!(client.next_id, Some(2));
    handle.join().expect("server thread join");
}

#[test]
fn tcp_rejects_empty_and_untrimmed_call_raw_method_without_sending() {
    let (addr, handle) = spawn_scripted_tcp_server(|mut stream| {
        let req = read_one_line(&mut stream);
        let parsed: serde_json::Value = serde_json::from_str(&req).expect("parse req");
        assert_eq!(parsed["id"], 1);
        stream
            .write_all(br#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#)
            .expect("write");
        stream.write_all(b"\n").expect("write nl");
        stream.flush().expect("flush");
    });

    let mut client = GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");
    for bad in [
        "",
        " ",
        " system.health",
        "system.health ",
        "\tsystem.health",
    ] {
        let err = client
            .call_raw(bad, None)
            .expect_err("empty or untrimmed method must fail");
        assert!(matches!(err, ClientError::InvalidConfig(_)));
        assert!(client.is_open());
        assert_eq!(client.next_id, Some(1));
    }
    let ok = client.call_raw("system.health", None).expect("valid call");
    assert_eq!(ok["ok"], true);
    handle.join().expect("server thread join");
}

#[test]
fn tcp_accepts_crlf_response_frames() {
    let (addr, handle) = spawn_scripted_tcp_server(|mut stream| {
        let _ = read_one_line(&mut stream);
        stream
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"crlf\":true}}\r\n")
            .expect("write crlf");
        stream.flush().expect("flush");
    });

    let mut client = GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");
    let res = client
        .call_raw("system.health", None)
        .expect("CRLF response frame must succeed");
    assert_eq!(res["crlf"], true);
    assert!(client.is_open());
    handle.join().expect("server thread join");
}

#[test]
fn tcp_rejects_empty_and_whitespace_response_frames_and_poisons() {
    for raw in ["\n", "   \n", "   \t\r\n"] {
        let payload = raw.to_owned();
        let (addr, handle) = spawn_scripted_tcp_server(move |mut stream| {
            let _ = read_one_line(&mut stream);
            stream.write_all(payload.as_bytes()).expect("write");
            stream.flush().expect("flush");
        });
        let mut client =
            GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");
        let err = client
            .call_raw("system.health", None)
            .expect_err("empty/whitespace frame must fail");
        assert!(matches!(err, ClientError::Protocol(_)));
        assert!(!client.is_open());
        handle.join().expect("server thread join");
    }
}

#[test]
fn tcp_rejects_float_bool_array_object_response_ids_and_poisons() {
    for bad_resp in [
        r#"{"jsonrpc":"2.0","id":1.0,"result":{"ok":true}}"#,
        r#"{"jsonrpc":"2.0","id":1.5,"result":{"ok":true}}"#,
        r#"{"jsonrpc":"2.0","id":true,"result":{"ok":true}}"#,
        r#"{"jsonrpc":"2.0","id":[1],"result":{"ok":true}}"#,
        r#"{"jsonrpc":"2.0","id":{"n":1},"result":{"ok":true}}"#,
    ] {
        let payload = format!("{bad_resp}\n");
        let (addr, handle) = spawn_scripted_tcp_server(move |mut stream| {
            let _ = read_one_line(&mut stream);
            stream.write_all(payload.as_bytes()).expect("write");
            stream.flush().expect("flush");
        });
        let mut client =
            GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");
        let err = client
            .call_raw("system.health", None)
            .expect_err("invalid id type must fail");
        assert!(
            matches!(err, ClientError::Protocol(_)),
            "expected Protocol for {bad_resp}, got {err:?}"
        );
        assert!(!client.is_open());
        handle.join().expect("server thread join");
    }
}

#[test]
fn tcp_rejects_duplicate_json_keys_at_all_depths_and_poisons() {
    for dup in [
        r#"{"jsonrpc":"2.0","id":1,"id":1,"result":{"ok":true}}"#,
        r#"{"jsonrpc":"2.0","id":1,"result":{"ok":false},"result":{"ok":true}}"#,
        r#"{"jsonrpc":"2.0","id":1,"result":{"nested":{"k":1,"k":2}}}"#,
        r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32001,"code":-32002,"message":"x"}}"#,
        r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32001,"message":"a","data":{"x":1,"x":2}}}"#,
    ] {
        let payload = format!("{dup}\n");
        let (addr, handle) = spawn_scripted_tcp_server(move |mut stream| {
            let _ = read_one_line(&mut stream);
            stream.write_all(payload.as_bytes()).expect("write");
            stream.flush().expect("flush");
        });
        let mut client =
            GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");
        let err = client
            .call_raw("system.health", None)
            .expect_err("duplicate JSON keys must fail as Protocol");
        assert!(
            matches!(err, ClientError::Protocol(_)),
            "expected Protocol for {dup}, got {err:?}"
        );
        assert!(!client.is_open());
        handle.join().expect("server thread join");
    }
}

#[test]
fn tcp_rejects_wrong_jsonrpc_version_and_poisons() {
    let (addr, handle) = spawn_scripted_tcp_server(|mut stream| {
        let _ = read_one_line(&mut stream);
        stream
            .write_all(br#"{"jsonrpc":"1.0","id":1,"result":{"ok":true}}"#)
            .expect("write");
        stream.write_all(b"\n").expect("write nl");
        stream.flush().expect("flush");
    });

    let mut client = GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");
    let err = client
        .call_raw("system.health", None)
        .expect_err("wrong jsonrpc version must fail");
    assert!(matches!(err, ClientError::Protocol(_)));
    assert!(!client.is_open());
    assert!(matches!(
        client.call_raw("system.health", None),
        Err(ClientError::Closed(_))
    ));

    handle.join().expect("server thread join");
}

#[test]
fn tcp_rejects_mismatched_or_null_response_id_and_poisons() {
    for bad_resp in [
        r#"{"jsonrpc":"2.0","id":99,"result":{"ok":true}}"#,
        r#"{"jsonrpc":"2.0","id":"1","result":{"ok":true}}"#,
        r#"{"jsonrpc":"2.0","id":null,"result":{"ok":true}}"#,
    ] {
        let payload = format!("{bad_resp}\n");
        let (addr, handle) = spawn_scripted_tcp_server(move |mut stream| {
            let _ = read_one_line(&mut stream);
            stream.write_all(payload.as_bytes()).expect("write");
            stream.flush().expect("flush");
        });

        let mut client =
            GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");
        let err = client
            .call_raw("system.health", None)
            .expect_err("mismatched id must fail");
        assert!(
            matches!(err, ClientError::Protocol(_)),
            "expected Protocol for {bad_resp}, got {err:?}"
        );
        assert!(!client.is_open());
        assert!(matches!(
            client.call_raw("system.health", None),
            Err(ClientError::Closed(_))
        ));
        handle.join().expect("server thread join");
    }
}

#[test]
fn tcp_rejects_invalid_utf8_as_protocol_error_not_io_and_poisons() {
    let (addr, handle) = spawn_scripted_tcp_server(|mut stream| {
        let _ = read_one_line(&mut stream);
        stream.write_all(&[0xff, 0xfe, 0xfd, b'\n']).expect("write");
        stream.flush().expect("flush");
    });

    let mut client = GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");
    let err = client
        .call_raw("system.health", None)
        .expect_err("invalid UTF-8 must fail");
    assert!(
        matches!(err, ClientError::Protocol(_)),
        "invalid UTF-8 must map to ClientError::Protocol, got {err:?}"
    );
    assert!(!client.is_open());
    assert!(matches!(
        client.call_raw("system.health", None),
        Err(ClientError::Closed(_))
    ));
    handle.join().expect("server thread join");
}

#[test]
fn tcp_rejects_malformed_jsonrpc_error_array_and_poisons() {
    let (addr, handle) = spawn_scripted_tcp_server(|mut stream| {
        let _ = read_one_line(&mut stream);
        stream
            .write_all(br#"{"jsonrpc":"2.0","id":1,"error":[-32002,"paused",null]}"#)
            .expect("write");
        stream.write_all(b"\n").expect("write nl");
        stream.flush().expect("flush");
    });

    let mut client = GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");
    let err = client
        .call_raw("system.health", None)
        .expect_err("array-shaped JSON-RPC error must be rejected as Protocol");
    assert!(
        matches!(err, ClientError::Protocol(_)),
        "expected Protocol for array error, got {err:?}"
    );
    assert!(!client.is_open());
    assert!(matches!(
        client.call_raw("system.health", None),
        Err(ClientError::Closed(_))
    ));

    handle.join().expect("server thread join");
}

#[test]
fn tcp_redacts_rpc_error_message_and_data_in_debug_and_display() {
    let msg_canary = "RPC_MSG_CANARY_DO_NOT_LOG_919";
    let data_canary = "RPC_DATA_CANARY_DO_NOT_LOG_929";
    let payload = format!(
        r#"{{"jsonrpc":"2.0","id":1,"error":{{"code":-32001,"message":"{msg_canary}","data":{{"secret":"{data_canary}"}}}}}}"#
    );
    let (addr, handle) = spawn_scripted_tcp_server(move |mut stream| {
        let _ = read_one_line(&mut stream);
        stream.write_all(payload.as_bytes()).expect("write");
        stream.write_all(b"\n").expect("write nl");
        stream.flush().expect("flush");
    });

    let mut client = GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");
    let err = client
        .call_raw("policy.evaluate", None)
        .expect_err("expected RPC error");
    let dbg = format!("{err:?}");
    let disp = format!("{err}");
    assert!(!dbg.contains(msg_canary));
    assert!(!dbg.contains(data_canary));
    assert!(!disp.contains(msg_canary));
    assert!(!disp.contains(data_canary));
    assert!(dbg.contains("<redacted>"));
    assert!(disp.contains("-32001"));
    assert!(client.is_open());

    match err {
        ClientError::Rpc(obj) => {
            assert_eq!(obj.code, RpcErrorCode::POLICY_DENIED);
            assert_eq!(obj.message, msg_canary);
        }
        other => panic!("expected ClientError::Rpc, got {other:?}"),
    }

    handle.join().expect("server thread join");
}

#[test]
fn tcp_rejects_non_xor_result_and_error_envelopes_and_redacts_canary() {
    let canary = "SECRET_WIRE_CANARY_DO_NOT_ECHO_42";
    let cases = [
        format!(
            r#"{{"jsonrpc":"2.0","id":1,"result":{{"leak":"{canary}"}},"error":{{"code":-32603,"message":"boom"}}}}"#
        ),
        format!(r#"{{"jsonrpc":"2.0","id":1,"result":{{"leak":"{canary}"}},"error":null}}"#),
        format!(r#"{{"jsonrpc":"2.0","id":1,"extra":"{canary}"}}"#),
    ];

    for bad in cases {
        let payload = format!("{bad}\n");
        let (addr, handle) = spawn_scripted_tcp_server(move |mut stream| {
            let _ = read_one_line(&mut stream);
            stream.write_all(payload.as_bytes()).expect("write");
            stream.flush().expect("flush");
        });

        let mut client =
            GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");
        let err = client
            .call_raw("system.health", None)
            .expect_err("non-XOR response must fail");
        assert!(matches!(err, ClientError::Protocol(_)));
        assert!(!format!("{err:?}").contains(canary));
        assert!(!format!("{err}").contains(canary));
        assert!(!client.is_open());
        handle.join().expect("server thread join");
    }
}

#[test]
fn tcp_enforces_max_frame_bytes_limit_and_poisons_on_oversize() {
    let (addr, handle) = spawn_scripted_tcp_server(|mut stream| {
        let _ = read_one_line(&mut stream);
        let chunk = vec![b'a'; 8192];
        let mut written = 0;
        while written <= MAX_FRAME_BYTES + 16 {
            if stream.write_all(&chunk).is_err() {
                break;
            }
            written += chunk.len();
        }
    });

    let mut client = GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");
    let err = client
        .call_raw("system.health", None)
        .expect_err("oversize frame must fail");
    assert!(matches!(err, ClientError::Protocol(_)));
    assert!(!client.is_open());
    assert!(matches!(
        client.call_raw("system.health", None),
        Err(ClientError::Closed(_))
    ));
    handle.join().expect("server thread join");

    let prefix = r#"{"jsonrpc":"2.0","id":1,"result":""#;
    let suffix = "\"}\n";
    let over_pad_len = MAX_FRAME_BYTES + 1 - prefix.len() - suffix.len();
    let over_frame = format!("{prefix}{}{suffix}", "x".repeat(over_pad_len));
    assert_eq!(over_frame.len(), MAX_FRAME_BYTES + 1);

    let (addr_over, handle_over) = spawn_scripted_tcp_server(move |mut stream| {
        let _ = read_one_line(&mut stream);
        let _ = stream.write_all(over_frame.as_bytes());
        let _ = stream.flush();
    });

    let mut client_over =
        GuanxidRpcClient::connect_tcp(addr_over, Duration::from_secs(2)).expect("connect");
    let err_over = client_over
        .call_raw("system.health", None)
        .expect_err("MAX_FRAME_BYTES + 1 frame with newline must fail");
    assert!(matches!(err_over, ClientError::Protocol(_)));
    assert!(!client_over.is_open());
    handle_over.join().expect("server thread join");

    let pad_len = MAX_FRAME_BYTES - prefix.len() - suffix.len();
    let exact_frame = format!("{prefix}{}{suffix}", "x".repeat(pad_len));
    assert_eq!(exact_frame.len(), MAX_FRAME_BYTES);

    let (addr2, handle2) = spawn_scripted_tcp_server(move |mut stream| {
        let _ = read_one_line(&mut stream);
        stream
            .write_all(exact_frame.as_bytes())
            .expect("write exact");
        stream.flush().expect("flush");
    });

    let mut client2 =
        GuanxidRpcClient::connect_tcp(addr2, Duration::from_secs(2)).expect("connect");
    let val = client2
        .call_raw("system.health", None)
        .expect("exact MAX_FRAME_BYTES frame must succeed");
    assert_eq!(val.as_str().map(str::len), Some(pad_len));
    assert!(client2.is_open());
    handle2.join().expect("server thread join");
}

#[test]
fn tcp_distinguishes_clean_eof_from_partial_frame_eof_and_poisons() {
    let (addr, handle) = spawn_scripted_tcp_server(|mut stream| {
        let _ = read_one_line(&mut stream);
    });
    let mut client = GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");
    let err = client
        .call_raw("system.health", None)
        .expect_err("clean EOF must fail");
    assert!(matches!(err, ClientError::Disconnected(_)));
    assert!(!client.is_open());
    handle.join().expect("server thread join");

    let (addr2, handle2) = spawn_scripted_tcp_server(|mut stream| {
        let _ = read_one_line(&mut stream);
        stream
            .write_all(br#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#)
            .expect("write without newline");
        stream.flush().expect("flush");
    });
    let mut client2 =
        GuanxidRpcClient::connect_tcp(addr2, Duration::from_secs(2)).expect("connect");
    let err2 = client2
        .call_raw("system.health", None)
        .expect_err("missing newline before EOF must fail");
    assert!(matches!(err2, ClientError::Protocol(_)));
    assert!(!client2.is_open());
    handle2.join().expect("server thread join");
}

#[test]
fn tcp_preserves_connection_after_rpc_error_and_retains_buffered_bytes() {
    let (addr, handle) = spawn_scripted_tcp_server(|stream| {
        let mut reader = BufReader::new(stream.try_clone().expect("clone"));
        let mut writer = stream;

        let mut line1 = String::new();
        reader.read_line(&mut line1).expect("read req 1");
        writer
            .write_all(
                concat!(
                    r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32002,"message":"paused"}}"#,
                    "\n",
                    r#"{"jsonrpc":"2.0","id":2,"result":{"step":2}}"#,
                    "\n"
                )
                .as_bytes(),
            )
            .expect("write coalesced responses");
        writer.flush().expect("flush");

        let mut line2 = String::new();
        reader.read_line(&mut line2).expect("read req 2");
        let mut line3 = String::new();
        reader.read_line(&mut line3).expect("read req 3");
        writer
            .write_all(
                concat!(
                    r#"{"jsonrpc":"2.0","id":3,"result":{"shutting_down":true}}"#,
                    "\n"
                )
                .as_bytes(),
            )
            .expect("write shutdown ack");
        writer.flush().expect("flush");
    });

    let mut client = GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");

    let err = client
        .call_raw("task.create", None)
        .expect_err("expected RPC error");
    match err {
        ClientError::Rpc(rpc_err) => {
            assert_eq!(rpc_err.code, RpcErrorCode::GOVERNOR_PAUSED);
        }
        other => panic!("expected ClientError::Rpc, got {other:?}"),
    }
    assert!(client.is_open());

    let res2 = client
        .call_raw("system.health", None)
        .expect("connection must remain reusable and keep buffered bytes");
    assert_eq!(res2["step"], 2);
    assert!(client.is_open());

    let ack = client
        .shutdown(&ShutdownRequest {
            reason: Some("unit-test".into()),
        })
        .expect("shutdown ack");
    assert!(ack.shutting_down);
    assert!(!client.is_open());
    assert!(matches!(
        client.call_raw("system.health", None),
        Err(ClientError::Closed(_))
    ));

    handle.join().expect("server thread join");
}

#[test]
fn tcp_shutdown_with_shutting_down_false_keeps_connection_open() {
    let (addr, handle) = spawn_scripted_tcp_server(|stream| {
        let mut reader = BufReader::new(stream.try_clone().expect("clone"));
        let mut writer = stream;
        let mut line1 = String::new();
        reader.read_line(&mut line1).expect("read shutdown");
        writer
            .write_all(br#"{"jsonrpc":"2.0","id":1,"result":{"shutting_down":false}}"#)
            .expect("write ack");
        writer.write_all(b"\n").expect("write nl");
        writer.flush().expect("flush");

        let mut line2 = String::new();
        reader.read_line(&mut line2).expect("read health");
        writer
            .write_all(br#"{"jsonrpc":"2.0","id":2,"result":{"ok":true}}"#)
            .expect("write health");
        writer.write_all(b"\n").expect("write nl");
        writer.flush().expect("flush");
    });

    let mut client = GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");
    let ack = client
        .shutdown(&ShutdownRequest {
            reason: Some("declined".into()),
        })
        .expect("shutdown call");
    assert!(!ack.shutting_down);
    assert!(
        client.is_open(),
        "shutdown returning shutting_down: false must keep client open"
    );

    let ok = client.call_raw("system.health", None).expect("follow-up");
    assert_eq!(ok["ok"], true);
    handle.join().expect("server thread join");
}

#[test]
fn tcp_next_id_u64_max_sends_once_then_closes_connection() {
    let (addr, handle) = spawn_scripted_tcp_server(|mut stream| {
        let req = read_one_line(&mut stream);
        let parsed: serde_json::Value = serde_json::from_str(&req).expect("parse req");
        assert_eq!(parsed["id"], serde_json::json!(u64::MAX));
        let resp = format!(
            r#"{{"jsonrpc":"2.0","id":{},"result":{{"ok":true}}}}"#,
            u64::MAX
        );
        stream.write_all(resp.as_bytes()).expect("write resp");
        stream.write_all(b"\n").expect("write nl");
        stream.flush().expect("flush");
    });

    let mut client = GuanxidRpcClient::connect_tcp(addr, Duration::from_secs(2)).expect("connect");
    client.next_id = Some(u64::MAX);

    let res = client
        .call_raw("system.health", None)
        .expect("u64::MAX request must be sent once");
    assert_eq!(res["ok"], true);
    assert_eq!(client.next_id, None);
    assert!(
        !client.is_open(),
        "client must transition to Closed once u64::MAX has been exhausted"
    );
    assert!(matches!(
        client.call_raw("system.health", None),
        Err(ClientError::Closed(_))
    ));
    handle.join().expect("server thread join");
}
