//! Boundary tests with an independent executor. No fixture state from the mock.
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use guanxi_contract::governor::ResumeAck;
use guanxi_contract::ports::PortError;
use guanxi_contract::rpc::{RpcErrorCode, ShutdownRequest, MAX_FRAME_BYTES};
use guanxid::rpc::{dispatch_frame_encoded, Command, EncodedReply, Reply, RpcExecutor};
use guanxid::transport::{run_server, serve_connection, PreparedListener, Server, TransportLimits};
use serde_json::{json, Value};
use tokio::io::{duplex, split, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{watch, Notify};
use tokio::time::timeout;

#[derive(Default)]
struct Probe {
    calls: AtomicUsize,
    stops: AtomicUsize,
    notifications: AtomicUsize,
    executed: Notify,
    limits_read: AtomicUsize,
    first_limit: Option<usize>,
    allow_stop: bool,
    pause: Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::SyncSender<()>)>,
}

impl RpcExecutor for Probe {
    fn execute(&self, command: Command, reply: Reply) -> EncodedReply {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if reply.is_notification() {
            self.notifications.fetch_add(1, Ordering::SeqCst);
        }
        self.executed.notify_one();
        match command {
            Command::GovernorResume => reply.result(Ok(ResumeAck {
                paused: false,
                resumed_at_ms: 17,
            })),
            Command::SystemVersion => reply.result::<()>(Err(private_error())),
            Command::CapabilityList => {
                let (started, signal) = self.pause.as_ref().unwrap();
                started.send(()).unwrap();
                signal.send(()).unwrap();
                reply.result(Ok(Vec::<u8>::new()))
            }
            Command::SystemHealth => reply.result(Ok("x".repeat(MAX_FRAME_BYTES))),
            _ => panic!("unexpected action"),
        }
    }

    fn authorize_shutdown(
        &self,
        _: &ShutdownRequest,
        is_notification: bool,
    ) -> Result<(), PortError> {
        assert_eq!(
            self.stops.fetch_add(1, Ordering::SeqCst),
            usize::from(is_notification)
        );
        if self.allow_stop {
            Ok(())
        } else {
            Err(private_error())
        }
    }
}

fn private_error() -> PortError {
    PortError::with_data(
        RpcErrorCode::POLICY_DENIED,
        "private marker",
        json!({"raw":"private marker"}),
    )
}

impl Server for Probe {
    fn transport_limits(&self) -> TransportLimits {
        TransportLimits {
            max_connections: match self.first_limit {
                Some(first) if self.limits_read.fetch_add(1, Ordering::SeqCst) == 0 => first,
                Some(_) => 0,
                None => 2,
            },
            idle_connection_timeout: Duration::from_secs(10),
            mid_frame_timeout: Duration::from_secs(5),
        }
    }

    fn is_mock(&self) -> bool {
        false
    }
}

#[test]
fn rejects_bad_input_before_execution_and_checks_shutdown() {
    let probe = Probe::default();
    let send = |line: &str| {
        let out = dispatch_frame_encoded(&probe, line.as_bytes());
        assert!(!out.shutdown_requested);
        out.frame.map(|bytes| {
            assert!(bytes.len() <= MAX_FRAME_BYTES);
            serde_json::from_slice::<Value>(&bytes).unwrap()
        })
    };
    for (input, code) in [
        (
            r#"{"jsonrpc":"2.0","id":1,"id":2,"method":"governor.resume"}"#,
            -32700,
        ),
        (
            r#"[{"jsonrpc":"2.0","method":"system.shutdown"},{"jsonrpc":"2.0","id":1,"method":"governor.resume"}]"#,
            -32600,
        ),
        (
            r#"{"jsonrpc":"2.0","id":2,"method":"governor.pause_all","params":{}}"#,
            -32602,
        ),
    ] {
        assert_eq!(send(input).unwrap()["error"]["code"], code);
    }
    assert!(send(r#"{"jsonrpc":"2.0","method":"governor.pause_all","params":[]}"#).is_none());
    assert!(send(r#"{"jsonrpc":"2.0","method":"system.health"}"#).is_none());
    assert_eq!(probe.calls.load(Ordering::SeqCst), 0);
    assert_eq!(probe.stops.load(Ordering::SeqCst), 0);
    assert_eq!(
        send(r#"{"jsonrpc":"2.0","method":"system.shutdown","id":3}"#).unwrap()["error"]["code"],
        -32001
    );
    assert!(send(r#"{"jsonrpc":"2.0","method":"system.shutdown"}"#).is_none());
    assert_eq!(probe.stops.load(Ordering::SeqCst), 2);

    let ack = send(r#"{"jsonrpc":"2.0","id":null,"method":"governor.resume"}"#);
    assert_eq!(
        ack,
        Some(json!({"jsonrpc":"2.0","id":null,"result":{"paused":false,"resumed_at_ms":17}}))
    );
    assert_eq!(probe.calls.load(Ordering::SeqCst), 1);
    assert_eq!(probe.notifications.load(Ordering::SeqCst), 0);
    assert!(send(r#"{"jsonrpc":"2.0","method":"governor.resume"}"#).is_none());
    assert_eq!(probe.notifications.load(Ordering::SeqCst), 1);
    assert_eq!(probe.calls.load(Ordering::SeqCst), 2);
    let oversize = send(r#"{"jsonrpc":"2.0","id":4,"method":"system.health"}"#).unwrap();
    assert_eq!(oversize["id"], 4);
    assert_eq!(oversize["error"]["code"], -32007);
}

const REQUEST: &[u8] = b"{\"jsonrpc\":\"2.0\",\"id\":42,\"method\":\"governor.resume\"}\n";

#[tokio::test]
async fn stalled_reply_does_not_block_another_client_or_shutdown() {
    timeout(Duration::from_secs(3), async {
        let probe = Arc::new(Probe::default());
        let connect = |capacity| {
            let (client, server) = duplex(capacity);
            let (read, write) = split(server);
            let (tx, rx) = watch::channel(false);
            let handle = tokio::spawn(serve_connection(read, write, probe.clone(), tx.clone(), rx));
            (client, tx, handle)
        };

        // One byte of buffer forces backpressure after the first response byte.
        let (mut blocked, shutdown, first) = connect(1);
        blocked.write_all(REQUEST).await.unwrap();
        probe.executed.notified().await;
        assert!(!first.is_finished());

        let (mut other, _control, second) = connect(1024);
        other.write_all(REQUEST).await.unwrap();
        let mut response = String::new();
        BufReader::new(&mut other)
            .read_line(&mut response)
            .await
            .unwrap();
        let frame: Value = serde_json::from_str(&response).unwrap();
        assert_eq!(
            frame,
            json!({"jsonrpc":"2.0","id":42,"result":{"paused":false,"resumed_at_ms":17}})
        );
        drop(other);
        second.await.unwrap();
        shutdown.send(true).unwrap();
        first.await.unwrap();
        assert_eq!(probe.calls.load(Ordering::SeqCst), 2);
    })
    .await
    .expect("a blocked peer stalled the server");
}

#[test]
fn executor_diagnostics_do_not_cross_ipc() {
    let probe = Probe::default();
    for method in ["system.shutdown", "system.version"] {
        let request = json!({"jsonrpc":"2.0","id":43,"method":method});
        let response = dispatch_frame_encoded(&probe, request.to_string().as_bytes());
        assert!(!response.shutdown_requested);
        let wire = String::from_utf8(response.frame.unwrap()).unwrap();
        assert!(!wire.contains("private marker"));
        let err = &serde_json::from_str::<Value>(&wire).unwrap()["error"];
        assert_eq!(err["code"], -32001);
        assert!(err["data"].is_null());
    }
}

#[tokio::test]
async fn semaphore_limits_fail_before_readiness() {
    for limit in [0, tokio::sync::Semaphore::MAX_PERMITS + 1, usize::MAX] {
        let probe = Arc::new(Probe {
            first_limit: Some(limit),
            ..Default::default()
        });
        let err = run_server(PreparedListener::Stdio, probe, None)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }
}

#[tokio::test]
async fn tcp_uses_one_snapshot_even_if_settings_change() {
    timeout(Duration::from_secs(5), async {
        let probe = Arc::new(Probe {
            first_limit: Some(1),
            allow_stop: true,
            ..Default::default()
        });
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(run_server(
            PreparedListener::Tcp {
                listener,
                endpoint: address.to_string(),
            },
            probe.clone(),
            None,
        ));
        let mut client = BufReader::new(tokio::net::TcpStream::connect(address).await.unwrap());
        client.write_all(REQUEST).await.unwrap();
        let mut line = String::new();
        client.read_line(&mut line).await.unwrap();
        assert_eq!(serde_json::from_str::<Value>(&line).unwrap()["id"], 42);
        drop(client);
        let mut next = tokio::net::TcpStream::connect(address).await.unwrap();
        next.write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"system.shutdown\",\"id\":2}\n")
            .await
            .unwrap();
        server.await.unwrap().unwrap();
        assert_eq!(probe.limits_read.load(Ordering::SeqCst), 1);
        assert_eq!(probe.stops.load(Ordering::SeqCst), 1);
    })
    .await
    .expect("server failed to accept a second client");
}

#[test]
fn paused_handler_does_not_serialize_other_dispatches() {
    let (notify, started) = std::sync::mpsc::channel();
    let (signal, resume) = std::sync::mpsc::sync_channel(0);
    let probe = Arc::new(Probe {
        pause: Some((notify, signal)),
        ..Default::default()
    });
    let worker = probe.clone();
    let first = std::thread::spawn(move || {
        dispatch_frame_encoded(
            &*worker,
            br#"{"jsonrpc":"2.0","id":9,"method":"capability.list"}"#,
        )
    });
    started.recv_timeout(Duration::from_secs(3)).unwrap();
    let worker = probe.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    let second = std::thread::spawn(move || {
        let out = dispatch_frame_encoded(&*worker, REQUEST);
        tx.send(out.frame.is_some()).unwrap();
    });
    assert!(rx.recv_timeout(Duration::from_secs(3)).unwrap());
    resume.recv_timeout(Duration::from_secs(3)).unwrap();
    assert!(first.join().unwrap().frame.is_some());
    second.join().unwrap();
}

#[tokio::test]
async fn consecutive_requests_with_same_id_execute_both_commands() {
    // Direct dispatcher path (#83): reusing JSON-RPC `id` must never suppress a command.
    let probe = Probe::default();
    for _ in 0..2 {
        let out = dispatch_frame_encoded(&probe, REQUEST);
        assert!(!out.shutdown_requested);
        let frame: Value = serde_json::from_slice(&out.frame.unwrap()).unwrap();
        assert_eq!(
            frame,
            json!({"jsonrpc":"2.0","id":42,"result":{"paused":false,"resumed_at_ms":17}})
        );
    }
    assert_eq!(probe.calls.load(Ordering::SeqCst), 2);

    // Same connection stream path (#83): two consecutive frames with identical `id` both run.
    timeout(Duration::from_secs(3), async {
        let conn_probe = Arc::new(Probe::default());
        let (mut client, server) = duplex(1024);
        let (read, write) = split(server);
        let (tx, rx) = watch::channel(false);
        let task = tokio::spawn(serve_connection(read, write, conn_probe.clone(), tx, rx));

        let mut reader = BufReader::new(&mut client);
        for _ in 0..2 {
            reader.get_mut().write_all(REQUEST).await.unwrap();
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let frame: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(
                frame,
                json!({"jsonrpc":"2.0","id":42,"result":{"paused":false,"resumed_at_ms":17}})
            );
        }
        drop(client);
        task.await.unwrap();
        assert_eq!(conn_probe.calls.load(Ordering::SeqCst), 2);
    })
    .await
    .expect("two consecutive requests with identical id failed to complete");
}
