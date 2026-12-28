//! Detection-event runners exercised through the public session fixture.
#![cfg(feature = "test-support")]
#![allow(clippy::unwrap_used)]

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use review_protocol::{
    server::DetectionEventStreamHandler,
    session::{ServerIncoming, ServerRunError, ServerStream},
    test::{TEST_ENV, detection_events},
    types::{
        CryptocurrencyMiningPoolDetail, Detail, DetectionEvent, DetectionModel, EventCategory,
        RawEventBody, RawEventKind, Target,
    },
};
use tokio::{task::JoinSet, time::timeout};

#[derive(Clone, Default)]
struct CollectingHandler {
    events: Arc<Mutex<Vec<DetectionEvent>>>,
    errors: Arc<Mutex<Vec<String>>>,
    ended: Arc<Mutex<usize>>,
    limit: Option<usize>,
}

#[async_trait::async_trait]
impl DetectionEventStreamHandler for CollectingHandler {
    async fn handle_detection_event(&mut self, event: DetectionEvent) -> std::io::Result<()> {
        let mut events = self.events.lock().unwrap();
        events.push(event);
        if self.limit.is_some_and(|limit| events.len() >= limit) {
            return Err(std::io::Error::other("reached event limit"));
        }
        Ok(())
    }

    async fn on_error(&mut self, error: &str) -> std::io::Result<()> {
        self.errors.lock().unwrap().push(error.into());
        Ok(())
    }

    async fn on_stream_end(&mut self) -> std::io::Result<()> {
        *self.ended.lock().unwrap() += 1;
        Ok(())
    }
}

async fn receive(
    incoming: &mut ServerIncoming,
    handler: CollectingHandler,
) -> Result<(), ServerRunError> {
    let ServerStream::DetectionEvents(receiver) = incoming.accept().await.unwrap() else {
        panic!("expected a detection event stream");
    };
    receiver.run(handler).await
}

async fn roundtrip(events: Vec<DetectionEvent>) {
    let env = TEST_ENV.lock().await;
    let (server, mut incoming, agent, _commands) = env.setup().await;
    let handler = CollectingHandler::default();
    let ((), result) = timeout(Duration::from_secs(10), async {
        tokio::join!(
            async {
                let mut sender = agent.open_detection_event_stream().await.unwrap();
                for event in &events {
                    sender.start(event).unwrap();
                    sender.flush().await.unwrap();
                }
                sender.finish_and_wait().await.unwrap();
            },
            receive(&mut incoming, handler.clone())
        )
    })
    .await
    .unwrap();
    result.unwrap();
    assert_eq!(*handler.events.lock().unwrap(), events);
    assert!(handler.errors.lock().unwrap().is_empty());
    assert_eq!(*handler.ended.lock().unwrap(), 1);
    env.teardown(&server);
}

#[tokio::test]
async fn single_stream_delivers_every_event_unvalidated() {
    let events = detection_events();
    assert!(events.iter().any(|event| event.validate().is_err()));
    roundtrip(events).await;
}

#[tokio::test]
async fn empty_stream_reports_clean_end() {
    roundtrip(Vec::new()).await;
}

#[tokio::test]
async fn large_event_crosses_transport_frames() {
    let mut event = detection_events().remove(1);
    event.detail = Detail::CryptocurrencyMiningPool(CryptocurrencyMiningPoolDetail {
        coins: vec!["B".repeat(1024 * 1024)],
    });
    roundtrip(vec![event]).await;
}

/// Builds a detection event whose raw event is the body of `raw_event_kind`,
/// with `fields` added to those every flow record has.
fn raw_event(raw_event_kind: RawEventKind, fields: serde_json::Value) -> DetectionEvent {
    let mut body = serde_json::json!({
        "orig_addr": "192.0.2.1", "orig_port": 40000,
        "resp_addr": "192.0.2.2", "resp_port": 50000,
        "proto": 6, "start_time": 1_773_586_804_120_000_000_i64, "duration": 7,
        "orig_pkts": 1, "resp_pkts": 2, "orig_l2_bytes": 3, "resp_l2_bytes": 4,
        "origin": { "input_port": "0000:3b:00.0", "channel_vlan": 100, "vlan": 200 },
    });
    let serde_json::Value::Object(fields) = fields else {
        panic!("the fields are an object");
    };
    body.as_object_mut().unwrap().extend(fields);
    raw_event_of(raw_event_kind, &body)
}

/// Builds a detection event whose raw event is `body`, the JSON of the body of
/// `raw_event_kind`.
fn raw_event_of(raw_event_kind: RawEventKind, body: &serde_json::Value) -> DetectionEvent {
    // The JSON tag of these bodies is the name of their kind.
    let tag = format!("{raw_event_kind:?}");
    let body: RawEventBody = serde_json::from_value(serde_json::json!({ tag: body })).unwrap();
    let time = "2026-03-15T15:00:04.12Z".parse().unwrap();
    DetectionEvent {
        time,
        sensor: Some("sensor-1".to_string()),
        detection_model: DetectionModel::NonBrowser,
        raw_event_kind,
        category: Some(EventCategory::CommandAndControl),
        target: Target::RawEvent { time, body },
        score: 0.75,
        detail: Detail::NonBrowser,
        origin: None,
        site: None,
    }
}

#[tokio::test]
async fn part_numbers_and_omitted_counts_cross_the_event_stream() {
    let mut events = Vec::new();
    // The unknown values, then filled ones.
    for (part, first, second) in [
        (1_u32, 0_u64, 0_u64),
        (2, 3, 70_000),
        (u32::MAX, u64::MAX, 1),
    ] {
        events.extend([
            raw_event(
                RawEventKind::Ftp,
                serde_json::json!({
                    "user": "", "password": "", "commands": [], "part": part,
                }),
            ),
            raw_event(
                RawEventKind::Nfs,
                serde_json::json!({ "read_files": ["r"], "write_files": [], "part": part }),
            ),
            raw_event(
                RawEventKind::DceRpc,
                serde_json::json!({
                    "context": [], "request": ["0:0"],
                    "omitted_contexts": first, "omitted_requests": second,
                    "pipe": "", "session_id": 0, "fid": vec![0_u8; 16], "server_guid": vec![0_u8; 16],
                }),
            ),
            raw_event(
                RawEventKind::Ldap,
                serde_json::json!({
                    "message_id": 1, "version": 3, "opcode": ["bind"], "result": ["success"],
                    "diagnostic_message": [""], "object": [""], "argument": [""], "times": [5],
                    "omitted_operations": first,
                }),
            ),
            raw_event(
                RawEventKind::Mqtt,
                serde_json::json!({
                    "protocol": "MQTT", "version": 5, "client_id": "c", "connack_reason": 0,
                    "subscribe": ["/topic"], "suback_reason": [0],
                    "omitted_subscriptions": first,
                }),
            ),
            raw_event(
                RawEventKind::Http,
                serde_json::json!({
                    "method": "GET", "host": "example.com", "uri": "/", "referer": "",
                    "version": "1.1", "user_agent": "", "request_len": 0, "response_len": 0,
                    "status_code": 200, "status_msg": "OK", "username": "", "password": "",
                    "cookie": "", "content_encoding": "", "content_type": "",
                    "cache_control": "", "filenames": ["a"], "mime_types": ["text/plain"],
                    "body": [], "state": "", "request_header_names": [], "accept": "",
                    "connection": "", "accept_encoding": "", "accept_language": "",
                    "pragma": "", "file_sha256": [""], "omitted_files": first,
                }),
            ),
        ]);
    }
    for event in &events {
        assert_eq!(event.validate(), Ok(()));
    }
    roundtrip(events).await;
}

/// Every macOS body reaches the server as sent, with its fields filled and
/// with only the required ones.
#[tokio::test]
async fn macos_raw_events_cross_the_event_stream() {
    const ENDPOINT_ID: &str = "3c9e5b2a-7d41-4f86-b0a3-e5d2c8f17a64";
    const FLOW_ID: &str = "7b1f0c52-0a6e-4d0b-9a55-1f1c0f6f2e01";

    let endpoint = serde_json::json!({
        "endpoint_id": ENDPOINT_ID, "stream": FLOW_ID, "seq": 1,
        "event_time": 1_773_586_804_120_000_000_i64,
        "collected_at": 1_773_586_804_120_000_001_i64,
        "clock_offset": null, "hostname": "mac-1", "ips": ["192.0.2.60"],
        "default_route_ip": null, "net_state_source": "Observed", "os_family": "Macos",
        "os_version": "26.2", "collection_mode": "Extended", "process_key": [0, 171],
        "schema": 1,
    });
    let process = serde_json::json!({
        "process_id": 7, "image": "/bin/example", "signing_id": "com.example",
        "team_id": "TEAM", "platform_binary": false, "user_id": 501, "user": "user",
    });
    // The required fields of each body, then its optional ones other than the
    // process fields.
    let bodies = [
        (
            RawEventKind::MacosProcessExec,
            serde_json::json!({ "action": "exec", "args": [] }),
            serde_json::json!({
                "command_line": "example -v", "args": ["example", "-v"], "args_truncated": false,
                "current_directory": "/", "script_path": "/a.sh", "tty": "ttys001",
                "cdhash": "c1", "sha256": "5a", "quarantined": true,
                "previous_process_key": [1], "parent_process_key": [2], "parent_process_id": 1,
                "parent_image": "/sbin/launchd", "parent_command_line": "launchd",
                "responsible_process_key": [3], "responsible_image": "/bin/zsh",
            }),
        ),
        (
            RawEventKind::MacosProcessExit,
            serde_json::json!({ "action": "exit" }),
            serde_json::json!({ "exit_code": -1, "signal": 9 }),
        ),
        (
            RawEventKind::MacosFile,
            serde_json::json!({ "action": "rename" }),
            serde_json::json!({ "target_filename": "/b", "previous_filename": "/a" }),
        ),
        (
            RawEventKind::MacosNetwork,
            serde_json::json!({ "action": "disconnect", "flow_id": FLOW_ID }),
            serde_json::json!({
                "via_process_id": 8, "via_image": "/usr/libexec/networkd", "protocol": 17,
                "initiated": true, "local_ip": "192.0.2.60", "local_port": 50000,
                "remote_ip": "2001:db8::1", "remote_port": 53, "remote_hostname": "r.example",
                "dns_query": "www.example", "dns_count": 3,
                "ended_at": 1_773_586_804_120_000_002_i64, "bytes_in": u64::MAX, "bytes_out": 5,
            }),
        ),
        (
            RawEventKind::MacosEvent,
            serde_json::json!({ "senta_kind": 1205, "event": "login", "fields": [] }),
            serde_json::json!({
                "submitter_image": "/usr/libexec/logind",
                "fields": [
                    { "name": "a", "value": { "Text": "1" } },
                    { "name": "b", "value": { "Text": "2" } },
                    { "name": "a", "value": { "Text": "3" } },
                ],
            }),
        ),
    ];
    let mut events = Vec::new();
    for (raw_event_kind, required, optional) in bodies {
        for filled in [true, false] {
            let mut body = required.clone();
            let fields = body.as_object_mut().unwrap();
            fields.insert("endpoint".to_string(), endpoint.clone());
            if filled {
                fields.extend(process.as_object().unwrap().clone());
                fields.extend(optional.as_object().unwrap().clone());
            }
            let mut event = raw_event_of(raw_event_kind, &body);
            event.sensor = Some(ENDPOINT_ID.to_string());
            assert_eq!(event.validate(), Ok(()));
            events.push(event);
        }
    }
    assert_eq!(events.len(), 10);
    roundtrip(events).await;
}

#[tokio::test]
async fn handler_failure_stops_without_error_or_end_callbacks() {
    let env = TEST_ENV.lock().await;
    let (server, mut incoming, agent, _commands) = env.setup().await;
    let handler = CollectingHandler {
        limit: Some(2),
        ..CollectingHandler::default()
    };
    let ((), result) = timeout(Duration::from_secs(10), async {
        tokio::join!(
            async {
                let mut sender = agent.open_detection_event_stream().await.unwrap();
                for event in detection_events().iter().take(3) {
                    sender.start(event).unwrap();
                    if sender.flush().await.is_err() {
                        return;
                    }
                }
                // A callback failure may stop the peer before transport receipt.
                let _ = sender.finish_and_wait().await;
            },
            receive(&mut incoming, handler.clone())
        )
    })
    .await
    .unwrap();
    assert!(matches!(
        result,
        Err(ServerRunError::DetectionEventHandler(_))
    ));
    assert_eq!(handler.events.lock().unwrap().len(), 2);
    assert!(handler.errors.lock().unwrap().is_empty());
    assert_eq!(*handler.ended.lock().unwrap(), 0);
    env.teardown(&server);
}

#[tokio::test]
async fn concurrent_streams_complete_without_timing_delays() {
    const STREAMS: usize = 5;
    let env = TEST_ENV.lock().await;
    let (server, mut incoming, agent, _commands) = env.setup().await;
    let handler = CollectingHandler::default();
    let events = detection_events();
    timeout(Duration::from_secs(10), async {
        let mut senders = JoinSet::new();
        for i in 0..STREAMS {
            let agent = agent.clone();
            let event = events.get(i % events.len()).unwrap().clone();
            senders.spawn(async move {
                let mut sender = agent.open_detection_event_stream().await.unwrap();
                sender.start(&event).unwrap();
                sender.flush().await.unwrap();
                sender.finish_and_wait().await.unwrap();
            });
        }
        let mut receivers = JoinSet::new();
        for _ in 0..STREAMS {
            let ServerStream::DetectionEvents(receiver) = incoming.accept().await.unwrap() else {
                panic!("expected event stream");
            };
            let handler = handler.clone();
            receivers.spawn(async move {
                receiver.run(handler).await.unwrap();
            });
        }
        while let Some(result) = senders.join_next().await {
            result.unwrap();
        }
        while let Some(result) = receivers.join_next().await {
            result.unwrap();
        }
    })
    .await
    .unwrap();
    let received = handler.events.lock().unwrap();
    assert_eq!(received.len(), STREAMS);
    for i in 0..STREAMS {
        assert!(received.contains(events.get(i % events.len()).unwrap()));
    }
    assert_eq!(*handler.ended.lock().unwrap(), STREAMS);
    assert!(handler.errors.lock().unwrap().is_empty());
    env.teardown(&server);
}
