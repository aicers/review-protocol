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
