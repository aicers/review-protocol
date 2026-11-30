//! Deterministic lifecycle races for the shared drain control.
use std::{
    collections::VecDeque,
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
};

use tokio::io::{AsyncRead, ReadBuf};

use super::*;

#[tokio::test]
async fn both_roles_refuse_new_outgoing_exchanges_after_drain() {
    let (server, incoming, agent, agent_incoming) =
        sessions(SessionOptions::legacy_compatible()).await;
    let server_control = incoming.control();
    let agent_control = agent_incoming.control();

    assert_eq!(server.lifecycle().active_work(), 0);
    assert_eq!(agent.lifecycle().active_work(), 0);

    server_control.drain();
    server_control.drain();
    assert!(server.lifecycle().is_draining());
    let error = server.send_run_detector_once(1).await.unwrap_err();
    assert!(matches!(error, SessionError::Draining), "{error:?}");
    assert_eq!(error.certainty(), Some(OutcomeCertainty::NotSent));

    agent_control.drain();
    agent_control.drain();
    assert!(agent.lifecycle().is_draining());
    let error = agent.get_config().await.unwrap_err();
    assert!(matches!(error, SessionError::Draining), "{error:?}");
    assert_eq!(error.certainty(), Some(OutcomeCertainty::NotSent));

    server_control.close(b"done");
    agent_control.close(b"done");
}

#[tokio::test]
async fn cloned_controls_share_active_work_and_idle_wait() {
    let (_server, incoming, _agent, _agent_incoming) =
        sessions(SessionOptions::legacy_compatible()).await;
    let control = incoming.control();
    let clone = control.lifecycle();

    let activity = clone.try_admit().unwrap();
    assert_eq!(control.lifecycle().active_work(), 1);
    assert_eq!(clone.active_work(), 1);

    let mut idle = tokio_test::task::spawn(async {
        control.wait_idle().await;
    });
    assert!(idle.poll().is_pending());
    control.drain();
    assert!(idle.poll().is_pending());
    drop(activity);
    idle.await;
    assert_eq!(clone.active_work(), 0);
    control.close(b"done");
}

#[tokio::test]
async fn drain_wakes_blocked_accepts_on_both_roles() {
    let (_server, mut incoming, _agent, mut agent_incoming) =
        sessions(SessionOptions::legacy_compatible()).await;
    let server_control = incoming.control();
    let agent_control = agent_incoming.control();

    let mut server_accept = tokio_test::task::spawn(incoming.accept_next());
    let mut agent_accept = tokio_test::task::spawn(agent_incoming.accept_next());
    assert!(server_accept.poll().is_pending());
    assert!(agent_accept.poll().is_pending());

    server_control.drain();
    assert!(server_accept.await.unwrap().is_none());
    assert!(incoming.accept_next().await.unwrap().is_none());
    assert!(matches!(
        incoming.accept().await,
        Err(SessionError::Transport { .. })
    ));

    agent_control.drain();
    assert!(agent_accept.await.unwrap().is_none());
    assert!(agent_incoming.accept_next().await.unwrap().is_none());
    // Both roles classify a drained accept the same way; `Draining` is only
    // an outgoing refusal.
    assert!(matches!(
        agent_incoming.accept().await,
        Err(SessionError::Transport {
            certainty: OutcomeCertainty::NotSent,
            ..
        })
    ));

    server_control.close(b"done");
    agent_control.close(b"done");
}

#[tokio::test]
async fn agent_accept_reports_clean_exhaustion_for_peer_close_zero() {
    let (manager, (_agent, mut agent_incoming)) =
        raw_manager(SessionOptions::legacy_compatible(), "0.49.0", &claims()).await;
    let mut accept = tokio_test::task::spawn(agent_incoming.accept_next());
    assert!(accept.poll().is_pending());
    manager.close(oinq::ApplicationCode::new(0).unwrap(), b"done");
    assert!(accept.await.unwrap().is_none());
}

#[tokio::test]
async fn agent_accept_preserves_nonzero_peer_close_code() {
    let (manager, (_agent, mut agent_incoming)) =
        raw_manager(SessionOptions::legacy_compatible(), "0.49.0", &claims()).await;
    let mut accept = tokio_test::task::spawn(agent_incoming.accept_next());
    assert!(accept.poll().is_pending());
    manager.close(oinq::ApplicationCode::new(7).unwrap(), b"refused");
    let Err(error) = accept.await else {
        panic!("a non-zero peer close must be an error");
    };
    assert!(
        matches!(
            error,
            SessionError::Transport {
                certainty: OutcomeCertainty::NotSent,
                source: TransportFailure::Closed {
                    reason: CloseReason::Application { code, .. },
                    ..
                },
            } if code.get() == 7
        ),
        "a non-zero peer close code must be preserved: {error:?}"
    );
}

#[tokio::test]
async fn agent_accept_returns_none_after_local_close() {
    let (_manager, (_agent, mut agent_incoming)) =
        raw_manager(SessionOptions::legacy_compatible(), "0.49.0", &claims()).await;
    let control = agent_incoming.control();
    let mut accept = tokio_test::task::spawn(agent_incoming.accept_next());
    assert!(accept.poll().is_pending());
    control.close(b"done");
    assert!(accept.await.unwrap().is_none());
    assert!(control.lifecycle().is_closed());
    assert!(matches!(
        agent_incoming.accept().await,
        Err(SessionError::Transport {
            source: TransportFailure::Closed {
                reason: CloseReason::Local,
                ..
            },
            ..
        })
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn close_and_abort_refuse_racing_outgoing_calls_and_leave_idle_settled() {
    for abort in [false, true] {
        let (server, node) = raw_agent_setup(
            SessionOptions::legacy_compatible(),
            "0.49.0",
            TransportOptions::default(),
        )
        .await;
        let (server, incoming) = server.unwrap();
        let control = incoming.control();
        // The peer counts every request byte that reaches it until the
        // connection closes, so an outcome reported as never sent can be
        // checked against the wire.
        let peer = tokio::spawn(async move {
            let mut received = 0_usize;
            while let Ok((_send, mut recv)) = node.accept_bi().await {
                let mut buffer = [0_u8; 64];
                while let Ok(read) = recv.read(&mut buffer).await {
                    if read == 0 {
                        break;
                    }
                    received += read;
                }
            }
            received
        });
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let racer = {
            let server = server.clone();
            let barrier = barrier.clone();
            tokio::spawn(async move {
                barrier.wait().await;
                server.node_power(NodePowerRequest::GracefulReboot).await
            })
        };
        let closer = {
            let control = control.clone();
            let barrier = barrier.clone();
            tokio::spawn(async move {
                barrier.wait().await;
                if abort {
                    control.abort(b"done");
                } else {
                    control.close(b"done");
                }
            })
        };
        closer.await.unwrap();
        // The racing call may have won before the close or lost it; either way
        // it must release its activity guard and leave no half-admitted work.
        let race_outcome = racer.await.unwrap();
        let received = tokio::time::timeout(Duration::from_secs(5), peer)
            .await
            .unwrap()
            .unwrap();
        // A call that close or abort refused reports `NotSent`, and then no
        // request byte may have reached the peer.
        if let Err(error) = &race_outcome
            && error.certainty() == Some(OutcomeCertainty::NotSent)
        {
            assert_eq!(received, 0, "a refused call wrote request bytes: {error:?}");
        }
        assert_eq!(server.lifecycle().active_work(), 0);
        tokio::time::timeout(Duration::from_secs(5), server.wait_idle())
            .await
            .unwrap();
        // No admission can pass once close or abort is visible, so a later
        // outgoing call is refused without opening a stream.
        assert!(matches!(
            server.lifecycle().try_admit(),
            Err(SessionError::Draining)
        ));
        assert_eq!(server.lifecycle().active_work(), 0);
        let error = server
            .node_power(NodePowerRequest::GracefulReboot)
            .await
            .unwrap_err();
        assert!(
            matches!(
                error,
                SessionError::Transport {
                    certainty: OutcomeCertainty::NotSent,
                    ..
                }
            ),
            "{error:?}"
        );
        assert_eq!(server.lifecycle().active_work(), 0);
    }
}

#[tokio::test]
async fn drain_finishes_current_invocation_and_skips_buffered_next() {
    use oinq::frame::FramedReader;

    let (mut incoming, _agent_incoming, _manager, node) =
        raw_sessions(SessionOptions::legacy_compatible()).await;
    let control = incoming.control();
    let limit = FrameLimit::new(1024).unwrap();
    let (mut send, recv) = node.open_bi().await.unwrap();
    // Two complete GetConfig requests, buffered before the runner starts.
    // Length 4, little-endian code 36, and the bincode unit body.
    for _ in 0..2 {
        send.write_all(&[0, 0, 0, 4, 36, 0, 0, 0]).await.unwrap();
    }
    send.flush().await.unwrap();

    let stream = request_stream(&mut incoming).await;
    let calls = Arc::new(AtomicUsize::new(0));
    let runner_calls = calls.clone();
    let runner_control = control.clone();
    let runner = tokio::spawn(async move {
        let mut stream = stream;
        loop {
            match stream.next().await {
                Ok(Some(ServerRequest::GetConfig { reply, .. })) => {
                    runner_calls.fetch_add(1, Ordering::SeqCst);
                    reply.respond(Ok("configuration".into())).await.unwrap();
                    // Drain during the current invocation after its response;
                    // the next buffered request must not execute.
                    runner_control.drain();
                }
                Ok(Some(_)) => panic!("unexpected request"),
                Ok(None) => break,
                Err(error) => panic!("request stream failed: {error}"),
            }
        }
    });
    tokio::time::timeout(Duration::from_secs(5), runner)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let mut reader = FramedReader::new(recv, limit);
    let response = reader
        .read()
        .await
        .unwrap()
        .unwrap()
        .decode::<Result<String, String>>()
        .unwrap();
    assert_eq!(response, Ok("configuration".into()));
    assert!(reader.read().await.unwrap().is_none());

    drop(send);
    control.close(b"done");
}

#[tokio::test]
async fn idle_request_runner_wakes_on_drain_and_finishes_cleanly() {
    let (mut incoming, _agent_incoming, _manager, node) =
        raw_sessions(SessionOptions::legacy_compatible()).await;
    let (mut send, _recv) = node.open_bi().await.unwrap();
    // One complete GetConfig request makes the incoming stream observable and
    // exercises the current invocation; the runner then waits idle.
    send.write_all(&[0, 0, 0, 4, 36, 0, 0, 0]).await.unwrap();
    send.flush().await.unwrap();
    let mut stream = request_stream(&mut incoming).await;
    let control = incoming.control();

    match stream.next().await.unwrap().unwrap() {
        ServerRequest::GetConfig { reply, .. } => {
            reply.respond(Ok("configuration".into())).await.unwrap();
        }
        _ => panic!("unexpected request"),
    }

    let mut next = tokio_test::task::spawn(stream.next());
    assert!(next.poll().is_pending());
    control.drain();
    assert!(next.await.unwrap().is_none());
    drop(stream);
    assert_eq!(control.lifecycle().active_work(), 0);
    control.close(b"done");
}

#[tokio::test]
async fn event_preparation_after_drain_is_refused() {
    let (_server, _incoming, agent, _agent_incoming) =
        sessions(SessionOptions::legacy_compatible()).await;
    let mut sender = agent.open_detection_event_stream().await.unwrap();
    let event = detection_event(1.0);
    sender.start(&event).unwrap();
    sender.flush().await.unwrap();
    agent.drain();
    let error = sender.start(&event).unwrap_err();
    assert!(matches!(error, SessionError::Draining), "{error:?}");
    assert_eq!(error.certainty(), Some(OutcomeCertainty::NotSent));
    sender.finish().await.unwrap();
}

#[tokio::test]
async fn admitted_server_outgoing_exchange_completes_after_drain() {
    use oinq::frame::{FramedReader, FramedWriter};

    let (server, node) = raw_agent(SessionOptions::legacy_compatible(), "0.49.0").await;
    let drainer = server.clone();
    let limit = FrameLimit::new(1024).unwrap();
    let (result, ()) = tokio::join!(async { server.send_run_detector_once(7).await }, async {
        let (send, recv) = node.accept_bi().await.unwrap();
        let mut reader = FramedReader::new(recv, limit);
        reader.read().await.unwrap().unwrap();
        drainer.drain();
        let mut writer = FramedWriter::new(send, limit);
        writer.start(Ok::<(), String>(())).unwrap();
        writer.flush().await.unwrap();
        writer.into_inner().finish().unwrap();
    });
    assert!(result.is_ok(), "{result:?}");
    assert!(server.lifecycle().is_draining());
    assert_eq!(server.lifecycle().active_work(), 0);
    drainer.close(ApplicationCode::default(), b"done");
}

#[tokio::test]
async fn admitted_agent_outgoing_exchange_completes_after_drain() {
    use oinq::frame::{FramedReader, FramedWriter};

    let (agent, manager) = agent_with_raw_manager(SessionOptions::legacy_compatible()).await;
    let drainer = agent.clone();
    let limit = FrameLimit::new(1024).unwrap();
    let (result, ()) = tokio::join!(async { agent.get_config().await }, async {
        let (send, recv) = manager.accept_bi().await.unwrap();
        let mut reader = FramedReader::new(recv, limit);
        reader.read().await.unwrap().unwrap();
        drainer.drain();
        let mut writer = FramedWriter::new(send, limit);
        writer
            .start(Ok::<String, String>("configuration".into()))
            .unwrap();
        writer.flush().await.unwrap();
        writer.into_inner().finish().unwrap();
    });
    assert_eq!(result.unwrap(), "configuration");
    assert!(agent.lifecycle().is_draining());
    assert_eq!(agent.lifecycle().active_work(), 0);
    drainer.close(ApplicationCode::default(), b"done");
}

/// A source that yields exactly one queued part per read, pinning chunk frames.
struct SplitSource(VecDeque<Vec<u8>>);

impl SplitSource {
    fn new(parts: impl IntoIterator<Item = Vec<u8>>) -> Self {
        Self(parts.into_iter().collect())
    }
}

impl AsyncRead for SplitSource {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(part) = self.0.pop_front() {
            let length = part.len().min(buffer.remaining());
            buffer.put_slice(&part[..length]);
            if length < part.len() {
                self.0.push_front(part[length..].to_vec());
            }
        }
        Poll::Ready(Ok(()))
    }
}

/// A package source that fails before yielding any bytes.
struct FailingSource;

impl AsyncRead for FailingSource {
    fn poll_read(
        self: Pin<&mut Self>,
        _context: &mut Context<'_>,
        _buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::Error::other("package source failed")))
    }
}

async fn read_wire_frame(recv: &mut oinq::RecvStream) -> Vec<u8> {
    let mut header = [0_u8; 4];
    recv.read_exact(&mut header).await.unwrap();
    let length = usize::try_from(u32::from_be_bytes(header)).unwrap();
    let mut body = vec![0; length];
    recv.read_exact(&mut body).await.unwrap();
    let mut frame = header.to_vec();
    frame.extend_from_slice(&body);
    frame
}

#[tokio::test]
async fn package_proceed_sequence_matches_pinned_fixtures() {
    use review_protocol::{server::node::InstallOutcome, types::node::NodePackageResponse};

    let (server, node) = raw_agent(SessionOptions::legacy_compatible(), "0.49.0").await;
    let request = include_bytes!("../fixtures/current/package-request.bin");
    let proceed = include_bytes!("../fixtures/current/package-proceed.bin");
    let chunks = include_bytes!("../fixtures/current/package-chunks.bin");
    let final_response = include_bytes!("../fixtures/current/package-final.bin");
    let source = SplitSource::new([vec![1, 2], vec![3, 4, 5]]);
    let server_drain = server.clone();

    let (result, ()) = tokio::join!(
        async {
            server
                .node_package_install(install_request(5), source)
                .await
        },
        async {
            let (mut send, mut recv) = node.accept_bi().await.unwrap();
            assert_eq!(read_wire_frame(&mut recv).await, request);
            server_drain.drain();
            send.write_all(proceed).await.unwrap();
            let mut received_chunks = read_wire_frame(&mut recv).await;
            received_chunks.extend_from_slice(&read_wire_frame(&mut recv).await);
            assert_eq!(received_chunks, chunks);
            send.write_all(final_response).await.unwrap();
            send.finish().unwrap();
            let mut rest = Vec::new();
            recv.read_to_end(&mut rest).await.unwrap();
            assert_eq!(rest, [] as [u8; 0]);
        }
    );
    assert!(matches!(
        result.unwrap(),
        InstallOutcome::Applied(NodePackageResponse::Done)
    ));
    assert!(server.lifecycle().is_draining());
    assert_eq!(server.lifecycle().active_work(), 0);
    server.close(ApplicationCode::default(), b"done");
}

#[tokio::test]
async fn package_terminal_preflight_matches_pinned_fixture() {
    use review_protocol::server::node::{InstallOutcome, TerminalPreflight};

    let (server, node) = raw_agent(SessionOptions::legacy_compatible(), "0.49.0").await;
    let request = include_bytes!("../fixtures/current/package-request.bin");
    let terminal = include_bytes!("../fixtures/current/package-terminal-preflight.bin");
    let mut source = std::io::Cursor::new(vec![1, 2, 3, 4, 5]);

    let (result, ()) = tokio::join!(
        async {
            server
                .node_package_install(install_request(5), &mut source)
                .await
        },
        async {
            let (mut send, mut recv) = node.accept_bi().await.unwrap();
            assert_eq!(read_wire_frame(&mut recv).await, request);
            send.write_all(terminal).await.unwrap();
            send.finish().unwrap();
            let mut rest = Vec::new();
            recv.read_to_end(&mut rest).await.unwrap();
            assert_eq!(rest, [] as [u8; 0]);
        }
    );
    assert!(matches!(
        result.unwrap(),
        InstallOutcome::Preflight(TerminalPreflight::AlreadyApplied)
    ));
    assert_eq!(source.position(), 0);
    server.close(ApplicationCode::default(), b"done");
}

#[tokio::test]
async fn split_report_run_admitted_before_drain_completes() {
    use oinq::frame::{FramedReader, FramedWriter};
    use review_protocol::types::ReportedRunState;

    let (agent, manager) = agent_with_raw_manager(SessionOptions::legacy_compatible()).await;
    let drainer = agent.clone();
    let limit = FrameLimit::new(1024).unwrap();
    let ((exchange, result), ()) = tokio::join!(
        async {
            let mut exchange = agent
                .start_report_run(7, ReportedRunState::Started, None)
                .await
                .unwrap();
            let result = exchange.response().await;
            (exchange, result)
        },
        async {
            let (send, recv) = manager.accept_bi().await.unwrap();
            let mut reader = FramedReader::new(recv, limit);
            reader.read().await.unwrap().unwrap();
            drainer.drain();
            let mut writer = FramedWriter::new(send, limit);
            writer.start(Ok::<(), String>(())).unwrap();
            writer.flush().await.unwrap();
            writer.into_inner().finish().unwrap();
        }
    );
    assert!(result.is_ok(), "{result:?}");
    assert!(agent.lifecycle().is_draining());
    assert_eq!(agent.lifecycle().active_work(), 1);
    let mut idle = tokio_test::task::spawn(agent.wait_idle());
    assert!(idle.poll().is_pending());
    drop(exchange);
    idle.await;
    assert_eq!(agent.lifecycle().active_work(), 0);
    drainer.close(ApplicationCode::default(), b"done");
}

#[tokio::test]
async fn event_runner_finishes_frame_and_callback_then_stops_between_frames() {
    use review_protocol::{server::DetectionEventStreamHandler, types::DetectionEvent};
    use tokio::sync::{Notify, mpsc};

    struct Gated {
        entered: mpsc::UnboundedSender<()>,
        release: Arc<Notify>,
        events: Arc<AtomicUsize>,
        ended: Arc<AtomicUsize>,
    }
    #[async_trait::async_trait]
    impl DetectionEventStreamHandler for Gated {
        async fn handle_detection_event(&mut self, _event: DetectionEvent) -> io::Result<()> {
            self.entered.send(()).unwrap();
            self.release.notified().await;
            self.events.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        async fn on_stream_end(&mut self) -> io::Result<()> {
            self.ended.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    let (server, node) = raw_agent_setup(
        SessionOptions::legacy_compatible(),
        "0.49.0",
        TransportOptions::default(),
    )
    .await;
    let (_, mut incoming) = server.unwrap();

    let mut send = node.open_uni().await.unwrap();
    send.write_all(&[0, 0]).await.unwrap();
    // Two complete events are buffered before the runner starts. The runner
    // must finish the first frame and its callback, then stop rather than
    // reading the second frame after the drain.
    for scale in [1.0, 2.0] {
        let event = detection_event(scale);
        let payload = bincode::serde::encode_to_vec(&event, bincode::config::standard()).unwrap();
        send.write_all(&u32::try_from(payload.len()).unwrap().to_be_bytes())
            .await
            .unwrap();
        send.write_all(&payload).await.unwrap();
    }
    send.flush().await.unwrap();

    let stream = event_stream(&mut incoming).await;
    let control = incoming.control();
    let (entered_tx, mut entered_rx) = mpsc::unbounded_channel();
    let release = Arc::new(Notify::new());
    let events = Arc::new(AtomicUsize::new(0));
    let ended = Arc::new(AtomicUsize::new(0));
    let runner = tokio::spawn(stream.run(Gated {
        entered: entered_tx,
        release: release.clone(),
        events: events.clone(),
        ended: ended.clone(),
    }));

    entered_rx.recv().await.unwrap();
    control.drain();
    release.notify_one();

    tokio::time::timeout(Duration::from_secs(5), runner)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(events.load(Ordering::SeqCst), 1);
    assert_eq!(ended.load(Ordering::SeqCst), 0);
    assert!(control.lifecycle().is_draining());
    control.close(b"done");
}

#[tokio::test]
async fn agent_runner_finishes_stalled_handler_then_stops_on_drain() {
    use oinq::frame::FramedWriter;
    use review_protocol::request::Handler;
    use tokio::sync::{Notify, mpsc};

    struct Gated {
        entered: mpsc::UnboundedSender<()>,
        release: Arc<Notify>,
        calls: Arc<AtomicUsize>,
    }
    #[async_trait::async_trait]
    impl Handler for Gated {
        async fn update_config(&mut self) -> Result<(), String> {
            self.entered.send(()).unwrap();
            self.release.notified().await;
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    let (_, mut agent_incoming, manager, _node) =
        raw_sessions(SessionOptions::legacy_compatible()).await;
    let (send, _recv) = manager.open_bi().await.unwrap();
    let mut writer = FramedWriter::new(send, FrameLimit::new(1024).unwrap());
    writer.start((12_u32.to_le_bytes(), ())).unwrap();
    writer.flush().await.unwrap();

    let stream = agent_incoming.accept().await.unwrap();
    let control = agent_incoming.control();
    let (entered_tx, mut entered_rx) = mpsc::unbounded_channel();
    let release = Arc::new(Notify::new());
    let calls = Arc::new(AtomicUsize::new(0));
    let mut handler = Gated {
        entered: entered_tx,
        release: release.clone(),
        calls: calls.clone(),
    };
    let mut runner = tokio_test::task::spawn(stream.run(&mut handler, |_| Ok(())));
    assert!(runner.poll().is_pending());
    entered_rx.recv().await.unwrap();

    control.drain();
    // A stalled handler is not interrupted; the runner finishes it before
    // stopping at the next request boundary.
    assert!(runner.poll().is_pending());
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    release.notify_one();
    let result = runner.await;
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(control.lifecycle().is_draining());
    assert_eq!(control.lifecycle().active_work(), 0);
    control.close(b"done");
}

#[tokio::test]
async fn agent_runner_skips_second_buffered_request_after_drain() {
    use oinq::frame::FramedWriter;
    use review_protocol::{request::Handler, session::AgentSessionControl};

    struct DrainingOnce {
        calls: Arc<AtomicUsize>,
        control: AgentSessionControl,
    }
    #[async_trait::async_trait]
    impl Handler for DrainingOnce {
        async fn update_config(&mut self) -> Result<(), String> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            // Drain after the current invocation so the complete second request
            // already buffered behind it must not execute.
            self.control.drain();
            Ok(())
        }
    }

    let (_, mut agent_incoming, manager, _node) =
        raw_sessions(SessionOptions::legacy_compatible()).await;
    let (send, _recv) = manager.open_bi().await.unwrap();
    let mut writer = FramedWriter::new(send, FrameLimit::new(1024).unwrap());
    for _ in 0..2 {
        writer.start((12_u32.to_le_bytes(), ())).unwrap();
        writer.flush().await.unwrap();
    }

    let stream = agent_incoming.accept().await.unwrap();
    let control = agent_incoming.control();
    let calls = Arc::new(AtomicUsize::new(0));
    let mut handler = DrainingOnce {
        calls: calls.clone(),
        control: control.clone(),
    };
    let result = stream.run(&mut handler, |_| Ok(())).await;
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(control.lifecycle().is_draining());
    assert_eq!(control.lifecycle().active_work(), 0);
    control.close(b"done");
}

#[tokio::test]
async fn agent_runner_reports_drain_for_partial_request() {
    let (_, mut agent_incoming, manager, _node) =
        raw_sessions(SessionOptions::legacy_compatible()).await;
    let (mut send, mut recv) = manager.open_bi().await.unwrap();
    // Half of the four-byte frame length: a read that started but has not
    // reached a frame boundary.
    send.write_all(&[0, 0]).await.unwrap();

    let mut stream = agent_incoming.accept().await.unwrap();
    let control = agent_incoming.control();
    let mut next = tokio_test::task::spawn(stream.next());
    assert!(next.poll().is_pending());

    recv.stop(oinq::ApplicationCode::new(1).unwrap()).unwrap();
    // Let the peer process the response STOP before waking the request read.
    let mut barrier = manager.open_uni().await.unwrap();
    barrier.write_all(&[0]).await.unwrap();
    barrier.finish().unwrap();
    tokio::time::timeout(Duration::from_secs(5), barrier.stopped())
        .await
        .unwrap()
        .unwrap();

    control.drain();
    let Err(error) = next.await else {
        panic!("a partial request under drain must fail");
    };
    assert!(
        matches!(
            error,
            SessionError::ReceiveDrained {
                certainty: Some(OutcomeCertainty::Unknown)
            }
        ),
        "a partial request under drain must report an unknown receive outcome: {error:?}"
    );
    assert!(matches!(
        stream.next().await,
        Err(SessionError::ReceiveDrained {
            certainty: Some(OutcomeCertainty::Unknown)
        })
    ));
    drop(stream);
    assert_eq!(control.lifecycle().active_work(), 0);
    control.close(b"done");
}

#[tokio::test]
async fn server_request_stream_reports_unknown_receive_after_partial_request() {
    let (mut incoming, _agent_incoming, _manager, node) =
        raw_sessions(SessionOptions::legacy_compatible()).await;
    let (mut send, _recv) = node.open_bi().await.unwrap();
    // A complete GetConfig invocation followed by half of the next frame length.
    send.write_all(&[0, 0, 0, 4, 36, 0, 0, 0, 0, 0])
        .await
        .unwrap();

    let mut stream = request_stream(&mut incoming).await;
    match stream.next().await.unwrap().unwrap() {
        ServerRequest::GetConfig { reply, .. } => {
            reply.respond(Ok("configuration".into())).await.unwrap();
        }
        _ => panic!("unexpected request"),
    }
    let control = incoming.control();
    let mut next = tokio_test::task::spawn(stream.next());
    assert!(next.poll().is_pending());
    drop(next);

    control.drain();
    let Err(error) = stream.next().await else {
        panic!("a partial server request under drain must fail");
    };
    assert!(
        matches!(
            error,
            SessionError::ReceiveDrained {
                certainty: Some(OutcomeCertainty::Unknown)
            }
        ),
        "a partial server request under drain must report an unknown receive outcome: {error:?}"
    );
    assert!(matches!(
        stream.next().await,
        Err(SessionError::ReceiveDrained {
            certainty: Some(OutcomeCertainty::Unknown)
        })
    ));
    drop(stream);
    assert_eq!(control.lifecycle().active_work(), 0);
    control.close(b"done");
}

#[tokio::test]
async fn event_receiver_reports_drain_after_partial_header() {
    let (server, node) = raw_agent_setup(
        SessionOptions::legacy_compatible(),
        "0.49.0",
        TransportOptions::default(),
    )
    .await;
    let (_, mut incoming) = server.unwrap();
    let mut send = node.open_uni().await.unwrap();
    // One reserved-header byte makes the stream visible to acceptance and is
    // buffered for the first read.
    send.write_all(&[0]).await.unwrap();
    send.flush().await.unwrap();

    let mut stream = event_stream(&mut incoming).await;
    let mut next = tokio_test::task::spawn(stream.next());
    // The accepted stream already holds the first byte, so this poll consumes
    // it and stalls on the second. Cancellation retains a partial header.
    assert!(next.poll().is_pending());
    // Cancelling the read retains the partially read reserved header.
    drop(next);

    incoming.control().drain();
    let Err(error) = stream.next().await else {
        panic!("a partial event header under drain must fail");
    };
    assert!(
        matches!(
            error,
            SessionError::ReceiveDrained {
                certainty: Some(OutcomeCertainty::Unknown)
            }
        ),
        "a partial event header under drain must report an unknown receive outcome: {error:?}"
    );
    assert!(incoming.control().lifecycle().is_draining());
    incoming.control().close(b"done");
}

#[tokio::test]
async fn event_receiver_finishes_partial_payload_then_stops_on_drain() {
    let (server, node) = raw_agent_setup(
        SessionOptions::legacy_compatible(),
        "0.49.0",
        TransportOptions::default(),
    )
    .await;
    let (_, mut incoming) = server.unwrap();
    let event = detection_event(4.0);
    let payload = bincode::serde::encode_to_vec(&event, bincode::config::standard()).unwrap();
    let split = payload.len() / 2;

    let mut send = node.open_uni().await.unwrap();
    send.write_all(&[0, 0]).await.unwrap();
    send.write_all(&u32::try_from(payload.len()).unwrap().to_be_bytes())
        .await
        .unwrap();
    send.write_all(&payload[..split]).await.unwrap();

    let mut stream = event_stream(&mut incoming).await;
    let mut next = tokio_test::task::spawn(stream.next());
    assert!(next.poll().is_pending());

    incoming.control().drain();
    // The in-flight frame resumes and its event is delivered; the next call
    // observes the drain at the new frame boundary.
    send.write_all(&payload[split..]).await.unwrap();
    send.finish().unwrap();
    assert_eq!(next.await.unwrap().unwrap(), event);
    assert!(matches!(
        stream.next().await,
        Err(SessionError::ReceiveDrained { certainty: None })
    ));
    incoming.control().close(b"done");
}

#[tokio::test]
async fn event_sender_flushes_active_frame_under_drain_and_refuses_next() {
    use oinq::frame::FramedReader;

    let mut options = SessionOptions::legacy_compatible();
    options.detection_events = SessionFrameLimit::new(32 * 1024 * 1024).unwrap();
    let (manager, (agent, _incoming)) = raw_manager_with_transport(
        options,
        "0.49.0",
        &claims(),
        TransportOptions {
            stream_receive_window: 64,
            ..TransportOptions::default()
        },
    )
    .await;

    let mut sender = agent.open_detection_event_stream().await.unwrap();
    // A frame larger than the peer's credit keeps the flush pending.
    sender.start_serialized(&vec![7_u8; 4096]).unwrap();
    let mut recv = manager.accept_uni().await.unwrap();
    assert_eq!(recv.read_u16().await.unwrap(), 0);
    let mut flush = tokio_test::task::spawn(sender.flush());
    assert!(flush.poll().is_pending());

    agent.drain();
    // Reading releases credit; the already prepared frame is not refused.
    let mut reader = FramedReader::new(recv, FrameLimit::new(8192).unwrap());
    let (flushed, ()) = tokio::join!(flush, async {
        assert!(reader.read().await.unwrap().is_some());
    });
    assert!(flushed.is_ok(), "{flushed:?}");
    assert!(matches!(
        sender.start_serialized(&detection_event(5.0)),
        Err(SessionError::Draining)
    ));

    // FIN and receipt still complete under drain once the peer reads the end.
    let (receipt, ()) = tokio::join!(sender.finish_and_wait(), async {
        assert!(reader.read().await.unwrap().is_none());
    });
    assert!(receipt.is_ok(), "{receipt:?}");
    assert_eq!(agent.lifecycle().active_work(), 0);
    agent.close(ApplicationCode::default(), b"done");
}

#[tokio::test]
async fn package_short_source_under_drain_still_reports_truncation() {
    let (server, _incoming, _agent, mut agent_incoming) =
        sessions(SessionOptions::legacy_compatible()).await;
    let (result, ()) = tokio::join!(
        server.node_package_install(install_request(5), std::io::Cursor::new(vec![1, 2, 3])),
        async {
            let mut stream = agent_incoming.accept().await.unwrap();
            let AgentRequest::Package { reply, .. } = stream.next().await.unwrap().unwrap() else {
                panic!("expected a package request");
            };
            let mut transfer = reply
                .preflight(Ok(InstallPreflight::Proceed))
                .await
                .unwrap()
                .unwrap();
            server.drain();
            let mut buffer = Vec::new();
            while transfer.next_chunk(&mut buffer).await.is_ok() {}
        }
    );
    assert!(
        matches!(
            result,
            Err(SessionError::Transport {
                certainty: OutcomeCertainty::Unknown,
                ..
            })
        ),
        "{result:?}"
    );
    assert_eq!(server.lifecycle().active_work(), 0);
}

#[tokio::test]
async fn package_failing_source_under_drain_reports_transport() {
    let (server, _incoming, _agent, mut agent_incoming) =
        sessions(SessionOptions::legacy_compatible()).await;
    let (result, ()) = tokio::join!(
        server.node_package_install(install_request(5), FailingSource),
        async {
            let mut stream = agent_incoming.accept().await.unwrap();
            let AgentRequest::Package { reply, .. } = stream.next().await.unwrap().unwrap() else {
                panic!("expected a package request");
            };
            let mut transfer = reply
                .preflight(Ok(InstallPreflight::Proceed))
                .await
                .unwrap()
                .unwrap();
            server.drain();
            let mut buffer = Vec::new();
            while transfer.next_chunk(&mut buffer).await.is_ok() {}
        }
    );
    assert!(
        matches!(
            result,
            Err(SessionError::Transport {
                certainty: OutcomeCertainty::Unknown,
                ..
            })
        ),
        "a failed source after submission is an unknown transport outcome: {result:?}"
    );
    assert_eq!(server.lifecycle().active_work(), 0);
}

#[tokio::test]
async fn package_unread_payload_is_drained_under_drain() {
    let mut options = SessionOptions::legacy_compatible();
    options.package_chunks = SessionFrameLimit::new(1024).unwrap();
    let (server, _incoming, _agent, mut agent_incoming) = sessions(options).await;
    let (result, ()) = tokio::join!(
        server.node_package_install(
            install_request(4000),
            std::io::Cursor::new(vec![3_u8; 4000])
        ),
        async {
            let mut stream = agent_incoming.accept().await.unwrap();
            let AgentRequest::Package { reply, .. } = stream.next().await.unwrap().unwrap() else {
                panic!("expected a package request");
            };
            let transfer = reply
                .preflight(Ok(InstallPreflight::Proceed))
                .await
                .unwrap()
                .unwrap();
            server.drain();
            // The terminal rejection drains the payload the handler leaves unread.
            transfer
                .respond(Err("install refused".into()))
                .await
                .unwrap();
            stream.finish().unwrap();
        }
    );
    assert!(
        matches!(result, Err(SessionError::RemoteRejection(ref message)) if message == "install refused"),
        "{result:?}"
    );
    assert_eq!(server.lifecycle().active_work(), 0);
}

#[tokio::test]
async fn package_overrun_under_drain_still_rejects_and_completes() {
    use oinq::frame::{FramedReader, FramedWriter};
    use review_protocol::types::node::NodePackageResponse;

    let (_, mut agent_incoming, manager, _node) =
        raw_sessions(SessionOptions::legacy_compatible()).await;
    let (send, recv) = manager.open_bi().await.unwrap();
    let limit = FrameLimit::new(4096).unwrap();
    let mut writer = FramedWriter::new(send, limit);
    let mut reader = FramedReader::new(recv, limit);
    writer
        .start((109_u32.to_le_bytes(), install_request(1)))
        .unwrap();
    writer.flush().await.unwrap();

    let mut stream = agent_incoming.accept().await.unwrap();
    let control = agent_incoming.control();
    let AgentRequest::Package { reply, .. } = stream.next().await.unwrap().unwrap() else {
        panic!("expected a package request");
    };
    let mut transfer = reply
        .preflight(Ok(InstallPreflight::Proceed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        reader
            .read()
            .await
            .unwrap()
            .unwrap()
            .decode::<Result<InstallPreflight, String>>()
            .unwrap(),
        Ok(InstallPreflight::Proceed)
    );

    control.drain();
    // Two bytes for a one-byte declaration is an overrun even after the drain.
    writer.start_raw(&[9, 9]).unwrap();
    writer.flush().await.unwrap();
    let mut buffer = Vec::new();
    assert!(
        matches!(
            transfer.next_chunk(&mut buffer).await,
            Err(SessionError::Malformed { .. })
        ),
        "an overrun must remain a local malformed error"
    );
    transfer
        .respond(Err("chunk exceeds the declared size".into()))
        .await
        .unwrap();
    assert_eq!(
        reader
            .read()
            .await
            .unwrap()
            .unwrap()
            .decode::<Result<NodePackageResponse, String>>()
            .unwrap(),
        Err("chunk exceeds the declared size".into())
    );
    stream.finish().unwrap();
    assert_eq!(control.lifecycle().active_work(), 0);
    control.close(b"done");
}

#[tokio::test]
async fn agent_accept_preserves_peer_close_zero_classification() {
    let (manager, (_agent, mut incoming)) =
        raw_manager(SessionOptions::legacy_compatible(), "0.49.0", &claims()).await;
    let mut accept = tokio_test::task::spawn(incoming.accept());
    assert!(accept.poll().is_pending());
    manager.close(oinq::ApplicationCode::new(0).unwrap(), b"done");
    let Err(error) = accept.await else {
        panic!("expected a closed connection error");
    };
    assert!(
        matches!(
            error,
            SessionError::Transport {
                source: TransportFailure::Closed {
                    reason: CloseReason::Application { code, .. },
                    ..
                },
                ..
            } if code.get() == 0
        ),
        "expected classified close, got {error:?}"
    );
}

#[tokio::test]
async fn event_receiver_at_idle_boundary_stops_on_drain() {
    let (server, node) = raw_agent_setup(
        SessionOptions::legacy_compatible(),
        "0.49.0",
        TransportOptions::default(),
    )
    .await;
    let (_, mut incoming) = server.unwrap();
    let mut send = node.open_uni().await.unwrap();
    send.write_all(&[0, 0]).await.unwrap();
    let mut stream = event_stream(&mut incoming).await;
    let mut next = tokio_test::task::spawn(stream.next());
    assert!(next.poll().is_pending());
    incoming.control().drain();
    assert!(next.is_woken(), "drain must wake an idle event read");
    let event = detection_event(1.0);
    let payload = bincode::serde::encode_to_vec(&event, bincode::config::standard()).unwrap();
    send.write_all(&u32::try_from(payload.len()).unwrap().to_be_bytes())
        .await
        .unwrap();
    send.write_all(&payload).await.unwrap();
    send.finish().unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), next)
        .await
        .unwrap();
    assert!(
        matches!(
            result,
            Err(SessionError::ReceiveDrained { certainty: None })
        ),
        "the first event was sent after drain, got {result:?}"
    );
}

#[tokio::test]
async fn event_runner_reports_drain_after_partial_header() {
    use review_protocol::{
        server::DetectionEventStreamHandler, session::ServerRunError, types::DetectionEvent,
    };

    struct NoEvents;
    #[async_trait::async_trait]
    impl DetectionEventStreamHandler for NoEvents {
        async fn handle_detection_event(&mut self, _: DetectionEvent) -> io::Result<()> {
            panic!("no event was sent");
        }
    }

    let (server, node) = raw_agent_setup(
        SessionOptions::legacy_compatible(),
        "0.49.0",
        TransportOptions::default(),
    )
    .await;
    let (_, mut incoming) = server.unwrap();
    let mut send = node.open_uni().await.unwrap();
    send.write_all(&[0]).await.unwrap();
    let mut stream = event_stream(&mut incoming).await;
    let mut next = tokio_test::task::spawn(stream.next());
    assert!(next.poll().is_pending());
    drop(next);
    incoming.control().drain();
    let result = stream.run(NoEvents).await;
    assert!(
        matches!(
            result,
            Err(ServerRunError::Session(SessionError::ReceiveDrained {
                certainty: Some(OutcomeCertainty::Unknown)
            }))
        ),
        "draining an incomplete header should fail, got {result:?}"
    );
}
