//! The sensor metrics report, the channel list for sensors and the file system
//! list of a host over real sessions.
#![cfg(feature = "test-support")]

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use review_protocol::{
    auth::{AuthorizationContext, AuthorizationError, AuthorizerV2},
    request, server,
    service_id::{self, ServiceId},
    session::{
        AgentIncoming, AgentRequest, AgentRunError, ServerIncoming, ServerRequest,
        ServerRequestOutcome, ServerRunError, SessionError, SessionOptions,
    },
    test,
    types::{
        PacketChannel, SensorMetrics,
        node::{FilesystemUsage, NodeObservationRequest, NodeObservationResponse},
    },
};
use review_protocol_previous as previous;

use super::{
    accept_session, claims, listener, request_stream,
    server_processing::{Policy, context},
    sessions, tls,
};

const PEER: &str = "verified-peer";

fn assert_rejected<T: std::fmt::Debug>(result: &Result<T, SessionError>, reason: &str) {
    assert!(
        matches!(result, Err(SessionError::RemoteRejection(message)) if message == reason),
        "{result:?}, not {reason:?}"
    );
}

/// Records each metrics message with its peer and gives it the scripted answer,
/// or success once the script has ended.
#[derive(Default)]
struct Manager {
    refusals: Mutex<Vec<String>>,
    received: Mutex<Vec<(String, SensorMetrics)>>,
}

#[async_trait::async_trait]
impl server::Handler for Manager {
    async fn get_config(&self, _peer: &str) -> Result<String, String> {
        Ok("configuration".to_string())
    }

    async fn report_sensor_metrics(
        &self,
        peer: &str,
        metrics: &SensorMetrics,
    ) -> Result<(), String> {
        self.received
            .lock()
            .unwrap()
            .push((peer.to_string(), metrics.clone()));
        self.refusals.lock().unwrap().pop().map_or(Ok(()), Err)
    }
}

/// Implements only an existing request.
struct EarlierManager;

#[async_trait::async_trait]
impl server::Handler for EarlierManager {
    async fn get_config(&self, _peer: &str) -> Result<String, String> {
        Ok("configuration".to_string())
    }
}

/// Serves `count` request streams with `manager` until each ends.
async fn serve_manager<H: server::Handler + Sync>(
    incoming: &mut ServerIncoming,
    manager: &Arc<H>,
    count: usize,
) {
    for _ in 0..count {
        let outcome = request_stream(incoming).await.run(manager.clone()).await;
        assert!(matches!(outcome, Ok(ServerRequestOutcome::Finished)));
    }
}

/// Every message, the one of four ports with 129 channels each included,
/// reaches the manager's handler unchanged and together with the peer.
#[tokio::test]
async fn sensor_metrics_reach_the_manager_with_the_peer() {
    let mut messages = test::sensor_metrics();
    messages.push(test::large_sensor_metrics());
    let manager = Arc::new(Manager::default());
    let (_, mut incoming, sensor, _) = sessions(SessionOptions::legacy_compatible()).await;
    tokio::join!(
        async {
            for metrics in &messages {
                sensor.report_sensor_metrics(metrics).await.unwrap();
            }
        },
        serve_manager(&mut incoming, &manager, messages.len())
    );
    let expected: Vec<_> = messages
        .into_iter()
        .map(|metrics| (PEER.to_string(), metrics))
        .collect();
    assert_eq!(*manager.received.lock().unwrap(), expected);
}

/// An error of the manager's handler is a remote rejection for the sensor,
/// which sends the same message again, with a new `age`, on the same session.
#[tokio::test]
async fn refused_sensor_metrics_are_sent_again_on_the_same_session() {
    let first = test::sensor_metrics().remove(0);
    let again = SensorMetrics {
        age: first.age + Duration::from_secs(5),
        ..first.clone()
    };
    let manager = Arc::new(Manager {
        refusals: Mutex::new(vec!["cannot store".to_string()]),
        ..Manager::default()
    });
    let (_, mut incoming, sensor, _) = sessions(SessionOptions::legacy_compatible()).await;
    tokio::join!(
        async {
            assert_rejected(&sensor.report_sensor_metrics(&first).await, "cannot store");
            sensor.report_sensor_metrics(&again).await.unwrap();
        },
        serve_manager(&mut incoming, &manager, 2)
    );
    assert_eq!(
        *manager.received.lock().unwrap(),
        [(PEER.to_string(), first), (PEER.to_string(), again)]
    );
}

/// A manager that does not implement the report answers `not supported`, and
/// the session goes on serving another request.
#[tokio::test]
async fn unimplemented_sensor_metrics_are_not_supported() {
    let metrics = test::sensor_metrics().remove(0);
    let manager = Arc::new(EarlierManager);
    let (_, mut incoming, sensor, _) = sessions(SessionOptions::legacy_compatible()).await;
    tokio::join!(
        async {
            assert_rejected(
                &sensor.report_sensor_metrics(&metrics).await,
                "not supported",
            );
            assert_eq!(sensor.get_config().await.unwrap(), "configuration");
        },
        serve_manager(&mut incoming, &manager, 2)
    );
}

/// The report is authorized under its own service ID. A denied one never
/// reaches the handler, and the session goes on serving another request.
#[tokio::test]
async fn denied_sensor_metrics_never_reach_the_manager() {
    let metrics = test::sensor_metrics().remove(0);
    let manager = Arc::new(Manager::default());
    let (_, incoming, sensor, _) = sessions(SessionOptions::legacy_compatible()).await;
    let mut incoming = incoming.with_authorization(
        context(),
        Arc::new(Policy {
            deny: Some(service_id::SERVER_SENSOR_METRICS_REPORT),
            ..Policy::default()
        }),
    );
    tokio::join!(
        async {
            assert_rejected(
                &sensor.report_sensor_metrics(&metrics).await,
                "authorization denied",
            );
            assert_eq!(sensor.get_config().await.unwrap(), "configuration");
        },
        async {
            let result = request_stream(&mut incoming)
                .await
                .run(manager.clone())
                .await;
            assert!(matches!(
                result,
                Err(ServerRunError::AuthorizationDenied { service, .. })
                    if service == service_id::SERVER_SENSOR_METRICS_REPORT
            ));
            serve_manager(&mut incoming, &manager, 1).await;
        }
    );
    assert!(manager.received.lock().unwrap().is_empty());
}

/// The typed request streams hand out the metrics and the channel list with the
/// values that were sent.
#[tokio::test]
async fn sensor_requests_reach_the_typed_request_streams() {
    let metrics = test::sensor_metrics().remove(0);
    let channels = test::sensor_channel_lists().remove(0);
    let (manager, mut from_sensor, sensor, mut from_manager) =
        sessions(SessionOptions::legacy_compatible()).await;
    let (reported, pushed, (), ()) = tokio::join!(
        sensor.report_sensor_metrics(&metrics),
        manager.set_sensor_channels(&channels),
        async {
            let mut stream = request_stream(&mut from_sensor).await;
            let Some(ServerRequest::ReportSensorMetrics { request, reply }) =
                stream.next().await.unwrap()
            else {
                panic!("wrong request")
            };
            assert_eq!(*request, metrics);
            reply.respond(Ok(())).await.unwrap();
            stream.finish().unwrap();
        },
        async {
            let mut stream = from_manager.accept().await.unwrap();
            let Some(AgentRequest::SetSensorChannels { request, reply }) =
                stream.next().await.unwrap()
            else {
                panic!("wrong request")
            };
            assert_eq!(request, channels);
            reply.respond(Ok(())).await.unwrap();
            stream.finish().unwrap();
        }
    );
    reported.unwrap();
    pushed.unwrap();
}

/// Records each channel list and answers it, and each file system request, with
/// the next scripted answer.
#[derive(Default)]
struct Agent {
    channel_answers: Vec<Result<(), String>>,
    filesystem_answers: Vec<Result<Vec<FilesystemUsage>, String>>,
    channels: Vec<Vec<PacketChannel>>,
}

#[async_trait::async_trait]
impl request::Handler for Agent {
    async fn update_config(&mut self) -> Result<(), String> {
        Ok(())
    }

    async fn set_sensor_channels(&mut self, channels: Vec<PacketChannel>) -> Result<(), String> {
        self.channels.push(channels);
        self.channel_answers.remove(0)
    }

    async fn node_observation(
        &mut self,
        request: NodeObservationRequest,
    ) -> Result<NodeObservationResponse, String> {
        assert_eq!(request, NodeObservationRequest::Filesystems);
        self.filesystem_answers
            .remove(0)
            .map(|filesystems| NodeObservationResponse::Filesystems { filesystems })
    }
}

/// Implements only an existing push.
struct EarlierAgent;

#[async_trait::async_trait]
impl request::Handler for EarlierAgent {
    async fn update_config(&mut self) -> Result<(), String> {
        Ok(())
    }
}

/// Serves `count` request streams with `agent` and returns the service ID of
/// each request.
async fn serve_agent(
    incoming: &mut AgentIncoming,
    agent: &mut impl request::Handler,
    count: usize,
) -> Vec<ServiceId> {
    let mut services = Vec::new();
    for _ in 0..count {
        let stream = incoming.accept().await.unwrap();
        stream
            .run(agent, |command| {
                services.push(command.service_id());
                Ok(())
            })
            .await
            .unwrap();
    }
    services
}

/// Each channel list, the empty one included, reaches the sensor's handler with
/// the same channels in the same order. An error of the handler is a remote
/// rejection, and the session goes on with the next list.
#[tokio::test]
async fn channel_lists_reach_the_sensor_in_order() {
    let lists = test::sensor_channel_lists();
    let [filled, empty] = lists.as_slice() else {
        panic!("expected two lists")
    };
    assert!(filled.iter().any(|channel| channel.channel_vlan.is_none()));
    assert!(filled.iter().any(|channel| channel.channel_vlan.is_some()));
    assert_eq!(empty, &[]);
    let mut agent = Agent {
        channel_answers: vec![Ok(()), Err("cannot apply".to_string()), Ok(())],
        ..Agent::default()
    };
    let (manager, _, _, mut incoming) = sessions(SessionOptions::legacy_compatible()).await;
    let ((), services) = tokio::join!(
        async {
            manager.set_sensor_channels(filled).await.unwrap();
            assert_rejected(&manager.set_sensor_channels(filled).await, "cannot apply");
            manager.set_sensor_channels(empty).await.unwrap();
        },
        serve_agent(&mut incoming, &mut agent, 3)
    );
    assert_eq!(agent.channels, [filled.clone(), filled.clone(), Vec::new()]);
    assert_eq!(services, [service_id::SENSOR_SET_CHANNELS; 3]);
}

/// The manager receives each file system list the agent's handler gave. An
/// error of the handler is a remote rejection, and the session goes on with the
/// next request.
#[tokio::test]
async fn filesystem_lists_reach_the_manager() {
    let mut answers: Vec<Result<_, String>> =
        test::filesystem_lists().into_iter().map(Ok).collect();
    answers.insert(1, Err("cannot list".to_string()));
    let mut agent = Agent {
        filesystem_answers: answers.clone(),
        ..Agent::default()
    };
    let (manager, _, _, mut incoming) = sessions(SessionOptions::legacy_compatible()).await;
    let ((), services) = tokio::join!(
        async {
            for expected in &answers {
                let answer = manager
                    .node_observation(NodeObservationRequest::Filesystems)
                    .await;
                match expected {
                    Ok(filesystems) => assert_eq!(
                        answer.unwrap(),
                        NodeObservationResponse::Filesystems {
                            filesystems: filesystems.clone()
                        }
                    ),
                    Err(reason) => assert_rejected(&answer, reason),
                }
            }
        },
        serve_agent(&mut incoming, &mut agent, answers.len())
    );
    assert_eq!(services, [service_id::NODE_OBSERVATION_FILESYSTEMS; 3]);
}

/// An agent that implements neither request answers `not supported` to each,
/// and the session goes on serving another request.
#[tokio::test]
async fn unimplemented_agent_requests_are_not_supported() {
    let mut agent = EarlierAgent;
    let (manager, _, _, mut incoming) = sessions(SessionOptions::legacy_compatible()).await;
    tokio::join!(
        async {
            for channels in test::sensor_channel_lists() {
                assert_rejected(
                    &manager.set_sensor_channels(&channels).await,
                    "not supported",
                );
            }
            let request = NodeObservationRequest::Filesystems;
            assert_rejected(&manager.node_observation(request).await, "not supported");
            manager.send_config_update_cmd().await.unwrap();
        },
        serve_agent(&mut incoming, &mut agent, 4)
    );
}

/// Each agent request is authorized under its own service ID. A denied one
/// never reaches the handler, and the session goes on serving another request.
#[tokio::test]
async fn denied_agent_requests_never_reach_the_handler() {
    struct Deny(ServiceId);
    impl AuthorizerV2 for Deny {
        fn authorize_with_context(
            &self,
            _context: &AuthorizationContext,
            service: &ServiceId,
        ) -> Result<(), AuthorizationError> {
            if *service == self.0 {
                Err(AuthorizationError::new("private policy reason"))
            } else {
                Ok(())
            }
        }
    }

    let channels = test::sensor_channel_lists().remove(0);
    let (manager, _, _, mut incoming) = sessions(SessionOptions::legacy_compatible()).await;
    // The handler has no scripted answer, so a request that reached it would
    // panic.
    let mut agent = Agent::default();
    tokio::join!(
        async {
            assert_rejected(
                &manager.set_sensor_channels(&channels).await,
                "authorization denied",
            );
            let request = NodeObservationRequest::Filesystems;
            assert_rejected(
                &manager.node_observation(request).await,
                "authorization denied",
            );
            manager.send_config_update_cmd().await.unwrap();
        },
        async {
            for denied in [
                service_id::SENSOR_SET_CHANNELS,
                service_id::NODE_OBSERVATION_FILESYSTEMS,
            ] {
                let stream = incoming.accept().await.unwrap();
                let result = stream
                    .run_authorized(&mut agent, &context(), &Deny(denied))
                    .await;
                assert!(matches!(
                    result,
                    Err(AgentRunError::AuthorizationDenied { service, .. }) if service == denied
                ));
            }
            serve_agent(&mut incoming, &mut agent, 1).await;
        }
    );
    assert_eq!(agent.channels, [] as [Vec<PacketChannel>; 0]);
}

/// An agent built with release 0.46.0, whose protocol is `0.61.0`, answers the
/// file system request with an error, and the same connection goes on serving
/// other requests.
#[tokio::test]
async fn agent_of_an_earlier_release_refuses_the_filesystem_request() {
    use previous::types::node as previous_node;

    struct PreviousAgent;
    #[async_trait::async_trait]
    impl previous::request::Handler for PreviousAgent {
        async fn node_observation(
            &mut self,
            request: previous_node::NodeObservationRequest,
        ) -> Result<previous_node::NodeObservationResponse, String> {
            assert_eq!(request, previous_node::NodeObservationRequest::Uptime);
            Ok(previous_node::NodeObservationResponse::Uptime {
                uptime: Duration::from_secs(7),
            })
        }
    }

    let (server_tls, client_tls) = tls();
    let listener = listener(
        server_tls,
        SessionOptions::legacy_compatible(),
        review_protocol::MIN_PROTOCOL_VERSION_REQ,
    );
    let connector = previous::session::AgentConnector::bind(
        "127.0.0.1:0".parse().unwrap(),
        client_tls,
        previous::session::AgentTransportOptions::default(),
        previous::session::SessionOptions::legacy_compatible(),
    )
    .unwrap();
    let claims = claims();
    let info = previous::AgentInfo {
        agent_name: claims.agent_name,
        agent_version: claims.agent_version,
        protocol_version: previous::PROTOCOL_VERSION.to_string(),
        addr: claims.addr,
        status: previous::types::Status::Ready,
        capabilities: claims.capabilities,
        active_trust_epoch: None,
        manifest_formats: None,
        provisioning_fingerprint: None,
        audit_health: None,
    };
    let (manager, agent) = tokio::join!(
        accept_session(&listener),
        connector.connect(listener.local_addr().unwrap(), "localhost", &info)
    );
    let (manager, _manager_incoming) = manager.unwrap();
    let (_agent, mut incoming) = agent.unwrap();

    tokio::join!(
        async {
            let error = manager
                .node_observation(NodeObservationRequest::Filesystems)
                .await
                .unwrap_err();
            assert!(
                matches!(&error, SessionError::RemoteRejection(message)
                    if message.contains("the arguments could not be decoded")),
                "{error:?}"
            );
            assert_eq!(
                manager
                    .node_observation(NodeObservationRequest::Uptime)
                    .await
                    .unwrap(),
                NodeObservationResponse::Uptime {
                    uptime: Duration::from_secs(7)
                }
            );
        },
        async {
            let stream = incoming.accept().await.unwrap();
            let result = stream.run(&mut PreviousAgent, |_| Ok(())).await;
            assert!(matches!(
                result,
                Err(previous::session::AgentRunError::Session(
                    previous::session::SessionError::Malformed { .. }
                ))
            ));
            let stream = incoming.accept().await.unwrap();
            stream.run(&mut PreviousAgent, |_| Ok(())).await.unwrap();
        }
    );
}
