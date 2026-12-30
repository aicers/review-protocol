//! Backup requests to a released agent that predates the family.
use review_protocol::types::node::{NodeObservationRequest, NodeObservationResponse};
use review_protocol_previous as previous;

use super::*;

#[tokio::test]
async fn previous_agent_refuses_backup_and_keeps_session() {
    previous_agent_session(previous::PROTOCOL_VERSION).await;
    // Exercise the preceding protocol's handshake too, using a released decoder
    // that already has the same unknown-request-code response and no backup family.
    previous_agent_session("0.87.0").await;
}

async fn previous_agent_session(advertised: &str) {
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
        protocol_version: advertised.to_owned(),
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
                .node_backup(review_protocol::types::node::NodeBackupRequest::State)
                .await
                .unwrap_err();
            assert!(
                matches!(&error, SessionError::RemoteRejection(message) if message == "unknown request code: 112"),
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
            result.unwrap();
            let stream = incoming.accept().await.unwrap();
            stream.run(&mut PreviousAgent, |_| Ok(())).await.unwrap();
        }
    );
}
