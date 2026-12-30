//! Host backup dispatch over real QUIC sessions.
// Test assertions deliberately panic on failure.
#![allow(clippy::unwrap_used)]

use std::collections::VecDeque;

use crate::{
    auth::{
        AuthorizationContext, AuthorizationError, AuthorizerV2, AuthorizerV2Adapter,
        NoopAuthorizer, PeerContext,
    },
    request::{Handler, NodeHandler},
    session::{AgentRequest, AgentRunError, SessionError},
    test::TEST_ENV,
    types::{
        node::{BackupFailure, NodeBackupRequest, NodeBackupResponse},
        node_backup_tests::{assignment, exchanges, requests},
    },
};

struct BackupHandler(VecDeque<(NodeBackupRequest, NodeBackupResponse)>);

#[async_trait::async_trait]
impl Handler for BackupHandler {
    async fn node_backup(
        &mut self,
        request: NodeBackupRequest,
    ) -> Result<NodeBackupResponse, String> {
        let (expected, response) = self.0.pop_front().unwrap();
        assert_eq!(request, expected);
        Ok(response)
    }
}

struct NodeOnly(BackupHandler);
#[async_trait::async_trait]
impl NodeHandler for NodeOnly {
    async fn node_backup(
        &mut self,
        request: NodeBackupRequest,
    ) -> Result<NodeBackupResponse, String> {
        Handler::node_backup(&mut self.0, request).await
    }
}

#[tokio::test]
async fn every_backup_exchange_through_handlers_and_typed_stream() {
    let env = TEST_ENV.lock().await;
    for path in 0..3 {
        let (server, _requests, _agent, mut incoming) = env.setup().await;
        let cases = exchanges();
        let expected = cases.clone();
        let task = tokio::spawn(async move {
            let mut handler = BackupHandler(expected.clone().into());
            let mut node = NodeOnly(BackupHandler(expected.clone().into()));
            for (request, response) in expected {
                let mut stream = incoming.accept().await.unwrap();
                match path {
                    0 => stream
                        .run(&mut handler, |command| {
                            assert_eq!(command.service_id(), request.service_id());
                            Ok(())
                        })
                        .await
                        .unwrap(),
                    1 => {
                        let context =
                            AuthorizationContext::from_peer_context(&PeerContext::new("manager"));
                        stream
                            .run_node_authorized(
                                &mut node,
                                &context,
                                &AuthorizerV2Adapter::new(NoopAuthorizer),
                            )
                            .await
                            .unwrap();
                    }
                    _ => {
                        let Some(AgentRequest::Backup {
                            request: actual,
                            reply,
                        }) = stream.next().await.unwrap()
                        else {
                            panic!("expected backup")
                        };
                        assert_eq!(actual, request);
                        actual.validate().unwrap();
                        reply.respond(Ok(response)).await.unwrap();
                        stream.finish().unwrap();
                    }
                }
            }
            if path == 0 {
                assert!(handler.0.is_empty());
            }
            if path == 1 {
                assert!(node.0.0.is_empty());
            }
        });
        for (request, response) in cases {
            assert_eq!(server.node_backup(request).await.unwrap(), response);
        }
        task.await.unwrap();
        env.teardown(&server);
    }
}

struct Deny(crate::service_id::ServiceId);
impl AuthorizerV2 for Deny {
    fn authorize_with_context(
        &self,
        _context: &AuthorizationContext,
        service: &crate::service_id::ServiceId,
    ) -> Result<(), AuthorizationError> {
        assert_eq!(*service, self.0);
        Err(AuthorizationError::new("backup denied"))
    }
}

#[tokio::test]
async fn backup_authorization_prevents_every_handler_call() {
    let env = TEST_ENV.lock().await;
    for node_only in [false, true] {
        let (server, _requests, _agent, mut incoming) = env.setup().await;
        let task = tokio::spawn(async move {
            // Empty queues panic if authorization accidentally calls a handler.
            let mut handler = BackupHandler(VecDeque::new());
            let mut node = NodeOnly(BackupHandler(VecDeque::new()));
            let context = AuthorizationContext::from_peer_context(&PeerContext::new("manager"));
            for request in requests() {
                let stream = incoming.accept().await.unwrap();
                let policy = Deny(request.service_id());
                let error = if node_only {
                    stream
                        .run_node_authorized(&mut node, &context, &policy)
                        .await
                } else {
                    stream.run_authorized(&mut handler, &context, &policy).await
                }
                .unwrap_err();
                assert!(
                    matches!(error,AgentRunError::AuthorizationDenied {service,..} if service==request.service_id())
                );
            }
            handler.0.push_back(exchanges().remove(0));
            incoming
                .accept()
                .await
                .unwrap()
                .run(&mut handler, |_| Ok(()))
                .await
                .unwrap();
        });
        for request in requests() {
            assert!(
                matches!(server.node_backup(request).await,Err(SessionError::RemoteRejection(reason)) if reason=="authorization denied")
            );
        }
        assert!(matches!(
            server.node_backup(NodeBackupRequest::State).await.unwrap(),
            NodeBackupResponse::State(_)
        ));
        task.await.unwrap();
        env.teardown(&server);
    }
}

struct Unimplemented;
#[async_trait::async_trait]
impl Handler for Unimplemented {}
struct UnimplementedNode;
#[async_trait::async_trait]
impl NodeHandler for UnimplementedNode {}

#[tokio::test]
async fn backup_defaults_and_validation_keep_the_session() {
    let env = TEST_ENV.lock().await;
    for node_only in [false, true] {
        let (server, _requests, _agent, mut incoming) = env.setup().await;
        let task = tokio::spawn(async move {
            let context = AuthorizationContext::from_peer_context(&PeerContext::new("manager"));
            for _ in 0..=requests().len() {
                let stream = incoming.accept().await.unwrap();
                if node_only {
                    stream
                        .run_node_authorized(
                            &mut UnimplementedNode,
                            &context,
                            &AuthorizerV2Adapter::new(NoopAuthorizer),
                        )
                        .await
                        .unwrap();
                } else {
                    stream.run(&mut Unimplemented, |_| Ok(())).await.unwrap();
                }
            }
        });
        let invalid = NodeBackupRequest::AssignHost {
            host: "../host".into(),
        };
        let expected = invalid.validate().unwrap_err().to_string();
        assert!(
            matches!(server.node_backup(invalid).await,Err(SessionError::RemoteRejection(reason)) if reason==expected)
        );
        for request in requests() {
            assert!(
                matches!(server.node_backup(request).await,Err(SessionError::RemoteRejection(reason)) if reason=="not supported")
            );
        }
        task.await.unwrap();
        env.teardown(&server);
    }
}

#[tokio::test]
async fn backup_validation_and_operation_errors_preserve_dispatch() {
    const STORAGE_ERROR: &str = "storage unavailable; cannot determine whether the list is signed";

    struct FailingHandler;
    #[async_trait::async_trait]
    impl Handler for FailingHandler {
        async fn node_backup(
            &mut self,
            request: NodeBackupRequest,
        ) -> Result<NodeBackupResponse, String> {
            match request {
                NodeBackupRequest::Fail {
                    reason: BackupFailure::StorageUnavailable,
                    ..
                } => Err(STORAGE_ERROR.into()),
                NodeBackupRequest::State => Ok(exchanges().remove(0).1),
                _ => panic!("an invalid assignment must never reach the handler"),
            }
        }
    }

    let env = TEST_ENV.lock().await;
    for node_only in [false, true] {
        let (server, _requests, _agent, mut incoming) = env.setup().await;
        let task = tokio::spawn(async move {
            let context = AuthorizationContext::from_peer_context(&PeerContext::new("manager"));
            let mut handler = FailingHandler;
            for _ in 0..3 {
                let stream = incoming.accept().await.unwrap();
                if node_only {
                    stream
                        .run_node_authorized(
                            &mut handler,
                            &context,
                            &AuthorizerV2Adapter::new(NoopAuthorizer),
                        )
                        .await
                        .unwrap();
                } else {
                    stream.run(&mut handler, |_| Ok(())).await.unwrap();
                }
            }
        });
        let mut invalid = assignment();
        invalid.directory = "/backup/../outside".into();
        let invalid = NodeBackupRequest::SetHost(invalid);
        let expected = invalid.validate().unwrap_err().to_string();
        assert!(
            matches!(server.node_backup(invalid).await, Err(SessionError::RemoteRejection(reason)) if reason == expected)
        );
        assert!(matches!(server.node_backup(NodeBackupRequest::Fail {
                run: uuid::Uuid::nil(),
                reason: BackupFailure::StorageUnavailable,
            }).await, Err(SessionError::RemoteRejection(reason)) if reason == STORAGE_ERROR));
        assert_eq!(
            server.node_backup(NodeBackupRequest::State).await.unwrap(),
            exchanges().remove(0).1,
        );
        task.await.unwrap();
        env.teardown(&server);
    }
}
