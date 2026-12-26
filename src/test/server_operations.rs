//! Node results, package streaming and command handler dispatch over sessions.

#![allow(clippy::unwrap_used)]

#[cfg(all(feature = "client", feature = "server"))]
use {
    crate::{
        test::TEST_ENV,
        types::{
            ConnField, CounterpartScope, CustomerDataDeletionRequest, EndpointRole, GroupByUnit,
            HostNetworkGroup, Measure, NetworkListItem, Process, RawEventKind, ResourceUsage,
            TimeSeriesGenerationPolicy, TimeSeriesTypeRef,
        },
    },
    ipnet::IpNet,
    std::{
        net::{IpAddr, Ipv4Addr},
        time::Duration,
    },
};

#[cfg(all(feature = "client", feature = "server"))]
// Define a constant IP address for tests
const IP_ADDR_1: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

#[cfg(all(feature = "client", feature = "server"))]
const HOST_FQDN: &str = "sensor.example.com";

#[cfg(all(feature = "client", feature = "server"))]
const DELETION_REQUEST_ID: u32 = 42;

#[cfg(all(feature = "client", feature = "server"))]
/// Returns the time-series generation policy the server sends and the
/// agent's handler expects.
fn time_series_generation_policy() -> TimeSeriesGenerationPolicy {
    TimeSeriesGenerationPolicy {
        id: 42,
        raw_event_kind: RawEventKind::Conn,
        measure: Measure::Sum(ConnField::OrigBytes),
        group_by: Some(EndpointRole::Source),
        group_by_unit: GroupByUnit::Ip,
        counterpart_scope: CounterpartScope::External,
        slot_size: Duration::from_mins(1),
        window_size: Duration::from_hours(1),
        utc_offset: 32_400,
        src_ip: None,
        dst_ip: Some(IP_ADDR_1),
        sensors: vec!["sensor1".to_string(), "sensor2".to_string()],
        time_series_type: Some(TimeSeriesTypeRef {
            id: "outbound_bytes".to_string(),
            version: 1,
        }),
        internal_networks: HostNetworkGroup {
            hosts: vec![IP_ADDR_1],
            networks: vec!["10.0.0.0/8".parse::<IpNet>().unwrap()],
            ip_ranges: vec![],
        },
        site_rows: vec![crate::types::PolicySiteRow {
            from: i64::MIN,
            site: "seoul".to_string(),
        }],
        site_map: crate::types::SiteMap {
            policies: Vec::new(),
            ..crate::test::site_maps().remove(0)
        },
        owned_networks: Vec::new(),
    }
}

#[cfg(all(feature = "client", feature = "server"))]
// Shared handler for all tests
struct TestHandler;

#[cfg(all(feature = "client", feature = "server"))]
#[async_trait::async_trait]
impl crate::request::Handler for TestHandler {
    async fn node_service(
        &mut self,
        _req: crate::types::node::NodeServiceRequest,
    ) -> Result<crate::types::node::NodeServiceResponse, String> {
        Ok(crate::types::node::NodeServiceResponse::Status { active: true })
    }

    async fn node_network_interface(
        &mut self,
        _req: crate::types::node::NodeNetworkInterfaceRequest,
    ) -> Result<crate::types::node::NodeNetworkInterfaceResponse, String> {
        Ok(crate::types::node::NodeNetworkInterfaceResponse::List {
            devices: vec!["eth0".into(), "eth1".into()],
        })
    }

    async fn node_hostname(
        &mut self,
        _req: crate::types::node::NodeHostnameRequest,
    ) -> Result<crate::types::node::NodeHostnameResponse, String> {
        Ok(crate::types::node::NodeHostnameResponse::Get {
            hostname: "test-node".into(),
        })
    }

    async fn node_time_sync(
        &mut self,
        _req: crate::types::node::NodeTimeSyncRequest,
    ) -> Result<crate::types::node::NodeTimeSyncResponse, String> {
        Ok(crate::types::node::NodeTimeSyncResponse::Done)
    }

    async fn node_logging(
        &mut self,
        _req: crate::types::node::NodeLoggingRequest,
    ) -> Result<crate::types::node::NodeLoggingResponse, String> {
        Ok(crate::types::node::NodeLoggingResponse::Done)
    }

    async fn node_remote_access(
        &mut self,
        _req: crate::types::node::NodeRemoteAccessRequest,
    ) -> Result<crate::types::node::NodeRemoteAccessResponse, String> {
        Ok(crate::types::node::NodeRemoteAccessResponse::Done)
    }

    async fn node_power(
        &mut self,
        _req: crate::types::node::NodePowerRequest,
    ) -> Result<crate::types::node::NodePowerResponse, String> {
        Ok(crate::types::node::NodePowerResponse::Initiated)
    }

    async fn node_observation(
        &mut self,
        req: crate::types::node::NodeObservationRequest,
    ) -> Result<crate::types::node::NodeObservationResponse, String> {
        match req {
            crate::types::node::NodeObservationRequest::ProcessList => {
                Ok(crate::types::node::NodeObservationResponse::ProcessList {
                    processes: vec![Process {
                        user: "test-user".to_string(),
                        cpu_usage: 10.0,
                        mem_usage: 20.0,
                        start_time: 1_234_567_890,
                        command: "test-command".to_string(),
                    }],
                })
            }
            crate::types::node::NodeObservationRequest::ResourceUsage => {
                Ok(crate::types::node::NodeObservationResponse::ResourceUsage {
                    hostname: "test-host".into(),
                    resource_usage: ResourceUsage {
                        cpu_usage: 0.5,
                        total_memory: 100,
                        used_memory: 50,
                        disk_used_bytes: 500,
                        disk_available_bytes: 500,
                    },
                })
            }
            crate::types::node::NodeObservationRequest::Uptime
            | crate::types::node::NodeObservationRequest::Filesystems => {
                Err("not supported".to_string())
            }
        }
    }

    async fn node_version(
        &mut self,
        _req: crate::types::node::NodeVersionRequest,
    ) -> Result<crate::types::node::NodeVersionResponse, String> {
        Ok(crate::types::node::NodeVersionResponse::Get {
            os_version: "22.04".into(),
            product_version: "1.0.0".into(),
        })
    }

    async fn node_enroll(
        &mut self,
        req: crate::types::node::NodeEnrollRequest,
    ) -> Result<crate::types::node::NodeEnrollResponse, String> {
        use crate::types::node::{NodeEnrollError, NodeEnrollRequest, NodeEnrollResponse};

        match req {
            NodeEnrollRequest::Register { .. } => {
                Ok(NodeEnrollResponse::Material(enroll_material()))
            }
            NodeEnrollRequest::Deregister { host, .. } if host == "host01" => {
                Ok(NodeEnrollResponse::Done)
            }
            NodeEnrollRequest::Deregister { .. } => Ok(NodeEnrollResponse::Failed(
                NodeEnrollError::ServiceHostMismatch,
            )),
        }
    }

    async fn node_package(
        &mut self,
        req: crate::types::node::NodePackageRequest,
    ) -> Result<crate::types::node::NodePackageResponse, String> {
        use crate::types::node::{Lifecycle, NodePackageRequest, NodePackageResponse};

        match req {
            NodePackageRequest::Remove { .. } => Ok(NodePackageResponse::Done),
            NodePackageRequest::ListInstalled => {
                Ok(NodePackageResponse::Installed(installed_pair()))
            }
            NodePackageRequest::Status { .. } => Ok(NodePackageResponse::State(package_state(
                Lifecycle::Running,
            ))),
            NodePackageRequest::ListHostPorts => Ok(NodePackageResponse::HostPorts(Vec::new())),
            NodePackageRequest::ApplyConfig { target, config, .. } => {
                if target == "unhealthy" {
                    Ok(NodePackageResponse::Failed(
                        crate::types::node::NodePackageError::ManagedConfigUnhealthy {
                            restored: true,
                            last_exit_status: Some(78),
                        },
                    ))
                } else if config == apply_config_config() {
                    Ok(NodePackageResponse::Done)
                } else {
                    Err("unexpected managed config".to_string())
                }
            }
            NodePackageRequest::Install { .. } => {
                Err("an install must never reach the unary method".to_string())
            }
        }
    }

    async fn node_package_install_preflight(
        &mut self,
        req: &crate::types::node::NodePackageRequest,
    ) -> Result<crate::types::node::InstallPreflight, String> {
        use crate::types::node::{InstallPreflight, NodePackageRequest};

        let NodePackageRequest::Install { target, .. } = req else {
            return Err("the preflight must only see an install".to_string());
        };
        match target.as_str() {
            "already" => Ok(InstallPreflight::AlreadyApplied),
            "nospace" => Ok(InstallPreflight::InsufficientDiskSpace {
                filesystem: "/opt".to_string(),
                required: 4_194_304,
                available: 1_024,
            }),
            "bindonupdate" => Ok(InstallPreflight::BindAddrsOnUpdate),
            "nonamespace" => Ok(InstallPreflight::NamespaceUnconfigured),
            "noenroll" => Ok(InstallPreflight::EnrollmentUnsupported),
            "templateonupdate" => Ok(InstallPreflight::ConfigTemplateOnUpdate),
            "unknowntemplate" => Ok(InstallPreflight::UnknownConfigTemplate {
                id: "no-such-template".into(),
            }),
            _ => Ok(InstallPreflight::Proceed),
        }
    }

    async fn node_package_install(
        &mut self,
        req: crate::types::node::NodePackageRequest,
        pkg: &mut crate::request::PackageReader<'_>,
    ) -> Result<crate::types::node::NodePackageResponse, String> {
        use crate::types::node::{NodePackageRequest, NodePackageResponse};

        let NodePackageRequest::Install { target, .. } = req else {
            return Err("the install path must only see an install".to_string());
        };

        let mut payload = Vec::new();
        let mut chunk = Vec::new();
        while pkg
            .next_chunk(&mut chunk)
            .await
            .map_err(|e| format!("failed to read the payload: {e}"))?
        {
            payload.extend_from_slice(&chunk);
        }
        *RECEIVED_PACKAGE.lock().unwrap() = payload;

        match target.as_str() {
            "selfdisrupting" => Ok(NodePackageResponse::Accepted),
            "unhealthy" => Ok(NodePackageResponse::Failed(
                crate::types::node::NodePackageError::AppliedButUnhealthy {
                    disposition: crate::types::node::UnhealthyDisposition::RolledBack,
                    cause: "health check failed".into(),
                },
            )),
            _ => Ok(NodePackageResponse::Done),
        }
    }

    async fn exclusion_list(&mut self, list: Vec<NetworkListItem>) -> Result<(), String> {
        if list == crate::test::network_list_items() {
            Ok(())
        } else {
            Err("unexpected domain list".to_string())
        }
    }

    async fn watchlist(&mut self, list: Vec<NetworkListItem>) -> Result<(), String> {
        let mut expected = crate::test::network_list_items();
        expected.reverse();
        if list == expected {
            Ok(())
        } else {
            Err("unexpected watchlist".to_string())
        }
    }

    async fn update_config(&mut self) -> Result<(), String> {
        Ok(())
    }

    async fn delete_customer_data(
        &mut self,
        request: &CustomerDataDeletionRequest,
    ) -> Result<(), String> {
        let expected = CustomerDataDeletionRequest {
            id: DELETION_REQUEST_ID,
            host_fqdn: HOST_FQDN.to_string(),
        };
        if request == &expected {
            Ok(())
        } else {
            Err("unexpected customer-data deletion request".to_string())
        }
    }

    async fn update_traffic_filter_rules(
        &mut self,
        rules: &[crate::types::TrafficFilterRule],
    ) -> Result<(), String> {
        if rules.len() == 1 {
            Ok(())
        } else {
            Err("unexpected filtering rules".to_string())
        }
    }

    async fn internal_network_list(&mut self, list: HostNetworkGroup) -> Result<(), String> {
        if list.hosts == [IP_ADDR_1] {
            Ok(())
        } else {
            Err("unexpected internal network list".to_string())
        }
    }

    async fn time_series_generation_policy_list(
        &mut self,
        policies: &[crate::types::TimeSeriesGenerationPolicy],
    ) -> Result<(), String> {
        if policies == [time_series_generation_policy()] {
            Ok(())
        } else {
            Err("unexpected time-series generation policies".to_string())
        }
    }

    async fn tor_exit_node_list(&mut self, nodes: &[&str]) -> Result<(), String> {
        if nodes == ["192.168.1.1", "10.0.0.1"] {
            Ok(())
        } else {
            Err("unexpected tor exit node list".to_string())
        }
    }

    async fn trusted_domain_list(&mut self, domains: &[&str]) -> Result<(), String> {
        if domains == ["example.com", "test.org"] {
            Ok(())
        } else {
            Err("unexpected trusted domain list".to_string())
        }
    }

    async fn trusted_user_agent_list(&mut self, agents: &[&str]) -> Result<(), String> {
        if agents == ["Mozilla/5.0", "Chrome/91.0"] {
            Ok(())
        } else {
            Err("unexpected trusted user agent list".to_string())
        }
    }
}

#[cfg(all(feature = "client", feature = "server"))]
#[tokio::test]
async fn send_exclusion_list() {
    let test_env = TEST_ENV.lock().await;
    let (server_conn, _server_incoming, _client_conn, mut agent_incoming) = test_env.setup().await;

    let exclusion_list_to_send = crate::test::network_list_items();

    let mut handler = TestHandler;
    let client_handle = tokio::spawn(async move {
        let stream = agent_incoming.accept().await.unwrap();

        stream.run(&mut handler, |_| Ok(())).await
    });
    let server_res = server_conn
        .send_exclusion_list(&exclusion_list_to_send)
        .await;
    assert!(server_res.is_ok());
    let client_res = client_handle.await.unwrap();
    assert!(client_res.is_ok());

    test_env.teardown(&server_conn);
}

#[cfg(all(feature = "client", feature = "server"))]
#[tokio::test]
async fn send_watchlist() {
    let test_env = TEST_ENV.lock().await;
    let (server_conn, _server_incoming, _client_conn, mut agent_incoming) = test_env.setup().await;

    let mut watchlist_to_send = crate::test::network_list_items();
    watchlist_to_send.reverse();

    let mut handler = TestHandler;
    let client_handle = tokio::spawn(async move {
        let stream = agent_incoming.accept().await.unwrap();

        stream.run(&mut handler, |_| Ok(())).await
    });
    let server_res = server_conn.send_watchlist(&watchlist_to_send).await;
    assert!(server_res.is_ok());
    let client_res = client_handle.await.unwrap();
    assert!(client_res.is_ok());

    test_env.teardown(&server_conn);
}

#[cfg(all(feature = "client", feature = "server"))]
#[tokio::test]
async fn send_config_update_cmd() {
    let test_env = TEST_ENV.lock().await;
    let (server_conn, _server_incoming, _client_conn, mut agent_incoming) = test_env.setup().await;

    let mut handler = TestHandler;
    let client_handle = tokio::spawn(async move {
        let stream = agent_incoming.accept().await.unwrap();

        stream.run(&mut handler, |_| Ok(())).await
    });
    let server_res = server_conn.send_config_update_cmd().await;
    assert!(server_res.is_ok());
    let client_res = client_handle.await.unwrap();
    assert!(client_res.is_ok());

    test_env.teardown(&server_conn);
}

#[cfg(all(feature = "client", feature = "server"))]
#[tokio::test]
async fn send_delete_customer_data_cmd() {
    let test_env = TEST_ENV.lock().await;
    let (server_conn, _server_incoming, _client_conn, mut agent_incoming) = test_env.setup().await;

    let mut handler = TestHandler;
    let client_handle = tokio::spawn(async move {
        let stream = agent_incoming.accept().await.unwrap();

        stream.run(&mut handler, |_| Ok(())).await
    });
    let request = CustomerDataDeletionRequest {
        id: DELETION_REQUEST_ID,
        host_fqdn: HOST_FQDN.to_string(),
    };
    let server_res = server_conn.send_delete_customer_data_cmd(&request).await;
    assert!(server_res.is_ok());
    let client_res = client_handle.await.unwrap();
    assert!(client_res.is_ok());

    test_env.teardown(&server_conn);
}

/// A request to an Unsupervised Engine, as the agent handler received
/// it.
#[cfg(all(feature = "client", feature = "server"))]
#[derive(Debug, PartialEq)]
enum EngineRequest {
    TrainModel(crate::types::TrainModelRequest),
    CloneModel(crate::types::CloneModelRequest),
    CancelRun(u32),
    RunDetectorOnce(i32),
    SignatureRules(crate::types::SignatureRules),
}

/// An agent handler that records each Unsupervised Engine request and
/// answers it with `answer`.
#[cfg(all(feature = "client", feature = "server"))]
struct EngineHandler {
    answer: Result<(), String>,
    received: Vec<EngineRequest>,
}

#[cfg(all(feature = "client", feature = "server"))]
#[async_trait::async_trait]
impl crate::request::Handler for EngineHandler {
    async fn train_model(
        &mut self,
        request: &crate::types::TrainModelRequest,
    ) -> Result<(), String> {
        self.received
            .push(EngineRequest::TrainModel(request.clone()));
        self.answer.clone()
    }

    async fn clone_model(
        &mut self,
        request: &crate::types::CloneModelRequest,
    ) -> Result<(), String> {
        self.received
            .push(EngineRequest::CloneModel(request.clone()));
        self.answer.clone()
    }

    async fn cancel_run(&mut self, run_id: u32) -> Result<(), String> {
        self.received.push(EngineRequest::CancelRun(run_id));
        self.answer.clone()
    }

    async fn run_detector_once(&mut self, detector_id: i32) -> Result<(), String> {
        self.received
            .push(EngineRequest::RunDetectorOnce(detector_id));
        self.answer.clone()
    }

    async fn signature_rules(&mut self, rules: crate::types::SignatureRules) -> Result<(), String> {
        self.received.push(EngineRequest::SignatureRules(rules));
        self.answer.clone()
    }
}

#[cfg(all(feature = "client", feature = "server"))]
fn train_model_request() -> crate::types::TrainModelRequest {
    crate::types::TrainModelRequest {
        run_id: 7,
        model: "http-baseline".to_string(),
        definition: concat!(
            "raw_event_kind = \"http\"\n",
            "method = \"prefix\"\n",
            "sources = [\"piglet.node2.example.com\"]\n",
            "window_start = \"2026-10-14T00:00:00Z\"\n",
            "window_end = \"2026-10-21T00:00:00Z\"\n",
            "\n",
            "[data_store]\n",
            "address = \"10.0.0.5:38371\"\n",
            "server_name = \"001.giganto.node1.example.com\"\n",
        )
        .to_string(),
    }
}

#[cfg(all(feature = "client", feature = "server"))]
fn clone_model_request() -> crate::types::CloneModelRequest {
    crate::types::CloneModelRequest {
        run_id: u32::MAX,
        source: "http-baseline".to_string(),
        target_name: "http-baseline-copy".to_string(),
        strip_events: true,
    }
}

/// Sends each Unsupervised Engine request, and each signature rule push
/// of `test::signature_rules()` to a Semi-supervised Engine, through
/// `ServerHandle` to an agent served by `handler`, and returns the
/// results the manager saw with the handler afterwards.
#[cfg(all(feature = "client", feature = "server"))]
async fn engine_requests_roundtrip<H>(
    mut handler: H,
) -> (Vec<Result<(), crate::session::SessionError>>, H)
where
    H: crate::request::Handler + 'static,
{
    let test_env = TEST_ENV.lock().await;
    let (server_conn, _server_incoming, _client_conn, mut agent_incoming) = test_env.setup().await;

    let client_handle = tokio::spawn(async move {
        // One stream per request.
        for _ in 0..7 {
            let stream = agent_incoming.accept().await.unwrap();
            stream.run(&mut handler, |_| Ok(())).await.unwrap();
        }
        handler
    });

    let mut results = vec![
        server_conn.send_train_model(&train_model_request()).await,
        server_conn.send_clone_model(&clone_model_request()).await,
        server_conn.send_cancel_run(7).await,
        server_conn.send_run_detector_once(-3).await,
        server_conn.send_run_detector_once(i32::MAX).await,
    ];
    for rules in crate::test::signature_rules() {
        results.push(server_conn.send_signature_rules(&rules).await);
    }
    let handler = client_handle.await.unwrap();

    test_env.teardown(&server_conn);
    (results, handler)
}

#[cfg(all(feature = "client", feature = "server"))]
fn expected_engine_requests() -> Vec<EngineRequest> {
    vec![
        EngineRequest::TrainModel(train_model_request()),
        EngineRequest::CloneModel(clone_model_request()),
        EngineRequest::CancelRun(7),
        EngineRequest::RunDetectorOnce(-3),
        EngineRequest::RunDetectorOnce(i32::MAX),
    ]
    .into_iter()
    .chain(
        crate::test::signature_rules()
            .into_iter()
            .map(EngineRequest::SignatureRules),
    )
    .collect()
}

#[cfg(all(feature = "client", feature = "server"))]
#[tokio::test]
async fn send_engine_requests_returns_handler_ok() {
    let handler = EngineHandler {
        answer: Ok(()),
        received: Vec::new(),
    };
    let (results, handler) = engine_requests_roundtrip(handler).await;

    for result in results {
        assert!(result.is_ok(), "unexpected error: {result:?}");
    }
    assert_eq!(handler.received, expected_engine_requests());
}

#[cfg(all(feature = "client", feature = "server"))]
#[tokio::test]
async fn send_engine_requests_returns_handler_error_as_string() {
    const REASON: &str = "another run is in progress";

    let handler = EngineHandler {
        answer: Err(REASON.to_string()),
        received: Vec::new(),
    };
    let (results, handler) = engine_requests_roundtrip(handler).await;

    for result in results {
        let error = result.unwrap_err();
        assert_eq!(
            match &error {
                crate::session::SessionError::RemoteRejection(reason) => Some(reason.as_str()),
                _ => None,
            },
            Some(REASON)
        );
    }
    assert_eq!(handler.received, expected_engine_requests());
}

#[cfg(all(feature = "client", feature = "server"))]
#[tokio::test]
async fn send_engine_requests_default_not_supported() {
    struct DefaultHandler;

    #[async_trait::async_trait]
    impl crate::request::Handler for DefaultHandler {}

    let (results, _) = engine_requests_roundtrip(DefaultHandler).await;

    for result in results {
        let error = result.unwrap_err();
        assert_eq!(
            match &error {
                crate::session::SessionError::RemoteRejection(reason) => Some(reason.as_str()),
                _ => None,
            },
            Some("not supported")
        );
    }
}

#[cfg(all(feature = "client", feature = "server"))]
#[tokio::test]
async fn send_filtering_rules() {
    let test_env = TEST_ENV.lock().await;
    let (server_conn, _server_incoming, _client_conn, mut agent_incoming) = test_env.setup().await;

    let filtering_rules_to_send = vec![(
        "0.0.0.0/0".parse::<IpNet>().unwrap(),
        Some(vec![80]),
        Some(vec![6]),
    )];

    let mut handler = TestHandler;
    let client_handle = tokio::spawn(async move {
        let stream = agent_incoming.accept().await.unwrap();

        stream.run(&mut handler, |_| Ok(())).await
    });
    let server_res = server_conn
        .send_filtering_rules(&filtering_rules_to_send)
        .await;
    assert!(server_res.is_ok());
    let client_res = client_handle.await.unwrap();
    assert!(client_res.is_ok());

    test_env.teardown(&server_conn);
}

#[cfg(all(feature = "client", feature = "server"))]
#[tokio::test]
async fn send_internal_network_list() {
    let test_env = TEST_ENV.lock().await;
    let (server_conn, _server_incoming, _client_conn, mut agent_incoming) = test_env.setup().await;

    let internal_network_list_to_send = HostNetworkGroup {
        hosts: vec![IP_ADDR_1],
        networks: vec![],
        ip_ranges: vec![],
    };

    let mut handler = TestHandler;
    let client_handle = tokio::spawn(async move {
        let stream = agent_incoming.accept().await.unwrap();

        stream.run(&mut handler, |_| Ok(())).await
    });
    let server_res = server_conn
        .send_internal_network_list(&internal_network_list_to_send)
        .await;
    assert!(server_res.is_ok());
    let client_res = client_handle.await.unwrap();
    assert!(client_res.is_ok());

    test_env.teardown(&server_conn);
}

#[cfg(all(feature = "client", feature = "server"))]
#[tokio::test]
async fn send_time_series_generation_policies() {
    let test_env = TEST_ENV.lock().await;
    let (server_conn, _server_incoming, _client_conn, mut agent_incoming) = test_env.setup().await;

    let policies_to_send = vec![time_series_generation_policy()];

    let mut handler = TestHandler;
    let client_handle = tokio::spawn(async move {
        let stream = agent_incoming.accept().await.unwrap();

        stream.run(&mut handler, |_| Ok(())).await
    });
    let server_res = server_conn
        .send_time_series_generation_policies(&policies_to_send)
        .await;
    assert!(server_res.is_ok());
    let client_res = client_handle.await.unwrap();
    assert!(client_res.is_ok());

    test_env.teardown(&server_conn);
}

#[cfg(all(feature = "client", feature = "server"))]
#[tokio::test]
async fn send_tor_exit_node_list() {
    let test_env = TEST_ENV.lock().await;
    let (server_conn, _server_incoming, _client_conn, mut agent_incoming) = test_env.setup().await;

    let tor_exit_node_list_to_send = vec!["192.168.1.1".to_string(), "10.0.0.1".to_string()];

    let mut handler = TestHandler;
    let client_handle = tokio::spawn(async move {
        let stream = agent_incoming.accept().await.unwrap();

        stream.run(&mut handler, |_| Ok(())).await
    });
    let server_res = server_conn
        .send_tor_exit_node_list(&tor_exit_node_list_to_send)
        .await;
    assert!(server_res.is_ok());
    let client_res = client_handle.await.unwrap();
    assert!(client_res.is_ok());

    test_env.teardown(&server_conn);
}

#[cfg(all(feature = "client", feature = "server"))]
#[tokio::test]
async fn send_trusted_domain_list() {
    let test_env = TEST_ENV.lock().await;
    let (server_conn, _server_incoming, _client_conn, mut agent_incoming) = test_env.setup().await;

    let trusted_domain_list_to_send = vec!["example.com".to_string(), "test.org".to_string()];

    let mut handler = TestHandler;
    let client_handle = tokio::spawn(async move {
        let stream = agent_incoming.accept().await.unwrap();

        stream.run(&mut handler, |_| Ok(())).await
    });
    let server_res = server_conn
        .send_trusted_domain_list(&trusted_domain_list_to_send)
        .await;
    assert!(server_res.is_ok());
    let client_res = client_handle.await.unwrap();
    assert!(client_res.is_ok());

    test_env.teardown(&server_conn);
}

#[cfg(all(feature = "client", feature = "server"))]
#[tokio::test]
async fn send_trusted_user_agent_list() {
    let test_env = TEST_ENV.lock().await;
    let (server_conn, _server_incoming, _client_conn, mut agent_incoming) = test_env.setup().await;

    let trusted_user_agent_list_to_send =
        vec!["Mozilla/5.0".to_string(), "Chrome/91.0".to_string()];

    let mut handler = TestHandler;
    let client_handle = tokio::spawn(async move {
        let stream = agent_incoming.accept().await.unwrap();

        stream.run(&mut handler, |_| Ok(())).await
    });
    let server_res = server_conn
        .send_trusted_user_agent_list(&trusted_user_agent_list_to_send)
        .await;
    assert!(server_res.is_ok());
    let client_res = client_handle.await.unwrap();
    assert!(client_res.is_ok());

    test_env.teardown(&server_conn);
}

// ── node feature-family round-trip tests ──────────────────────

#[cfg(all(feature = "client", feature = "server"))]
#[tokio::test]
async fn node_service() {
    use crate::types::node::{NodeServiceRequest, NodeServiceResponse};

    let test_env = TEST_ENV.lock().await;
    let (server_conn, _server_incoming, _client_conn, mut agent_incoming) = test_env.setup().await;

    let mut handler = TestHandler;
    let client_handle = tokio::spawn(async move {
        let stream = agent_incoming.accept().await.unwrap();
        stream.run(&mut handler, |_| Ok(())).await
    });

    let req = NodeServiceRequest::Status {
        service: "nginx".into(),
    };
    let resp = server_conn.node_service(req).await.unwrap();
    assert_eq!(resp, NodeServiceResponse::Status { active: true });

    let client_res = client_handle.await.unwrap();
    assert!(client_res.is_ok());

    test_env.teardown(&server_conn);
}

#[cfg(all(feature = "client", feature = "server"))]
#[tokio::test]
async fn node_network_interface() {
    use crate::types::node::{NodeNetworkInterfaceRequest, NodeNetworkInterfaceResponse};

    let test_env = TEST_ENV.lock().await;
    let (server_conn, _server_incoming, _client_conn, mut agent_incoming) = test_env.setup().await;

    let mut handler = TestHandler;
    let client_handle = tokio::spawn(async move {
        let stream = agent_incoming.accept().await.unwrap();
        stream.run(&mut handler, |_| Ok(())).await
    });

    let req = NodeNetworkInterfaceRequest::List {
        prefix: Some("eth".into()),
    };
    let resp = server_conn.node_network_interface(req).await.unwrap();
    assert_eq!(
        resp,
        NodeNetworkInterfaceResponse::List {
            devices: vec!["eth0".into(), "eth1".into()],
        }
    );

    let client_res = client_handle.await.unwrap();
    assert!(client_res.is_ok());

    test_env.teardown(&server_conn);
}

#[cfg(all(feature = "client", feature = "server"))]
#[tokio::test]
async fn node_hostname() {
    use crate::types::node::{NodeHostnameRequest, NodeHostnameResponse};

    let test_env = TEST_ENV.lock().await;
    let (server_conn, _server_incoming, _client_conn, mut agent_incoming) = test_env.setup().await;

    let mut handler = TestHandler;
    let client_handle = tokio::spawn(async move {
        let stream = agent_incoming.accept().await.unwrap();
        stream.run(&mut handler, |_| Ok(())).await
    });

    let req = NodeHostnameRequest::Get;
    let resp = server_conn.node_hostname(req).await.unwrap();
    assert_eq!(
        resp,
        NodeHostnameResponse::Get {
            hostname: "test-node".into(),
        }
    );

    let client_res = client_handle.await.unwrap();
    assert!(client_res.is_ok());

    test_env.teardown(&server_conn);
}

#[cfg(all(feature = "client", feature = "server"))]
#[tokio::test]
async fn node_time_sync() {
    use crate::types::node::{NodeTimeSyncRequest, NodeTimeSyncResponse};

    let test_env = TEST_ENV.lock().await;
    let (server_conn, _server_incoming, _client_conn, mut agent_incoming) = test_env.setup().await;

    let mut handler = TestHandler;
    let client_handle = tokio::spawn(async move {
        let stream = agent_incoming.accept().await.unwrap();
        stream.run(&mut handler, |_| Ok(())).await
    });

    let req = NodeTimeSyncRequest::Set {
        servers: vec!["0.pool.ntp.org".into()],
    };
    let resp = server_conn.node_time_sync(req).await.unwrap();
    assert_eq!(resp, NodeTimeSyncResponse::Done);

    let client_res = client_handle.await.unwrap();
    assert!(client_res.is_ok());

    test_env.teardown(&server_conn);
}

#[cfg(all(feature = "client", feature = "server"))]
#[tokio::test]
async fn node_hosts() {
    use crate::types::node::{
        NodeHostsConflict, NodeHostsEntry, NodeHostsRequest, NodeHostsResponse,
    };

    fn request() -> NodeHostsRequest {
        NodeHostsRequest::Replace {
            entries: vec![NodeHostsEntry {
                host: "sensor".into(),
                address: Some("192.0.2.1".parse().unwrap()),
                names: vec!["sensor.example.com".into()],
            }],
        }
    }
    fn response() -> NodeHostsResponse {
        NodeHostsResponse::Done {
            conflicts: vec![NodeHostsConflict {
                name: "sensor.example.com".into(),
                existing: "2001:db8::1".parse().unwrap(),
                requested: "192.0.2.1".parse().unwrap(),
            }],
        }
    }
    struct HostsHandler;
    #[async_trait::async_trait]
    impl crate::request::Handler for HostsHandler {
        async fn node_hosts(&mut self, req: NodeHostsRequest) -> Result<NodeHostsResponse, String> {
            if req == (NodeHostsRequest::Replace { entries: vec![] }) {
                return Err("host table is read-only".into());
            }
            assert_eq!(req, request());
            Ok(response())
        }
    }

    let env = TEST_ENV.lock().await;
    let (server, _requests, _agent, mut incoming) = env.setup().await;
    let task = tokio::spawn(async move {
        for _ in 0..3 {
            incoming
                .accept()
                .await
                .unwrap()
                .run(&mut HostsHandler, |command| {
                    assert_eq!(command.service_id(), crate::service_id::NODE_HOSTS_REPLACE);
                    Ok(())
                })
                .await
                .unwrap();
        }
    });
    assert_eq!(server.node_hosts(request()).await.unwrap(), response());
    assert!(
        matches!(server.node_hosts(NodeHostsRequest::Replace { entries: vec![] }).await,
        Err(crate::session::SessionError::RemoteRejection(reason)) if reason == "host table is read-only")
    );
    let invalid = NodeHostsRequest::Replace {
        entries: vec![NodeHostsEntry {
            host: "bad#name".into(),
            address: None,
            names: vec![],
        }],
    };
    let expected = invalid.validate().unwrap_err().to_string();
    assert!(matches!(server.node_hosts(invalid).await,
        Err(crate::session::SessionError::RemoteRejection(reason)) if reason == expected));
    task.await.unwrap();
    env.teardown(&server);
}

#[tokio::test]
async fn node_hosts_manual_and_node_only_dispatch() {
    use crate::{
        auth::{AuthorizationContext, AuthorizerV2Adapter, NoopAuthorizer, PeerContext},
        session::AgentRequest,
        types::node::{NodeHostsRequest, NodeHostsResponse},
    };

    struct NodeOnly;
    #[async_trait::async_trait]
    impl crate::request::NodeHandler for NodeOnly {
        async fn node_hosts(
            &mut self,
            request: NodeHostsRequest,
        ) -> Result<NodeHostsResponse, String> {
            assert_eq!(request, NodeHostsRequest::Replace { entries: vec![] });
            Ok(NodeHostsResponse::Done { conflicts: vec![] })
        }
    }

    let env = TEST_ENV.lock().await;
    for node_only in [false, true] {
        let (server, _requests, _agent, mut incoming) = env.setup().await;
        let task = tokio::spawn(async move {
            let mut stream = incoming.accept().await.unwrap();
            if node_only {
                let context = AuthorizationContext::from_peer_context(&PeerContext::new("manager"));
                stream
                    .run_node_authorized(
                        &mut NodeOnly,
                        &context,
                        &AuthorizerV2Adapter::new(NoopAuthorizer),
                    )
                    .await
                    .unwrap();
            } else {
                let Some(AgentRequest::Hosts { request, reply }) = stream.next().await.unwrap()
                else {
                    panic!("expected node.hosts");
                };
                assert_eq!(request, NodeHostsRequest::Replace { entries: vec![] });
                request.validate().unwrap();
                reply
                    .respond(Ok(NodeHostsResponse::Done { conflicts: vec![] }))
                    .await
                    .unwrap();
                stream.finish().unwrap();
            }
        });
        assert_eq!(
            server
                .node_hosts(NodeHostsRequest::Replace { entries: vec![] })
                .await
                .unwrap(),
            NodeHostsResponse::Done { conflicts: vec![] }
        );
        task.await.unwrap();
        env.teardown(&server);
    }
}

#[cfg(all(feature = "client", feature = "server"))]
#[tokio::test]
async fn node_logging() {
    use crate::types::node::{NodeLoggingRequest, NodeLoggingResponse};

    let test_env = TEST_ENV.lock().await;
    let (server_conn, _server_incoming, _client_conn, mut agent_incoming) = test_env.setup().await;

    let mut handler = TestHandler;
    let client_handle = tokio::spawn(async move {
        let stream = agent_incoming.accept().await.unwrap();
        stream.run(&mut handler, |_| Ok(())).await
    });

    let req = NodeLoggingRequest::Get;
    let resp = server_conn.node_logging(req).await.unwrap();
    assert_eq!(resp, NodeLoggingResponse::Done);

    let client_res = client_handle.await.unwrap();
    assert!(client_res.is_ok());

    test_env.teardown(&server_conn);
}

#[cfg(all(feature = "client", feature = "server"))]
#[tokio::test]
async fn node_remote_access() {
    use crate::types::node::{
        NodeRemoteAccessConfig, NodeRemoteAccessRequest, NodeRemoteAccessResponse,
    };

    let test_env = TEST_ENV.lock().await;
    let (server_conn, _server_incoming, _client_conn, mut agent_incoming) = test_env.setup().await;

    let mut handler = TestHandler;
    let client_handle = tokio::spawn(async move {
        let stream = agent_incoming.accept().await.unwrap();
        stream.run(&mut handler, |_| Ok(())).await
    });

    let req = NodeRemoteAccessRequest::Set {
        config: NodeRemoteAccessConfig { port: 22 },
    };
    let resp = server_conn.node_remote_access(req).await.unwrap();
    assert_eq!(resp, NodeRemoteAccessResponse::Done);

    let client_res = client_handle.await.unwrap();
    assert!(client_res.is_ok());

    test_env.teardown(&server_conn);
}

#[cfg(all(feature = "client", feature = "server"))]
#[tokio::test]
async fn node_power() {
    use crate::server::node::NodePowerOutcome;
    use crate::types::node::{NodePowerRequest, NodePowerResponse};

    let test_env = TEST_ENV.lock().await;
    let (server_conn, _server_incoming, _client_conn, mut agent_incoming) = test_env.setup().await;

    let mut handler = TestHandler;
    let client_handle = tokio::spawn(async move {
        let stream = agent_incoming.accept().await.unwrap();
        stream.run(&mut handler, |_| Ok(())).await
    });

    let req = NodePowerRequest::GracefulReboot;
    let resp = server_conn.node_power(req).await.unwrap();
    assert!(matches!(
        resp,
        NodePowerOutcome::Response(NodePowerResponse::Initiated)
    ));

    let client_res = client_handle.await.unwrap();
    assert!(client_res.is_ok());

    test_env.teardown(&server_conn);
}

#[cfg(all(feature = "client", feature = "server"))]
#[tokio::test]
async fn node_observation() {
    use crate::types::node::{NodeObservationRequest, NodeObservationResponse};

    let test_env = TEST_ENV.lock().await;
    let (server_conn, _server_incoming, _client_conn, mut agent_incoming) = test_env.setup().await;

    let mut handler = TestHandler;
    let client_handle = tokio::spawn(async move {
        let stream = agent_incoming.accept().await.unwrap();
        stream.run(&mut handler, |_| Ok(())).await
    });

    let req = NodeObservationRequest::ResourceUsage;
    let resp = server_conn.node_observation(req).await.unwrap();
    assert_eq!(
        resp,
        NodeObservationResponse::ResourceUsage {
            hostname: "test-host".into(),
            resource_usage: ResourceUsage {
                cpu_usage: 0.5,
                total_memory: 100,
                used_memory: 50,
                disk_used_bytes: 500,
                disk_available_bytes: 500,
            },
        }
    );

    let client_res = client_handle.await.unwrap();
    assert!(client_res.is_ok());

    test_env.teardown(&server_conn);
}

#[cfg(all(feature = "client", feature = "server"))]
#[tokio::test]
async fn node_version() {
    use crate::types::node::{NodeVersionRequest, NodeVersionResponse};

    let test_env = TEST_ENV.lock().await;
    let (server_conn, _server_incoming, _client_conn, mut agent_incoming) = test_env.setup().await;

    let mut handler = TestHandler;
    let client_handle = tokio::spawn(async move {
        let stream = agent_incoming.accept().await.unwrap();
        stream.run(&mut handler, |_| Ok(())).await
    });

    let req = NodeVersionRequest::Get;
    let resp = server_conn.node_version(req).await.unwrap();
    assert_eq!(
        resp,
        NodeVersionResponse::Get {
            os_version: "22.04".into(),
            product_version: "1.0.0".into(),
        }
    );

    let client_res = client_handle.await.unwrap();
    assert!(client_res.is_ok());

    test_env.teardown(&server_conn);
}

// ── node.package manager tests ───────────────────────────────

/// The payload the agent-side test handler last received.  The
/// install tests hold the `TEST_ENV` lock, so they observe it one
/// at a time.
#[cfg(all(feature = "client", feature = "server"))]
static RECEIVED_PACKAGE: std::sync::Mutex<Vec<u8>> = std::sync::Mutex::new(Vec::new());

/// A `PackageState` in the given lifecycle.
#[cfg(all(feature = "client", feature = "server"))]
fn package_state(lifecycle: crate::types::node::Lifecycle) -> crate::types::node::PackageState {
    crate::types::node::PackageState {
        version: "1.2.3".into(),
        commit: "0123456789abcdef".into(),
        lifecycle,
        bound_addrs: vec![],
        privilege_profile: None,
        managed_config_digest: None,
        managed_config_listen_port: None,
    }
}

/// The managed config the `ApplyConfig` harness tests send, which the
/// test agent checks arrived unchanged.
#[cfg(all(feature = "client", feature = "server"))]
fn apply_config_config() -> crate::types::node::ManagedConfig {
    crate::types::node::ManagedConfig {
        toml: Some("listen_port = 8443\n".into()),
        secrets: vec![crate::types::node::ManagedSecret {
            name: "tls.key".into(),
            content: vec![0x00, 0xff, 0x10],
        }],
    }
}

/// Two installed entries that differ only in `instance`.
#[cfg(all(feature = "client", feature = "server"))]
fn installed_pair() -> Vec<crate::types::node::InstalledPackage> {
    use crate::types::node::{InstalledPackage, Lifecycle};

    vec![
        InstalledPackage {
            target: "sensor".into(),
            instance: Some(1),
            state: package_state(Lifecycle::Running),
        },
        InstalledPackage {
            target: "sensor".into(),
            instance: Some(2),
            state: package_state(Lifecycle::Stopped),
        },
    ]
}

/// The material the enroll test handler mints.
#[cfg(all(feature = "client", feature = "server"))]
fn enroll_material() -> crate::types::node::BootstrapMaterial {
    crate::types::node::BootstrapMaterial {
        role_id: "sensor-installer".into(),
        wrapped_secret_id: "s.9f3c1b".into(),
        ca_anchor: vec![0x30, 0x82, 0x01, 0x0a],
        expires_at: "2026-01-02T03:04:05.123456789Z"
            .parse()
            .expect("literal is a valid timestamp"),
        bootstrap_artifact: br#"{"registration_id":"sensor-7f2a"}"#.to_vec(),
    }
}

/// Builds a `Register` request for the identity the test handler
/// serves.
#[cfg(all(feature = "client", feature = "server"))]
fn enroll_register() -> crate::types::node::NodeEnrollRequest {
    use std::time::Duration;

    use crate::types::node::{CertGroup, DeliveryMode, NodeEnrollRequest, ReloadHook, ServiceSpec};

    NodeEnrollRequest::Register {
        service_name: "sensor".into(),
        delivery_mode: DeliveryMode::RemoteBootstrap,
        host: "host01".into(),
        instance: Some(1),
        spec: ServiceSpec {
            component: "sensor".into(),
            service_name: "sensor".into(),
            reload: ReloadHook("reload-sensor".into()),
            cert_group: Some(CertGroup("internal".into())),
        },
        wrap_ttl: Duration::from_mins(10),
        idempotency_key: "idem-1".into(),
    }
}

/// Builds an `Install` request for `target` whose payload is
/// `size` bytes long.
#[cfg(all(feature = "client", feature = "server"))]
fn install_request(target: &str, size: u64) -> crate::types::node::NodePackageRequest {
    use crate::types::node::{FailurePolicy, NodePackageRequest};

    NodePackageRequest::Install {
        target: target.into(),
        instance: Some(1),
        version: "1.2.3".into(),
        commit: "0123456789abcdef".into(),
        size,
        idempotency_key: "idem-1".into(),
        bootstrap_material: None,
        on_failure: FailurePolicy::Rollback,
        bind_addrs: None,
        config_template: None,
        privilege_profile: None,
        managed_config: None,
    }
}

/// A payload of `len` bytes with a recognizable pattern.
#[cfg(all(feature = "client", feature = "server"))]
fn payload(len: usize) -> Vec<u8> {
    (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect()
}

fn spawn_agent(
    mut incoming: crate::session::AgentIncoming,
) -> tokio::task::JoinHandle<Result<(), crate::session::AgentRunError>> {
    tokio::spawn(async move {
        let stream = incoming.accept().await.unwrap();
        stream.run(&mut TestHandler, |_| Ok(())).await
    })
}

/// `Register` round-trips through `ServerHandle::node_enroll` and
/// brings back the granted material.
#[cfg(all(feature = "client", feature = "server"))]
#[tokio::test]
async fn node_enroll_register() {
    use crate::types::node::NodeEnrollResponse;

    let test_env = TEST_ENV.lock().await;
    let (server_conn, _server_incoming, _client_conn, agent_incoming) = test_env.setup().await;

    let client_handle = spawn_agent(agent_incoming);

    let resp = server_conn.node_enroll(enroll_register()).await.unwrap();
    assert_eq!(resp, NodeEnrollResponse::Material(enroll_material()));

    let NodeEnrollResponse::Material(material) = resp else {
        panic!("expected a Material response");
    };
    assert_eq!(material.expires_at, enroll_material().expires_at);

    let client_res = client_handle.await.unwrap();
    assert!(client_res.is_ok());

    test_env.teardown(&server_conn);
}

/// `Deregister` round-trips through `ServerHandle::node_enroll`.
#[cfg(all(feature = "client", feature = "server"))]
#[tokio::test]
async fn node_enroll_deregister() {
    use crate::types::node::{NodeEnrollRequest, NodeEnrollResponse};

    let test_env = TEST_ENV.lock().await;
    let (server_conn, _server_incoming, _client_conn, agent_incoming) = test_env.setup().await;

    let client_handle = spawn_agent(agent_incoming);

    let resp = server_conn
        .node_enroll(NodeEnrollRequest::Deregister {
            service_name: "sensor".into(),
            host: "host01".into(),
            instance: Some(1),
            idempotency_key: "idem-1".into(),
        })
        .await
        .unwrap();
    assert_eq!(resp, NodeEnrollResponse::Done);

    let client_res = client_handle.await.unwrap();
    assert!(client_res.is_ok());

    test_env.teardown(&server_conn);
}

/// A wrong-host teardown comes back as a typed refusal on the
/// success channel rather than as an error, so the caller
/// classifies it by matching instead of parsing a string.
#[cfg(all(feature = "client", feature = "server"))]
#[tokio::test]
async fn node_enroll_typed_failure() {
    use crate::types::node::{NodeEnrollError, NodeEnrollRequest, NodeEnrollResponse};

    let test_env = TEST_ENV.lock().await;
    let (server_conn, _server_incoming, _client_conn, agent_incoming) = test_env.setup().await;

    let client_handle = spawn_agent(agent_incoming);

    let resp = server_conn
        .node_enroll(NodeEnrollRequest::Deregister {
            service_name: "sensor".into(),
            host: "other-host".into(),
            instance: Some(1),
            idempotency_key: "idem-1".into(),
        })
        .await
        .expect("a typed refusal is success-shaped on the wire");
    assert_eq!(
        resp,
        NodeEnrollResponse::Failed(NodeEnrollError::ServiceHostMismatch)
    );
    assert_eq!(resp.retry_after(), None);
    assert!(!resp.leaves_teardown_owed());

    let client_res = client_handle.await.unwrap();
    assert!(client_res.is_ok());

    test_env.teardown(&server_conn);
}

/// `Remove` round-trips through `ServerHandle::node_package`.
#[cfg(all(feature = "client", feature = "server"))]
#[tokio::test]
async fn node_package_remove() {
    use crate::types::node::{NodePackageRequest, NodePackageResponse};

    let test_env = TEST_ENV.lock().await;
    let (server_conn, _server_incoming, _client_conn, agent_incoming) = test_env.setup().await;

    let client_handle = spawn_agent(agent_incoming);

    let resp = server_conn
        .node_package(NodePackageRequest::Remove {
            target: "sensor".into(),
            instance: Some(1),
            idempotency_key: "idem-1".into(),
        })
        .await
        .unwrap();
    assert_eq!(resp, NodePackageResponse::Done);

    let client_res = client_handle.await.unwrap();
    assert!(client_res.is_ok());

    test_env.teardown(&server_conn);
}

/// `ListInstalled` round-trips through `ServerHandle::node_package`,
/// carrying two entries that differ only in `instance`.
#[cfg(all(feature = "client", feature = "server"))]
#[tokio::test]
async fn node_package_list_installed() {
    use crate::types::node::{NodePackageRequest, NodePackageResponse};

    let test_env = TEST_ENV.lock().await;
    let (server_conn, _server_incoming, _client_conn, agent_incoming) = test_env.setup().await;

    let client_handle = spawn_agent(agent_incoming);

    let resp = server_conn
        .node_package(NodePackageRequest::ListInstalled)
        .await
        .unwrap();
    assert_eq!(resp, NodePackageResponse::Installed(installed_pair()));

    let client_res = client_handle.await.unwrap();
    assert!(client_res.is_ok());

    test_env.teardown(&server_conn);
}

/// `Status` round-trips through `ServerHandle::node_package`.
#[cfg(all(feature = "client", feature = "server"))]
#[tokio::test]
async fn node_package_status() {
    use crate::types::node::{Lifecycle, NodePackageRequest, NodePackageResponse};

    let test_env = TEST_ENV.lock().await;
    let (server_conn, _server_incoming, _client_conn, agent_incoming) = test_env.setup().await;

    let client_handle = spawn_agent(agent_incoming);

    let resp = server_conn
        .node_package(NodePackageRequest::Status {
            target: "sensor".into(),
            instance: Some(1),
        })
        .await
        .unwrap();
    assert_eq!(
        resp,
        NodePackageResponse::State(package_state(Lifecycle::Running))
    );

    let client_res = client_handle.await.unwrap();
    assert!(client_res.is_ok());

    test_env.teardown(&server_conn);
}

/// A `Proceed` install streams the payload and returns the
/// agent's terminal response.
#[cfg(all(feature = "client", feature = "server"))]
#[tokio::test]
async fn node_package_install_proceed() {
    use crate::server::node::InstallOutcome;
    use crate::types::node::NodePackageResponse;

    let test_env = TEST_ENV.lock().await;
    let (server_conn, _server_incoming, _client_conn, agent_incoming) = test_env.setup().await;

    RECEIVED_PACKAGE.lock().unwrap().clear();
    let client_handle = spawn_agent(agent_incoming);

    // Not a multiple of the sender's chunk size.
    let pkg = payload(150_000);
    let outcome = server_conn
        .node_package_install(
            install_request("sensor", u64::try_from(pkg.len()).unwrap()),
            pkg.as_slice(),
        )
        .await
        .unwrap();
    assert_eq!(
        outcome,
        InstallOutcome::Applied(NodePackageResponse::Done),
        "a completed install returns the agent's terminal response"
    );
    assert_eq!(*RECEIVED_PACKAGE.lock().unwrap(), pkg);

    let client_res = client_handle.await.unwrap();
    assert!(client_res.is_ok());

    test_env.teardown(&server_conn);
}

/// A self-disrupting apply answers `Accepted`, which the manager
/// treats as terminal.
#[cfg(all(feature = "client", feature = "server"))]
#[tokio::test]
async fn node_package_install_accepted_is_terminal() {
    use crate::server::node::InstallOutcome;
    use crate::types::node::NodePackageResponse;

    let test_env = TEST_ENV.lock().await;
    let (server_conn, _server_incoming, _client_conn, agent_incoming) = test_env.setup().await;

    RECEIVED_PACKAGE.lock().unwrap().clear();
    let client_handle = spawn_agent(agent_incoming);

    let pkg = payload(4_096);
    let outcome = server_conn
        .node_package_install(
            install_request("selfdisrupting", u64::try_from(pkg.len()).unwrap()),
            pkg.as_slice(),
        )
        .await
        .unwrap();
    assert_eq!(
        outcome,
        InstallOutcome::Applied(NodePackageResponse::Accepted)
    );

    let client_res = client_handle.await.unwrap();
    assert!(client_res.is_ok());

    test_env.teardown(&server_conn);
}

/// An `AlreadyApplied` verdict ends the exchange with no bytes
/// sent.
#[cfg(all(feature = "client", feature = "server"))]
#[tokio::test]
async fn node_package_install_already_applied() {
    use crate::server::node::{InstallOutcome, TerminalPreflight};

    let test_env = TEST_ENV.lock().await;
    let (server_conn, _server_incoming, _client_conn, agent_incoming) = test_env.setup().await;

    RECEIVED_PACKAGE.lock().unwrap().clear();
    let client_handle = spawn_agent(agent_incoming);

    let pkg = payload(4_096);
    let outcome = server_conn
        .node_package_install(
            install_request("already", u64::try_from(pkg.len()).unwrap()),
            pkg.as_slice(),
        )
        .await
        .unwrap();
    assert_eq!(
        outcome,
        InstallOutcome::Preflight(TerminalPreflight::AlreadyApplied)
    );
    assert!(
        RECEIVED_PACKAGE.lock().unwrap().is_empty(),
        "no package bytes are sent after a terminal verdict"
    );

    let client_res = client_handle.await.unwrap();
    assert!(client_res.is_ok());

    test_env.teardown(&server_conn);
}

/// An `InsufficientDiskSpace` verdict ends the exchange and
/// carries its measurements through.
#[cfg(all(feature = "client", feature = "server"))]
#[tokio::test]
async fn node_package_install_insufficient_disk_space() {
    use crate::server::node::{InstallOutcome, TerminalPreflight};

    let test_env = TEST_ENV.lock().await;
    let (server_conn, _server_incoming, _client_conn, agent_incoming) = test_env.setup().await;

    RECEIVED_PACKAGE.lock().unwrap().clear();
    let client_handle = spawn_agent(agent_incoming);

    let pkg = payload(4_096);
    let outcome = server_conn
        .node_package_install(
            install_request("nospace", u64::try_from(pkg.len()).unwrap()),
            pkg.as_slice(),
        )
        .await
        .unwrap();
    assert_eq!(
        outcome,
        InstallOutcome::Preflight(TerminalPreflight::InsufficientDiskSpace {
            filesystem: "/opt".to_string(),
            required: 4_194_304,
            available: 1_024,
        })
    );
    assert!(RECEIVED_PACKAGE.lock().unwrap().is_empty());

    let client_res = client_handle.await.unwrap();
    assert!(client_res.is_ok());

    test_env.teardown(&server_conn);
}

/// Each bind-address or configuration-template refusal is preserved
/// as its own `InstallOutcome::Preflight`, and no
/// package bytes are sent for any of them.
#[cfg(all(feature = "client", feature = "server"))]
#[tokio::test]
async fn node_package_install_new_refusals_are_preflight_outcomes() {
    use crate::server::node::{InstallOutcome, TerminalPreflight};

    for (target, expected) in [
        ("bindonupdate", TerminalPreflight::BindAddrsOnUpdate),
        ("nonamespace", TerminalPreflight::NamespaceUnconfigured),
        ("noenroll", TerminalPreflight::EnrollmentUnsupported),
        (
            "templateonupdate",
            TerminalPreflight::ConfigTemplateOnUpdate,
        ),
        (
            "unknowntemplate",
            TerminalPreflight::UnknownConfigTemplate {
                id: "no-such-template".into(),
            },
        ),
    ] {
        let test_env = TEST_ENV.lock().await;
        let (server_conn, _server_incoming, _client_conn, agent_incoming) = test_env.setup().await;

        RECEIVED_PACKAGE.lock().unwrap().clear();
        let client_handle = spawn_agent(agent_incoming);

        let pkg = payload(4_096);
        let mut source = pkg.as_slice();
        let outcome = server_conn
            .node_package_install(
                install_request(target, u64::try_from(pkg.len()).unwrap()),
                &mut source,
            )
            .await
            .unwrap();
        assert_eq!(
            outcome,
            InstallOutcome::Preflight(expected),
            "{target}: the typed verdict must survive as a preflight outcome"
        );
        assert_eq!(
            source.len(),
            pkg.len(),
            "{target}: not a byte of `pkg` is read"
        );
        assert!(
            RECEIVED_PACKAGE.lock().unwrap().is_empty(),
            "{target}: no package bytes are sent after a terminal verdict"
        );

        let client_res = client_handle.await.unwrap();
        assert!(client_res.is_ok());

        test_env.teardown(&server_conn);
    }
}

/// `ListHostPorts` reaches the agent's unary path and its answer
/// comes back through `node_package`.
#[cfg(all(feature = "client", feature = "server"))]
#[tokio::test]
async fn node_package_list_host_ports() {
    use crate::types::node::{NodePackageRequest, NodePackageResponse};

    let test_env = TEST_ENV.lock().await;
    let (server_conn, _server_incoming, _client_conn, agent_incoming) = test_env.setup().await;

    let client_handle = spawn_agent(agent_incoming);

    let resp = server_conn
        .node_package(NodePackageRequest::ListHostPorts)
        .await
        .unwrap();
    assert_eq!(resp, NodePackageResponse::HostPorts(Vec::new()));

    let client_res = client_handle.await.unwrap();
    assert!(client_res.is_ok());

    test_env.teardown(&server_conn);
}

/// `ApplyConfig` reaches the agent's unary path with its managed config
/// unchanged, and both a `Done` and a `Failed` carrying one of the
/// managed-config errors come back through `node_package`.
#[cfg(all(feature = "client", feature = "server"))]
#[tokio::test]
async fn node_package_apply_config() {
    use crate::types::node::{NodePackageError, NodePackageRequest, NodePackageResponse};

    let apply = |target: &str| NodePackageRequest::ApplyConfig {
        target: target.into(),
        instance: Some(1),
        config: apply_config_config(),
        idempotency_key: "idem-1".into(),
    };

    for (target, expected) in [
        ("siro", NodePackageResponse::Done),
        (
            "unhealthy",
            NodePackageResponse::Failed(NodePackageError::ManagedConfigUnhealthy {
                restored: true,
                last_exit_status: Some(78),
            }),
        ),
    ] {
        let test_env = TEST_ENV.lock().await;
        let (server_conn, _server_incoming, _client_conn, agent_incoming) = test_env.setup().await;

        let client_handle = spawn_agent(agent_incoming);

        let resp = server_conn.node_package(apply(target)).await.unwrap();
        assert_eq!(resp, expected);

        let client_res = client_handle.await.unwrap();
        assert!(client_res.is_ok());

        test_env.teardown(&server_conn);
    }
}

/// A source holding more than `size` succeeds, and the surplus
/// is left unread.
#[cfg(all(feature = "client", feature = "server"))]
#[tokio::test]
async fn node_package_install_over_long_source() {
    use crate::server::node::InstallOutcome;
    use crate::types::node::NodePackageResponse;

    let test_env = TEST_ENV.lock().await;
    let (server_conn, _server_incoming, _client_conn, agent_incoming) = test_env.setup().await;

    RECEIVED_PACKAGE.lock().unwrap().clear();
    let client_handle = spawn_agent(agent_incoming);

    let pkg = payload(5_000);
    let declared = 3_000;
    let mut source = pkg.as_slice();
    let outcome = server_conn
        .node_package_install(install_request("sensor", declared), &mut source)
        .await
        .unwrap();
    assert_eq!(outcome, InstallOutcome::Applied(NodePackageResponse::Done));
    assert_eq!(
        *RECEIVED_PACKAGE.lock().unwrap(),
        pkg[..usize::try_from(declared).unwrap()],
        "the agent receives exactly the declared size"
    );
    assert_eq!(
        source,
        &pkg[usize::try_from(declared).unwrap()..],
        "the surplus is still unread"
    );

    let client_res = client_handle.await.unwrap();
    assert!(client_res.is_ok());

    test_env.teardown(&server_conn);
}

/// The node handler defaults keep forwarding power and observation to flat handlers.
#[tokio::test]
async fn node_runner_preserves_flat_handler_fallbacks() {
    use crate::server::node::NodePowerOutcome;
    use crate::types::node::{NodeObservationRequest, NodeObservationResponse, NodePowerRequest};

    #[derive(Default)]
    struct FlatHandler(Vec<&'static str>);

    #[async_trait::async_trait]
    impl crate::request::Handler for FlatHandler {
        async fn reboot(&mut self) -> Result<(), String> {
            self.0.push("reboot");
            Ok(())
        }
        async fn shutdown(&mut self) -> Result<(), String> {
            self.0.push("shutdown");
            Ok(())
        }
        async fn process_list(&mut self) -> Result<Vec<Process>, String> {
            self.0.push("processes");
            Ok(vec![])
        }
        async fn resource_usage(&mut self) -> Result<(String, ResourceUsage), String> {
            self.0.push("resources");
            Ok((
                "flat-host".into(),
                ResourceUsage {
                    cpu_usage: 25.0,
                    total_memory: 1000,
                    used_memory: 500,
                    disk_used_bytes: 10_000,
                    disk_available_bytes: 90_000,
                },
            ))
        }
    }

    let env = TEST_ENV.lock().await;
    let (server, _requests, _agent, mut commands) = env.setup().await;
    let task = tokio::spawn(async move {
        let mut handler = FlatHandler::default();
        for _ in 0..4 {
            commands
                .accept()
                .await
                .unwrap()
                .run(&mut handler, |_| Ok(()))
                .await
                .unwrap();
        }
        handler
    });
    assert!(matches!(
        server.node_power(NodePowerRequest::Reboot).await.unwrap(),
        NodePowerOutcome::Sent
    ));
    assert!(matches!(
        server.node_power(NodePowerRequest::Shutdown).await.unwrap(),
        NodePowerOutcome::Sent
    ));
    assert!(
        matches!(server.node_observation(NodeObservationRequest::ProcessList).await.unwrap(),
        NodeObservationResponse::ProcessList { processes } if processes.is_empty())
    );
    let NodeObservationResponse::ResourceUsage {
        hostname,
        resource_usage,
    } = server
        .node_observation(NodeObservationRequest::ResourceUsage)
        .await
        .unwrap()
    else {
        panic!("expected resource usage");
    };
    assert_eq!(hostname, "flat-host");
    assert_eq!(resource_usage.cpu_usage, 25.0);
    assert_eq!(
        task.await.unwrap().0,
        ["reboot", "shutdown", "processes", "resources"]
    );
    env.teardown(&server);
}

#[tokio::test]
async fn applied_but_unhealthy_is_a_typed_terminal_install_outcome() {
    use crate::{
        server::node::InstallOutcome,
        types::node::{NodePackageError, NodePackageResponse, UnhealthyDisposition},
    };

    let env = TEST_ENV.lock().await;
    let (server, _requests, _agent, incoming) = env.setup().await;
    let task = spawn_agent(incoming);
    let pkg = payload(600);
    let outcome = server
        .node_package_install(install_request("unhealthy", 600), pkg.as_slice())
        .await
        .unwrap();
    assert_eq!(
        outcome,
        InstallOutcome::Applied(NodePackageResponse::Failed(
            NodePackageError::AppliedButUnhealthy {
                disposition: UnhealthyDisposition::RolledBack,
                cause: "health check failed".into(),
            }
        ))
    );
    assert_eq!(*RECEIVED_PACKAGE.lock().unwrap(), pkg);
    assert!(task.await.unwrap().is_ok());
    env.teardown(&server);
}

#[tokio::test]
async fn node_runner_dispatches_default_refusals_for_every_family() {
    use crate::types::node::{
        NodeHostnameRequest, NodeHostsRequest, NodeLoggingRequest, NodeNetworkInterfaceRequest,
        NodeObservationRequest, NodePackageRequest, NodePowerRequest, NodeRemoteAccessRequest,
        NodeServiceRequest, NodeTimeSyncRequest, NodeVersionRequest,
    };

    struct DefaultHandler;
    impl crate::request::Handler for DefaultHandler {}

    let env = TEST_ENV.lock().await;
    let (server, _requests, _agent, mut incoming) = env.setup().await;
    let task = tokio::spawn(async move {
        for _ in 0..13 {
            incoming
                .accept()
                .await
                .unwrap()
                .run(&mut DefaultHandler, |_| Ok(()))
                .await
                .unwrap();
        }
    });
    macro_rules! refused {
        ($call:expr) => {
            assert!(matches!($call.await, Err(crate::session::SessionError::RemoteRejection(reason))
                if reason == "not supported"));
        };
    }
    refused!(server.node_service(NodeServiceRequest::Status {
        service: "test".into()
    }));
    refused!(server.node_network_interface(NodeNetworkInterfaceRequest::List { prefix: None }));
    refused!(server.node_hostname(NodeHostnameRequest::Get));
    refused!(server.node_time_sync(NodeTimeSyncRequest::Get));
    refused!(server.node_hosts(NodeHostsRequest::Replace { entries: vec![] }));
    refused!(server.node_logging(NodeLoggingRequest::Get));
    refused!(server.node_remote_access(NodeRemoteAccessRequest::Get));
    refused!(server.node_power(NodePowerRequest::GracefulReboot));
    refused!(server.node_observation(NodeObservationRequest::Uptime));
    refused!(server.node_version(NodeVersionRequest::Get));
    refused!(server.node_package(NodePackageRequest::ListInstalled));
    refused!(server.node_enroll(enroll_register()));
    let pkg = payload(600);
    let mut source = pkg.as_slice();
    refused!(server.node_package_install(install_request("sensor", 600), &mut source));
    assert_eq!(
        source, pkg,
        "a default preflight refusal sends no package bytes"
    );
    task.await.unwrap();
    env.teardown(&server);
}
