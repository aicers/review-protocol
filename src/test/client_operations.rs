//! Handler dispatch and typed agent operations over real sessions.

#![allow(clippy::unwrap_used)]

use crate::{
    test::{
        ACTIVE_RUN_IDS, REJECTED_DETECTOR_ID, REJECTED_RUN_ID, RUN_ID, RUN_MODEL, RUN_REPORTS,
        TEST_ENV, TestServerHandler, detector_status_reports,
    },
    types::{
        CustomerDataDeletionOutcome, CustomerDataDeletionReport, CustomerDataDeletionReporter,
        DataSourceKey, DetectorState, DetectorStatusReport, RawEventKind, ReportedRunState,
    },
};

fn rejection(error: crate::session::SessionError) -> String {
    match error {
        crate::session::SessionError::RemoteRejection(reason) => reason,
        other => panic!("expected a remote rejection: {other:?}"),
    }
}

async fn run_test<F, Fut>(client_logic: F)
where
    F: FnOnce(crate::session::AgentHandle) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    run_test_with(TestServerHandler, client_logic).await;
}

async fn run_test_with<H, F, Fut>(handler: H, client_logic: F)
where
    H: crate::server::Handler + Send + Sync + 'static,
    F: FnOnce(crate::session::AgentHandle) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let test_env = TEST_ENV.lock().await;
    let (server, mut incoming, client, _agent_incoming) = test_env.setup().await;
    let task = tokio::spawn(async move {
        let handler = std::sync::Arc::new(handler);
        while let Some(stream) = incoming.accept_next().await.unwrap() {
            let crate::session::ServerStream::Requests(stream) = stream else {
                panic!("unexpected event stream");
            };
            stream.run(handler.clone()).await.unwrap();
        }
    });
    client_logic(client).await;
    server.drain();
    task.await.unwrap();
    test_env.teardown(&server);
}

#[tokio::test]
async fn get_data_source() {
    run_test(|client_conn| async move {
        let client_res = client_conn.get_data_source(&DataSourceKey::Id(5)).await;
        assert!(client_res.is_ok());
        let received_data_source = client_res.unwrap().unwrap();
        assert_eq!(received_data_source.name, "name5");
    })
    .await;
}

#[tokio::test]
async fn report_customer_data_deletion_returns_handler_ok() {
    run_test(|client_conn| async move {
        let report = CustomerDataDeletionReport {
            id: 42,
            host_fqdn: "sensor.example.test".to_string(),
            completed_at: Some(1_700_000_100),
            reporter: CustomerDataDeletionReporter::Sensor,
            outcome: CustomerDataDeletionOutcome::Succeeded,
        };
        assert!(
            client_conn
                .report_customer_data_deletion(&report)
                .await
                .is_ok()
        );
    })
    .await;
}

#[tokio::test]
async fn report_customer_data_deletion_converts_handler_error() {
    run_test(|client_conn| async move {
        let report = CustomerDataDeletionReport {
            id: 43,
            host_fqdn: "reject.example.test".to_string(),
            completed_at: None,
            reporter: CustomerDataDeletionReporter::SemiSupervised,
            outcome: CustomerDataDeletionOutcome::Failed("deletion failed".to_string()),
        };
        let error = client_conn
            .report_customer_data_deletion(&report)
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            crate::session::SessionError::RemoteRejection(_)
        ));
        assert_eq!(rejection(error), "report rejected");
    })
    .await;
}

#[tokio::test]
async fn upload_run_model_returns_handler_ok() {
    run_test(|client_conn| async move {
        assert!(
            client_conn
                .upload_run_model(RUN_ID, RUN_MODEL)
                .await
                .is_ok()
        );
    })
    .await;
}

#[tokio::test]
async fn upload_run_model_converts_handler_error() {
    run_test(|client_conn| async move {
        let error = client_conn
            .upload_run_model(REJECTED_RUN_ID, RUN_MODEL)
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            crate::session::SessionError::RemoteRejection(_)
        ));
        assert_eq!(rejection(error), "report rejected");
    })
    .await;
}

#[tokio::test]
async fn report_run_returns_handler_ok() {
    for &(run_id, state, reason) in RUN_REPORTS {
        run_test(|client_conn| async move {
            assert!(
                client_conn.report_run(run_id, state, reason).await.is_ok(),
                "run report ({run_id}, {state:?}, {reason:?}) should arrive intact"
            );
        })
        .await;
    }
}

#[tokio::test]
async fn report_run_converts_handler_error() {
    run_test(|client_conn| async move {
        let error = client_conn
            .report_run(REJECTED_RUN_ID, ReportedRunState::Failed, Some("failed"))
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            crate::session::SessionError::RemoteRejection(_)
        ));
        assert_eq!(rejection(error), "report rejected");
    })
    .await;
}

#[tokio::test]
async fn report_active_runs_returns_handler_ok() {
    run_test(|client_conn| async move {
        assert!(client_conn.report_active_runs(ACTIVE_RUN_IDS).await.is_ok());
    })
    .await;
}

#[tokio::test]
async fn report_active_runs_converts_handler_error() {
    run_test(|client_conn| async move {
        let error = client_conn
            .report_active_runs(&[RUN_ID, REJECTED_RUN_ID])
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            crate::session::SessionError::RemoteRejection(_)
        ));
        assert_eq!(rejection(error), "report rejected");
    })
    .await;
}

#[tokio::test]
async fn report_detector_status_returns_handler_ok() {
    for report in detector_status_reports() {
        run_test(|client_conn| async move {
            assert!(
                client_conn.report_detector_status(&report).await.is_ok(),
                "detector status report {report:?} should arrive intact"
            );
        })
        .await;
    }
}

#[tokio::test]
async fn report_detector_status_converts_handler_error() {
    run_test(|client_conn| async move {
        let report = DetectorStatusReport {
            detector_id: REJECTED_DETECTOR_ID,
            state: DetectorState::Running,
            finished_at: None,
            outcome: None,
            reason: None,
            events: 0,
            sources: Vec::new(),
            detection_models: Vec::new(),
            excluded: Vec::new(),
        };
        let error = client_conn
            .report_detector_status(&report)
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            crate::session::SessionError::RemoteRejection(_)
        ));
        assert_eq!(rejection(error), "report rejected");
    })
    .await;
}

/// Every exclusion-count report, including one with no counts, reaches
/// the handler as sent, with its counts in order.
#[tokio::test]
async fn report_exclusion_counts_returns_handler_ok() {
    for report in crate::test::engine_exclusion_reports() {
        run_test(|client_conn| async move {
            assert!(
                client_conn.report_exclusion_counts(&report).await.is_ok(),
                "exclusion-count report {report:?} should arrive intact"
            );
        })
        .await;
    }
}

#[tokio::test]
async fn report_exclusion_counts_converts_handler_error() {
    run_test(|client_conn| async move {
        let mut report = crate::test::engine_exclusion_reports().remove(0);
        report.counts.reverse();
        let error = client_conn
            .report_exclusion_counts(&report)
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            crate::session::SessionError::RemoteRejection(_)
        ));
        assert_eq!(rejection(error), "report rejected");
    })
    .await;
}

#[tokio::test]
async fn report_exclusion_counts_default_is_not_supported() {
    run_test_with(DefaultHandler, |client_conn| async move {
        let report = crate::test::engine_exclusion_reports().remove(0);
        assert_not_supported(client_conn.report_exclusion_counts(&report).await);
    })
    .await;
}

/// Request 56 carries no known revision or a known one, and its `Some`
/// and `None` answers arrive intact.
#[tokio::test]
async fn get_signature_rules_returns_handler_reply() {
    let rules = crate::test::signature_rules();
    let current = rules[0].revision;
    for (known_revision, expected) in [
        (None, Some(rules[0].clone())),
        (Some(current), None),
        (Some(0), Some(rules[1].clone())),
    ] {
        run_test(|client_conn| async move {
            assert_eq!(
                client_conn
                    .get_signature_rules(known_revision)
                    .await
                    .unwrap(),
                expected
            );
        })
        .await;
    }
}

#[tokio::test]
async fn get_signature_rules_converts_handler_error() {
    run_test(|client_conn| async move {
        let error = client_conn
            .get_signature_rules(Some(crate::test::REJECTED_SIGNATURE_REVISION))
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            crate::session::SessionError::RemoteRejection(_)
        ));
        assert_eq!(rejection(error), "revision rejected");
    })
    .await;
}

#[tokio::test]
async fn get_signature_rules_default_is_not_supported() {
    for known_revision in [None, Some(1)] {
        run_test_with(DefaultHandler, |client_conn| async move {
            assert_not_supported(client_conn.get_signature_rules(known_revision).await);
        })
        .await;
    }
}

#[tokio::test]
async fn get_indicator_lists_default_is_not_supported() {
    for known_revision in [None, Some(1)] {
        run_test_with(DefaultHandler, |client_conn| async move {
            assert_not_supported(client_conn.get_indicator_lists(known_revision).await);
        })
        .await;
    }
}

/// Answers the engine endpoint and site map pulls with the `index`th value of
/// each fixture, or refuses them.
struct EngineEndpointsHandler(Option<usize>);
#[async_trait::async_trait]
impl crate::server::Handler for EngineEndpointsHandler {
    async fn get_engine_endpoints(
        &self,
        peer: &str,
    ) -> Result<crate::types::EngineEndpoints, String> {
        assert_eq!(peer, "test-peer");
        self.0
            .and_then(|index| crate::test::engine_endpoints().get(index).cloned())
            .ok_or_else(|| "endpoints refused".to_string())
    }

    async fn get_quiet_endpoints(
        &self,
        peer: &str,
    ) -> Result<crate::types::QuietEndpoints, String> {
        assert_eq!(peer, "test-peer");
        self.0
            .and_then(|index| crate::test::quiet_endpoints().get(index).cloned())
            .ok_or_else(|| "quiet list refused".to_string())
    }

    async fn get_site_map(&self, peer: &str) -> Result<crate::types::SiteMap, String> {
        assert_eq!(peer, "test-peer");
        self.0
            .and_then(|index| crate::test::site_maps().get(index).cloned())
            .ok_or_else(|| "site map refused".to_string())
    }
}

/// Request 66 delivers a full and an empty map, and a refusal, through the
/// runner to the agent.
#[tokio::test]
async fn get_site_map_returns_handler_reply() {
    for index in 0..2 {
        run_test_with(EngineEndpointsHandler(Some(index)), |conn| async move {
            assert_eq!(
                Some(conn.get_site_map().await.unwrap()),
                crate::test::site_maps().get(index).cloned()
            );
        })
        .await;
    }
    run_test_with(EngineEndpointsHandler(None), |conn| async move {
        assert_eq!(
            rejection(conn.get_site_map().await.unwrap_err()),
            "site map refused"
        );
    })
    .await;
}

#[tokio::test]
async fn get_site_map_default_is_not_supported() {
    run_test_with(DefaultHandler, |conn| async move {
        assert_not_supported(conn.get_site_map().await);
    })
    .await;
}

/// Answers request 67 with the test answer at the given index, or a refusal.
struct DeviceOccupancyHandler(Option<usize>);

#[async_trait::async_trait]
impl crate::server::Handler for DeviceOccupancyHandler {
    async fn get_device_occupancies(
        &self,
        peer: &str,
        request: &crate::types::DeviceOccupancyRequest,
    ) -> Result<crate::types::DeviceOccupancyAnswer, String> {
        assert_eq!(peer, "test-peer");
        assert_eq!(*request, crate::test::device_occupancy_request());
        self.0
            .and_then(|index| crate::test::device_occupancy_answers().get(index).cloned())
            .ok_or_else(|| "policy refused".to_string())
    }
}

/// Request 67 reaches the handler as sent, and its answers, with several
/// devices, with DAI off and with no device, and a refusal reach the engine
/// through the runner.
#[tokio::test]
async fn get_device_occupancies_returns_handler_reply() {
    let request = crate::test::device_occupancy_request();
    for (index, answer) in crate::test::device_occupancy_answers()
        .into_iter()
        .enumerate()
    {
        let request = &request;
        run_test_with(DeviceOccupancyHandler(Some(index)), |conn| async move {
            assert_eq!(conn.get_device_occupancies(request).await.unwrap(), answer);
        })
        .await;
    }
    run_test_with(DeviceOccupancyHandler(None), |conn| async move {
        assert_eq!(
            rejection(conn.get_device_occupancies(&request).await.unwrap_err()),
            "policy refused"
        );
    })
    .await;
}

#[tokio::test]
async fn get_device_occupancies_default_is_not_supported() {
    run_test_with(DefaultHandler, |conn| async move {
        let request = crate::test::device_occupancy_request();
        assert_not_supported(conn.get_device_occupancies(&request).await);
    })
    .await;
}

/// Answers request 68 with the test list at the given index, or a refusal, and
/// accepts the status reports of the test on request 69.
struct ScenarioHandler(Option<usize>);

#[async_trait::async_trait]
impl crate::server::Handler for ScenarioHandler {
    async fn get_detection_scenarios(
        &self,
        peer: &str,
    ) -> Result<crate::types::DetectionScenarios, String> {
        assert_eq!(peer, "test-peer");
        self.0
            .and_then(|index| crate::test::detection_scenarios().get(index).cloned())
            .ok_or_else(|| "scenarios refused".to_string())
    }

    async fn report_scenario_status(
        &self,
        peer: &str,
        report: &crate::types::ScenarioStatusReport,
    ) -> Result<(), String> {
        assert_eq!(peer, "test-peer");
        if crate::test::scenario_status_reports().contains(report) {
            Ok(())
        } else {
            Err("report rejected".to_string())
        }
    }
}

/// Request 68 delivers each list, the empty one included, and a refusal, through
/// the runner to the engine.
#[tokio::test]
async fn get_detection_scenarios_returns_handler_reply() {
    for (index, list) in crate::test::detection_scenarios().into_iter().enumerate() {
        run_test_with(ScenarioHandler(Some(index)), |conn| async move {
            assert_eq!(conn.get_detection_scenarios().await.unwrap(), list);
        })
        .await;
    }
    run_test_with(ScenarioHandler(None), |conn| async move {
        assert_eq!(
            rejection(conn.get_detection_scenarios().await.unwrap_err()),
            "scenarios refused"
        );
    })
    .await;
}

/// Request 69 delivers each report as sent, and a refusal reaches the engine.
#[tokio::test]
async fn report_scenario_status_returns_handler_reply() {
    run_test_with(ScenarioHandler(None), |conn| async move {
        for mut report in crate::test::scenario_status_reports() {
            conn.report_scenario_status(&report).await.unwrap();
            report.list_revision += 1;
            assert_eq!(
                rejection(conn.report_scenario_status(&report).await.unwrap_err()),
                "report rejected"
            );
        }
    })
    .await;
}

#[tokio::test]
async fn detection_scenario_requests_default_is_not_supported() {
    run_test_with(DefaultHandler, |conn| async move {
        assert_not_supported(conn.get_detection_scenarios().await);
        for report in crate::test::scenario_status_reports() {
            assert_not_supported(conn.report_scenario_status(&report).await);
        }
    })
    .await;
}

/// Requests 59 and 60 deliver each list, empty ones included, and a
/// refusal, through the runner to the engine.
#[tokio::test]
async fn engine_endpoint_pulls_return_handler_reply() {
    for index in 0..2 {
        run_test_with(EngineEndpointsHandler(Some(index)), |conn| async move {
            assert_eq!(
                Some(conn.get_engine_endpoints().await.unwrap()),
                crate::test::engine_endpoints().get(index).cloned()
            );
            assert_eq!(
                Some(conn.get_quiet_endpoints().await.unwrap()),
                crate::test::quiet_endpoints().get(index).cloned()
            );
        })
        .await;
    }
    run_test_with(EngineEndpointsHandler(None), |conn| async move {
        assert_eq!(
            rejection(conn.get_engine_endpoints().await.unwrap_err()),
            "endpoints refused"
        );
        assert_eq!(
            rejection(conn.get_quiet_endpoints().await.unwrap_err()),
            "quiet list refused"
        );
    })
    .await;
}

#[tokio::test]
async fn engine_endpoint_pulls_default_is_not_supported() {
    run_test_with(DefaultHandler, |conn| async move {
        assert_not_supported(conn.get_engine_endpoints().await);
        assert_not_supported(conn.get_quiet_endpoints().await);
    })
    .await;
}

/// Every signature status report, one with every list non-empty and one
/// with every list empty, reaches the handler as sent.
#[tokio::test]
async fn report_signature_status_returns_handler_ok() {
    for report in crate::test::signature_status_reports() {
        run_test(|client_conn| async move {
            assert!(
                client_conn.report_signature_status(&report).await.is_ok(),
                "signature status report {report:?} should arrive intact"
            );
        })
        .await;
    }
}

#[tokio::test]
async fn report_signature_status_converts_handler_error() {
    run_test(|client_conn| async move {
        let mut report = crate::test::signature_status_reports().remove(0);
        report.truncated.reverse();
        let error = client_conn
            .report_signature_status(&report)
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            crate::session::SessionError::RemoteRejection(_)
        ));
        assert_eq!(rejection(error), "report rejected");
    })
    .await;
}

#[tokio::test]
async fn report_signature_status_default_is_not_supported() {
    run_test_with(DefaultHandler, |client_conn| async move {
        let report = crate::test::signature_status_reports().remove(0);
        assert_not_supported(client_conn.report_signature_status(&report).await);
    })
    .await;
}

struct EndpointHandler(bool);
#[async_trait::async_trait]
impl crate::server::Handler for EndpointHandler {
    async fn get_endpoint_sources(
        &self,
        peer: &str,
        request: &crate::types::EndpointSourcesRequest,
    ) -> Result<crate::types::EndpointSources, String> {
        assert_eq!(peer, "test-peer");
        if self.0 {
            crate::test::endpoint_answer(request)
        } else {
            Err("refused".into())
        }
    }
    async fn report_training_filter(
        &self,
        peer: &str,
        run_id: u32,
        report: &crate::types::TrainingFilterReport,
    ) -> Result<(), String> {
        assert_eq!(peer, "test-peer");
        assert_eq!(run_id, 7);
        assert_eq!(report, &crate::test::training_filter_report());
        if self.0 {
            Ok(())
        } else {
            Err("refused".into())
        }
    }
    async fn report_round_filter(
        &self,
        peer: &str,
        detector_id: i32,
        model: &str,
        report: &crate::types::RoundFilterReport,
    ) -> Result<(), String> {
        assert_eq!(peer, "test-peer");
        assert_eq!((detector_id, model), (-3, "host"));
        assert_eq!(report, &crate::test::round_filter_report());
        if self.0 {
            Ok(())
        } else {
            Err("refused".into())
        }
    }
}

#[tokio::test]
async fn endpoint_api_success_refusal_and_defaults() {
    for request in crate::test::endpoint_requests() {
        let expected = crate::test::endpoint_answer(&request);
        run_test_with(EndpointHandler(true), |conn| async move {
            let actual = conn.get_endpoint_sources(&request).await;
            match expected {
                Ok(answer) => assert_eq!(actual.unwrap(), answer),
                Err(reason) => {
                    let error = actual.unwrap_err();
                    assert!(matches!(
                        error,
                        crate::session::SessionError::RemoteRejection(_)
                    ));
                    assert_eq!(rejection(error), reason);
                }
            }
        })
        .await;
    }
    for supported in [true, false] {
        run_test_with(EndpointHandler(supported), |conn| async move {
            let result = conn
                .report_training_filter(7, &crate::test::training_filter_report())
                .await;
            assert_eq!(
                result.map_err(rejection),
                if supported {
                    Ok(())
                } else {
                    Err("refused".into())
                }
            );
        })
        .await;
        run_test_with(EndpointHandler(supported), |conn| async move {
            let result = conn
                .report_round_filter(-3, "host", &crate::test::round_filter_report())
                .await;
            assert_eq!(
                result.map_err(rejection),
                if supported {
                    Ok(())
                } else {
                    Err("refused".into())
                }
            );
        })
        .await;
    }
    for operation in 53..=55 {
        run_test_with(DefaultHandler, |conn| async move {
            match operation {
                53 => assert_not_supported(
                    conn.get_endpoint_sources(&crate::types::EndpointSourcesRequest::Training {
                        run_id: 7,
                    })
                    .await,
                ),
                54 => assert_not_supported(
                    conn.report_training_filter(7, &crate::test::training_filter_report())
                        .await,
                ),
                55 => assert_not_supported(
                    conn.report_round_filter(-3, "host", &crate::test::round_filter_report())
                        .await,
                ),
                _ => unreachable!(),
            }
        })
        .await;
    }
}

#[tokio::test]
async fn get_labeldb_patterns() {
    run_test(|client_conn| async move {
        let db_names = vec![("db1", "1.0.0"), ("db2", "2.0.0")];
        let client_res = client_conn.get_labeldb_patterns(&db_names).await;
        assert!(client_res.is_ok());
        let received_patterns = client_res.unwrap();
        assert_eq!(received_patterns.len(), db_names.len());
        assert_eq!(received_patterns[0].0, "db1");
        assert!(received_patterns[0].1.is_some());
        assert_eq!(received_patterns[1].0, "db2");
        assert!(received_patterns[1].1.is_none());
    })
    .await;
}

#[tokio::test]
async fn get_config() {
    run_test(|client_conn| async move {
        let client_res = client_conn.get_config().await;
        assert!(client_res.is_ok());
        let received_config = client_res.unwrap();
        assert_eq!(received_config, "test-config");
    })
    .await;
}

#[tokio::test]
async fn get_exclusion_list() {
    run_test(|client_conn| async move {
        let received_exclusion_list = client_conn.get_exclusion_list().await.unwrap();
        assert_eq!(received_exclusion_list, crate::test::network_list_items());
    })
    .await;
}

#[tokio::test]
async fn get_watchlist() {
    run_test(|client_conn| async move {
        let received_watchlist = client_conn.get_watchlist().await.unwrap();
        let mut expected = crate::test::network_list_items();
        expected.reverse();
        assert_eq!(received_watchlist, expected);
    })
    .await;
}

#[tokio::test]
async fn get_indicator() {
    run_test(|client_conn| async move {
        let client_res = client_conn.get_indicator("test-indicator").await;
        assert!(client_res.is_ok());
        let received_indicator = client_res.unwrap();
        assert_eq!(received_indicator.len(), 2);
    })
    .await;
}

#[tokio::test]
async fn get_internal_network_list() {
    run_test(|client_conn| async move {
        let client_res = client_conn.get_internal_network_list().await;
        assert!(client_res.is_ok());
        let received_list = client_res.unwrap();
        assert_eq!(received_list.hosts.len(), 1);
    })
    .await;
}

#[tokio::test]
async fn get_tor_exit_node_list() {
    run_test(|client_conn| async move {
        let client_res = client_conn.get_tor_exit_node_list().await;
        assert!(client_res.is_ok());
        let received_list = client_res.unwrap();
        assert_eq!(received_list.len(), 2);
        assert_eq!(received_list[0], "192.168.1.10");
        assert_eq!(received_list[1], "192.168.1.11");
    })
    .await;
}

#[tokio::test]
async fn get_trusted_domain_list() {
    run_test(|client_conn| async move {
        let client_res = client_conn.get_trusted_domain_list().await;
        assert!(client_res.is_ok());
        let received_list = client_res.unwrap();
        assert_eq!(received_list.len(), 2);
        assert_eq!(received_list[0], "trusted1.com");
        assert_eq!(received_list[1], "trusted2.com");
    })
    .await;
}

#[tokio::test]
async fn get_trusted_user_agent_list() {
    run_test(|client_conn| async move {
        let client_res = client_conn.get_trusted_user_agent_list().await;
        assert!(client_res.is_ok());
        let received_list = client_res.unwrap();
        assert_eq!(received_list.len(), 2);
        assert_eq!(received_list[0], "Mozilla/5.0 (trusted)");
        assert_eq!(received_list[1], "Chrome/test");
    })
    .await;
}

#[tokio::test]
async fn get_time_series_generation_policy_list() {
    run_test(|client_conn| async move {
        let client_res = client_conn.get_time_series_generation_policy_list().await;
        assert!(client_res.is_ok());
        let policies = client_res.unwrap();
        assert_eq!(policies.len(), 1);
        assert_eq!(policies[0].id, 1);
        assert_eq!(policies[0].raw_event_kind, RawEventKind::Dns);
        assert_eq!(policies[0].sensors, ["node1"]);
        assert_eq!(policies[0].time_series_type, None);
    })
    .await;
}

#[tokio::test]
async fn get_pretrained_model() {
    run_test(|client_conn| async move {
        let client_res = client_conn.get_pretrained_model("test-model").await;
        assert!(client_res.is_ok());
        let received_model = client_res.unwrap();
        assert_eq!(received_model, vec![0x01, 0x02, 0x03, 0x04]);
    })
    .await;
}

#[tokio::test]
async fn renew_certificate() {
    run_test(|client_conn| async move {
        let client_res = client_conn.renew_certificate().await;
        assert!(client_res.is_ok());
        let (new_cert, new_key) = client_res.unwrap();
        assert_eq!(new_cert, "new-cert");
        assert_eq!(new_key, "new-key");
    })
    .await;
}

#[tokio::test]
async fn get_model() {
    run_test(|client_conn| async move {
        let client_res = client_conn.get_model("test-model").await;
        assert!(client_res.is_ok());
        let model = client_res.unwrap();
        assert_eq!(model, vec![0x01, 0x02, 0x03, 0x04, 0x05]);
    })
    .await;
}

#[tokio::test]
async fn get_model_names() {
    run_test(|client_conn| async move {
        let client_res = client_conn.get_model_names().await;
        assert!(client_res.is_ok());
        let names = client_res.unwrap();
        assert_eq!(names, vec!["model1", "model2", "model3"]);
    })
    .await;
}

#[tokio::test]
async fn insert_column_statistics() {
    run_test(|client_conn| async move {
        let data = vec![crate::types::ColumnStatisticsUpdate {
            cluster_id: 1,
            column_statistics: vec![],
        }];
        let client_res = client_conn.insert_column_statistics(&data, 1, 1000).await;
        assert!(client_res.is_ok());
    })
    .await;
}

#[tokio::test]
async fn insert_model() {
    run_test(|client_conn| async move {
        let model_bytes = vec![0x01, 0x02, 0x03];
        let client_res = client_conn.insert_model(&model_bytes).await;
        assert!(client_res.is_ok());
        assert_eq!(client_res.unwrap(), 42);
    })
    .await;
}

#[tokio::test]
async fn insert_time_series() {
    run_test(|client_conn| async move {
        let data = vec![crate::types::TimeSeriesUpdate {
            cluster_id: 1,
            time_series: vec![],
        }];
        let client_res = client_conn.insert_time_series(&data, 1, 1000).await;
        assert!(client_res.is_ok());
    })
    .await;
}

#[tokio::test]
async fn remove_model() {
    run_test(|client_conn| async move {
        let client_res = client_conn.remove_model("test-model").await;
        assert!(client_res.is_ok());
    })
    .await;
}

#[tokio::test]
async fn update_clusters() {
    run_test(|client_conn| async move {
        let data = vec![crate::types::UpdateClusterRequest {
            cluster_id: 1,
            detector_id: 1,
            signature: "test-sig".to_string(),
            score: Some(0.5),
            size: 100,
            event_ids: vec![],
            status_id: 1,
            labels: None,
            rule_likeness: None,
            first_seen: crate::types::ClusterFirstSeen::At(-123),
            column_values: vec![crate::types::ClusterColumnValue {
                column: 2,
                value: crate::types::ClusterValue::Median(-4.5),
            }],
        }];
        let client_res = client_conn.update_clusters(&data, 1).await;
        assert!(client_res.is_ok());
    })
    .await;
}

#[tokio::test]
async fn update_model() {
    run_test(|client_conn| async move {
        let model_bytes = vec![0x01, 0x02, 0x03];
        let client_res = client_conn.update_model(&model_bytes).await;
        assert!(client_res.is_ok());
        assert_eq!(client_res.unwrap(), 55);
    })
    .await;
}

#[tokio::test]
async fn update_outliers() {
    run_test(|client_conn| async move {
        let data = vec![crate::types::OutlierInfo {
            id: 1,
            rank: 1,
            distance: 0.5,
            sensor: "test-sensor".to_string(),
            orig_addr: Some("192.0.2.1".parse().unwrap()),
            resp_addr: Some("2001:db8::2".parse().unwrap()),
        }];
        let client_res = client_conn.update_outliers(&data, 1, 1000).await;
        assert!(client_res.is_ok());
    })
    .await;
}

#[tokio::test]
async fn insert_detection_events() {
    run_test(|client_conn| async move {
        use crate::test::{DETECTION_EVENTS_MODEL_ID, DETECTION_EVENTS_ROUND};

        // The handler accepts only this model ID, round and batch, whole
        // and in order, including the event that fails `validate`.
        let events = crate::test::detection_events();
        assert!(
            events[crate::test::INVALID_DETECTION_EVENT]
                .validate()
                .is_err()
        );
        client_conn
            .insert_detection_events(DETECTION_EVENTS_MODEL_ID, DETECTION_EVENTS_ROUND, &events)
            .await
            .unwrap();
    })
    .await;
}

#[tokio::test]
async fn insert_detection_events_checks_every_argument() {
    use crate::test::{DETECTION_EVENTS_MODEL_ID, DETECTION_EVENTS_ROUND};

    // The handler refuses a request that changes any one argument, so a
    // swapped, dropped, truncated or reordered argument cannot pass.
    let events = crate::test::detection_events();
    let mut truncated = events.clone();
    truncated.pop();
    let mut reordered = events.clone();
    reordered.swap(0, 1);
    let cases = [
        (DETECTION_EVENTS_ROUND, DETECTION_EVENTS_MODEL_ID, events),
        (
            DETECTION_EVENTS_MODEL_ID,
            DETECTION_EVENTS_ROUND,
            Vec::new(),
        ),
        (DETECTION_EVENTS_MODEL_ID, DETECTION_EVENTS_ROUND, truncated),
        (DETECTION_EVENTS_MODEL_ID, DETECTION_EVENTS_ROUND, reordered),
    ];
    for (model_id, round, events) in cases {
        run_test(|client_conn| async move {
            let error = client_conn
                .insert_detection_events(model_id, round, &events)
                .await
                .unwrap_err();
            assert!(matches!(
                error,
                crate::session::SessionError::RemoteRejection(_)
            ));
            assert!(rejection(error).starts_with("unexpected detection event request"));
        })
        .await;
    }
}

#[tokio::test]
async fn insert_data_source() {
    run_test(|client_conn| async move {
        let data = crate::types::DataSource {
            id: 0,
            name: "test-source".to_string(),
            server_name: "test-server".to_string(),
            address: "127.0.0.1:8080".parse().unwrap(),
            data_type: crate::types::DataType::Log,
            source: "test".to_string(),
            kind: None,
            description: "test description".to_string(),
        };
        let client_res = client_conn.insert_data_source(&data).await;
        assert!(client_res.is_ok());
        assert_eq!(client_res.unwrap(), 123);
    })
    .await;
}

#[tokio::test]
async fn get_outliers() {
    run_test(|client_conn| async move {
        let client_res = client_conn.get_outliers(10, 1000).await;
        assert!(client_res.is_ok());
        let outliers = client_res.unwrap();
        assert_eq!(outliers.len(), 2);
        assert_eq!(outliers[0].0, "sensor1");
        assert_eq!(outliers[0].1, vec![1, 2, 3]);
        assert_eq!(outliers[1].0, "sensor2");
        assert_eq!(outliers[1].1, vec![4, 5, 6]);
    })
    .await;
}

/// A handler that overrides no DAI method.
struct DefaultHandler;
impl crate::server::Handler for DefaultHandler {}

fn dai_handler() -> crate::test::DaiTestHandler {
    crate::test::DaiTestHandler { peer: "test-peer" }
}

fn assert_not_supported<T: std::fmt::Debug>(result: Result<T, crate::session::SessionError>) {
    let error = result.unwrap_err();
    assert!(matches!(
        error,
        crate::session::SessionError::RemoteRejection(_)
    ));
    assert_eq!(rejection(error), "not supported");
}

#[tokio::test]
async fn get_dai_extractor_config_returns_handler_reply() {
    run_test_with(dai_handler(), |client_conn| async move {
        let config = client_conn
            .get_dai_extractor_config(&crate::test::dai_sensors())
            .await
            .unwrap();
        assert_eq!(config, crate::test::dai_extractor_config());
    })
    .await;
}

#[tokio::test]
async fn get_dai_extractor_config_default_is_not_supported() {
    run_test_with(DefaultHandler, |client_conn| async move {
        assert_not_supported(
            client_conn
                .get_dai_extractor_config(&["all".to_string()])
                .await,
        );
    })
    .await;
}

#[tokio::test]
async fn get_dai_cursors_returns_handler_reply() {
    run_test_with(dai_handler(), |client_conn| async move {
        let cursors = client_conn
            .get_dai_cursors(&crate::test::dai_sensors())
            .await
            .unwrap();
        assert_eq!(cursors, crate::test::dai_cursors());
    })
    .await;
}

#[tokio::test]
async fn get_dai_cursors_default_is_not_supported() {
    run_test_with(DefaultHandler, |client_conn| async move {
        assert_not_supported(client_conn.get_dai_cursors(&["all".to_string()]).await);
    })
    .await;
}

#[tokio::test]
async fn send_dai_observations_returns_handler_reply() {
    run_test_with(dai_handler(), |client_conn| async move {
        let batch = crate::test::dai_observation_batches().remove(0);
        let ack = client_conn.send_dai_observations(&batch).await.unwrap();
        assert_eq!(ack, crate::test::dai_store_acks().remove(1));
    })
    .await;
}

#[tokio::test]
async fn send_dai_observations_default_is_not_supported() {
    run_test_with(DefaultHandler, |client_conn| async move {
        let batch = crate::test::dai_observation_batches().remove(0);
        assert_not_supported(client_conn.send_dai_observations(&batch).await);
    })
    .await;
}

#[tokio::test]
async fn begin_dai_range_day_returns_handler_reply() {
    run_test_with(dai_handler(), |client_conn| async move {
        let grant = client_conn
            .begin_dai_range_day(&crate::test::dai_range_unit(), 5)
            .await
            .unwrap();
        assert_eq!(grant, crate::test::dai_range_grants().remove(0));
    })
    .await;
}

#[tokio::test]
async fn begin_dai_range_day_default_is_not_supported() {
    run_test_with(DefaultHandler, |client_conn| async move {
        assert_not_supported(
            client_conn
                .begin_dai_range_day(&crate::test::dai_range_unit(), 5)
                .await,
        );
    })
    .await;
}

#[tokio::test]
async fn renew_dai_range_day_returns_handler_reply() {
    run_test_with(dai_handler(), |client_conn| async move {
        let lease_end = client_conn
            .renew_dai_range_day(&crate::test::dai_range_unit(), 0x0bad_cafe_0bad_cafe)
            .await
            .unwrap();
        assert_eq!(lease_end, Some(crate::test::DAI_RENEWED_LEASE_END));
    })
    .await;
}

#[tokio::test]
async fn renew_dai_range_day_default_is_not_supported() {
    run_test_with(DefaultHandler, |client_conn| async move {
        assert_not_supported(
            client_conn
                .renew_dai_range_day(&crate::test::dai_range_unit(), 1)
                .await,
        );
    })
    .await;
}

#[tokio::test]
async fn send_dai_range_day_returns_handler_reply() {
    run_test_with(dai_handler(), |client_conn| async move {
        let day = crate::test::dai_range_days().remove(0);
        let ack = client_conn.send_dai_range_day(&day).await.unwrap();
        assert_eq!(ack, crate::test::dai_store_acks().remove(1));
    })
    .await;
}

#[tokio::test]
async fn send_dai_range_day_default_is_not_supported() {
    run_test_with(DefaultHandler, |client_conn| async move {
        let day = crate::test::dai_range_days().remove(0);
        assert_not_supported(client_conn.send_dai_range_day(&day).await);
    })
    .await;
}

#[tokio::test]
async fn report_dai_range_late_returns_handler_reply() {
    run_test_with(dai_handler(), |client_conn| async move {
        let marks = client_conn
            .report_dai_range_late(&crate::test::dai_range_late())
            .await
            .unwrap();
        assert_eq!(marks, crate::test::dai_range_marks());
    })
    .await;
}

#[tokio::test]
async fn report_dai_range_late_default_is_not_supported() {
    run_test_with(DefaultHandler, |client_conn| async move {
        assert_not_supported(
            client_conn
                .report_dai_range_late(&crate::test::dai_range_late())
                .await,
        );
    })
    .await;
}

#[tokio::test]
async fn get_dai_host_config_returns_handler_reply() {
    run_test_with(dai_handler(), |client_conn| async move {
        let answer = client_conn.get_dai_host_config().await.unwrap();
        assert_eq!(answer, crate::test::dai_host_configs().remove(0));
    })
    .await;
}

#[tokio::test]
async fn get_dai_host_config_default_is_not_supported() {
    run_test_with(DefaultHandler, |client_conn| async move {
        assert_not_supported(client_conn.get_dai_host_config().await);
    })
    .await;
}

#[tokio::test]
async fn send_dai_host_observations_returns_handler_reply() {
    run_test_with(dai_handler(), |client_conn| async move {
        let answer = client_conn
            .send_dai_host_observations(&crate::test::dai_host_observation_batches().remove(0))
            .await
            .unwrap();
        assert_eq!(answer, crate::test::dai_host_observation_acks().remove(0));
    })
    .await;
}

#[tokio::test]
async fn send_dai_host_observations_default_is_not_supported() {
    run_test_with(DefaultHandler, |client_conn| async move {
        assert_not_supported(
            client_conn
                .send_dai_host_observations(&crate::test::dai_host_observation_batches().remove(0))
                .await,
        );
    })
    .await;
}

#[tokio::test]
async fn send_dai_host_snapshot_returns_handler_reply() {
    run_test_with(dai_handler(), |client_conn| async move {
        let answer = client_conn
            .send_dai_host_snapshot(&crate::test::dai_host_snapshots().remove(0))
            .await
            .unwrap();
        assert_eq!(answer, crate::test::dai_host_snapshot_acks().remove(0));
    })
    .await;
}

#[tokio::test]
async fn send_dai_host_snapshot_default_is_not_supported() {
    run_test_with(DefaultHandler, |client_conn| async move {
        assert_not_supported(
            client_conn
                .send_dai_host_snapshot(&crate::test::dai_host_snapshots().remove(0))
                .await,
        );
    })
    .await;
}

#[tokio::test]
async fn confirm_dai_host_snapshots_returns_handler_reply() {
    run_test_with(dai_handler(), |client_conn| async move {
        let answer = client_conn
            .confirm_dai_host_snapshots(&crate::test::dai_host_confirmation())
            .await
            .unwrap();
        assert_eq!(answer, crate::test::dai_host_confirmation_acks().remove(0));
    })
    .await;
}

#[tokio::test]
async fn confirm_dai_host_snapshots_default_is_not_supported() {
    run_test_with(DefaultHandler, |client_conn| async move {
        assert_not_supported(
            client_conn
                .confirm_dai_host_snapshots(&crate::test::dai_host_confirmation())
                .await,
        );
    })
    .await;
}

#[tokio::test]
async fn send_dai_host_status_returns_handler_reply() {
    run_test_with(dai_handler(), |client_conn| async move {
        let answer = client_conn
            .send_dai_host_status(&crate::test::dai_host_statuses().remove(0))
            .await
            .unwrap();
        assert_eq!(answer, crate::test::dai_host_status_acks().remove(0));
    })
    .await;
}

#[tokio::test]
async fn send_dai_host_status_default_is_not_supported() {
    run_test_with(DefaultHandler, |client_conn| async move {
        assert_not_supported(
            client_conn
                .send_dai_host_status(&crate::test::dai_host_statuses().remove(0))
                .await,
        );
    })
    .await;
}

/// Request 71 carries no known revision or a known one, and its `Some`
/// and `None` answers arrive intact.
#[tokio::test]
async fn get_rule_outlines_returns_handler_reply() {
    let rules = crate::test::rule_outlines();
    let current = rules[0].revision;
    for (known_revision, expected) in [
        (None, Some(rules[0].clone())),
        (Some(current), None),
        (Some(0), Some(rules[0].clone())),
    ] {
        run_test(|client_conn| async move {
            assert_eq!(
                client_conn.get_rule_outlines(known_revision).await.unwrap(),
                expected
            );
        })
        .await;
    }
}

#[tokio::test]
async fn get_rule_outlines_converts_handler_error() {
    run_test(|client_conn| async move {
        let error = client_conn
            .get_rule_outlines(Some(crate::test::REJECTED_SIGNATURE_REVISION))
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            crate::session::SessionError::RemoteRejection(_)
        ));
        assert_eq!(rejection(error), "revision rejected");
    })
    .await;
}

#[tokio::test]
async fn get_rule_outlines_default_is_not_supported() {
    for known_revision in [None, Some(1)] {
        run_test_with(DefaultHandler, |client_conn| async move {
            assert_not_supported(client_conn.get_rule_outlines(known_revision).await);
        })
        .await;
    }
}
