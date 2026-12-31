use std::{
    collections::HashSet,
    io,
    sync::{Arc, Mutex},
};

use oinq::Connection;
use review_protocol::{
    auth::{AuthorizationContext, AuthorizationError, AuthorizerV2, PeerContext},
    server::{DetectionEventStreamHandler, Handler},
    service_id::{self, ServiceId},
    session::{
        FrameLimit as SessionFrameLimit, OutcomeCertainty, ServerRequestOutcome, ServerRunError,
        SessionError, SessionOptions,
    },
    types::{
        ColumnStatisticsUpdate, CustomerDataDeletionReport, DataSource, DataSourceKey, Detail,
        DetectionEvent, DetectionModel, DetectorStatusReport, HostNetworkGroup, LabelDb,
        NetworkListItem, OutlierInfo, PrimarySubject, RawEventKind, ReportedRunState, Target,
        TimeSeriesGenerationPolicy, TimeSeriesUpdate, TimeWindow, UpdateClusterRequest,
    },
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::{event_stream, raw_sessions, raw_sessions_at, request_stream};

pub(super) const REQUESTS: &[u8] = include_bytes!("../fixtures/current/server-requests.bin");
pub(super) const RESPONSES: &[u8] = include_bytes!("../fixtures/current/server-responses.bin");
const DENIED_REQUESTS: &[u8] = include_bytes!("../fixtures/current/server-denied-requests.bin");
const DENIED_RESPONSES: &[u8] = include_bytes!("../fixtures/current/server-denied-responses.bin");
const UNKNOWN_REQUESTS: &[u8] = include_bytes!("../fixtures/current/server-unknown-requests.bin");
const UNKNOWN_RESPONSES: &[u8] = include_bytes!("../fixtures/current/server-unknown-responses.bin");
const MALFORMED_REQUEST: &[u8] = include_bytes!("../fixtures/current/server-malformed-request.bin");
const TRUNCATED_REQUEST: &[u8] = include_bytes!("../fixtures/current/server-truncated-request.bin");
const DELEGATED_REQUESTS: &[u8] =
    include_bytes!("../fixtures/current/server-delegated-requests.bin");
pub(super) const EVENTS: &[u8] = include_bytes!("../fixtures/current/server-events.bin");
const TRUNCATED_EVENT: &[u8] = include_bytes!("../fixtures/current/server-truncated-event.bin");

const GET_CONFIG: &[u8] = &[0, 0, 0, 4, 36, 0, 0, 0];
const GET_EXCLUSION_LIST: &[u8] = &[0, 0, 0, 4, 32, 0, 0, 0];
const GET_WATCHLIST: &[u8] = &[0, 0, 0, 4, 33, 0, 0, 0];
const GET_LABEL_DB_PATTERNS: u32 = 15;
const ENDPOINT_SERVICES: [(u32, ServiceId); 3] = [
    (53, service_id::SERVER_ENDPOINT_SOURCES_GET),
    (54, service_id::SERVER_RECORD_FILTER_REPORT_TRAINING),
    (55, service_id::SERVER_RECORD_FILTER_REPORT_ROUND),
];

/// Returns the detection event a fixture frame carries: a `LockyRansomware`
/// detection about cluster `cluster_id` of clustering model 0, at time 0.
fn fixture_event(cluster_id: u32, score: f64) -> DetectionEvent {
    DetectionEvent {
        time: jiff::Timestamp::UNIX_EPOCH,
        sensor: None,
        detection_model: DetectionModel::LockyRansomware,
        raw_event_kind: RawEventKind::Conn,
        category: None,
        target: Target::Subject {
            primary: PrimarySubject::Cluster {
                clustering_model: 0,
                cluster_id,
            },
            related_ips: Vec::new(),
            window: TimeWindow {
                start: jiff::Timestamp::UNIX_EPOCH,
                end: jiff::Timestamp::UNIX_EPOCH,
            },
        },
        score,
        detail: Detail::LockyRansomware,
        origin: None,
        site: None,
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Observation {
    Authorization(ServiceId),
    Handler(ServiceId),
}

pub(super) type Trace = Arc<Mutex<Vec<Observation>>>;

#[derive(Default)]
pub(super) struct FixtureHandler(pub(super) Trace);

impl FixtureHandler {
    fn record(&self, service: ServiceId) {
        self.0.lock().unwrap().push(Observation::Handler(service));
    }

    fn unsupported<T>(&self, service: ServiceId) -> Result<T, String> {
        self.record(service);
        Err("not supported".into())
    }
}

#[derive(Default)]
pub(super) struct Policy {
    pub(super) trace: Trace,
    pub(super) deny: Option<ServiceId>,
}

impl Policy {
    fn deny_model() -> Self {
        Self {
            deny: Some(service_id::SERVER_MODEL_GET),
            ..Self::default()
        }
    }
}

impl AuthorizerV2 for Policy {
    fn authorize_with_context(
        &self,
        context: &AuthorizationContext,
        service: &ServiceId,
    ) -> Result<(), AuthorizationError> {
        assert_eq!(context.peer_identity().name(), "verified-peer");
        self.trace
            .lock()
            .unwrap()
            .push(Observation::Authorization(*service));
        if self.deny.as_ref() == Some(service) {
            return Err(AuthorizationError::new("private policy reason"));
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl Handler for FixtureHandler {
    async fn get_config(&self, peer: &str) -> Result<String, String> {
        self.record(service_id::SERVER_CONFIG_GET);
        assert_eq!(peer, "verified-peer");
        Ok("configuration".into())
    }

    async fn get_model(&self, name: &str) -> Result<Vec<u8>, String> {
        self.record(service_id::SERVER_MODEL_GET);
        assert_eq!(name, "m");
        Err("model unavailable".into())
    }

    async fn get_data_source(&self, key: &DataSourceKey<'_>) -> Result<Option<DataSource>, String> {
        self.record(service_id::SERVER_DATA_SOURCE_GET);
        assert!(matches!(key, DataSourceKey::Name("source")));
        Ok(None)
    }

    async fn get_labeldb_patterns(
        &self,
        names: &[(&str, &str)],
    ) -> Result<Vec<(String, Option<LabelDb>)>, String> {
        self.record(service_id::SERVER_LABEL_GET_DB_PATTERNS);
        assert_eq!(names, &[("db", "rule")]);
        Ok(vec![("db".into(), None)])
    }

    async fn renew_certificate(&self, peer: &str) -> Result<(String, String), String> {
        self.record(service_id::SERVER_CERTIFICATE_RENEW);
        assert_eq!(peer, "verified-peer");
        Ok(("certificate".into(), "key".into()))
    }

    async fn get_indicator(&self, name: &str) -> Result<HashSet<Vec<String>>, String> {
        assert_eq!(name, "indicator");
        self.unsupported(service_id::SERVER_INDICATOR_GET)
    }

    async fn insert_column_statistics(
        &self,
        statistics: &[ColumnStatisticsUpdate],
        model_id: u32,
        timestamp: i64,
    ) -> Result<(), String> {
        assert_eq!((statistics.len(), model_id, timestamp), (0, 9, -3));
        self.unsupported(service_id::SERVER_STATISTICS_INSERT_COLUMN)
    }

    async fn insert_model(&self, model: &[u8]) -> Result<u32, String> {
        assert_eq!(model, [1, 2]);
        self.unsupported(service_id::SERVER_MODEL_INSERT)
    }

    async fn insert_time_series(
        &self,
        series: &[TimeSeriesUpdate],
        model_id: u32,
        timestamp: i64,
    ) -> Result<(), String> {
        assert_eq!((series[0].cluster_id, model_id, timestamp), (2, 9, -3));
        self.unsupported(service_id::SERVER_STATISTICS_INSERT_TIME_SERIES)
    }

    async fn remove_model(&self, name: &str) -> Result<(), String> {
        assert_eq!(name, "m");
        self.unsupported(service_id::SERVER_MODEL_REMOVE)
    }

    async fn update_clusters(
        &self,
        clusters: &[UpdateClusterRequest],
        model_id: u32,
    ) -> Result<(), String> {
        assert_eq!((clusters.len(), model_id), (0, 5));
        self.unsupported(service_id::SERVER_CLUSTER_UPDATE)
    }

    async fn update_model(&self, model: &[u8]) -> Result<u32, String> {
        assert_eq!(model, [2, 3]);
        self.unsupported(service_id::SERVER_MODEL_UPDATE)
    }

    async fn update_outliers(
        &self,
        outliers: &[OutlierInfo],
        model_id: u32,
        timestamp: i64,
    ) -> Result<(), String> {
        assert_eq!((outliers.len(), model_id, timestamp), (0, 5, -7));
        self.unsupported(service_id::SERVER_OUTLIER_UPDATE)
    }

    async fn insert_detection_events(
        &self,
        model_id: u32,
        round: u32,
        events: &[DetectionEvent],
    ) -> Result<(), String> {
        assert_eq!((model_id, round), (1, 2));
        assert_eq!(events, [fixture_event(1, 1.0)]);
        self.unsupported(service_id::SERVER_EVENT_INSERT_LABELS)
    }

    async fn insert_data_source(&self, source: &DataSource) -> Result<u32, String> {
        assert_eq!((source.id, source.address.port()), (1, 42));
        self.unsupported(service_id::SERVER_DATA_SOURCE_INSERT)
    }

    async fn get_trusted_domain_list(&self) -> Result<Vec<String>, String> {
        self.unsupported(service_id::SERVER_LIST_TRUSTED_DOMAIN)
    }

    async fn get_outliers(
        &self,
        model_id: u32,
        timestamp: i64,
    ) -> Result<Vec<(String, Vec<i64>)>, String> {
        assert_eq!((model_id, timestamp), (2, -1));
        self.unsupported(service_id::SERVER_OUTLIER_GET)
    }

    async fn get_tor_exit_node_list(&self) -> Result<Vec<String>, String> {
        self.unsupported(service_id::SERVER_LIST_TOR_EXIT_NODE)
    }

    async fn get_internal_network_list(&self, peer: &str) -> Result<HostNetworkGroup, String> {
        assert_eq!(peer, "verified-peer");
        self.unsupported(service_id::SERVER_LIST_INTERNAL_NETWORK)
    }

    async fn get_exclusion_list(&self, peer: &str) -> Result<Vec<NetworkListItem>, String> {
        assert_eq!(peer, "verified-peer");
        self.unsupported(service_id::SERVER_LIST_EXCLUSION_LIST)
    }

    async fn get_watchlist(&self, peer: &str) -> Result<Vec<NetworkListItem>, String> {
        assert_eq!(peer, "verified-peer");
        self.unsupported(service_id::SERVER_LIST_WATCHLIST)
    }

    async fn get_pretrained_model(&self, name: &str) -> Result<Vec<u8>, String> {
        assert_eq!(name, "pretrained");
        self.unsupported(service_id::SERVER_MODEL_GET_PRETRAINED)
    }

    async fn get_trusted_user_agent_list(&self) -> Result<Vec<String>, String> {
        self.unsupported(service_id::SERVER_LIST_TRUSTED_USER_AGENT)
    }

    async fn get_time_series_generation_policy_list(
        &self,
        peer: &str,
    ) -> Result<Vec<TimeSeriesGenerationPolicy>, String> {
        assert_eq!(peer, "verified-peer");
        self.unsupported(service_id::SERVER_LIST_TIME_SERIES_GENERATION_POLICY)
    }

    async fn report_customer_data_deletion(
        &self,
        report: &CustomerDataDeletionReport,
    ) -> Result<(), String> {
        assert_eq!((report.id, report.completed_at), (3, Some(-2)));
        self.unsupported(service_id::SERVER_CUSTOMER_DATA_DELETION_REPORT)
    }

    async fn upload_run_model(&self, peer: &str, run_id: u32, model: &[u8]) -> Result<(), String> {
        assert_eq!((peer, run_id, model), ("verified-peer", 7, &[0, 1][..]));
        self.unsupported(service_id::SERVER_RUN_UPLOAD_MODEL)
    }

    async fn report_run(
        &self,
        peer: &str,
        run_id: u32,
        state: ReportedRunState,
        reason: Option<&str>,
    ) -> Result<(), String> {
        assert_eq!(
            (peer, run_id, state, reason),
            ("verified-peer", 7, ReportedRunState::Failed, Some("reason"))
        );
        self.unsupported(service_id::SERVER_RUN_REPORT)
    }

    async fn report_active_runs(&self, peer: &str, ids: &[u32]) -> Result<(), String> {
        assert_eq!(peer, "verified-peer");
        assert_eq!(ids, [7, 8]);
        self.unsupported(service_id::SERVER_RUN_REPORT_ACTIVE)
    }

    async fn report_detector_status(
        &self,
        peer: &str,
        report: &DetectorStatusReport,
    ) -> Result<(), String> {
        assert_eq!((peer, report.detector_id), ("verified-peer", 3));
        assert!(report.detection_models.is_empty() && report.excluded.is_empty());
        self.unsupported(service_id::SERVER_DETECTOR_REPORT_STATUS)
    }
}

pub(super) fn context() -> AuthorizationContext {
    AuthorizationContext::from_peer_context(&PeerContext::new("verified-peer"))
}

#[derive(Clone, Default)]
pub(super) struct EventLog {
    entries: Arc<Mutex<Vec<String>>>,
    fail_callback: Option<&'static str>,
}

impl EventLog {
    fn record(&self, callback: &str, detail: String) -> io::Result<()> {
        self.entries.lock().unwrap().push(detail);
        if self.fail_callback == Some(callback) {
            return Err(io::Error::other(format!("{callback} failed")));
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl DetectionEventStreamHandler for EventLog {
    async fn handle_detection_event(&mut self, message: DetectionEvent) -> io::Result<()> {
        self.record("event", format!("{message:?}"))
    }

    async fn on_error(&mut self, error: &str) -> io::Result<()> {
        self.record("error", error.to_string())
    }

    async fn on_stream_end(&mut self) -> io::Result<()> {
        self.record("end", "end".into())
    }
}

fn delegated_requests(code: u8) -> Vec<u8> {
    let mut bytes = DELEGATED_REQUESTS.to_vec();
    bytes[4] = code;
    bytes
}

pub(super) fn check_events(log: &EventLog) {
    let entries = log.entries.lock().unwrap();
    assert_eq!(entries.len(), 4, "{entries:?}");
    assert_eq!(entries[0], format!("{:?}", fixture_event(1, 1.0)));
    assert_eq!(
        entries[1],
        "decoding error: InvalidIntegerType { expected: I128, found: Reserved }"
    );
    assert_eq!(
        &entries[2..],
        [format!("{:?}", fixture_event(2, 2.0)), "end".to_string()]
    );
}

pub(super) async fn open_requests(
    node: &Connection,
    bytes: &[u8],
) -> (oinq::SendStream, oinq::RecvStream) {
    let (mut send, recv) = node.open_bi().await.unwrap();
    send.write_all(bytes).await.unwrap();
    (send, recv)
}

pub(super) async fn open_events(node: &Connection, bytes: &[u8]) -> oinq::SendStream {
    let mut send = node.open_uni().await.unwrap();
    send.write_all(bytes).await.unwrap();
    send
}

/// The services the requests of `server-requests.bin` invoke, in stream order.
pub(super) const EXPECTED_SERVICES: [ServiceId; 30] = [
    service_id::SERVER_DATA_SOURCE_GET,
    service_id::SERVER_INDICATOR_GET,
    service_id::SERVER_MODEL_GET,
    service_id::SERVER_MODEL_GET_NAMES,
    service_id::SERVER_STATISTICS_INSERT_COLUMN,
    service_id::SERVER_MODEL_INSERT,
    service_id::SERVER_STATISTICS_INSERT_TIME_SERIES,
    service_id::SERVER_MODEL_REMOVE,
    service_id::SERVER_CLUSTER_UPDATE,
    service_id::SERVER_MODEL_UPDATE,
    service_id::SERVER_OUTLIER_UPDATE,
    service_id::SERVER_EVENT_INSERT_LABELS,
    service_id::SERVER_LABEL_GET_DB_PATTERNS,
    service_id::SERVER_DATA_SOURCE_INSERT,
    service_id::SERVER_CERTIFICATE_RENEW,
    service_id::SERVER_LIST_TRUSTED_DOMAIN,
    service_id::SERVER_OUTLIER_GET,
    service_id::SERVER_LIST_TOR_EXIT_NODE,
    service_id::SERVER_LIST_INTERNAL_NETWORK,
    service_id::SERVER_LIST_EXCLUSION_LIST,
    service_id::SERVER_LIST_WATCHLIST,
    service_id::SERVER_MODEL_GET_PRETRAINED,
    service_id::SERVER_LIST_TRUSTED_USER_AGENT,
    service_id::SERVER_CONFIG_GET,
    service_id::SERVER_LIST_TIME_SERIES_GENERATION_POLICY,
    service_id::SERVER_CUSTOMER_DATA_DELETION_REPORT,
    service_id::SERVER_RUN_UPLOAD_MODEL,
    service_id::SERVER_RUN_REPORT,
    service_id::SERVER_RUN_REPORT_ACTIVE,
    service_id::SERVER_DETECTOR_REPORT_STATUS,
];

/// Asserts that the runner authorized every request of `server-requests.bin`
/// before dispatching it, in stream order.
pub(super) fn check_dispatch_trace(trace: &Trace) {
    let mut expected = Vec::new();
    for service in EXPECTED_SERVICES {
        expected.push(Observation::Authorization(service));
        // This method uses the actual default implementation.
        if service != service_id::SERVER_MODEL_GET_NAMES {
            expected.push(Observation::Handler(service));
        }
    }
    assert_eq!(*trace.lock().unwrap(), expected);
}

#[tokio::test]
async fn runner_dispatches_every_built_in_on_one_stream() {
    // The agent speaks the current protocol, so the list pulls reach the
    // handler; an earlier agent's are answered without it.
    let (incoming, _, _, node) =
        raw_sessions_at(SessionOptions::legacy_compatible(), "0.61.0").await;
    let handler = Arc::new(FixtureHandler::default());
    let trace = handler.0.clone();
    let policy = Policy {
        trace: trace.clone(),
        deny: None,
    };
    let mut incoming = incoming.with_authorization(context(), Arc::new(policy));

    let (mut send, mut recv) = open_requests(&node, REQUESTS).await;
    send.finish().unwrap();
    let runner = tokio::spawn(request_stream(&mut incoming).await.run(handler));
    assert!(matches!(
        runner.await.unwrap(),
        Ok(ServerRequestOutcome::Finished)
    ));
    let mut responses = Vec::new();
    recv.read_to_end(&mut responses).await.unwrap();
    assert_eq!(responses, RESPONSES);

    check_dispatch_trace(&trace);
}

#[tokio::test]
async fn runner_denies_a_later_request_before_parsing_or_dispatch() {
    let (incoming, _, _, node) = raw_sessions(SessionOptions::legacy_compatible()).await;
    let handler = Arc::new(FixtureHandler::default());
    let trace = handler.0.clone();
    let policy = Policy {
        trace: trace.clone(),
        ..Policy::deny_model()
    };
    let mut incoming = incoming.with_authorization(context(), Arc::new(policy));

    let (mut send, mut recv) = open_requests(&node, &DENIED_REQUESTS[..GET_CONFIG.len()]).await;
    let runner = tokio::spawn(request_stream(&mut incoming).await.run(handler));
    let mut first = [0; 19];
    recv.read_exact(&mut first).await.unwrap();
    assert_eq!(first, DENIED_RESPONSES[..first.len()]);

    // Even an invalid argument to the denied service gets the legacy denial.
    send.write_all(MALFORMED_REQUEST).await.unwrap();
    send.write_all(GET_CONFIG).await.unwrap();
    send.finish().unwrap();
    let Err(error) = runner.await.unwrap() else {
        panic!("expected denial");
    };
    assert_eq!(error.certainty(), Some(OutcomeCertainty::Rejected));
    assert!(
        matches!(error, ServerRunError::AuthorizationDenied { service, source }
        if service == service_id::SERVER_MODEL_GET && source.reason() == "private policy reason")
    );
    let mut rest = Vec::new();
    recv.read_to_end(&mut rest).await.unwrap();
    assert_eq!(rest, DENIED_RESPONSES[first.len()..]);
    assert_eq!(
        *trace.lock().unwrap(),
        [
            Observation::Authorization(service_id::SERVER_CONFIG_GET),
            Observation::Handler(service_id::SERVER_CONFIG_GET),
            Observation::Authorization(service_id::SERVER_MODEL_GET),
        ]
    );
}

/// Each endpoint operation enforces its own policy before parsing or dispatch.
#[tokio::test]
async fn runner_denies_endpoint_operations_before_dispatch() {
    for (code, service) in ENDPOINT_SERVICES {
        let (incoming, _, _, node) = raw_sessions(SessionOptions::legacy_compatible()).await;
        let policy = Policy {
            deny: Some(service),
            ..Policy::default()
        };
        let trace = policy.trace.clone();
        let mut incoming = incoming.with_authorization(context(), Arc::new(policy));
        // Invalid arguments must still receive a denial, and no later request runs.
        let requests = [request_frame(code, &()).as_slice(), GET_CONFIG].concat();
        let (mut send, mut recv) = open_requests(&node, &requests).await;
        send.finish().unwrap();
        let result = request_stream(&mut incoming)
            .await
            .run(Arc::new(FixtureHandler::default()))
            .await;
        assert!(matches!(
            result,
            Err(ServerRunError::AuthorizationDenied { service: actual, source })
                if actual == service && source.reason() == "private policy reason"
        ));
        let mut responses = Vec::new();
        recv.read_to_end(&mut responses).await.unwrap();
        let frames = response_frames(&responses);
        let [answer] = frames.as_slice() else {
            panic!("expected only the denial response");
        };
        assert_eq!(
            decode_response::<()>(answer),
            Err("authorization denied".into())
        );
        assert_eq!(
            *trace.lock().unwrap(),
            [Observation::Authorization(service)]
        );
    }
}

#[tokio::test]
async fn runner_reevaluates_policy_for_the_same_service() {
    #[derive(Default)]
    struct AllowFirst(std::sync::atomic::AtomicUsize);

    impl AuthorizerV2 for AllowFirst {
        fn authorize_with_context(
            &self,
            _: &AuthorizationContext,
            service: &ServiceId,
        ) -> Result<(), AuthorizationError> {
            assert_eq!(*service, service_id::SERVER_CONFIG_GET);
            if self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 0 {
                Ok(())
            } else {
                Err(AuthorizationError::new("later policy decision"))
            }
        }
    }

    let (incoming, _, _, node) = raw_sessions(SessionOptions::legacy_compatible()).await;
    let handler = Arc::new(FixtureHandler::default());
    let mut incoming = incoming.with_authorization(context(), Arc::new(AllowFirst::default()));
    let (mut send, mut recv) = open_requests(&node, GET_CONFIG).await;
    send.write_all(GET_CONFIG).await.unwrap();
    send.finish().unwrap();
    assert!(matches!(
        request_stream(&mut incoming)
            .await
            .run(handler.clone())
            .await,
        Err(ServerRunError::AuthorizationDenied { .. }),
    ));
    let mut responses = Vec::new();
    recv.read_to_end(&mut responses).await.unwrap();
    assert_eq!(responses, DENIED_RESPONSES);
    assert_eq!(
        *handler.0.lock().unwrap(),
        [Observation::Handler(service_id::SERVER_CONFIG_GET)]
    );
}

#[tokio::test]
async fn runner_unknown_code_is_terminal_and_admission_binds_policy() {
    let (mut incoming, _, _, node) = raw_sessions(SessionOptions::legacy_compatible()).await;
    let handler = Arc::new(FixtureHandler::default());
    let policy = Arc::new(Policy::default());

    // Listener admission binds the policy before exposing incoming streams.
    let (mut send, mut recv) = open_requests(&node, GET_CONFIG).await;
    send.finish().unwrap();
    assert!(matches!(
        request_stream(&mut incoming)
            .await
            .run(handler.clone())
            .await,
        Ok(ServerRequestOutcome::Finished)
    ));
    let mut replies = Vec::new();
    recv.read_to_end(&mut replies).await.unwrap();
    assert_eq!(replies, b"\x00\x00\x00\x0f\x00\x0dconfiguration");
    assert_eq!(
        *handler.0.lock().unwrap(),
        [Observation::Handler(service_id::SERVER_CONFIG_GET)]
    );
    handler.0.lock().unwrap().clear();

    let mut incoming = incoming.with_authorization(context(), policy.clone());
    let (mut send, mut recv) = open_requests(&node, UNKNOWN_REQUESTS).await;
    send.finish().unwrap();
    let Err(error) = request_stream(&mut incoming)
        .await
        .run(handler.clone())
        .await
    else {
        panic!("expected unknown request error");
    };
    assert_eq!(error.certainty(), Some(OutcomeCertainty::Rejected));
    assert!(matches!(
        error,
        ServerRunError::UnknownRequestCode { code: 999 }
    ));
    let mut replies = Vec::new();
    recv.read_to_end(&mut replies).await.unwrap();
    assert_eq!(replies, UNKNOWN_RESPONSES);
    assert!(handler.0.lock().unwrap().is_empty());
    assert!(policy.trace.lock().unwrap().is_empty());
}

#[tokio::test]
async fn runner_preserves_local_rejections_when_the_reply_exceeds_the_budget() {
    let mut options = SessionOptions::legacy_compatible();
    // A GetConfig request and its successful reply fit this limit.
    options.unary = SessionFrameLimit::new(16).unwrap();
    let (incoming, _, _, node) = raw_sessions(options).await;
    let policy = Arc::new(Policy {
        deny: Some(service_id::SERVER_CONFIG_GET),
        ..Policy::default()
    });
    let mut incoming = incoming.with_authorization(context(), policy.clone());
    let handler = Arc::new(FixtureHandler::default());

    for (request, denied_service) in [
        (GET_CONFIG, Some(service_id::SERVER_CONFIG_GET)),
        (UNKNOWN_REQUESTS, None),
    ] {
        let (mut send, mut recv) = open_requests(&node, request).await;
        send.finish().unwrap();
        let Err(error) = request_stream(&mut incoming)
            .await
            .run(handler.clone())
            .await
        else {
            panic!("expected a local rejection");
        };
        match (denied_service, &error) {
            (Some(expected), ServerRunError::AuthorizationDenied { service, source }) => {
                assert_eq!(*service, expected);
                assert_eq!(source.reason(), "private policy reason");
            }
            (None, ServerRunError::UnknownRequestCode { code }) => assert_eq!(*code, 999),
            (_, error) => panic!("unexpected rejection: {error:?}"),
        }
        assert_eq!(error.certainty(), Some(OutcomeCertainty::Rejected));
        assert_eq!(
            recv.read_u8().await.unwrap_err().kind(),
            io::ErrorKind::ConnectionReset
        );
    }
    assert_eq!(
        *policy.trace.lock().unwrap(),
        [Observation::Authorization(service_id::SERVER_CONFIG_GET)]
    );
    assert!(handler.0.lock().unwrap().is_empty());
}

#[tokio::test]
async fn runner_delegates_registered_codes_and_can_resume() {
    let (incoming, _, _, node) = raw_sessions(SessionOptions::legacy_compatible()).await;
    let handler = Arc::new(FixtureHandler::default());
    let trace = handler.0.clone();
    let policy = Policy {
        trace: trace.clone(),
        deny: None,
    };
    let mut incoming = incoming.with_authorization(context(), Arc::new(policy));

    for (code, service) in [
        (2, service_id::SERVER_EVENT_GET_MAX_ID_NUM),
        (9, service_id::SERVER_OUTLIER_REMOVE),
        (14, service_id::SERVER_DATA_SOURCE_LIST),
    ] {
        let (mut send, mut recv) = open_requests(&node, &delegated_requests(code)).await;
        send.finish().unwrap();
        let ServerRequestOutcome::Unhandled(request) = request_stream(&mut incoming)
            .await
            .run(handler.clone())
            .await
            .unwrap()
        else {
            panic!("expected legacy handoff");
        };
        assert_eq!(request.code(), u32::from(code));
        assert_eq!(request.body(), b"\x06opaque");
        assert_eq!(
            *trace.lock().unwrap(),
            [Observation::Authorization(service)]
        );

        let stream = request.respond(Ok(7_u32)).await.unwrap();
        assert!(matches!(
            stream.run(handler.clone()).await.unwrap(),
            ServerRequestOutcome::Finished
        ));
        let mut responses = Vec::new();
        recv.read_to_end(&mut responses).await.unwrap();
        let delegated_response = &[0, 0, 0, 2, 0, 7];
        assert_eq!(&responses[..delegated_response.len()], delegated_response);
        assert_eq!(
            &responses[delegated_response.len()..],
            &DENIED_RESPONSES[..19]
        );
        assert_eq!(
            *trace.lock().unwrap(),
            [
                Observation::Authorization(service),
                Observation::Authorization(service_id::SERVER_CONFIG_GET),
                Observation::Handler(service_id::SERVER_CONFIG_GET),
            ]
        );
        trace.lock().unwrap().clear();
    }
}

#[tokio::test]
async fn runner_separates_malformed_arguments_and_truncation_from_clean_eof() {
    let (incoming, _, _, node) = raw_sessions(SessionOptions::legacy_compatible()).await;
    let handler = Arc::new(FixtureHandler::default());
    let policy = Arc::new(Policy::default());
    let mut incoming = incoming.with_authorization(context(), policy.clone());

    // A complete label-lookup frame with one pair and an invalid UTF-8 name.
    let malformed_label = [
        &[0, 0, 0, 9][..],
        &GET_LABEL_DB_PATTERNS.to_le_bytes(),
        &[1, 1, 0xff, 1, b'r'],
    ]
    .concat();
    for (bytes, service) in [
        (MALFORMED_REQUEST, service_id::SERVER_MODEL_GET),
        (&malformed_label, service_id::SERVER_LABEL_GET_DB_PATTERNS),
    ] {
        let (mut send, mut recv) = open_requests(&node, bytes).await;
        send.finish().unwrap();
        assert!(matches!(
            request_stream(&mut incoming)
                .await
                .run(handler.clone())
                .await,
            Err(ServerRunError::Session(SessionError::Malformed {
                certainty: None,
                ..
            }))
        ));
        assert_eq!(recv.read(&mut [0]).await.unwrap(), 0);
        assert_eq!(
            std::mem::take(&mut *policy.trace.lock().unwrap()),
            [Observation::Authorization(service)]
        );
    }

    for bytes in [TRUNCATED_REQUEST, &[0, 0, 0, 1, 36][..]] {
        let (mut send, mut recv) = open_requests(&node, bytes).await;
        send.finish().unwrap();
        assert!(matches!(
            request_stream(&mut incoming)
                .await
                .run(handler.clone())
                .await,
            Err(ServerRunError::Session(SessionError::Malformed { .. }))
        ));
        assert_eq!(
            recv.read_u8().await.unwrap_err().kind(),
            io::ErrorKind::ConnectionReset
        );
    }
    assert!(handler.0.lock().unwrap().is_empty());
}

struct ConfigResponse(usize);

#[async_trait::async_trait]
impl Handler for ConfigResponse {
    async fn get_config(&self, _: &str) -> Result<String, String> {
        Ok("x".repeat(self.0))
    }
}

#[tokio::test]
async fn owned_request_runner_abort_at_read_handler_and_write_boundaries() {
    use tokio::{
        sync::Notify,
        time::{Duration, timeout},
    };

    struct SlowHandler(Arc<Notify>);
    #[async_trait::async_trait]
    impl Handler for SlowHandler {
        async fn get_config(&self, _: &str) -> Result<String, String> {
            self.0.notify_one();
            std::future::pending().await
        }
    }

    let (incoming, _, _, node) = raw_sessions(SessionOptions::legacy_compatible()).await;
    let mut incoming = incoming.with_authorization(context(), Arc::new(Policy::default()));

    let (send, mut recv) = open_requests(&node, &GET_CONFIG[..2]).await;
    let runner = request_stream(&mut incoming)
        .await
        .run(Arc::new(FixtureHandler::default()));
    {
        let mut runner = tokio_test::task::spawn(runner);
        assert!(runner.poll().is_pending());
    }
    assert_eq!(send.stopped().await.unwrap().unwrap().get(), 1);
    assert_eq!(
        recv.read_u8().await.unwrap_err().kind(),
        io::ErrorKind::ConnectionReset
    );

    let entered = Arc::new(Notify::new());
    let (send, mut recv) = open_requests(&node, GET_CONFIG).await;
    let runner = tokio::spawn(
        request_stream(&mut incoming)
            .await
            .run(Arc::new(SlowHandler(entered.clone()))),
    );
    entered.notified().await;
    runner.abort();
    assert!(runner.await.err().unwrap().is_cancelled());
    assert_eq!(send.stopped().await.unwrap().unwrap().get(), 1);
    assert_eq!(
        recv.read_u8().await.unwrap_err().kind(),
        io::ErrorKind::ConnectionReset
    );

    let (send, mut recv) = open_requests(&node, GET_CONFIG).await;
    // The response exceeds the peer’s receive window while it waits to read.
    let runner = tokio::spawn(
        request_stream(&mut incoming)
            .await
            .run(Arc::new(ConfigResponse(4 * 1024 * 1024))),
    );
    assert!(
        timeout(Duration::from_secs(5), recv.read_u32())
            .await
            .unwrap()
            .unwrap()
            > 4 * 1024 * 1024
    );
    runner.abort();
    assert!(runner.await.err().unwrap().is_cancelled());
    assert_eq!(send.stopped().await.unwrap().unwrap().get(), 1);
    assert_eq!(
        recv.read_to_end(&mut Vec::new()).await.unwrap_err().kind(),
        io::ErrorKind::ConnectionReset
    );
}

#[tokio::test]
async fn owned_event_runner_resumes_split_header_and_matches_legacy_callbacks() {
    let (mut incoming, _, _, node) = raw_sessions(SessionOptions::legacy_compatible()).await;
    let mut send = open_events(&node, &EVENTS[..1]).await;
    let mut receiver = event_stream(&mut incoming).await;
    {
        let mut pending = tokio_test::task::spawn(receiver.next());
        assert!(pending.poll().is_pending());
    }
    let log = EventLog::default();
    let runner = tokio::spawn(receiver.run(log.clone()));
    send.write_all(&EVENTS[1..]).await.unwrap();
    send.finish().unwrap();
    runner.await.unwrap().unwrap();
    check_events(&log);
}

#[tokio::test]
async fn event_runner_distinguishes_clean_end_truncation_and_callback_failures() {
    let (mut incoming, _, _, node) = raw_sessions(SessionOptions::legacy_compatible()).await;

    for (bytes, expected_header_error) in [
        (&EVENTS[..1], true),
        (&EVENTS[..3], false),
        (TRUNCATED_EVENT, false),
    ] {
        let mut send = open_events(&node, bytes).await;
        send.finish().unwrap();
        let log = EventLog::default();
        let error = event_stream(&mut incoming)
            .await
            .run(log.clone())
            .await
            .unwrap_err();
        if expected_header_error {
            assert!(
                matches!(error, ServerRunError::Session(SessionError::Transport { source, .. }) if
                matches!(&source, review_protocol::session::TransportFailure::StreamFailed(error) if error.downcast_ref::<io::Error>().is_some_and(|e| e.kind() == io::ErrorKind::UnexpectedEof)))
            );
        } else {
            assert!(
                matches!(error, ServerRunError::Session(SessionError::Malformed { source, .. }) if
                matches!(source.downcast_ref::<review_protocol::session::FrameError>(),
                    Some(review_protocol::session::FrameError::Truncated { .. })))
            );
        }
        assert!(log.entries.lock().unwrap().is_empty());
    }
    for (callback, bytes, count) in [
        ("event", EVENTS, 1),
        ("error", EVENTS, 2),
        ("end", &EVENTS[..2], 1),
    ] {
        let mut send = open_events(&node, bytes).await;
        send.finish().unwrap();
        let log = EventLog {
            fail_callback: Some(callback),
            ..EventLog::default()
        };
        assert!(
            matches!(event_stream(&mut incoming).await.run(log.clone()).await,
            Err(ServerRunError::DetectionEventHandler(error)) if error.to_string() == format!("{callback} failed"))
        );
        assert_eq!(log.entries.lock().unwrap().len(), count);
    }

    let send = open_events(&node, &EVENTS[..1]).await;
    let log = EventLog::default();
    {
        let mut runner =
            tokio_test::task::spawn(event_stream(&mut incoming).await.run(log.clone()));
        assert!(runner.poll().is_pending());
    }
    assert_eq!(send.stopped().await.unwrap().unwrap().get(), 1);
    assert!(log.entries.lock().unwrap().is_empty());
}

#[tokio::test]
async fn processing_enforces_explicit_frame_limits() {
    use review_protocol::session::FrameError;

    let mut options = SessionOptions::legacy_compatible();
    for limit in [
        options.handshake,
        options.unary,
        options.detection_events,
        options.package_chunks,
    ] {
        assert_eq!(limit.get(), u32::MAX as usize);
    }
    assert!(options.operation_timeout.is_none());
    options.unary = SessionFrameLimit::new(32).unwrap();
    options.detection_events = SessionFrameLimit::new(4).unwrap();
    let (incoming, _, _, node) = raw_sessions(options).await;
    let policy = Arc::new(Policy::default());
    let handler = Arc::new(FixtureHandler::default());
    let mut incoming = incoming.with_authorization(context(), policy.clone());
    let (_send, _recv) = open_requests(&node, &[0, 0, 0, 33]).await;
    assert!(matches!(
        request_stream(&mut incoming)
            .await
            .run(handler.clone())
            .await,
        Err(ServerRunError::Session(SessionError::LimitExceeded {
            source: FrameError::TooLarge { .. },
            ..
        }))
    ));
    assert!(policy.trace.lock().unwrap().is_empty());

    let (_send, mut recv) = open_requests(&node, GET_CONFIG).await;
    assert!(matches!(
        request_stream(&mut incoming)
            .await
            .run(Arc::new(ConfigResponse(33)))
            .await,
        Err(ServerRunError::Session(SessionError::LimitExceeded {
            source: FrameError::TooLarge { .. },
            certainty: Some(OutcomeCertainty::Unknown),
        }))
    ));
    assert_eq!(
        recv.read_u8().await.unwrap_err().kind(),
        io::ErrorKind::ConnectionReset
    );

    let _send = open_events(&node, &[0, 0, 0, 0, 0, 5]).await;
    assert!(matches!(
        event_stream(&mut incoming)
            .await
            .run(EventLog::default())
            .await,
        Err(ServerRunError::Session(SessionError::LimitExceeded {
            source: FrameError::TooLarge { .. },
            ..
        }))
    ));
}

#[tokio::test]
async fn low_level_first_response_limit_after_request_is_unknown() {
    use review_protocol::session::{FrameError, ServerRequest};

    let mut options = SessionOptions::legacy_compatible();
    options.unary = SessionFrameLimit::new(32).unwrap();
    let (mut incoming, _, _, node) = raw_sessions(options).await;
    let (_send, _recv) = open_requests(&node, GET_CONFIG).await;
    let mut stream = request_stream(&mut incoming).await;
    let Some(ServerRequest::GetConfig { reply, .. }) = stream.next().await.unwrap() else {
        panic!("wrong request");
    };
    assert!(matches!(
        reply.respond(Ok("x".repeat(33))).await,
        Err(SessionError::LimitExceeded {
            source: FrameError::TooLarge { .. },
            certainty: Some(OutcomeCertainty::Unknown),
        })
    ));
}

#[tokio::test]
async fn label_lookup_uses_the_borrowed_argument_budget() {
    use std::sync::atomic::{AtomicBool, Ordering};

    use review_protocol::session::FrameError;

    const NAMES: [(&str, &str); 32] = [("d", "r"); 32];

    #[derive(Default)]
    struct LabelLookup(AtomicBool);

    #[async_trait::async_trait]
    impl Handler for LabelLookup {
        async fn get_labeldb_patterns(
            &self,
            names: &[(&str, &str)],
        ) -> Result<Vec<(String, Option<LabelDb>)>, String> {
            assert_eq!(names, NAMES);
            self.0.store(true, Ordering::Relaxed);
            Ok(Vec::new())
        }
    }

    let mut payload = GET_LABEL_DB_PATTERNS.to_le_bytes().to_vec();
    bincode::serde::encode_into_std_write(
        NAMES.as_slice(),
        &mut payload,
        bincode::config::standard(),
    )
    .unwrap();
    let mut request = u32::try_from(payload.len()).unwrap().to_be_bytes().to_vec();
    request.extend_from_slice(&payload);
    let budget = size_of_val(&NAMES)
        + NAMES
            .iter()
            .map(|(db, rule)| db.len() + rule.len())
            .sum::<usize>();
    assert!(payload.len() < budget - 1);

    for limit in [budget, budget - 1] {
        let mut options = SessionOptions::legacy_compatible();
        options.unary = SessionFrameLimit::new(limit).unwrap();
        let (incoming, _, _, node) = raw_sessions(options).await;
        let mut incoming = incoming.with_authorization(context(), Arc::new(Policy::default()));
        let handler = Arc::new(LabelLookup::default());
        let (mut send, mut recv) = open_requests(&node, &request).await;
        send.finish().unwrap();
        let outcome = request_stream(&mut incoming)
            .await
            .run(handler.clone())
            .await;

        if limit == budget {
            assert!(matches!(outcome, Ok(ServerRequestOutcome::Finished)));
            assert!(handler.0.load(Ordering::Relaxed));
        } else {
            assert!(matches!(
                outcome,
                Err(ServerRunError::Session(SessionError::LimitExceeded {
                    source: FrameError::Decode(_),
                    ..
                }))
            ));
            assert_eq!(recv.read(&mut [0]).await.unwrap(), 0);
            assert!(!handler.0.load(Ordering::Relaxed));
        }
    }
}

/// Request 13 with every detection event of the batch, one of which fails
/// `validate` between valid ones, reaches `insert_detection_events` whole and
/// in order through the owned runner, which answers success. The request is
/// authorized as `server.event.insert_labels`.
#[cfg(feature = "test-support")]
#[tokio::test]
async fn runner_delivers_every_detection_event_unvalidated() {
    use review_protocol::test::{INVALID_DETECTION_EVENT, detection_events};

    type Received = (u32, u32, Vec<DetectionEvent>);

    #[derive(Default)]
    struct Collect(Mutex<Vec<Received>>);

    #[async_trait::async_trait]
    impl Handler for Collect {
        async fn insert_detection_events(
            &self,
            model_id: u32,
            round: u32,
            events: &[DetectionEvent],
        ) -> Result<(), String> {
            self.0
                .lock()
                .unwrap()
                .push((model_id, round, events.to_vec()));
            Ok(())
        }
    }

    let events = detection_events();
    assert!(events[INVALID_DETECTION_EVENT].validate().is_err());
    // Independent legacy request layout: big-endian length, little-endian
    // code 13, bincode 2 standard arguments.
    let arguments =
        bincode::serde::encode_to_vec((7_u32, 8_u32, &events), bincode::config::standard())
            .unwrap();
    let mut request = u32::try_from(4 + arguments.len())
        .unwrap()
        .to_be_bytes()
        .to_vec();
    request.extend(13_u32.to_le_bytes());
    request.extend(arguments);

    let (incoming, _, _, node) = raw_sessions(SessionOptions::legacy_compatible()).await;
    let policy = Policy::default();
    let trace = policy.trace.clone();
    let mut incoming = incoming.with_authorization(context(), Arc::new(policy));
    let handler = Arc::new(Collect::default());
    let (mut send, mut recv) = open_requests(&node, &request).await;
    send.finish().unwrap();
    assert!(matches!(
        request_stream(&mut incoming)
            .await
            .run(handler.clone())
            .await,
        Ok(ServerRequestOutcome::Finished)
    ));
    let mut responses = Vec::new();
    recv.read_to_end(&mut responses).await.unwrap();
    // One frame holding `Ok(())`.
    assert_eq!(responses, [0, 0, 0, 1, 0]);
    assert_eq!(*handler.0.lock().unwrap(), [(7, 8, events)]);
    assert_eq!(
        *trace.lock().unwrap(),
        [Observation::Authorization(
            service_id::SERVER_EVENT_INSERT_LABELS
        )]
    );
}

/// Splits a response stream into its frame bodies: a four-byte big-endian
/// length, then that many bytes.
fn response_frames(mut bytes: &[u8]) -> Vec<&[u8]> {
    let mut frames = Vec::new();
    while let Some((len, rest)) = bytes.split_first_chunk::<4>() {
        let (body, rest) = rest.split_at(usize::try_from(u32::from_be_bytes(*len)).unwrap());
        frames.push(body);
        bytes = rest;
    }
    assert!(bytes.is_empty(), "a response frame is truncated");
    frames
}

/// Checks that the answers to an exclusion-list pull, a watchlist pull and
/// `get_config`, in that order, refuse both pulls for the advertised `0.49.0`
/// and answer `get_config`.
fn assert_list_pulls_refused(responses: &[u8]) {
    let frames = response_frames(responses);
    let [exclusion_list, watchlist, config] = frames.as_slice() else {
        panic!("expected three responses, got {}", frames.len());
    };
    for (code, frame) in [(32, exclusion_list), (33, watchlist)] {
        let (answer, _) = bincode::serde::decode_from_slice::<
            Result<Vec<NetworkListItem>, String>,
            _,
        >(frame, bincode::config::standard())
        .unwrap();
        assert_eq!(
            answer,
            Err(format!(
                "request code {code} requires protocol >=0.50.0, but the agent advertised 0.49.0"
            ))
        );
    }
    let (answer, _) = bincode::serde::decode_from_slice::<Result<String, String>, _>(
        config,
        bincode::config::standard(),
    )
    .unwrap();
    assert_eq!(answer, Ok("configuration".to_string()));
}

/// The runner answers an exclusion-list or watchlist pull from an agent that
/// advertised `0.49.0` with an error, without invoking the handler, and
/// continues: the `0.50.0` item list it would send can decode on that agent as
/// a different list.
#[tokio::test]
async fn runner_refuses_list_pulls_from_an_agent_before_item_lists() {
    let (incoming, _, _, node) = raw_sessions(SessionOptions::legacy_compatible()).await;
    let handler = Arc::new(FixtureHandler::default());
    let trace = handler.0.clone();
    let policy = Policy {
        trace: trace.clone(),
        deny: None,
    };
    let mut incoming = incoming.with_authorization(context(), Arc::new(policy));

    let requests = [GET_EXCLUSION_LIST, GET_WATCHLIST, GET_CONFIG].concat();
    let (mut send, mut recv) = open_requests(&node, &requests).await;
    send.finish().unwrap();
    assert!(matches!(
        request_stream(&mut incoming).await.run(handler).await,
        Ok(ServerRequestOutcome::Finished)
    ));
    let mut responses = Vec::new();
    recv.read_to_end(&mut responses).await.unwrap();
    assert_list_pulls_refused(&responses);
    // The policy still runs first; only the handler is skipped.
    assert_eq!(
        *trace.lock().unwrap(),
        [
            Observation::Authorization(service_id::SERVER_LIST_EXCLUSION_LIST),
            Observation::Authorization(service_id::SERVER_LIST_WATCHLIST),
            Observation::Authorization(service_id::SERVER_CONFIG_GET),
            Observation::Handler(service_id::SERVER_CONFIG_GET),
        ]
    );
}

/// The low-level stream answers the same list pulls with the same error and
/// returns only the next request.
#[tokio::test]
async fn low_level_stream_refuses_list_pulls_from_an_agent_before_item_lists() {
    use review_protocol::session::ServerRequest;

    let (mut incoming, _, _, node) = raw_sessions(SessionOptions::legacy_compatible()).await;
    let requests = [GET_EXCLUSION_LIST, GET_WATCHLIST, GET_CONFIG].concat();
    let (mut send, mut recv) = open_requests(&node, &requests).await;
    send.finish().unwrap();
    let mut stream = request_stream(&mut incoming).await;
    let Some(ServerRequest::GetConfig { reply, .. }) = stream.next().await.unwrap() else {
        panic!("expected get_config");
    };
    reply
        .respond(Ok("configuration".to_string()))
        .await
        .unwrap();
    assert!(stream.next().await.unwrap().is_none());
    stream.finish().unwrap();
    let mut responses = Vec::new();
    recv.read_to_end(&mut responses).await.unwrap();
    assert_list_pulls_refused(&responses);
}

/// Returns a legacy request frame: big-endian length, little-endian `code`,
/// bincode 2 standard `arguments`.
fn request_frame<T: serde::Serialize>(code: u32, arguments: &T) -> Vec<u8> {
    let arguments = bincode::serde::encode_to_vec(arguments, bincode::config::standard()).unwrap();
    let mut frame = u32::try_from(4 + arguments.len())
        .unwrap()
        .to_be_bytes()
        .to_vec();
    frame.extend(code.to_le_bytes());
    frame.extend(arguments);
    frame
}

/// Decodes a response frame body as `Result<T, String>`, consuming it whole.
fn decode_response<T: serde::de::DeserializeOwned>(frame: &[u8]) -> Result<T, String> {
    let (answer, len) = bincode::serde::decode_from_slice::<Result<T, String>, _>(
        frame,
        bincode::config::standard(),
    )
    .unwrap();
    assert_eq!(len, frame.len());
    answer
}

/// The owned runner serves each DAI request (codes 45 through 51) on one
/// stream through the handler, returns the handler's replies intact, and
/// authorizes each with its own service ID.
#[cfg(feature = "test-support")]
#[tokio::test]
async fn runner_serves_every_dai_request() {
    use review_protocol::{
        test::{
            DAI_RENEWED_LEASE_END, DaiTestHandler, dai_cursors, dai_extractor_config,
            dai_observation_batches, dai_range_days, dai_range_grants, dai_range_late,
            dai_range_marks, dai_range_unit, dai_sensors, dai_store_acks,
        },
        types::{DaiCursors, DaiExtractorConfig, DaiRangeGrant, DaiRangeMark, DaiStoreAck},
    };

    let requests = [
        request_frame(45, &dai_sensors()),
        request_frame(46, &dai_sensors()),
        request_frame(47, &dai_observation_batches()[0]),
        request_frame(48, &(dai_range_unit(), 5_u64)),
        request_frame(49, &(dai_range_unit(), 0x0bad_cafe_0bad_cafe_u64)),
        request_frame(50, &dai_range_days()[0]),
        request_frame(51, &dai_range_late()),
    ]
    .concat();

    let (incoming, _, _, node) =
        raw_sessions_at(SessionOptions::legacy_compatible(), "0.61.0").await;
    let policy = Policy::default();
    let trace = policy.trace.clone();
    let mut incoming = incoming.with_authorization(context(), Arc::new(policy));
    let handler = Arc::new(DaiTestHandler {
        peer: "verified-peer",
    });
    let (mut send, mut recv) = open_requests(&node, &requests).await;
    send.finish().unwrap();
    assert!(matches!(
        request_stream(&mut incoming).await.run(handler).await,
        Ok(ServerRequestOutcome::Finished)
    ));
    let mut responses = Vec::new();
    recv.read_to_end(&mut responses).await.unwrap();

    let frames = response_frames(&responses);
    let [config, cursors, observations, begin, renew, range_day, late] = frames.as_slice() else {
        panic!("expected seven responses, got {}", frames.len());
    };
    assert_eq!(
        decode_response::<DaiExtractorConfig>(config),
        Ok(dai_extractor_config())
    );
    assert_eq!(decode_response::<DaiCursors>(cursors), Ok(dai_cursors()));
    assert_eq!(
        decode_response::<DaiStoreAck>(observations),
        Ok(dai_store_acks().remove(1))
    );
    assert_eq!(
        decode_response::<DaiRangeGrant>(begin),
        Ok(dai_range_grants().remove(0))
    );
    assert_eq!(
        decode_response::<Option<i64>>(renew),
        Ok(Some(DAI_RENEWED_LEASE_END))
    );
    assert_eq!(
        decode_response::<DaiStoreAck>(range_day),
        Ok(dai_store_acks().remove(1))
    );
    assert_eq!(
        decode_response::<Vec<DaiRangeMark>>(late),
        Ok(dai_range_marks())
    );
    assert_eq!(
        *trace.lock().unwrap(),
        [
            service_id::SERVER_DAI_GET_EXTRACTOR_CONFIG,
            service_id::SERVER_DAI_GET_CURSORS,
            service_id::SERVER_DAI_SEND_OBSERVATIONS,
            service_id::SERVER_DAI_BEGIN_RANGE_DAY,
            service_id::SERVER_DAI_RENEW_RANGE_DAY,
            service_id::SERVER_DAI_SEND_RANGE_DAY,
            service_id::SERVER_DAI_REPORT_RANGE_LATE,
        ]
        .map(Observation::Authorization)
    );
}

/// The owned runner serves each DAI host evidence request (codes 61 through
/// 65) on one stream through the handler, returns the handler's replies
/// intact, and authorizes each with its own service ID.
#[cfg(feature = "test-support")]
#[tokio::test]
async fn runner_serves_every_dai_host_request() {
    use review_protocol::{
        test::{
            DaiTestHandler, dai_host_configs, dai_host_confirmation, dai_host_confirmation_acks,
            dai_host_observation_acks, dai_host_observation_batches, dai_host_snapshot_acks,
            dai_host_snapshots, dai_host_status_acks, dai_host_statuses,
        },
        types::{
            DaiHostConfig, DaiHostConfirmationAck, DaiHostObservationAck, DaiHostSnapshotAck,
            DaiHostStatusAck,
        },
    };

    let requests = [
        request_frame(61, &()),
        request_frame(62, &dai_host_observation_batches()[0]),
        request_frame(63, &dai_host_snapshots()[0]),
        request_frame(64, &dai_host_confirmation()),
        request_frame(65, &dai_host_statuses()[0]),
    ]
    .concat();

    let (incoming, _, _, node) =
        raw_sessions_at(SessionOptions::legacy_compatible(), "0.61.0").await;
    let policy = Policy::default();
    let trace = policy.trace.clone();
    let mut incoming = incoming.with_authorization(context(), Arc::new(policy));
    let handler = Arc::new(DaiTestHandler {
        peer: "verified-peer",
    });
    let (mut send, mut recv) = open_requests(&node, &requests).await;
    send.finish().unwrap();
    assert!(matches!(
        request_stream(&mut incoming).await.run(handler).await,
        Ok(ServerRequestOutcome::Finished)
    ));
    let mut responses = Vec::new();
    recv.read_to_end(&mut responses).await.unwrap();

    let frames = response_frames(&responses);
    let [config, observations, snapshot, confirmation, status] = frames.as_slice() else {
        panic!("expected five responses, got {}", frames.len());
    };
    assert_eq!(
        decode_response::<DaiHostConfig>(config),
        Ok(dai_host_configs().remove(0))
    );
    assert_eq!(
        decode_response::<DaiHostObservationAck>(observations),
        Ok(dai_host_observation_acks().remove(0))
    );
    assert_eq!(
        decode_response::<DaiHostSnapshotAck>(snapshot),
        Ok(dai_host_snapshot_acks().remove(0))
    );
    assert_eq!(
        decode_response::<DaiHostConfirmationAck>(confirmation),
        Ok(dai_host_confirmation_acks().remove(0))
    );
    assert_eq!(
        decode_response::<DaiHostStatusAck>(status),
        Ok(dai_host_status_acks().remove(0))
    );
    assert_eq!(
        *trace.lock().unwrap(),
        [
            service_id::SERVER_DAI_GET_HOST_CONFIG,
            service_id::SERVER_DAI_SEND_HOST_OBSERVATIONS,
            service_id::SERVER_DAI_SEND_HOST_SNAPSHOT,
            service_id::SERVER_DAI_CONFIRM_HOST_SNAPSHOTS,
            service_id::SERVER_DAI_SEND_HOST_STATUS,
        ]
        .map(Observation::Authorization)
    );
}

/// The owned runner serves request 52 through the handler's
/// `report_exclusion_counts`, passes each report to it intact (one with no
/// counts among them), returns the handler's replies, and authorizes each
/// request as `SERVER_EXCLUSION_LIST_REPORT_COUNTS`.
#[cfg(feature = "test-support")]
#[tokio::test]
async fn runner_serves_exclusion_count_reports() {
    use review_protocol::{test::engine_exclusion_reports, types::EngineExclusionReport};

    #[derive(Default)]
    struct ExclusionHandler(Mutex<Vec<(String, EngineExclusionReport)>>);

    #[async_trait::async_trait]
    impl Handler for ExclusionHandler {
        async fn report_exclusion_counts(
            &self,
            peer: &str,
            report: &EngineExclusionReport,
        ) -> Result<(), String> {
            self.0
                .lock()
                .unwrap()
                .push((peer.to_string(), report.clone()));
            if report.counts.is_empty() {
                Err("nothing to record".to_string())
            } else {
                Ok(())
            }
        }
    }

    let reports = engine_exclusion_reports();
    assert!(reports.iter().any(|report| report.counts.is_empty()));
    let requests = reports
        .iter()
        .map(|report| request_frame(52, report))
        .collect::<Vec<_>>()
        .concat();

    let (incoming, _, _, node) =
        raw_sessions_at(SessionOptions::legacy_compatible(), "0.61.0").await;
    let policy = Policy::default();
    let trace = policy.trace.clone();
    let mut incoming = incoming.with_authorization(context(), Arc::new(policy));
    let handler = Arc::new(ExclusionHandler::default());
    let (mut send, mut recv) = open_requests(&node, &requests).await;
    send.finish().unwrap();
    assert!(matches!(
        request_stream(&mut incoming)
            .await
            .run(Arc::clone(&handler))
            .await,
        Ok(ServerRequestOutcome::Finished)
    ));
    let mut responses = Vec::new();
    recv.read_to_end(&mut responses).await.unwrap();

    let frames = response_frames(&responses);
    let replies = frames
        .iter()
        .map(|frame| decode_response::<()>(frame))
        .collect::<Vec<_>>();
    let expected = reports
        .iter()
        .map(|report| {
            if report.counts.is_empty() {
                Err("nothing to record".to_string())
            } else {
                Ok(())
            }
        })
        .collect::<Vec<_>>();
    assert_eq!(replies, expected);
    assert_eq!(
        *handler.0.lock().unwrap(),
        reports
            .iter()
            .map(|report| ("verified-peer".to_string(), report.clone()))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        *trace.lock().unwrap(),
        reports
            .iter()
            .map(|_| Observation::Authorization(service_id::SERVER_EXCLUSION_LIST_REPORT_COUNTS))
            .collect::<Vec<_>>()
    );
}

/// The owned runner answers request 52 with the default `not supported`
/// error when the handler does not override `report_exclusion_counts`, after
/// authorizing it, and continues with the next request.
#[cfg(feature = "test-support")]
#[tokio::test]
async fn runner_answers_exclusion_count_report_unsupported_by_default() {
    use review_protocol::test::engine_exclusion_reports;

    let report = engine_exclusion_reports().remove(0);
    let requests = [request_frame(52, &report).as_slice(), GET_CONFIG].concat();

    let (incoming, _, _, node) =
        raw_sessions_at(SessionOptions::legacy_compatible(), "0.61.0").await;
    let policy = Policy::default();
    let trace = policy.trace.clone();
    let mut incoming = incoming.with_authorization(context(), Arc::new(policy));
    let (mut send, mut recv) = open_requests(&node, &requests).await;
    send.finish().unwrap();
    assert!(matches!(
        request_stream(&mut incoming)
            .await
            .run(Arc::new(ConfigResponse(1)))
            .await,
        Ok(ServerRequestOutcome::Finished)
    ));
    let mut responses = Vec::new();
    recv.read_to_end(&mut responses).await.unwrap();

    let frames = response_frames(&responses);
    let [report_answer, config_answer] = frames.as_slice() else {
        panic!("expected two responses, got {}", frames.len());
    };
    assert_eq!(
        decode_response::<()>(report_answer),
        Err("not supported".to_string())
    );
    assert_eq!(
        decode_response::<String>(config_answer),
        Ok("x".to_string())
    );
    assert_eq!(
        *trace.lock().unwrap(),
        [
            Observation::Authorization(service_id::SERVER_EXCLUSION_LIST_REPORT_COUNTS),
            Observation::Authorization(service_id::SERVER_CONFIG_GET),
        ]
    );
}

/// The owned runner serves request 56 through the handler's
/// `get_signature_rules` and request 57 through `report_signature_status`,
/// passes each argument to them intact (a known revision `None` and `Some`,
/// and status reports with every list non-empty and every list empty), returns
/// the handler's `Some` and `None` answers and rejection, and authorizes each
/// request as its service ID.
#[cfg(feature = "test-support")]
#[tokio::test]
#[allow(clippy::too_many_lines)] // One handler, five requests and their answers.
async fn runner_serves_signature_requests() {
    use review_protocol::{
        test::{signature_rules, signature_status_reports},
        types::{SignatureRules, SignatureStatusReport},
    };

    #[derive(Debug, PartialEq)]
    enum Received {
        Pull(String, Option<u64>),
        Report(String, Box<SignatureStatusReport>),
    }

    #[derive(Default)]
    struct SignatureHandler(Mutex<Vec<Received>>);

    #[async_trait::async_trait]
    impl Handler for SignatureHandler {
        async fn get_signature_rules(
            &self,
            peer: &str,
            known_revision: Option<u64>,
        ) -> Result<Option<SignatureRules>, String> {
            self.0
                .lock()
                .unwrap()
                .push(Received::Pull(peer.to_string(), known_revision));
            let current = signature_rules().remove(0);
            match known_revision {
                None => Ok(Some(current)),
                Some(revision) if revision == current.revision => Ok(None),
                Some(_) => Err("revision unknown".to_string()),
            }
        }

        async fn report_signature_status(
            &self,
            peer: &str,
            report: &SignatureStatusReport,
        ) -> Result<(), String> {
            self.0
                .lock()
                .unwrap()
                .push(Received::Report(peer.to_string(), Box::new(report.clone())));
            if report.loaded.is_empty() {
                Err("nothing loaded".to_string())
            } else {
                Ok(())
            }
        }
    }

    let current = signature_rules().remove(0);
    let known_revisions = [None, Some(current.revision), Some(3)];
    let reports = signature_status_reports();
    let requests = known_revisions
        .iter()
        .map(|known_revision| request_frame(56, known_revision))
        .chain(reports.iter().map(|report| request_frame(57, report)))
        .collect::<Vec<_>>()
        .concat();

    let (incoming, _, _, node) =
        raw_sessions_at(SessionOptions::legacy_compatible(), "0.61.0").await;
    let policy = Policy::default();
    let trace = policy.trace.clone();
    let mut incoming = incoming.with_authorization(context(), Arc::new(policy));
    let handler = Arc::new(SignatureHandler::default());
    let (mut send, mut recv) = open_requests(&node, &requests).await;
    send.finish().unwrap();
    assert!(matches!(
        request_stream(&mut incoming)
            .await
            .run(Arc::clone(&handler))
            .await,
        Ok(ServerRequestOutcome::Finished)
    ));
    let mut responses = Vec::new();
    recv.read_to_end(&mut responses).await.unwrap();

    let frames = response_frames(&responses);
    let [
        pull_none,
        pull_current,
        pull_unknown,
        report_full,
        report_empty,
    ] = frames.as_slice()
    else {
        panic!("expected five responses, got {}", frames.len());
    };
    assert_eq!(
        decode_response::<Option<SignatureRules>>(pull_none),
        Ok(Some(current))
    );
    assert_eq!(
        decode_response::<Option<SignatureRules>>(pull_current),
        Ok(None)
    );
    assert_eq!(
        decode_response::<Option<SignatureRules>>(pull_unknown),
        Err("revision unknown".to_string())
    );
    assert_eq!(decode_response::<()>(report_full), Ok(()));
    assert_eq!(
        decode_response::<()>(report_empty),
        Err("nothing loaded".to_string())
    );
    let peer = || "verified-peer".to_string();
    assert_eq!(
        *handler.0.lock().unwrap(),
        known_revisions
            .iter()
            .map(|known_revision| Received::Pull(peer(), *known_revision))
            .chain(
                reports
                    .iter()
                    .map(|report| Received::Report(peer(), Box::new(report.clone())))
            )
            .collect::<Vec<_>>()
    );
    assert_eq!(
        *trace.lock().unwrap(),
        [
            service_id::SERVER_SIGNATURE_RULES_GET,
            service_id::SERVER_SIGNATURE_RULES_GET,
            service_id::SERVER_SIGNATURE_RULES_GET,
            service_id::SERVER_SIGNATURE_RULES_REPORT_STATUS,
            service_id::SERVER_SIGNATURE_RULES_REPORT_STATUS,
        ]
        .map(Observation::Authorization)
    );
}

/// The owned runner answers requests 56 and 57 with the default
/// `not supported` error when the handler does not override them, after
/// authorizing them, and continues with the next request.
#[cfg(feature = "test-support")]
#[tokio::test]
async fn runner_answers_signature_requests_unsupported_by_default() {
    use review_protocol::test::signature_status_reports;

    let report = signature_status_reports().remove(0);
    let requests = [
        request_frame(56, &None::<u64>).as_slice(),
        request_frame(56, &Some(7_u64)).as_slice(),
        request_frame(57, &report).as_slice(),
        GET_CONFIG,
    ]
    .concat();

    let (incoming, _, _, node) =
        raw_sessions_at(SessionOptions::legacy_compatible(), "0.61.0").await;
    let policy = Policy::default();
    let trace = policy.trace.clone();
    let mut incoming = incoming.with_authorization(context(), Arc::new(policy));
    let (mut send, mut recv) = open_requests(&node, &requests).await;
    send.finish().unwrap();
    assert!(matches!(
        request_stream(&mut incoming)
            .await
            .run(Arc::new(ConfigResponse(1)))
            .await,
        Ok(ServerRequestOutcome::Finished)
    ));
    let mut responses = Vec::new();
    recv.read_to_end(&mut responses).await.unwrap();

    let frames = response_frames(&responses);
    let [pull_none, pull_some, report_answer, config_answer] = frames.as_slice() else {
        panic!("expected four responses, got {}", frames.len());
    };
    for pull in [pull_none, pull_some] {
        assert_eq!(
            decode_response::<Option<review_protocol::types::SignatureRules>>(pull),
            Err("not supported".to_string())
        );
    }
    assert_eq!(
        decode_response::<()>(report_answer),
        Err("not supported".to_string())
    );
    assert_eq!(
        decode_response::<String>(config_answer),
        Ok("x".to_string())
    );
    assert_eq!(
        *trace.lock().unwrap(),
        [
            Observation::Authorization(service_id::SERVER_SIGNATURE_RULES_GET),
            Observation::Authorization(service_id::SERVER_SIGNATURE_RULES_GET),
            Observation::Authorization(service_id::SERVER_SIGNATURE_RULES_REPORT_STATUS),
            Observation::Authorization(service_id::SERVER_CONFIG_GET),
        ]
    );
}

/// The retired host report codes 37 and 38 are unknown to the owned runner:
/// it answers `unknown request code` and stops dispatch.
#[tokio::test]
async fn runner_answers_retired_host_report_codes_as_unknown() {
    for code in [37_u32, 38] {
        let (incoming, _, _, node) = raw_sessions(SessionOptions::legacy_compatible()).await;
        let handler = Arc::new(FixtureHandler::default());
        let trace = handler.0.clone();
        let policy = Policy {
            trace: trace.clone(),
            deny: None,
        };
        let mut incoming = incoming.with_authorization(context(), Arc::new(policy));
        let requests = [request_frame(code, &()), GET_CONFIG.to_vec()].concat();
        let (mut send, mut recv) = open_requests(&node, &requests).await;
        send.finish().unwrap();
        assert!(
            request_stream(&mut incoming)
                .await
                .run(handler)
                .await
                .is_err()
        );
        let mut responses = Vec::new();
        recv.read_to_end(&mut responses).await.unwrap();
        let frames = response_frames(&responses);
        let [answer] = frames.as_slice() else {
            panic!("expected one response, got {}", frames.len());
        };
        assert_eq!(
            decode_response::<()>(answer),
            Err("unknown request code".to_string())
        );
        assert_eq!(*trace.lock().unwrap(), []);
    }
}

/// The runner authorizes each endpoint operation, preserves peer and arguments,
/// returns successes/refusals, and defaults all three operations to unsupported.
#[cfg(feature = "test-support")]
#[tokio::test]
#[allow(clippy::too_many_lines)] // One runner exercises success, refusal and defaults.
async fn runner_serves_endpoint_operations() {
    use review_protocol::{
        test::{endpoint_answer, endpoint_requests, round_filter_report, training_filter_report},
        types::{EndpointSources, EndpointSourcesRequest, RoundFilterReport, TrainingFilterReport},
    };

    #[derive(Debug, PartialEq)]
    enum Received {
        Lookup(String, EndpointSourcesRequest),
        Training(String, u32, TrainingFilterReport),
        Round(String, i32, String, RoundFilterReport),
    }
    #[derive(Default)]
    struct EndpointHandler(Mutex<Vec<Received>>, bool);
    #[async_trait::async_trait]
    impl Handler for EndpointHandler {
        async fn get_endpoint_sources(
            &self,
            peer: &str,
            request: &EndpointSourcesRequest,
        ) -> Result<EndpointSources, String> {
            self.0
                .lock()
                .unwrap()
                .push(Received::Lookup(peer.into(), request.clone()));
            endpoint_answer(request)
        }
        async fn report_training_filter(
            &self,
            peer: &str,
            run_id: u32,
            report: &TrainingFilterReport,
        ) -> Result<(), String> {
            self.0
                .lock()
                .unwrap()
                .push(Received::Training(peer.into(), run_id, report.clone()));
            if self.1 {
                Err("refused".into())
            } else {
                Ok(())
            }
        }
        async fn report_round_filter(
            &self,
            peer: &str,
            detector_id: i32,
            model: &str,
            report: &RoundFilterReport,
        ) -> Result<(), String> {
            self.0.lock().unwrap().push(Received::Round(
                peer.into(),
                detector_id,
                model.into(),
                report.clone(),
            ));
            if self.1 {
                Err("refused".into())
            } else {
                Ok(())
            }
        }
    }
    for mode in 0..3 {
        let training = training_filter_report();
        let round = round_filter_report();
        let mut requests = endpoint_requests()
            .iter()
            .map(|request| request_frame(53, request))
            .collect::<Vec<_>>();
        requests.push(request_frame(54, &(7_u32, &training)));
        requests.push(request_frame(55, &(-3_i32, "host", &round)));
        let (incoming, _, _, node) =
            raw_sessions_at(SessionOptions::legacy_compatible(), "0.61.0").await;
        let policy = Policy::default();
        let trace = policy.trace.clone();
        let mut incoming = incoming.with_authorization(context(), Arc::new(policy));
        let handler = Arc::new(EndpointHandler(Mutex::new(Vec::new()), mode == 1));
        let (mut send, mut recv) = open_requests(&node, &requests.concat()).await;
        send.finish().unwrap();
        let stream = request_stream(&mut incoming).await;
        let result = if mode == 2 {
            stream.run(Arc::new(ConfigResponse(1))).await
        } else {
            stream.run(handler.clone()).await
        };
        assert!(matches!(result, Ok(ServerRequestOutcome::Finished)));
        let mut responses = Vec::new();
        recv.read_to_end(&mut responses).await.unwrap();
        let frames = response_frames(&responses);
        assert_eq!(frames.len(), 5);
        for (frame, request) in frames.iter().zip(endpoint_requests()) {
            assert_eq!(
                decode_response::<EndpointSources>(frame),
                if mode == 2 {
                    Err("not supported".into())
                } else {
                    endpoint_answer(&request)
                }
            );
        }
        for frame in frames.iter().skip(3) {
            assert_eq!(
                decode_response::<()>(frame),
                match mode {
                    0 => Ok(()),
                    1 => Err("refused".into()),
                    _ => Err("not supported".into()),
                }
            );
        }
        if mode != 2 {
            let mut expected = endpoint_requests()
                .into_iter()
                .map(|r| Received::Lookup("verified-peer".into(), r))
                .collect::<Vec<_>>();
            expected.push(Received::Training("verified-peer".into(), 7, training));
            expected.push(Received::Round(
                "verified-peer".into(),
                -3,
                "host".into(),
                round,
            ));
            assert_eq!(*handler.0.lock().unwrap(), expected);
        }
        assert_eq!(
            *trace.lock().unwrap(),
            [
                service_id::SERVER_ENDPOINT_SOURCES_GET,
                service_id::SERVER_ENDPOINT_SOURCES_GET,
                service_id::SERVER_ENDPOINT_SOURCES_GET,
                service_id::SERVER_RECORD_FILTER_REPORT_TRAINING,
                service_id::SERVER_RECORD_FILTER_REPORT_ROUND
            ]
            .map(Observation::Authorization)
        );
    }
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn runner_serves_indicator_list_pulls() {
    use review_protocol::{test::indicator_lists, types::IndicatorLists};
    struct ListsHandler;
    #[async_trait::async_trait]
    impl Handler for ListsHandler {
        async fn get_indicator_lists(
            &self,
            peer: &str,
            revision: Option<u64>,
        ) -> Result<Option<IndicatorLists>, String> {
            assert_eq!(peer, "verified-peer");
            if revision == Some(2) {
                return Err("list unavailable".into());
            }
            let mut lists = indicator_lists();
            let empty = lists.pop().unwrap();
            let full = lists.pop().unwrap();
            Ok(match revision {
                Some(rev) if rev == full.revision => None,
                Some(1) => Some(empty),
                None | Some(_) => Some(full),
            })
        }
    }
    let revisions = [None, Some(u64::MAX), Some(3), Some(2), Some(1)];
    let requests = revisions
        .iter()
        .map(|revision| request_frame(58, revision))
        .collect::<Vec<_>>()
        .concat();
    let (incoming, _, _, node) =
        raw_sessions_at(SessionOptions::legacy_compatible(), "0.61.0").await;
    let policy = Policy::default();
    let trace = policy.trace.clone();
    let mut incoming = incoming.with_authorization(context(), Arc::new(policy));
    let (mut send, mut recv) = open_requests(&node, &requests).await;
    send.finish().unwrap();
    assert!(matches!(
        request_stream(&mut incoming)
            .await
            .run(Arc::new(ListsHandler))
            .await,
        Ok(ServerRequestOutcome::Finished)
    ));
    let mut responses = Vec::new();
    recv.read_to_end(&mut responses).await.unwrap();
    let mut lists = indicator_lists();
    let empty = lists.pop().unwrap();
    let full = lists.pop().unwrap();
    let frames = response_frames(&responses);
    assert_eq!(frames.len(), revisions.len());
    for (frame, expected) in frames.iter().zip([
        Ok(Some(full.clone())),
        Ok(None),
        Ok(Some(full)),
        Err("list unavailable".into()),
        Ok(Some(empty)),
    ]) {
        assert_eq!(decode_response::<Option<IndicatorLists>>(frame), expected);
    }
    assert_eq!(
        *trace.lock().unwrap(),
        revisions
            .iter()
            .map(|_| Observation::Authorization(service_id::SERVER_INDICATOR_LISTS_GET))
            .collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn runner_denies_indicator_list_pull_before_parsing_or_dispatch() {
    struct UnreachableHandler;
    #[async_trait::async_trait]
    impl Handler for UnreachableHandler {
        async fn get_indicator_lists(
            &self,
            _: &str,
            _: Option<u64>,
        ) -> Result<Option<review_protocol::types::IndicatorLists>, String> {
            panic!("a denied pull must not reach the handler")
        }
    }

    let (incoming, _, _, node) = raw_sessions(SessionOptions::legacy_compatible()).await;
    let service = service_id::SERVER_INDICATOR_LISTS_GET;
    let policy = Policy {
        deny: Some(service),
        ..Policy::default()
    };
    let trace = policy.trace.clone();
    let mut incoming = incoming.with_authorization(context(), Arc::new(policy));
    // A missing Option tag is malformed, but authorization must happen first.
    let requests = [request_frame(58, &()).as_slice(), GET_CONFIG].concat();
    let (mut send, mut recv) = open_requests(&node, &requests).await;
    send.finish().unwrap();
    let result = request_stream(&mut incoming)
        .await
        .run(Arc::new(UnreachableHandler))
        .await;
    assert!(matches!(
        result,
        Err(ServerRunError::AuthorizationDenied { service: actual, source })
            if actual == service && source.reason() == "private policy reason"
    ));
    let mut responses = Vec::new();
    recv.read_to_end(&mut responses).await.unwrap();
    let frames = response_frames(&responses);
    let [answer] = frames.as_slice() else {
        panic!("expected only the denial response");
    };
    assert_eq!(
        decode_response::<()>(answer),
        Err("authorization denied".into())
    );
    assert_eq!(
        *trace.lock().unwrap(),
        [Observation::Authorization(service)]
    );
}

#[tokio::test]
async fn runner_denies_rule_outline_pull_before_parsing_or_dispatch() {
    struct UnreachableHandler;
    #[async_trait::async_trait]
    impl Handler for UnreachableHandler {
        async fn get_rule_outlines(
            &self,
            _: &str,
            _: Option<u64>,
        ) -> Result<Option<review_protocol::types::RuleOutlines>, String> {
            panic!("a denied pull must not reach the handler")
        }
    }

    let (incoming, _, _, node) = raw_sessions(SessionOptions::legacy_compatible()).await;
    let service = service_id::SERVER_RULE_OUTLINES_GET;
    let policy = Policy {
        deny: Some(service),
        ..Policy::default()
    };
    let trace = policy.trace.clone();
    let mut incoming = incoming.with_authorization(context(), Arc::new(policy));
    // A missing Option tag is malformed, but authorization must happen first.
    let requests = [request_frame(71, &()).as_slice(), GET_CONFIG].concat();
    let (mut send, mut recv) = open_requests(&node, &requests).await;
    send.finish().unwrap();
    let result = request_stream(&mut incoming)
        .await
        .run(Arc::new(UnreachableHandler))
        .await;
    assert!(matches!(
        result,
        Err(ServerRunError::AuthorizationDenied { service: actual, source })
            if actual == service && source.reason() == "private policy reason"
    ));
    let mut responses = Vec::new();
    recv.read_to_end(&mut responses).await.unwrap();
    let frames = response_frames(&responses);
    let [answer] = frames.as_slice() else {
        panic!("expected only the denial response");
    };
    assert_eq!(
        decode_response::<()>(answer),
        Err("authorization denied".into())
    );
    assert_eq!(
        *trace.lock().unwrap(),
        [Observation::Authorization(service)]
    );
}

/// The runner authorizes requests 59 and 60 under their own service ids and
/// serves them from the handler's endpoint lists or refusal.
#[cfg(feature = "test-support")]
#[tokio::test]
async fn runner_serves_engine_endpoint_pulls() {
    use review_protocol::{
        test::engine_endpoints,
        types::{EngineEndpoints, QuietEndpoints},
    };
    struct EndpointsHandler;
    #[async_trait::async_trait]
    impl Handler for EndpointsHandler {
        async fn get_engine_endpoints(&self, peer: &str) -> Result<EngineEndpoints, String> {
            assert_eq!(peer, "verified-peer");
            Ok(engine_endpoints().remove(0))
        }
        async fn get_quiet_endpoints(&self, peer: &str) -> Result<QuietEndpoints, String> {
            assert_eq!(peer, "verified-peer");
            Err("quiet list unavailable".into())
        }
    }
    let requests = [
        request_frame(59, &()),
        request_frame(60, &()),
        request_frame(59, &()),
    ]
    .concat();
    let (incoming, _, _, node) =
        raw_sessions_at(SessionOptions::legacy_compatible(), "0.61.0").await;
    let policy = Policy::default();
    let trace = policy.trace.clone();
    let mut incoming = incoming.with_authorization(context(), Arc::new(policy));
    let (mut send, mut recv) = open_requests(&node, &requests).await;
    send.finish().unwrap();
    assert!(matches!(
        request_stream(&mut incoming)
            .await
            .run(Arc::new(EndpointsHandler))
            .await,
        Ok(ServerRequestOutcome::Finished)
    ));
    let mut responses = Vec::new();
    recv.read_to_end(&mut responses).await.unwrap();
    let frames = response_frames(&responses);
    let [first, second, third] = frames.as_slice() else {
        panic!("expected three responses: {frames:?}");
    };
    assert_eq!(
        decode_response::<EngineEndpoints>(first),
        Ok(engine_endpoints().remove(0))
    );
    assert_eq!(
        decode_response::<QuietEndpoints>(second),
        Err("quiet list unavailable".into())
    );
    assert_eq!(
        decode_response::<EngineEndpoints>(third),
        Ok(engine_endpoints().remove(0))
    );
    assert_eq!(
        *trace.lock().unwrap(),
        [
            Observation::Authorization(service_id::SERVER_ENGINE_ENDPOINTS_GET),
            Observation::Authorization(service_id::SERVER_QUIET_ENDPOINTS_GET),
            Observation::Authorization(service_id::SERVER_ENGINE_ENDPOINTS_GET),
        ]
    );
}

/// The runner authorizes request 66 under its own service id and serves it from
/// the handler's site map, or answers not supported.
#[cfg(feature = "test-support")]
#[tokio::test]
async fn runner_serves_site_map_pull() {
    use review_protocol::{test::site_maps, types::SiteMap};
    struct SiteMapHandler;
    #[async_trait::async_trait]
    impl Handler for SiteMapHandler {
        async fn get_site_map(&self, peer: &str) -> Result<SiteMap, String> {
            assert_eq!(peer, "verified-peer");
            Ok(site_maps().remove(0))
        }
    }
    struct DefaultHandler;
    #[async_trait::async_trait]
    impl Handler for DefaultHandler {}

    for supported in [true, false] {
        let (incoming, _, _, node) =
            raw_sessions_at(SessionOptions::legacy_compatible(), "0.68.0").await;
        let policy = Policy::default();
        let trace = policy.trace.clone();
        let mut incoming = incoming.with_authorization(context(), Arc::new(policy));
        let (mut send, mut recv) = open_requests(&node, &request_frame(66, &())).await;
        send.finish().unwrap();
        let stream = request_stream(&mut incoming).await;
        let outcome = if supported {
            stream.run(Arc::new(SiteMapHandler)).await
        } else {
            stream.run(Arc::new(DefaultHandler)).await
        };
        assert!(matches!(outcome, Ok(ServerRequestOutcome::Finished)));
        let mut responses = Vec::new();
        recv.read_to_end(&mut responses).await.unwrap();
        let frames = response_frames(&responses);
        let [answer] = frames.as_slice() else {
            panic!("expected one response: {frames:?}");
        };
        assert_eq!(
            decode_response::<SiteMap>(answer),
            if supported {
                Ok(site_maps().remove(0))
            } else {
                Err("not supported".into())
            }
        );
        assert_eq!(
            *trace.lock().unwrap(),
            [Observation::Authorization(service_id::SERVER_SITE_MAP_GET)]
        );
    }
}

/// The runner authorizes request 67 under its own service id and serves it from
/// the handler with its argument, or answers not supported.
#[cfg(feature = "test-support")]
#[tokio::test]
async fn runner_serves_device_occupancy_request() {
    use review_protocol::{
        test::{device_occupancy_answers, device_occupancy_request},
        types::{DeviceOccupancyAnswer, DeviceOccupancyRequest},
    };
    struct OccupancyHandler;
    #[async_trait::async_trait]
    impl Handler for OccupancyHandler {
        async fn get_device_occupancies(
            &self,
            peer: &str,
            request: &DeviceOccupancyRequest,
        ) -> Result<DeviceOccupancyAnswer, String> {
            assert_eq!(peer, "verified-peer");
            assert_eq!(*request, device_occupancy_request());
            Ok(device_occupancy_answers().remove(0))
        }
    }
    struct DefaultHandler;
    #[async_trait::async_trait]
    impl Handler for DefaultHandler {}

    for supported in [true, false] {
        let (incoming, _, _, node) =
            raw_sessions_at(SessionOptions::legacy_compatible(), "0.72.0").await;
        let policy = Policy::default();
        let trace = policy.trace.clone();
        let mut incoming = incoming.with_authorization(context(), Arc::new(policy));
        let (mut send, mut recv) =
            open_requests(&node, &request_frame(67, &device_occupancy_request())).await;
        send.finish().unwrap();
        let stream = request_stream(&mut incoming).await;
        let (outcome, responses) = tokio::join!(
            async {
                if supported {
                    stream.run(Arc::new(OccupancyHandler)).await
                } else {
                    stream.run(Arc::new(DefaultHandler)).await
                }
            },
            async {
                let mut responses = Vec::new();
                recv.read_to_end(&mut responses).await.unwrap();
                responses
            }
        );
        assert!(matches!(outcome, Ok(ServerRequestOutcome::Finished)));
        let frames = response_frames(&responses);
        let [answer] = frames.as_slice() else {
            panic!("expected one response: {} frames", frames.len());
        };
        assert_eq!(
            decode_response::<DeviceOccupancyAnswer>(answer),
            if supported {
                Ok(device_occupancy_answers().remove(0))
            } else {
                Err("not supported".into())
            }
        );
        assert_eq!(
            *trace.lock().unwrap(),
            [Observation::Authorization(
                service_id::SERVER_DEVICE_OCCUPANCIES_GET
            )]
        );
    }
}

/// The runner authorizes requests 68 and 69 each under its own service id, and
/// serves them from the handler or answers not supported.
#[cfg(feature = "test-support")]
#[tokio::test]
async fn runner_serves_detection_scenario_requests() {
    use review_protocol::{
        test::{detection_scenarios, scenario_status_reports},
        types::{DetectionScenarios, ScenarioStatusReport},
    };
    struct ScenarioHandler;
    #[async_trait::async_trait]
    impl Handler for ScenarioHandler {
        async fn get_detection_scenarios(&self, peer: &str) -> Result<DetectionScenarios, String> {
            assert_eq!(peer, "verified-peer");
            Ok(detection_scenarios().remove(0))
        }

        async fn report_scenario_status(
            &self,
            peer: &str,
            report: &ScenarioStatusReport,
        ) -> Result<(), String> {
            assert_eq!(peer, "verified-peer");
            assert_eq!(*report, scenario_status_reports().remove(0));
            Ok(())
        }
    }
    struct DefaultHandler;
    #[async_trait::async_trait]
    impl Handler for DefaultHandler {}

    let requests = [
        request_frame(68, &()),
        request_frame(69, &scenario_status_reports().remove(0)),
    ]
    .concat();
    for supported in [true, false] {
        let (incoming, _, _, node) = raw_sessions(SessionOptions::legacy_compatible()).await;
        let policy = Policy::default();
        let trace = policy.trace.clone();
        let mut incoming = incoming.with_authorization(context(), Arc::new(policy));
        let (mut send, mut recv) = open_requests(&node, &requests).await;
        send.finish().unwrap();
        let stream = request_stream(&mut incoming).await;
        let outcome = if supported {
            stream.run(Arc::new(ScenarioHandler)).await
        } else {
            stream.run(Arc::new(DefaultHandler)).await
        };
        assert!(matches!(outcome, Ok(ServerRequestOutcome::Finished)));
        let mut responses = Vec::new();
        recv.read_to_end(&mut responses).await.unwrap();
        let frames = response_frames(&responses);
        let [pull, report] = frames.as_slice() else {
            panic!("expected two responses: {} frames", frames.len());
        };
        let unsupported = || "not supported".to_string();
        assert_eq!(
            decode_response::<DetectionScenarios>(pull),
            if supported {
                Ok(detection_scenarios().remove(0))
            } else {
                Err(unsupported())
            }
        );
        assert_eq!(
            decode_response::<()>(report),
            if supported {
                Ok(())
            } else {
                Err(unsupported())
            }
        );
        assert_eq!(
            *trace.lock().unwrap(),
            [
                service_id::SERVER_DETECTION_SCENARIOS_GET,
                service_id::SERVER_DETECTION_SCENARIOS_REPORT_STATUS,
            ]
            .map(Observation::Authorization)
        );
    }
}

/// A denied request 68 or 69 is refused under its own service id and never
/// reaches the handler.
#[cfg(feature = "test-support")]
#[tokio::test]
async fn runner_denies_detection_scenario_requests_before_dispatch() {
    use review_protocol::{
        test::scenario_status_reports,
        types::{DetectionScenarios, ScenarioStatusReport},
    };
    struct UnreachableHandler;
    #[async_trait::async_trait]
    impl Handler for UnreachableHandler {
        async fn get_detection_scenarios(&self, _: &str) -> Result<DetectionScenarios, String> {
            panic!("a denied pull must not reach the handler")
        }

        async fn report_scenario_status(
            &self,
            _: &str,
            _: &ScenarioStatusReport,
        ) -> Result<(), String> {
            panic!("a denied report must not reach the handler")
        }
    }

    for (request, service) in [
        (
            request_frame(68, &()),
            service_id::SERVER_DETECTION_SCENARIOS_GET,
        ),
        (
            request_frame(69, &scenario_status_reports().remove(0)),
            service_id::SERVER_DETECTION_SCENARIOS_REPORT_STATUS,
        ),
    ] {
        let (incoming, _, _, node) = raw_sessions(SessionOptions::legacy_compatible()).await;
        let policy = Policy {
            deny: Some(service),
            ..Policy::default()
        };
        let trace = policy.trace.clone();
        let mut incoming = incoming.with_authorization(context(), Arc::new(policy));
        let (mut send, mut recv) = open_requests(&node, &request).await;
        send.finish().unwrap();
        let result = request_stream(&mut incoming)
            .await
            .run(Arc::new(UnreachableHandler))
            .await;
        assert!(matches!(
            result,
            Err(ServerRunError::AuthorizationDenied { service: actual, source })
                if actual == service && source.reason() == "private policy reason"
        ));
        let mut responses = Vec::new();
        recv.read_to_end(&mut responses).await.unwrap();
        let frames = response_frames(&responses);
        let [answer] = frames.as_slice() else {
            panic!("expected only the denial response");
        };
        assert_eq!(
            decode_response::<()>(answer),
            Err("authorization denied".into())
        );
        assert_eq!(
            *trace.lock().unwrap(),
            [Observation::Authorization(service)]
        );
    }
}

/// Cluster summaries and outlier addresses survive the typed agent-to-manager path.
#[tokio::test]
async fn cluster_and_outlier_updates_preserve_new_fields() {
    use review_protocol::types::{ClusterColumnValue, ClusterFirstSeen, ClusterValue};

    struct Updates {
        clusters: Vec<UpdateClusterRequest>,
        outliers: Vec<OutlierInfo>,
    }
    #[async_trait::async_trait]
    impl Handler for Updates {
        async fn update_clusters(
            &self,
            clusters: &[UpdateClusterRequest],
            model_id: u32,
        ) -> Result<(), String> {
            assert_eq!(model_id, 7);
            assert_eq!(clusters, self.clusters);
            Ok(())
        }

        async fn update_outliers(
            &self,
            outliers: &[OutlierInfo],
            model_id: u32,
            timestamp: i64,
        ) -> Result<(), String> {
            assert_eq!((model_id, timestamp), (7, -8));
            assert_eq!(outliers, self.outliers);
            Ok(())
        }
    }

    let clusters = [
        ClusterFirstSeen::Training,
        ClusterFirstSeen::At(-123),
        ClusterFirstSeen::Unknown,
    ]
    .into_iter()
    .map(|first_seen| UpdateClusterRequest {
        cluster_id: 2,
        detector_id: -3,
        signature: String::new(),
        score: None,
        size: 4,
        event_ids: vec![],
        status_id: 5,
        labels: None,
        rule_likeness: None,
        column_values: if first_seen == ClusterFirstSeen::Unknown {
            vec![]
        } else {
            vec![
                ClusterColumnValue {
                    column: 0,
                    value: ClusterValue::Common {
                        value: String::new(),
                        uniform: true,
                    },
                },
                ClusterColumnValue {
                    column: 2,
                    value: ClusterValue::Median(-4.5),
                },
                ClusterColumnValue {
                    column: 3,
                    value: ClusterValue::Missing,
                },
            ]
        },
        first_seen,
    })
    .collect::<Vec<_>>();
    let outliers = vec![OutlierInfo {
        id: -8,
        rank: 1,
        distance: 0.5,
        sensor: "sensor".into(),
        orig_addr: Some("192.0.2.1".parse().unwrap()),
        resp_addr: Some("2001:db8::2".parse().unwrap()),
    }];
    let handler = Arc::new(Updates {
        clusters: clusters.clone(),
        outliers: outliers.clone(),
    });
    let (_, mut incoming, agent, _) = super::sessions(SessionOptions::legacy_compatible()).await;
    tokio::join!(
        async {
            agent.update_clusters(&clusters, 7).await.unwrap();
            agent.update_outliers(&outliers, 7, -8).await.unwrap();
        },
        async {
            for _ in 0..2 {
                assert!(matches!(
                    request_stream(&mut incoming)
                        .await
                        .run(handler.clone())
                        .await,
                    Ok(ServerRequestOutcome::Finished)
                ));
            }
        }
    );
}
