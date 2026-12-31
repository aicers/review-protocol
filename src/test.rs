//! Shared event, rule, report and session test fixtures.

#![allow(clippy::unwrap_used)]

#[cfg(feature = "client")]
use std::net::SocketAddr;
use std::net::{IpAddr, Ipv6Addr};
#[cfg(all(feature = "client", feature = "server"))]
use std::{
    collections::HashSet,
    sync::{Arc, LazyLock},
};

#[cfg(all(feature = "client", feature = "server"))]
use tokio::sync::Mutex;

pub use self::packet::{
    PACKET_URL_SIGNATURE, packet_extraction_requests, packet_hold_answers, packet_holds,
    packet_job_statuses, packet_storage_rules, packet_storage_statuses, packet_upload_fields,
    packet_upload_requests,
};
pub use self::sensor::{
    filesystem_lists, large_sensor_metrics, sensor_channel_lists, sensor_metrics,
};
#[cfg(all(feature = "client", feature = "server"))]
use crate::types::{
    CounterpartScope, DataSource, DataSourceKey, DataType, EventCategory, GroupByUnit,
    HostNetworkGroup, LabelDb, LabelDbKind, LabelDbRule, Measure, NetworkListItem, RawEventKind,
    TimeSeriesGenerationPolicy,
};

/// The start of the window of [`device_occupancy_request`], a UTC midnight, in
/// nanoseconds since the UNIX epoch.
const OCCUPANCY_WINDOW_START: i64 = 1_773_619_200_000_000_000;
/// The length of a day in nanoseconds.
const DAY: i64 = 86_400_000_000_000;

/// Constructs a server window with an explicit ceiling for compatibility tests.
///
/// # Errors
/// Returns an error for an invalid requirement or ceiling.
#[cfg(feature = "server")]
pub fn protocol_window(
    requirement: &str,
    ceiling: &str,
) -> Result<crate::session::ProtocolWindow, crate::session::SessionError> {
    crate::session::ProtocolWindow::with_ceiling(requirement, ceiling)
}

/// Connects with an explicit client wire version for compatibility tests.
///
/// # Errors
/// Returns connection or handshake errors.
#[cfg(feature = "client")]
pub async fn connect_advertising(
    connector: &crate::session::AgentConnector,
    remote: SocketAddr,
    server_name: &str,
    metadata: &crate::AgentMetadata,
    version: &str,
) -> Result<
    (crate::session::AgentHandle, crate::session::AgentIncoming),
    crate::session::SessionError,
> {
    connector
        .connect_with_version(remote, server_name, metadata, version)
        .await
}

/// A mutually authenticated loopback session fixture using ephemeral ports.
#[cfg(all(feature = "client", feature = "server"))]
pub struct TestEnvironment {
    server_tls: Arc<rustls::ServerConfig>,
    client_tls: Arc<rustls::ClientConfig>,
}

#[cfg(all(feature = "client", feature = "server"))]
impl TestEnvironment {
    fn new() -> Self {
        use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};

        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let der = CertificateDer::from(certificate.cert);
        let key = certificate.signing_key.serialize_der();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(der.clone()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots.clone()),
            provider.clone(),
        )
        .build()
        .unwrap();
        let server_tls = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![der.clone()],
                PrivatePkcs8KeyDer::from(key.clone()).into(),
            )
            .unwrap();
        let client_tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(vec![der], PrivatePkcs8KeyDer::from(key).into())
            .unwrap();
        Self {
            server_tls: Arc::new(server_tls),
            client_tls: Arc::new(client_tls),
        }
    }

    /// Establishes a session, returning handles and their incoming stream owners.
    ///
    /// # Panics
    /// Panics if loopback binding or the fixture handshake fails.
    pub async fn setup(
        &self,
    ) -> (
        crate::session::ServerHandle,
        crate::session::ServerIncoming,
        crate::session::AgentHandle,
        crate::session::AgentIncoming,
    ) {
        let (server, server_incoming, agent, agent_incoming, _) = self.setup_with(|_| {}).await;
        (server, server_incoming, agent, agent_incoming)
    }

    /// Establishes a session with caller-configured agent claims.
    ///
    /// # Panics
    /// Panics if loopback binding or the fixture handshake fails.
    pub async fn setup_with<F>(
        &self,
        configure: F,
    ) -> (
        crate::session::ServerHandle,
        crate::session::ServerIncoming,
        crate::session::AgentHandle,
        crate::session::AgentIncoming,
        crate::AgentInfo,
    )
    where
        F: FnOnce(&mut crate::AgentInfo),
    {
        self.setup_advertising(crate::PROTOCOL_VERSION, configure)
            .await
    }

    /// Establishes a session advertising `protocol_version` and custom claims.
    ///
    /// # Panics
    /// Panics if the version is invalid, or loopback binding or the handshake fails.
    pub async fn setup_advertising<F>(
        &self,
        protocol_version: &str,
        configure: F,
    ) -> (
        crate::session::ServerHandle,
        crate::session::ServerIncoming,
        crate::session::AgentHandle,
        crate::session::AgentIncoming,
        crate::AgentInfo,
    )
    where
        F: FnOnce(&mut crate::AgentInfo),
    {
        use crate::{
            auth::{AuthorizationContext, AuthorizerV2Adapter, NoopAuthorizer, PeerContext},
            session::{
                AgentConnector, AgentTransportOptions, ProtocolWindow, ServerListener,
                ServerListenerOptions, ServerTransportOptions, SessionOptions,
            },
        };

        let options = SessionOptions::legacy_compatible();
        let listener = ServerListener::bind(
            "[::1]:0".parse().unwrap(),
            self.server_tls.clone(),
            ServerListenerOptions {
                transport: ServerTransportOptions::default(),
                session: options.clone(),
                protocol: ProtocolWindow::new(protocol_version).unwrap(),
                handshake_timeout: std::time::Duration::from_secs(10),
            },
        )
        .unwrap();
        let connector = AgentConnector::bind(
            "[::1]:0".parse().unwrap(),
            self.client_tls.clone(),
            AgentTransportOptions::default(),
            options,
        )
        .unwrap();
        let mut claims = crate::AgentInfo {
            agent_name: "test-agent".into(),
            agent_version: "1.0.0".into(),
            protocol_version: protocol_version.into(),
            addr: connector.local_addr().unwrap(),
            status: crate::Status::Ready,
            capabilities: std::collections::BTreeSet::new(),
            active_trust_epoch: None,
            manifest_formats: None,
            provisioning_fingerprint: None,
            audit_health: None,
        };
        configure(&mut claims);
        let metadata = (&claims).into();
        let (server, agent) = tokio::join!(
            async {
                listener
                    .accept()
                    .await
                    .unwrap()
                    .unwrap()
                    .handshake()
                    .await
                    .unwrap()
            },
            connector.connect_with_version(
                listener.local_addr().unwrap(),
                "localhost",
                &metadata,
                &claims.protocol_version
            )
        );
        let received = server.agent_claims().clone();
        let (server, server_incoming) = server.admit(
            AuthorizationContext::from_peer_context(&PeerContext::new("test-peer")),
            Arc::new(AuthorizerV2Adapter::new(NoopAuthorizer)),
        );
        let (agent, agent_incoming) = agent.unwrap();
        (server, server_incoming, agent, agent_incoming, received)
    }

    /// Closes the fixture session.
    pub fn teardown(&self, server: &crate::session::ServerHandle) {
        server.close(
            crate::session::ApplicationCode::new(0).unwrap(),
            b"test complete",
        );
    }
}

/// Shared certificate material; sessions use a fresh ephemeral port on each setup.
#[cfg(all(feature = "client", feature = "server"))]
pub static TEST_ENV: LazyLock<Mutex<TestEnvironment>> =
    LazyLock::new(|| Mutex::new(TestEnvironment::new()));

/// The run whose model, state and listing `TestServerHandler` accepts.
#[cfg(all(feature = "client", feature = "server"))]
#[allow(dead_code)] // used by tests only, like `TestServerHandler`
pub(crate) const RUN_ID: u32 = 7;

/// The model ID `TestServerHandler` requires with [`detection_events`].
#[cfg(all(feature = "client", feature = "server"))]
#[allow(dead_code)] // used by tests only, like `TestServerHandler`
pub(crate) const DETECTION_EVENTS_MODEL_ID: u32 = 1;

/// The round `TestServerHandler` requires with [`detection_events`].
#[cfg(all(feature = "client", feature = "server"))]
#[allow(dead_code)] // used by tests only, like `TestServerHandler`
pub(crate) const DETECTION_EVENTS_ROUND: u32 = 100;

/// The run `TestServerHandler` rejects with "report rejected".
#[cfg(all(feature = "client", feature = "server"))]
#[allow(dead_code)] // used by tests only, like `TestServerHandler`
pub(crate) const REJECTED_RUN_ID: u32 = 99;

/// The model bytes `TestServerHandler` accepts for [`RUN_ID`].
#[cfg(all(feature = "client", feature = "server"))]
#[allow(dead_code)] // used by tests only, like `TestServerHandler`
pub(crate) const RUN_MODEL: &[u8] = &[0x00, 0x01, 0xfe, 0xff];

/// The run reports `TestServerHandler` accepts.
#[cfg(all(feature = "client", feature = "server"))]
#[allow(dead_code)] // used by tests only, like `TestServerHandler`
pub(crate) const RUN_REPORTS: &[(u32, crate::types::ReportedRunState, Option<&str>)] = &[
    (RUN_ID, crate::types::ReportedRunState::Started, None),
    (
        RUN_ID,
        crate::types::ReportedRunState::Failed,
        Some("training failed"),
    ),
    (
        RUN_ID,
        crate::types::ReportedRunState::Cancelled,
        Some("cancelled by operator"),
    ),
];

/// The active-run listing `TestServerHandler` accepts.
#[cfg(all(feature = "client", feature = "server"))]
#[allow(dead_code)] // used by tests only, like `TestServerHandler`
pub(crate) const ACTIVE_RUN_IDS: &[u32] = &[RUN_ID, 8, u32::MAX];

/// The detector whose status `TestServerHandler` rejects with "report
/// rejected".
#[cfg(all(feature = "client", feature = "server"))]
#[allow(dead_code)] // used by tests only, like `TestServerHandler`
pub(crate) const REJECTED_DETECTOR_ID: i32 = -1;

/// The known signature rule revision `TestServerHandler` rejects.
#[cfg(all(feature = "client", feature = "server"))]
#[allow(dead_code)] // used by tests only, like `TestServerHandler`
pub(crate) const REJECTED_SIGNATURE_REVISION: u64 = u64::MAX;

/// Returns the detector status reports `TestServerHandler` accepts.
///
/// Between them they carry every `DetectorState`, `RoundOutcome` and
/// `SourceState`, both `None` and `Some` for every optional field, and both
/// empty and non-empty `detection_models` and `excluded`.
#[cfg(feature = "server")]
#[allow(dead_code)] // used by tests only, like `TestServerHandler`
#[allow(clippy::too_many_lines)] // One literal report per covered shape.
pub(crate) fn detector_status_reports() -> Vec<crate::types::DetectorStatusReport> {
    use crate::types::{
        DetectionModel, DetectionModelStatus, DetectorState, DetectorStatusReport, ExcludedCount,
        RoundOutcome, SourceState, SourceStatus,
    };

    vec![
        DetectorStatusReport {
            detector_id: 1,
            state: DetectorState::Running,
            finished_at: Some(1_760_000_000_000_000_000),
            outcome: Some(RoundOutcome::Succeeded),
            reason: None,
            events: 12_345,
            sources: vec![
                SourceStatus {
                    source: "piglet.node1.example.com".to_string(),
                    state: SourceState::Served,
                    reason: None,
                },
                SourceStatus {
                    source: "piglet.node2.example.com".to_string(),
                    state: SourceState::ServedByNoNode,
                    reason: None,
                },
            ],
            detection_models: vec![
                DetectionModelStatus {
                    detection_model: DetectionModel::PortScan,
                    skipped: None,
                    truncated: 0,
                },
                DetectionModelStatus {
                    detection_model: DetectionModel::TorExitNode,
                    skipped: Some("no Tor exit node list".to_string()),
                    truncated: 0,
                },
                DetectionModelStatus {
                    detection_model: DetectionModel::UnusualDestinationPattern,
                    skipped: None,
                    truncated: 1_000,
                },
            ],
            excluded: vec![
                ExcludedCount {
                    entry: (1 << 53) + 3,
                    day: jiff::civil::date(2026, 3, 14),
                    count: 17,
                },
                ExcludedCount {
                    entry: 7,
                    day: jiff::civil::date(2026, 3, 15),
                    count: u64::MAX,
                },
            ],
        },
        DetectorStatusReport {
            detector_id: 2,
            state: DetectorState::Disabled,
            finished_at: Some(1_760_000_300_000_000_000),
            outcome: Some(RoundOutcome::Failed),
            reason: Some("source piglet.node3.example.com failed".to_string()),
            events: 0,
            sources: vec![SourceStatus {
                source: "piglet.node3.example.com".to_string(),
                state: SourceState::Failed,
                reason: Some("connection refused".to_string()),
            }],
            detection_models: vec![DetectionModelStatus {
                detection_model: DetectionModel::WatchlistMatch,
                skipped: Some("source failed".to_string()),
                truncated: 0,
            }],
            excluded: Vec::new(),
        },
        DetectorStatusReport {
            detector_id: 3,
            state: DetectorState::NoModel,
            finished_at: None,
            outcome: None,
            reason: None,
            events: 0,
            sources: Vec::new(),
            detection_models: Vec::new(),
            excluded: Vec::new(),
        },
        DetectorStatusReport {
            detector_id: i32::MAX,
            state: DetectorState::PausedForRun,
            finished_at: Some(-1),
            outcome: Some(RoundOutcome::Succeeded),
            reason: None,
            events: u64::MAX,
            sources: vec![SourceStatus {
                source: "piglet.node1.example.com".to_string(),
                state: SourceState::Served,
                reason: None,
            }],
            detection_models: Vec::new(),
            excluded: vec![ExcludedCount {
                entry: 0,
                day: jiff::civil::date(1970, 1, 1),
                count: 1,
            }],
        },
    ]
}

/// The index in [`detection_events`] of the event that fails
/// [`DetectionEvent::validate`](crate::types::DetectionEvent::validate).
pub const INVALID_DETECTION_EVENT: usize = 9;

/// The number of leading events of [`detection_events`] whose shapes were
/// released before protocol `0.52.0`, so their bytes are pinned by fixtures.
pub const RELEASED_DETECTION_EVENTS: usize = 24;

/// Returns a batch of synthetic detection events.
///
/// Between them they carry every `Detail` variant, both `Target` kinds and
/// every `PrimarySubject` except `Sensor`; the `LabelDbMatch`, `FarOutlier` and
/// `WindowOutlier` details appear twice each, once with their `Option` fields
/// `Some` and once `None`. Every event is valid except the one at
/// [`INVALID_DETECTION_EVENT`], which carries a detail of another model and
/// sits between valid events.
///
/// The first [`RELEASED_DETECTION_EVENTS`] events have shapes released before
/// protocol `0.52.0`; the event after them, about an endpoint, was appended
/// with the `Endpoint` primary subject, and the three after that, one per
/// signature model, with protocol `0.53.0`. Two host-subject events carry the
/// ARP/DHCP details added with protocol `0.55.0`, followed by three raw-event
/// indicator/agentic detections added with protocol `0.58.0` and one event
/// per host detection model added with protocol `0.59.0`, each built per its
/// model's producer contract. One event per raw-event clustering detection
/// model added with protocol `0.62.0` follows, in model order and each built
/// per its model's producer contract: `RepeatedOutlier` on a raw event,
/// `SourceConcentratedOutlier` on a host, and `ClusterNovelty` and
/// `ClusterInflowSurge` on clusters. Protocol `0.63.0` appends endpoint
/// verdict and customer first-seen binary events, each with a raw-event target
/// and its endpoint id as the sensor, per its producer contract. Protocol
/// `0.65.0` appends one event per time-series detection model, in model order
/// and each built per its model's producer contract: `WindowClusterNovelty`
/// on a cluster, and `WindowClusterShift`, `TimeOfWeekDeviation` and
/// `TimeSeriesFirstSeen` on hosts. Protocol `0.67.0` appends two host-subject
/// events that name the capture channel in `origin`, one with a channel VLAN
/// tag and one without; `origin` is `None` in every other event. Protocol
/// `0.68.0` gives the tagged one a `site`. Protocol `0.72.0` gives the
/// `TimeOfWeekDeviation` event a `device_history`, which is `None` in the
/// other events whose detail has the field. Protocol `0.74.0` adds, after the
/// four time-series events, a
/// `TimeOfWeekDeviation` event about a customer network, whose name is
/// percent-encoded in its time series ID. Protocol `0.75.0` adds after it one
/// event per scenario detection model, in model order, each with a `site`.
/// Protocol `0.79.0` appends an `EmergingPattern` event on a cluster, with
/// both kinds of feature column. Protocol `0.80.0` appends six host-subject
/// events for periodic connections, transfers and remote administration, in
/// model order, each with a `site`. The `site` is `None` in every event other
/// than the tagged channel event, the scenario events and these six events.
/// Protocol `0.81.0` appends listed-address and roasted-account logons, in
/// model order. Protocol `0.83.0` appends a Snort Community signature match
/// on an HTTP raw event, with no category and a severity score on a 0 to 1 scale.
/// Protocol `0.84.0` appends a YARA script detection on an AMSI raw event,
/// with matched rules, string locations, and additional rules grouped by author.
/// Protocol `0.85.0` removes the legacy LDAP brute-force event and appends the
/// seven network account-attack and IPv6 host-subject events in model order,
/// each with a `site`. Protocol `0.86.0` appends `RemoteFileEncryption` and
/// `CredentialStoreRead` host-subject events in model order. Protocol `0.89.0`
/// appends a `ReverseConnection` host-subject event with a `site`.
#[allow(clippy::too_many_lines)] // One synthetic event per detection model.
#[must_use]
pub fn detection_events() -> Vec<crate::types::DetectionEvent> {
    use std::net::Ipv4Addr;

    use crate::types::{
        ArpDhcpLease, ArpDhcpMismatchDetail, CryptocurrencyMiningPoolDetail, Detail,
        DetectionEvent, DetectionModel, DetectionOrigin, EndpointRole, EventCategory,
        ExternalDdosDetail, FarOutlierDetail, FtpBruteForceDetail, LabelDbMatchDetail,
        MultiHostPortScanDetail, PortScanDetail, PrimarySubject, RawEventBody, RawEventKind,
        RdpBruteForceDetail, RelatedIp, RepeatedHttpSessionsDetail, RogueDhcpServerDetail,
        SignatureMatchDetail, SignatureSource, SlotDeviation, Target, ThreatRole, TimeWindow,
        UnusualDestinationPatternDetail, WatchlistMatchDetail, WindowOutlierDetail, raw_event,
    };

    const ENDPOINT_ID: &str = "3c9e5b2a-7d41-4f86-b0a3-e5d2c8f17a64";

    const BASE: i128 = 1_773_586_804_120_000_000;

    let at = |offset: i128| {
        jiff::Timestamp::from_nanosecond(BASE + offset).expect("the test timestamps are in range")
    };
    let conn = RawEventBody::Conn(raw_event::Conn {
        orig_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        orig_port: 46378,
        resp_addr: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2)),
        resp_port: 443,
        proto: 6,
        conn_state: "SF".to_string(),
        start_time: 1_773_586_804_000_000_000,
        duration: 1_234_567,
        service: "tls".to_string(),
        orig_bytes: 77,
        resp_bytes: 295,
        orig_pkts: 3,
        resp_pkts: 4,
        orig_l2_bytes: 200,
        resp_l2_bytes: 400,
        continued: true,
        orig_missed_bytes: 5,
        resp_missed_bytes: 6,
        origin: raw_event::CaptureOrigin {
            input_port: "0000:3b:00.0".to_string(),
            channel_vlan: Some(100),
            vlan: Some(200),
        },
    });
    let ftp_conn = || {
        let RawEventBody::Conn(mut body) = conn.clone() else {
            unreachable!("`conn` is a `Conn` body");
        };
        body.resp_port = 21;
        RawEventBody::Conn(body)
    };
    let related = |count: u8| {
        (1..=count)
            .map(|i| RelatedIp {
                ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, i)),
                role: if i % 2 == 0 {
                    EndpointRole::Source
                } else {
                    EndpointRole::Destination
                },
            })
            .collect::<Vec<_>>()
    };
    let window = |start: i128, end: i128| TimeWindow {
        start: at(start),
        end: at(end),
    };
    let host = |last: u8, role| PrimarySubject::Host {
        ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, last)),
        role,
    };
    let raw_event = |offset: i128,
                     detection_model: DetectionModel,
                     category: Option<EventCategory>,
                     body: RawEventBody,
                     score: f64,
                     detail: Detail| DetectionEvent {
        time: at(offset),
        sensor: Some("sensor-1".to_string()),
        detection_model,
        raw_event_kind: RawEventKind::Conn,
        category,
        target: Target::RawEvent {
            time: at(offset),
            body,
        },
        score,
        detail,
        origin: None,
        site: None,
    };
    let subject = |offset: i128,
                   sensor: Option<&str>,
                   detection_model: DetectionModel,
                   category: Option<EventCategory>,
                   primary: PrimarySubject,
                   related_ips: Vec<RelatedIp>,
                   window: TimeWindow,
                   score: f64,
                   detail: Detail| DetectionEvent {
        time: at(offset),
        sensor: sensor.map(str::to_string),
        detection_model,
        raw_event_kind: RawEventKind::Conn,
        category,
        target: Target::Subject {
            primary,
            related_ips,
            window,
        },
        score,
        detail,
        origin: None,
        site: None,
    };

    let mut events = vec![
        subject(
            0,
            Some("sensor-1"),
            DetectionModel::WatchlistMatch,
            None,
            host(10, ThreatRole::Target),
            related(3),
            window(-5_000, 0),
            1.0,
            Detail::WatchlistMatch(WatchlistMatchDetail {
                entry_id: (1 << 53) + 1,
                matched_side: EndpointRole::Destination,
                raw_event_count: 7,
                truncated_related_ips: 0,
                closed_early: true,
            }),
        ),
        raw_event(
            1,
            DetectionModel::CryptocurrencyMiningPool,
            Some(EventCategory::Impact),
            conn.clone(),
            0.9,
            Detail::CryptocurrencyMiningPool(CryptocurrencyMiningPoolDetail {
                coins: vec!["xmr".to_string(), "eth".to_string()],
            }),
        ),
        raw_event(
            2,
            DetectionModel::LockyRansomware,
            Some(EventCategory::Impact),
            conn.clone(),
            0.8,
            Detail::LockyRansomware,
        ),
        raw_event(
            3,
            DetectionModel::SuspiciousTlsTraffic,
            None,
            conn.clone(),
            0.7,
            Detail::SuspiciousTlsTraffic,
        ),
        subject(
            4,
            None,
            DetectionModel::PortScan,
            Some(EventCategory::Reconnaissance),
            host(11, ThreatRole::Actor),
            related(1),
            window(-10, 4),
            12.5,
            Detail::PortScan(PortScanDetail {
                resp_ports: vec![22, 80, 443, 8080],
                proto: 6,
            }),
        ),
        subject(
            5,
            None,
            DetectionModel::MultiHostPortScan,
            Some(EventCategory::Reconnaissance),
            host(12, ThreatRole::Actor),
            related(64),
            window(5, 5),
            40.0,
            Detail::MultiHostPortScan(MultiHostPortScanDetail {
                resp_port: 445,
                proto: 6,
                truncated_related_ips: 36,
            }),
        ),
        subject(
            6,
            None,
            DetectionModel::ExternalDdos,
            Some(EventCategory::Impact),
            host(13, ThreatRole::Target),
            related(4),
            window(-1_000_000, 6),
            99.0,
            Detail::ExternalDdos(ExternalDdosDetail {
                proto: 17,
                truncated_related_ips: 0,
            }),
        ),
        subject(
            7,
            None,
            DetectionModel::RdpBruteForce,
            Some(EventCategory::CredentialAccess),
            PrimarySubject::Cluster {
                clustering_model: 3,
                cluster_id: 41,
            },
            related(2),
            window(0, 7),
            5.0,
            Detail::RdpBruteForce(RdpBruteForceDetail {
                proto: 6,
                truncated_related_ips: 1,
            }),
        ),
        raw_event(
            8,
            DetectionModel::FtpBruteForce,
            Some(EventCategory::CredentialAccess),
            ftp_conn(),
            0.6,
            Detail::FtpBruteForce(FtpBruteForceDetail {
                resp_port: 21,
                proto: 6,
                user_list: vec!["user-a".to_string(), "user-b".to_string()],
                is_internal: true,
                refused_logins: 300,
            }),
        ),
        // Decodable, but fails `validate`: the detail is another model's.
        raw_event(
            9,
            DetectionModel::FtpPlainText,
            Some(EventCategory::CredentialAccess),
            ftp_conn(),
            0.5,
            Detail::LockyRansomware,
        ),
        raw_event(
            11,
            DetectionModel::RepeatedHttpSessions,
            Some(EventCategory::CommandAndControl),
            conn.clone(),
            0.4,
            Detail::RepeatedHttpSessions(RepeatedHttpSessionsDetail {
                orig_port: 46378,
                resp_port: 443,
                proto: 6,
            }),
        ),
        raw_event(
            12,
            DetectionModel::FtpPlainText,
            Some(EventCategory::CredentialAccess),
            ftp_conn(),
            0.3,
            Detail::FtpPlainText,
        ),
        raw_event(
            13,
            DetectionModel::LdapPlainText,
            Some(EventCategory::CredentialAccess),
            conn.clone(),
            0.2,
            Detail::LdapPlainText,
        ),
        raw_event(
            14,
            DetectionModel::NonBrowser,
            Some(EventCategory::CommandAndControl),
            conn.clone(),
            -0.1,
            Detail::NonBrowser,
        ),
        subject(
            15,
            None,
            DetectionModel::TorExitNode,
            Some(EventCategory::CommandAndControl),
            PrimarySubject::Network {
                customer: 2,
                name: "office".to_string(),
                role: ThreatRole::Actor,
            },
            related(2),
            window(0, 15),
            0.0,
            Detail::TorExitNode,
        ),
        raw_event(
            16,
            DetectionModel::DomainGenerationAlgorithm,
            Some(EventCategory::CommandAndControl),
            conn.clone(),
            0.95,
            Detail::DomainGenerationAlgorithm,
        ),
        raw_event(
            17,
            DetectionModel::DnsCovertChannel,
            Some(EventCategory::Exfiltration),
            conn.clone(),
            0.85,
            Detail::DnsCovertChannel,
        ),
        subject(
            18,
            None,
            DetectionModel::UnusualDestinationPattern,
            None,
            host(14, ThreatRole::Actor),
            related(5),
            window(-60_000_000_000, 18),
            4.2,
            Detail::UnusualDestinationPattern(UnusualDestinationPatternDetail {
                count: 40,
                expected_mean: 2.5,
                std_deviation: 1.25,
                z_score: 30.0,
                truncated_related_ips: 2,
            }),
        ),
        raw_event(
            19,
            DetectionModel::LabelDbMatch,
            Some(EventCategory::InitialAccess),
            conn.clone(),
            0.8,
            Detail::LabelDbMatch(LabelDbMatchDetail {
                label_db: "label-db-1".to_string(),
                rule_id: 42,
                rule_name: "rule-a".to_string(),
                matched_to: "GET /index.html".to_string(),
                cluster_id: 3,
                rule_confidence: Some(0.8),
                match_score: 0.75,
            }),
        ),
        raw_event(
            20,
            DetectionModel::LabelDbMatch,
            Some(EventCategory::Discovery),
            conn.clone(),
            1.0,
            Detail::LabelDbMatch(LabelDbMatchDetail {
                label_db: "label-db-2".to_string(),
                rule_id: 7,
                rule_name: "rule-b".to_string(),
                matched_to: "198.51.100.9".to_string(),
                cluster_id: 11,
                rule_confidence: None,
                match_score: 1.0,
            }),
        ),
        raw_event(
            21,
            DetectionModel::FarOutlier,
            None,
            conn.clone(),
            0.5,
            Detail::FarOutlier(FarOutlierDetail::Prefix {
                nearest_cluster_id: Some(4),
                nearest_signature: Some("GET /api".to_string()),
                matched_tokens: 2,
                prefix_len: 4,
                diverged_token: Some("v9".to_string()),
                pattern_count: 1_200,
                truncated_in_pattern: 1_100,
                rule_likeness: None,
            }),
        ),
        raw_event(
            22,
            DetectionModel::FarOutlier,
            None,
            conn.clone(),
            1.0,
            Detail::FarOutlier(FarOutlierDetail::Prefix {
                nearest_cluster_id: None,
                nearest_signature: None,
                matched_tokens: 0,
                prefix_len: 0,
                diverged_token: None,
                pattern_count: 1,
                truncated_in_pattern: 0,
                rule_likeness: None,
            }),
        ),
        DetectionEvent {
            time: at(-3_600_000_000_000),
            sensor: None,
            detection_model: DetectionModel::WindowOutlier,
            raw_event_kind: RawEventKind::Tls,
            category: None,
            target: Target::Subject {
                primary: host(15, ThreatRole::Actor),
                related_ips: Vec::new(),
                window: window(-3_540_000_000_000, -3_420_000_000_001),
            },
            score: 12.5,
            detail: Detail::WindowOutlier(WindowOutlierDetail {
                time_series_id: "3/192.0.2.15".to_string(),
                window_start: at(-3_600_000_000_000),
                nearest_cluster_id: 2,
                distance: 12.5,
                top_slots: vec![
                    SlotDeviation {
                        slot_start: at(-3_480_000_000_000),
                        value: 310.0,
                        centroid_value: 12.0,
                    },
                    SlotDeviation {
                        slot_start: at(-3_540_000_000_000),
                        value: 95.0,
                        centroid_value: 10.5,
                    },
                ],
                truncated: 4,
                pcap_truncated: Some(17),
            }),
            origin: None,
            site: None,
        },
        DetectionEvent {
            time: at(-7_200_000_000_000),
            sensor: Some("sensor-1".to_string()),
            detection_model: DetectionModel::WindowOutlier,
            raw_event_kind: RawEventKind::Conn,
            category: None,
            target: Target::Subject {
                primary: PrimarySubject::Host {
                    ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x16)),
                    role: ThreatRole::Target,
                },
                related_ips: Vec::new(),
                window: window(-7_200_000_000_000, -3_600_000_000_001),
            },
            score: 3.0,
            detail: Detail::WindowOutlier(WindowOutlierDetail {
                time_series_id: "4/2001:db8::16".to_string(),
                window_start: at(-7_200_000_000_000),
                nearest_cluster_id: 0,
                distance: 3.0,
                top_slots: Vec::new(),
                truncated: 0,
                pcap_truncated: None,
            }),
            origin: None,
            site: None,
        },
        // Appended with protocol 0.52.0; its sensor is the endpoint id.
        subject(
            23,
            Some(ENDPOINT_ID),
            DetectionModel::PortScan,
            Some(EventCategory::Reconnaissance),
            PrimarySubject::Endpoint {
                endpoint_id: ENDPOINT_ID.parse().expect("the test UUID parses"),
                ips: vec![
                    IpAddr::V4(Ipv4Addr::new(192, 0, 2, 40)),
                    IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x40)),
                    IpAddr::V4(Ipv4Addr::new(10, 0, 0, 40)),
                ],
                default_route_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 40))),
                net_state_source: raw_event::NetStateSource::Other("netlink".to_string()),
                role: ThreatRole::Actor,
            },
            related(2),
            window(-60_000_000_000, 23),
            8.0,
            Detail::PortScan(PortScanDetail {
                resp_ports: vec![135, 445, 3389],
                proto: 6,
            }),
        ),
        // Appended with protocol 0.53.0, one per signature model.
        raw_event(
            24,
            DetectionModel::EtSignature,
            Some(EventCategory::CommandAndControl),
            conn.clone(),
            0.75,
            Detail::EtSignature(SignatureMatchDetail {
                source: SignatureSource::EtOpen,
                source_version: "10813".to_string(),
                converter_version: "1.2.0".to_string(),
                rule_id: "2027758".to_string(),
                rule_revision: Some("3".to_string()),
                rule_title: "ET MALWARE Synthetic Beacon".to_string(),
                classification: Some("trojan-activity".to_string()),
                techniques: vec!["T1071.001".to_string()],
                severity: "1".to_string(),
                author: Some("Emerging Threats".to_string()),
                matched_fields: vec!["resp_port".to_string(), "service".to_string()],
                home_net_fallback: false,
                event_channel: None,
                event_id: None,
            }),
        ),
        raw_event(
            25,
            DetectionModel::EtPolicySignature,
            None,
            conn.clone(),
            0.25,
            Detail::EtPolicySignature(SignatureMatchDetail {
                source: SignatureSource::EtOpen,
                source_version: "10813".to_string(),
                converter_version: "1.2.0".to_string(),
                rule_id: "2013028".to_string(),
                rule_revision: Some("7".to_string()),
                rule_title: "ET POLICY Synthetic Outbound".to_string(),
                classification: Some("policy-violation".to_string()),
                techniques: Vec::new(),
                severity: "3".to_string(),
                author: None,
                matched_fields: vec!["resp_port".to_string()],
                home_net_fallback: true,
                event_channel: None,
                event_id: None,
            }),
        ),
        raw_event(
            26,
            DetectionModel::SigmaSignature,
            Some(EventCategory::Execution),
            conn,
            1.0,
            Detail::SigmaSignature(SignatureMatchDetail {
                source: SignatureSource::SigmaHqEmerging,
                source_version: "r2026-11-01".to_string(),
                converter_version: "0.9.1".to_string(),
                rule_id: "5f1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d".to_string(),
                rule_revision: None,
                rule_title: "Synthetic Sigma Rule".to_string(),
                classification: None,
                techniques: vec!["T1059.001".to_string(), "T1105".to_string()],
                severity: "critical".to_string(),
                author: Some("SigmaHQ".to_string()),
                matched_fields: Vec::new(),
                home_net_fallback: false,
                event_channel: Some("Microsoft-Windows-PowerShell/Operational".to_string()),
                event_id: Some(4104),
            }),
        ),
        DetectionEvent {
            raw_event_kind: RawEventKind::Arp,
            ..subject(
                27,
                Some("sensor-1"),
                DetectionModel::ArpDhcpMismatch,
                Some(EventCategory::CredentialAccess),
                host(9, ThreatRole::Actor),
                related(64),
                window(0, 27),
                1.0,
                Detail::ArpDhcpMismatch(ArpDhcpMismatchDetail {
                    lease_conflict: true,
                    role_ip_conflict: true,
                    claimed_ip: "192.0.2.9".parse().unwrap(),
                    claiming_mac: [0, 1, 2, 128, 254, 255],
                    expected_macs: vec![[6, 5, 4, 3, 2, 1]],
                    lease: Some(ArpDhcpLease {
                        yiaddr: "192.0.2.9".parse().unwrap(),
                        chaddr: vec![6, 5, 4, 3, 2, 1, 0],
                        xid: u32::MAX,
                        acked_at: i64::try_from(BASE - 1).unwrap(),
                        lease_time: 3600,
                        verified: true,
                    }),
                    eth_src_mac_differs: Some(true),
                    representative: raw_event::Arp {
                        start_time: i64::try_from(BASE).unwrap(),
                        op: 2,
                        sender_mac: [0, 1, 2, 128, 254, 255],
                        sender_ip: "192.0.2.9".parse().unwrap(),
                        target_mac: [255; 6],
                        target_ip: "192.0.2.9".parse().unwrap(),
                        eth_src_mac: Some([6, 5, 4, 3, 2, 1]),
                        eth_dst_mac: None,
                        gratuitous: true,
                        origin: raw_event::CaptureOrigin {
                            input_port: "0000:3b:00.1".to_string(),
                            channel_vlan: None,
                            vlan: Some(300),
                        },
                    },
                    representative_time: i64::try_from(BASE).unwrap(),
                    arp_count: u64::MAX,
                    reply_count: u64::MAX - 1,
                    technique_id: "T1557.002".to_string(),
                    truncated_related_ips: 2,
                    closed_early: true,
                }),
            )
        },
        DetectionEvent {
            raw_event_kind: RawEventKind::Dhcp,
            ..subject(
                28,
                Some("sensor-1"),
                DetectionModel::RogueDhcpServer,
                Some(EventCategory::CredentialAccess),
                host(1, ThreatRole::Actor),
                related(64),
                window(0, 28),
                0.75,
                Detail::RogueDhcpServer(RogueDhcpServerDetail {
                    server_ip: "192.0.2.1".parse().unwrap(),
                    src_mac: None,
                    server_id: "198.51.100.2".parse().unwrap(),
                    giaddr: "192.0.2.1".parse().unwrap(),
                    xid: u32::MAX - 1,
                    relayed: true,
                    unknown_server_ip: true,
                    mac_mismatch: false,
                    server_id_mismatch: true,
                    judged_without_mac: true,
                    client_chaddrs: (0..64).map(|n| vec![n, 255, 128, 0, 3, 2, 1]).collect(),
                    truncated_client_chaddrs: 3,
                    response_count: u64::MAX,
                    technique_id: "T1557.003".to_string(),
                    truncated_related_ips: 4,
                    closed_early: false,
                }),
            )
        },
    ];
    let template = events
        .iter()
        .find(|event| matches!(event.detail, Detail::EtSignature(_)))
        .cloned()
        .expect("the fixture contains an ET raw-event detection");
    let Detail::EtSignature(signature) = template.detail.clone() else {
        unreachable!()
    };
    let indicator = crate::types::IndicatorMatchDetail {
        list_id: "feed".into(),
        list_name: "Threat feed".into(),
        list_version_time: -1,
        indicator_kind: crate::types::IndicatorKind::IpNetwork,
        indicator: "192.0.2.0/24".into(),
        matched_field: "conn.orig_addr".into(),
        matched_side: Some(EndpointRole::Source),
        reference: Some("ref-7".into()),
        context: Some(crate::types::IndicatorContext {
            review_by: Some("2026-12-07".into()),
            ..Default::default()
        }),
    };
    events.extend(
        [
            Detail::ThreatFeedMatch(indicator.clone()),
            Detail::AgenticAttackSignature(SignatureMatchDetail {
                source: SignatureSource::AgenticAttackDetections,
                ..signature
            }),
            Detail::AgenticAttackIndicator(indicator),
        ]
        .into_iter()
        .map(|detail| DetectionEvent {
            detection_model: detail.detection_model(),
            detail,
            ..template.clone()
        }),
    );
    events.extend(host_detection_events());
    events.extend(clustering_detection_events());
    events.extend(endpoint_detection_events());
    events.extend(time_series_detection_events());
    events.push(network_detection_event());
    events.extend(scenario_detection_events());
    let from_one_channel = events
        .iter()
        .find(|event| matches!(event.detail, Detail::WatchlistMatch(_)))
        .cloned()
        .expect("the batch contains a watchlist detection from one sensor");
    events.extend([Some(100), None].map(|channel_vlan| DetectionEvent {
        origin: Some(DetectionOrigin {
            input_port: "0000:3b:00.0".to_string(),
            channel_vlan,
        }),
        site: channel_vlan.map(|_| "seoul".to_string()),
        ..from_one_channel.clone()
    }));
    events.push(emerging_pattern_event());
    events.extend(connection_detection_events());
    events.extend(credential_logon_events());
    events.push(DetectionEvent {
        detection_model: DetectionModel::SnortSignature,
        raw_event_kind: RawEventKind::Http,
        target: Target::RawEvent {
            time: template.time,
            body: RawEventBody::Http(raw_event::Http {
                orig_addr: "192.0.2.1".parse().unwrap(),
                orig_port: 50000,
                resp_addr: "198.51.100.2".parse().unwrap(),
                resp_port: 80,
                proto: 6,
                start_time: 1_773_586_804_120_000_024,
                duration: 7,
                orig_pkts: 3,
                resp_pkts: 4,
                orig_l2_bytes: 300,
                resp_l2_bytes: 400,
                method: "GET".to_string(),
                host: "example.org".to_string(),
                uri: "/example".to_string(),
                referer: String::new(),
                version: "1.1".to_string(),
                user_agent: "synthetic-agent".to_string(),
                request_len: 100,
                response_len: 200,
                status_code: 200,
                status_msg: "OK".to_string(),
                username: String::new(),
                password: String::new(),
                cookie: String::new(),
                content_encoding: String::new(),
                content_type: "text/html".to_string(),
                cache_control: String::new(),
                filenames: Vec::new(),
                mime_types: Vec::new(),
                body: Vec::new(),
                state: "done".to_string(),
                request_header_names: vec!["Host".to_string()],
                accept: String::new(),
                connection: String::new(),
                accept_encoding: String::new(),
                accept_language: String::new(),
                pragma: String::new(),
                file_sha256: Vec::new(),
                omitted_files: 0,
                origin: raw_event::CaptureOrigin {
                    input_port: "0000:3b:00.0".to_string(),
                    channel_vlan: None,
                    vlan: None,
                },
            }),
        },
        category: None,
        score: 0.75,
        detail: Detail::SnortSignature(SignatureMatchDetail {
            source: SignatureSource::SnortCommunity,
            source_version: "2026-12-01".to_string(),
            converter_version: "1.0.0".to_string(),
            rule_id: "1000001".to_string(),
            rule_revision: Some("1".to_string()),
            rule_title: "Suspicious HTTP request".to_string(),
            classification: None,
            techniques: Vec::new(),
            severity: "Major".to_string(),
            author: None,
            matched_fields: vec!["uri".to_string()],
            home_net_fallback: false,
            event_channel: None,
            event_id: None,
        }),
        ..template.clone()
    });
    events.push(yara_detection_event(template));
    events.extend(account_ipv6_detection_events());
    events.extend(smb_detection_events());
    events.push(reverse_connection_event());
    events
}

/// Returns a synthetic YARA detection with attributed rules and string locations.
fn yara_detection_event(mut event: crate::types::DetectionEvent) -> crate::types::DetectionEvent {
    use crate::types::{
        Detail, DetectionModel, EventCategory, RawEventBody, RawEventKind, SignatureSource, Target,
        YaraMatchedRule, YaraMatchedString, YaraRulesByAuthor, YaraSignatureDetail, raw_event,
    };
    let header = raw_event::EndpointHeader {
        endpoint_id: uuid::Uuid::from_u128(1),
        stream: uuid::Uuid::from_u128(2),
        seq: 1,
        event_time: 1_773_586_804_120_000_000,
        collected_at: 1_773_586_804_120_000_000,
        clock_offset: None,
        hostname: "script-host".into(),
        ips: vec![],
        default_route_ip: None,
        net_state_source: raw_event::NetStateSource::Observed,
        os_family: raw_event::OsFamily::Windows,
        os_version: "10".into(),
        collection_mode: raw_event::CollectionMode::Extended,
        process_key: None,
        schema: 1,
    };
    event.sensor = Some(header.endpoint_id.to_string());
    event.detection_model = DetectionModel::YaraSignature;
    event.raw_event_kind = RawEventKind::Amsi;
    event.category = Some(EventCategory::Execution);
    event.score = 0.9;
    event.target = Target::RawEvent {
        time: event.time,
        body: RawEventBody::Amsi(raw_event::Amsi {
            app_name: "synthetic-shell".into(),
            app_family: "script".into(),
            content_name: None,
            session: None,
            process_id: Some(42),
            process_start_time: None,
            process_image: None,
            user_sid: None,
            content_state: "full".into(),
            content_text: Some("print('example')".into()),
            content_bytes: None,
            original_size: 16,
            truncated: false,
            content_sha256: "00".repeat(32),
            stored_sha256: None,
            suppressed_count: None,
            provider_dropped: 0,
            endpoint: header,
        }),
    };
    event.detail = Detail::YaraSignature(YaraSignatureDetail {
        source: SignatureSource::YaraForge,
        source_version: "synthetic-1".into(),
        converter_version: "1.0.0".into(),
        rules: vec![
            YaraMatchedRule {
                id: "ExampleRule".into(),
                title: "Example script".into(),
                author: "Example Author".into(),
                severity: "Major".into(),
                score: Some(90),
                reference: Some("https://example.org/reference".into()),
                license_url: "https://example.org/license".into(),
                strings: vec![YaraMatchedString {
                    name: "$example".into(),
                    offset: 0,
                    length: 5
                }],
            };
            16
        ]
        .into_iter()
        .enumerate()
        .map(|(i, mut rule)| {
            rule.id = format!("ExampleRule{i:02}");
            rule
        })
        .collect(),
        other_rules: vec![
            YaraRulesByAuthor {
                author: "Example Author".into(),
                ids: vec!["ExampleRule16".into()],
            },
            YaraRulesByAuthor {
                author: "Another Author".into(),
                ids: vec!["ExampleRule17".into()],
            },
        ],
        omitted_rules: 0,
        scanned_bytes: 16,
        truncated: false,
        endpoint_cap_reached: false,
    });
    event
}

/// Returns listed-address and roasted-account logons in model order.
fn credential_logon_events() -> Vec<crate::types::DetectionEvent> {
    use crate::types::{
        Detail, EndpointRole, EventCategory, ListedAddressLogonDetail, ListedLogonSource,
        LogonCount, LogonKind, LogonsByKind, PrimarySubject, RelatedIp, RoastedAccountLogonDetail,
        Target, ThreatRole, TicketRequester,
    };
    let mut base = host_detection_events().remove(0);
    let ip: IpAddr = "2001:db8::5".parse().expect("the test IP parses");
    let first_time = 1_773_589_400_000_000_000;
    let last_time = 1_773_590_000_000_000_000;
    if let Target::Subject { related_ips, .. } = &mut base.target {
        *related_ips = vec![RelatedIp {
            ip,
            role: EndpointRole::Source,
        }];
    }
    base.category = Some(EventCategory::InitialAccess);
    base.detail = Detail::ListedAddressLogon(ListedAddressLogonDetail {
        account: "alice".into(),
        logon_kind: LogonKind::Windows,
        sources: vec![ListedLogonSource {
            ip,
            first_time,
            last_time,
            logons: 2,
            list_id: "addresses".into(),
            list_name: "Listed addresses".into(),
            list_score: 0.9,
            indicator: "2001:db8::5".into(),
        }],
        sources_total: 1,
        truncated: 0,
    });
    base.detection_model = base.detail.detection_model();
    let mut roasted = base.clone();
    let endpoint_id = base
        .sensor
        .as_ref()
        .expect("the endpoint sensor exists")
        .parse()
        .expect("the endpoint UUID parses");
    if let Target::Subject {
        primary,
        related_ips,
        ..
    } = &mut roasted.target
    {
        *primary = PrimarySubject::Host {
            ip,
            role: ThreatRole::Actor,
        };
        related_ips.clear();
    }
    roasted.category = Some(EventCategory::LateralMovement);
    roasted.detail = Detail::RoastedAccountLogon(RoastedAccountLogonDetail {
        account: "alice".into(),
        domains: vec!["example.test".into()],
        logons_by_kind: LogonsByKind {
            windows: Some(LogonCount {
                count: 2,
                first_time,
                last_time,
            }),
            kerberos: Some(LogonCount {
                count: 2,
                first_time,
                last_time,
            }),
        },
        endpoint_ids: vec![endpoint_id],
        endpoints_total: 1,
        first_time,
        last_time,
        requests: vec![TicketRequester {
            account: "scanner".into(),
            client: "192.0.2.1".parse().expect("the test IP parses"),
            first_time,
            last_time,
        }],
        requests_truncated: false,
        same_client: false,
        truncated: 0,
    });
    roasted.detection_model = roasted.detail.detection_model();
    vec![base, roasted]
}

/// Returns an emerging pattern built per the model's producer contract.
fn emerging_pattern_event() -> crate::types::DetectionEvent {
    use crate::types::{
        ClusterShape, Detail, DetectionEvent, DetectionModel, EmergingPatternDetail, EndpointRole,
        PatternColumn, PatternValue, PrimarySubject, RawEventKind, RelatedIp, RepresentativeEvent,
        Target, TimeWindow,
    };

    const START: i64 = 1_773_600_000_000_000_000;
    const END: i64 = START + 60_000_000_000;
    const KNOWN_SINCE: i64 = START - 86_400_000_000_000;
    let at = |nanos: i64| {
        jiff::Timestamp::from_nanosecond(i128::from(nanos))
            .expect("the test timestamps are in range")
    };
    DetectionEvent {
        time: at(START),
        sensor: Some("sensor-1".to_string()),
        detection_model: DetectionModel::EmergingPattern,
        raw_event_kind: RawEventKind::Http,
        category: None,
        target: Target::Subject {
            primary: PrimarySubject::Cluster {
                clustering_model: 12,
                cluster_id: 7,
            },
            related_ips: vec![
                RelatedIp {
                    ip: "192.0.2.71".parse().expect("a valid source IP"),
                    role: EndpointRole::Source,
                },
                RelatedIp {
                    ip: "2001:db8::80".parse().expect("a valid destination IP"),
                    role: EndpointRole::Destination,
                },
            ],
            window: TimeWindow {
                start: at(START),
                end: at(END),
            },
        },
        score: 41.25,
        detail: Detail::EmergingPattern(EmergingPatternDetail {
            records: 90,
            usual_records: 2.5,
            cluster_records: 180,
            known_records: 1_000,
            known_since: at(KNOWN_SINCE),
            columns: vec![
                PatternColumn {
                    name: "method".to_string(),
                    value: PatternValue::Same {
                        value: "GET".to_string(),
                    },
                },
                PatternColumn {
                    name: "resp_body_len".to_string(),
                    value: PatternValue::Range {
                        low: 500.0,
                        high: 600.0,
                        usual_low: 0.0,
                        usual_high: 2_000.0,
                    },
                },
            ],
            top_sources: vec![("192.0.2.71".to_string(), 90)],
            top_destinations: vec![("[2001:db8::80]:443".to_string(), 90)],
            truncated_sources: 0,
            truncated_destinations: 0,
            shape: ClusterShape::Profile {
                columns: vec![
                    ("method".to_string(), "GET".to_string()),
                    ("resp_body_len".to_string(), "512".to_string()),
                ],
            },
            representatives: vec![
                RepresentativeEvent {
                    sensor: "sensor-1".to_string(),
                    time: START,
                },
                RepresentativeEvent {
                    sensor: "sensor-2".to_string(),
                    time: END,
                },
            ],
            truncated: 0,
        }),
        origin: None,
        site: None,
    }
}

/// Returns host detections built per the six models' producer contracts.
#[allow(clippy::too_many_lines)] // Six complete synthetic events in model order.
fn connection_detection_events() -> Vec<crate::types::DetectionEvent> {
    use crate::types::{
        Destination, DestinationNameSource, Detail, DetectionEvent, EndpointRole, EventCategory,
        OutboundTransferDetail, PeriodicConnectionsDetail, PrimarySubject, RawEventKind, RelatedIp,
        RemoteAction, RemoteAdminChannel, RemoteAdminDetail, RemoteInterface, RemoteOperation,
        Target, ThreatRole, TimeWindow, TransferBasis,
    };
    let details = {
        let periodic = PeriodicConnectionsDetail {
            destination: Destination {
                name: "example.com".into(),
                name_source: DestinationNameSource::Tls,
                ports: vec![443],
                internal_hosts: 3,
                internal_share: 0.25,
                first_seen: -1,
            },
            port: 443,
            proto: 6,
            check_ins: 4,
            median_interval_secs: 30.5,
            dispersion: 0.1,
            median_sent_bytes: 50,
            sent_dispersion: 0.2,
            active_hours: 1,
            unanswered_share: 0.25,
            other_hosts: 2,
            repeated: true,
            suppressed_detections: 3,
            truncated_related_ips: 0,
        };
        let outbound = OutboundTransferDetail {
            basis: TransferBasis::Week,
            destination: Destination {
                name: "example.com".into(),
                name_source: DestinationNameSource::Tls,
                ports: vec![443],
                internal_hosts: 3,
                internal_share: 0.25,
                first_seen: -1,
            },
            sent_bytes: 1234,
            received_bytes: 234,
            daily_sent: vec![(0, 1234)],
            previous_daily_max: 100,
            host_daily_max: 200,
            other_uploading_hosts: 3,
            host_first_seen: -2,
            repeated: false,
            suppressed_detections: 4,
            truncated_related_ips: 0,
        };
        let remote = RemoteAdminDetail {
            channels: vec![RemoteAdminChannel::RemoteExecution],
            ports: vec![135],
            operations: vec![RemoteOperation {
                interface: RemoteInterface::ServiceControl,
                opnum: 12,
                action: RemoteAction::Create,
                technique: "T1569.002".into(),
            }],
            new_targets: 3,
            usual_targets: 4,
            previous_max: 2,
            source_first_seen: -3,
            target_limit_reached: true,
            uploaded_file: None,
            repeated: true,
            suppressed_detections: 5,
            truncated_related_ips: 0,
        };
        let mut upload = outbound.clone();
        upload.basis = TransferBasis::Day;
        upload.daily_sent.clear();
        upload.destination.name = "203.0.113.0/24".into();
        upload.destination.name_source = DestinationNameSource::None;
        vec![
            Detail::PeriodicConnections(periodic),
            Detail::LargeOutboundTransfer(outbound),
            Detail::NewDestinationUpload(upload),
            Detail::RemoteExecutionFirstSeen(remote.clone()),
            Detail::RemoteAdminFirstSeen(RemoteAdminDetail {
                channels: vec![RemoteAdminChannel::Ssh],
                operations: vec![],
                ports: vec![22],
                ..remote.clone()
            }),
            Detail::RemoteAdminFanOut(remote),
        ]
    };
    let at = |nanos: i64| {
        jiff::Timestamp::from_nanosecond(i128::from(nanos)).expect("the timestamp is in range")
    };
    let end = at(604_800_000_000_000);
    details
        .into_iter()
        .enumerate()
        .map(|(index, detail)| DetectionEvent {
            time: end,
            sensor: Some("sensor-1".into()),
            detection_model: detail.detection_model(),
            raw_event_kind: if index == 3 || index == 5 {
                RawEventKind::DceRpc
            } else {
                RawEventKind::Conn
            },
            category: Some(if index == 0 {
                EventCategory::CommandAndControl
            } else if index < 3 {
                EventCategory::Exfiltration
            } else {
                EventCategory::LateralMovement
            }),
            target: Target::Subject {
                primary: PrimarySubject::Host {
                    ip: "192.0.2.1".parse().expect("valid source IP"),
                    role: ThreatRole::Actor,
                },
                related_ips: vec![RelatedIp {
                    ip: if index < 3 {
                        "203.0.113.1"
                    } else {
                        "192.0.2.2"
                    }
                    .parse()
                    .expect("valid destination IP"),
                    role: EndpointRole::Destination,
                }],
                window: TimeWindow {
                    start: at(match index {
                        0 => 604_708_500_000_000,
                        1 | 2 => 518_400_000_000_000,
                        _ => 604_740_000_000_000,
                    }),
                    end,
                },
            },
            score: 0.75,
            detail,
            origin: None,
            site: Some("seoul".into()),
        })
        .collect()
}

/// Returns a `TimeOfWeekDeviation` event about a customer network, built per
/// the model's producer contract as an engine sends it: the day total of a
/// series that counts sessions decided the score, and no slot deviated.
fn network_detection_event() -> crate::types::DetectionEvent {
    use crate::types::{
        DayTotal, Detail, DetectionEvent, DetectionModel, DeviationBasis, DeviationHistory,
        PrimarySubject, RawEventKind, Target, ThreatRole, TimeOfWeekDeviationDetail, TimeWindow,
        encode_network_series,
    };

    const NETWORK: &str = "본사 1층/A(동)";
    /// The start of the window, a UTC midnight.
    const WINDOW_START: i128 = 1_773_619_200_000_000_000;
    /// The size of a window: one day.
    const WINDOW: i128 = 86_400_000_000_000;

    let at = |nanos: i128| {
        jiff::Timestamp::from_nanosecond(nanos).expect("the test timestamps are in range")
    };
    let score = 21.5;
    let day_total = DayTotal {
        value: 9_000.0,
        usual_max: 4_000.0,
        usual_mean: 3_000.0,
        score: Some(score),
    };
    DetectionEvent {
        time: at(WINDOW_START),
        sensor: Some("sensor-1".to_string()),
        detection_model: DetectionModel::TimeOfWeekDeviation,
        raw_event_kind: RawEventKind::Conn,
        category: None,
        target: Target::Subject {
            primary: PrimarySubject::Network {
                customer: 2,
                name: NETWORK.to_string(),
                role: ThreatRole::Actor,
            },
            related_ips: Vec::new(),
            window: TimeWindow {
                start: at(WINDOW_START),
                end: at(WINDOW_START + WINDOW - 1),
            },
        },
        score,
        detail: Detail::TimeOfWeekDeviation(TimeOfWeekDeviationDetail {
            time_series_id: format!("13/{}", encode_network_series(NETWORK)),
            window_start: at(WINDOW_START),
            basis: DeviationBasis::DayTotal,
            history: DeviationHistory::SameWeekday,
            history_windows: 4,
            value: day_total.value,
            usual_max: day_total.usual_max,
            usual_mean: day_total.usual_mean,
            usual_std_dev: 250.0,
            slots: Vec::new(),
            slot_count: 0,
            day_total: Some(day_total),
            co_deviating_hosts: 1,
            truncated: 0,
            pcap_truncated: None,
            device_history: None,
            range_changed: None,
        }),
        origin: None,
        site: None,
    }
}

/// Returns one detection event per scenario detection model, in model order,
/// each built per the models' producer contract: a threat scenario that counts
/// distinct destination ports per pair, and a policy scenario that sums the
/// bytes sent to a destination.
fn scenario_detection_events() -> Vec<crate::types::DetectionEvent> {
    use std::net::Ipv4Addr;

    use crate::types::{
        Detail, DetectionEvent, EndpointRole, EventCategory, PrimarySubject, RawEventKind,
        RelatedIp, ScenarioGroupBy, ScenarioMatchDetail, ScenarioMethod, Target, ThreatRole,
        TimeWindow,
    };

    const END: i128 = 1_773_619_500_000_000_000;
    const SECOND: i128 = 1_000_000_000;

    let at = |nanos: i128| {
        jiff::Timestamp::from_nanosecond(nanos).expect("the test timestamps are in range")
    };
    let host = |last: u8| IpAddr::V4(Ipv4Addr::new(192, 0, 2, last));
    let event = |category, (ip, role), (peer, peer_role), score, detail: Detail| DetectionEvent {
        time: at(END),
        sensor: Some("sensor-1".to_string()),
        detection_model: detail.detection_model(),
        raw_event_kind: RawEventKind::Conn,
        category,
        target: Target::Subject {
            primary: PrimarySubject::Host { ip, role },
            related_ips: vec![RelatedIp {
                ip: peer,
                role: peer_role,
            }],
            window: TimeWindow {
                start: at(END - 300 * SECOND),
                end: at(END),
            },
        },
        score,
        detail,
        origin: None,
        site: Some("seoul".to_string()),
    };
    vec![
        event(
            Some(EventCategory::Discovery),
            (host(90), ThreatRole::Actor),
            (host(91), EndpointRole::Destination),
            1.5,
            Detail::ScenarioMatch(ScenarioMatchDetail {
                scenario_id: uuid::Uuid::from_u128(0x5ce7_a210_0000_4000_8000_0000_0000_0001),
                scenario_revision: 3,
                scenario_name: "Many ports of one host".to_string(),
                method: ScenarioMethod::ValueCount,
                field: Some("resp_port".to_string()),
                group_by: ScenarioGroupBy::Pair,
                timespan_secs: 300,
                threshold: 100,
                observed: 150,
                observed_capped: false,
                record_count: 420,
                truncated_related_ips: 0,
                repeated: false,
            }),
        ),
        event(
            None,
            (host(92), ThreatRole::Target),
            (host(93), EndpointRole::Source),
            2.0,
            Detail::PolicyScenarioMatch(ScenarioMatchDetail {
                scenario_id: uuid::Uuid::from_u128(0x5ce7_a210_0000_4000_8000_0000_0000_0002),
                scenario_revision: 1,
                scenario_name: "대용량 업로드".to_string(),
                method: ScenarioMethod::ValueSum,
                field: Some("orig_bytes".to_string()),
                group_by: ScenarioGroupBy::Destination,
                timespan_secs: 3_600,
                threshold: 1 << 40,
                observed: 1 << 41,
                observed_capped: false,
                record_count: 12,
                truncated_related_ips: 7,
                repeated: true,
            }),
        ),
    ]
}

/// Returns one detection event per time-series detection model, in model
/// order, each built per its model's producer contract.
#[allow(clippy::too_many_lines)] // One synthetic event per time-series detection model.
fn time_series_detection_events() -> Vec<crate::types::DetectionEvent> {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use crate::types::{
        DayTotal, Detail, DetectionEvent, DeviatingSlot, DeviationBasis, DeviationHistory,
        DeviceHistory, EndpointRole, PrimarySubject, RawEventKind, RelatedIp, SlotDeviation,
        Target, ThreatRole, TimeOfWeekDeviationDetail, TimeSeriesFirstSeenDetail, TimeWindow,
        WindowClusterNoveltyDetail, WindowClusterShiftDetail,
    };

    /// The start of the window the detections are about, a UTC midnight.
    const WINDOW_START: i64 = 1_773_619_200_000_000_000;
    /// The size of a window: one day of 288 slots.
    const WINDOW: i64 = 86_400_000_000_000;
    /// The size of a slot: five minutes.
    const SLOT: i64 = 300_000_000_000;

    let at = |nanos: i64| {
        jiff::Timestamp::from_nanosecond(i128::from(nanos))
            .expect("the test timestamps are in range")
    };
    let slot_start = |index: i64| at(WINDOW_START + index * SLOT);
    let slot_end = |index: i64| at(WINDOW_START + (index + 1) * SLOT - 1);
    let host = |last: u8| IpAddr::V4(Ipv4Addr::new(192, 0, 2, last));
    let series = |last: u8| format!("12/{}", host(last));
    let subject =
        |kind, sensor: Option<&str>, primary, related_ips, window, time, score, detail: Detail| {
            DetectionEvent {
                time,
                sensor: sensor.map(str::to_string),
                detection_model: detail.detection_model(),
                raw_event_kind: kind,
                category: None,
                target: Target::Subject {
                    primary,
                    related_ips,
                    window,
                },
                score,
                detail,
                origin: None,
                site: None,
            }
        };

    // Three member windows of two hosts: 192.0.2.80 yesterday and today,
    // 192.0.2.81 today. The representative is 192.0.2.80's window of today.
    let novelty = WindowClusterNoveltyDetail {
        time_series_id: series(80),
        window_start: at(WINDOW_START),
        nearest_cluster_id: 4,
        distance: 3.0,
        eps: 1.5,
        windows: 3,
        hosts: 2,
        top_slots: vec![
            SlotDeviation {
                slot_start: slot_start(96),
                value: 120.0,
                centroid_value: 10.0,
            },
            SlotDeviation {
                slot_start: slot_start(97),
                value: 110.0,
                centroid_value: 12.0,
            },
            SlotDeviation {
                slot_start: slot_start(150),
                value: 0.0,
                centroid_value: 40.0,
            },
        ],
        truncated_related_ips: 0,
        truncated: 1,
        pcap_truncated: Some(0),
    };
    let novelty_score = novelty.distance / novelty.eps;

    let shift = WindowClusterShiftDetail {
        time_series_id: series(82),
        window_start: at(WINDOW_START),
        usual_cluster_id: 4,
        usual_windows: 12,
        history_windows: 14,
        current_cluster_id: None,
        distance: 2.75,
        top_slots: vec![
            SlotDeviation {
                slot_start: slot_start(12),
                value: 30.0,
                centroid_value: 2.0,
            },
            SlotDeviation {
                slot_start: slot_start(10),
                value: 25.0,
                centroid_value: 1.0,
            },
        ],
        truncated: 0,
        pcap_truncated: None,
        device_history: None,
    };
    let shift_score = shift.distance;

    // Two consecutive deviating slots, 100 and 101; the day total of this
    // `sum_orig_bytes` series did not qualify. Judged by device: the values are
    // summed over 192.0.2.83, its representative IP, and two other IPs.
    let deviation = TimeOfWeekDeviationDetail {
        time_series_id: series(83),
        window_start: at(WINDOW_START),
        basis: DeviationBasis::Slot,
        history: DeviationHistory::SameWeekday,
        history_windows: 3,
        value: 9_000.0,
        usual_max: 1_200.0,
        usual_mean: 800.0,
        usual_std_dev: 150.0,
        slots: vec![
            DeviatingSlot {
                slot_start: slot_start(100),
                value: 9_000.0,
                usual_max: 1_200.0,
                score: 45.0,
            },
            DeviatingSlot {
                slot_start: slot_start(101),
                value: 7_000.0,
                usual_max: 1_100.0,
                score: 30.0,
            },
        ],
        slot_count: 2,
        day_total: Some(DayTotal {
            value: 50_000.0,
            usual_max: 40_000.0,
            usual_mean: 30_000.0,
            score: None,
        }),
        co_deviating_hosts: 1,
        truncated: 0,
        pcap_truncated: Some(3),
        device_history: Some(DeviceHistory {
            other_ips: vec![
                host(85),
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x85)),
            ],
            other_ip_count: 2,
            shared_adapter: false,
        }),
        range_changed: None,
    };
    let deviation_score = 45.0;

    // Last seen in the window 20 days earlier, so idle for 19 days; active
    // from slot 30 through slot 40.
    let first_seen = TimeSeriesFirstSeenDetail {
        time_series_id: series(84),
        window_start: at(WINDOW_START),
        last_seen: Some(at(WINDOW_START - 20 * WINDOW)),
        idle_days: 19,
        first_slot: slot_start(30),
        active_slots: 4,
        value: 12.0,
        new_hosts: 2,
        truncated: 0,
        pcap_truncated: None,
        device_history: None,
    };
    let first_seen_score = f64::from(first_seen.idle_days);

    vec![
        subject(
            RawEventKind::Tls,
            Some("sensor-1"),
            PrimarySubject::Cluster {
                clustering_model: 9,
                cluster_id: 31,
            },
            vec![
                RelatedIp {
                    ip: host(80),
                    role: EndpointRole::Source,
                },
                RelatedIp {
                    ip: host(81),
                    role: EndpointRole::Source,
                },
            ],
            TimeWindow {
                start: at(WINDOW_START - WINDOW),
                end: at(WINDOW_START + WINDOW - 1),
            },
            at(WINDOW_START),
            novelty_score,
            Detail::WindowClusterNovelty(novelty),
        ),
        subject(
            RawEventKind::Tls,
            Some("sensor-1"),
            PrimarySubject::Host {
                ip: host(82),
                role: ThreatRole::Actor,
            },
            Vec::new(),
            TimeWindow {
                start: slot_start(10),
                end: slot_end(12),
            },
            at(WINDOW_START),
            shift_score,
            Detail::WindowClusterShift(shift),
        ),
        subject(
            RawEventKind::Conn,
            None,
            PrimarySubject::Host {
                ip: host(83),
                role: ThreatRole::Actor,
            },
            Vec::new(),
            TimeWindow {
                start: slot_start(100),
                end: slot_end(101),
            },
            slot_start(100),
            deviation_score,
            Detail::TimeOfWeekDeviation(deviation),
        ),
        subject(
            RawEventKind::Conn,
            None,
            PrimarySubject::Host {
                ip: host(84),
                role: ThreatRole::Target,
            },
            Vec::new(),
            TimeWindow {
                start: slot_start(30),
                end: slot_end(40),
            },
            slot_start(30),
            first_seen_score,
            Detail::TimeSeriesFirstSeen(first_seen),
        ),
    ]
}

/// Returns endpoint verdict and first-seen binary events with matching evidence.
#[allow(clippy::too_many_lines)] // Two synthetic events and their raw evidence.
fn endpoint_detection_events() -> Vec<crate::types::DetectionEvent> {
    use uuid::Uuid;

    use crate::types::{
        CustomerFirstSeenBinaryDetail, Detail, DetectionEvent, EndpointVerdictDetail,
        EndpointVerdictRuleDetail, EventCategory, RawEventBody, RawEventKind, SignatureSource,
        Target,
        raw_event::{
            CollectionMode, DriverLoad, EndpointHeader, EndpointVerdict, EndpointVerdictAction,
            EndpointVerdictReason, EndpointVerdictRecord, EndpointVerdictRule, NetStateSource,
            OsFamily,
        },
    };

    const ENDPOINT_ID: Uuid = Uuid::from_u128(0x3c9e_5b2a_7d41_4f86_b0a3_e5d2_c8f1_7a64);
    const FIRST_SEEN: i64 = 1_773_590_000_000_000_000;

    let header = EndpointHeader {
        endpoint_id: ENDPOINT_ID,
        stream: Uuid::from_u128(1),
        seq: 43,
        event_time: FIRST_SEEN,
        collected_at: FIRST_SEEN,
        clock_offset: None,
        hostname: "ws-50".into(),
        ips: Vec::new(),
        default_route_ip: None,
        net_state_source: NetStateSource::Unknown,
        os_family: OsFamily::Windows,
        os_version: "10.0.26100".into(),
        collection_mode: CollectionMode::Extended,
        process_key: None,
        schema: 1,
    };
    let binary = CustomerFirstSeenBinaryDetail {
        sha256: "a".repeat(64),
        kind: RawEventKind::DriverLoad,
        image: "driver.sys".into(),
        first_seen: FIRST_SEEN,
        endpoints_seen: vec![ENDPOINT_ID],
        endpoints_seen_overflow: false,
        signed: Some(true),
        signature: Some("Synthetic publisher".into()),
        truncated: 2,
    };
    let driver = DriverLoad {
        agent_name: "senta".into(),
        agent_id: ENDPOINT_ID.to_string(),
        image_loaded: binary.image.clone(),
        hashes: vec![format!("SHA256={}", binary.sha256)],
        signed: true,
        signature: "Synthetic publisher".into(),
        signature_status: "Valid".into(),
        endpoint: Some(header.clone()),
    };
    let detail = EndpointVerdictDetail {
        rule: EndpointVerdictRuleDetail {
            source: SignatureSource::SigmaHq,
            rule_id: "synthetic-driver-rule".into(),
            source_version: "v1".into(),
            title: "Synthetic driver load".into(),
            severity: "high".into(),
            author: Some("Synthetic author".into()),
            license: Some("DRL-1.1".into()),
            techniques: vec!["T1547".into()],
            tactics: vec!["TA0003".into()],
        },
        pack_version: 42,
        matched_kind: 6,
        matched_fields: vec!["image_loaded".into()],
        reason: EndpointVerdictReason::NotSent,
        action: EndpointVerdictAction::None,
        process_guid: None,
        parent_process_guid: None,
        image: Some(binary.image.clone()),
        target_filename: None,
        sha256: Some(binary.sha256.clone()),
        event_record_id: Some(456),
    };
    let verdict = EndpointVerdict {
        verdict_id: Uuid::from_u128(123),
        reason: detail.reason.clone(),
        pack_sha256: "b".repeat(64),
        pack_version: detail.pack_version,
        hog_revision: 99,
        rule: Some(EndpointVerdictRule {
            source: "sigma_hq".into(),
            source_rule_id: detail.rule.rule_id.clone(),
            source_version: detail.rule.source_version.clone(),
            title: detail.rule.title.clone(),
            severity: detail.rule.severity.clone(),
            author: detail.rule.author.clone(),
            license: detail.rule.license.clone(),
            techniques: detail.rule.techniques.clone(),
            tactics: detail.rule.tactics.clone(),
        }),
        matched_kind: Some(detail.matched_kind),
        matched_fields: detail.matched_fields.clone(),
        value_truncated: Some(false),
        dedup_key: Some(vec![0, 255]),
        process_guid: None,
        parent_process_guid: None,
        image: detail.image.clone(),
        target_filename: None,
        sha256: detail.sha256.clone(),
        event_record_id: detail.event_record_id,
        record: Some(EndpointVerdictRecord::DriverLoad(Box::new(driver.clone()))),
        record_truncated: Some(false),
        action: Some(detail.action.clone()),
        minute: None,
        dropped: Vec::new(),
        endpoint: header,
    };
    let event = |kind, body, score, detail: Detail| {
        let time = jiff::Timestamp::from_nanosecond(i128::from(FIRST_SEEN))
            .expect("the fixture timestamp is in range");
        DetectionEvent {
            time,
            sensor: Some(ENDPOINT_ID.to_string()),
            detection_model: detail.detection_model(),
            raw_event_kind: kind,
            category: Some(EventCategory::Persistence),
            target: Target::RawEvent { time, body },
            score,
            detail,
            origin: None,
            site: None,
        }
    };
    vec![
        event(
            RawEventKind::EndpointVerdict,
            RawEventBody::EndpointVerdict(verdict),
            0.75,
            Detail::EndpointVerdict(detail),
        ),
        event(
            RawEventKind::DriverLoad,
            RawEventBody::DriverLoad(driver),
            0.3,
            Detail::CustomerFirstSeenBinary(binary),
        ),
    ]
}

/// Returns one detection event per raw-event clustering detection model, in
/// model order, each built per its model's producer contract.
#[allow(clippy::too_many_lines)] // One synthetic event per clustering detection model.
fn clustering_detection_events() -> Vec<crate::types::DetectionEvent> {
    use std::net::Ipv4Addr;

    use crate::types::{
        ClusterInflowSurgeDetail, ClusterNoveltyDetail, ClusterShape, Detail, DetectionEvent,
        EndpointRole, PrimarySubject, RawEventBody, RawEventKind, RelatedIp, RepeatedOutlierDetail,
        RepresentativeEvent, SourceConcentratedOutlierDetail, Target, ThreatRole, TimeWindow,
        raw_event,
    };

    /// The start of the analysis round's raw event time range.
    const ROUND_START: i64 = 1_773_600_000_000_000_000;
    /// The end of the analysis round's raw event time range.
    const ROUND_END: i64 = 1_773_603_599_999_999_999;
    /// The time of the `RepeatedOutlier` raw event.
    const OUTLIER_TIME: i64 = 1_773_600_120_000_000_000;
    /// The seconds in a day.
    const DAY_SECONDS: u64 = 86_400;
    /// The `ClusterNovelty` cluster's age in days.
    const AGE_DAYS: u32 = 1;
    /// τ of the `ClusterNovelty` score in days.
    const TAU_DAYS: u32 = 7;

    let at = |nanos: i64| {
        jiff::Timestamp::from_nanosecond(i128::from(nanos))
            .expect("the test timestamps are in range")
    };
    let round = TimeWindow {
        start: at(ROUND_START),
        end: at(ROUND_END),
    };
    let source = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 70));
    let representative = |sensor: &str, time: i64| RepresentativeEvent {
        sensor: sensor.to_string(),
        time,
    };
    let sources = |count: u8| {
        (1..=count)
            .map(|i| RelatedIp {
                ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 70 + i)),
                role: EndpointRole::Source,
            })
            .collect::<Vec<_>>()
    };
    let cluster = |cluster_id: u32, related_ips: Vec<RelatedIp>| Target::Subject {
        primary: PrimarySubject::Cluster {
            clustering_model: 12,
            cluster_id,
        },
        related_ips,
        window: round.clone(),
    };
    let subject_event = |sensor: &str, target: Target, score: f64, detail: Detail| DetectionEvent {
        time: at(ROUND_START),
        sensor: Some(sensor.to_string()),
        detection_model: detail.detection_model(),
        raw_event_kind: RawEventKind::Http,
        category: None,
        target,
        score,
        detail,
        origin: None,
        site: None,
    };

    let rounds = 4;
    let novelty_score = (-f64::from(AGE_DAYS) / f64::from(TAU_DAYS)).exp();
    vec![
        DetectionEvent {
            time: at(OUTLIER_TIME),
            sensor: Some("sensor-1".to_string()),
            detection_model: crate::types::DetectionModel::RepeatedOutlier,
            raw_event_kind: RawEventKind::Conn,
            category: None,
            target: Target::RawEvent {
                time: at(OUTLIER_TIME),
                body: RawEventBody::Conn(raw_event::Conn {
                    orig_addr: source,
                    orig_port: 51_234,
                    resp_addr: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 80)),
                    resp_port: 8443,
                    proto: 6,
                    conn_state: "S0".to_string(),
                    start_time: OUTLIER_TIME,
                    duration: 0,
                    service: "-".to_string(),
                    orig_bytes: 0,
                    resp_bytes: 0,
                    orig_pkts: 1,
                    resp_pkts: 0,
                    orig_l2_bytes: 60,
                    resp_l2_bytes: 0,
                    continued: false,
                    orig_missed_bytes: 0,
                    resp_missed_bytes: 0,
                    origin: raw_event::CaptureOrigin::default(),
                }),
            },
            score: f64::from(rounds),
            detail: Detail::RepeatedOutlier(RepeatedOutlierDetail {
                pattern: "S0 tcp 8443 -".to_string(),
                first_seen: 1_773_340_800_000_000_000,
                rounds,
                cumulative: 11,
                this_round: 2,
                sources: 3,
                top_sources: vec![
                    "192.0.2.70".to_string(),
                    "192.0.2.71".to_string(),
                    "192.0.2.72".to_string(),
                ],
                truncated_in_pattern: 1,
                rule_likeness: None,
            }),
            origin: None,
            site: None,
        },
        subject_event(
            "sensor-2",
            Target::Subject {
                primary: PrimarySubject::Host {
                    ip: source,
                    role: ThreatRole::Actor,
                },
                related_ips: Vec::new(),
                window: round.clone(),
            },
            // −log10 P(X ≥ 9) for X ~ Binomial(40, 0.015625).
            8.009,
            Detail::SourceConcentratedOutlier(SourceConcentratedOutlierDetail {
                outliers: 9,
                events: 40,
                base_rate: 0.015_625,
                distinct_shapes: 2,
                top_shapes: vec!["GET /a -".to_string(), "POST /b -".to_string()],
                top_destinations: vec!["198.51.100.80".to_string()],
                representatives: vec![
                    representative("sensor-2", ROUND_START + 1_000),
                    representative("sensor-2", ROUND_START + 2_000),
                    representative("sensor-3", ROUND_START + 3_000),
                ],
            }),
        ),
        subject_event(
            "sensor-1",
            cluster(41, sources(2)),
            novelty_score,
            Detail::ClusterNovelty(ClusterNoveltyDetail {
                created_at: ROUND_START - 86_400_000_000_000,
                age_seconds: u64::from(AGE_DAYS) * DAY_SECONDS,
                first_seen: Some(ROUND_START - 259_200_000_000_000),
                outlier_rounds: Some(3),
                cumulative: 27,
                this_round: 6,
                sources: 2,
                top_sources: vec!["192.0.2.71".to_string(), "192.0.2.72".to_string()],
                truncated_related_ips: 0,
                shape: ClusterShape::Prefix {
                    signature: "GET /api/v1 -".to_string(),
                },
                representatives: vec![
                    // A carried-over raw event, earlier than the window.
                    representative("sensor-1", ROUND_START - 259_200_000_000_000),
                    representative("sensor-2", ROUND_START + 5_000),
                ],
                rule_likeness: None,
            }),
        ),
        subject_event(
            "sensor-3",
            cluster(7, sources(3)),
            41.25,
            Detail::ClusterInflowSurge(ClusterInflowSurgeDetail {
                inflow: 180,
                carried_inflow: 30,
                expected: 12.5,
                ratio: 14.4,
                top_sources: vec![
                    ("192.0.2.71".to_string(), 90),
                    ("192.0.2.72".to_string(), 60),
                    ("192.0.2.73".to_string(), 30),
                ],
                truncated_related_ips: 0,
                shape: ClusterShape::Profile {
                    columns: vec![
                        ("method".to_string(), "GET".to_string()),
                        ("resp_body_len".to_string(), "512".to_string()),
                    ],
                },
                representatives: vec![
                    // From the carried inflow, earlier than the window.
                    representative("sensor-3", ROUND_START - 3_600_000_000_000),
                    representative("sensor-1", ROUND_START + 7_000),
                ],
                rule_likeness: None,
            }),
        ),
    ]
}

/// Returns one detection event per host detection model, each built per its
/// model's producer contract.
#[allow(clippy::too_many_lines)] // One synthetic event per host detection model.
fn host_detection_events() -> Vec<crate::types::DetectionEvent> {
    use std::net::Ipv4Addr;

    use uuid::Uuid;

    use crate::types::{
        DefenderAlertDetail, Detail, DetectionEvent, EndpointRole, EndpointTelemetryGapDetail,
        EventCategory, HostLogonBruteForceDetail, HostStateChange, HostStateChangeDetail,
        KerberoastingDetail, PasswordSprayDetail, PasswordSpraySuccess, PrimarySubject,
        RawEventBody, RawEventKind, RelatedIp, Target, ThreatRole, TimeWindow,
        raw_event::{
            CollectionMode, EndpointHeader, EventData, HostStateValue, NetStateSource, OsFamily,
            WindowsEventLog,
        },
    };

    const ENDPOINT_ID: Uuid = Uuid::from_u128(0x5e2a_91c4_7b3d_4f60_8a1e_c2d3_b4f5_a607);
    const DC_ENDPOINT_ID: Uuid = Uuid::from_u128(0x0b1c_2d3e_4f50_4172_8394_a5b6_c7d8_e9f0);
    const BASE: i128 = 1_773_590_000_000_000_000;

    let at = |offset: i128| {
        jiff::Timestamp::from_nanosecond(BASE + offset).expect("the test timestamps are in range")
    };
    let window = TimeWindow {
        start: at(-600_000_000_000),
        end: at(0),
    };
    let endpoint_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50));
    let remote = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));
    let header = EndpointHeader {
        endpoint_id: ENDPOINT_ID,
        stream: Uuid::from_u128(1),
        seq: 42,
        event_time: 1_773_589_999_000_000_000,
        collected_at: 1_773_589_999_500_000_000,
        clock_offset: None,
        hostname: "ws-50".to_string(),
        ips: vec![endpoint_ip],
        default_route_ip: Some(endpoint_ip),
        net_state_source: NetStateSource::Observed,
        os_family: OsFamily::Windows,
        os_version: "10.0.26100".to_string(),
        collection_mode: CollectionMode::Extended,
        process_key: None,
        schema: 1,
    };
    let endpoint_target = |related_ips: Vec<RelatedIp>| Target::Subject {
        primary: PrimarySubject::Endpoint {
            endpoint_id: ENDPOINT_ID,
            ips: header.ips.clone(),
            default_route_ip: header.default_route_ip,
            net_state_source: header.net_state_source.clone(),
            role: ThreatRole::Target,
        },
        related_ips,
        window: window.clone(),
    };
    let host_actor = |ip: IpAddr| Target::Subject {
        primary: PrimarySubject::Host {
            ip,
            role: ThreatRole::Actor,
        },
        related_ips: Vec::new(),
        window: window.clone(),
    };
    let event = |sensor: Uuid,
                 raw_event_kind: RawEventKind,
                 category: EventCategory,
                 target: Target,
                 detail: Detail| DetectionEvent {
        time: at(0),
        sensor: Some(sensor.to_string()),
        detection_model: detail.detection_model(),
        raw_event_kind,
        category: Some(category),
        target,
        score: 0.9,
        detail,
        origin: None,
        site: None,
    };

    vec![
        event(
            ENDPOINT_ID,
            RawEventKind::WindowsEventLog,
            EventCategory::CredentialAccess,
            endpoint_target(vec![RelatedIp {
                ip: remote,
                role: EndpointRole::Source,
            }]),
            Detail::HostLogonBruteForce(HostLogonBruteForceDetail {
                os_family: OsFamily::Windows,
                account: "administrator".to_string(),
                failures: 57,
                logon_types: vec![3, 10],
                statuses: vec![("0xC000006D".to_string(), "0xC000006A".to_string())],
                succeeded_at: Some(1_773_589_990_000_000_000),
                truncated: 0,
            }),
        ),
        event(
            ENDPOINT_ID,
            RawEventKind::Journald,
            EventCategory::CredentialAccess,
            host_actor(remote),
            Detail::PasswordSpray(PasswordSprayDetail {
                accounts: 25,
                account_sample: vec!["alice".to_string(), "bob".to_string()],
                failures: 75,
                endpoints: vec![ENDPOINT_ID, DC_ENDPOINT_ID],
                endpoints_total: 2,
                succeeded: vec![PasswordSpraySuccess {
                    endpoint_id: ENDPOINT_ID,
                    account: "bob".to_string(),
                    time: 1_773_589_995_000_000_000,
                }],
                truncated: 3,
            }),
        ),
        event(
            ENDPOINT_ID,
            RawEventKind::WindowsEventLog,
            EventCategory::Execution,
            Target::RawEvent {
                time: at(0),
                body: RawEventBody::WindowsEventLog(WindowsEventLog {
                    channel: Some("Microsoft-Windows-Windows Defender/Operational".to_string()),
                    provider: Some("Microsoft-Windows-Windows Defender".to_string()),
                    event_id: Some(1116),
                    version: Some(0),
                    level: Some(3),
                    task: Some(0),
                    opcode: Some(0),
                    keywords: Some(0x8000_0000_0000_0000),
                    record_id: Some(9),
                    computer: Some("ws-50".to_string()),
                    user_sid: Some("S-1-5-18".to_string()),
                    event_data: Some(vec![EventData {
                        name: Some("Threat Name".to_string()),
                        value: "Trojan:Win32/Synthetic!ml".to_string(),
                    }]),
                    user_data_xml: None,
                    endpoint: header.clone(),
                }),
            },
            Detail::DefenderAlert(DefenderAlertDetail {
                event_id: 1116,
                threat_name: Some("Trojan:Win32/Synthetic!ml".to_string()),
                threat_id: Some("2147735503".to_string()),
                severity: Some("Severe".to_string()),
                category: Some("Trojan".to_string()),
                detection_id: None,
                detection_user: Some("CORP\\alice".to_string()),
                process_name: None,
                action: Some("Quarantine".to_string()),
                error_code: None,
                origin: Some("Local machine".to_string()),
                engine_version: Some("1.1.24030.4".to_string()),
                signature_version: Some("1.409.1.0".to_string()),
                paths: vec!["file:_C:\\Users\\alice\\Downloads\\a.exe".to_string()],
            }),
        ),
        event(
            DC_ENDPOINT_ID,
            RawEventKind::WindowsEventLog,
            EventCategory::CredentialAccess,
            host_actor(endpoint_ip),
            Detail::Kerberoasting(KerberoastingDetail {
                dc_endpoint_ids: vec![DC_ENDPOINT_ID],
                account: "alice".to_string(),
                services: 3,
                services_requested: vec![
                    crate::types::RequestedService {
                        name: "MSSQLSvc/db-1:1433".into(),
                        first_time: 1_773_589_700_000_000_000,
                        encryption_type: Some("0x17".into()),
                        reported_before: false,
                    },
                    crate::types::RequestedService {
                        name: "MSSQLSvc/db-2:1433".into(),
                        first_time: 1_773_589_710_000_000_000,
                        encryption_type: None,
                        reported_before: false,
                    },
                    crate::types::RequestedService {
                        name: "MSSQLSvc/db-3:1433".into(),
                        first_time: 1_773_589_705_000_000_000,
                        encryption_type: Some("0x17".into()),
                        reported_before: true,
                    },
                ],
                burst: crate::types::ServiceBurst {
                    start: 1_773_589_700_000_000_000,
                    services: 3,
                    new_services: 2,
                },
                history_since: 0,
                encryption_types: vec!["0x17".to_string()],
                truncated: 0,
            }),
        ),
        event(
            ENDPOINT_ID,
            RawEventKind::HostState,
            EventCategory::CommandAndControl,
            endpoint_target(Vec::new()),
            Detail::HostStateChange(HostStateChangeDetail {
                table: "listening_port".to_string(),
                change: HostStateChange::Added,
                key: vec![
                    ("port".to_string(), HostStateValue::Int(4444)),
                    (
                        "protocol".to_string(),
                        HostStateValue::Text("tcp".to_string()),
                    ),
                ],
                before: None,
                after: vec![
                    ("port".to_string(), HostStateValue::Int(4444)),
                    (
                        "protocol".to_string(),
                        HostStateValue::Text("tcp".to_string()),
                    ),
                    ("public".to_string(), HostStateValue::Bool(true)),
                    (
                        "process".to_string(),
                        HostStateValue::Fields(vec![(
                            "names".to_string(),
                            HostStateValue::List(vec![HostStateValue::Text("nc.exe".to_string())]),
                        )]),
                    ),
                ],
                baseline_snapshot: 3,
                baseline_time: 1_773_500_000_000_000_000,
                snapshot: 4,
                truncated: 0,
            }),
        ),
        event(
            ENDPOINT_ID,
            RawEventKind::Conn,
            EventCategory::DefenseEvasion,
            endpoint_target(Vec::new()),
            Detail::EndpointTelemetryGap(EndpointTelemetryGapDetail {
                last_received: 1_773_589_000_000_000_000,
                quiet_since: 1_773_589_060_000_000_000,
                last_header_time: 1_773_588_999_000_000_000,
                matched_ip: endpoint_ip,
                network_sensor: "piglet-1".to_string(),
                first_conn_after_gap: 1_773_589_100_000_000_000,
                conn_count: 12,
                truncated: 0,
            }),
        ),
    ]
}

/// Returns synthetic signature rule pushes, as the Central Manager sends them
/// with agent request 27 and answers server request 56 with.
///
/// The first has two rule sets, one with an empty bundle, and disabled rules
/// of two sources; the second has none of either.
#[must_use]
pub fn signature_rules() -> Vec<crate::types::SignatureRules> {
    use crate::types::{SignatureRuleSet, SignatureRules, SignatureSource};

    vec![
        SignatureRules {
            revision: (1 << 53) + 5,
            sets: vec![
                SignatureRuleSet {
                    source: SignatureSource::EtOpen,
                    source_version: "10813".to_string(),
                    converter_version: "1.2.0".to_string(),
                    rules: vec![0x00, 0x01, 0x7f, 0x80, 0xff],
                },
                SignatureRuleSet {
                    source: SignatureSource::SigmaHqEmerging,
                    source_version: "r2026-11-01".to_string(),
                    converter_version: "0.9.1".to_string(),
                    rules: Vec::new(),
                },
            ],
            disabled_rules: vec![
                (SignatureSource::EtOpen, "2013028".to_string()),
                (
                    SignatureSource::SigmaHq,
                    "5f1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d".to_string(),
                ),
            ],
        },
        SignatureRules {
            revision: 0,
            sets: Vec::new(),
            disabled_rules: Vec::new(),
        },
    ]
}

/// Returns complete indicator deliveries, including empty bundles and an empty set.
#[must_use]
pub fn indicator_lists() -> Vec<crate::types::IndicatorLists> {
    use crate::types::{DetectionModel, IndicatorListSet, IndicatorLists};
    vec![
        IndicatorLists {
            revision: u64::MAX,
            lists: vec![
                IndicatorListSet {
                    list_id: "feed".into(),
                    list_name: "Threat feed".into(),
                    model: DetectionModel::ThreatFeedMatch,
                    version_id: 9,
                    version_time: -1,
                    score: 0.75,
                    indicators_sha256: std::array::from_fn(|i| {
                        u8::try_from(i).expect("32 bytes fit u8")
                    }),
                    indicators: vec![0, 128, 255, 1],
                },
                IndicatorListSet {
                    list_id: "agent".into(),
                    list_name: "Agent indicators".into(),
                    model: DetectionModel::AgenticAttackIndicator,
                    version_id: u64::MAX,
                    version_time: i64::MAX,
                    score: 0.25,
                    indicators_sha256: [255; 32],
                    indicators: Vec::new(),
                },
            ],
        },
        IndicatorLists {
            revision: 0,
            lists: Vec::new(),
        },
    ]
}

/// Returns engine endpoint lists, as the Central Manager answers server
/// request `GetEngineEndpoints` with them: one whose endpoints carry no, one
/// and several policy Sysmon configuration digests, and an empty one, the
/// answer for a node with no applied profile.
#[must_use]
pub fn engine_endpoints() -> Vec<crate::types::EngineEndpoints> {
    use crate::types::{EngineEndpoint, EngineEndpoints};
    vec![
        EngineEndpoints {
            endpoints: vec![
                EngineEndpoint {
                    id: uuid::Uuid::from_u128(0x6f1d_7a52_93c4_4b8e_a0f5_2c7e_9b41_d308),
                    sysmon_config_sha256: Vec::new(),
                },
                EngineEndpoint {
                    id: uuid::Uuid::nil(),
                    sysmon_config_sha256: vec![[0x5a; 32]],
                },
                EngineEndpoint {
                    id: uuid::Uuid::max(),
                    sysmon_config_sha256: vec![
                        std::array::from_fn(|i| u8::try_from(i).expect("index is below 32")),
                        [0x00; 32],
                        [0xff; 32],
                    ],
                },
            ],
        },
        EngineEndpoints {
            endpoints: Vec::new(),
        },
    ]
}

/// Returns complete quiet endpoint lists, as the Central Manager pushes them
/// with agent request `QuietEndpoints` or answers server request
/// `GetQuietEndpoints` with them, including an empty list.
#[must_use]
pub fn quiet_endpoints() -> Vec<crate::types::QuietEndpoints> {
    use crate::types::{QuietEndpoint, QuietEndpoints};
    vec![
        QuietEndpoints {
            endpoints: vec![
                QuietEndpoint {
                    endpoint_id: uuid::Uuid::from_u128(0x6f1d_7a52_93c4_4b8e_a0f5_2c7e_9b41_d308),
                    last_received_at: 1_773_586_804_120_000_000,
                    alive_until: 1_773_586_864_120_000_000,
                },
                QuietEndpoint {
                    endpoint_id: uuid::Uuid::max(),
                    last_received_at: i64::MIN,
                    alive_until: i64::MAX,
                },
            ],
        },
        QuietEndpoints {
            endpoints: Vec::new(),
        },
    ]
}

/// Returns site maps, as the Central Manager pushes them with agent request
/// `SiteMap` or answers server request `GetSiteMap` with them: one with a
/// default site, assigned channels, a scheduled row, policies and closed
/// periods, one of a sensor the customer has lost among them, and the empty
/// one of an engine that belongs to no customer.
#[must_use]
pub fn site_maps() -> Vec<crate::types::SiteMap> {
    use crate::types::{
        ChannelSite, PolicySiteRow, PolicySites, SensorClosedPeriod, SensorSiteRow, SensorSites,
        SiteMap,
    };

    const CHANGE: i64 = 1_773_586_800_000_000_000;

    let channel = |channel_vlan, site: &str| ChannelSite {
        input_port: "0000:3b:00.0".to_string(),
        channel_vlan,
        site: site.to_string(),
    };
    vec![
        SiteMap {
            default_site: Some("seoul".to_string()),
            sensors: vec![
                SensorSites {
                    sensor: "sensor-a".to_string(),
                    rows: vec![
                        SensorSiteRow {
                            from: i64::MIN,
                            site: "seoul".to_string(),
                            channels: Vec::new(),
                        },
                        SensorSiteRow {
                            from: CHANGE,
                            site: "seoul".to_string(),
                            channels: vec![channel(None, "busan"), channel(Some(300), "daegu")],
                        },
                        SensorSiteRow {
                            from: i64::MAX,
                            site: "busan".to_string(),
                            channels: Vec::new(),
                        },
                    ],
                },
                SensorSites {
                    sensor: "sensor-b".to_string(),
                    rows: vec![SensorSiteRow {
                        from: i64::MIN,
                        site: "busan".to_string(),
                        channels: Vec::new(),
                    }],
                },
            ],
            policies: vec![PolicySites {
                id: u32::MAX,
                rows: vec![
                    PolicySiteRow {
                        from: i64::MIN,
                        site: "seoul".to_string(),
                    },
                    PolicySiteRow {
                        from: CHANGE,
                        site: "busan".to_string(),
                    },
                ],
            }],
            closed_periods: vec![
                SensorClosedPeriod {
                    sensor: "sensor-b".to_string(),
                    start: i64::MIN,
                    end: CHANGE,
                },
                SensorClosedPeriod {
                    sensor: "sensor-lost".to_string(),
                    start: CHANGE,
                    end: i64::MAX,
                },
            ],
        },
        SiteMap::default(),
    ]
}

/// Returns detection scenario lists, as the Central Manager pushes them with
/// agent request `DetectionScenarios` or answers server request
/// `GetDetectionScenarios` with them: one with a threat and a policy scenario,
/// each in both states, one without a default site, and the empty one of a
/// customer without a stored list.
#[must_use]
pub fn detection_scenarios() -> Vec<crate::types::DetectionScenarios> {
    use crate::types::{DetectionScenario, DetectionScenarios, EventCategory, ScenarioState};

    let scenario = |id, category, state| DetectionScenario {
        id: uuid::Uuid::from_u128(id),
        revision: (1 << 53) + 1,
        name: format!("시나리오 {id}"),
        category,
        state,
        rule: "record: conn\ngroup_by: source\n".to_string(),
    };
    let threat = Some(EventCategory::Exfiltration);
    vec![
        DetectionScenarios {
            revision: (1 << 53) + 7,
            default_site: Some("seoul".to_string()),
            scenarios: vec![
                scenario(1, threat, ScenarioState::Trial),
                scenario(2, threat, ScenarioState::On),
                scenario(3, None, ScenarioState::Trial),
                scenario(4, None, ScenarioState::On),
            ],
        },
        // A lower revision than the one before, as for another customer.
        DetectionScenarios {
            revision: 2,
            default_site: None,
            scenarios: vec![DetectionScenario {
                // Not compilable, and still carried as is.
                rule: "\t: [".to_string(),
                ..scenario(5, None, ScenarioState::On)
            }],
        },
        DetectionScenarios::default(),
    ]
}

/// Returns detection scenario status reports, as a Semi-supervised Engine sends
/// them with server request `ReportScenarioStatus`: one with a running scenario,
/// one in trial with days and samples of each grouping, and one scenario per
/// kind of error; and one of an empty list.
#[must_use]
pub fn scenario_status_reports() -> Vec<crate::types::ScenarioStatusReport> {
    use std::net::Ipv4Addr;

    use crate::types::{
        ScenarioDayCount, ScenarioError, ScenarioSample, ScenarioState, ScenarioStatus,
        ScenarioStatusReport,
    };

    let status = |id, state, error| ScenarioStatus {
        id: uuid::Uuid::from_u128(id),
        revision: 3,
        state,
        error,
        days: Vec::new(),
        samples: Vec::new(),
    };
    let day = |day, matched| ScenarioDayCount {
        day,
        matched,
        detections: 4,
        truncated: 3,
        evicted_keys: 2,
        dropped_records: 1,
    };
    let source = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let destination = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2));
    let sample = |source, destination, observed| ScenarioSample {
        source,
        destination,
        time: jiff::Timestamp::from_nanosecond(1_773_586_804_120_000_001)
            .expect("the test timestamp is in range"),
        observed,
        observed_capped: observed == u64::MAX,
    };
    vec![
        ScenarioStatusReport {
            list_revision: (1 << 53) + 7,
            scenarios: vec![
                ScenarioStatus {
                    days: vec![day(jiff::civil::date(2026, 3, 15), 0)],
                    ..status(1, ScenarioState::On, None)
                },
                ScenarioStatus {
                    days: vec![
                        day(jiff::civil::date(2026, 3, 14), u64::MAX),
                        day(jiff::civil::date(2026, 3, 15), 300),
                    ],
                    samples: vec![
                        sample(Some(source), Some(destination), u64::MAX),
                        sample(Some(source), None, 300),
                        sample(None, Some(destination), 20),
                    ],
                    ..status(2, ScenarioState::Trial, None)
                },
                status(
                    3,
                    ScenarioState::On,
                    Some(ScenarioError::UnknownField("conn.no_such_field".into())),
                ),
                status(
                    4,
                    ScenarioState::Trial,
                    Some(ScenarioError::Compile("line 1: expected a mapping".into())),
                ),
            ],
        },
        ScenarioStatusReport {
            list_revision: 0,
            scenarios: Vec::new(),
        },
    ]
}

/// Returns a device occupancy request, as an engine sends it with server
/// request `GetDeviceOccupancies`: 1,000 IPs, the most one request asks for,
/// and the longest history before a window of one day.
#[must_use]
pub fn device_occupancy_request() -> crate::types::DeviceOccupancyRequest {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use crate::types::{
        DeviceOccupancyRequest, MAX_OCCUPANCY_HISTORY_NANOS, MAX_OCCUPANCY_IPS, OccupancyWindow,
    };

    let mut ips: Vec<_> = (0..=u8::MAX)
        .flat_map(|third| (0..=u8::MAX).map(move |last| Ipv4Addr::new(10, 0, third, last)))
        .map(IpAddr::V4)
        .take(MAX_OCCUPANCY_IPS - 1)
        .collect();
    ips.push(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)));
    DeviceOccupancyRequest {
        policy: 12,
        ips,
        window: OccupancyWindow {
            start: OCCUPANCY_WINDOW_START,
            end: OCCUPANCY_WINDOW_START + DAY,
        },
        history_from: OCCUPANCY_WINDOW_START - MAX_OCCUPANCY_HISTORY_NANOS,
    }
}

/// Returns device occupancy answers, as the Central Manager answers server
/// request `GetDeviceOccupancies` with them: one with three devices that
/// together have every optional field present and absent, and the last one with
/// its occupancies cut to the most an entry carries; one for a customer with
/// DAI off; and one with DAI on, unsettled evidence and no device.
#[must_use]
pub fn device_occupancy_answers() -> Vec<crate::types::DeviceOccupancyAnswer> {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use uuid::Uuid;

    use crate::types::{
        DeviceOccupancies, DeviceOccupancyAnswer, MAX_DEVICE_OCCUPANCIES, Occupancy,
    };

    const HOUR: i64 = DAY / 24;

    let v4 = |last| IpAddr::V4(Ipv4Addr::new(10, 0, 0, last));
    let v6 = |last| IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, last));
    let occupancy = |ip, start, end| Occupancy {
        ip,
        start,
        end,
        bound: false,
        mixed: Vec::new(),
        shared_adapter: false,
    };
    vec![
        DeviceOccupancyAnswer {
            enabled: true,
            settled: true,
            devices: vec![
                DeviceOccupancies {
                    device: Uuid::from_u128(1),
                    ipv6_since: Some(OCCUPANCY_WINDOW_START - DAY),
                    fixed_ipv6: vec![v6(1), v6(2)],
                    occupancies: vec![
                        // Split at the window start, where `bound` changes.
                        Occupancy {
                            mixed: vec![OCCUPANCY_WINDOW_START - DAY],
                            ..occupancy(
                                v4(1),
                                OCCUPANCY_WINDOW_START - DAY + HOUR,
                                OCCUPANCY_WINDOW_START,
                            )
                        },
                        Occupancy {
                            bound: true,
                            ..occupancy(
                                v4(1),
                                OCCUPANCY_WINDOW_START,
                                OCCUPANCY_WINDOW_START + 9 * HOUR,
                            )
                        },
                        Occupancy {
                            bound: true,
                            shared_adapter: true,
                            ..occupancy(
                                v6(1),
                                OCCUPANCY_WINDOW_START + 9 * HOUR,
                                OCCUPANCY_WINDOW_START + DAY,
                            )
                        },
                    ],
                    truncated: false,
                },
                DeviceOccupancies {
                    device: Uuid::from_u128(2),
                    ipv6_since: None,
                    fixed_ipv6: Vec::new(),
                    occupancies: vec![occupancy(
                        v4(2),
                        OCCUPANCY_WINDOW_START,
                        OCCUPANCY_WINDOW_START + HOUR,
                    )],
                    truncated: false,
                },
                DeviceOccupancies {
                    device: Uuid::max(),
                    ipv6_since: None,
                    fixed_ipv6: Vec::new(),
                    occupancies: (1_i64..)
                        .map(|back| {
                            let start = OCCUPANCY_WINDOW_START + DAY - back * HOUR;
                            occupancy(v4(3), start, start + HOUR / 2)
                        })
                        .take(MAX_DEVICE_OCCUPANCIES)
                        .collect(),
                    truncated: true,
                },
            ],
        },
        DeviceOccupancyAnswer {
            enabled: false,
            settled: false,
            devices: Vec::new(),
        },
        DeviceOccupancyAnswer {
            enabled: true,
            settled: false,
            devices: Vec::new(),
        },
    ]
}

/// Returns synthetic signature status reports, as a Semi-supervised Engine
/// sends them with server request 57.
///
/// The first has every list non-empty, a set that failed to load with no
/// earlier snapshot, and truncated counts from every [`TruncationOrigin`]
/// variant, IPv4 and IPv6 addresses among them, both queue-drop origins, and
/// script-content counts with 16 endpoints; the second has every list empty
/// and no script-content status. The first also has YARA scan status with 16
/// affected endpoints; the second has no YARA scan status.
///
/// [`TruncationOrigin`]: crate::types::TruncationOrigin
#[allow(clippy::too_many_lines)] // One literal report with every list populated.
#[must_use]
pub fn signature_status_reports() -> Vec<crate::types::SignatureStatusReport> {
    use std::net::Ipv4Addr;

    use crate::types::{
        DetectionModel, IndicatorKind, LoadedIndicatorList, LoadedSignatureSet, RawEventKind,
        SignatureSource, SignatureStatusReport, TruncatedCount, TruncationKey, TruncationOrigin,
    };

    vec![
        SignatureStatusReport {
            loaded: vec![
                LoadedSignatureSet {
                    source: SignatureSource::EtOpen,
                    source_version: "10813".to_string(),
                    converter_version: "1.2.0".to_string(),
                    rules: 48_213,
                    failed_compile: 17,
                    load_error: None,
                },
                LoadedSignatureSet {
                    source: SignatureSource::SigmaHq,
                    source_version: String::new(),
                    converter_version: String::new(),
                    rules: 0,
                    failed_compile: 0,
                    load_error: Some("cannot read the bundle of r2026-11-01".to_string()),
                },
            ],
            truncated: vec![
                TruncatedCount {
                    detection_model: DetectionModel::EtSignature,
                    key: TruncationKey::Rule {
                        source: SignatureSource::EtOpen,
                        rule_id: "2027758".to_string(),
                    },
                    origin: TruncationOrigin::Addr(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))),
                    window_start: 1_773_586_800_000_000_000,
                    count: 40,
                },
                TruncatedCount {
                    detection_model: DetectionModel::SigmaSignature,
                    key: TruncationKey::Rule {
                        source: SignatureSource::SigmaHqEmerging,
                        rule_id: "5f1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d".to_string(),
                    },
                    origin: TruncationOrigin::Addr(IpAddr::V6(Ipv6Addr::new(
                        0x2001, 0xdb8, 0, 0, 0, 0, 0, 7,
                    ))),
                    window_start: -1,
                    count: u64::MAX,
                },
                TruncatedCount {
                    detection_model: DetectionModel::ThreatFeedMatch,
                    key: TruncationKey::Indicator {
                        list_id: "feed".into(),
                        indicator_kind: IndicatorKind::Domain,
                        indicator: "evil.example".into(),
                    },
                    origin: TruncationOrigin::Endpoint(uuid::Uuid::from_u128(
                        0x6f1d_7a52_93c4_4b8e_a0f5_2c7e_9b41_d308,
                    )),
                    window_start: -1,
                    count: 3,
                },
                TruncatedCount {
                    detection_model: DetectionModel::AgenticAttackIndicator,
                    key: TruncationKey::Indicator {
                        list_id: "feed".into(),
                        indicator_kind: IndicatorKind::UserAgent,
                        indicator: "evil.example".into(),
                    },
                    origin: TruncationOrigin::Sensor("sensor-1".into()),
                    window_start: -1,
                    count: 7,
                },
                TruncatedCount {
                    detection_model: DetectionModel::SigmaSignature,
                    key: TruncationKey::Rule {
                        source: SignatureSource::SigmaHq,
                        rule_id: "0b9c4e7a-1f2d-4c3b-9a8e-7d6c5b4a3f2e".to_string(),
                    },
                    origin: TruncationOrigin::Endpoint(uuid::Uuid::nil()),
                    window_start: i64::MIN,
                    count: 0,
                },
            ],
            truncated_overflow: 1_234,
            indicator_lists: vec![
                LoadedIndicatorList {
                    list_id: "feed".into(),
                    version_id: 9,
                    indicators: 23,
                    load_error: None,
                },
                LoadedIndicatorList {
                    list_id: "agent".into(),
                    version_id: 0,
                    indicators: 0,
                    load_error: Some("invalid bundle".into()),
                },
            ],
            os_gated_skipped: vec![
                (RawEventKind::ProcessCreate, 9),
                (RawEventKind::Journald, 2),
            ],
            home_net_fallback: true,
            applied_revision: Some(123),
            first_seen_binary: Some(crate::types::FirstSeenBinaryStatus {
                records_without_sha256: 7,
                hashes_evicted: 9,
            }),
            kerberoasting: Some(crate::types::KerberoastingStatus {
                reported_services_evicted: 1,
            }),
            listed_address_logon: Some(crate::types::ListedAddressLogonStatus {
                reported_sources_evicted: 2,
                dropped_queue_full: 3,
                dropped_expired: 4,
            }),
            roasted_account_logon: Some(crate::types::RoastedAccountLogonStatus {
                addresses_evicted: 5,
                account_marks_evicted: 6,
                address_details_evicted: 7,
                settled_addresses_evicted: 8,
                watched_accounts_evicted: 9,
                ticket_requesters_evicted: 10,
                logons_without_host_name: 11,
                dropped_queue_full: 12,
                dropped_expired: 13,
            }),
            dropped_records: vec![
                crate::types::DroppedRecords {
                    origin: crate::types::DroppedRecordOrigin::Host,
                    queue: "sigma".into(),
                    count: u64::MAX,
                    last_dropped_at: i64::MIN,
                },
                crate::types::DroppedRecords {
                    origin: crate::types::DroppedRecordOrigin::Network,
                    queue: "http".into(),
                    count: 17,
                    last_dropped_at: 1_773_586_800_000_000_000,
                },
            ],
            script_content: Some(crate::types::ScriptContentStatus {
                rate_limited: u64::MAX,
                suppressed: 2,
                provider_dropped: 3,
                cut_text: 4,
                cut_binary: 5,
                endpoints: (1..=16_u64)
                    .rev()
                    .map(|count| (uuid::Uuid::from_u128(u128::from(count)), count))
                    .collect(),
            }),
            yara: Some(crate::types::YaraScanStatus {
                scanned: u64::MAX,
                dropped_queue_full: u64::MAX,
                dropped_timeout: u64::MAX,
                dropped_reload: u64::MAX,
                dropped_error: u64::MAX,
                detections_over_cap: u64::MAX,
                affected: (1..=16_u128)
                    .map(|id| (uuid::Uuid::from_u128(id), u64::MAX))
                    .collect(),
                affected_others: (u64::MAX, u64::MAX),
            }),
        },
        SignatureStatusReport {
            loaded: Vec::new(),
            truncated: Vec::new(),
            truncated_overflow: 0,
            indicator_lists: Vec::new(),
            os_gated_skipped: Vec::new(),
            home_net_fallback: false,
            applied_revision: None,
            first_seen_binary: None,
            kerberoasting: None,
            listed_address_logon: None,
            roasted_account_logon: None,
            dropped_records: Vec::new(),
            script_content: None,
            yara: None,
        },
    ]
}

/// Returns synthetic exclusion-count reports, as a Semi-supervised Engine
/// sends them with request 52.
///
/// The first holds several counts, listed out of entry order, with an entry
/// id above 2^53, two counts for one entry on different dates and a count of
/// `u64::MAX`; the second has no counts; the third has one.
#[must_use]
pub fn engine_exclusion_reports() -> Vec<crate::types::EngineExclusionReport> {
    use crate::types::{EngineExclusionReport, ExcludedCount};

    vec![
        EngineExclusionReport {
            counts: vec![
                ExcludedCount {
                    entry: (1 << 53) + 3,
                    day: jiff::civil::date(2026, 3, 14),
                    count: 17,
                },
                ExcludedCount {
                    entry: 7,
                    day: jiff::civil::date(2026, 3, 15),
                    count: u64::MAX,
                },
                ExcludedCount {
                    entry: 7,
                    day: jiff::civil::date(2026, 3, 14),
                    count: 2,
                },
            ],
        },
        EngineExclusionReport { counts: Vec::new() },
        EngineExclusionReport {
            counts: vec![ExcludedCount {
                entry: 0,
                day: jiff::civil::date(1970, 1, 1),
                count: 1,
            }],
        },
    ]
}

/// Returns synthetic exclusion-list or watchlist items, listed out of id order.
///
/// One id is above 2^53, and items with distinct ids have groups that
/// overlap or are equal.
#[must_use]
pub fn network_list_items() -> Vec<crate::types::NetworkListItem> {
    use std::net::Ipv4Addr;

    use crate::types::{HostNetworkGroup, NetworkListItem};

    let net = |s: &str| s.parse().expect("the test network is valid");
    let shared = HostNetworkGroup {
        hosts: vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))],
        networks: vec![net("198.51.100.0/24")],
        ip_ranges: vec![
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))..=IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20)),
        ],
    };
    vec![
        NetworkListItem {
            id: (1 << 53) + 3,
            name: "above 2^53".to_string(),
            group: shared.clone(),
        },
        NetworkListItem {
            id: 7,
            name: "equal group".to_string(),
            group: shared,
        },
        NetworkListItem {
            id: 2,
            name: "overlapping".to_string(),
            group: HostNetworkGroup {
                hosts: vec![IpAddr::V6(Ipv6Addr::LOCALHOST)],
                networks: vec![net("198.51.100.128/25"), net("2001:db8::/32")],
                ip_ranges: Vec::new(),
            },
        },
        NetworkListItem {
            id: u64::MAX,
            name: "empty".to_string(),
            group: HostNetworkGroup::default(),
        },
    ]
}

/// Returns the sensor list the DAI samples request with.
#[must_use]
pub fn dai_sensors() -> Vec<String> {
    vec!["sensor-a".to_string(), "sensor-b".to_string()]
}

/// Returns a DAI extractor configuration with two sensors.
#[must_use]
pub fn dai_extractor_config() -> crate::types::DaiExtractorConfig {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use crate::types::{
        DaiChannel, DaiExtractorConfig, DaiObservationKind, DaiSensorConfig, HostNetworkGroup,
    };

    DaiExtractorConfig {
        revision: 0x0123_4567_89ab_cdef,
        sensors: vec![
            DaiSensorConfig {
                sensor: "sensor-a".to_string(),
                config_epoch: 3,
                network_digest: u64::MAX,
                customer_id: 7,
                site: "seoul".to_string(),
                enabled: true,
                internal: HostNetworkGroup {
                    hosts: vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))],
                    networks: vec!["10.0.0.0/8".parse().unwrap()],
                    ip_ranges: vec![
                        IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1))
                            ..=IpAddr::V4(Ipv4Addr::new(192, 168, 0, 9)),
                    ],
                },
                registered: HostNetworkGroup {
                    hosts: vec![IpAddr::V6(Ipv6Addr::LOCALHOST)],
                    networks: vec!["10.0.0.0/8".parse().unwrap(), "fd00::/8".parse().unwrap()],
                    ip_ranges: Vec::new(),
                },
                kinds: vec![
                    DaiObservationKind::DhcpFingerprint,
                    DaiObservationKind::AccountString,
                    DaiObservationKind::MdnsAdvert,
                    DaiObservationKind::ArpPair,
                    DaiObservationKind::SynFingerprint,
                    DaiObservationKind::RadiusSession,
                    DaiObservationKind::NbnsLlmnrName,
                    DaiObservationKind::SsdpAdvert,
                    DaiObservationKind::Dhcpv6Lease,
                    DaiObservationKind::NeighborDiscovery,
                ],
                channels: vec![
                    DaiChannel {
                        input_port: "0000:3b:00.0".to_string(),
                        channel_vlan: None,
                    },
                    DaiChannel {
                        input_port: "0000:3b:00.0".to_string(),
                        channel_vlan: Some(300),
                    },
                ],
            },
            DaiSensorConfig {
                sensor: "sensor-b".to_string(),
                config_epoch: 0,
                network_digest: 0,
                customer_id: u32::MAX,
                site: String::new(),
                enabled: false,
                internal: HostNetworkGroup::default(),
                registered: HostNetworkGroup::default(),
                kinds: Vec::new(),
                channels: Vec::new(),
            },
        ],
    }
}

/// Returns DAI cursors with re-extraction marks and range days, both `Some`
/// and `None` for every optional field.
#[must_use]
pub fn dai_cursors() -> crate::types::DaiCursors {
    use crate::types::{
        DaiCursorEntry, DaiCursors, DaiObservationKind, DaiRangeDayState, DaiRangeEvidence,
        DaiReextractMark,
    };

    DaiCursors {
        restore_generation: 5,
        entries: vec![
            DaiCursorEntry {
                sensor: "sensor-a".to_string(),
                kind: DaiObservationKind::DhcpLease,
                cursor: 1_773_586_800_000_000_000,
                read_floor: 1_773_500_400_000_000_000,
                reextract: vec![DaiReextractMark {
                    kind: DaiObservationKind::DhcpLease,
                    slot_start: 1_773_586_500_000_000_000,
                    mark: 11,
                }],
            },
            DaiCursorEntry {
                sensor: "sensor-a".to_string(),
                kind: DaiObservationKind::IpActivity,
                cursor: i64::MIN,
                read_floor: i64::MAX,
                reextract: Vec::new(),
            },
        ],
        range_days: vec![
            DaiRangeDayState {
                sensor: "sensor-a".to_string(),
                date: 20_527,
                evidence: DaiRangeEvidence::Sensor,
                mark: Some(12),
                stored_version: Some(2),
            },
            DaiRangeDayState {
                sensor: "sensor-b".to_string(),
                date: -1,
                evidence: DaiRangeEvidence::Sensor,
                mark: None,
                stored_version: None,
            },
            DaiRangeDayState {
                sensor: "sensor-a".to_string(),
                date: 20_527,
                evidence: DaiRangeEvidence::RouterAdvertisement,
                mark: Some(15),
                stored_version: Some(1),
            },
        ],
    }
}

/// Returns one observation of every `DaiObservationBody` variant, with both
/// `Some` and `None` for every optional field, `channel` included, and every
/// value of the field-less enums they carry.
#[allow(clippy::too_many_lines)] // One literal observation per covered shape.
#[must_use]
pub fn dai_observations() -> Vec<crate::types::DaiObservation> {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use crate::types::{
        DaiAccountSource, DaiAcctStatus, DaiChannel, DaiDhcpClientMsg, DaiDhcpMsg, DaiDhcpv6Msg,
        DaiDnsNameSource, DaiLocalNameSource, DaiNeighborClaim, DaiObservation, DaiObservationBody,
        DaiSide, DaiSoftwareSource,
    };

    const T: i64 = 1_773_586_804_120_000_000;
    let v4 = |last: u8| IpAddr::V4(Ipv4Addr::new(10, 0, 0, last));
    let v6 = IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1));
    let lease = |msg| DaiObservationBody::DhcpLease {
        time: T,
        msg,
        ip: v4(20),
        chaddr: vec![0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
        xid: 0xdead_beef,
        server_ip: v4(1),
        server_id: None,
        giaddr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        client_id: None,
        hostname: None,
        lease_secs: None,
        subnet_mask: None,
        routers: Vec::new(),
    };
    let one = |body| DaiObservation {
        first_seen: T,
        last_seen: T,
        count: 1,
        body,
        channel: None,
    };
    let merged = |body| DaiObservation {
        first_seen: T,
        last_seen: T + 299_000_000_000,
        count: u32::MAX,
        body,
        channel: Some(DaiChannel {
            input_port: "0000:3b:00.0".to_string(),
            channel_vlan: Some(300),
        }),
    };

    let mut observations = vec![
        one(DaiObservationBody::DhcpLease {
            time: T,
            msg: DaiDhcpMsg::Ack,
            ip: v4(20),
            chaddr: vec![0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
            xid: 0xdead_beef,
            server_ip: v4(1),
            server_id: Some(v4(2)),
            giaddr: v4(254),
            client_id: Some(vec![0x01, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
            hostname: Some("laptop-17".to_string()),
            lease_secs: Some(86_400),
            subnet_mask: Some(IpAddr::V4(Ipv4Addr::new(255, 255, 255, 0))),
            routers: vec![v4(1), v6],
        }),
        one(lease(DaiDhcpMsg::InformAck)),
        one(lease(DaiDhcpMsg::Release)),
        one(lease(DaiDhcpMsg::Decline)),
        merged(DaiObservationBody::DhcpServer {
            server_ip: v4(1),
            server_id: Some(v4(2)),
        }),
        merged(DaiObservationBody::DhcpServer {
            server_ip: v6,
            server_id: None,
        }),
        merged(DaiObservationBody::Kerberos {
            client_ip: v4(20),
            realm: "EXAMPLE.TEST".to_string(),
            cname: vec!["alice".to_string()],
            sname: vec!["krbtgt".to_string(), "EXAMPLE.TEST".to_string()],
            msg_type: 11,
            accepted: true,
            preauth: 2,
            error_code: None,
            server_ip: v4(1),
        }),
        merged(DaiObservationBody::Kerberos {
            client_ip: v6,
            realm: String::new(),
            cname: Vec::new(),
            sname: Vec::new(),
            msg_type: 30,
            accepted: false,
            preauth: 0,
            error_code: Some(24),
            server_ip: v4(1),
        }),
        merged(DaiObservationBody::Ntlm {
            ip: v4(20),
            workstation: "LAPTOP-17".to_string(),
            user: "alice".to_string(),
            domain: "EXAMPLE".to_string(),
            success: true,
            server_ip: v4(1),
        }),
        merged(DaiObservationBody::Service {
            server_ip: v4(5),
            port: 443,
            proto: 6,
            external_client: true,
        }),
        merged(DaiObservationBody::Service {
            server_ip: v6,
            port: u16::MAX,
            proto: 17,
            external_client: false,
        }),
        merged(DaiObservationBody::SoftwareString {
            ip: v4(5),
            side: DaiSide::Server,
            source: DaiSoftwareSource::Ssh,
            text: "SSH-2.0-OpenSSH_9.6".to_string(),
        }),
        merged(DaiObservationBody::SoftwareString {
            ip: v4(20),
            side: DaiSide::Client,
            source: DaiSoftwareSource::HttpUserAgent,
            text: "Mozilla/5.0".to_string(),
        }),
        merged(DaiObservationBody::SoftwareString {
            ip: v4(5),
            side: DaiSide::Server,
            source: DaiSoftwareSource::TlsCertSubject,
            text: "CN=host.example.test".to_string(),
        }),
        merged(DaiObservationBody::DnsName {
            name: "host.example.test".to_string(),
            ip: v4(5),
            source: DaiDnsNameSource::Query,
        }),
        merged(DaiObservationBody::IpActivity {
            ip: v4(20),
            side: DaiSide::Client,
        }),
        merged(DaiObservationBody::IpActivity {
            ip: v6,
            side: DaiSide::Server,
        }),
    ];
    for source in [DaiDnsNameSource::Canonical, DaiDnsNameSource::Ptr] {
        observations.push(merged(DaiObservationBody::DnsName {
            name: "alias.example.test".to_string(),
            ip: v6,
            source,
        }));
    }
    let mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    for msg in [DaiDhcpClientMsg::Discover, DaiDhcpClientMsg::Request] {
        let request = msg == DaiDhcpClientMsg::Request;
        observations.push(merged(DaiObservationBody::DhcpFingerprint {
            mac,
            msg,
            param_req_list: vec![1, 3, 6, 15],
            class_id: b"client".to_vec(),
            client_id_type: request.then_some(1),
            client_arch: vec![0, 7],
            lease_secs: request.then_some(3600),
            htype: 1,
            hops: 0,
            flags: 0x8000,
            sname: String::new(),
            file: String::new(),
            ip_ttl: request.then_some(64),
            renewing: request,
        }));
    }
    for source in [
        DaiAccountSource::Rdp,
        DaiAccountSource::Ldap,
        DaiAccountSource::Http,
        DaiAccountSource::Ftp,
    ] {
        observations.push(merged(DaiObservationBody::AccountString {
            client_ip: v4(20),
            server_ip: v4(1),
            source,
            account: "alice".to_string(),
            success: (source == DaiAccountSource::Ldap).then_some(true),
        }));
    }
    observations.push(merged(DaiObservationBody::MdnsAdvert {
        ip: v6,
        host: "laptop.local".to_string(),
        services: vec!["_http._tcp.local".to_string()],
        txt: vec!["path=/".to_string()],
    }));
    observations.push(merged(DaiObservationBody::SsdpAdvert {
        ip: v4(20),
        kind: "upnp:rootdevice".to_string(),
        usn: "uuid:device".to_string(),
        server: "Example/1.0 UPnP/1.1".to_string(),
    }));
    for present in [false, true] {
        observations.push(merged(DaiObservationBody::ArpPair {
            mac,
            ip: v4(20),
            vlan: present.then_some(42),
            gratuitous: present,
        }));
        observations.push(merged(DaiObservationBody::SynFingerprint {
            ip: v4(20),
            mac: present.then_some(mac),
            ip_ttl: 64,
            df: true,
            tcp_flags: 2,
            window: 65535,
            window_scale: present.then_some(7),
            mss: present.then_some(1460),
            options: vec![2, 4, 1, 3],
        }));
    }
    for status in [
        DaiAcctStatus::Start,
        DaiAcctStatus::Stop,
        DaiAcctStatus::Interim,
    ] {
        let present = status == DaiAcctStatus::Start;
        observations.push(one(DaiObservationBody::RadiusSession {
            time: T,
            status,
            session_id: "session-17".to_string(),
            user: "alice".to_string(),
            calling_station_id: "00:11:22:33:44:55".to_string(),
            calling_mac: present.then_some(mac),
            called_station_id: "access-point".to_string(),
            framed_ip: present.then_some(v4(20)),
            nas_ip: v4(2),
            nas_id: "nas".to_string(),
            nas_port: 1,
            nas_port_id: "port-1".to_string(),
            nas_port_type: 19,
            server_ip: v4(1),
        }));
    }
    for source in [DaiLocalNameSource::Nbns, DaiLocalNameSource::Llmnr] {
        let nbns = source == DaiLocalNameSource::Nbns;
        observations.push(merged(DaiObservationBody::NbnsLlmnrName {
            ip: v4(20),
            name: "LAPTOP-17".to_string(),
            source,
            suffix: nbns.then_some(0x20),
            unit_id: nbns.then_some(mac),
        }));
    }
    for msg in [
        DaiDhcpv6Msg::Reply,
        DaiDhcpv6Msg::Release,
        DaiDhcpv6Msg::Decline,
    ] {
        let prefix = msg == DaiDhcpv6Msg::Reply;
        observations.push(one(DaiObservationBody::Dhcpv6Lease {
            time: T,
            msg,
            duid: vec![0, 3, 0, 1, 0, 17, 34, 51, 68, 85],
            duid_type: 3,
            duid_mac: prefix.then_some(mac),
            iaid: 1,
            ip: v6,
            prefix_len: prefix.then_some(64),
            valid_lifetime: 7200,
            preferred_lifetime: 3600,
            server_duid: vec![0, 3, 0, 1, 0, 17, 34, 51, 68, 86],
            server_ip: v6,
            link_addr: prefix.then_some(v6),
        }));
    }
    for claim in [
        DaiNeighborClaim::Claimed,
        DaiNeighborClaim::Confirmed,
        DaiNeighborClaim::Tentative,
    ] {
        for router in [false, true] {
            for vlan in [None, Some(42)] {
                observations.push(merged(DaiObservationBody::NeighborDiscovery {
                    mac,
                    ip: v6,
                    vlan,
                    claim,
                    router,
                }));
            }
        }
    }
    observations
}

/// Returns two observation batches: the first carries every observation of
/// [`dai_observations`], `Some` for every optional field and numbers of
/// observations left out above 0, the second none, `None` and 0.
///
/// They cover the encoding and are not two parts of one send, whose metadata
/// would be the same.
#[must_use]
pub fn dai_observation_batches() -> Vec<crate::types::DaiObservationBatch> {
    use crate::types::{DaiLateSlot, DaiObservationBatch, DaiObservationKind};

    let first = DaiObservationBatch {
        restore_generation: 5,
        config_epoch: 3,
        network_digest: u64::MAX,
        sensor: "sensor-a".to_string(),
        kind: DaiObservationKind::DhcpLease,
        slot_start: 1_773_586_800_000_000_000,
        slot_len_secs: 300,
        send_id: 0xfeed_f00d_dead_beef,
        part: 0,
        part_count: 2,
        observations: dai_observations(),
        last_record_time: Some(1_773_587_099_000_000_000),
        late_slots: vec![DaiLateSlot {
            kind: DaiObservationKind::Kerberos,
            slot_start: 1_773_586_200_000_000_000,
            delay_ns: 3_600_000_000_000,
        }],
        reextract_mark: Some(11),
        lost_before: Some(1_773_500_000_000_000_000),
        counted_from: 1_773_586_800_000_000_000,
        left_out: 300,
        left_out_one_device: 7,
    };
    let second = DaiObservationBatch {
        part: 1,
        observations: Vec::new(),
        last_record_time: None,
        late_slots: Vec::new(),
        reextract_mark: None,
        lost_before: None,
        left_out: 0,
        left_out_one_device: 0,
        ..first.clone()
    };
    vec![first, second]
}

/// Returns one `DaiStoreAck` of every variant; the `Stored` one carries
/// marks.
#[must_use]
pub fn dai_store_acks() -> Vec<crate::types::DaiStoreAck> {
    use crate::types::{DaiObservationKind, DaiReextractMark, DaiStoreAck};

    vec![
        DaiStoreAck::Staged {
            restore_generation: 5,
            config_revision: 0x0123_4567_89ab_cdef,
        },
        DaiStoreAck::Stored {
            restore_generation: 5,
            config_revision: 0x0123_4567_89ab_cdef,
            marks: vec![DaiReextractMark {
                kind: DaiObservationKind::Kerberos,
                slot_start: 1_773_586_200_000_000_000,
                mark: 13,
            }],
        },
        DaiStoreAck::Wait {
            retry_after_ms: 1_500,
            restore_generation: 5,
            config_revision: 0,
        },
        DaiStoreAck::Resync {
            restore_generation: 6,
            config_revision: u64::MAX,
        },
    ]
}

/// Returns the range day the DAI samples ask for.
#[must_use]
pub fn dai_range_unit() -> crate::types::DaiRangeUnit {
    crate::types::DaiRangeUnit {
        sensor: "sensor-a".to_string(),
        date: 20_527,
        evidence: crate::types::DaiRangeEvidence::Sensor,
    }
}

/// Returns one `DaiRangeGrant` of every variant.
#[must_use]
pub fn dai_range_grants() -> Vec<crate::types::DaiRangeGrant> {
    use crate::types::DaiRangeGrant;

    vec![
        DaiRangeGrant::Granted {
            version: 3,
            lease_token: 0x0bad_cafe_0bad_cafe,
            lease_expires_at: 1_773_587_100_000_000_000,
        },
        DaiRangeGrant::InProgress {
            lease_expires_at: 1_773_587_400_000_000_000,
        },
        DaiRangeGrant::Resync,
    ]
}

/// Returns three range days: a recollection with a mark and IPv4 and IPv6
/// blocks, a first collection with no mark and nothing counted, and a day
/// counted from router advertisements.
#[must_use]
pub fn dai_range_days() -> Vec<crate::types::DaiRangeDay> {
    use crate::types::{DaiRangeBlock, DaiRangeDay};

    let first = DaiRangeDay {
        restore_generation: 5,
        config_epoch: 3,
        network_digest: u64::MAX,
        unit: dai_range_unit(),
        version: 3,
        mark: Some(12),
        lease_token: 0x0bad_cafe_0bad_cafe,
        blocks: vec![
            DaiRangeBlock {
                block: "172.16.4.0/24".parse().unwrap(),
                distinct_addrs: 17,
                conns: 4_096,
                saturated: false,
            },
            DaiRangeBlock {
                block: "fd12:3456::/64".parse().unwrap(),
                distinct_addrs: u32::MAX,
                conns: u64::MAX,
                saturated: true,
            },
        ],
        subnets: vec![
            "172.16.4.0/24".parse().unwrap(),
            "100.64.0.0/10".parse().unwrap(),
        ],
    };
    let second = DaiRangeDay {
        unit: crate::types::DaiRangeUnit {
            sensor: "sensor-b".to_string(),
            date: 0,
            evidence: crate::types::DaiRangeEvidence::Sensor,
        },
        mark: None,
        blocks: Vec::new(),
        subnets: Vec::new(),
        ..first.clone()
    };
    let advertised = DaiRangeDay {
        unit: crate::types::DaiRangeUnit {
            evidence: crate::types::DaiRangeEvidence::RouterAdvertisement,
            ..dai_range_unit()
        },
        mark: None,
        blocks: vec![
            DaiRangeBlock {
                block: "2001:db8:1::/48".parse().unwrap(),
                distinct_addrs: 1,
                conns: 144,
                saturated: false,
            },
            DaiRangeBlock {
                block: "fd12:3456::/64".parse().unwrap(),
                distinct_addrs: 2,
                conns: 288,
                saturated: false,
            },
        ],
        subnets: Vec::new(),
        ..first.clone()
    };
    vec![first, second, advertised]
}

/// Returns a late range report with late days and subnets.
#[must_use]
pub fn dai_range_late() -> crate::types::DaiRangeLate {
    use crate::types::{DaiLateDay, DaiLateSubnet, DaiRangeEvidence, DaiRangeLate};

    DaiRangeLate {
        restore_generation: 5,
        sensor: "sensor-a".to_string(),
        late_days: vec![
            DaiLateDay {
                date: 20_526,
                evidence: DaiRangeEvidence::Sensor,
                delay_ns: 7_200_000_000_000,
            },
            DaiLateDay {
                date: 20_526,
                evidence: DaiRangeEvidence::RouterAdvertisement,
                delay_ns: 3_600_000_000_000,
            },
        ],
        late_subnets: vec![DaiLateSubnet {
            date: 20_526,
            subnet: "192.168.77.0/24".parse().unwrap(),
        }],
    }
}

/// Returns the marks answered to [`dai_range_late`].
#[must_use]
pub fn dai_range_marks() -> Vec<crate::types::DaiRangeMark> {
    use crate::types::{DaiRangeEvidence, DaiRangeMark};

    vec![
        DaiRangeMark {
            date: 20_526,
            evidence: DaiRangeEvidence::Sensor,
            mark: 14,
        },
        DaiRangeMark {
            date: 20_526,
            evidence: DaiRangeEvidence::RouterAdvertisement,
            mark: 16,
        },
    ]
}

/// The customer the DAI host evidence samples belong to.
const DAI_HOST_CUSTOMER: u32 = 7;

/// The endpoint the DAI host evidence samples come from.
const DAI_HOST_ENDPOINT: uuid::Uuid =
    uuid::Uuid::from_u128(0x6f1d_7a52_93c4_4b8e_a0f5_2c7e_9b41_d308);

/// Returns a host evidence configuration for an extractor, and one for an
/// agent without a customer.
#[must_use]
pub fn dai_host_configs() -> Vec<crate::types::DaiHostConfig> {
    use crate::types::{DaiHostConfig, DaiObservationKind};

    vec![
        DaiHostConfig {
            customer_id: Some(DAI_HOST_CUSTOMER),
            extract: true,
            kinds: vec![
                DaiObservationKind::DcLog,
                DaiObservationKind::WindowsLogon,
                DaiObservationKind::LinuxLogon,
                DaiObservationKind::HostState,
            ],
        },
        DaiHostConfig {
            customer_id: None,
            extract: false,
            kinds: Vec::new(),
        },
    ]
}

/// Returns host observations of every `DaiHostObservationBody` variant, with
/// every ticket, operating system, logon way, logon phase and session form,
/// and with every optional field both present and absent.
#[must_use]
#[allow(clippy::too_many_lines)] // One literal observation per covered shape.
pub fn dai_host_observations() -> Vec<crate::types::DaiHostObservation> {
    use crate::types::{
        DaiHostLogonPhase, DaiHostLogonWay, DaiHostObservation, DaiHostObservationBody,
        DaiHostOsFamily, DaiHostSession, DaiHostTicket, HostAccountName,
    };

    const TIME: i64 = 1_773_584_130_000_000_000;

    let named = |name: &str| HostAccountName {
        name: name.to_string(),
        domain: None,
        sid: None,
    };
    let domain_account = || HostAccountName {
        name: "alice".to_string(),
        domain: Some("CORP".to_string()),
        sid: Some("S-1-5-21-1-2-3-1104".to_string()),
    };
    let sid_only = || HostAccountName {
        name: String::new(),
        domain: None,
        sid: Some("S-1-5-21-1-2-3-1104".to_string()),
    };
    let kerberos = |account, ticket| DaiHostObservationBody::DcKerberos {
        account,
        client_ip: "10.0.0.21".parse().unwrap(),
        ticket,
    };
    let linux_session = |pid| DaiHostSession::Linux {
        boot_id: uuid::Uuid::from_u128(0x0f0e_0d0c_0b0a_4908_8706_0504_0302_0100),
        pid,
    };

    [
        kerberos(
            domain_account(),
            DaiHostTicket::Tgt {
                preauth_type: Some(2),
            },
        ),
        kerberos(
            domain_account(),
            DaiHostTicket::Tgt {
                preauth_type: Some(0),
            },
        ),
        kerberos(named("host$"), DaiHostTicket::Tgt { preauth_type: None }),
        kerberos(domain_account(), DaiHostTicket::Service),
        DaiHostObservationBody::DcGroupMember {
            group_sid: "S-1-5-21-1-2-3-512".to_string(),
            member_sid: "S-1-5-21-1-2-3-1104".to_string(),
            added: true,
            actor: domain_account(),
            time: Some(TIME),
        },
        DaiHostObservationBody::DcGroupMember {
            group_sid: "S-1-5-21-1-2-3-512".to_string(),
            member_sid: "S-1-5-21-1-2-3-1104".to_string(),
            added: false,
            actor: sid_only(),
            time: None,
        },
        DaiHostObservationBody::Logon {
            os: DaiHostOsFamily::Windows,
            way: DaiHostLogonWay::Remote,
            phase: DaiHostLogonPhase::Start,
            account: domain_account(),
            session: Some(DaiHostSession::Windows { logon_id: u64::MAX }),
            linked_session: Some(DaiHostSession::Windows {
                logon_id: 0x1_0000_03e7,
            }),
            remote_ip: Some("2001:db8::21".parse().unwrap()),
            time: Some(TIME),
        },
        DaiHostObservationBody::Logon {
            os: DaiHostOsFamily::Windows,
            way: DaiHostLogonWay::Console,
            phase: DaiHostLogonPhase::End,
            account: sid_only(),
            session: Some(DaiHostSession::Windows { logon_id: 0x3e7 }),
            linked_session: None,
            remote_ip: None,
            time: Some(TIME),
        },
        DaiHostObservationBody::Logon {
            os: DaiHostOsFamily::Windows,
            way: DaiHostLogonWay::Network,
            phase: DaiHostLogonPhase::Start,
            account: named("svc"),
            session: None,
            linked_session: None,
            remote_ip: None,
            time: None,
        },
        DaiHostObservationBody::Logon {
            os: DaiHostOsFamily::Linux,
            way: DaiHostLogonWay::Ssh,
            phase: DaiHostLogonPhase::Start,
            account: named("bob"),
            session: Some(linux_session(4242)),
            linked_session: Some(linux_session(4200)),
            remote_ip: Some("10.0.0.22".parse().unwrap()),
            time: Some(TIME),
        },
        DaiHostObservationBody::Sudo {
            account: named("bob"),
            target: "root".to_string(),
        },
    ]
    .into_iter()
    .zip(1_u32..)
    .map(|(body, count)| DaiHostObservation {
        endpoint: DAI_HOST_ENDPOINT,
        first_seen: TIME,
        last_seen: TIME + i64::from(count - 1),
        count,
        body,
    })
    .collect()
}

/// Returns one host observation batch per kind (13, 14 and 15), holding the
/// observations of [`dai_host_observations`] of that kind, and an empty one.
#[must_use]
pub fn dai_host_observation_batches() -> Vec<crate::types::DaiHostObservationBatch> {
    use crate::types::{
        DaiHostObservationBatch, DaiHostObservationBody, DaiHostOsFamily, DaiObservationKind,
    };

    let kind_of = |body: &DaiHostObservationBody| match body {
        DaiHostObservationBody::DcKerberos { .. }
        | DaiHostObservationBody::DcGroupMember { .. } => DaiObservationKind::DcLog,
        DaiHostObservationBody::Logon {
            os: DaiHostOsFamily::Windows,
            ..
        } => DaiObservationKind::WindowsLogon,
        DaiHostObservationBody::Logon {
            os: DaiHostOsFamily::Linux,
            ..
        }
        | DaiHostObservationBody::Sudo { .. } => DaiObservationKind::LinuxLogon,
    };
    let mut batches: Vec<_> = [
        DaiObservationKind::DcLog,
        DaiObservationKind::WindowsLogon,
        DaiObservationKind::LinuxLogon,
    ]
    .into_iter()
    .map(|kind| DaiHostObservationBatch {
        customer_id: DAI_HOST_CUSTOMER,
        kind,
        slot_start: 1_773_584_100_000_000_000,
        send_id: 0xfeed_face_cafe_beef,
        part: 1,
        part_count: 3,
        observations: dai_host_observations()
            .into_iter()
            .filter(|observation| kind_of(&observation.body) == kind)
            .collect(),
    })
    .collect();
    batches.push(DaiHostObservationBatch {
        customer_id: u32::MAX,
        kind: DaiObservationKind::DcLog,
        slot_start: i64::MIN,
        send_id: 0,
        part: 0,
        part_count: 1,
        observations: Vec::new(),
    });
    batches
}

/// Returns one `DaiHostObservationAck` of every variant.
#[must_use]
pub fn dai_host_observation_acks() -> Vec<crate::types::DaiHostObservationAck> {
    use crate::types::DaiHostObservationAck;

    vec![
        DaiHostObservationAck::Stored { refused: 3 },
        DaiHostObservationAck::Wait {
            retry_after_ms: 1_500,
        },
        DaiHostObservationAck::NotExtractor,
    ]
}

/// Returns the rows of every host state table, in table order. Each table has
/// a row with every column present and one with every optional column absent.
#[must_use]
#[allow(clippy::too_many_lines)] // Two literal rows per table.
pub fn dai_host_rows() -> Vec<crate::types::DaiHostRows> {
    use crate::types::{
        DaiHostGroupRow, DaiHostHardwareRow, DaiHostInterfaceRow, DaiHostListeningPortRow,
        DaiHostMemberName, DaiHostOsRow, DaiHostRows, DaiHostSoftwareRow, DaiHostUserRow,
    };

    let text = |text: &str| Some(text.to_string());
    vec![
        DaiHostRows::Os(vec![
            DaiHostOsRow {
                name: text("Windows 11"),
                version: text("10.0.26100"),
                build: text("26100.4061"),
                last_boot: Some(1_773_500_000_000_000_000),
                kernel_release: text("10.0.26100"),
                edition: text("Enterprise"),
                install_time: Some(1_700_000_000_000_000_000),
                domain: text("corp.example"),
                domain_role: text("member_workstation"),
            },
            DaiHostOsRow {
                name: None,
                version: None,
                build: None,
                last_boot: None,
                kernel_release: None,
                edition: None,
                install_time: None,
                domain: None,
                domain_role: None,
            },
        ]),
        DaiHostRows::Hardware(vec![
            DaiHostHardwareRow {
                vendor: text("VMware, Inc."),
                model: text("VMware20,1"),
                r#virtual: Some(true),
            },
            DaiHostHardwareRow {
                vendor: None,
                model: None,
                r#virtual: None,
            },
        ]),
        DaiHostRows::Interface(vec![
            DaiHostInterfaceRow {
                name: "eth0".to_string(),
                r#type: text("ethernet"),
                mac: Some([0x00, 0x50, 0x56, 0x01, 0x02, 0x03]),
                up: Some(true),
                address: Some("2001:db8::21".parse().unwrap()),
                prefix_len: Some(64),
                dhcp: Some(false),
                default_route: Some(true),
            },
            DaiHostInterfaceRow {
                name: "lo".to_string(),
                r#type: None,
                mac: None,
                up: None,
                address: None,
                prefix_len: None,
                dhcp: None,
                default_route: None,
            },
        ]),
        DaiHostRows::ListeningPort(vec![
            DaiHostListeningPortRow {
                protocol: "tcp".to_string(),
                address: "0.0.0.0".parse().unwrap(),
                port: 22,
                process_name: text("sshd"),
            },
            DaiHostListeningPortRow {
                protocol: "udp".to_string(),
                address: "::".parse().unwrap(),
                port: u16::MAX,
                process_name: None,
            },
        ]),
        DaiHostRows::Software(vec![
            DaiHostSoftwareRow {
                name: "OpenSSH".to_string(),
                version: text("9.9"),
                publisher: text("OpenBSD"),
            },
            DaiHostSoftwareRow {
                name: "tool".to_string(),
                version: None,
                publisher: None,
            },
        ]),
        DaiHostRows::User(vec![
            DaiHostUserRow {
                name: "alice".to_string(),
                sid: text("S-1-5-21-1-2-3-1104"),
                uid: Some(1000),
                enabled: Some(false),
                privileged: Some(true),
            },
            DaiHostUserRow {
                name: "bob".to_string(),
                sid: None,
                uid: None,
                enabled: None,
                privileged: None,
            },
        ]),
        DaiHostRows::Group(vec![
            DaiHostGroupRow {
                name: text("Administrators"),
                sid: text("S-1-5-32-544"),
                gid: Some(0),
                privileged: Some(true),
                members: Some(vec!["S-1-5-21-1-2-3-1104".to_string()]),
                member_names: Some(vec![DaiHostMemberName {
                    sid: "S-1-5-21-1-2-3-1104".to_string(),
                    name: "alice".to_string(),
                }]),
            },
            DaiHostGroupRow {
                name: None,
                sid: None,
                gid: None,
                privileged: None,
                members: None,
                member_names: None,
            },
        ]),
    ]
}

/// Returns one snapshot part per table of [`dai_host_rows`], then a complete
/// snapshot of every table without a row.
#[must_use]
pub fn dai_host_snapshots() -> Vec<crate::types::DaiHostSnapshot> {
    use crate::types::{DaiHostRows, DaiHostSnapshot};

    let filled = dai_host_rows().into_iter().map(|rows| DaiHostSnapshot {
        customer_id: DAI_HOST_CUSTOMER,
        endpoint: DAI_HOST_ENDPOINT,
        taken_at: 1_773_584_200_000_000_000,
        host_name: "ws-21".to_string(),
        content_hash: "9f86d081".to_string(),
        partial: true,
        part: 1,
        part_count: 2,
        rows,
    });
    let empty = [
        DaiHostRows::Os(Vec::new()),
        DaiHostRows::Hardware(Vec::new()),
        DaiHostRows::Interface(Vec::new()),
        DaiHostRows::ListeningPort(Vec::new()),
        DaiHostRows::Software(Vec::new()),
        DaiHostRows::User(Vec::new()),
        DaiHostRows::Group(Vec::new()),
    ]
    .into_iter()
    .map(|rows| DaiHostSnapshot {
        customer_id: 0,
        endpoint: uuid::Uuid::nil(),
        taken_at: 0,
        host_name: String::new(),
        content_hash: String::new(),
        partial: false,
        part: 0,
        part_count: 1,
        rows,
    });
    filled.chain(empty).collect()
}

/// Returns one `DaiHostSnapshotAck` of every variant.
#[must_use]
pub fn dai_host_snapshot_acks() -> Vec<crate::types::DaiHostSnapshotAck> {
    use crate::types::DaiHostSnapshotAck;

    vec![
        DaiHostSnapshotAck::Staged,
        DaiHostSnapshotAck::Stored,
        DaiHostSnapshotAck::Refused,
        DaiHostSnapshotAck::Wait {
            retry_after_ms: 1_500,
        },
        DaiHostSnapshotAck::NotExtractor,
    ]
}

/// Returns a confirmation of a snapshot of every table.
#[must_use]
pub fn dai_host_confirmation() -> crate::types::DaiHostConfirmation {
    use crate::types::{DaiHostConfirmation, DaiHostSnapshotDigest};

    DaiHostConfirmation {
        customer_id: DAI_HOST_CUSTOMER,
        snapshots: dai_host_rows()
            .iter()
            .map(|rows| DaiHostSnapshotDigest {
                endpoint: DAI_HOST_ENDPOINT,
                table: rows.table(),
                taken_at: 1_773_584_200_000_000_000,
                content_hash: "9f86d081".to_string(),
            })
            .collect(),
    }
}

/// Returns one `DaiHostConfirmationAck` of every variant; the first asks for
/// two tables in full.
#[must_use]
pub fn dai_host_confirmation_acks() -> Vec<crate::types::DaiHostConfirmationAck> {
    use crate::types::{DaiHostConfirmationAck, DaiHostTable, DaiHostTableId};

    vec![
        DaiHostConfirmationAck::Compared {
            need_full: [DaiHostTable::Interface, DaiHostTable::Group]
                .into_iter()
                .map(|table| DaiHostTableId {
                    endpoint: DAI_HOST_ENDPOINT,
                    table,
                })
                .collect(),
        },
        DaiHostConfirmationAck::Wait {
            retry_after_ms: 1_500,
        },
        DaiHostConfirmationAck::NotExtractor,
    ]
}

/// Returns the status of an agent that extracts and dropped a range, and of
/// one that does not extract.
#[must_use]
pub fn dai_host_statuses() -> Vec<crate::types::DaiHostStatus> {
    use crate::types::{DaiHostRecordTime, DaiHostStatus, DaiHostTimeRange, DaiObservationKind};

    vec![
        DaiHostStatus {
            customer_id: DAI_HOST_CUSTOMER,
            extracting_since: Some(1_773_500_000_000_000_000),
            last_record_time: vec![
                DaiHostRecordTime {
                    kind: DaiObservationKind::DcLog,
                    time: 1_773_584_130_000_000_000,
                },
                DaiHostRecordTime {
                    kind: DaiObservationKind::HostState,
                    time: 1_773_584_200_000_000_000,
                },
            ],
            stored_until: 1_773_584_100_000_000_000,
            dropped: vec![DaiHostTimeRange {
                start: 1_773_510_000_000_000_000,
                end: 1_773_510_060_000_000_000,
            }],
        },
        DaiHostStatus {
            customer_id: DAI_HOST_CUSTOMER,
            extracting_since: None,
            last_record_time: Vec::new(),
            stored_until: 0,
            dropped: Vec::new(),
        },
    ]
}

/// Returns one `DaiHostStatusAck` of every variant.
#[must_use]
pub fn dai_host_status_acks() -> Vec<crate::types::DaiHostStatusAck> {
    use crate::types::DaiHostStatusAck;

    vec![
        DaiHostStatusAck::Stored,
        DaiHostStatusAck::Wait {
            retry_after_ms: 1_500,
        },
        DaiHostStatusAck::NotExtractor,
    ]
}

/// The lease end [`DaiTestHandler`] answers to a renewal.
pub const DAI_RENEWED_LEASE_END: i64 = 1_773_587_400_000_000_000;

/// A handler that serves every DAI request from `peer` with the DAI samples.
///
/// Each method answers only the sample arguments (the sensor list
/// [`dai_sensors`], the first of [`dai_observation_batches`] and of
/// [`dai_range_days`], [`dai_range_unit`] with restore generation 5 or lease
/// token `0x0bad_cafe_0bad_cafe`, and [`dai_range_late`]), and answers
/// anything else with an error naming what it received, so a dropped or
/// swapped argument fails the caller. The replies are
/// [`dai_extractor_config`], [`dai_cursors`], the `Stored` ack of
/// [`dai_store_acks`] for both sends, the `Granted` grant of
/// [`dai_range_grants`], `Some(DAI_RENEWED_LEASE_END)`, and
/// [`dai_range_marks`].
///
/// The host evidence requests take the first of
/// [`dai_host_observation_batches`], [`dai_host_snapshots`] and
/// [`dai_host_statuses`], and [`dai_host_confirmation`], and are answered with
/// the first of [`dai_host_configs`], [`dai_host_observation_acks`],
/// [`dai_host_snapshot_acks`], [`dai_host_confirmation_acks`] and
/// [`dai_host_status_acks`].
#[cfg(feature = "server")]
pub struct DaiTestHandler {
    /// The peer name every request must carry.
    pub peer: &'static str,
}

#[cfg(feature = "server")]
impl DaiTestHandler {
    fn check<T: std::fmt::Debug + PartialEq>(
        &self,
        peer: &str,
        received: &T,
        expected: &T,
    ) -> Result<(), String> {
        if peer != self.peer {
            return Err(format!("unexpected peer: {peer}"));
        }
        if received != expected {
            return Err(format!("unexpected DAI arguments: {received:?}"));
        }
        Ok(())
    }
}

#[cfg(feature = "server")]
#[async_trait::async_trait]
impl crate::server::Handler for DaiTestHandler {
    async fn get_dai_extractor_config(
        &self,
        peer: &str,
        sensors: &[String],
    ) -> Result<crate::types::DaiExtractorConfig, String> {
        self.check(peer, &sensors, &dai_sensors().as_slice())?;
        Ok(dai_extractor_config())
    }

    async fn get_dai_cursors(
        &self,
        peer: &str,
        sensors: &[String],
    ) -> Result<crate::types::DaiCursors, String> {
        self.check(peer, &sensors, &dai_sensors().as_slice())?;
        Ok(dai_cursors())
    }

    async fn send_dai_observations(
        &self,
        peer: &str,
        batch: crate::types::DaiObservationBatch,
    ) -> Result<crate::types::DaiStoreAck, String> {
        self.check(peer, &batch, &dai_observation_batches().remove(0))?;
        Ok(dai_store_acks().remove(1))
    }

    async fn begin_dai_range_day(
        &self,
        peer: &str,
        unit: &crate::types::DaiRangeUnit,
        restore_generation: u64,
    ) -> Result<crate::types::DaiRangeGrant, String> {
        self.check(peer, &(unit, restore_generation), &(&dai_range_unit(), 5))?;
        Ok(dai_range_grants().remove(0))
    }

    async fn renew_dai_range_day(
        &self,
        peer: &str,
        unit: &crate::types::DaiRangeUnit,
        lease_token: u64,
    ) -> Result<Option<i64>, String> {
        self.check(
            peer,
            &(unit, lease_token),
            &(&dai_range_unit(), 0x0bad_cafe_0bad_cafe),
        )?;
        Ok(Some(DAI_RENEWED_LEASE_END))
    }

    async fn send_dai_range_day(
        &self,
        peer: &str,
        day: crate::types::DaiRangeDay,
    ) -> Result<crate::types::DaiStoreAck, String> {
        self.check(peer, &day, &dai_range_days().remove(0))?;
        Ok(dai_store_acks().remove(1))
    }

    async fn report_dai_range_late(
        &self,
        peer: &str,
        late: &crate::types::DaiRangeLate,
    ) -> Result<Vec<crate::types::DaiRangeMark>, String> {
        self.check(peer, late, &dai_range_late())?;
        Ok(dai_range_marks())
    }

    async fn get_dai_host_config(&self, peer: &str) -> Result<crate::types::DaiHostConfig, String> {
        self.check(peer, &(), &())?;
        Ok(dai_host_configs().remove(0))
    }

    async fn send_dai_host_observations(
        &self,
        peer: &str,
        batch: crate::types::DaiHostObservationBatch,
    ) -> Result<crate::types::DaiHostObservationAck, String> {
        self.check(peer, &batch, &dai_host_observation_batches().remove(0))?;
        Ok(dai_host_observation_acks().remove(0))
    }

    async fn send_dai_host_snapshot(
        &self,
        peer: &str,
        snapshot: crate::types::DaiHostSnapshot,
    ) -> Result<crate::types::DaiHostSnapshotAck, String> {
        self.check(peer, &snapshot, &dai_host_snapshots().remove(0))?;
        Ok(dai_host_snapshot_acks().remove(0))
    }

    async fn confirm_dai_host_snapshots(
        &self,
        peer: &str,
        confirmation: &crate::types::DaiHostConfirmation,
    ) -> Result<crate::types::DaiHostConfirmationAck, String> {
        self.check(peer, confirmation, &dai_host_confirmation())?;
        Ok(dai_host_confirmation_acks().remove(0))
    }

    async fn send_dai_host_status(
        &self,
        peer: &str,
        status: &crate::types::DaiHostStatus,
    ) -> Result<crate::types::DaiHostStatusAck, String> {
        self.check(peer, status, &dai_host_statuses().remove(0))?;
        Ok(dai_host_status_acks().remove(0))
    }
}

#[cfg(all(feature = "client", feature = "server"))]
#[allow(dead_code)]
pub(crate) struct TestServerHandler;

#[cfg(all(feature = "client", feature = "server"))]
#[async_trait::async_trait]
impl crate::server::Handler for TestServerHandler {
    async fn report_customer_data_deletion(
        &self,
        report: &crate::types::CustomerDataDeletionReport,
    ) -> Result<(), String> {
        if report.host_fqdn == "reject.example.test" {
            Err("report rejected".to_string())
        } else {
            Ok(())
        }
    }

    // Returns `Some` for `id` 5 and `name` "name5" only.
    async fn get_data_source(&self, key: &DataSourceKey<'_>) -> Result<Option<DataSource>, String> {
        let ds = DataSource {
            id: 5,
            name: "name5".to_string(),
            server_name: "test-server".to_string(),
            address: SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
            data_type: DataType::Log,
            source: "source5".to_string(),
            kind: Some("kind5".to_string()),
            description: "description5".to_string(),
        };

        match key {
            DataSourceKey::Id(5) | DataSourceKey::Name("test5") => Ok(Some(ds)),
            _ => Ok(None),
        }
    }

    // Returns `Some` for `db1` with version "1.0.0" only.
    async fn get_labeldb_patterns(
        &self,
        db_names: &[(&str, &str)],
    ) -> Result<Vec<(String, Option<LabelDb>)>, String> {
        let db = [(
            "db1".to_string(),
            LabelDb {
                id: 1,
                name: "name1".to_string(),
                description: Some("description1".to_string()),
                kind: LabelDbKind::Token,
                category: Some(EventCategory::Execution),
                version: "1.0.0".to_string(),
                patterns: vec![LabelDbRule {
                    rule_id: 9,
                    category: None,
                    name: "rule1".to_string(),
                    kind: None,
                    description: Some("description1".to_string()),
                    references: Some(vec!["ref1".to_string()]),
                    samples: Some(vec!["sample1".to_string()]),
                    signatures: Some(vec!["sig1".to_string()]),
                    confidence: None,
                }],
            },
        )];

        Ok(db_names
            .iter()
            .map(|&(name, ver)| {
                let patterns = if name == "db1" && ver == "1.0.0" {
                    Some(db[0].1.clone())
                } else {
                    None
                };
                (name.to_string(), patterns)
            })
            .collect())
    }

    async fn get_config(&self, _peer: &str) -> Result<String, String> {
        Ok("test-config".to_string())
    }

    // Returns `network_list_items()`.
    async fn get_exclusion_list(&self, peer: &str) -> Result<Vec<NetworkListItem>, String> {
        if peer != "test-peer" {
            return Err(format!("unexpected peer: {peer}"));
        }
        Ok(network_list_items())
    }

    // Returns `network_list_items()` in reverse order.
    async fn get_watchlist(&self, peer: &str) -> Result<Vec<NetworkListItem>, String> {
        if peer != "test-peer" {
            return Err(format!("unexpected peer: {peer}"));
        }
        let mut items = network_list_items();
        items.reverse();
        Ok(items)
    }

    async fn get_indicator(&self, name: &str) -> Result<HashSet<Vec<String>>, String> {
        if name == "test-indicator" {
            let mut set = HashSet::new();
            set.insert(vec!["indicator1".to_string(), "value1".to_string()]);
            set.insert(vec!["indicator2".to_string(), "value2".to_string()]);
            Ok(set)
        } else {
            Ok(HashSet::new())
        }
    }

    async fn get_internal_network_list(&self, _peer: &str) -> Result<HostNetworkGroup, String> {
        use std::net::{IpAddr, Ipv4Addr};
        Ok(HostNetworkGroup {
            hosts: vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))],
            networks: vec![],
            ip_ranges: vec![],
        })
    }

    async fn get_time_series_generation_policy_list(
        &self,
        _peer: &str,
    ) -> Result<Vec<TimeSeriesGenerationPolicy>, String> {
        Ok(vec![TimeSeriesGenerationPolicy {
            id: 1,
            raw_event_kind: RawEventKind::Dns,
            measure: Measure::Count,
            group_by: None,
            group_by_unit: GroupByUnit::Ip,
            counterpart_scope: CounterpartScope::Any,
            slot_size: std::time::Duration::from_mins(1),
            window_size: std::time::Duration::from_hours(1),
            utc_offset: 0,
            src_ip: None,
            dst_ip: None,
            sensors: vec!["node1".to_string()],
            time_series_type: None,
            internal_networks: HostNetworkGroup::default(),
            site_rows: Vec::new(),
            site_map: crate::types::SiteMap::default(),
            owned_networks: Vec::new(),
        }])
    }

    async fn get_pretrained_model(&self, name: &str) -> Result<Vec<u8>, String> {
        if name == "test-model" {
            Ok(vec![0x01, 0x02, 0x03, 0x04])
        } else {
            Err("model not found".to_string())
        }
    }

    async fn get_tor_exit_node_list(&self) -> Result<Vec<String>, String> {
        Ok(vec!["192.168.1.10".to_string(), "192.168.1.11".to_string()])
    }

    async fn get_trusted_domain_list(&self) -> Result<Vec<String>, String> {
        Ok(vec!["trusted1.com".to_string(), "trusted2.com".to_string()])
    }

    async fn get_trusted_user_agent_list(&self) -> Result<Vec<String>, String> {
        Ok(vec![
            "Mozilla/5.0 (trusted)".to_string(),
            "Chrome/test".to_string(),
        ])
    }

    async fn renew_certificate(&self, _peer: &str) -> Result<(String, String), String> {
        Ok(("new-cert".to_string(), "new-key".to_string()))
    }

    async fn get_model(&self, name: &str) -> Result<Vec<u8>, String> {
        if name == "test-model" {
            Ok(vec![0x01, 0x02, 0x03, 0x04, 0x05])
        } else {
            Err("model not found".to_string())
        }
    }

    async fn get_model_names(&self) -> Result<Vec<String>, String> {
        Ok(vec![
            "model1".to_string(),
            "model2".to_string(),
            "model3".to_string(),
        ])
    }

    async fn insert_column_statistics(
        &self,
        _statistics: &[crate::types::ColumnStatisticsUpdate],
        _model_id: u32,
        _batch_ts: i64,
    ) -> Result<(), String> {
        Ok(())
    }

    async fn insert_model(&self, _model: &[u8]) -> Result<u32, String> {
        Ok(42)
    }

    async fn insert_time_series(
        &self,
        _time_series: &[crate::types::TimeSeriesUpdate],
        _model_id: u32,
        _batch_ts: i64,
    ) -> Result<(), String> {
        Ok(())
    }

    async fn remove_model(&self, _name: &str) -> Result<(), String> {
        Ok(())
    }

    async fn update_clusters(
        &self,
        input: &[crate::types::UpdateClusterRequest],
        model_id: u32,
    ) -> Result<(), String> {
        assert_eq!(model_id, 1);
        let cluster = input.first().expect("the test sends one cluster");
        assert_eq!(input.len(), 1);
        assert_eq!(cluster.first_seen, crate::types::ClusterFirstSeen::At(-123));
        assert_eq!(
            cluster.column_values,
            vec![crate::types::ClusterColumnValue {
                column: 2,
                value: crate::types::ClusterValue::Median(-4.5),
            }]
        );
        Ok(())
    }

    async fn update_model(&self, _model: &[u8]) -> Result<u32, String> {
        Ok(55)
    }

    async fn update_outliers(
        &self,
        outliers: &[crate::types::OutlierInfo],
        model_id: u32,
        timestamp: i64,
    ) -> Result<(), String> {
        assert_eq!((model_id, timestamp), (1, 1000));
        assert_eq!(outliers.len(), 1);
        let outlier = outliers.first().expect("the test sends one outlier");
        assert_eq!(outlier.orig_addr, Some("192.0.2.1".parse().unwrap()));
        assert_eq!(outlier.resp_addr, Some("2001:db8::2".parse().unwrap()));
        Ok(())
    }

    // Accepts only `DETECTION_EVENTS_MODEL_ID`, `DETECTION_EVENTS_ROUND`
    // and exactly `detection_events()`, in order, and rejects anything else,
    // so a dropped, reordered or swapped argument fails the caller.
    async fn insert_detection_events(
        &self,
        model_id: u32,
        round: u32,
        events: &[crate::types::DetectionEvent],
    ) -> Result<(), String> {
        if model_id == DETECTION_EVENTS_MODEL_ID
            && round == DETECTION_EVENTS_ROUND
            && events == detection_events().as_slice()
        {
            Ok(())
        } else {
            Err(format!(
                "unexpected detection event request: model {model_id}, round {round}, \
                 events {events:?}"
            ))
        }
    }

    async fn insert_data_source(
        &self,
        _data_source: &crate::types::DataSource,
    ) -> Result<u32, String> {
        Ok(123)
    }

    async fn get_outliers(
        &self,
        model_id: u32,
        _timestamp: i64,
    ) -> Result<Vec<(String, Vec<i64>)>, String> {
        if model_id == 10 {
            Ok(vec![
                ("sensor1".to_string(), vec![1, 2, 3]),
                ("sensor2".to_string(), vec![4, 5, 6]),
            ])
        } else {
            Ok(vec![])
        }
    }

    // Accepts `RUN_MODEL` for `RUN_ID` and rejects `REJECTED_RUN_ID`.
    async fn upload_run_model(&self, peer: &str, run_id: u32, model: &[u8]) -> Result<(), String> {
        if peer != "test-peer" {
            return Err(format!("unexpected peer: {peer}"));
        }
        if run_id == REJECTED_RUN_ID {
            Err("report rejected".to_string())
        } else if run_id == RUN_ID && model == RUN_MODEL {
            Ok(())
        } else {
            Err(format!("unexpected run model upload: {run_id} {model:?}"))
        }
    }

    // Accepts each of `RUN_REPORTS` and rejects `REJECTED_RUN_ID`.
    async fn report_run(
        &self,
        peer: &str,
        run_id: u32,
        state: crate::types::ReportedRunState,
        reason: Option<&str>,
    ) -> Result<(), String> {
        if peer != "test-peer" {
            return Err(format!("unexpected peer: {peer}"));
        }
        if run_id == REJECTED_RUN_ID {
            Err("report rejected".to_string())
        } else if RUN_REPORTS.contains(&(run_id, state, reason)) {
            Ok(())
        } else {
            Err(format!(
                "unexpected run report: {run_id} {state:?} {reason:?}"
            ))
        }
    }

    // Accepts `ACTIVE_RUN_IDS` and rejects a listing with `REJECTED_RUN_ID`.
    async fn report_active_runs(&self, peer: &str, run_ids: &[u32]) -> Result<(), String> {
        if peer != "test-peer" {
            return Err(format!("unexpected peer: {peer}"));
        }
        if run_ids.contains(&REJECTED_RUN_ID) {
            Err("report rejected".to_string())
        } else if run_ids == ACTIVE_RUN_IDS {
            Ok(())
        } else {
            Err(format!("unexpected active runs: {run_ids:?}"))
        }
    }

    // Accepts each of `detector_status_reports()` and rejects
    // `REJECTED_DETECTOR_ID`.
    async fn report_detector_status(
        &self,
        peer: &str,
        report: &crate::types::DetectorStatusReport,
    ) -> Result<(), String> {
        if peer != "test-peer" {
            return Err(format!("unexpected peer: {peer}"));
        }
        if report.detector_id == REJECTED_DETECTOR_ID {
            Err("report rejected".to_string())
        } else if detector_status_reports().contains(report) {
            Ok(())
        } else {
            Err(format!("unexpected detector status report: {report:?}"))
        }
    }

    // Accepts each of `engine_exclusion_reports()` and rejects anything else.
    async fn report_exclusion_counts(
        &self,
        peer: &str,
        report: &crate::types::EngineExclusionReport,
    ) -> Result<(), String> {
        if peer != "test-peer" {
            return Err(format!("unexpected peer: {peer}"));
        }
        if engine_exclusion_reports().contains(report) {
            Ok(())
        } else {
            Err("report rejected".to_string())
        }
    }

    // Answers no known revision with the first of `signature_rules()`, that
    // one's revision with `None`, `REJECTED_SIGNATURE_REVISION` with an error
    // and any other revision with the second of `signature_rules()`.
    async fn get_signature_rules(
        &self,
        peer: &str,
        known_revision: Option<u64>,
    ) -> Result<Option<crate::types::SignatureRules>, String> {
        if peer != "test-peer" {
            return Err(format!("unexpected peer: {peer}"));
        }
        let mut rules = signature_rules().into_iter();
        let current = rules.next().expect("signature_rules() is not empty");
        match known_revision {
            None => Ok(Some(current)),
            Some(revision) if revision == current.revision => Ok(None),
            Some(REJECTED_SIGNATURE_REVISION) => Err("revision rejected".to_string()),
            Some(_) => Ok(rules.next()),
        }
    }

    async fn get_rule_outlines(
        &self,
        peer: &str,
        known_revision: Option<u64>,
    ) -> Result<Option<crate::types::RuleOutlines>, String> {
        if peer != "test-peer" {
            return Err(format!("unexpected peer: {peer}"));
        }
        let mut rules = rule_outlines().into_iter();
        let current = rules.next().expect("rule_outlines() is not empty");
        match known_revision {
            Some(revision) if revision == current.revision => Ok(None),
            Some(REJECTED_SIGNATURE_REVISION) => Err("revision rejected".to_string()),
            _ => Ok(Some(current)),
        }
    }

    // Accepts each of `signature_status_reports()` and rejects anything else.
    async fn report_signature_status(
        &self,
        peer: &str,
        report: &crate::types::SignatureStatusReport,
    ) -> Result<(), String> {
        if peer != "test-peer" {
            return Err(format!("unexpected peer: {peer}"));
        }
        if signature_status_reports().contains(report) {
            Ok(())
        } else {
            Err("report rejected".to_string())
        }
    }
}

/// A training filter report with a nanosecond timestamp and a zero count.
#[must_use]
pub fn training_filter_report() -> crate::types::TrainingFilterReport {
    use crate::types::{DayFilterCounts, RecordFilterCounts, TrainingFilterReport};
    TrainingFilterReport {
        endpoint_sources: 2,
        days: vec![DayFilterCounts {
            start: 1_700_000_000_000_000_001,
            counts: RecordFilterCounts {
                not_extended: 0,
                other_os: 300,
            },
        }],
    }
}

/// A round filter report with a negative nanosecond timestamp.
#[must_use]
pub fn round_filter_report() -> crate::types::RoundFilterReport {
    use crate::types::{RecordFilterCounts, RoundFilterReport};
    RoundFilterReport {
        finished_at: -1_700_000_000_000_000_001,
        served_sources: 1,
        counts: RecordFilterCounts {
            not_extended: 300,
            other_os: 0,
        },
    }
}

/// Training and round lookups, including an empty success and a lookup error.
#[must_use]
pub fn endpoint_requests() -> Vec<crate::types::EndpointSourcesRequest> {
    use crate::types::EndpointSourcesRequest;
    vec![
        EndpointSourcesRequest::Training { run_id: 7 },
        EndpointSourcesRequest::Round {
            detector_id: -3,
            model: "host".into(),
        },
        EndpointSourcesRequest::Training { run_id: 0 },
    ]
}

/// The endpoint fixture answer; a round lookup is an empty success.
///
/// # Errors
/// Returns `run unknown` for training run zero.
pub fn endpoint_answer(
    request: &crate::types::EndpointSourcesRequest,
) -> Result<crate::types::EndpointSources, String> {
    use crate::types::{EndpointSources, EndpointSourcesRequest, raw_event::OsFamily};
    match request {
        EndpointSourcesRequest::Training { run_id: 0 } => Err("run unknown".into()),
        EndpointSourcesRequest::Training { .. } => Ok(EndpointSources {
            endpoints: vec!["01234567-89ab-cdef-0123-456789abcdef".into()],
            os_family: OsFamily::Windows,
        }),
        EndpointSourcesRequest::Round { .. } => Ok(EndpointSources {
            endpoints: vec![],
            os_family: OsFamily::Linux,
        }),
    }
}

#[cfg(all(test, feature = "client", feature = "server"))]
mod client_operations;
#[cfg(all(test, feature = "client", feature = "server"))]
mod node_backup;
mod packet;
mod sensor;
#[cfg(all(test, feature = "client", feature = "server"))]
mod server_operations;

/// One host-subject detection per network account-attack and IPv6 model.
#[allow(clippy::too_many_lines)] // One complete example per wire detail.
fn account_ipv6_detection_events() -> Vec<crate::types::DetectionEvent> {
    use crate::types::{
        AccountEnumerationBasis, AccountEnumerationDetail, AccountForm, AsRepRoastingBasis,
        AsRepRoastingDetail, AuthAccount, AuthProtocol, AuthServer, Detail, DetectionEvent,
        EventCategory, Ipv6AddressConflictBasis, Ipv6AddressConflictDetail,
        NetworkKerberoastingBasis, NetworkKerberoastingDetail, NetworkPasswordGuessingBasis,
        NetworkPasswordGuessingDetail, NetworkPasswordSprayBasis, NetworkPasswordSprayDetail,
        PrimarySubject, RawEventKind, RequestedServiceTicket, RogueIpv6RouterBasis,
        RogueIpv6RouterDetail, RouterRole, SegmentRef, Target, ThreatRole, TimeWindow,
    };
    let details = vec![
        Detail::NetworkPasswordSpray(NetworkPasswordSprayDetail {
            accounts: 1,
            account_list: vec![AuthAccount {
                name: "sample-1".into(),
                form: AccountForm::Sam,
                domain: Some("sample-3".into()),
                wrong_password: 2,
                locked: 1,
                unknown: 0,
                last: 7,
                correct_credential_at: None,
                possibly_correct: true,
            }],
            servers: vec![AuthServer {
                ip: "2001:db8::1".parse().unwrap(),
                port: 2,
                protocol: AuthProtocol::Kerberos,
                udp: true,
                sensor: "sensor-1".into(),
                failures: 3,
            }],
            failures: 3,
            unattributed_failures: 0,
            usual_level: Some(0.25),
            history_days: 7,
            low_per_account_share: 0.25,
            prefix: None,
            truncated_accounts: 0,
            truncated_servers: 0,
            basis: NetworkPasswordSprayBasis::Burst,
            repeated: true,
            suppressed_detections: 0,
            truncated_related_ips: 0,
        }),
        Detail::NetworkPasswordGuessing(NetworkPasswordGuessingDetail {
            accounts: 1,
            account_list: vec![AuthAccount {
                name: "sample-1".into(),
                form: AccountForm::Sam,
                domain: Some("sample-3".into()),
                wrong_password: 2,
                locked: 1,
                unknown: 0,
                last: 7,
                correct_credential_at: None,
                possibly_correct: true,
            }],
            servers: vec![AuthServer {
                ip: "2001:db8::1".parse().unwrap(),
                port: 2,
                protocol: AuthProtocol::Kerberos,
                udp: true,
                sensor: "sensor-1".into(),
                failures: 3,
            }],
            failures: 3,
            sources: 1,
            locked_at: Some(6),
            stale: true,
            same_password: Some(true),
            last_success_before: Some(1),
            per_hour: 0.25,
            truncated_accounts: 0,
            truncated_servers: 0,
            basis: NetworkPasswordGuessingBasis::Hour,
            repeated: true,
            suppressed_detections: 0,
            truncated_related_ips: 0,
        }),
        Detail::AccountEnumeration(AccountEnumerationDetail {
            names: 1,
            unknown_names: 0,
            existing_names: 1,
            account_list: vec![AuthAccount {
                name: "sample-1".into(),
                form: AccountForm::Sam,
                domain: Some("sample-3".into()),
                wrong_password: 2,
                locked: 1,
                unknown: 0,
                last: 7,
                correct_credential_at: None,
                possibly_correct: true,
            }],
            servers: vec![AuthServer {
                ip: "2001:db8::1".parse().unwrap(),
                port: 2,
                protocol: AuthProtocol::Kerberos,
                udp: true,
                sensor: "sensor-1".into(),
                failures: 3,
            }],
            usual_level: Some(0.25),
            history_days: 7,
            prefix: None,
            truncated_accounts: 0,
            truncated_servers: 0,
            basis: AccountEnumerationBasis::Hour,
            repeated: true,
            suppressed_detections: 0,
            truncated_related_ips: 0,
        }),
        Detail::NetworkKerberoasting(NetworkKerberoastingDetail {
            account: "sample-1".into(),
            realm: Some("sample-2".into()),
            services: 1,
            service_list: vec![RequestedServiceTicket {
                name: "sample-1".into(),
                encryption_type: 23,
                first: 3,
            }],
            weak_services: 1,
            truncated_services: 0,
            sources: vec!["2001:db8::7".parse().unwrap()],
            servers: vec![AuthServer {
                ip: "2001:db8::1".parse().unwrap(),
                port: 2,
                protocol: AuthProtocol::Kerberos,
                udp: true,
                sensor: "sensor-1".into(),
                failures: 0,
            }],
            truncated_servers: 0,
            basis: NetworkKerberoastingBasis::WeakTickets,
            repeated: true,
            suppressed_detections: 0,
            truncated_related_ips: 0,
        }),
        Detail::AsRepRoasting(AsRepRoastingDetail {
            realm: Some("sample-1".into()),
            accounts: 1,
            account_list: vec![AuthAccount {
                name: "sample-1".into(),
                form: AccountForm::Sam,
                domain: Some("sample-3".into()),
                wrong_password: 0,
                locked: 0,
                unknown: 0,
                last: 7,
                correct_credential_at: None,
                possibly_correct: true,
            }],
            encryption_types: vec![4],
            servers: vec![AuthServer {
                ip: "2001:db8::1".parse().unwrap(),
                port: 2,
                protocol: AuthProtocol::Kerberos,
                udp: true,
                sensor: "sensor-1".into(),
                failures: 0,
            }],
            realm_accounts: 6,
            realm_without_preauth: 1,
            truncated_accounts: 0,
            truncated_servers: 0,
            basis: AsRepRoastingBasis::Account,
            repeated: true,
            suppressed_detections: 0,
            truncated_related_ips: 0,
        }),
        Detail::RogueIpv6Router(RogueIpv6RouterDetail {
            role: RouterRole::Router,
            address: Some("fe80::1".parse().unwrap()),
            mac: Some([2, 3, 4, 5, 6, 7]),
            option_mac: Some([2, 3, 4, 5, 6, 7]),
            duid: None,
            segments: vec![SegmentRef {
                sensor: "sensor-1".into(),
                input_port: "sample-2".into(),
                channel_vlan: Some(3),
                vlan: Some(4),
            }],
            segments_total: 1,
            prefixes: vec![("2001:db8::".parse().unwrap(), 64)],
            dns_servers: vec!["2001:db8::9".parse().unwrap()],
            known_dns_servers: vec!["2001:db8::10".parse().unwrap()],
            managed: true,
            other_config: true,
            router_lifetime: Some(13),
            redirect_target: Some("2001:db8::14".parse().unwrap()),
            senders: 0,
            learned: vec![],
            learned_total: 0,
            basis: RogueIpv6RouterBasis::ToolLike,
            repeated: true,
            suppressed_detections: 0,
            truncated_related_ips: 0,
        }),
        Detail::Ipv6AddressConflict(Ipv6AddressConflictDetail {
            address: "2001:db8::1".parse().unwrap(),
            owner_mac: Some([2, 0, 0, 0, 0, 1]),
            claiming_mac: [2, 3, 4, 5, 6, 7],
            addresses: vec!["2001:db8::1".parse().unwrap()],
            addresses_total: 1,
            claims: 1,
            owner_claims_after: 1,
            is_router: true,
            is_dns_server: true,
            override_seen: true,
            virtual_mac: false,
            mixed_segment: true,
            segment: SegmentRef {
                sensor: "sensor-1".into(),
                input_port: "sample-2".into(),
                channel_vlan: Some(3),
                vlan: Some(4),
            },
            basis: Ipv6AddressConflictBasis::Contested,
            repeated: true,
            suppressed_detections: 0,
            truncated_related_ips: 0,
        }),
    ];
    let time = jiff::Timestamp::from_nanosecond(8).unwrap();
    details
        .into_iter()
        .enumerate()
        .map(|(i, detail)| DetectionEvent {
            detection_model: detail.detection_model(),
            raw_event_kind: if i < 5 {
                RawEventKind::Kerberos
            } else {
                RawEventKind::Ndp
            },
            category: Some(if i == 2 {
                EventCategory::Discovery
            } else {
                EventCategory::CredentialAccess
            }),
            target: Target::Subject {
                primary: PrimarySubject::Host {
                    ip: match i {
                        3 => "2001:db8::7",
                        5 => "fe80::1",
                        _ => "2001:db8::1",
                    }
                    .parse()
                    .unwrap(),
                    role: if i == 6 {
                        ThreatRole::Target
                    } else {
                        ThreatRole::Actor
                    },
                },
                related_ips: if i < 5 {
                    vec![crate::types::RelatedIp {
                        ip: "2001:db8::1".parse().unwrap(),
                        role: crate::types::EndpointRole::Destination,
                    }]
                } else {
                    vec![]
                },
                window: TimeWindow {
                    start: jiff::Timestamp::from_nanosecond(3).unwrap(),
                    end: jiff::Timestamp::from_nanosecond(7).unwrap(),
                },
            },
            time,
            sensor: Some("sensor-1".into()),
            score: 0.5,
            detail,
            origin: None,
            site: Some("site-1".into()),
        })
        .collect()
}

/// Returns one valid event per SMB file detection model, in model order.
fn smb_detection_events() -> Vec<crate::types::DetectionEvent> {
    use crate::types::{
        AccountForm, AuthAccount, CredentialStoreReadDetail, Detail, DetectionEvent, EndpointRole,
        EventCategory, PrimarySubject, RawEventKind, RelatedIp, RemoteFileEncryptionBasis,
        RemoteFileEncryptionDetail, RenamedFile, SmbServer, Target, ThreatRole, TimeWindow,
    };
    let source = "192.0.2.1".parse().expect("test address");
    let server = "192.0.2.2".parse().expect("test address");
    let servers = vec![SmbServer {
        address: server,
        files: 7,
        sensor: "sensor-1".into(),
    }];
    let account = Some(AuthAccount {
        name: "smb-user".into(),
        form: AccountForm::Sam,
        domain: Some("SMBDOMAIN".into()),
        wrong_password: 0,
        locked: 0,
        unknown: 0,
        last: 6,
        correct_credential_at: None,
        possibly_correct: false,
    });
    let details = [
        Detail::RemoteFileEncryption(RemoteFileEncryptionDetail {
            bases: vec![RemoteFileEncryptionBasis::SameNewSuffix],
            lost_files: 7,
            counts: vec![(RemoteFileEncryptionBasis::SameNewSuffix, 6)],
            written_files: 5,
            servers: servers.clone(),
            sources: vec![source],
            shares: vec![r"\\server\share".into()],
            new_suffix: Some(".locked".into()),
            examples: vec![RenamedFile {
                share: r"\\server\share".into(),
                name: r"docs\report.txt".into(),
                new_name: Some(r"docs\report.txt.locked".into()),
            }],
            read_bytes: 100,
            written_bytes: 200,
            usual_level: Some(3),
            history_days: 2,
            account: account.clone(),
            truncated_servers: 0,
            repeated: false,
            suppressed_detections: 4,
            truncated_related_ips: 0,
        }),
        Detail::CredentialStoreRead(CredentialStoreReadDetail {
            servers,
            share: r"\\server\C$".into(),
            files: vec![r"Windows\System32\config\SAM".into()],
            registry_save: true,
            read_bytes: 300,
            written_bytes: 400,
            account,
            previous_days: 1,
            truncated_servers: 0,
            repeated: false,
            suppressed_detections: 2,
            truncated_related_ips: 0,
        }),
    ];
    details
        .into_iter()
        .map(|detail| DetectionEvent {
            detection_model: detail.detection_model(),
            raw_event_kind: RawEventKind::Smb,
            category: Some(if matches!(detail, Detail::RemoteFileEncryption(_)) {
                EventCategory::Impact
            } else {
                EventCategory::CredentialAccess
            }),
            time: jiff::Timestamp::from_nanosecond(8).expect("test timestamp"),
            sensor: Some("sensor-1".into()),
            target: Target::Subject {
                primary: PrimarySubject::Host {
                    ip: source,
                    role: ThreatRole::Actor,
                },
                related_ips: vec![RelatedIp {
                    ip: server,
                    role: EndpointRole::Destination,
                }],
                window: TimeWindow {
                    start: jiff::Timestamp::from_nanosecond(3).expect("test timestamp"),
                    end: jiff::Timestamp::from_nanosecond(7).expect("test timestamp"),
                },
            },
            score: 0.5,
            detail,
            origin: None,
            site: Some("site-1".into()),
        })
        .collect()
}

/// Returns a valid reverse connection event with outbound capture provenance.
fn reverse_connection_event() -> crate::types::DetectionEvent {
    use crate::types::{
        Detail, DetectionEvent, DetectionModel, DetectionOrigin, EndpointRole, EventCategory,
        PrimarySubject, RawEventKind, RelatedIp, ReverseConnectionDetail, ReverseConnectionLeg,
        ReverseConnectionResult, Target, ThreatRole, TimeWindow, raw_event::CaptureOrigin,
    };
    let peer = "198.51.100.2".parse().expect("test address");
    let origin = CaptureOrigin {
        input_port: "sample-2".into(),
        channel_vlan: Some(3),
        vlan: Some(4),
    };
    let inbound = ReverseConnectionLeg {
        orig_port: 50001,
        resp_port: 8080,
        proto: 6,
        service: "http".into(),
        start_time: 3,
        end_time: 5,
        orig_bytes: 11,
        resp_bytes: 12,
        sensor: "sensor-inbound".into(),
        origin: CaptureOrigin::default(),
    };
    let outbound = ReverseConnectionLeg {
        orig_port: 50002,
        resp_port: 8081,
        proto: 6,
        service: "http".into(),
        start_time: 7,
        end_time: 9,
        orig_bytes: 13,
        resp_bytes: 14,
        sensor: "sensor-outbound".into(),
        origin: origin.clone(),
    };
    DetectionEvent {
        time: jiff::Timestamp::from_nanosecond(10).expect("test timestamp"),
        sensor: Some(outbound.sensor.clone()),
        detection_model: DetectionModel::ReverseConnection,
        raw_event_kind: RawEventKind::Conn,
        category: Some(EventCategory::CommandAndControl),
        target: Target::Subject {
            primary: PrimarySubject::Host {
                ip: "192.0.2.1".parse().expect("test address"),
                role: ThreatRole::Actor,
            },
            related_ips: vec![RelatedIp {
                ip: peer,
                role: EndpointRole::Destination,
            }],
            window: TimeWindow {
                start: jiff::Timestamp::from_nanosecond(i128::from(inbound.start_time))
                    .expect("test timestamp"),
                end: jiff::Timestamp::from_nanosecond(i128::from(outbound.start_time))
                    .expect("test timestamp"),
            },
        },
        score: 0.5,
        detail: Detail::ReverseConnection(ReverseConnectionDetail {
            peer,
            inbound_peer: None,
            port: outbound.resp_port,
            proto: outbound.proto,
            inbound,
            outbound,
            result: ReverseConnectionResult::DataExchanged,
            delay_ns: 2,
            inbound_connections: 1,
            new_destinations: 1,
            usual_reverse_connections: 0,
            opened_destinations: 2,
            host_accepting_since: 1,
            limit_reached: false,
            technique: "T1071".into(),
            repeated: false,
            suppressed_detections: 0,
            truncated_related_ips: 0,
        }),
        origin: Some(DetectionOrigin {
            input_port: origin.input_port,
            channel_vlan: origin.channel_vlan,
        }),
        site: Some("site-1".into()),
    }
}

/// Rule outline snapshots for revision-aware pull tests.
#[must_use]
pub fn rule_outlines() -> Vec<crate::types::RuleOutlines> {
    use crate::types::{OutlineCondition, OutlineText, RuleOutline, RuleOutlines};

    vec![RuleOutlines {
        revision: 12,
        rules_digest: [9; 32],
        rules_left_out: 2,
        outlines: vec![RuleOutline {
            source: crate::types::SignatureSource::SnortCommunity,
            rule_id: "rule-1".into(),
            title: "Example rule".into(),
            author: Some("Example author".into()),
            classification: Some("example".into()),
            techniques: vec!["T1".into()],
            severity: Some("high".into()),
            os: None,
            raw_event_kind: crate::types::RawEventKind::Conn,
            condition: OutlineCondition::Text(OutlineText {
                field: "uri.normalized".into(),
                text: "example".into(),
                open_start: true,
                open_end: true,
                case_sensitive: false,
            }),
        }],
    }]
}
