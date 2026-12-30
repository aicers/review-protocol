//! An external consumer fixture; sessions need neither oinq nor Quinn dependencies.
use review_protocol::{AgentInfo, types::node::NodePowerRequest};

pub fn backup_schema(request: review_protocol::types::node::NodeBackupRequest) {
    let _ = request.validate();
}

pub fn schema(info: AgentInfo) -> (AgentInfo, NodePowerRequest) {
    (info, NodePowerRequest::GracefulReboot)
}

#[cfg(any(feature = "client", feature = "server"))]
pub fn options() -> review_protocol::session::SessionOptions {
    use review_protocol::session::{FrameLimit, SessionOptions};
    let mut options = SessionOptions::legacy_compatible();
    options.unary = FrameLimit::new(16 * 1024 * 1024).expect("valid example limit");
    options
}

#[cfg(feature = "client")]
pub async fn agent(
    connector: &review_protocol::session::AgentConnector,
    remote: std::net::SocketAddr,
    info: &review_protocol::AgentMetadata,
) -> Result<(), review_protocol::session::SessionError> {
    use review_protocol::session::{AgentHandle, AgentRequest};
    let (handle, mut incoming) = connector.connect(remote, "manager.example", info).await?;
    let _clone: AgentHandle = handle.clone();
    let _identity = handle.id();
    let _close = handle.close_reason();
    let _chain = handle.peer_certificates();
    let control: review_protocol::session::AgentSessionControl = incoming.control();
    let lifecycle: review_protocol::session::SessionLifecycle = control.lifecycle();
    let _shared: review_protocol::session::SessionLifecycle = handle.lifecycle();
    control.drain();
    let _draining = lifecycle.is_draining();
    let _active = lifecycle.active_work();
    let _accept = incoming.accept_next().await?;
    control.wait_idle().await;
    let _config: String = handle.get_config().await?;
    let mut stream = incoming.accept().await?;
    if let Some(AgentRequest::Hostname { reply, .. }) = stream.next().await? {
        reply.respond(Err("application rejection".into())).await?;
    }
    stream.finish()?;
    Ok(())
}

#[cfg(feature = "client")]
pub async fn dial_agent(
    tls: std::sync::Arc<rustls::ClientConfig>,
    bind: std::net::SocketAddr,
    remote: std::net::SocketAddr,
    info: &review_protocol::AgentMetadata,
) -> Result<(), review_protocol::session::SessionError> {
    use review_protocol::session::{AgentConnector, AgentTransportOptions, ApplicationCode};
    let connector = AgentConnector::bind(bind, tls, AgentTransportOptions::default(), options())?;
    let (handle, _incoming) = connector.connect(remote, "manager.example", info).await?;
    let _: String = handle.get_config().await?;
    handle.close(ApplicationCode::new(0).expect("zero fits"), b"done");
    connector.wait_idle().await;
    Ok(())
}

#[cfg(feature = "client")]
pub async fn dial_agent_from_socket(
    socket: std::net::UdpSocket,
    tls: std::sync::Arc<rustls::ClientConfig>,
    remote: std::net::SocketAddr,
    info: &review_protocol::AgentMetadata,
) -> Result<(), review_protocol::session::SessionError> {
    use review_protocol::session::{AgentConnector, AgentTransportOptions};
    let connector =
        AgentConnector::from_socket(socket, tls, AgentTransportOptions::default(), options())?;
    let (handle, _incoming) = connector.connect(remote, "manager.example", info).await?;
    let _local = handle.local_addr()?;
    handle.close(
        review_protocol::session::ApplicationCode::new(0).expect("zero fits"),
        b"done",
    );
    connector.wait_idle().await;
    Ok(())
}

#[cfg(feature = "client")]
pub fn original_agent_request_name(
    request: &review_protocol::session::AgentRequest,
) -> &'static str {
    use review_protocol::session::AgentRequest;
    match request {
        AgentRequest::TrainModel { .. } => "train",
        AgentRequest::CloneModel { .. } => "clone",
        AgentRequest::CancelRun { .. } => "cancel",
        AgentRequest::RunDetectorOnce { .. } => "run",
        AgentRequest::SignatureRules { .. } => "signature",
        AgentRequest::IndicatorLists { .. } => "indicators",
        AgentRequest::QuietEndpoints { .. } => "quiet",
        AgentRequest::SiteMap { .. } => "site map",
        AgentRequest::DetectionScenarios { .. } => "detection scenarios",
        AgentRequest::SetPacketStorageRules { .. } => "set packet storage rules",
        AgentRequest::SetPacketHolds { .. } => "set packet holds",
        AgentRequest::HoldPackets { .. } => "hold packets",
        AgentRequest::ReleasePacketHold { .. } => "release packet hold",
        AgentRequest::PacketStorageStatus { .. } => "packet storage status",
        AgentRequest::StartPacketExtraction { .. } => "start packet extraction",
        AgentRequest::PacketExtractionStatus { .. } => "packet extraction status",
        AgentRequest::UploadPackets { .. } => "upload packets",
        AgentRequest::CancelPacketExtraction { .. } => "cancel packet extraction",
        AgentRequest::SetSensorChannels { .. } => "set sensor channels",
        AgentRequest::Service { .. } => "service",
        AgentRequest::NetworkInterface { .. } => "network",
        AgentRequest::Hostname { .. } => "hostname",
        AgentRequest::TimeSync { .. } => "time",
        AgentRequest::Hosts { .. } => "hosts",
        AgentRequest::Backup { .. } => "backup",
        AgentRequest::Logging { .. } => "logging",
        AgentRequest::RemoteAccess { .. } => "remote",
        AgentRequest::Observation { .. } => "observation",
        AgentRequest::Version { .. } => "version",
        AgentRequest::Enroll { .. } => "enroll",
        AgentRequest::Power { .. } => "power",
        AgentRequest::Package { .. } => "package",
    }
}

#[cfg(feature = "client")]
pub async fn complete_agent_commands(
    stream: &mut review_protocol::session::AgentRequestStream,
) -> Result<(), review_protocol::session::SessionError> {
    use review_protocol::session::AgentCommand;
    if let Some(AgentCommand::UpdateConfig { reply, .. }) = stream.next_command().await? {
        reply.respond(Ok(())).await?;
    }
    Ok(())
}

#[cfg(feature = "client")]
pub async fn typed_agent_operations(
    handle: &review_protocol::session::AgentHandle,
) -> Result<(), review_protocol::session::SessionError> {
    use review_protocol::types::{DataSourceKey, ReportedRunState};
    let _: Option<review_protocol::types::DataSource> =
        handle.get_data_source(&DataSourceKey::Id(1)).await?;
    let _: std::collections::HashSet<Vec<String>> = handle.get_indicator("indicator").await?;
    handle.get_internal_network_list().await?;
    handle.get_labeldb_patterns(&[]).await?;
    handle.get_tor_exit_node_list().await?;
    handle.get_trusted_domain_list().await?;
    handle.get_trusted_user_agent_list().await?;
    handle.get_time_series_generation_policy_list().await?;
    handle.renew_certificate().await?;
    handle.insert_column_statistics(&[], 1, 2).await?;
    handle.insert_time_series(&[], 1, 2).await?;
    handle.update_clusters(&[], 1).await?;
    handle.update_outliers(&[], 1, 2).await?;
    handle.insert_detection_events(1, 2, &[]).await?;
    handle.get_outliers(1, 2).await?;
    handle.get_dai_cursors(&[]).await?;
    let _: review_protocol::types::DaiHostConfig = handle.get_dai_host_config().await?;
    let mut report = handle
        .start_report_run(1, ReportedRunState::Started, None)
        .await?;
    report.response().await
}

#[cfg(feature = "server")]
pub async fn server(
    listener: &review_protocol::session::ServerListener,
    context: review_protocol::auth::AuthorizationContext,
    policy: std::sync::Arc<dyn review_protocol::auth::AuthorizerV2>,
) -> Result<(), review_protocol::session::SessionError> {
    use review_protocol::session::{ServerHandle, ServerRequest, ServerStream};
    let unadmitted = listener
        .accept()
        .await?
        .expect("listener is accepting")
        .handshake()
        .await?;
    let (handle, mut incoming) = unadmitted.admit(context, policy);
    let _close = handle.close_reason();
    let _clone: ServerHandle = handle.clone();
    let _metadata = handle.metadata();
    let _outcome = handle.node_power(NodePowerRequest::GracefulReboot).await?;
    let ServerStream::Requests(mut stream) = incoming.accept().await? else {
        return Ok(());
    };
    if let Some(request) = stream.next().await? {
        match request {
            ServerRequest::GetConfig { reply, .. } => {
                reply.respond(Ok("configuration".into())).await?;
            }
            ServerRequest::GetModel { .. }
            | ServerRequest::GetPretrainedModel { .. }
            | ServerRequest::GetModelNames { .. }
            | ServerRequest::GetExclusionList { .. }
            | ServerRequest::GetWatchlist { .. }
            | ServerRequest::InsertModel { .. }
            | ServerRequest::UpdateModel { .. }
            | ServerRequest::RemoveModel { .. }
            | ServerRequest::ReportCustomerDataDeletion { .. }
            | ServerRequest::UploadRunModel { .. }
            | ServerRequest::ReportRun { .. }
            | ServerRequest::ReportActiveRuns { .. }
            | ServerRequest::ReportDetectorStatus { .. }
            | ServerRequest::ReportExclusionCounts { .. }
            | ServerRequest::GetSignatureRules { .. }
            | ServerRequest::GetRuleOutlines { .. }
            | ServerRequest::GetIndicatorLists { .. }
            | ServerRequest::GetEngineEndpoints { .. }
            | ServerRequest::GetQuietEndpoints { .. }
            | ServerRequest::GetSiteMap { .. }
            | ServerRequest::GetDeviceOccupancies { .. }
            | ServerRequest::GetDetectionScenarios { .. }
            | ServerRequest::ReportScenarioStatus { .. }
            | ServerRequest::ReportSensorMetrics { .. }
            | ServerRequest::GetEndpointSources { .. }
            | ServerRequest::ReportTrainingFilter { .. }
            | ServerRequest::ReportRoundFilter { .. }
            | ServerRequest::ReportSignatureStatus { .. } => {}
        }
    }
    stream.finish()?;
    Ok(())
}

#[cfg(feature = "test-support")]
pub fn test_support(
    environment: &review_protocol::test::TestEnvironment,
    connection: &review_protocol::session::ServerHandle,
) {
    environment.teardown(connection);
}


#[cfg(feature = "client")]
pub async fn engine_reports(
    handle: &review_protocol::session::AgentHandle,
    report: &review_protocol::types::DetectorStatusReport,
) -> Result<(), review_protocol::session::SessionError> {
    use review_protocol::types::ReportedRunState;
    handle.upload_run_model(1, &[1, 2]).await?;
    handle.report_run(1, ReportedRunState::Started, None).await?;
    handle.report_active_runs(&[1]).await?;
    handle.report_detector_status(report).await
}

#[cfg(feature = "client")]
pub async fn semi_supervised_engine(
    handle: &review_protocol::session::AgentHandle,
    report: &review_protocol::types::EngineExclusionReport,
) -> Result<(), review_protocol::session::SessionError> {
    let _exclusion_list: Vec<review_protocol::types::NetworkListItem> =
        handle.get_exclusion_list().await?;
    let _watchlist: Vec<review_protocol::types::NetworkListItem> = handle.get_watchlist().await?;
    handle.report_exclusion_counts(report).await
}

#[cfg(feature = "client")]
pub async fn signature_engine(
    handle: &review_protocol::session::AgentHandle,
    report: &review_protocol::types::SignatureStatusReport,
) -> Result<Option<review_protocol::types::SignatureRules>, review_protocol::session::SessionError>
{
    handle.report_signature_status(report).await?;
    handle.get_signature_rules(None).await
}

#[cfg(feature = "client")]
pub async fn signature_rules_push(
    stream: &mut review_protocol::session::AgentRequestStream,
) -> Result<(), review_protocol::session::SessionError> {
    use review_protocol::session::AgentRequest;
    if let Some(AgentRequest::SignatureRules { request, reply }) = stream.next().await? {
        let _revision: u64 = request.revision;
        reply.respond(Ok(())).await?;
    }
    Ok(())
}

#[cfg(feature = "server")]
pub async fn signature_rules_command(
    handle: &review_protocol::session::ServerHandle,
    rules: &review_protocol::types::SignatureRules,
) -> Result<(), review_protocol::session::SessionError> {
    handle.send_signature_rules(rules).await
}

/// The signature schema types and the MITRE tactic mapping need no transport.
pub fn signature_schema(
    detail: &review_protocol::types::SignatureMatchDetail,
) -> (
    Option<review_protocol::types::EventCategory>,
    u32,
    review_protocol::types::DetectionModel,
) {
    use review_protocol::types::{DetectionModel, EventCategory, LoadedSignatureSet, TruncatedCount};
    let _: fn(&LoadedSignatureSet) -> &Option<String> = |set| &set.load_error;
    let _: fn(&TruncatedCount) -> i64 = |count| count.window_start;
    let category = EventCategory::from_mitre_tactic_id(EventCategory::Impact.mitre_tactic_id());
    (category, u32::from(detail.source), DetectionModel::SigmaSignature)
}

/// The exclusion-count report is a schema type, usable without any transport.
pub fn exclusion_counts(
    report: &review_protocol::types::EngineExclusionReport,
) -> &[review_protocol::types::ExcludedCount] {
    &report.counts
}

#[cfg(feature = "server")]
pub async fn engine_commands(
    handle: &review_protocol::session::ServerHandle,
    train: &review_protocol::types::TrainModelRequest,
    clone: &review_protocol::types::CloneModelRequest,
) -> Result<(), review_protocol::session::SessionError> {
    handle.send_train_model(train).await?;
    handle.send_clone_model(clone).await?;
    handle.send_cancel_run(1).await?;
    handle.send_run_detector_once(-3).await
}

#[cfg(feature = "server")]
pub async fn process_server_stream<H, E>(
    incoming: review_protocol::session::ServerIncoming,
    context: review_protocol::auth::AuthorizationContext,
    policy: std::sync::Arc<dyn review_protocol::auth::AuthorizerV2>,
    requests: std::sync::Arc<H>,
    events: E,
) -> Result<(), Box<dyn std::error::Error>>
where
    H: review_protocol::server::Handler + Sync,
    E: review_protocol::server::DetectionEventStreamHandler + Send,
{
    use review_protocol::session::{ServerRequestOutcome, ServerStream};

    let mut incoming = incoming.with_authorization(context, policy);
    match incoming.accept().await? {
        ServerStream::Requests(stream) => {
            if let ServerRequestOutcome::Unhandled(request) = stream.run(requests).await? {
                let (_code, _body) = (request.code(), request.body());
                request
                    .respond(Err::<(), _>("application rejection".into()))
                    .await?
                    .finish()?;
            }
        }
        ServerStream::DetectionEvents(stream) => stream.run(events).await?,
    }
    Ok(())
}

#[cfg(feature = "server")]
pub fn exhaustive_session_error(error: review_protocol::session::SessionError) {
    use review_protocol::session::SessionError;
    match error {
        SessionError::StreamStopped { .. } | SessionError::Transport { .. } | SessionError::Malformed { .. }
        | SessionError::IncompatibleProtocol { .. } | SessionError::RemoteRejection(_)
        | SessionError::LimitExceeded { .. } | SessionError::Deadline { .. }
        | SessionError::Draining | SessionError::ReceiveDrained { .. } => {}
    }
}

#[cfg(feature = "server")]
pub mod listener;

#[cfg(feature = "client")]
pub async fn serve_agent_commands<H: review_protocol::request::Handler>(
    incoming: &mut review_protocol::session::AgentIncoming,
    handler: &mut H,
    context: &review_protocol::auth::AuthorizationContext,
    policy: &dyn review_protocol::auth::AuthorizerV2,
) -> Result<(), review_protocol::session::AgentRunError> {
    incoming
        .accept()
        .await?
        .run_authorized(handler, context, policy)
        .await
}

#[cfg(feature = "client")]
pub fn package_reader_auto_traits(reader: &review_protocol::request::PackageReader<'_>) {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<review_protocol::request::PackageReader<'_>>();
    let _ = (reader.size(), reader.remaining());
}

#[cfg(feature = "client")]
pub async fn receive_package(
    reply: review_protocol::session::PackageReply<'_>,
) -> Result<Vec<u8>, review_protocol::session::SessionError> {
    use review_protocol::types::node::{InstallPreflight, NodePackageResponse};
    let _ = reply.size();
    let _ = reply.remaining();
    let mut payload = Vec::new();
    if let Some(mut transfer) = reply.preflight(Ok(InstallPreflight::Proceed)).await? {
        let mut chunk = Vec::new();
        while transfer.next_chunk(&mut chunk).await? {
            payload.extend_from_slice(&chunk);
        }
        transfer.respond(Ok(NodePackageResponse::Done)).await?;
    }
    Ok(payload)
}

#[cfg(feature = "client")]
pub async fn send_event(
    handle: &review_protocol::session::AgentHandle,
    event: &review_protocol::types::DetectionEvent,
) -> Result<(), review_protocol::session::SessionError> {
    let mut sender = handle.open_detection_event_stream().await?;
    sender.start(event)?;
    sender.flush().await?;
    sender.finish_and_wait().await
}

/// Endpoint schema and host classification need no transport feature.
pub fn endpoint_schema(
    scope: review_protocol::types::EndpointScope,
    request: review_protocol::types::EndpointSourcesRequest,
    sources: review_protocol::types::EndpointSources,
    day: review_protocol::types::DayFilterCounts,
    counts: review_protocol::types::RecordFilterCounts,
    training: review_protocol::types::TrainingFilterReport,
    round: review_protocol::types::RoundFilterReport,
) {
    const HOST: bool = review_protocol::types::RawEventKind::Auditd.is_host_kind();
    let _ = (scope, request, sources, day, counts, training, round, HOST);
}

/// Sends endpoint lookup and both filter reports through the session API.
///
/// # Errors
/// Returns transport failures and manager refusals from the session API.
#[cfg(feature = "client")]
pub async fn endpoint_senders(
    handle: &review_protocol::session::AgentHandle,
    request: &review_protocol::types::EndpointSourcesRequest,
    training: &review_protocol::types::TrainingFilterReport,
    round: &review_protocol::types::RoundFilterReport,
) -> Result<(), Box<dyn std::error::Error>> {
    let _ = handle.get_endpoint_sources(request).await?;
    handle.report_training_filter(7, training).await?;
    handle.report_round_filter(-3, "host", round).await?;
    Ok(())
}

#[cfg(any(feature = "client", feature = "server"))]
pub fn classify(error: review_protocol::session::SessionError) {
    use review_protocol::session::{CloseReason, SessionError, TransportCloseKind, TransportFailure};
    if let SessionError::Transport { source, .. } = error {
        match source {
            TransportFailure::Closed {
                reason: CloseReason::Application { code, reason },
                ..
            } => {
                let _ = (code.get(), reason);
            }
            TransportFailure::Closed {
                reason: CloseReason::Local,
                ..
            } => {}
            TransportFailure::Closed {
                reason: CloseReason::Transport(kind),
                ..
            } => match kind {
                TransportCloseKind::Crypto { alert } => {
                    let _: Option<u8> = alert;
                }
                TransportCloseKind::IdleTimeout
                | TransportCloseKind::Reset
                | TransportCloseKind::VersionMismatch
                | TransportCloseKind::ConnectionIdExhausted
                | TransportCloseKind::Other => {}
            },
            TransportFailure::StreamFailed(_) | TransportFailure::Other(_) => {}
        }
    }
}

#[cfg(feature = "client")]
pub fn pem_tls(
    chain: &[u8],
    key: &[u8],
    roots: &[&[u8]],
) -> Result<std::sync::Arc<rustls::ClientConfig>, review_protocol::session::ClientPemError> {
    review_protocol::session::client_config_from_pem(chain, key, roots)
}

#[cfg(feature = "client")]
pub fn runner_phase(error: review_protocol::session::AgentRunError) -> bool {
    use review_protocol::session::AgentRunError;
    match error {
        AgentRunError::ResponseWrite(_) => true,
        AgentRunError::Session(_) | AgentRunError::AuthorizationDenied { .. } => false,
    }
}

/// Indicator schemas need no transport dependencies.
pub fn indicator_schema(
    detail: review_protocol::types::IndicatorMatchDetail,
) -> review_protocol::types::Detail {
    let _: Option<review_protocol::types::IndicatorContext> = detail.context.clone();
    let _: review_protocol::types::TruncationKey =
        review_protocol::types::TruncationKey::Indicator {
            list_id: detail.list_id.clone(),
            indicator_kind: detail.indicator_kind,
            indicator: detail.indicator.clone(),
        };
    let _: Option<review_protocol::types::IndicatorListSet> = None;
    let _: Option<review_protocol::types::LoadedIndicatorList> = None;
    review_protocol::types::Detail::AgenticAttackIndicator(detail)
}

#[cfg(feature = "client")]
pub async fn indicator_pull(
    handle: &review_protocol::session::AgentHandle,
) -> Result<Option<review_protocol::types::IndicatorLists>, review_protocol::session::SessionError>
{
    handle.get_indicator_lists(None).await
}

#[cfg(feature = "server")]
pub async fn indicator_push(
    handle: &review_protocol::session::ServerHandle,
    lists: &review_protocol::types::IndicatorLists,
) -> Result<(), review_protocol::session::SessionError> {
    handle.send_indicator_lists(lists).await
}

/// The host detection schemas and the endpoint lists need no transport
/// dependencies.
pub fn host_schema(
    detail: review_protocol::types::HostStateChangeDetail,
    quiet: &review_protocol::types::QuietEndpoints,
) -> review_protocol::types::Detail {
    use review_protocol::types::{
        DefenderAlertDetail, EndpointTelemetryGapDetail, EngineEndpoint, EngineEndpoints,
        HostLogonBruteForceDetail, HostStateChange, KerberoastingDetail, PasswordSprayDetail,
        PasswordSpraySuccess, QuietEndpoint, RawEventKind, TruncatedCount, TruncationOrigin,
        raw_event::{HostStateValue, OsFamily},
    };
    let _: fn(&HostLogonBruteForceDetail) -> &OsFamily = |detail| &detail.os_family;
    let _: fn(&PasswordSprayDetail) -> &[PasswordSpraySuccess] = |detail| &detail.succeeded;
    let _: fn(&DefenderAlertDetail) -> u32 = |detail| detail.event_id;
    let _: fn(&KerberoastingDetail) -> u64 = |detail| detail.services;
    let _: fn(&EndpointTelemetryGapDetail) -> i64 = |detail| detail.quiet_since;
    let _: fn(&EngineEndpoints) -> &[EngineEndpoint] = |list| &list.endpoints;
    let _: fn(&EngineEndpoint) -> (u128, &[[u8; 32]]) =
        |entry| (entry.id.as_u128(), &entry.sysmon_config_sha256);
    let _: fn(&QuietEndpoint) -> i64 = |entry| entry.alive_until;
    let _: fn(&TruncatedCount) -> &TruncationOrigin = |count| &count.origin;
    let _: Option<HostStateValue> = detail.after.first().map(|(_, value)| value.clone());
    let _ = (
        quiet.endpoints.len(),
        RawEventKind::HostState.is_host_kind(),
    );
    let _: HostStateChange = detail.change;
    review_protocol::types::Detail::HostStateChange(detail)
}

/// The DAI host evidence schemas need no transport dependencies.
pub fn dai_host_schema(
    snapshot: &review_protocol::types::DaiHostSnapshot,
) -> review_protocol::types::DaiHostObservation {
    use review_protocol::types::{
        DaiHostConfig, DaiHostConfirmation, DaiHostConfirmationAck, DaiHostGroupRow,
        DaiHostHardwareRow, DaiHostInterfaceRow, DaiHostListeningPortRow, DaiHostLogonPhase,
        DaiHostLogonWay, DaiHostMemberName, DaiHostObservation, DaiHostObservationAck,
        DaiHostObservationBatch, DaiHostObservationBody, DaiHostOsFamily, DaiHostOsRow,
        DaiHostRecordTime, DaiHostRows, DaiHostSession, DaiHostSnapshotAck, DaiHostSnapshotDigest,
        DaiHostSoftwareRow, DaiHostStatus, DaiHostStatusAck, DaiHostTable, DaiHostTableId,
        DaiHostTicket, DaiHostTimeRange, DaiHostUserRow, DaiObservationKind, HostAccountName,
    };
    let _: fn(&DaiHostConfig) -> &[DaiObservationKind] = |config| &config.kinds;
    let _: fn(&DaiHostObservationBatch) -> &[DaiHostObservation] = |batch| &batch.observations;
    let _: fn(&DaiHostConfirmation) -> &[DaiHostSnapshotDigest] = |argument| &argument.snapshots;
    let _: fn(&DaiHostStatus) -> (&[DaiHostRecordTime], &[DaiHostTimeRange]) =
        |status| (&status.last_record_time, &status.dropped);
    let _: fn(&DaiHostGroupRow) -> Option<&[DaiHostMemberName]> =
        |row| row.member_names.as_deref();
    let _: fn(Vec<DaiHostOsRow>) -> DaiHostRows = DaiHostRows::Os;
    let _: fn(Vec<DaiHostHardwareRow>) -> DaiHostRows = DaiHostRows::Hardware;
    let _: fn(Vec<DaiHostInterfaceRow>) -> DaiHostRows = DaiHostRows::Interface;
    let _: fn(Vec<DaiHostListeningPortRow>) -> DaiHostRows = DaiHostRows::ListeningPort;
    let _: fn(Vec<DaiHostSoftwareRow>) -> DaiHostRows = DaiHostRows::Software;
    let _: fn(Vec<DaiHostUserRow>) -> DaiHostRows = DaiHostRows::User;
    let _ = (
        DaiHostObservationAck::NotExtractor,
        DaiHostSnapshotAck::NotExtractor,
        DaiHostStatusAck::NotExtractor,
        DaiHostTicket::Service,
        DaiHostTable::Os,
    );
    let _ = DaiHostConfirmationAck::Compared {
        need_full: vec![DaiHostTableId {
            endpoint: snapshot.endpoint,
            table: snapshot.rows.table(),
        }],
    };
    DaiHostObservation {
        endpoint: snapshot.endpoint,
        first_seen: snapshot.taken_at,
        last_seen: snapshot.taken_at,
        count: 1,
        body: DaiHostObservationBody::Logon {
            os: DaiHostOsFamily::Linux,
            way: DaiHostLogonWay::Ssh,
            phase: DaiHostLogonPhase::Start,
            account: HostAccountName {
                name: "root".into(),
                domain: None,
                sid: None,
            },
            session: Some(DaiHostSession::Linux {
                boot_id: snapshot.endpoint,
                pid: 1,
            }),
            linked_session: None,
            remote_ip: None,
            time: None,
        },
    }
}

/// The raw-event clustering detection schemas need no transport
/// dependencies.
pub fn clustering_schema(
    detail: review_protocol::types::ClusterNoveltyDetail,
) -> review_protocol::types::Detail {
    use review_protocol::types::{
        ClusterInflowSurgeDetail, ClusterShape, DetectionModel, FarOutlierDetail,
        MAX_REPRESENTATIVES, RepeatedOutlierDetail, RepresentativeEvent,
        SourceConcentratedOutlierDetail,
    };
    let _: fn(&RepeatedOutlierDetail) -> u32 = |detail| detail.rounds;
    let _: fn(&SourceConcentratedOutlierDetail) -> &[RepresentativeEvent] =
        |detail| &detail.representatives;
    let _: fn(&ClusterInflowSurgeDetail) -> &ClusterShape = |detail| &detail.shape;
    let _: fn(&RepresentativeEvent) -> (&str, i64) = |event| (&event.sensor, event.time);
    let _ = FarOutlierDetail::Centroid {
        nearest_cluster_id: None,
        distance: 0.0,
        eps: 1.0,
        top_columns: Vec::new(),
    };
    let _ = (
        MAX_REPRESENTATIVES,
        DetectionModel::RepeatedOutlier,
        DetectionModel::SourceConcentratedOutlier,
        DetectionModel::ClusterNovelty,
        DetectionModel::ClusterInflowSurge,
    );
    review_protocol::types::Detail::ClusterNovelty(detail)
}

/// The neighbor discovery body and the range evidence need no optional feature.
pub fn neighbor_discovery_schema(
    mac: [u8; 6],
    ip: std::net::IpAddr,
) -> (
    review_protocol::types::DaiObservationKind,
    review_protocol::types::DaiObservationBody,
    review_protocol::types::DaiRangeEvidence,
) {
    use review_protocol::types::{
        DaiNeighborClaim, DaiObservationBody, DaiObservationKind, DaiRangeEvidence,
    };
    (
        DaiObservationKind::NeighborDiscovery,
        DaiObservationBody::NeighborDiscovery {
            mac,
            ip,
            vlan: None,
            claim: DaiNeighborClaim::Claimed,
            router: false,
        },
        DaiRangeEvidence::RouterAdvertisement,
    )
}

/// The site map and its lookups need no optional feature.
pub fn site_lookup<'a>(
    map: &'a review_protocol::types::SiteMap,
    policy: &'a review_protocol::types::TimeSeriesGenerationPolicy,
) -> [Option<&'a str>; 3] {
    use review_protocol::types::{
        ChannelSite, DaiChannel, DaiObservation, DaiSensorConfig, DetectionEvent, PolicySiteRow,
        PolicySites, SensorSiteRow, SensorSites,
    };
    let _: fn(&SensorSites) -> &[SensorSiteRow] = |sensor| &sensor.rows;
    let _: fn(&SensorSiteRow) -> &[ChannelSite] = |row| &row.channels;
    let _: fn(&PolicySites) -> &[PolicySiteRow] = |policy| &policy.rows;
    let _: fn(&DaiSensorConfig) -> &[DaiChannel] = |config| &config.channels;
    let _: fn(&DaiObservation) -> Option<&DaiChannel> = |observation| observation.channel.as_ref();
    let _: fn(&DetectionEvent) -> Option<&str> = |event| event.site.as_deref();
    [
        map.site_of("sensor", "0000:3b:00.0", Some(100), 0),
        map.policy_site_of(policy.id, 0),
        policy.site_at(0),
    ]
}

/// The closed periods of a site map and their lookup need no optional feature.
pub fn closed_period_lookup(map: &review_protocol::types::SiteMap) -> bool {
    use review_protocol::types::{SensorClosedPeriod, SiteMap};
    let _: fn(&SiteMap) -> &[SensorClosedPeriod] = |map| &map.closed_periods;
    let _: fn(&SensorClosedPeriod) -> (&str, i64, i64) =
        |period| (&period.sensor, period.start, period.end);
    map.is_closed("sensor", 0, 1)
}

/// The device history of the time-series details and its limit need no
/// optional feature.
pub fn device_history_schema(
    ips: Vec<std::net::IpAddr>,
) -> Option<review_protocol::types::DeviceHistory> {
    use review_protocol::types::{
        DeviceHistory, MAX_OTHER_IPS, TimeOfWeekDeviationDetail, TimeSeriesDetailViolation,
        TimeSeriesFirstSeenDetail, WindowClusterShiftDetail,
    };
    let _: fn(&WindowClusterShiftDetail) -> Option<&DeviceHistory> =
        |detail| detail.device_history.as_ref();
    let _: fn(&TimeOfWeekDeviationDetail) -> Option<&DeviceHistory> =
        |detail| detail.device_history.as_ref();
    let _: fn(&TimeSeriesFirstSeenDetail) -> Option<&DeviceHistory> =
        |detail| detail.device_history.as_ref();
    let _ = TimeSeriesDetailViolation::TooManyOtherIps {
        count: MAX_OTHER_IPS + 1,
    };
    Some(DeviceHistory {
        other_ip_count: 1,
        other_ips: ips,
        shared_adapter: false,
    })
}

/// The networks of a time-series policy and the network part of a series ID need
/// no optional feature.
pub fn policy_network_series(
    policy: &review_protocol::types::TimeSeriesGenerationPolicy,
) -> Vec<Option<String>> {
    use review_protocol::types::{
        HostNetworkGroup, PolicyNetwork, TimeOfWeekDeviationDetail, TimeSeriesDetailViolation,
        decode_network_series, encode_network_series,
    };
    let _: fn(&PolicyNetwork) -> (&str, &HostNetworkGroup) =
        |network| (&network.name, &network.group);
    let _ = |detail: &TimeOfWeekDeviationDetail| detail.range_changed.is_some();
    let _ = [
        TimeSeriesDetailViolation::NetworkWithRelatedIps { count: 1 },
        TimeSeriesDetailViolation::TimeSeriesIdWithoutNetwork,
        TimeSeriesDetailViolation::TimeSeriesNetworkMismatch {
            time_series_network: String::new(),
            network: String::new(),
        },
    ];
    policy
        .owned_networks
        .iter()
        .map(|network| decode_network_series(&encode_network_series(&network.name)))
        .collect()
}

/// The device occupancy request, its answer and its limits need no optional
/// feature.
pub fn device_occupancy_schema(
    ip: std::net::IpAddr,
    answer: &review_protocol::types::DeviceOccupancyAnswer,
) -> (review_protocol::types::DeviceOccupancyRequest, usize) {
    use review_protocol::types::{
        DeviceOccupancies, DeviceOccupancyAnswer, DeviceOccupancyRequest, MAX_DEVICE_OCCUPANCIES,
        MAX_OCCUPANCY_HISTORY_NANOS, MAX_OCCUPANCY_IPS, Occupancy, OccupancyWindow,
    };
    let _: fn(&DeviceOccupancyAnswer) -> (bool, bool, &[DeviceOccupancies]) =
        |answer| (answer.enabled, answer.settled, &answer.devices);
    let _: fn(&DeviceOccupancies) -> (Option<i64>, &[std::net::IpAddr], &[Occupancy], bool) =
        |device| {
            (
                device.ipv6_since,
                &device.fixed_ipv6,
                &device.occupancies,
                device.truncated,
            )
        };
    let _: fn(&Occupancy) -> (bool, &[i64], bool) =
        |occupancy| (occupancy.bound, &occupancy.mixed, occupancy.shared_adapter);
    let _: usize = MAX_OCCUPANCY_IPS + MAX_DEVICE_OCCUPANCIES;
    (
        DeviceOccupancyRequest {
            policy: 1,
            ips: vec![ip],
            window: OccupancyWindow { start: 0, end: 1 },
            history_from: -MAX_OCCUPANCY_HISTORY_NANOS,
        },
        answer.devices.len(),
    )
}

#[cfg(feature = "client")]
pub async fn device_occupancy_request(
    handle: &review_protocol::session::AgentHandle,
    request: &review_protocol::types::DeviceOccupancyRequest,
) -> Result<review_protocol::types::DeviceOccupancyAnswer, review_protocol::session::SessionError>
{
    handle.get_device_occupancies(request).await
}

#[cfg(feature = "client")]
pub async fn site_map_pull(
    handle: &review_protocol::session::AgentHandle,
) -> Result<review_protocol::types::SiteMap, review_protocol::session::SessionError> {
    handle.get_site_map().await
}

#[cfg(feature = "server")]
pub async fn site_map_push(
    handle: &review_protocol::session::ServerHandle,
    map: &review_protocol::types::SiteMap,
) -> Result<(), review_protocol::session::SessionError> {
    handle.send_site_map(map).await
}

/// The detection scenario list, the status report and the detail of the scenario
/// models need no optional feature.
pub fn detection_scenario_schema(
    list: &review_protocol::types::DetectionScenarios,
    detail: review_protocol::types::ScenarioMatchDetail,
) -> (
    review_protocol::types::ScenarioStatusReport,
    [review_protocol::types::Detail; 2],
) {
    use review_protocol::types::{
        Detail, DetectionEventError, DetectionModel, DetectionScenario, EventCategory,
        ScenarioDayCount, ScenarioError, ScenarioGroupBy, ScenarioMatchViolation, ScenarioMethod,
        ScenarioSample, ScenarioState, ScenarioStatus, ScenarioStatusReport,
    };
    let _: fn(&DetectionScenario) -> (Option<EventCategory>, &str) =
        |scenario| (scenario.category, &scenario.rule);
    let _: fn(&ScenarioDayCount) -> (u64, u64) = |day| (day.matched, day.detections);
    let _: fn(&ScenarioSample) -> (Option<std::net::IpAddr>, Option<std::net::IpAddr>) =
        |sample| (sample.source, sample.destination);
    let _ = (
        DetectionModel::ScenarioMatch,
        DetectionModel::PolicyScenarioMatch,
        ScenarioMethod::EventCount,
        ScenarioGroupBy::Pair,
        ScenarioState::On,
        DetectionEventError::InvalidScenarioMatch(ScenarioMatchViolation::NotHostSubject),
    );
    (
        ScenarioStatusReport {
            list_revision: list.revision,
            scenarios: list
                .scenarios
                .iter()
                .map(|scenario| ScenarioStatus {
                    id: scenario.id,
                    revision: scenario.revision,
                    state: scenario.state,
                    error: Some(ScenarioError::Compile(String::new())),
                    days: Vec::new(),
                    samples: Vec::new(),
                })
                .collect(),
        },
        [
            Detail::ScenarioMatch(detail.clone()),
            Detail::PolicyScenarioMatch(detail),
        ],
    )
}

#[cfg(feature = "client")]
pub async fn detection_scenario_pull_and_report(
    handle: &review_protocol::session::AgentHandle,
    report: &review_protocol::types::ScenarioStatusReport,
) -> Result<review_protocol::types::DetectionScenarios, review_protocol::session::SessionError> {
    handle.report_scenario_status(report).await?;
    handle.get_detection_scenarios().await
}

#[cfg(feature = "server")]
pub async fn detection_scenario_push(
    handle: &review_protocol::session::ServerHandle,
    scenarios: &review_protocol::types::DetectionScenarios,
) -> Result<(), review_protocol::session::SessionError> {
    handle.send_detection_scenarios(scenarios).await
}

/// The packet storage, hold and extraction types need no optional feature.
pub fn packet_types(
    status: &review_protocol::types::PacketStorageStatus,
    upload: &review_protocol::types::PacketUploadRequest,
) -> (usize, usize) {
    use review_protocol::types::{
        PacketAddrRange, PacketAvailability, PacketChannel, PacketChannelCoverage,
        PacketConditions, PacketCoverage, PacketExtractionRequest, PacketExtractionResult,
        PacketFile, PacketFilePart, PacketHold, PacketHoldAnswer, PacketJob, PacketJobFailure,
        PacketJobStatus, PacketLosses, PacketPartUrl, PacketPortRange, PacketQueueReason,
        PacketRangeConditions, PacketSegment, PacketSegmentState, PacketSession,
        PacketSessionVlans, PacketStorageRule, PacketTimeRange, PacketUploadUrl,
        UnlistedPacketHold,
    };
    let _: fn(&PacketStorageRule) -> (&PacketChannel, bool) =
        |rule| (&rule.channel, rule.store_all);
    let _: fn(&PacketHold) -> PacketTimeRange = |hold| hold.range;
    let _: fn(&PacketHoldAnswer) -> bool =
        |answer| matches!(answer, PacketHoldAnswer::Refused { .. });
    let _: fn(&UnlistedPacketHold) -> &PacketHold = |unlisted| &unlisted.hold;
    let _: fn(&PacketAvailability) -> &[PacketSegment] = |availability| &availability.segments;
    let _: fn(&PacketSegmentState) -> Option<(PacketCoverage, &[PacketChannelCoverage])> =
        |state| match state {
            PacketSegmentState::Stored {
                other_channels,
                channels,
            } => Some((*other_channels, channels)),
            PacketSegmentState::Stopped => None,
        };
    let _: fn(&PacketExtractionRequest) -> &PacketConditions = |request| &request.conditions;
    let _: fn(&PacketSession) -> Option<PacketSessionVlans> = |session| session.vlans;
    let _: fn(&PacketRangeConditions) -> (&[PacketAddrRange], &[PacketPortRange]) =
        |conditions| (&conditions.hosts, &conditions.ports);
    let _: fn(PacketQueueReason) -> PacketJobStatus = PacketJobStatus::Queued;
    let _: fn(PacketJobFailure) -> PacketJobStatus = PacketJobStatus::Failed;
    let _: fn(&PacketJob) -> &PacketJobStatus = |job| &job.status;
    let _: fn(&PacketExtractionResult) -> (Option<&PacketFile>, PacketLosses) =
        |result| (result.file.as_ref(), result.losses);
    let _: fn(&PacketFile) -> &[PacketFilePart] = |file| &file.parts;
    let _: fn(&PacketPartUrl) -> &PacketUploadUrl = |part| &part.url;
    let _: fn(String) -> PacketUploadUrl = PacketUploadUrl::new;
    let _: fn(&PacketUploadUrl) -> &str = PacketUploadUrl::expose;
    (status.unlisted_holds.len(), upload.parts.len())
}

/// The sensor metrics and the file system list need no optional feature.
pub fn sensor_metrics_schema(
    channel: review_protocol::types::PacketChannel,
    filesystem: &review_protocol::types::node::FilesystemUsage,
) -> review_protocol::types::SensorMetrics {
    use std::time::Duration;

    use review_protocol::types::{
        ChannelMetrics, ChannelStorage, LinkState, PortMetrics, RecordMetrics, SensorMetrics,
        SensorRole, StorageMetrics,
        node::{NodeObservationRequest, NodeObservationResponse},
    };
    let _ = (
        NodeObservationRequest::Filesystems,
        NodeObservationResponse::Filesystems {
            filesystems: vec![filesystem.clone()],
        },
        [SensorRole::Integrated, SensorRole::Collector],
        [LinkState::Up, LinkState::Down],
    );
    SensorMetrics {
        process_start: 0,
        start: 1,
        end: 2,
        length: Duration::from_secs(60),
        age: Duration::ZERO,
        role: SensorRole::Storage,
        ports: vec![PortMetrics {
            input_port: channel.input_port.clone(),
            link: LinkState::Unknown,
            link_down: None,
            link_changes: None,
            rx_packets: None,
            rx_bytes: None,
            ierrors: None,
            imissed: None,
            rx_nombuf: None,
            ring_dropped: 0,
            duplicates: 0,
            excess_vlan_tags: 0,
            unparsed: 0,
            malformed: 0,
            files_not_stored: 0,
        }],
        channels: vec![ChannelMetrics {
            channel: channel.clone(),
            rx_packets: 0,
            rx_bytes: 0,
            ring_dropped: 0,
            stored_packets: 0,
            stored_bytes: 0,
            not_stored_packets: 0,
            storing: true,
        }],
        records: RecordMetrics {
            created: 0,
            unsent: 0,
            not_created: 0,
            pending_memory_percent: None,
            giganto_name: None,
            disconnected: false,
        },
        storage: Some(StorageMetrics {
            path: filesystem.path.clone(),
            device: filesystem.device,
            total_bytes: filesystem.total_bytes,
            used_bytes: filesystem.used_bytes,
            packet_bytes: None,
            expired_file_bytes: None,
            held_bytes: None,
            written_bytes: 0,
            retention_hours: 24,
            first_stored: None,
            oldest_packet: None,
            last_early_deletion: None,
            channels: vec![ChannelStorage { channel, bytes: 0 }],
            unknown_channel_bytes: None,
        }),
    }
}

#[cfg(feature = "client")]
pub async fn sensor_metrics_report(
    handle: &review_protocol::session::AgentHandle,
    metrics: &review_protocol::types::SensorMetrics,
) -> Result<(), review_protocol::session::SessionError> {
    handle.report_sensor_metrics(metrics).await
}

#[cfg(feature = "server")]
pub async fn sensor_channel_push(
    handle: &review_protocol::session::ServerHandle,
    channels: &[review_protocol::types::PacketChannel],
) -> Result<(), review_protocol::session::SessionError> {
    handle.set_sensor_channels(channels).await
}

#[cfg(feature = "client")]
pub async fn endpoint_pulls(
    handle: &review_protocol::session::AgentHandle,
) -> Result<
    (
        review_protocol::types::EngineEndpoints,
        review_protocol::types::QuietEndpoints,
    ),
    review_protocol::session::SessionError,
> {
    Ok((
        handle.get_engine_endpoints().await?,
        handle.get_quiet_endpoints().await?,
    ))
}

#[cfg(feature = "server")]
pub async fn quiet_endpoint_push(
    handle: &review_protocol::session::ServerHandle,
    endpoints: &review_protocol::types::QuietEndpoints,
) -> Result<(), review_protocol::session::SessionError> {
    handle.send_quiet_endpoints(endpoints).await
}
