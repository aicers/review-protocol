//! Handler contract used by [`crate::session::ServerRequestStream::run`].

use std::collections::HashSet;

use crate::types::{
    ColumnStatisticsUpdate, CustomerDataDeletionReport, DaiCursors, DaiExtractorConfig,
    DaiHostConfig, DaiHostConfirmation, DaiHostConfirmationAck, DaiHostObservationAck,
    DaiHostObservationBatch, DaiHostSnapshot, DaiHostSnapshotAck, DaiHostStatus, DaiHostStatusAck,
    DaiObservationBatch, DaiRangeDay, DaiRangeGrant, DaiRangeLate, DaiRangeMark, DaiRangeUnit,
    DaiStoreAck, DataSource, DataSourceKey, DetectionEvent, DetectionScenarios,
    DetectorStatusReport, DeviceOccupancyAnswer, DeviceOccupancyRequest, EndpointSources,
    EndpointSourcesRequest, EngineEndpoints, EngineExclusionReport, HostNetworkGroup,
    IndicatorLists, LabelDb, NetworkListItem, OutlierInfo, QuietEndpoints, ReportedRunState,
    RoundFilterReport, RuleOutlines, ScenarioStatusReport, SensorMetrics, SignatureRules,
    SignatureStatusReport, SiteMap, TimeSeriesGenerationPolicy, TimeSeriesUpdate,
    TrainingFilterReport, UpdateClusterRequest,
};

/// A request handler that can handle a request to the server.
#[async_trait::async_trait]
pub trait Handler {
    async fn report_customer_data_deletion(
        &self,
        _report: &CustomerDataDeletionReport,
    ) -> Result<(), String> {
        Err("not supported".to_string())
    }

    /// Answers request 32, the exclusion-list entries in the order to send them.
    ///
    /// The session layer's request stream calls this only for an agent that
    /// advertised protocol `0.50.0` or later.
    async fn get_exclusion_list(&self, _peer: &str) -> Result<Vec<NetworkListItem>, String> {
        Err("not supported".to_string())
    }

    /// Answers request 33, the watchlist entries in the order to send them.
    ///
    /// The session layer's request stream calls this only for an agent that
    /// advertised protocol `0.50.0` or later.
    async fn get_watchlist(&self, _peer: &str) -> Result<Vec<NetworkListItem>, String> {
        Err("not supported".to_string())
    }

    async fn get_config(&self, _peer: &str) -> Result<String, String> {
        Err("not supported".to_string())
    }

    async fn get_data_source(
        &self,
        _key: &DataSourceKey<'_>,
    ) -> Result<Option<DataSource>, String> {
        Err("not supported".to_string())
    }

    async fn get_indicator(&self, _name: &str) -> Result<HashSet<Vec<String>>, String> {
        Err("not supported".to_string())
    }

    async fn get_internal_network_list(&self, _peer: &str) -> Result<HostNetworkGroup, String> {
        Err("not supported".to_string())
    }

    async fn get_model(&self, _name: &str) -> Result<Vec<u8>, String> {
        Err("not supported".to_string())
    }

    async fn get_model_names(&self) -> Result<Vec<String>, String> {
        Err("not supported".to_string())
    }

    async fn get_outliers(
        &self,
        _model_id: u32,
        _timestamp: i64,
    ) -> Result<Vec<(String, Vec<i64>)>, String> {
        Err("not supported".to_string())
    }

    async fn get_pretrained_model(&self, _name: &str) -> Result<Vec<u8>, String> {
        Err("not supported".to_string())
    }

    async fn get_time_series_generation_policy_list(
        &self,
        _peer: &str,
    ) -> Result<Vec<TimeSeriesGenerationPolicy>, String> {
        Err("not supported".to_string())
    }

    async fn get_labeldb_patterns(
        &self,
        _db_names: &[(&str, &str)],
    ) -> Result<Vec<(String, Option<LabelDb>)>, String> {
        Err("not supported".to_string())
    }

    async fn get_tor_exit_node_list(&self) -> Result<Vec<String>, String> {
        Err("not supported".to_string())
    }

    async fn get_trusted_domain_list(&self) -> Result<Vec<String>, String> {
        Err("not supported".to_string())
    }

    async fn get_trusted_user_agent_list(&self) -> Result<Vec<String>, String> {
        Err("not supported".to_string())
    }

    async fn insert_column_statistics(
        &self,
        _statistics: &[ColumnStatisticsUpdate],
        _model_id: u32,
        _batch_ts: i64,
    ) -> Result<(), String> {
        Err("not supported".to_string())
    }

    async fn insert_data_source(&self, _data_source: &DataSource) -> Result<u32, String> {
        Err("not supported".to_string())
    }

    /// Handles request 13, the detection events of `model_id` in `round`.
    ///
    /// `events` holds every decodable event of the request, in order, as
    /// decoded: the dispatcher does not call
    /// [`DetectionEvent::validate`], so an event that fails it reaches this
    /// method with the others.
    async fn insert_detection_events(
        &self,
        _model_id: u32,
        _round: u32,
        _events: &[DetectionEvent],
    ) -> Result<(), String> {
        Err("not supported".to_string())
    }

    async fn insert_model(&self, _model: &[u8]) -> Result<u32, String> {
        Err("not supported".to_string())
    }

    async fn insert_time_series(
        &self,
        _time_series: &[TimeSeriesUpdate],
        _model_id: u32,
        _batch_ts: i64,
    ) -> Result<(), String> {
        Err("not supported".to_string())
    }

    async fn remove_model(&self, _name: &str) -> Result<(), String> {
        Err("not supported".to_string())
    }

    async fn renew_certificate(&self, _peer: &str) -> Result<(String, String), String> {
        Err("not supported".to_string())
    }

    async fn update_clusters(
        &self,
        _input: &[UpdateClusterRequest],
        _model_id: u32,
    ) -> Result<(), String> {
        Err("not supported".to_string())
    }

    async fn update_model(&self, _model: &[u8]) -> Result<u32, String> {
        Err("not supported".to_string())
    }

    async fn update_outliers(
        &self,
        _outliers: &[OutlierInfo],
        _model_id: u32,
        _timestamp: i64,
    ) -> Result<(), String> {
        Err("not supported".to_string())
    }

    /// Answers request 45, the DAI extractor configuration for the
    /// `sensors` agent `peer` takes.
    ///
    /// A list that is exactly `["all"]` stands for every sensor that belongs
    /// to a customer. Otherwise the answer covers only the named sensors that
    /// belong to a customer; other names are left out, not reported as
    /// errors. See [`DaiExtractorConfig`] for what the answer holds.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or the
    /// manager refuses it.
    async fn get_dai_extractor_config(
        &self,
        _peer: &str,
        _sensors: &[String],
    ) -> Result<DaiExtractorConfig, String> {
        Err("not supported".to_string())
    }

    /// Answers request 46, the DAI read cursors for the `sensors` agent
    /// `peer` takes.
    ///
    /// The sensor list is read as for
    /// [`get_dai_extractor_config`](Self::get_dai_extractor_config). See
    /// [`DaiCursors`] for what the answer holds. No cursor entry is returned
    /// for a kind disabled for the sensor's customer. An agent sends no slot
    /// for a (sensor, kind) without a cursor entry.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or the
    /// manager refuses it.
    async fn get_dai_cursors(
        &self,
        _peer: &str,
        _sensors: &[String],
    ) -> Result<DaiCursors, String> {
        Err("not supported".to_string())
    }

    /// Accepts request 47, one part of one send of the observations of a
    /// slot from agent `peer`.
    ///
    /// The batch is taken by value, so it can be handed to another task
    /// without a copy. The metadata of a send, `last_record_time`,
    /// `late_slots`, `reextract_mark`, `lost_before`, `counted_from`,
    /// `left_out` and `left_out_one_device`, is the same in all its parts. See
    /// [`DaiObservationBatch`] for the rules the manager applies to a batch and
    /// [`DaiStoreAck`] for the answers.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or the
    /// manager refuses it.
    async fn send_dai_observations(
        &self,
        _peer: &str,
        _batch: DaiObservationBatch,
    ) -> Result<DaiStoreAck, String> {
        Err("not supported".to_string())
    }

    /// Answers request 48, starting a round of range day `unit` for agent
    /// `peer`, which holds `restore_generation`.
    ///
    /// A grant raises the unit's version and grants a lease with a fresh
    /// random lease token. See [`DaiRangeGrant`] for the answers.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or the
    /// manager refuses it.
    async fn begin_dai_range_day(
        &self,
        _peer: &str,
        _unit: &DaiRangeUnit,
        _restore_generation: u64,
    ) -> Result<DaiRangeGrant, String> {
        Err("not supported".to_string())
    }

    /// Answers request 49, renewing the lease `lease_token` on range day
    /// `unit` for agent `peer`.
    ///
    /// Answers the new lease end, in nanoseconds since the UNIX epoch, or
    /// `None` when the token is no longer the unit's current one, and the
    /// agent stops.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or the
    /// manager refuses it.
    async fn renew_dai_range_day(
        &self,
        _peer: &str,
        _unit: &DaiRangeUnit,
        _lease_token: u64,
    ) -> Result<Option<i64>, String> {
        Err("not supported".to_string())
    }

    /// Accepts request 50, the counts of a range day from agent `peer`.
    ///
    /// The day is taken by value, so it can be handed to another task
    /// without a copy. The answer is [`DaiStoreAck::Stored`] also for a
    /// result from a superseded lease, which the manager discards; see
    /// [`DaiRangeDay`].
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or the
    /// manager refuses it.
    async fn send_dai_range_day(
        &self,
        _peer: &str,
        _day: DaiRangeDay,
    ) -> Result<DaiStoreAck, String> {
        Err("not supported".to_string())
    }

    /// Accepts request 51, the late range days and subnets agent `peer`
    /// reports, and answers the marks assigned to `late_days`.
    ///
    /// `late_subnets` are recorded without a mark; see [`DaiRangeLate`].
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or the
    /// manager refuses it, for example when the restore generation differs.
    /// An error means nothing was recorded, and the agent calls
    /// `get_dai_cursors` again before reporting.
    async fn report_dai_range_late(
        &self,
        _peer: &str,
        _late: &DaiRangeLate,
    ) -> Result<Vec<DaiRangeMark>, String> {
        Err("not supported".to_string())
    }

    /// Answers request 61, the DAI host evidence configuration for agent
    /// `peer`, taking or renewing the extractor role for it.
    ///
    /// The role is granted for 3 minutes, and an agent calls once a minute.
    /// Only one agent per customer holds it. See [`DaiHostConfig`] for what
    /// the answer holds.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or the
    /// manager refuses it.
    async fn get_dai_host_config(&self, _peer: &str) -> Result<DaiHostConfig, String> {
        Err("not supported".to_string())
    }

    /// Accepts request 62, one part of one send of host observations from
    /// agent `peer`.
    ///
    /// The batch is taken by value, so it can be handed to another task
    /// without a copy. A part is stored on its own, and a repeat, which keeps
    /// the `send_id`, is not counted twice. See [`DaiHostObservationBatch`]
    /// for the rules of a batch and [`DaiHostObservationAck`] for the answers.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or the
    /// manager refuses it.
    async fn send_dai_host_observations(
        &self,
        _peer: &str,
        _batch: DaiHostObservationBatch,
    ) -> Result<DaiHostObservationAck, String> {
        Err("not supported".to_string())
    }

    /// Accepts request 63, one part of a snapshot of a host state table from
    /// agent `peer`.
    ///
    /// The snapshot is taken by value, so it can be handed to another task
    /// without a copy. The stored table is updated once all parts arrived. See
    /// [`DaiHostSnapshot`] for the rules of a snapshot and
    /// [`DaiHostSnapshotAck`] for the answers.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or the
    /// manager refuses it.
    async fn send_dai_host_snapshot(
        &self,
        _peer: &str,
        _snapshot: DaiHostSnapshot,
    ) -> Result<DaiHostSnapshotAck, String> {
        Err("not supported".to_string())
    }

    /// Answers request 64, which of the snapshots agent `peer` confirms the
    /// manager needs in full.
    ///
    /// Those are the tables whose hash differs from the stored one or that are
    /// not stored. See [`DaiHostConfirmation`] and [`DaiHostConfirmationAck`].
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or the
    /// manager refuses it.
    async fn confirm_dai_host_snapshots(
        &self,
        _peer: &str,
        _confirmation: &DaiHostConfirmation,
    ) -> Result<DaiHostConfirmationAck, String> {
        Err("not supported".to_string())
    }

    /// Accepts request 65, how far agent `peer` got with a customer's host
    /// evidence.
    ///
    /// The agent clears its list of dropped ranges once it is answered
    /// [`DaiHostStatusAck::Stored`]. See [`DaiHostStatus`].
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or the
    /// manager refuses it.
    async fn send_dai_host_status(
        &self,
        _peer: &str,
        _status: &DaiHostStatus,
    ) -> Result<DaiHostStatusAck, String> {
        Err("not supported".to_string())
    }

    /// Accepts the model a run of the Unsupervised Engine `peer` produced.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or the
    /// Central Manager refuses it.
    async fn upload_run_model(
        &self,
        _peer: &str,
        _run_id: u32,
        _model: &[u8],
    ) -> Result<(), String> {
        Err("not supported".to_string())
    }

    /// Records the state the Unsupervised Engine `peer` reports for a run.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or the
    /// Central Manager refuses it.
    async fn report_run(
        &self,
        _peer: &str,
        _run_id: u32,
        _state: ReportedRunState,
        _reason: Option<&str>,
    ) -> Result<(), String> {
        Err("not supported".to_string())
    }

    /// Records the runs the Unsupervised Engine `peer` still has.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or the
    /// Central Manager refuses it.
    async fn report_active_runs(&self, _peer: &str, _run_ids: &[u32]) -> Result<(), String> {
        Err("not supported".to_string())
    }

    /// Records the status the Unsupervised Engine `peer` reports for a
    /// detector.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or the
    /// Central Manager refuses it.
    async fn report_detector_status(
        &self,
        _peer: &str,
        _report: &DetectorStatusReport,
    ) -> Result<(), String> {
        Err("not supported".to_string())
    }

    /// Records the raw events the Semi-supervised Engine `peer` skipped
    /// before detection because they matched an exclusion-list entry, counted
    /// per entry and UTC date.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or the
    /// Central Manager refuses it.
    async fn report_exclusion_counts(
        &self,
        _peer: &str,
        _report: &EngineExclusionReport,
    ) -> Result<(), String> {
        Err("not supported".to_string())
    }

    /// Resolves endpoint sources at training start or before an analysis round.
    ///
    /// `REview` must restrict the request to the authenticated `peer`'s instance
    /// and current node customer. See [`EndpointSourcesRequest`],
    /// [`EndpointSources`], [`TrainingFilterReport`] and [`RoundFilterReport`]
    /// for scope, OS, ordering and timestamp obligations; dispatch validates none.
    /// # Errors
    /// Returns `not supported` by default, or a manager refusal.
    async fn get_endpoint_sources(
        &self,
        _peer: &str,
        _request: &EndpointSourcesRequest,
    ) -> Result<EndpointSources, String> {
        Err("not supported".to_string())
    }

    /// Reports training filter counts before model upload.
    ///
    /// `REview` must restrict the request to the authenticated `peer`'s instance
    /// and current node customer. See [`EndpointSourcesRequest`],
    /// [`EndpointSources`], [`TrainingFilterReport`] and [`RoundFilterReport`]
    /// for scope, OS, ordering and timestamp obligations; dispatch validates none.
    /// # Errors
    /// Returns `not supported` by default, or a manager refusal.
    async fn report_training_filter(
        &self,
        _peer: &str,
        _run_id: u32,
        _report: &TrainingFilterReport,
    ) -> Result<(), String> {
        Err("not supported".to_string())
    }

    /// Reports endpoint-scope round filter counts after its status report.
    ///
    /// `REview` must restrict the request to the authenticated `peer`'s instance
    /// and current node customer. See [`EndpointSourcesRequest`],
    /// [`EndpointSources`], [`TrainingFilterReport`] and [`RoundFilterReport`]
    /// for scope, OS, ordering and timestamp obligations; dispatch validates none.
    /// # Errors
    /// Returns `not supported` by default, or a manager refusal.
    async fn report_round_filter(
        &self,
        _peer: &str,
        _detector_id: i32,
        _model: &str,
        _report: &RoundFilterReport,
    ) -> Result<(), String> {
        Err("not supported".to_string())
    }

    /// Answers request 56, the signature rule sets the Semi-supervised Engine
    /// `peer` pulls.
    ///
    /// `known_revision` is the revision of the rule sets the engine has, if
    /// any. The manager answers `None` when `known_revision` is its current
    /// revision, and the current rule sets otherwise.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or the
    /// Central Manager refuses it.
    async fn get_signature_rules(
        &self,
        _peer: &str,
        _known_revision: Option<u64>,
    ) -> Result<Option<SignatureRules>, String> {
        Err("not supported".to_string())
    }

    /// Answers a pull of rule outlines for the calling engine.
    /// Returns `None` when the known revision is current, or the complete
    /// snapshot otherwise.
    ///
    /// # Errors
    /// Returns an error if unsupported or refused by the manager.
    async fn get_rule_outlines(
        &self,
        _peer: &str,
        _known_revision: Option<u64>,
    ) -> Result<Option<RuleOutlines>, String> {
        Err("not supported".to_string())
    }

    /// Answers request 58 with the complete indicator list set for engine `peer`.
    ///
    /// `known_revision` is the revision of the list set the engine has, if
    /// any. The manager answers `None` when `known_revision` is its current
    /// revision, and the current list set otherwise. A missing known revision
    /// requests the full set, including an empty set that removes all lists.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or the
    /// Central Manager refuses it.
    async fn get_indicator_lists(
        &self,
        _peer: &str,
        _known_revision: Option<u64>,
    ) -> Result<Option<IndicatorLists>, String> {
        Err("not supported".to_string())
    }

    /// Answers request `GetEngineEndpoints` with the endpoints engine node
    /// `peer` serves, each with its id and its policy Sysmon configuration
    /// digests.
    ///
    /// The manager answers an entry for each endpoint of the calling engine
    /// node's current customer that is not revoked and has a last-received
    /// record, and an empty list when the node has no applied profile. See
    /// [`crate::types::EngineEndpoint`] for what the digests hold.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or the
    /// Central Manager refuses it.
    async fn get_engine_endpoints(&self, _peer: &str) -> Result<EngineEndpoints, String> {
        Err("not supported".to_string())
    }

    /// Answers request `GetQuietEndpoints` with the complete current quiet
    /// endpoint list for engine node `peer`, without a revision.
    ///
    /// The list is never a difference; each entry's `alive_until` is the
    /// latest liveness the manager observed for the endpoint.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or the
    /// Central Manager refuses it.
    async fn get_quiet_endpoints(&self, _peer: &str) -> Result<QuietEndpoints, String> {
        Err("not supported".to_string())
    }

    /// Answers request `GetSiteMap` with the complete current site map of the
    /// customer the node of agent `peer` belongs to.
    ///
    /// The map is empty for an engine that belongs to no customer. See
    /// [`SiteMap`] for the contract it follows.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or the
    /// Central Manager refuses it.
    async fn get_site_map(&self, _peer: &str) -> Result<SiteMap, String> {
        Err("not supported".to_string())
    }

    /// Answers request `GetDeviceOccupancies` with the devices that used the
    /// asked IPs in the window of a time series policy, and what else they
    /// used.
    ///
    /// The manager takes the customer from the node of agent `peer`, and only
    /// the Semi-supervised Engine and the Unsupervised Engine may call it. See
    /// [`DeviceOccupancyRequest`] for the limits and [`DeviceOccupancyAnswer`]
    /// for the contract of the answer; dispatch validates neither.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or the
    /// Central Manager refuses it: the policy belongs to another customer, the
    /// customer's data is being deleted, or a limit on `ips` or `history_from`
    /// is exceeded.
    async fn get_device_occupancies(
        &self,
        _peer: &str,
        _request: &DeviceOccupancyRequest,
    ) -> Result<DeviceOccupancyAnswer, String> {
        Err("not supported".to_string())
    }

    /// Answers request `GetDetectionScenarios` with the complete current
    /// detection scenario list of the customer the node of engine `peer`
    /// currently belongs to.
    ///
    /// A customer without a stored list has revision 0 and no scenarios. See
    /// [`DetectionScenarios`] for the contract the list follows.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or the
    /// Central Manager refuses it.
    async fn get_detection_scenarios(&self, _peer: &str) -> Result<DetectionScenarios, String> {
        Err("not supported".to_string())
    }

    /// Records the detection scenario status the Semi-supervised Engine `peer`
    /// reports with request `ReportScenarioStatus`.
    ///
    /// An engine reports when it has applied a list and every 10 minutes, and
    /// the manager keeps the last report of each engine. See
    /// [`ScenarioStatusReport`] for the contract; dispatch does not validate it.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or the
    /// Central Manager refuses it.
    async fn report_scenario_status(
        &self,
        _peer: &str,
        _report: &ScenarioStatusReport,
    ) -> Result<(), String> {
        Err("not supported".to_string())
    }

    /// Stores what the sensor `peer` counted and measured in one minute, which
    /// it reports with request `ReportSensorMetrics`.
    ///
    /// The sensor drops a message only after a successful answer and sends it
    /// again after any error. While the manager cannot store, it therefore
    /// answers with an error. The same message can arrive twice: two messages of
    /// one sensor with the same `process_start` and `end` are the same, and the
    /// manager answers a repeated one with success. See [`SensorMetrics`] for
    /// the contract; dispatch does not validate it.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or the
    /// Central Manager cannot store the message.
    async fn report_sensor_metrics(
        &self,
        _peer: &str,
        _metrics: &SensorMetrics,
    ) -> Result<(), String> {
        Err("not supported".to_string())
    }

    /// Records the matching, queue-drop and script-content status the
    /// Semi-supervised Engine `peer` reports with request 57.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or the
    /// Central Manager refuses it.
    async fn report_signature_status(
        &self,
        _peer: &str,
        _report: &SignatureStatusReport,
    ) -> Result<(), String> {
        Err("not supported".to_string())
    }
}
