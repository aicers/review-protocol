//! Server handler traits and node operation outcomes.
//!
//! Accept agents with [`crate::session::ServerListener`], admit their verified
//! identity and authorization policy, and run request streams with
//! [`crate::session::ServerRequestStream::run`]. Detection event streams use
//! [`crate::session::DetectionEventReceiver::run`] and [`DetectionEventStreamHandler`].

#[cfg(feature = "server")]
mod handler;
#[cfg(feature = "server")]
pub mod node;
#[cfg(feature = "server")]
use std::io;

#[cfg(any(feature = "client", feature = "server"))]
use num_enum::{FromPrimitive, IntoPrimitive};

#[cfg(feature = "server")]
pub use self::handler::Handler;
#[cfg(feature = "server")]
use crate::types::DetectionEvent;

/// Trait for handling incoming detection events from unidirectional streams
///
/// This trait provides a standardized interface for processing detection
/// events received from unidirectional streams, abstracting away
/// protocol-level details.
#[cfg(feature = "server")]
#[async_trait::async_trait]
pub trait DetectionEventStreamHandler {
    /// Handles a single detection event
    ///
    /// Called for each successfully deserialized `DetectionEvent` received
    /// from the unidirectional stream. The event is delivered as decoded,
    /// without [`DetectionEvent::validate`]; a handler that needs the rules
    /// checked calls it and decides what to do with an event that fails.
    ///
    /// # Arguments
    /// * `event` - The deserialized `DetectionEvent`
    ///
    /// # Returns
    /// * `Ok(())` - Continue processing messages
    /// * `Err(msg)` - Stop processing and return error
    ///
    /// # Errors
    ///
    /// This function will return an error if:
    /// * The event processing logic fails
    /// * The handler determines the event is invalid or cannot be processed
    /// * Any downstream processing of the event fails
    async fn handle_detection_event(&mut self, event: DetectionEvent) -> io::Result<()>;

    /// Called when the stream ends normally
    ///
    /// This is called when the peer closes the stream gracefully
    /// (EOF received). Default implementation does nothing.
    ///
    /// # Errors
    ///
    /// This function will return an error if:
    /// * Cleanup operations fail
    /// * Final processing steps cannot be completed
    async fn on_stream_end(&mut self) -> io::Result<()> {
        Ok(())
    }

    /// Called when an error occurs during stream processing
    ///
    /// This includes deserialization errors, network errors, etc.
    /// The handler can decide whether to treat the error as fatal:
    /// return `Ok(())` to continue processing subsequent messages, or
    /// `Err(_)` to stop the stream and propagate the error to the
    /// caller of [`crate::session::DetectionEventReceiver::run`].
    ///
    /// The default implementation is a no-op; the library does not
    /// log on the application's behalf. Override this method to wire
    /// stream-level errors into your own logging or metrics.
    ///
    /// # Arguments
    /// * `error` - Description of the error that occurred
    async fn on_error(&mut self, _error: &str) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(any(feature = "client", feature = "server"))]
pub(crate) const AUTHORIZATION_DENIED: &str = "authorization denied";
#[cfg(feature = "server")]
pub(crate) const UNKNOWN_REQUEST_CODE: &str = "unknown request code";

/// Numeric representation of the message types that a server should handle.
#[cfg(any(feature = "client", feature = "server"))]
#[derive(Clone, Copy, Debug, Eq, FromPrimitive, IntoPrimitive, PartialEq)]
#[repr(u32)]
pub(crate) enum RequestCode {
    GetDataSource = 0,
    GetIndicator = 1,
    GetMaxEventIdNum = 2,
    GetModel = 3,
    GetModelNames = 4,
    InsertColumnStatistics = 5,
    InsertModel = 6,
    InsertTimeSeries = 7,
    RemoveModel = 8,
    RemoveOutliers = 9,
    UpdateClusters = 10,
    UpdateModel = 11,
    UpdateOutliers = 12,
    InsertDetectionEvents = 13,
    GetDataSourceList = 14,
    GetLabelDbPatterns = 15,
    InsertDataSource = 20,
    RenewCertificate = 23,
    GetTrustedDomainList = 24,
    GetOutliers = 25,
    GetTorExitNodeList = 26,
    GetInternalNetworkList = 31,
    GetExclusionList = 32,
    GetWatchlist = 33,
    GetPretrainedModel = 34,
    GetTrustedUserAgentList = 35,
    GetConfig = 36,
    // 37 and 38 were `UpdateHostOpenedPorts` and `UpdateHostOsAgents`,
    // retired in protocol 0.51.0. They decode as `Unknown`, so an agent that
    // still sends them gets the unknown-code answer. Never reuse them: an
    // older agent would have its host report read as another request.
    GetTimeSeriesGenerationPolicyList = 39,
    ReportCustomerDataDeletion = 40,
    UploadRunModel = 41,
    ReportRun = 42,
    ReportActiveRuns = 43,
    ReportDetectorStatus = 44,
    GetDaiExtractorConfig = 45,
    GetDaiCursors = 46,
    SendDaiObservations = 47,
    BeginDaiRangeDay = 48,
    RenewDaiRangeDay = 49,
    SendDaiRangeDay = 50,
    ReportDaiRangeLate = 51,
    ReportExclusionCounts = 52,
    /// Resolves training/round endpoint sources for the authenticated instance
    /// and current node customer, never a caller-supplied scope or OS.
    /// See [`crate::types::EndpointSourcesRequest`] and [`crate::types::EndpointSources`].
    GetEndpointSources = 53,
    /// Reports collection-mode and OS filter counts before model upload.
    /// See [`crate::types::TrainingFilterReport`] for caller and ordering obligations.
    ReportTrainingFilter = 54,
    /// Reports endpoint-scope filter counts after the corresponding detector
    /// status, with its exact completion timestamp to reject stale reports.
    /// See [`crate::types::RoundFilterReport`] for caller and count obligations.
    ReportRoundFilter = 55,
    /// Pulls the signature rule sets. The argument is the revision the engine
    /// knows, if any; the manager answers `None` when it is the manager's
    /// current revision and the current rule sets otherwise.
    GetSignatureRules = 56,
    /// Reports a Semi-supervised Engine's shared rule and indicator status,
    /// queue drops, and partial or missing endpoint script content.
    ReportSignatureStatus = 57,
    /// Pulls the complete current list set, or `None` for the known revision.
    GetIndicatorLists = 58,
    /// Pulls the endpoints of the calling engine node's current customer.
    /// See [`crate::types::EngineEndpoints`].
    GetEngineEndpoints = 59,
    /// Pulls the complete current quiet endpoint list, without a revision.
    /// See [`crate::types::QuietEndpoints`].
    GetQuietEndpoints = 60,
    /// Pulls the host evidence configuration and takes or renews the extractor
    /// role. See [`crate::types::DaiHostConfig`].
    GetDaiHostConfig = 61,
    /// Sends one part of a host observation batch.
    /// See [`crate::types::DaiHostObservationBatch`].
    SendDaiHostObservations = 62,
    /// Sends one part of a host state table snapshot.
    /// See [`crate::types::DaiHostSnapshot`].
    SendDaiHostSnapshot = 63,
    /// Asks which snapshots the manager needs in full.
    /// See [`crate::types::DaiHostConfirmation`].
    ConfirmDaiHostSnapshots = 64,
    /// Reports how far host evidence was extracted and stored.
    /// See [`crate::types::DaiHostStatus`].
    SendDaiHostStatus = 65,
    /// Pulls the complete current site map of the customer the calling agent's
    /// node belongs to. See [`crate::types::SiteMap`].
    GetSiteMap = 66,
    /// Asks which devices used some IPs in the window of a time series policy,
    /// and what else they used.
    /// See [`crate::types::DeviceOccupancyRequest`].
    GetDeviceOccupancies = 67,
    /// Pulls the complete current detection scenario list of the customer the
    /// calling engine's node belongs to.
    /// See [`crate::types::DetectionScenarios`].
    GetDetectionScenarios = 68,
    /// Reports the status of a Semi-supervised Engine's detection scenarios.
    /// See [`crate::types::ScenarioStatusReport`].
    ReportScenarioStatus = 69,
    /// Reports what a sensor counted and measured in one minute.
    /// See [`crate::types::SensorMetrics`].
    ReportSensorMetrics = 70,

    /// Pulls rule outlines, with the known revision as `Option<u64>`.
    /// Returns `None` for the current revision, otherwise the complete snapshot.
    GetRuleOutlines = 71,

    /// Unknown request
    #[num_enum(default)]
    Unknown = u32::MAX,
}

#[cfg(all(test, any(feature = "client", feature = "server")))]
mod request_code_tests {
    use num_enum::FromPrimitive;

    use super::RequestCode;

    #[test]
    fn customer_data_deletion_report_uses_code_40() {
        assert_eq!(u32::from(RequestCode::ReportCustomerDataDeletion), 40);
        assert_eq!(
            RequestCode::from_primitive(40),
            RequestCode::ReportCustomerDataDeletion
        );
    }

    #[test]
    fn unsupervised_engine_report_codes() {
        let cases = [
            (RequestCode::UploadRunModel, 41),
            (RequestCode::ReportRun, 42),
            (RequestCode::ReportActiveRuns, 43),
            (RequestCode::ReportDetectorStatus, 44),
        ];
        for (code, num) in cases {
            assert_eq!(u32::from(code), num);
            assert_eq!(RequestCode::from_primitive(num), code);
        }
    }

    #[test]
    fn semi_supervised_engine_report_codes() {
        assert_eq!(u32::from(RequestCode::ReportExclusionCounts), 52);
        assert_eq!(
            RequestCode::from_primitive(52),
            RequestCode::ReportExclusionCounts
        );
    }

    #[test]
    fn signature_request_codes() {
        let cases = [
            (RequestCode::GetSignatureRules, 56),
            (RequestCode::GetRuleOutlines, 71),
            (RequestCode::ReportSignatureStatus, 57),
            (RequestCode::GetIndicatorLists, 58),
        ];
        for (code, num) in cases {
            assert_eq!(u32::from(code), num);
            assert_eq!(RequestCode::from_primitive(num), code);
        }
    }

    #[test]
    fn engine_endpoint_request_codes() {
        for (code, num) in [
            (RequestCode::GetEngineEndpoints, 59),
            (RequestCode::GetQuietEndpoints, 60),
        ] {
            assert_eq!(u32::from(code), num);
            assert_eq!(RequestCode::from_primitive(num), code);
        }
        // Gaps below the highest code stay unknown.
        for num in [16, 17, 18, 19, 21, 22, 27, 28, 29, 30, 37, 38] {
            assert_eq!(
                RequestCode::from_primitive(num),
                RequestCode::Unknown,
                "{num}"
            );
        }
    }

    #[test]
    fn site_map_request_code() {
        assert_eq!(u32::from(RequestCode::GetSiteMap), 66);
        assert_eq!(RequestCode::from_primitive(66), RequestCode::GetSiteMap);
    }

    #[test]
    fn device_occupancy_request_code() {
        assert_eq!(u32::from(RequestCode::GetDeviceOccupancies), 67);
        assert_eq!(
            RequestCode::from_primitive(67),
            RequestCode::GetDeviceOccupancies
        );
    }

    #[test]
    fn detection_scenario_request_codes() {
        for (code, num) in [
            (RequestCode::GetDetectionScenarios, 68),
            (RequestCode::ReportScenarioStatus, 69),
        ] {
            assert_eq!(u32::from(code), num);
            assert_eq!(RequestCode::from_primitive(num), code);
        }
    }

    #[test]
    fn sensor_metrics_request_code() {
        assert_eq!(u32::from(RequestCode::ReportSensorMetrics), 70);
        assert_eq!(
            RequestCode::from_primitive(70),
            RequestCode::ReportSensorMetrics
        );
        assert_eq!(
            RequestCode::from_primitive(71),
            RequestCode::GetRuleOutlines
        );
        assert_eq!(RequestCode::from_primitive(72), RequestCode::Unknown);
    }

    #[test]
    fn endpoint_request_codes() {
        for (code, num) in [
            (RequestCode::GetEndpointSources, 53),
            (RequestCode::ReportTrainingFilter, 54),
            (RequestCode::ReportRoundFilter, 55),
        ] {
            assert_eq!(u32::from(code), num);
            assert_eq!(RequestCode::from_primitive(num), code);
        }
    }

    #[test]
    fn network_list_codes() {
        assert_eq!(u32::from(RequestCode::GetExclusionList), 32);
        assert_eq!(u32::from(RequestCode::GetWatchlist), 33);
        assert_eq!(
            RequestCode::from_primitive(32),
            RequestCode::GetExclusionList
        );
        assert_eq!(RequestCode::from_primitive(33), RequestCode::GetWatchlist);
    }

    #[test]
    fn dai_request_codes() {
        let cases = [
            (RequestCode::GetDaiExtractorConfig, 45),
            (RequestCode::GetDaiCursors, 46),
            (RequestCode::SendDaiObservations, 47),
            (RequestCode::BeginDaiRangeDay, 48),
            (RequestCode::RenewDaiRangeDay, 49),
            (RequestCode::SendDaiRangeDay, 50),
            (RequestCode::ReportDaiRangeLate, 51),
        ];
        for (code, num) in cases {
            assert_eq!(u32::from(code), num);
            assert_eq!(RequestCode::from_primitive(num), code);
        }
    }

    #[test]
    fn dai_host_request_codes() {
        let cases = [
            (RequestCode::GetDaiHostConfig, 61),
            (RequestCode::SendDaiHostObservations, 62),
            (RequestCode::SendDaiHostSnapshot, 63),
            (RequestCode::ConfirmDaiHostSnapshots, 64),
            (RequestCode::SendDaiHostStatus, 65),
        ];
        for (code, num) in cases {
            assert_eq!(u32::from(code), num);
            assert_eq!(RequestCode::from_primitive(num), code);
        }
    }

    /// The retired host report requests decode as unknown codes.
    #[test]
    fn retired_host_report_codes_are_unknown() {
        assert_eq!(RequestCode::from_primitive(37), RequestCode::Unknown);
        assert_eq!(RequestCode::from_primitive(38), RequestCode::Unknown);
    }
}
