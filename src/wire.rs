//! `REview` request envelope; bincode standard bodies follow an LE fixed-width code.
use serde::Serialize;

#[derive(Serialize)]
pub(crate) struct Request<T> {
    code: [u8; 4],
    payload: T,
}

pub(crate) fn request<T>(code: u32, payload: T) -> Request<T> {
    Request {
        code: code.to_le_bytes(),
        payload,
    }
}

/// The text of the error frame that answers request `code` when its
/// arguments cannot be decoded.
///
/// It is fixed apart from the code, deliberately: the decode error can
/// quote the offending value, and the body can carry material such as
/// [`BootstrapMaterial`](crate::types::node::BootstrapMaterial) whose
/// `Debug` this crate redacts, while the manager logs what it receives.
pub(crate) fn undecodable_args_message(code: u32) -> String {
    format!(
        "request code {code}: the arguments could not be decoded; the manager and the agent may \
         be built against different review-protocol releases"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn agent_request_code_snapshots() {
        for (code, expected) in [
            (crate::client::RequestCode::DnsStart, 1_u32),
            (crate::client::RequestCode::DnsStop, 2_u32),
            (crate::client::RequestCode::Reboot, 4_u32),
            (crate::client::RequestCode::ReloadConfig, 6_u32),
            (crate::client::RequestCode::ReloadTi, 5_u32),
            (crate::client::RequestCode::ResourceUsage, 7_u32),
            (crate::client::RequestCode::TorExitNodeList, 8_u32),
            (
                crate::client::RequestCode::TimeSeriesGenerationPolicyList,
                9_u32,
            ),
            (crate::client::RequestCode::ReloadFilterRule, 10_u32),
            (crate::client::RequestCode::UpdateConfig, 12_u32),
            (
                crate::client::RequestCode::DeleteTimeSeriesGenerationPolicy,
                13_u32,
            ),
            (crate::client::RequestCode::InternalNetworkList, 14_u32),
            (crate::client::RequestCode::ExclusionList, 15_u32),
            (crate::client::RequestCode::Watchlist, 16_u32),
            (crate::client::RequestCode::EchoRequest, 17_u32),
            (crate::client::RequestCode::TrustedUserAgentList, 18_u32),
            (crate::client::RequestCode::TrustedDomainList, 0_u32),
            (crate::client::RequestCode::ProcessList, 19_u32),
            (crate::client::RequestCode::SemiSupervisedModels, 20_u32),
            (crate::client::RequestCode::Shutdown, 21_u32),
            (crate::client::RequestCode::DeleteCustomerData, 22_u32),
            (crate::client::RequestCode::NodeService, 100_u32),
            (crate::client::RequestCode::NodeNetworkInterface, 101_u32),
            (crate::client::RequestCode::NodeHostname, 102_u32),
            (crate::client::RequestCode::NodeTimeSync, 103_u32),
            (crate::client::RequestCode::NodeLogging, 104_u32),
            (crate::client::RequestCode::NodeRemoteAccess, 105_u32),
            (crate::client::RequestCode::NodePower, 106_u32),
            (crate::client::RequestCode::NodeObservation, 107_u32),
            (crate::client::RequestCode::NodeVersion, 108_u32),
            (crate::client::RequestCode::NodePackage, 109_u32),
            (crate::client::RequestCode::NodeEnroll, 110_u32),
            (crate::client::RequestCode::NodeHosts, 111_u32),
            (crate::client::RequestCode::NodeBackup, 112_u32),
            (crate::client::RequestCode::TrainModel, 23_u32),
            (crate::client::RequestCode::CloneModel, 24_u32),
            (crate::client::RequestCode::CancelRun, 25_u32),
            (crate::client::RequestCode::RunDetectorOnce, 26_u32),
            (crate::client::RequestCode::SignatureRules, 27_u32),
            (crate::client::RequestCode::IndicatorLists, 28_u32),
            (crate::client::RequestCode::QuietEndpoints, 29_u32),
            (crate::client::RequestCode::SiteMap, 30_u32),
            (crate::client::RequestCode::SetPacketStorageRules, 31_u32),
            (crate::client::RequestCode::SetPacketHolds, 32_u32),
            (crate::client::RequestCode::HoldPackets, 33_u32),
            (crate::client::RequestCode::ReleasePacketHold, 34_u32),
            (crate::client::RequestCode::PacketStorageStatus, 35_u32),
            (crate::client::RequestCode::StartPacketExtraction, 36_u32),
            (crate::client::RequestCode::PacketExtractionStatus, 37_u32),
            (crate::client::RequestCode::UploadPackets, 38_u32),
            (crate::client::RequestCode::CancelPacketExtraction, 39_u32),
            (crate::client::RequestCode::DetectionScenarios, 40_u32),
            (crate::client::RequestCode::SetSensorChannels, 41_u32),
            (crate::client::RequestCode::Unknown, u32::MAX),
        ] {
            assert_eq!(u32::from(code), expected);
            let bytes = bincode::serde::encode_to_vec(
                request(u32::from(code), 300_u32),
                bincode::config::standard(),
            )
            .unwrap();
            assert_eq!(bytes.get(..4).unwrap(), expected.to_le_bytes());
            assert_eq!(bytes.get(4..).unwrap(), &[251, 44, 1]);
        }
    }
    #[test]
    fn server_request_code_snapshots() {
        for (code, expected) in [
            (crate::server::RequestCode::GetDataSource, 0_u32),
            (crate::server::RequestCode::GetIndicator, 1_u32),
            (crate::server::RequestCode::GetMaxEventIdNum, 2_u32),
            (crate::server::RequestCode::GetModel, 3_u32),
            (crate::server::RequestCode::GetModelNames, 4_u32),
            (crate::server::RequestCode::InsertColumnStatistics, 5_u32),
            (crate::server::RequestCode::InsertModel, 6_u32),
            (crate::server::RequestCode::InsertTimeSeries, 7_u32),
            (crate::server::RequestCode::RemoveModel, 8_u32),
            (crate::server::RequestCode::RemoveOutliers, 9_u32),
            (crate::server::RequestCode::UpdateClusters, 10_u32),
            (crate::server::RequestCode::UpdateModel, 11_u32),
            (crate::server::RequestCode::UpdateOutliers, 12_u32),
            (crate::server::RequestCode::InsertDetectionEvents, 13_u32),
            (crate::server::RequestCode::GetDataSourceList, 14_u32),
            (crate::server::RequestCode::GetLabelDbPatterns, 15_u32),
            (crate::server::RequestCode::InsertDataSource, 20_u32),
            (crate::server::RequestCode::RenewCertificate, 23_u32),
            (crate::server::RequestCode::GetTrustedDomainList, 24_u32),
            (crate::server::RequestCode::GetOutliers, 25_u32),
            (crate::server::RequestCode::GetTorExitNodeList, 26_u32),
            (crate::server::RequestCode::GetInternalNetworkList, 31_u32),
            (crate::server::RequestCode::GetExclusionList, 32_u32),
            (crate::server::RequestCode::GetWatchlist, 33_u32),
            (crate::server::RequestCode::GetPretrainedModel, 34_u32),
            (crate::server::RequestCode::GetTrustedUserAgentList, 35_u32),
            (crate::server::RequestCode::GetConfig, 36_u32),
            (
                crate::server::RequestCode::GetTimeSeriesGenerationPolicyList,
                39_u32,
            ),
            (
                crate::server::RequestCode::ReportCustomerDataDeletion,
                40_u32,
            ),
            (crate::server::RequestCode::UploadRunModel, 41_u32),
            (crate::server::RequestCode::ReportRun, 42_u32),
            (crate::server::RequestCode::ReportActiveRuns, 43_u32),
            (crate::server::RequestCode::ReportDetectorStatus, 44_u32),
            (crate::server::RequestCode::GetDaiExtractorConfig, 45_u32),
            (crate::server::RequestCode::GetDaiCursors, 46_u32),
            (crate::server::RequestCode::SendDaiObservations, 47_u32),
            (crate::server::RequestCode::BeginDaiRangeDay, 48_u32),
            (crate::server::RequestCode::RenewDaiRangeDay, 49_u32),
            (crate::server::RequestCode::SendDaiRangeDay, 50_u32),
            (crate::server::RequestCode::ReportDaiRangeLate, 51_u32),
            (crate::server::RequestCode::ReportExclusionCounts, 52_u32),
            (crate::server::RequestCode::GetEndpointSources, 53_u32),
            (crate::server::RequestCode::ReportTrainingFilter, 54_u32),
            (crate::server::RequestCode::ReportRoundFilter, 55_u32),
            (crate::server::RequestCode::GetSignatureRules, 56_u32),
            (crate::server::RequestCode::ReportSignatureStatus, 57_u32),
            (crate::server::RequestCode::GetIndicatorLists, 58_u32),
            (crate::server::RequestCode::GetEngineEndpoints, 59_u32),
            (crate::server::RequestCode::GetQuietEndpoints, 60_u32),
            (crate::server::RequestCode::GetDaiHostConfig, 61_u32),
            (crate::server::RequestCode::SendDaiHostObservations, 62_u32),
            (crate::server::RequestCode::SendDaiHostSnapshot, 63_u32),
            (crate::server::RequestCode::ConfirmDaiHostSnapshots, 64_u32),
            (crate::server::RequestCode::SendDaiHostStatus, 65_u32),
            (crate::server::RequestCode::GetSiteMap, 66_u32),
            (crate::server::RequestCode::GetDeviceOccupancies, 67_u32),
            (crate::server::RequestCode::GetDetectionScenarios, 68_u32),
            (crate::server::RequestCode::ReportScenarioStatus, 69_u32),
            (crate::server::RequestCode::ReportSensorMetrics, 70_u32),
            (crate::server::RequestCode::Unknown, u32::MAX),
        ] {
            assert_eq!(u32::from(code), expected);
            let bytes = bincode::serde::encode_to_vec(
                request(u32::from(code), 300_u32),
                bincode::config::standard(),
            )
            .unwrap();
            assert_eq!(bytes.get(..4).unwrap(), expected.to_le_bytes());
            assert_eq!(bytes.get(4..).unwrap(), &[251, 44, 1]);
        }
    }
}

#[cfg(test)]
mod framing_tests {
    #[tokio::test]
    async fn independent_header_and_body_bytes() {
        use oinq::frame::{FrameLimit, FramedWriter};
        let mut writer = FramedWriter::new(Vec::new(), FrameLimit::new(1024).unwrap());
        writer.start(super::request(109, 300_u32)).unwrap();
        writer.flush().await.unwrap();
        assert_eq!(writer.into_inner(), [0, 0, 0, 7, 109, 0, 0, 0, 251, 44, 1]);
    }
}
