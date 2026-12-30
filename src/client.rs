//! Client-side request codes used by the session implementation.

#[cfg(any(feature = "client", feature = "server"))]
use num_enum::{FromPrimitive, IntoPrimitive};

/// Numeric representation of the message types that a client should handle.
#[cfg(any(feature = "client", feature = "server"))]
#[derive(Clone, Copy, Debug, Eq, FromPrimitive, IntoPrimitive, PartialEq)]
#[repr(u32)]
pub(crate) enum RequestCode {
    /// Start DNS filtering
    DnsStart = 1,

    /// Stop DNS filtering
    DnsStop = 2,

    /// Reboot the host
    Reboot = 4,

    /// Reload the configuration
    ReloadConfig = 6,

    /// Fetch the TI database and reload it
    ReloadTi = 5,

    /// Collect resource usage stats
    ResourceUsage = 7,

    /// Update the list of tor exit nodes
    TorExitNodeList = 8,

    /// Update the list of time-series generation policies
    TimeSeriesGenerationPolicyList = 9,

    /// Update traffic filter rules
    ReloadFilterRule = 10,

    /// Update Configuration
    UpdateConfig = 12,

    /// Delete the list of time-series generation policies
    DeleteTimeSeriesGenerationPolicy = 13,

    /// Update the list of Internal network
    InternalNetworkList = 14,

    /// Update the exclusion list
    ExclusionList = 15,

    /// Update the watchlist
    Watchlist = 16,

    /// Request Echo (for ping)
    EchoRequest = 17,

    /// Update the list of trusted User-agent
    TrustedUserAgentList = 18,

    /// Update the list of trusted domains
    TrustedDomainList = 0,

    /// Collect process list
    ProcessList = 19,

    /// Update the semi-supervised models
    SemiSupervisedModels = 20,

    /// Shutdown the host
    Shutdown = 21,

    /// Delete customer-owned filesystem data
    DeleteCustomerData = 22,

    // ── node feature-family request codes ──────────────────────
    //
    // Each node feature family maps to exactly one request code.
    // The typed enum payload (e.g. `NodeServiceRequest`) carries
    // the subcommand; no per-subcommand codes are needed.
    //
    // These codes are internal to the crate and must not appear in
    // the public API.
    /// Node service-control family.
    NodeService = 100,

    /// Node network-interface management family.
    NodeNetworkInterface = 101,

    /// Node hostname management family.
    NodeHostname = 102,

    /// Node time-synchronization management family.
    NodeTimeSync = 103,

    /// Node logging-configuration family.
    NodeLogging = 104,

    /// Node remote-access configuration family.
    NodeRemoteAccess = 105,

    /// Node power-control family.
    NodePower = 106,

    /// Node host-observation family.
    NodeObservation = 107,

    /// Node version-management family.
    NodeVersion = 108,

    /// Node package-management family.
    NodePackage = 109,

    /// Node service-enrollment family.
    NodeEnroll = 110,

    /// Node host-table management family.
    NodeHosts = 111,

    /// Node host-backup family.
    NodeBackup = 112,

    // ── Unsupervised Engine request codes ──────────────────────
    //
    // Non-node codes, numbered after `DeleteCustomerData`. They are
    // declared last so that no existing variant moves.
    /// Start a training run on an Unsupervised Engine
    TrainModel = 23,

    /// Start a clone run on an Unsupervised Engine
    CloneModel = 24,

    /// Cancel a run on an Unsupervised Engine
    CancelRun = 25,

    /// Run one round of an Unsupervised Engine detector now
    RunDetectorOnce = 26,

    // ── Semi-supervised Engine request codes ───────────────────
    /// Push the compiled signature rule sets to a Semi-supervised Engine
    SignatureRules = 27,
    /// Pushes the complete current indicator list set.
    IndicatorLists = 28,
    /// Pushes the complete current quiet endpoint list.
    /// See [`crate::types::QuietEndpoints`].
    QuietEndpoints = 29,
    /// Pushes the complete current site map of the agent's customer.
    /// See [`crate::types::SiteMap`].
    SiteMap = 30,

    // ── packet storage and extraction request codes ────────────
    /// Replaces the sensor's packet storage rules with a complete list.
    /// See [`crate::types::PacketStorageRule`].
    SetPacketStorageRules = 31,
    /// Replaces the sensor's packet holds with a complete list.
    /// See [`crate::types::PacketHold`].
    SetPacketHolds = 32,
    /// Asks for one packet hold.
    /// See [`crate::types::PacketHoldAnswer`].
    HoldPackets = 33,
    /// Releases one packet hold.
    ReleasePacketHold = 34,
    /// Queries the state of the sensor's packet store.
    /// See [`crate::types::PacketStorageStatus`].
    PacketStorageStatus = 35,
    /// Starts a sensor job that extracts stored packets into a file.
    /// See [`crate::types::PacketExtractionRequest`].
    StartPacketExtraction = 36,
    /// Queries the status of a sensor job.
    /// See [`crate::types::PacketJobStatus`].
    PacketExtractionStatus = 37,
    /// Uploads the file of a sensor job to an object store.
    /// See [`crate::types::PacketUploadRequest`].
    UploadPackets = 38,
    /// Cancels a sensor job and deletes its file.
    CancelPacketExtraction = 39,

    // ── detection scenario request codes ───────────────────────
    /// Pushes the complete detection scenario list of the engine's customer.
    /// See [`crate::types::DetectionScenarios`].
    DetectionScenarios = 40,

    // ── sensor request codes ───────────────────────────────────
    /// Replaces the list of channels that a sensor counts one by one.
    /// See [`crate::types::PacketChannel`].
    SetSensorChannels = 41,

    /// Unknown request
    #[num_enum(default)]
    Unknown = u32::MAX,
}
