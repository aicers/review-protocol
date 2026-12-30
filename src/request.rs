//! Agent handler contracts used by the session runners.
//!
//! [`Handler`] covers common commands and node families. [`NodeHandler`] supports
//! node-only agents through [`crate::session::AgentRequestStream::run_node_authorized`].
//! Every `Handler` also implements `NodeHandler` through a forwarding blanket impl.

use std::io;

use async_trait::async_trait;
use uuid::Uuid;

use crate::types::{
    CloneModelRequest, CustomerDataDeletionRequest, DetectionScenarios, HostNetworkGroup,
    IndicatorLists, NetworkListItem, PacketChannel, PacketExtractionRequest, PacketHold,
    PacketHoldAnswer, PacketJobStatus, PacketStorageRule, PacketStorageStatus, PacketUploadRequest,
    Process, QuietEndpoints, ResourceUsage, SignatureRules, SiteMap, TimeSeriesGenerationPolicy,
    TrafficFilterRule, TrainModelRequest,
    node::{
        InstallPreflight, NodeBackupRequest, NodeBackupResponse, NodeEnrollRequest,
        NodeEnrollResponse, NodeHostnameRequest, NodeHostnameResponse, NodeHostsRequest,
        NodeHostsResponse, NodeLoggingRequest, NodeLoggingResponse, NodeNetworkInterfaceRequest,
        NodeNetworkInterfaceResponse, NodeObservationRequest, NodeObservationResponse,
        NodePackageRequest, NodePackageResponse, NodePowerRequest, NodePowerResponse,
        NodeRemoteAccessRequest, NodeRemoteAccessResponse, NodeServiceRequest, NodeServiceResponse,
        NodeTimeSyncRequest, NodeTimeSyncResponse, NodeVersionRequest, NodeVersionResponse,
    },
};

/// A bounded reader over the package payload that follows a
/// [`NodePackageRequest::Install`] request on the same bi-stream.
///
/// The reader is created by the dispatch loop and handed to
/// [`NodeHandler::node_package_install`] only after the handler
/// answered the preflight with [`InstallPreflight::Proceed`].  It
/// borrows the session request's payload source and is bounded to
/// the request's `size`, so it cannot over-read into the next request
/// frame — which is what keeps the dispatch loop aligned.
///
/// The payload arrives as length-prefixed chunks.  How the sender
/// chunked is not part of the contract: a reader must not depend on
/// chunk sizes, only on having received exactly `size` bytes in total.
pub struct PackageReader<'a> {
    recv: &'a mut dyn SessionPackageSource,
    size: u64,
    remaining: u64,
    failed: bool,
}

impl std::fmt::Debug for PackageReader<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PackageReader")
            .field("recv", &format_args!("SessionPackageSource"))
            .field("size", &self.size)
            .field("remaining", &self.remaining)
            .field("failed", &self.failed)
            .finish()
    }
}

pub(crate) trait SessionPackageSource: Send + Sync {
    fn next_chunk<'a>(
        &'a mut self,
        buf: &'a mut Vec<u8>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = io::Result<bool>> + Send + 'a>>;
}

impl<'a> PackageReader<'a> {
    pub(crate) fn from_session(source: &'a mut dyn SessionPackageSource, size: u64) -> Self {
        Self {
            recv: source,
            size,
            remaining: size,
            failed: false,
        }
    }
}

impl PackageReader<'_> {
    /// Returns the total payload length, taken from the request's
    /// `size`.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Returns the number of bytes not yet handed to the caller.
    #[must_use]
    pub fn remaining(&self) -> u64 {
        self.remaining
    }

    /// Reads the next length-prefixed chunk into `buf`, replacing its
    /// contents.
    ///
    /// Returns `Ok(false)` once exactly [`size`](Self::size) bytes
    /// have been read.
    ///
    /// A failed read ends the transfer: the reader keeps no way to
    /// tell how much of the declared payload is still coming, so
    /// every later call fails without touching the stream rather
    /// than waiting for a chunk that may never be sent.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::UnexpectedEof`] if the stream ends or
    /// resets before the whole payload arrives, and
    /// [`io::ErrorKind::InvalidData`] if a chunk would carry the
    /// transfer past the declared `size` or if an earlier read
    /// already failed.
    pub async fn next_chunk(&mut self, buf: &mut Vec<u8>) -> io::Result<bool> {
        if self.failed {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the package transfer already failed",
            ));
        }
        if self.remaining == 0 {
            buf.clear();
            return Ok(false);
        }
        match self.read_chunk(buf).await {
            Ok(()) => Ok(true),
            Err(e) => {
                self.failed = true;
                Err(e)
            }
        }
    }

    /// Reads one chunk and accounts for it against `remaining`.
    async fn read_chunk(&mut self, buf: &mut Vec<u8>) -> io::Result<()> {
        if !self.recv.next_chunk(buf).await? {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        let len =
            u64::try_from(buf.len()).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if len > self.remaining {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "package chunk of {len} bytes overruns the {} bytes still expected",
                    self.remaining
                ),
            ));
        }
        self.remaining -= len;
        Ok(())
    }
}

/// A trait that groups the node feature-family methods under
/// their own handler surface.
///
/// This trait can be used independently with
/// [`crate::session::AgentRequestStream::run_node_authorized`] to
/// build a node-focused agent that handles only node-family
/// requests without implementing the full [`Handler`] trait.
///
/// A blanket implementation forwards every `NodeHandler` method to
/// the corresponding method on [`Handler`], so existing `Handler`
/// implementations automatically satisfy `NodeHandler` without
/// changes.
///
/// # Example
///
/// ```ignore
/// struct MyNodeAgent;
///
/// #[async_trait::async_trait]
/// impl review_protocol::request::NodeHandler for MyNodeAgent {
///     async fn node_hostname(
///         &mut self,
///         req: NodeHostnameRequest,
///     ) -> Result<NodeHostnameResponse, String> {
///         Ok(NodeHostnameResponse::Get {
///             hostname: "my-node".into(),
///         })
///     }
/// }
///
/// // Pass this handler to AgentRequestStream::run_node_authorized.
/// ```
#[async_trait]
pub trait NodeHandler: Send {
    /// Handles a node service-control request.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the underlying operation fails.
    async fn node_service(
        &mut self,
        _req: NodeServiceRequest,
    ) -> Result<NodeServiceResponse, String> {
        Err("not supported".to_string())
    }

    /// Handles a node network-interface management request.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the underlying operation fails.
    async fn node_network_interface(
        &mut self,
        _req: NodeNetworkInterfaceRequest,
    ) -> Result<NodeNetworkInterfaceResponse, String> {
        Err("not supported".to_string())
    }

    /// Handles a node hostname management request.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the underlying operation fails.
    async fn node_hostname(
        &mut self,
        _req: NodeHostnameRequest,
    ) -> Result<NodeHostnameResponse, String> {
        Err("not supported".to_string())
    }

    /// Handles a node time-synchronization request.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the underlying operation fails.
    async fn node_time_sync(
        &mut self,
        _req: NodeTimeSyncRequest,
    ) -> Result<NodeTimeSyncResponse, String> {
        Err("not supported".to_string())
    }

    /// Handles a node host-table replacement request.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the underlying operation fails.
    async fn node_hosts(&mut self, _req: NodeHostsRequest) -> Result<NodeHostsResponse, String> {
        Err("not supported".to_string())
    }

    /// Handles a node host backup request.
    ///
    /// Receivers call [`NodeBackupRequest::validate`] before acting on values
    /// that reach root-written paths. Session runners validate before dispatch.
    /// `DataBeforeAuthDb` and `DataFromAuthDb` are reserved and are answered as
    /// not supported until their behavior is implemented by consuming components.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the underlying operation fails.
    async fn node_backup(&mut self, _req: NodeBackupRequest) -> Result<NodeBackupResponse, String> {
        Err("not supported".to_string())
    }

    /// Handles a node logging-configuration request.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the underlying operation fails.
    async fn node_logging(
        &mut self,
        _req: NodeLoggingRequest,
    ) -> Result<NodeLoggingResponse, String> {
        Err("not supported".to_string())
    }

    /// Handles a node remote-access configuration request.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the underlying operation fails.
    async fn node_remote_access(
        &mut self,
        _req: NodeRemoteAccessRequest,
    ) -> Result<NodeRemoteAccessResponse, String> {
        Err("not supported".to_string())
    }

    /// Handles a node power-control request.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the underlying operation fails.
    async fn node_power(&mut self, _req: NodePowerRequest) -> Result<NodePowerResponse, String> {
        Err("not supported".to_string())
    }

    /// Handles a node host-observation request.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the underlying operation fails.
    async fn node_observation(
        &mut self,
        _req: NodeObservationRequest,
    ) -> Result<NodeObservationResponse, String> {
        Err("not supported".to_string())
    }

    /// Handles a node version-management request.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the underlying operation fails.
    async fn node_version(
        &mut self,
        _req: NodeVersionRequest,
    ) -> Result<NodeVersionResponse, String> {
        Err("not supported".to_string())
    }

    /// Handles a unary node package-management request:
    /// [`Remove`](NodePackageRequest::Remove),
    /// [`ListInstalled`](NodePackageRequest::ListInstalled),
    /// [`Status`](NodePackageRequest::Status),
    /// [`ListHostPorts`](NodePackageRequest::ListHostPorts) or
    /// [`ApplyConfig`](NodePackageRequest::ApplyConfig).
    ///
    /// [`Install`](NodePackageRequest::Install) never reaches this
    /// method — it carries a payload and is served by
    /// [`node_package_install_preflight`](Self::node_package_install_preflight)
    /// and [`node_package_install`](Self::node_package_install).
    ///
    /// [`ListHostPorts`](NodePackageRequest::ListHostPorts) is
    /// answered with [`HostPorts`](NodePackageResponse::HostPorts)
    /// carrying a **deduplicated** set of `(transport, port)` pairs
    /// — one entry per taken port, not per socket, and deduplicated
    /// across the sources the agent reads as well as within each of
    /// them.  A handler whose occupancy read failed answers
    /// [`Failed`](NodePackageResponse::Failed) with
    /// [`ObservationUnavailable`](crate::types::node::NodePackageError::ObservationUnavailable)
    /// rather than a short list, which would be indistinguishable
    /// from a host with fewer listeners.
    ///
    /// [`ApplyConfig`](NodePackageRequest::ApplyConfig) carries its
    /// managed config in the request itself, so no payload follows.
    /// It is answered with [`Done`](NodePackageResponse::Done), or with
    /// [`Failed`](NodePackageResponse::Failed) carrying a refusal such
    /// as
    /// [`ManagedConfigInvalid`](crate::types::node::NodePackageError::ManagedConfigInvalid)
    /// or a health-check failure,
    /// [`ManagedConfigUnhealthy`](crate::types::node::NodePackageError::ManagedConfigUnhealthy).
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the underlying operation fails.
    async fn node_package(
        &mut self,
        _req: NodePackageRequest,
    ) -> Result<NodePackageResponse, String> {
        Err("not supported".to_string())
    }

    /// Decides whether the agent will accept the package bytes of an
    /// [`Install`](NodePackageRequest::Install) request.
    ///
    /// This is step 2 of the install exchange and is decided
    /// **before any bytes move** — from the framed request
    /// (`idempotency_key`, `(target, version, commit)`,
    /// `bind_addrs`, `bootstrap_material`, `config_template`,
    /// `privilege_profile`) and from what the agent already knows about
    /// itself, never from the payload.
    /// [`privilege_profile`](NodePackageRequest::Install::privilege_profile)
    /// is read only to decide
    /// [`AlreadyApplied`](InstallPreflight::AlreadyApplied) and is never
    /// refused here: whether the package declares profiles is known only
    /// once it is opened, so its refusals come from
    /// [`node_package_install`](Self::node_package_install).
    /// An `Err`
    /// returned here is the terminal frame of the exchange: no
    /// package bytes are requested and
    /// [`node_package_install`](Self::node_package_install) is not
    /// called.
    ///
    /// [`AlreadyApplied`](InstallPreflight::AlreadyApplied) is also
    /// terminal, and must **never** be returned for a build whose
    /// unit is in a failed state.  Keyed on build identity alone, a
    /// package that installed cleanly but failed to start could never
    /// be re-applied: an operator would fix the cause, re-run the
    /// same build, and get a recorded success over a still-failed
    /// service.  The contract is therefore `AlreadyApplied` only when
    /// the build is installed, its unit is not failed, **and** the
    /// request's `privilege_profile` is `None` or equals the profile
    /// the instance last applied; otherwise
    /// [`Proceed`](InstallPreflight::Proceed).  A different profile on
    /// the installed build is a full apply of that build with the new
    /// profile.
    ///
    /// [`InsufficientDiskSpace`](InstallPreflight::InsufficientDiskSpace)
    /// is decided from `size` alone, so nothing on the host is
    /// touched before it is returned.
    ///
    /// [`BindAddrsOnUpdate`](InstallPreflight::BindAddrsOnUpdate),
    /// [`NamespaceUnconfigured`](InstallPreflight::NamespaceUnconfigured),
    /// [`EnrollmentUnsupported`](InstallPreflight::EnrollmentUnsupported),
    /// [`ConfigTemplateOnUpdate`](InstallPreflight::ConfigTemplateOnUpdate)
    /// and [`UnknownConfigTemplate`](InstallPreflight::UnknownConfigTemplate)
    /// are terminal in the same way.  The first refuses an update
    /// that carried
    /// [`bind_addrs`](NodePackageRequest::Install::bind_addrs), which
    /// are honoured on a first install only; the second refuses when
    /// the agent's own per-host configuration names no product
    /// namespace, so it cannot compose a single managed path; and the
    /// third refuses a first install carrying
    /// [`bootstrap_material`](NodePackageRequest::Install::bootstrap_material)
    /// when the agent does not advertise the enrollment capability.
    /// `ConfigTemplateOnUpdate` refuses an update that carried
    /// [`config_template`](NodePackageRequest::Install::config_template),
    /// honoured on a first install only; the id is never examined on an
    /// update, even if it is unknown. `UnknownConfigTemplate` refuses a
    /// first install whose id the agent's catalog does not hold for `target`.
    /// Every verdict other than
    /// [`Proceed`](InstallPreflight::Proceed) ends the exchange here.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the preflight checks could not be run.
    async fn node_package_install_preflight(
        &mut self,
        _req: &NodePackageRequest,
    ) -> Result<InstallPreflight, String> {
        Err("not supported".to_string())
    }

    /// Applies an [`Install`](NodePackageRequest::Install) request
    /// whose payload is arriving on `pkg`.
    ///
    /// This is step 4 of the install exchange and is called **only**
    /// after this handler answered
    /// [`Proceed`](InstallPreflight::Proceed).  `pkg` is bounded to
    /// the request's `size`; whatever the handler leaves unread is
    /// consumed by the dispatch loop, which then resumes on the next
    /// request frame, unless a read failed and the payload has no
    /// determinate end left.  The value returned here is the single terminal
    /// frame of the exchange: there are no progress frames, and
    /// sub-steps are reported only through it.
    ///
    /// Return [`Done`](NodePackageResponse::Done) for an apply both
    /// endpoints survive, and [`Accepted`](NodePackageResponse::Accepted)
    /// for a self-disrupting apply — one whose target is the agent's
    /// own binary or the manager itself, so that the swap tears down
    /// this response channel.  `Accepted` is the terminal frame; no
    /// `Done` follows it.  A typed apply failure travels as
    /// [`Failed`](NodePackageResponse::Failed), not through the error
    /// channel.  That includes a failure after the apply committed: a
    /// new build whose start failed, whose apply did not complete, or
    /// that failed its health gate is reported as
    /// [`AppliedButUnhealthy`](crate::types::node::NodePackageError::AppliedButUnhealthy),
    /// with the [`UnhealthyDisposition`](crate::types::node::UnhealthyDisposition)
    /// the agent left in place, so the manager concludes the exchange
    /// rather than re-sending an apply whose outcome is already decided.
    ///
    /// # Contract
    ///
    /// The agent trusts **only** the manifest and signature inside
    /// the received package, never the request.  The order is fixed:
    ///
    /// 1. Stream the payload to a temporary path.
    /// 2. Verify: the signature over the in-package manifest, then
    ///    each artifact's hash against that manifest, then that the
    ///    manifest's identity equals the request's
    ///    `target`/`version`/`commit`, failing with
    ///    [`TargetMismatch`](crate::types::node::NodePackageError::TargetMismatch)
    ///    otherwise.
    /// 3. If `bootstrap_material` is `Some`, run enrollment — never
    ///    before verification.
    /// 4. Apply.
    ///
    /// A first install of a package with no existing identity
    /// **requires** `bootstrap_material` and is rejected with
    /// [`MissingBootstrapMaterial`](crate::types::node::NodePackageError::MissingBootstrapMaterial)
    /// if it is absent, before any apply.  On an update, or on a
    /// package whose identity already exists, `None` is expected and
    /// a stray `Some` is ignored.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the payload could not be received.  A failure of the apply
    /// itself is reported as [`Failed`](NodePackageResponse::Failed)
    /// instead — a post-commit start or health-gate failure as
    /// [`AppliedButUnhealthy`](crate::types::node::NodePackageError::AppliedButUnhealthy).
    async fn node_package_install(
        &mut self,
        _req: NodePackageRequest,
        _pkg: &mut PackageReader<'_>,
    ) -> Result<NodePackageResponse, String> {
        Err("not supported".to_string())
    }

    /// Handles a node service-enrollment request:
    /// [`Register`](NodeEnrollRequest::Register) or
    /// [`Deregister`](NodeEnrollRequest::Deregister).
    ///
    /// The family is directed at the registrar agent, so an agent
    /// that is not the registrar leaves this method unimplemented.
    ///
    /// A typed registrar failure travels as
    /// [`Failed`](NodeEnrollResponse::Failed), not through the error
    /// channel: a string cannot be classified, and six of the seven
    /// failures must never be retried while
    /// [`RegistrarBusy`](crate::types::node::NodeEnrollError::RegistrarBusy)
    /// must be retried after the delay it carries.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the request could not be carried out at all.  A refusal by the
    /// registrar is reported as
    /// [`Failed`](NodeEnrollResponse::Failed) instead.
    async fn node_enroll(&mut self, _req: NodeEnrollRequest) -> Result<NodeEnrollResponse, String> {
        Err("not supported".to_string())
    }
}

/// A request handler that can handle a request to an agent.
///
/// This trait covers all agent-side request handling, including both
/// the shared/common flat methods and the node service-family methods.
/// It is the only trait required by the dispatch path today
/// ([`crate::session::AgentRequestStream::run`]).
///
/// The node methods are also available through the narrower
/// [`NodeHandler`] trait; a blanket implementation ensures that every
/// `Handler` automatically satisfies `NodeHandler`.
#[async_trait]
pub trait Handler: Send {
    async fn dns_start(&mut self) -> Result<(), String> {
        return Err("not supported".to_string());
    }

    async fn dns_stop(&mut self) -> Result<(), String> {
        return Err("not supported".to_string());
    }

    async fn forward(&mut self, _target: &str, _msg: &[u8]) -> Result<Vec<u8>, String> {
        return Err("not supported".to_string());
    }

    /// Reboots the system
    async fn reboot(&mut self) -> Result<(), String> {
        return Err("not supported".to_string());
    }

    #[deprecated(since = "0.4.1", note = "Use `update_config` instead")]
    async fn reload_config(&mut self) -> Result<(), String> {
        return Err("not supported".to_string());
    }

    async fn update_config(&mut self) -> Result<(), String> {
        return Err("not supported".to_string());
    }

    async fn delete_customer_data(
        &mut self,
        _request: &CustomerDataDeletionRequest,
    ) -> Result<(), String> {
        return Err("not supported".to_string());
    }

    async fn reload_ti(&mut self, _version: &str) -> Result<(), String> {
        return Err("not supported".to_string());
    }

    /// Returns the hostname and the cpu, memory, and disk usage.
    async fn resource_usage(&mut self) -> Result<(String, ResourceUsage), String> {
        return Err("not supported".to_string());
    }

    async fn tor_exit_node_list(&mut self, _nodes: &[&str]) -> Result<(), String> {
        return Err("not supported".to_string());
    }

    async fn trusted_domain_list(&mut self, _domains: &[&str]) -> Result<(), String> {
        return Err("not supported".to_string());
    }

    /// Updates the list of time-series generation policies.
    async fn time_series_generation_policy_list(
        &mut self,
        _policies: &[TimeSeriesGenerationPolicy],
    ) -> Result<(), String> {
        return Err("not supported".to_string());
    }

    async fn update_traffic_filter_rules(
        &mut self,
        _rules: &[TrafficFilterRule],
    ) -> Result<(), String> {
        return Err("not supported".to_string());
    }

    async fn delete_time_series_generation_policy(
        &mut self,
        _policies_ids: &[u32],
    ) -> Result<(), String> {
        return Err("not supported".to_string());
    }

    async fn internal_network_list(&mut self, _list: HostNetworkGroup) -> Result<(), String> {
        return Err("not supported".to_string());
    }

    /// Handles agent request 15, the exclusion-list entries in the order sent.
    ///
    /// The peer must speak protocol `0.50.0` or later: a `0.49.0` payload can
    /// decode as a different item list. The application must ensure version
    /// compatibility before dispatching list pushes; see [`NetworkListItem`].
    async fn exclusion_list(&mut self, _list: Vec<NetworkListItem>) -> Result<(), String> {
        return Err("not supported".to_string());
    }

    /// Handles agent request 16, the watchlist entries in the order sent.
    ///
    /// The peer must speak protocol `0.50.0` or later: a `0.49.0` payload can
    /// decode as a different item list. The application must ensure version
    /// compatibility before dispatching list pushes; see [`NetworkListItem`].
    async fn watchlist(&mut self, _list: Vec<NetworkListItem>) -> Result<(), String> {
        return Err("not supported".to_string());
    }

    async fn trusted_user_agent_list(&mut self, _list: &[&str]) -> Result<(), String> {
        return Err("not supported".to_string());
    }

    async fn process_list(&mut self) -> Result<Vec<Process>, String> {
        return Err("not supported".to_string());
    }

    async fn update_semi_supervised_models(&mut self, _list: &[u8]) -> Result<(), String> {
        return Err("not supported".to_string());
    }

    async fn shutdown(&mut self) -> Result<(), String> {
        return Err("not supported".to_string());
    }

    // ── Unsupervised Engine methods ────────────────────────────
    //
    // `Ok(())` means the engine accepted the request; the run's later
    // states arrive through `session::AgentHandle::report_run`.

    /// Starts the training run the request describes.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the engine refuses it.
    async fn train_model(&mut self, _request: &TrainModelRequest) -> Result<(), String> {
        return Err("not supported".to_string());
    }

    /// Starts the clone run the request describes.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the engine refuses it.
    async fn clone_model(&mut self, _request: &CloneModelRequest) -> Result<(), String> {
        return Err("not supported".to_string());
    }

    /// Cancels the run with the given identifier.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the engine refuses it.
    async fn cancel_run(&mut self, _run_id: u32) -> Result<(), String> {
        return Err("not supported".to_string());
    }

    /// Runs one round of the detector with the given identifier now.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the engine refuses it.
    async fn run_detector_once(&mut self, _detector_id: i32) -> Result<(), String> {
        return Err("not supported".to_string());
    }

    // ── Semi-supervised Engine methods ─────────────────────────

    /// Replaces the signature rule sets with those the Central Manager
    /// pushed.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the engine refuses the rule sets.
    async fn signature_rules(&mut self, _rules: SignatureRules) -> Result<(), String> {
        return Err("not supported".to_string());
    }

    /// Replaces every indicator list with the complete set the manager pushed.
    /// An empty set removes all lists.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the engine refuses the lists.
    async fn indicator_lists(&mut self, _lists: IndicatorLists) -> Result<(), String> {
        return Err("not supported".to_string());
    }

    /// Replaces the quiet endpoint list with the complete current list the
    /// manager pushed. The list is never a difference: an endpoint absent
    /// from it is no longer quiet.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the engine refuses the list.
    async fn quiet_endpoints(&mut self, _endpoints: QuietEndpoints) -> Result<(), String> {
        return Err("not supported".to_string());
    }

    /// Replaces the site map with the complete current map of the agent's
    /// customer the manager pushed. The map is never a difference: nothing of
    /// the previous one stays.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the agent refuses the map.
    async fn site_map(&mut self, _map: SiteMap) -> Result<(), String> {
        return Err("not supported".to_string());
    }

    /// Replaces the detection scenario list with the complete current list of
    /// the engine's customer the manager pushed. The list is never a
    /// difference: a scenario absent from it is off or deleted.
    ///
    /// The engine applies the list whatever its revision is, and drops the
    /// answer to a pull it sent before this push. See [`DetectionScenarios`] for
    /// the contract. A scenario that does not compile is reported in a
    /// [`ScenarioStatusReport`](crate::types::ScenarioStatusReport); it is no
    /// reason to refuse the list.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the engine refuses the list.
    async fn detection_scenarios(&mut self, _scenarios: DetectionScenarios) -> Result<(), String> {
        return Err("not supported".to_string());
    }

    // ── packet storage and extraction methods ──────────────────

    /// Replaces the packet storage rules with the complete list the manager
    /// sent. The list is never a difference, and an empty one makes every
    /// frame follow the default of the sensor's role; see
    /// [`PacketStorageRule`].
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the sensor refuses the list.
    async fn set_packet_storage_rules(
        &mut self,
        _rules: Vec<PacketStorageRule>,
    ) -> Result<(), String> {
        return Err("not supported".to_string());
    }

    /// Replaces the packet holds with the complete list the manager sent.
    ///
    /// A hold that the sensor has and the list lacks is not released at once
    /// but becomes an unlisted hold; see [`PacketHold`].
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the sensor refuses the list.
    async fn set_packet_holds(&mut self, _holds: Vec<PacketHold>) -> Result<(), String> {
        return Err("not supported".to_string());
    }

    /// Checks the limit for the bytes held, protects the range of the hold at
    /// once and answers.
    ///
    /// Repeating a hold with the same ID does not add a second one. A hold
    /// that would exceed the limit is answered with
    /// [`PacketHoldAnswer::Refused`], not with an error.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the sensor fails to make the hold.
    async fn hold_packets(&mut self, _hold: PacketHold) -> Result<PacketHoldAnswer, String> {
        return Err("not supported".to_string());
    }

    /// Releases the packet hold with the given ID at once, an unlisted one
    /// too. It succeeds when the sensor does not know the ID.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the sensor fails to release the hold.
    async fn release_packet_hold(&mut self, _id: Uuid) -> Result<(), String> {
        return Err("not supported".to_string());
    }

    /// Returns the state of the sensor's packet store.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the sensor fails to read the state.
    async fn packet_storage_status(&mut self) -> Result<PacketStorageStatus, String> {
        return Err("not supported".to_string());
    }

    /// Accepts a sensor job that extracts stored packets into a file, and
    /// runs it in the background.
    ///
    /// An ID that the sensor already has succeeds and starts nothing new.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the sensor does not accept the job.
    async fn start_packet_extraction(
        &mut self,
        _request: PacketExtractionRequest,
    ) -> Result<(), String> {
        return Err("not supported".to_string());
    }

    /// Returns the status of the sensor job with the given ID.
    ///
    /// A job the sensor does not have is answered with
    /// [`PacketJobStatus::Unknown`], and a failed one with
    /// [`PacketJobStatus::Failed`], not with an error.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the sensor fails to read the status.
    async fn packet_extraction_status(&mut self, _job_id: Uuid) -> Result<PacketJobStatus, String> {
        return Err("not supported".to_string());
    }

    /// Accepts the upload of the file of a sensor job to an object store, and
    /// runs it in the background.
    ///
    /// The request can come again for the parts that remain, and its URLs then
    /// replace the earlier ones. [`PacketUploadRequest`] says how to use it and
    /// which headers a part URL signs. A part URL lets anyone who has it
    /// upload, so neither a log nor a returned error may contain one.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the sensor does not accept the upload.
    async fn upload_packets(&mut self, _request: PacketUploadRequest) -> Result<(), String> {
        return Err("not supported".to_string());
    }

    /// Stops the sensor job with the given ID if it runs, and deletes its file
    /// on the sensor. It succeeds when the sensor does not know the ID.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the sensor fails to stop the job or delete its file.
    async fn cancel_packet_extraction(&mut self, _job_id: Uuid) -> Result<(), String> {
        return Err("not supported".to_string());
    }

    // ── sensor methods ─────────────────────────────────────────

    /// Replaces the list of channels that the sensor counts one by one before
    /// any other with the complete list the manager sent.
    ///
    /// The list is never a difference, and an empty one is valid. If a port has
    /// more channels in it than the sensor counts, the earlier ones come first.
    /// It does not affect what is stored; see [`PacketChannel`] for the
    /// contract.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the sensor refuses the list.
    async fn set_sensor_channels(&mut self, _channels: Vec<PacketChannel>) -> Result<(), String> {
        return Err("not supported".to_string());
    }

    // ── grouped node handler methods ───────────────────────────
    //
    // One method per node feature family. Default implementations
    // return `Err("not supported")` so that existing `Handler`
    // implementations remain compatible. Node-agent implementations
    // override the families they support.
    //
    // These will eventually replace the flat methods that overlap
    // with node functionality (e.g. `reboot`, `resource_usage`,
    // `process_list`), but the flat methods are kept for now to
    // avoid breaking non-node agents.

    /// Handles a node service-control request.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the underlying operation fails.
    async fn node_service(
        &mut self,
        _req: NodeServiceRequest,
    ) -> Result<NodeServiceResponse, String> {
        Err("not supported".to_string())
    }

    /// Handles a node network-interface management request.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the underlying operation fails.
    async fn node_network_interface(
        &mut self,
        _req: NodeNetworkInterfaceRequest,
    ) -> Result<NodeNetworkInterfaceResponse, String> {
        Err("not supported".to_string())
    }

    /// Handles a node hostname management request.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the underlying operation fails.
    async fn node_hostname(
        &mut self,
        _req: NodeHostnameRequest,
    ) -> Result<NodeHostnameResponse, String> {
        Err("not supported".to_string())
    }

    /// Handles a node time-synchronization request.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the underlying operation fails.
    async fn node_time_sync(
        &mut self,
        _req: NodeTimeSyncRequest,
    ) -> Result<NodeTimeSyncResponse, String> {
        Err("not supported".to_string())
    }

    /// Handles a node host-table replacement request.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the underlying operation fails.
    async fn node_hosts(&mut self, _req: NodeHostsRequest) -> Result<NodeHostsResponse, String> {
        Err("not supported".to_string())
    }

    /// Handles a node host backup request.
    ///
    /// Receivers call [`NodeBackupRequest::validate`] before acting on values
    /// that reach root-written paths. Session runners validate before dispatch.
    /// `DataBeforeAuthDb` and `DataFromAuthDb` are reserved and are answered as
    /// not supported until their behavior is implemented by consuming components.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the underlying operation fails.
    async fn node_backup(&mut self, _req: NodeBackupRequest) -> Result<NodeBackupResponse, String> {
        Err("not supported".to_string())
    }

    /// Handles a node logging-configuration request.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the underlying operation fails.
    async fn node_logging(
        &mut self,
        _req: NodeLoggingRequest,
    ) -> Result<NodeLoggingResponse, String> {
        Err("not supported".to_string())
    }

    /// Handles a node remote-access configuration request.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the underlying operation fails.
    async fn node_remote_access(
        &mut self,
        _req: NodeRemoteAccessRequest,
    ) -> Result<NodeRemoteAccessResponse, String> {
        Err("not supported".to_string())
    }

    /// Handles a node power-control request.
    ///
    /// The default implementation delegates to the flat `reboot` and
    /// `shutdown` methods for backward compatibility. Agents that
    /// implement those flat methods will automatically support the
    /// corresponding `node_power` requests without changes.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the underlying operation fails.
    async fn node_power(&mut self, req: NodePowerRequest) -> Result<NodePowerResponse, String> {
        match req {
            NodePowerRequest::Reboot => self.reboot().await.map(|()| NodePowerResponse::Initiated),
            NodePowerRequest::Shutdown => {
                self.shutdown().await.map(|()| NodePowerResponse::Initiated)
            }
            NodePowerRequest::GracefulReboot | NodePowerRequest::GracefulShutdown => {
                Err("not supported".to_string())
            }
        }
    }

    /// Handles a node host-observation request.
    ///
    /// The default implementation delegates to the flat
    /// `process_list` and `resource_usage` methods for backward
    /// compatibility. Agents that implement those flat methods will
    /// automatically support the corresponding `node_observation`
    /// requests without changes. It answers the other requests `not
    /// supported`. [`NodeObservationResponse::Filesystems`] says which
    /// file systems belong in that answer.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the underlying operation fails.
    async fn node_observation(
        &mut self,
        req: NodeObservationRequest,
    ) -> Result<NodeObservationResponse, String> {
        match req {
            NodeObservationRequest::ProcessList => self
                .process_list()
                .await
                .map(|processes| NodeObservationResponse::ProcessList { processes }),
            NodeObservationRequest::ResourceUsage => {
                self.resource_usage()
                    .await
                    .map(
                        |(hostname, resource_usage)| NodeObservationResponse::ResourceUsage {
                            hostname,
                            resource_usage,
                        },
                    )
            }
            NodeObservationRequest::Uptime | NodeObservationRequest::Filesystems => {
                Err("not supported".to_string())
            }
        }
    }

    /// Handles a node version-management request.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the underlying operation fails.
    async fn node_version(
        &mut self,
        _req: NodeVersionRequest,
    ) -> Result<NodeVersionResponse, String> {
        Err("not supported".to_string())
    }

    /// Handles a unary node package-management request:
    /// [`Remove`](NodePackageRequest::Remove),
    /// [`ListInstalled`](NodePackageRequest::ListInstalled),
    /// [`Status`](NodePackageRequest::Status),
    /// [`ListHostPorts`](NodePackageRequest::ListHostPorts) or
    /// [`ApplyConfig`](NodePackageRequest::ApplyConfig).
    ///
    /// See [`NodeHandler::node_package`] for the full contract.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the underlying operation fails.
    async fn node_package(
        &mut self,
        _req: NodePackageRequest,
    ) -> Result<NodePackageResponse, String> {
        Err("not supported".to_string())
    }

    /// Decides whether the agent will accept the package bytes of an
    /// [`Install`](NodePackageRequest::Install) request.
    ///
    /// See [`NodeHandler::node_package_install_preflight`] for the
    /// full contract, including why
    /// [`AlreadyApplied`](InstallPreflight::AlreadyApplied) must
    /// never be returned for a build whose unit is in a failed state.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the preflight checks could not be run.
    async fn node_package_install_preflight(
        &mut self,
        _req: &NodePackageRequest,
    ) -> Result<InstallPreflight, String> {
        Err("not supported".to_string())
    }

    /// Applies an [`Install`](NodePackageRequest::Install) request
    /// whose payload is arriving on `pkg`.
    ///
    /// See [`NodeHandler::node_package_install`] for the full
    /// contract, including the fixed verify-then-enrol-then-apply
    /// order and the `bootstrap_material` presence rule.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the payload could not be received.  A failure of the apply
    /// itself is reported as [`Failed`](NodePackageResponse::Failed)
    /// instead — a post-commit start or health-gate failure as
    /// [`AppliedButUnhealthy`](crate::types::node::NodePackageError::AppliedButUnhealthy).
    async fn node_package_install(
        &mut self,
        _req: NodePackageRequest,
        _pkg: &mut PackageReader<'_>,
    ) -> Result<NodePackageResponse, String> {
        Err("not supported".to_string())
    }

    /// Handles a node service-enrollment request:
    /// [`Register`](NodeEnrollRequest::Register) or
    /// [`Deregister`](NodeEnrollRequest::Deregister).
    ///
    /// See [`NodeHandler::node_enroll`] for the full contract,
    /// including why a registrar refusal travels as
    /// [`Failed`](NodeEnrollResponse::Failed) rather than through the
    /// error channel.
    ///
    /// # Errors
    ///
    /// Returns an error message if the request is not supported or
    /// the request could not be carried out at all.  A refusal by the
    /// registrar is reported as
    /// [`Failed`](NodeEnrollResponse::Failed) instead.
    async fn node_enroll(&mut self, _req: NodeEnrollRequest) -> Result<NodeEnrollResponse, String> {
        Err("not supported".to_string())
    }
}

/// Blanket implementation: every [`Handler`] automatically satisfies
/// [`NodeHandler`] by forwarding to the corresponding `Handler`
/// methods. This preserves compatibility so that existing `Handler`
/// implementations work as `NodeHandler` without changes.
#[async_trait]
impl<T: Handler + ?Sized> NodeHandler for T {
    async fn node_service(
        &mut self,
        req: NodeServiceRequest,
    ) -> Result<NodeServiceResponse, String> {
        Handler::node_service(self, req).await
    }

    async fn node_network_interface(
        &mut self,
        req: NodeNetworkInterfaceRequest,
    ) -> Result<NodeNetworkInterfaceResponse, String> {
        Handler::node_network_interface(self, req).await
    }

    async fn node_hostname(
        &mut self,
        req: NodeHostnameRequest,
    ) -> Result<NodeHostnameResponse, String> {
        Handler::node_hostname(self, req).await
    }

    async fn node_time_sync(
        &mut self,
        req: NodeTimeSyncRequest,
    ) -> Result<NodeTimeSyncResponse, String> {
        Handler::node_time_sync(self, req).await
    }

    async fn node_hosts(&mut self, req: NodeHostsRequest) -> Result<NodeHostsResponse, String> {
        Handler::node_hosts(self, req).await
    }

    async fn node_backup(&mut self, req: NodeBackupRequest) -> Result<NodeBackupResponse, String> {
        Handler::node_backup(self, req).await
    }

    async fn node_logging(
        &mut self,
        req: NodeLoggingRequest,
    ) -> Result<NodeLoggingResponse, String> {
        Handler::node_logging(self, req).await
    }

    async fn node_remote_access(
        &mut self,
        req: NodeRemoteAccessRequest,
    ) -> Result<NodeRemoteAccessResponse, String> {
        Handler::node_remote_access(self, req).await
    }

    async fn node_power(&mut self, req: NodePowerRequest) -> Result<NodePowerResponse, String> {
        Handler::node_power(self, req).await
    }

    async fn node_observation(
        &mut self,
        req: NodeObservationRequest,
    ) -> Result<NodeObservationResponse, String> {
        Handler::node_observation(self, req).await
    }

    async fn node_version(
        &mut self,
        req: NodeVersionRequest,
    ) -> Result<NodeVersionResponse, String> {
        Handler::node_version(self, req).await
    }

    async fn node_package(
        &mut self,
        req: NodePackageRequest,
    ) -> Result<NodePackageResponse, String> {
        Handler::node_package(self, req).await
    }

    async fn node_package_install_preflight(
        &mut self,
        req: &NodePackageRequest,
    ) -> Result<InstallPreflight, String> {
        Handler::node_package_install_preflight(self, req).await
    }

    async fn node_package_install(
        &mut self,
        req: NodePackageRequest,
        pkg: &mut PackageReader<'_>,
    ) -> Result<NodePackageResponse, String> {
        Handler::node_package_install(self, req, pkg).await
    }

    async fn node_enroll(&mut self, req: NodeEnrollRequest) -> Result<NodeEnrollResponse, String> {
        Handler::node_enroll(self, req).await
    }
}

#[cfg(test)]
mod tests {
    use num_enum::FromPrimitive;

    use crate::client::RequestCode;

    #[test]
    fn request_code_serde() {
        assert_eq!(7u32, u32::from(RequestCode::ResourceUsage));
        assert_eq!(RequestCode::ResourceUsage, RequestCode::from_primitive(7));
        assert_eq!(22u32, u32::from(RequestCode::DeleteCustomerData));
        assert_eq!(
            RequestCode::DeleteCustomerData,
            RequestCode::from_primitive(22)
        );
    }

    /// The Unsupervised Engine codes take the non-node codes after
    /// `DeleteCustomerData`.
    #[test]
    fn unsupervised_engine_request_codes() {
        let cases: &[(RequestCode, u32)] = &[
            (RequestCode::TrainModel, 23),
            (RequestCode::CloneModel, 24),
            (RequestCode::CancelRun, 25),
            (RequestCode::RunDetectorOnce, 26),
        ];
        for &(code, num) in cases {
            assert_eq!(u32::from(code), num);
            assert_eq!(RequestCode::from_primitive(num), code);
        }
    }

    /// The Semi-supervised Engine's rule push takes the code after the
    /// Unsupervised Engine codes.
    #[test]
    fn signature_rules_request_code() {
        assert_eq!(u32::from(RequestCode::QuietEndpoints), 29);
        assert_eq!(RequestCode::from_primitive(29), RequestCode::QuietEndpoints);
        assert_eq!(u32::from(RequestCode::IndicatorLists), 28);
        assert_eq!(u32::from(RequestCode::SignatureRules), 27);
        assert_eq!(RequestCode::from_primitive(27), RequestCode::SignatureRules);
    }

    #[test]
    fn site_map_request_code() {
        assert_eq!(u32::from(RequestCode::SiteMap), 30);
        assert_eq!(RequestCode::from_primitive(30), RequestCode::SiteMap);
    }

    #[test]
    fn detection_scenarios_request_code() {
        assert_eq!(u32::from(RequestCode::DetectionScenarios), 40);
        assert_eq!(
            RequestCode::from_primitive(40),
            RequestCode::DetectionScenarios
        );
    }

    #[test]
    fn sensor_channels_request_code() {
        assert_eq!(u32::from(RequestCode::SetSensorChannels), 41);
        assert_eq!(
            RequestCode::from_primitive(41),
            RequestCode::SetSensorChannels
        );
    }

    #[test]
    fn packet_request_codes() {
        for (code, number) in [
            (RequestCode::SetPacketStorageRules, 31),
            (RequestCode::SetPacketHolds, 32),
            (RequestCode::HoldPackets, 33),
            (RequestCode::ReleasePacketHold, 34),
            (RequestCode::PacketStorageStatus, 35),
            (RequestCode::StartPacketExtraction, 36),
            (RequestCode::PacketExtractionStatus, 37),
            (RequestCode::UploadPackets, 38),
            (RequestCode::CancelPacketExtraction, 39),
        ] {
            assert_eq!(u32::from(code), number);
            assert_eq!(RequestCode::from_primitive(number), code);
        }
    }

    /// Verify that every node feature-family request code maps to a
    /// stable numeric value and round-trips through `FromPrimitive`.
    #[test]
    fn node_request_code_mapping() {
        let cases: &[(RequestCode, u32)] = &[
            (RequestCode::NodeService, 100),
            (RequestCode::NodeNetworkInterface, 101),
            (RequestCode::NodeHostname, 102),
            (RequestCode::NodeTimeSync, 103),
            (RequestCode::NodeLogging, 104),
            (RequestCode::NodeRemoteAccess, 105),
            (RequestCode::NodePower, 106),
            (RequestCode::NodeObservation, 107),
            (RequestCode::NodeVersion, 108),
            (RequestCode::NodePackage, 109),
            (RequestCode::NodeEnroll, 110),
            (RequestCode::NodeHosts, 111),
            (RequestCode::NodeBackup, 112),
        ];
        for &(code, num) in cases {
            assert_eq!(u32::from(code), num);
            assert_eq!(RequestCode::from_primitive(num), code);
        }
    }

    /// Verify that node request codes do not collide with existing
    /// (non-node) codes and that unknown values still map to `Unknown`.
    #[test]
    fn node_request_codes_no_collision() {
        // All existing non-node codes live in 0..=41; node codes
        // start at 100. Verify that the gap maps to Unknown.
        assert_eq!(
            RequestCode::from_primitive(27),
            RequestCode::SignatureRules,
            "27 remains the signature rule push"
        );
        assert_eq!(RequestCode::from_primitive(28), RequestCode::IndicatorLists);
        assert_eq!(RequestCode::from_primitive(29), RequestCode::QuietEndpoints);
        assert_eq!(RequestCode::from_primitive(30), RequestCode::SiteMap);
        assert_eq!(
            RequestCode::from_primitive(39),
            RequestCode::CancelPacketExtraction
        );
        assert_eq!(
            RequestCode::from_primitive(40),
            RequestCode::DetectionScenarios
        );
        assert_eq!(
            RequestCode::from_primitive(41),
            RequestCode::SetSensorChannels
        );
        assert_eq!(RequestCode::from_primitive(42), RequestCode::Unknown);
        // The gaps below the highest non-node code stay unknown.
        assert_eq!(RequestCode::from_primitive(3), RequestCode::Unknown);
        assert_eq!(RequestCode::from_primitive(11), RequestCode::Unknown);
        assert_eq!(RequestCode::from_primitive(50), RequestCode::Unknown);
        assert_eq!(RequestCode::from_primitive(99), RequestCode::Unknown);
        assert_eq!(
            RequestCode::from_primitive(109),
            RequestCode::NodePackage,
            "109 is now assigned to the node.package family"
        );
        assert_eq!(
            RequestCode::from_primitive(110),
            RequestCode::NodeEnroll,
            "110 is now assigned to the node.enroll family"
        );
        assert_eq!(RequestCode::from_primitive(112), RequestCode::NodeBackup);
        // The first value past the assigned node codes.
        assert_eq!(RequestCode::from_primitive(113), RequestCode::Unknown);
    }

    #[cfg(feature = "server")]
    struct NoopHandler;

    #[cfg(feature = "server")]
    #[async_trait::async_trait]
    impl super::Handler for NoopHandler {}

    #[tokio::test]
    async fn node_hosts_trait_defaults_and_blanket_forwarding() {
        use crate::types::node::{NodeHostsRequest, NodeHostsResponse};

        struct NodeOnly;
        #[async_trait::async_trait]
        impl super::NodeHandler for NodeOnly {}

        struct DefaultHandler;
        #[async_trait::async_trait]
        impl super::Handler for DefaultHandler {}

        struct HostsHandler;
        #[async_trait::async_trait]
        impl super::Handler for HostsHandler {
            async fn node_hosts(
                &mut self,
                req: NodeHostsRequest,
            ) -> Result<NodeHostsResponse, String> {
                assert_eq!(req, NodeHostsRequest::Replace { entries: vec![] });
                Ok(NodeHostsResponse::Done { conflicts: vec![] })
            }
        }

        let request = NodeHostsRequest::Replace { entries: vec![] };
        assert_eq!(
            super::NodeHandler::node_hosts(&mut NodeOnly, request.clone())
                .await
                .unwrap_err(),
            "not supported"
        );
        assert_eq!(
            super::Handler::node_hosts(&mut DefaultHandler, request.clone())
                .await
                .unwrap_err(),
            "not supported"
        );
        assert_eq!(
            super::NodeHandler::node_hosts(&mut DefaultHandler, request.clone())
                .await
                .unwrap_err(),
            "not supported"
        );
        assert_eq!(
            super::NodeHandler::node_hosts(&mut HostsHandler, request)
                .await
                .unwrap(),
            NodeHostsResponse::Done { conflicts: vec![] }
        );
    }

    #[tokio::test]
    #[cfg(feature = "server")]
    async fn delete_customer_data_default_not_supported() {
        let request = crate::types::CustomerDataDeletionRequest {
            id: 42,
            host_fqdn: "sensor.example.com".to_string(),
        };
        let result = super::Handler::delete_customer_data(&mut NoopHandler, &request).await;

        assert_eq!(result.unwrap_err(), "not supported");
    }

    #[tokio::test]
    #[cfg(feature = "server")]
    async fn unsupervised_engine_methods_default_not_supported() {
        let train = crate::types::TrainModelRequest {
            run_id: 7,
            model: "http-baseline".to_string(),
            definition: String::new(),
        };
        let clone = crate::types::CloneModelRequest {
            run_id: 8,
            source: "http-baseline".to_string(),
            target_name: "http-baseline-copy".to_string(),
            strip_events: false,
        };
        let mut handler = NoopHandler;

        let results = [
            super::Handler::train_model(&mut handler, &train).await,
            super::Handler::clone_model(&mut handler, &clone).await,
            super::Handler::cancel_run(&mut handler, 7).await,
            super::Handler::run_detector_once(&mut handler, 1).await,
        ];
        for result in results {
            assert_eq!(result.unwrap_err(), "not supported");
        }
    }

    #[tokio::test]
    #[cfg(feature = "server")]
    async fn signature_rules_default_not_supported() {
        for rules in crate::test::signature_rules() {
            assert_eq!(
                super::Handler::signature_rules(&mut NoopHandler, rules.clone())
                    .await
                    .unwrap_err(),
                "not supported"
            );
        }
    }

    #[tokio::test]
    #[cfg(feature = "server")]
    async fn indicator_lists_default_not_supported() {
        for rules in crate::test::indicator_lists() {
            assert_eq!(
                super::Handler::indicator_lists(&mut NoopHandler, rules.clone())
                    .await
                    .unwrap_err(),
                "not supported"
            );
        }
    }

    #[tokio::test]
    #[cfg(feature = "server")]
    async fn quiet_endpoints_default_not_supported() {
        for endpoints in crate::test::quiet_endpoints() {
            assert_eq!(
                super::Handler::quiet_endpoints(&mut NoopHandler, endpoints)
                    .await
                    .unwrap_err(),
                "not supported"
            );
        }
    }

    #[tokio::test]
    #[cfg(feature = "server")]
    async fn site_map_default_not_supported() {
        for map in crate::test::site_maps() {
            assert_eq!(
                super::Handler::site_map(&mut NoopHandler, map)
                    .await
                    .unwrap_err(),
                "not supported"
            );
        }
    }

    #[tokio::test]
    #[cfg(feature = "server")]
    async fn detection_scenarios_default_not_supported() {
        for scenarios in crate::test::detection_scenarios() {
            assert_eq!(
                super::Handler::detection_scenarios(&mut NoopHandler, scenarios)
                    .await
                    .unwrap_err(),
                "not supported"
            );
        }
    }

    #[tokio::test]
    async fn sensor_channels_and_filesystems_default_not_supported() {
        struct DefaultHandler;
        #[async_trait::async_trait]
        impl super::Handler for DefaultHandler {}

        for channels in crate::test::sensor_channel_lists() {
            assert_eq!(
                super::Handler::set_sensor_channels(&mut DefaultHandler, channels)
                    .await
                    .unwrap_err(),
                "not supported"
            );
        }
        assert_eq!(
            super::Handler::node_observation(
                &mut DefaultHandler,
                super::NodeObservationRequest::Filesystems
            )
            .await
            .unwrap_err(),
            "not supported"
        );
    }

    #[tokio::test]
    async fn packet_methods_default_not_supported() {
        struct DefaultHandler;
        #[async_trait::async_trait]
        impl super::Handler for DefaultHandler {}

        let hold = crate::test::packet_holds().remove(0).remove(0);
        let extraction = crate::test::packet_extraction_requests().remove(0);
        let upload = crate::test::packet_upload_requests().remove(0);
        let mut handler = DefaultHandler;
        let id = hold.id;
        let errors = [
            super::Handler::set_packet_storage_rules(&mut handler, Vec::new())
                .await
                .err(),
            super::Handler::set_packet_holds(&mut handler, Vec::new())
                .await
                .err(),
            super::Handler::hold_packets(&mut handler, hold).await.err(),
            super::Handler::release_packet_hold(&mut handler, id)
                .await
                .err(),
            super::Handler::packet_storage_status(&mut handler)
                .await
                .err(),
            super::Handler::start_packet_extraction(&mut handler, extraction)
                .await
                .err(),
            super::Handler::packet_extraction_status(&mut handler, id)
                .await
                .err(),
            super::Handler::upload_packets(&mut handler, upload)
                .await
                .err(),
            super::Handler::cancel_packet_extraction(&mut handler, id)
                .await
                .err(),
        ];
        for error in errors {
            assert_eq!(error.as_deref(), Some("not supported"));
        }
    }

    /// A `Handler` implementor used to verify that the blanket
    /// `NodeHandler` impl forwards to its `Handler` node methods.
    #[cfg(feature = "server")]
    struct BlanketTestHandler;

    #[cfg(feature = "server")]
    #[async_trait::async_trait]
    impl super::Handler for BlanketTestHandler {
        async fn node_service(
            &mut self,
            _req: crate::types::node::NodeServiceRequest,
        ) -> Result<crate::types::node::NodeServiceResponse, String> {
            Ok(crate::types::node::NodeServiceResponse::Status { active: true })
        }

        async fn node_power(
            &mut self,
            _req: crate::types::node::NodePowerRequest,
        ) -> Result<crate::types::node::NodePowerResponse, String> {
            Ok(crate::types::node::NodePowerResponse::Initiated)
        }
    }

    /// Calling a `NodeHandler` method on a `Handler` implementor
    /// should forward through the blanket impl.
    #[tokio::test]
    #[cfg(feature = "server")]
    async fn blanket_node_handler_forwards_to_handler() {
        use crate::types::node::{
            NodePowerRequest, NodePowerResponse, NodeServiceRequest, NodeServiceResponse,
        };

        let mut h = BlanketTestHandler;

        // Call through `NodeHandler` trait explicitly.
        let service_resp = super::NodeHandler::node_service(
            &mut h,
            NodeServiceRequest::Status {
                service: "test".into(),
            },
        )
        .await;
        assert_eq!(
            service_resp.unwrap(),
            NodeServiceResponse::Status { active: true },
        );

        let power_resp = super::NodeHandler::node_power(&mut h, NodePowerRequest::Reboot).await;
        assert_eq!(power_resp.unwrap(), NodePowerResponse::Initiated);
    }

    /// Default `NodeHandler` methods return `"not supported"` when
    /// the underlying `Handler` does not override them.
    #[tokio::test]
    #[cfg(feature = "server")]
    async fn blanket_node_handler_defaults_not_supported() {
        use crate::types::node::{NodeHostnameRequest, NodeVersionRequest};

        let mut h = BlanketTestHandler;

        // `BlanketTestHandler` does not override `node_hostname` or
        // `node_version`, so the defaults should return an error.
        let hostname_resp =
            super::NodeHandler::node_hostname(&mut h, NodeHostnameRequest::Get).await;
        assert_eq!(hostname_resp.unwrap_err(), "not supported");

        let version_resp = super::NodeHandler::node_version(
            &mut h,
            NodeVersionRequest::SetOsVersion {
                version: "1.0".into(),
            },
        )
        .await;
        assert_eq!(version_resp.unwrap_err(), "not supported");
    }
}
