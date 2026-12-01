//! Outcomes returned by node operations on [`crate::session::ServerHandle`].

use crate::types::node::{NodePackageResponse, NodePowerResponse};

/// Result of a node power-control operation.
///
/// Immediate operations ([`crate::types::node::NodePowerRequest::Reboot`],
/// [`crate::types::node::NodePowerRequest::Shutdown`]) return [`Sent`](Self::Sent) after
/// the request frame has been written and the send stream finished.
/// The agent may close the connection while processing the command,
/// so no response is awaited.
///
/// Graceful operations ([`crate::types::node::NodePowerRequest::GracefulReboot`],
/// [`crate::types::node::NodePowerRequest::GracefulShutdown`]) return
/// [`Response`](Self::Response) after receiving the agent's
/// acknowledgment.
#[derive(Debug)]
pub enum NodePowerOutcome {
    /// The request was sent successfully; no response is expected.
    Sent,
    /// The agent responded with a [`NodePowerResponse`].
    Response(NodePowerResponse),
}

/// The *terminal* preflight verdicts of a package install.
///
/// [`Proceed`](crate::types::node::InstallPreflight::Proceed) is
/// deliberately absent — it is a continuation, not a terminal frame —
/// so it cannot be placed inside an
/// [`InstallOutcome::Preflight`].  This mirrors the terminal arms of
/// the wire [`InstallPreflight`](crate::types::node::InstallPreflight);
/// the manager builds it from the step-2 frame and never surfaces
/// `Proceed` here.
///
/// Every verdict here is terminal and is reached before any package
/// bytes move.  What each one is decided from differs: some read the
/// framed request alone, while
/// [`NamespaceUnconfigured`](Self::NamespaceUnconfigured) and
/// [`EnrollmentUnsupported`](Self::EnrollmentUnsupported) also
/// consult the agent's own configuration and capabilities,
/// respectively. [`ConfigTemplateOnUpdate`](Self::ConfigTemplateOnUpdate)
/// also consults the agent's installed-build record, and
/// [`UnknownConfigTemplate`](Self::UnknownConfigTemplate) its compiled-in
/// template catalog.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TerminalPreflight {
    /// The build is already installed and its unit is not failed.
    AlreadyApplied,
    /// The target filesystem cannot hold the package, decided from
    /// the request's `size` alone before any bytes move.
    InsufficientDiskSpace {
        /// The filesystem that is short of space.
        filesystem: String,
        /// The space in bytes the install needs.
        required: u64,
        /// The space in bytes currently available.
        available: u64,
    },
    /// The request is an update and it carried
    /// [`bind_addrs`](crate::types::node::NodePackageRequest::Install::bind_addrs).
    /// Addresses are fixed at first install, so the map is neither
    /// obeyed nor dropped.  Terminal and not retryable.
    BindAddrsOnUpdate,
    /// The agent's per-host configuration carries no product
    /// namespace, so it cannot compose a single managed path.
    /// Terminal and not retryable.
    NamespaceUnconfigured,
    /// The agent does not advertise the enrollment capability, and
    /// this is a first install carrying
    /// [`bootstrap_material`](crate::types::node::NodePackageRequest::Install::bootstrap_material).
    /// Terminal for this attempt and not retryable, so the manager
    /// discharges the attempt's owed cleanup rather than holding it
    /// open.
    EnrollmentUnsupported,
    /// The request is an update and it carried
    /// [`config_template`](crate::types::node::NodePackageRequest::Install::config_template).
    /// Templates are rendered once, at first install: obeying it would
    /// overwrite the instance's configuration, and dropping it would let
    /// the manager believe it was applied. Decided before any bytes move
    /// from the request and the agent's installed-build record. Terminal
    /// and not retryable; the id is never examined, so an unknown id also
    /// gets this verdict rather than [`UnknownConfigTemplate`](Self::UnknownConfigTemplate).
    ConfigTemplateOnUpdate,
    /// A first install names an id the agent's compiled-in catalog does
    /// not hold for `target`, including a component with no templates and
    /// the empty string. Decided before any bytes move from the request
    /// and that catalog. Terminal and not retryable: the answer remains
    /// identical until a build linking a catalog that holds the id is deployed.
    UnknownConfigTemplate {
        /// The refused id, returned unchanged so the manager can name it
        /// without correlating back to the attempt.
        id: String,
    },
}

/// Which branch of the package-install exchange terminated, so that a
/// caller cannot mistake a preflight refusal for an applied install.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InstallOutcome {
    /// The exchange ended at the preflight verdict.  No package bytes
    /// were sent.  The carried [`TerminalPreflight`] is by
    /// construction one of the terminal wire verdicts, never
    /// `Proceed`.
    Preflight(TerminalPreflight),
    /// The package bytes were streamed and the agent answered once
    /// with its terminal response.
    Applied(NodePackageResponse),
}
