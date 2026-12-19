//! # review-protocol
//!
//! This crate defines the wire and API surface used to interact with
//! review nodes and services. It focuses on a small set of long-lived
//! abstractions that embedding applications should rely on when
//! integrating with the review protocol.
//!
//! Sessions provide agent defaults (5-second keepalive,
//! maximum connection receive credit, and a 30-second idle timeout); server
//! defaults are unchanged. With `client`, `session::client_config_from_pem` builds
//! client TLS offering only X25519MLKEM768 over TLS 1.3 using an explicit aws-lc-rs
//! provider. Detection event senders offer `finish_and_wait` for transport receipt
//! through FIN, with a matchable peer stop code. Agent runners distinguish response
//! write failures from failures outside response writing through `AgentRunError`.
//! See [`session`] for lifecycle details.
//!
//! ## Public modules
//!
//! - [`session`] – Agent connectors, server listeners, typed operation handles,
//!   and incoming request and detection-event runners.
//! - [`server`] – Server handler traits and node operation result types.
//! - [`types`] – Shared types used across the protocol surface.
//! - [`service_id`] – Definitions and helpers for [`ServiceId`], the
//!   key used to scope authorization and identify services.
//! - [`auth`] – Authorization-related types and helpers.
//! - [`protocol_error`] – Semantic error categories
//!   ([`ProtocolErrorKind`]) for internal classification.
//!
//! ## Node API family
//!
//! The preferred public terminology for the APIs that operate on an
//! agent/node is **node**. The node API family groups the endpoints and
//! types that model long-lived interactions with a managed node.
//! Embedding applications should treat the node APIs as the stable
//! surface for node-centric operations. Item-level docs on the
//! node-related modules provide concrete guidance and examples.
//!
//! ## Package install and node enrollment
//!
//! Two request families extend the node API family beyond the nine
//! configuration-oriented ones.
//!
//! **`node.package` (request code 109)** manages the components installed on
//! a node. `Remove`, `ListInstalled`, `Status`, `ListHostPorts` and
//! `ApplyConfig` are unary.
//! `ListHostPorts` reports the host's taken `(transport, port)` pairs, so a
//! manager can choose bind addresses that do not collide; it is host-wide and
//! carries no target. `ApplyConfig` changes an installed instance's managed
//! config without a new package, and a manager sends it only to an agent
//! advertising `node.package.managed-config`. `Install` is
//! not: its payload does not travel in the request message but streams
//! afterwards. The manager sends the framed request, the agent answers with one
//! `InstallPreflight` verdict, and only on `Proceed` does the manager stream
//! the `.pkg` bytes as length-prefixed chunks over the request's own
//! bi-stream, followed by exactly one terminal response. A refusal is
//! terminal at the verdict, before a single byte of payload is sent. The
//! agent's handler receives the bytes through a `request::PackageReader`
//! bounded to the request's declared size, so it cannot over-read into the
//! next request frame.
//!
//! `Install` also carries the reserved `"trust"` target, which delivers a
//! release-signing trust-set generation rather than an installable component.
//! It travels the same streaming path and reports `TrustActive`,
//! `StaleTrustSet` or `UnsupportedManifestFormat`, each carrying the agent's
//! active trust epoch.
//!
//! **`node.enroll` (request code 110)** is unary, and is directed at the
//! agent that runs the registrar. `Register` returns the bootstrap material
//! for a service identity; `Deregister` returns `Done`. Registrar failures
//! are typed values on the response rather than strings, so a caller
//! classifies them by pattern-matching and reads `retry_after()` and
//! `leaves_teardown_owed()` off them.
//!
//! ## Capability routing is the manager's job
//!
//! Not every agent serves these families. An agent advertises what it carries
//! in [`AgentInfo::capabilities`], whose tags are named by
//! [`types::capability`] — `node.package` and `node.enroll` among them.
//!
//! **This crate transports that set and never inspects it.**
//! `session::UnadmittedSession::agent_claims` exposes the decoded [`AgentInfo`];
//! the manager-side send paths take no capability set and
//! consult none. A manager that routes codes 109 and 110 therefore reads the
//! advertised set itself and decides for itself which agents to send them to.
//! Nothing here withholds a request code from an agent, and the tags are
//! advertised rather than authoritative — a manager corroborates a
//! security-sensitive claim elsewhere before granting anything.
//!
//! An agent that advertises nothing decodes to an empty set. It stays
//! connected and is simply not sent those codes by a manager that applies the
//! rule. If one is sent anyway, the agent still fails closed: a code it does
//! not know answers `"unknown request code"`, and a family it dispatches but
//! does not implement answers `"not supported"`.
//!
//! ## Protocol version and compatibility
//!
//! The connector advertises the linked library's wire protocol version, and
//! the server uses it as its inclusive ceiling and success reply. A manager
//! supplies its own acceptance requirement, such as [`MIN_PROTOCOL_VERSION_REQ`].
//! The wire protocol version is distinct from the crate version.
//!
//! The floor exists so that an agent too old to install anything is refused
//! **at handshake** rather than one request at a time. It is not a substitute
//! for capability routing, and capability routing is not a substitute for it:
//! the two do different jobs. The version window says whether the two peers
//! speak the same protocol at all; the capability set says which roles this
//! particular agent fills, which is version-independent and is the durable
//! half of the pair.
//!
//! Version skew does not break the handshake in either direction. The
//! capability tail decodes tolerantly: an agent predating the tail sends only
//! the base fields and is decoded with an empty capability set and unknown
//! readings for the rest, and an agent sending the full tail is read by an
//! older manager that ignores the trailing bytes. A manager that has not
//! raised its floor keeps talking to a new agent, and a new manager keeps
//! talking to an old agent it chooses not to gate.
//!
//! ## Authorization model
//!
//! Authorization in this crate assumes certificate-backed peer identity
//! is available at request time. The embedding application provides
//! `PeerContext` at each authorization decision point—both when
//! handling incoming requests and when issuing authorized calls to
//! agents through `session::ServerHandle`. The crate does not embed a policy engine:
//! authorization decisions are made by the embedding application using
//! the identity and the [`ServiceId`] to scope policies. In short:
//!
//! 1. Peer identity is certificate-backed and surfaced as
//!    `PeerContext`.
//! 2. Policy is supplied and enforced by the embedding application
//!    outside this crate.
//! 3. Authorization is keyed by [`ServiceId`] so policies can be
//!    targeted to individual services.
//!
//! ### Richer context with `AuthorizationContext`
//!
//! [`AuthorizationContext`] extends the authorization model with
//! optional authenticated metadata (agent kind, roles, protocol
//! version, and application-supplied attributes) without changing
//! the wire format or breaking existing code.
//! [`ServiceId`] remains **separate** from `AuthorizationContext`
//! so the operation being authorized is always explicit.
//!
//! Existing [`Authorizer`] implementations continue to work
//! unchanged.  To use them where an [`AuthorizerV2`] is required,
//! wrap with [`AuthorizerV2Adapter`].  New code that needs the
//! richer metadata can implement [`AuthorizerV2`] directly.
//! See [`auth::AuthorizationContext`] for construction examples
//! and migration guidance.
//!
//! **Compatibility:** policy engines remain outside
//! `review-protocol`.  This crate provides identity plumbing and
//! dispatch hooks; the actual allow/deny logic belongs to the
//! embedding application.  Existing `PeerContext` flows continue
//! to work unchanged — no migration is required until the
//! application opts in to the richer context.
//!
//! [`AuthorizationContext`]: auth::AuthorizationContext
//! [`Authorizer`]: auth::Authorizer
//! [`AuthorizerV2`]: auth::AuthorizerV2
//! [`AuthorizerV2Adapter`]: auth::AuthorizerV2Adapter
//!
//! ## Further reading
//!
//! Release-specific rollout choreography and sequencing are documented
//! in `CHANGELOG.md`. Item-level docs on each module contain
//! implementation detail.
//!
//! [`ServiceId`]: crate::service_id::ServiceId

#[cfg(any(feature = "client", feature = "server"))]
pub mod auth;
pub mod client;
pub mod protocol_error;
#[cfg(feature = "client")]
pub mod request;
pub mod server;
#[cfg(any(feature = "client", feature = "server"))]
pub mod service_id;
#[cfg(any(feature = "client", feature = "server"))]
pub mod session;
#[cfg(any(
    feature = "test-support",
    all(test, any(feature = "client", feature = "server"))
))]
#[doc(hidden)]
pub mod test;
pub mod types;
#[cfg(any(feature = "client", feature = "server"))]
mod wire;

use std::{collections::BTreeSet, net::SocketAddr};

use serde::{Deserialize, Serialize};
#[cfg(feature = "server")]
pub use server::DetectionEventStreamHandler;

pub use self::protocol_error::ProtocolErrorKind;
use crate::types::{AuditHealth, ManifestFormatRange, ProvisioningFingerprint, Status};

/// The wire protocol version this crate's surface implements (`0.65.0`).
///
/// This is the **protocol** version, and it is neither the crate version nor
/// derived from it. The two namespaces are unrelated in meaning and decades
/// apart in value, and deriving one from the other breaks a live deployment in
/// both directions: a requirement built from the crate version is weaker than
/// the one already in force and admits the agents it was meant to exclude,
/// while a ceiling built from it refuses every agent in the field.
///
/// The connector advertises this as the agent's `protocol_version`, and
/// `session::ProtocolWindow::new` uses it as the advertised upper bound.
///
/// It is a `&str` rather than a `semver::Version` because that type is not
/// const-constructible and `semver` is an optional dependency. The window
/// parses it when constructed.
///
/// The value is maintained by hand, and nothing in this crate can check it
/// against the deployed fleet.
#[cfg(any(feature = "client", feature = "server", test))]
const PROTOCOL_VERSION: &str = "0.65.0";

/// The protocol version requirement a manager that intends to route the
/// `node.package` (code 109) and `node.enroll` (code 110) request families
/// enforces.
///
/// This is a requirement in the **protocol** namespace, not the crate's.
/// The wire protocol version and the crate version must not be conflated.
///
/// A manager passes it to `session::ProtocolWindow::new` as `requirement`, which
/// refuses an agent too old to serve those families at the handshake rather
/// than one request at a time. The crate applies no such policy of its own:
/// this is a value a caller may pass, and a caller that passes its own
/// requirement is unaffected.
pub const MIN_PROTOCOL_VERSION_REQ: &str = ">=0.49.0";

/// The protocol requirement of the exclusion-list and watchlist exchanges, which
/// carry `types::NetworkListItem` lists from `0.50.0` on.
#[cfg(any(feature = "client", feature = "server"))]
pub(crate) const NETWORK_LIST_ITEMS_REQ: &str = ">=0.50.0";

/// Returns the first of `versions` that is not a protocol version of at least
/// `0.50.0`, the one that keeps a connection off the exclusion-list and watchlist
/// exchanges, or `None` when every one of them speaks the item lists.
///
/// A version that does not parse is returned too: nothing shows that it
/// speaks the item lists, and a `0.49.0` list payload can decode as a
/// different item list rather than fail.
#[cfg(any(feature = "client", feature = "server"))]
pub(crate) fn network_list_blocker<'a>(
    versions: impl IntoIterator<Item = &'a str>,
) -> Option<&'a str> {
    const FIRST: semver::Version = semver::Version::new(0, 50, 0);
    versions
        .into_iter()
        .find(|version| semver::Version::parse(version).map_or(true, |version| version < FIRST))
}

/// Properties of an agent.
///
/// # Wire compatibility
///
/// `AgentInfo` is exchanged as a single bincode-encoded frame, and bincode is
/// positional and not self-describing: a decoder that expects a field the
/// encoder did not write reads past the end of the buffer and fails. The five
/// fields up to and including `status` are therefore the **base**, always
/// present, and every field after them belongs to the **conditional tail**.
///
/// The tail is `capabilities`, `active_trust_epoch`, `manifest_formats`,
/// `provisioning_fingerprint`, `audit_health`, **in that order, which is
/// contractual**. A decoder reads the base first and then each tail field from
/// whatever bytes are left over, each field consuming exactly its own bytes, so
/// it may stop at any field boundary; a field the peer did not send reads as
/// unknown. Any future field follows the same discipline: append it at the tail,
/// extend the conditional decode, and let it consume exactly its own bytes.
/// Never insert a field in the middle, and never reorder.
///
/// The rule holds in both directions. An old peer sends only the base and the
/// new decoder fills the tail with unknown readings; a new peer sends the full
/// tail and an old decoder ignores the trailing bytes, because the frame is
/// length-delimited and `oinq::frame::recv` discards whatever follows the struct
/// it decoded.
///
/// A tail that is **present but does not decode** is an error, never an absent
/// tail: unknown readings apply only when there are no leftover bytes at all.
/// Silently treating a corrupt tail as absent would drop a security-relevant
/// claim — a peer that should advertise `registrar` or `colocated:*` would look
/// like one that simply claims nothing.
///
/// The derived `Serialize` writes the base followed by the tail in declaration
/// order, so sending an `AgentInfo` through the session handshake produces exactly
/// the layout described here.
///
/// The derived `Deserialize`, by contrast, is **not** the conditional decode: it
/// is positional like any other bincode decode and so demands the full tail,
/// failing on the base-only frame an older agent sends. The session handshake
/// applies the rule above and exposes the result through
/// `session::UnadmittedSession::agent_claims`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AgentInfo {
    #[serde(rename = "agent_name", alias = "app_name")]
    pub agent_name: String,
    #[serde(rename = "agent_version", alias = "app_version", alias = "version")]
    pub agent_version: String,

    /// The wire protocol version the agent advertises.
    ///
    /// This is the version advertised by the peer, preserved from the handshake.
    /// The connector supplies the linked library's wire version automatically.
    pub protocol_version: String,
    pub addr: SocketAddr,
    pub status: Status,

    // ── conditional tail ───────────────────────────────────────
    //
    // Append-only, decoded in declaration order. See the type-level
    // documentation before adding a field here.
    /// Namespaced capability tags the agent advertises.
    ///
    /// The set is **open**: [`types::capability`] lists the tags this crate
    /// knows about, but a consumer validates the ones it knows and preserves
    /// the rest untouched. A new capability is just another tag and needs no
    /// wire change, and one agent may hold several roles at once.
    ///
    /// Security-sensitive tags are **advertised, not authoritative**. This
    /// crate transports them; a manager corroborates them elsewhere before
    /// granting anything.
    ///
    /// This is unrelated to the crate's other `capabilities`, the
    /// `Vec<String>` on `auth::ProtocolMetadata`: a different field on a
    /// different type, attached to an `auth::AuthorizationContext` and never
    /// present on the handshake struct. The two are not merged, and whether
    /// they should ever converge is a question for elsewhere.
    ///
    /// An empty set means the agent advertised nothing — including the case of
    /// a peer too old to send the field at all.
    ///
    /// [`types::capability`]: crate::types::capability
    pub capabilities: BTreeSet<String>,

    /// The release-signing trust-set generation the agent reports itself
    /// active on, or `None` when the epoch is unknown.
    ///
    /// `None` means **unknown**, not epoch 0 and not confirmed.
    ///
    /// The value is agent-asserted, so it bounds the agent's status
    /// **downward only**: a consumer clamps it against its own active epoch,
    /// where a report at or below that epoch may mark the host caught up, and
    /// a report **above** it is treated as un-confirmed, never as confirmed.
    /// This crate does not implement the clamp; it transports the reading, and
    /// the consumer applies the rule.
    ///
    /// This is the **connect-time** reading only. It is exchanged once per
    /// connection and so cannot report an activation that happens later on a
    /// still-open connection; the per-apply trust acknowledgement carries that
    /// half of the picture.
    pub active_trust_epoch: Option<u64>,

    /// The range of package-manifest `format_version` values the agent can
    /// decode, or `None` when the agent did not report one.
    ///
    /// `None` means the agent's range is unknown, and the safe assumption is
    /// the launch format only.
    pub manifest_formats: Option<ManifestFormatRange>,

    /// Digests of the provisioning file as read by the enforcing daemon and
    /// relayed by the agent, or `None` when the agent did not report them.
    pub provisioning_fingerprint: Option<ProvisioningFingerprint>,

    /// The registrar's audit-store health, relayed from its local endpoint, or
    /// `None` when the agent did not report it.
    pub audit_health: Option<AuditHealth>,
}

/// Agent metadata supplied to the connector. The wire version is added automatically.
#[derive(Clone, Debug)]
pub struct AgentMetadata {
    /// Agent name.
    pub agent_name: String,
    /// Agent application version.
    pub agent_version: String,
    /// Agent address.
    pub addr: SocketAddr,
    /// Agent status.
    pub status: Status,
    /// Agent capabilities.
    pub capabilities: BTreeSet<String>,
    /// Reported active trust epoch, if known.
    pub active_trust_epoch: Option<u64>,
    /// Supported manifest formats, if known.
    pub manifest_formats: Option<ManifestFormatRange>,
    /// Provisioning fingerprint, if known.
    pub provisioning_fingerprint: Option<ProvisioningFingerprint>,
    /// Audit health, if known.
    pub audit_health: Option<AuditHealth>,
}

impl From<&AgentInfo> for AgentMetadata {
    fn from(info: &AgentInfo) -> Self {
        Self {
            agent_name: info.agent_name.clone(),
            agent_version: info.agent_version.clone(),
            addr: info.addr,
            status: info.status,
            capabilities: info.capabilities.clone(),
            active_trust_epoch: info.active_trust_epoch,
            manifest_formats: info.manifest_formats,
            provisioning_fingerprint: info.provisioning_fingerprint.clone(),
            audit_health: info.audit_health,
        }
    }
}

impl AgentMetadata {
    #[cfg(feature = "client")]
    pub(crate) fn with_version(&self, version: &str) -> AgentInfo {
        AgentInfo {
            protocol_version: version.to_owned(),
            agent_name: self.agent_name.clone(),
            agent_version: self.agent_version.clone(),
            addr: self.addr,
            status: self.status,
            capabilities: self.capabilities.clone(),
            active_trust_epoch: self.active_trust_epoch,
            manifest_formats: self.manifest_formats,
            provisioning_fingerprint: self.provisioning_fingerprint.clone(),
            audit_health: self.audit_health,
        }
    }
}

/// The base fields of [`AgentInfo`], i.e. everything before the conditional
/// tail.
///
/// Decoding the tail requires knowing where the base ends, and bincode reports
/// that only as the number of bytes a decode consumed — so the base needs a type
/// of its own that stops at `status`. The fields must mirror the leading fields
/// of `AgentInfo` exactly. Two tests catch drift between them:
/// `agent_info_encodes_base_then_tail` fails if `AgentInfo` gains a field ahead
/// of the tail, and `base_only_decoder_ignores_the_tail` fails if this struct
/// stops consuming exactly the base.
#[cfg(feature = "server")]
#[derive(Deserialize)]
struct AgentInfoBase {
    #[serde(rename = "agent_name", alias = "app_name")]
    agent_name: String,
    #[serde(rename = "agent_version", alias = "app_version", alias = "version")]
    agent_version: String,
    protocol_version: String,
    addr: SocketAddr,
    status: Status,
}

#[cfg(test)]
mod tests {
    #[test]
    fn protocol_version_constants() {
        assert_eq!(crate::PROTOCOL_VERSION, "0.65.0");
        assert_eq!(crate::MIN_PROTOCOL_VERSION_REQ, ">=0.49.0");
    }
}
