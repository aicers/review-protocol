//! Authorization hooks for request dispatch.
//!
//! This module bridges certificate-backed peer identity
//! ([`PeerContext`]) with application-supplied authorization
//! policy ([`Authorizer`]).  The crate itself embeds no policy
//! rules—the actual allow/deny decisions belong to the embedding
//! application (e.g. `REview`), which implements the
//! [`Authorizer`] trait and passes it to the server's request
//! runner through [`AuthorizerV2Adapter`]. Outgoing operations are authorized
//! by the application before calling its session handle.
//!
//! # Design
//!
//! - [`ServiceId`], not wire
//!   `RequestCode`, is the semantic key for authorization.
//!   Every authorization decision receives the logical
//!   `ServiceId` that identifies the requested operation
//!   (e.g. `"node.power.reboot"`).
//! - [`PeerContext`] carries certificate-backed identity only;
//!   self-reported identity is not used at this layer.
//! - The default [`NoopAuthorizer`] permits all requests,
//!   ensuring backward compatibility when no policy is
//!   configured.
//!
//! # How identity and policy interact
//!
//! 1. When a connection is established, the server constructs a
//!    [`PeerContext`] from the peer's TLS/QUIC certificate.
//! 2. For each request, the server resolves the wire request code
//!    to a [`ServiceId`] and calls
//!    [`Authorizer::authorize`] with the peer's identity and the
//!    target service.
//! 3. If `authorize` returns `Ok(())`, the request is dispatched
//!    normally.  If it returns
//!    `Err(`[`AuthorizationError`]`)`, the server sends an error
//!    response and returns
//!    [`io::ErrorKind::PermissionDenied`](std::io::ErrorKind::PermissionDenied).

use std::collections::HashMap;
use std::fmt;

use crate::service_id::ServiceId;

/// Certificate-backed peer identity for authorization decisions.
///
/// A `PeerContext` is constructed from the TLS/QUIC connection
/// certificate—never from self-reported data—and represents the
/// authoritative identity of a connected peer.  The embedding
/// application populates this when accepting a connection and
/// passes it to the [`Authorizer`] on every request.
///
/// # Authoritative fields
///
/// All fields are derived from the peer's certificate:
///
/// - **[`name`](Self::name)** — peer identifier, typically the
///   certificate Common Name (CN) or the connection address.
///   This is the primary identity key.
/// - **[`subject`](Self::subject)** — the full certificate
///   subject DN (e.g. `"CN=agent-1,O=Acme"`), if available.
/// - **[`fingerprint`](Self::fingerprint)** — hex-encoded
///   certificate fingerprint, if available.
///
/// Because these values originate from the certificate, they
/// should be treated as the sole basis for identity in
/// [`Authorizer`] implementations.  Do not rely on
/// transport-layer metadata (IP addresses, port numbers) for
/// authorization decisions.
///
/// # Construction
///
/// Use the builder-style API to construct a context:
///
/// ```
/// use review_protocol::auth::PeerContext;
///
/// let peer = PeerContext::new("agent-1")
///     .with_subject("CN=agent-1,O=Acme")
///     .with_fingerprint("aa:bb:cc");
///
/// assert_eq!(peer.name(), "agent-1");
/// assert_eq!(peer.subject(), Some("CN=agent-1,O=Acme"));
/// ```
#[derive(Clone, Debug)]
pub struct PeerContext {
    /// Peer identifier string, typically derived from the
    /// certificate common name or connection address.
    name: String,
    /// Certificate subject (e.g. the full subject DN), if
    /// available from the peer certificate.
    subject: Option<String>,
    /// Certificate fingerprint (hex-encoded), if available.
    fingerprint: Option<String>,
}

impl PeerContext {
    /// Creates a new `PeerContext` with the given peer name.
    ///
    /// The name is typically derived from the certificate common
    /// name or the connection address.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            subject: None,
            fingerprint: None,
        }
    }

    /// Sets the certificate subject.
    #[must_use]
    pub fn with_subject(mut self, subject: impl Into<String>) -> Self {
        self.subject = Some(subject.into());
        self
    }

    /// Sets the certificate fingerprint (hex-encoded).
    #[must_use]
    pub fn with_fingerprint(mut self, fingerprint: impl Into<String>) -> Self {
        self.fingerprint = Some(fingerprint.into());
        self
    }

    /// Returns the peer name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the certificate subject, if available.
    #[must_use]
    pub fn subject(&self) -> Option<&str> {
        self.subject.as_deref()
    }

    /// Returns the certificate fingerprint, if available.
    #[must_use]
    pub fn fingerprint(&self) -> Option<&str> {
        self.fingerprint.as_deref()
    }
}

/// Certificate-backed identity extracted from a [`PeerContext`].
///
/// `PeerIdentity` captures the subset of [`PeerContext`] fields
/// that represent the authenticated identity of a peer: the peer
/// name (typically the certificate CN), the optional certificate
/// subject DN, and the optional certificate fingerprint.
///
/// This type is used as the `peer_identity` field of
/// [`AuthorizationContext`] so that authorization decisions can
/// reference the identity without carrying the full
/// [`PeerContext`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerIdentity {
    /// Peer identifier string, typically derived from the
    /// certificate common name or connection address.
    name: String,
    /// Full certificate subject DN (e.g. `"CN=agent-1,O=Acme"`),
    /// if available from the peer certificate.
    subject: Option<String>,
    /// Hex-encoded certificate fingerprint, if available.
    fingerprint: Option<String>,
}

impl PeerIdentity {
    /// Returns the peer name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the certificate subject, if available.
    #[must_use]
    pub fn subject(&self) -> Option<&str> {
        self.subject.as_deref()
    }

    /// Returns the certificate fingerprint, if available.
    #[must_use]
    pub fn fingerprint(&self) -> Option<&str> {
        self.fingerprint.as_deref()
    }
}

impl From<&PeerContext> for PeerIdentity {
    fn from(peer: &PeerContext) -> Self {
        Self {
            name: peer.name().to_owned(),
            subject: peer.subject().map(str::to_owned),
            fingerprint: peer.fingerprint().map(str::to_owned),
        }
    }
}

/// The kind of agent or component that authenticated.
///
/// `AgentKind` is an optional classifier attached to an
/// [`AuthorizationContext`].  It lets authorization policies
/// distinguish between different roles in the system without
/// inspecting certificate fields directly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgentKind {
    /// An agent managed by the review system.
    Agent,
    /// A proxy or relay acting on behalf of another peer.
    Proxy,
    /// An application-defined kind not covered by the standard
    /// variants.
    Other(String),
}

impl fmt::Display for AgentKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Agent => f.write_str("agent"),
            Self::Proxy => f.write_str("proxy"),
            Self::Other(s) => f.write_str(s),
        }
    }
}

/// Protocol and capability metadata for an authenticated peer.
///
/// `ProtocolMetadata` is an optional extension attached to an
/// [`AuthorizationContext`].  It carries version and capability
/// information that the embedding application may use to make
/// policy decisions (e.g. denying requests from outdated agents).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProtocolMetadata {
    /// Protocol version string (e.g. `"0.17.0"`), if known.
    pub version: Option<String>,
    /// Capability tokens advertised by the peer.
    pub capabilities: Vec<String>,
}

/// Authenticated peer metadata for richer authorization decisions.
///
/// `AuthorizationContext` bundles certificate-backed
/// [`PeerIdentity`] with optional embedding-application-supplied
/// metadata (agent kind, roles, protocol information, and an
/// arbitrary attribute map).  It is designed as an **additive,
/// non-breaking** extension alongside the existing [`PeerContext`]
/// and [`ServiceId`] types.
///
/// # What belongs in `AuthorizationContext`
///
/// Only **authenticated peer metadata** set by the server or the
/// authentication layer should appear here:
///
/// - **Certificate identity** — name, subject DN, fingerprint
///   (carried as [`PeerIdentity`]).
/// - **Agent kind** — [`AgentKind`] classifier assigned by the
///   server during connection setup.
/// - **Roles** — role strings assigned by the server or extracted
///   from verified claims (e.g. an auth token validated at
///   connection time).
/// - **Protocol metadata** — [`ProtocolMetadata`] such as the
///   protocol version advertised during the handshake.
/// - **Authenticated attributes** — arbitrary key-value pairs
///   that the embedding application populates from its own
///   trusted context (e.g. tenant ID, deployment zone).
///
/// # What does *not* belong
///
/// - **[`ServiceId`]** — the operation being requested is
///   **not** part of `AuthorizationContext`.  Authorization
///   decisions receive `AuthorizationContext` and `ServiceId`
///   as separate inputs so that the operation being authorized
///   is always explicit.  See the [`AuthorizerV2`] trait and
///   the [`AuthorizerV2Adapter`] examples for the recommended
///   calling convention.
/// - **Untrusted request data** — request bodies, query
///   parameters, HTTP headers, or any other payload-provided
///   value must never be placed in this type.
/// - **Ephemeral connection metadata** — IP addresses, port
///   numbers, or other transport-layer details that may change
///   between requests.
///
/// # Relationship to `PeerContext` and `ServiceId`
///
/// - [`PeerContext`] remains the primary type for establishing
///   certificate-backed identity at connection time.
///   `AuthorizationContext` **derives** its [`peer_identity`]
///   from a `PeerContext` via [`From<&PeerContext>`] or the
///   explicit constructors.
/// - [`ServiceId`] identifies the
///   operation being requested and is **not** included in
///   `AuthorizationContext`.  Authorization decisions should
///   receive `AuthorizationContext` and `ServiceId` as separate
///   inputs so that the operation being authorized is always
///   explicit.
///
/// [`peer_identity`]: Self::peer_identity
///
/// # Security guidance
///
/// **Every field in `AuthorizationContext` must be populated from
/// authenticated sources only** — the peer's TLS/QUIC certificate
/// or the embedding application's own trusted inputs.  The
/// constructors deliberately accept only [`PeerContext`] (which
/// is itself certificate-backed) and explicit parameters that the
/// embedding application provides from its trusted context.
///
/// The [`attributes`](Self::attributes) map is an explicit
/// extension point for embedding-application-supplied metadata.
/// **Do not populate it from request bodies, query parameters, or
/// any other untrusted payload.**  If an embedding application
/// needs to carry user-supplied attributes, it must authenticate
/// and validate them before placing them in this map.
///
/// In particular:
///
/// - **Never populate from untrusted payloads.**  Request bodies,
///   headers, and query strings are not authenticated sources.
/// - **Validate before inserting.**  If the embedding application
///   must carry user-supplied attributes, authenticate and
///   validate them at connection setup — not at request time.
/// - **Treat all fields as authoritative.**  Downstream policy
///   code assumes these values were set by the authentication
///   layer.  Corrupting them undermines every authorization
///   decision.
///
/// # Construction
///
/// Use [`from_peer_context`](Self::from_peer_context) for a
/// minimal context derived from a certificate, or
/// [`from_authenticated_inputs`](Self::from_authenticated_inputs)
/// when the embedding application can supply additional
/// authenticated metadata:
///
/// ```
/// use review_protocol::auth::{
///     AuthorizationContext, PeerContext,
/// };
///
/// let peer = PeerContext::new("agent-1")
///     .with_subject("CN=agent-1,O=Acme")
///     .with_fingerprint("aa:bb:cc");
///
/// // Minimal context — only certificate identity.
/// let ctx = AuthorizationContext::from_peer_context(&peer);
/// assert_eq!(ctx.peer_identity().name(), "agent-1");
/// assert!(ctx.agent_kind().is_none());
/// ```
///
/// A helper adapter can convert from an authenticated connection
/// into an `AuthorizationContext` with richer metadata:
///
/// ```
/// use std::collections::HashMap;
/// use review_protocol::auth::{
///     AgentKind, AuthorizationContext, PeerContext,
///     ProtocolMetadata,
/// };
///
/// /// Builds an `AuthorizationContext` from an authenticated
/// /// connection's certificate and server-side metadata.
/// fn context_from_authenticated_connection(
///     peer: &PeerContext,
///     agent_kind: AgentKind,
///     roles: Vec<String>,
/// ) -> AuthorizationContext {
///     let meta = ProtocolMetadata {
///         version: Some("0.17.0".into()),
///         capabilities: vec!["streaming".into()],
///     };
///     let mut attrs = HashMap::new();
///     attrs.insert("tenant".into(), "acme-corp".into());
///
///     AuthorizationContext::from_authenticated_inputs(
///         peer,
///         Some(agent_kind),
///         Some(roles),
///         Some(meta),
///         Some(attrs),
///     )
/// }
///
/// let peer = PeerContext::new("agent-1")
///     .with_subject("CN=agent-1,O=Acme");
/// let ctx = context_from_authenticated_connection(
///     &peer,
///     AgentKind::Agent,
///     vec!["reader".into()],
/// );
/// assert_eq!(ctx.peer_identity().name(), "agent-1");
/// assert_eq!(ctx.agent_kind().unwrap().to_string(), "agent");
/// ```
///
/// # Migration guidance
///
/// `AuthorizationContext` is additive.  Existing code that passes
/// `&PeerContext` to [`Authorizer::authorize`] continues to work
/// unchanged.  When an embedding application is ready to supply
/// richer metadata, it can construct an `AuthorizationContext` and
/// pass it alongside the `ServiceId` to its own policy layer.
///
/// The recommended migration path is:
///
/// 1. **Keep existing `Authorizer` implementations.**  They
///    continue to work at every call site that accepts
///    `&dyn Authorizer`.
/// 2. **Wrap with [`AuthorizerV2Adapter`]** wherever a new
///    `_with_context` call site requires `&dyn AuthorizerV2`:
///
///    ```
///    use review_protocol::auth::{
///        AuthorizationContext, AuthorizerV2,
///        AuthorizerV2Adapter, NoopAuthorizer, PeerContext,
///    };
///    use review_protocol::service_id;
///
///    let legacy = NoopAuthorizer;
///    let adapter = AuthorizerV2Adapter::new(legacy);
///
///    let peer = PeerContext::new("agent-1");
///    let ctx = AuthorizationContext::from_peer_context(&peer);
///    // The adapter delegates to the legacy authorizer.
///    assert!(adapter
///        .authorize_with_context(
///            &ctx,
///            &service_id::NODE_POWER_REBOOT,
///        )
///        .is_ok());
///    ```
///
/// 3. **Implement [`AuthorizerV2`] directly** when the policy
///    needs richer metadata (roles, agent kind, attributes):
///
///    ```
///    use review_protocol::auth::{
///        AuthorizationContext, AuthorizationError,
///        AuthorizerV2, PeerContext,
///    };
///    use review_protocol::service_id::ServiceId;
///
///    struct RoleGate;
///
///    impl AuthorizerV2 for RoleGate {
///        fn authorize_with_context(
///            &self,
///            ctx: &AuthorizationContext,
///            _service: &ServiceId,
///        ) -> Result<(), AuthorizationError> {
///            let dominated =
///                ctx.roles().is_some_and(|roles| {
///                    roles.iter().any(|r| r == "admin")
///                });
///            if dominated {
///                Ok(())
///            } else {
///                Err(AuthorizationError::new(
///                    "admin role required",
///                ))
///            }
///        }
///    }
///    ```
///
/// # Compatibility note
///
/// Policy engines remain **outside** `review-protocol`.  This
/// crate provides the identity plumbing and the
/// [`Authorizer`]/[`AuthorizerV2`] dispatch hooks; the actual
/// allow/deny logic is implemented by the embedding application.
/// Existing [`PeerContext`] flows continue to work unchanged —
/// no migration is required until the application opts in to the
/// richer context.
#[derive(Clone, Debug)]
pub struct AuthorizationContext {
    /// Certificate-backed identity of the peer.
    peer_identity: PeerIdentity,
    /// Optional classifier for the kind of agent or component.
    agent_kind: Option<AgentKind>,
    /// Optional role strings for policy evaluation.
    roles: Option<Vec<String>>,
    /// Optional protocol version and capability metadata.
    protocol_metadata: Option<ProtocolMetadata>,
    /// Embedding-application-supplied authenticated metadata.
    ///
    /// **Populate only from authenticated channels.**  Do not
    /// populate from request bodies, headers, or any untrusted
    /// source unless those inputs have been authenticated at
    /// connection setup.
    attributes: Option<HashMap<String, String>>,
}

impl AuthorizationContext {
    /// Creates an `AuthorizationContext` from a [`PeerContext`],
    /// populating only the certificate-backed identity.  All
    /// optional fields are set to `None`.
    ///
    /// This is the recommended constructor when the embedding
    /// application has no additional authenticated metadata to
    /// supply.
    #[must_use]
    pub fn from_peer_context(peer: &PeerContext) -> Self {
        Self {
            peer_identity: PeerIdentity::from(peer),
            agent_kind: None,
            roles: None,
            protocol_metadata: None,
            attributes: None,
        }
    }

    /// Creates an `AuthorizationContext` from a [`PeerContext`]
    /// and additional authenticated inputs supplied by the
    /// embedding application.
    ///
    /// All parameters beyond `peer` are optional and should come
    /// from **authenticated sources only** (e.g. server-side
    /// configuration, connection-setup metadata, or verified
    /// claims).  Never populate these from untrusted request
    /// payloads.
    #[must_use]
    pub fn from_authenticated_inputs(
        peer: &PeerContext,
        agent_kind: Option<AgentKind>,
        roles: Option<Vec<String>>,
        protocol_metadata: Option<ProtocolMetadata>,
        attributes: Option<HashMap<String, String>>,
    ) -> Self {
        Self {
            peer_identity: PeerIdentity::from(peer),
            agent_kind,
            roles,
            protocol_metadata,
            attributes,
        }
    }

    /// Returns the certificate-backed identity of the peer.
    #[must_use]
    pub fn peer_identity(&self) -> &PeerIdentity {
        &self.peer_identity
    }

    /// Returns the agent kind, if set.
    #[must_use]
    pub fn agent_kind(&self) -> Option<&AgentKind> {
        self.agent_kind.as_ref()
    }

    /// Returns the roles, if set.
    #[must_use]
    pub fn roles(&self) -> Option<&[String]> {
        self.roles.as_deref()
    }

    /// Returns the protocol metadata, if set.
    #[must_use]
    pub fn protocol_metadata(&self) -> Option<&ProtocolMetadata> {
        self.protocol_metadata.as_ref()
    }

    /// Returns the authenticated attributes map, if set.
    #[must_use]
    pub fn attributes(&self) -> Option<&HashMap<String, String>> {
        self.attributes.as_ref()
    }

    /// Derives a [`PeerContext`] from this authorization context.
    ///
    /// The returned `PeerContext` carries the same
    /// certificate-backed identity fields (`name`, `subject`,
    /// `fingerprint`) that were originally extracted from the
    /// `PeerContext` used to construct this
    /// `AuthorizationContext`.  This is used internally by the
    /// [`AuthorizerV2Adapter`] to delegate to legacy
    /// [`Authorizer`] implementations.
    #[must_use]
    pub fn to_peer_context(&self) -> PeerContext {
        let mut ctx = PeerContext::new(self.peer_identity.name());
        if let Some(subject) = self.peer_identity.subject() {
            ctx = ctx.with_subject(subject);
        }
        if let Some(fp) = self.peer_identity.fingerprint() {
            ctx = ctx.with_fingerprint(fp);
        }
        ctx
    }
}

impl From<&PeerContext> for AuthorizationContext {
    fn from(peer: &PeerContext) -> Self {
        Self::from_peer_context(peer)
    }
}

/// Error returned when an [`Authorizer`] denies a request or
/// encounters a runtime problem during policy evaluation.
///
/// An `AuthorizationError` should be returned for:
///
/// - **Explicit denials** — the policy determined that the peer
///   is not allowed to invoke the requested service.
/// - **Policy evaluation failures** — the authorizer could not
///   reach a decision (e.g. a backend database or network call
///   failed).  Returning an error in this case causes the server
///   to treat the request as denied rather than silently
///   allowing it.
///
/// The [`reason`](Self::reason) string should describe the
/// denial in machine-readable terms without leaking sensitive
/// certificate data (subject DNs, fingerprints, or private
/// extensions).  The [`Display`](fmt::Display) implementation
/// produces a human-readable message suitable for logging:
/// `"authorization denied: <reason>"`.
#[derive(Clone, Debug)]
pub struct AuthorizationError {
    reason: String,
}

impl AuthorizationError {
    /// Creates a new authorization error with the given reason.
    #[must_use]
    pub fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }

    /// Returns the denial reason.
    #[must_use]
    pub fn reason(&self) -> &str {
        &self.reason
    }

    /// Returns the [`ProtocolErrorKind`] for this error.
    ///
    /// Authorization errors always map to
    /// [`ProtocolErrorKind::Forbidden`].
    ///
    /// [`ProtocolErrorKind`]: crate::protocol_error::ProtocolErrorKind
    /// [`ProtocolErrorKind::Forbidden`]: crate::protocol_error::ProtocolErrorKind::Forbidden
    #[must_use]
    pub fn kind(&self) -> crate::protocol_error::ProtocolErrorKind {
        crate::protocol_error::ProtocolErrorKind::from(self)
    }
}

impl fmt::Display for AuthorizationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "authorization denied: {}", self.reason)
    }
}

impl std::error::Error for AuthorizationError {}

/// Application-supplied authorization policy for request
/// dispatch.
///
/// Implementations decide whether a given peer is allowed to
/// invoke a given service.  This trait is designed to be
/// implemented by the embedding application (e.g. `REview`), not
/// by `review-protocol` itself.
///
/// # When it is called
///
/// The server calls [`authorize`](Self::authorize) once per
/// incoming request, after resolving the wire request code to a
/// logical [`ServiceId`].  The two integration points are:
///
/// Session request runners use [`AuthorizerV2`]; wrap this trait in
/// [`AuthorizerV2Adapter`] when admitting a session. Applications authorize
/// outgoing requests before invoking the typed session handle.
///
/// # Inputs
///
/// - **`peer`** ([`&PeerContext`](PeerContext)) — the
///   certificate-backed identity of the connected peer.
/// - **`service`** ([`&ServiceId`](crate::service_id::ServiceId))
///   — the logical service being requested.  Authorization is
///   keyed by `ServiceId`, so policies can target individual
///   operations (e.g. `"node.power.reboot"`) or entire service
///   families (e.g. `"node.power"`).
///
/// # Return semantics
///
/// - `Ok(())` — the request is **allowed** and will be
///   dispatched normally.
/// - `Err(`[`AuthorizationError`]`)` — the request is
///   **denied**.  The server sends an error response to the
///   client and returns
///   [`io::ErrorKind::PermissionDenied`](std::io::ErrorKind::PermissionDenied).
///   Use this for both explicit policy denials and transient
///   evaluation errors (e.g. unreachable policy backend); in
///   both cases the request will not proceed.
///
/// # Examples
///
/// A simple authorizer that allows only `"node.*"` services:
///
/// ```
/// use review_protocol::auth::{
///     AuthorizationError, Authorizer, PeerContext,
/// };
/// use review_protocol::service_id::ServiceId;
///
/// /// Allows only services whose family starts with `"node."`.
/// struct NodeOnly;
///
/// impl Authorizer for NodeOnly {
///     fn authorize(
///         &self,
///         _peer: &PeerContext,
///         service: &ServiceId,
///     ) -> Result<(), AuthorizationError> {
///         if service.family.starts_with("node.") {
///             Ok(())
///         } else {
///             Err(AuthorizationError::new(
///                 "only node services are allowed",
///             ))
///         }
///     }
/// }
/// ```
///
/// To register the authorizer, wrap it in [`AuthorizerV2Adapter`] and pass
/// it with the authenticated [`AuthorizationContext`] to the session's
/// `admit` method.
pub trait Authorizer: Send + Sync {
    /// Checks whether `peer` is authorized to invoke `service`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthorizationError`] if the peer is not
    /// authorized to invoke the requested service.
    fn authorize(&self, peer: &PeerContext, service: &ServiceId) -> Result<(), AuthorizationError>;
}

/// Default authorizer that permits all requests unconditionally.
///
/// `NoopAuthorizer` always returns `Ok(())`, allowing every
/// request regardless of peer identity or target service. Wrap it in
/// [`AuthorizerV2Adapter`] when the application deliberately permits every request.
///
/// Use `NoopAuthorizer` when:
///
/// - Authorization is handled at the transport layer (e.g.
///   mutual TLS with a restricted CA) and no per-request policy
///   is needed.
/// - Running in a development or testing environment where all
///   requests should be allowed.
/// - Migrating incrementally: start with `NoopAuthorizer` and
///   replace it with a real policy once the application is
///   ready.
pub struct NoopAuthorizer;

impl Authorizer for NoopAuthorizer {
    fn authorize(
        &self,
        _peer: &PeerContext,
        _service: &ServiceId,
    ) -> Result<(), AuthorizationError> {
        Ok(())
    }
}

/// Extended authorization policy that receives an
/// [`AuthorizationContext`] instead of a bare [`PeerContext`].
///
/// `AuthorizerV2` is the evolution of the [`Authorizer`] trait.
/// Where [`Authorizer::authorize`] receives only a [`PeerContext`]
/// and a [`ServiceId`], `AuthorizerV2::authorize_with_context`
/// receives the richer [`AuthorizationContext`] (which bundles
/// certificate-backed identity with optional agent kind, roles,
/// protocol metadata, and application-supplied attributes).
///
/// # Migration path
///
/// Existing [`Authorizer`] implementations **do not need to
/// change**.  To use an old `Authorizer` where an `AuthorizerV2`
/// is expected, wrap it with [`AuthorizerV2Adapter`]:
///
/// ```
/// use review_protocol::auth::{
///     AuthorizerV2Adapter, NoopAuthorizer,
/// };
///
/// let legacy = NoopAuthorizer;
/// let v2 = AuthorizerV2Adapter::new(legacy);
/// // `v2` implements `AuthorizerV2` and delegates to `legacy`.
/// ```
///
/// New code that wants richer context should implement
/// `AuthorizerV2` directly.
///
/// # Examples
///
/// ```
/// use review_protocol::auth::{
///     AuthorizationContext, AuthorizationError,
///     AuthorizerV2, PeerContext,
/// };
/// use review_protocol::service_id::ServiceId;
///
/// struct RoleBasedAuthorizer;
///
/// impl AuthorizerV2 for RoleBasedAuthorizer {
///     fn authorize_with_context(
///         &self,
///         ctx: &AuthorizationContext,
///         service: &ServiceId,
///     ) -> Result<(), AuthorizationError> {
///         if let Some(roles) = ctx.roles() {
///             if roles.iter().any(|r| r == "admin") {
///                 return Ok(());
///             }
///         }
///         Err(AuthorizationError::new(
///             "admin role required",
///         ))
///     }
/// }
/// ```
pub trait AuthorizerV2: Send + Sync {
    /// Checks whether the peer described by `ctx` is authorized
    /// to invoke `service`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthorizationError`] if the peer is not
    /// authorized to invoke the requested service.
    fn authorize_with_context(
        &self,
        ctx: &AuthorizationContext,
        service: &ServiceId,
    ) -> Result<(), AuthorizationError>;
}

/// Adapter that presents an [`Authorizer`] as an
/// [`AuthorizerV2`].
///
/// `AuthorizerV2Adapter` wraps an existing [`Authorizer`]
/// implementation and satisfies the [`AuthorizerV2`] trait by
/// deriving a [`PeerContext`] from the incoming
/// [`AuthorizationContext`] and delegating to the inner
/// authorizer.
///
/// This ensures that all existing [`Authorizer`] implementations
/// can be used wherever an `AuthorizerV2` is required, without
/// any code changes.
///
/// # Examples
///
/// ```
/// use review_protocol::auth::{
///     AuthorizationContext, AuthorizerV2,
///     AuthorizerV2Adapter, NoopAuthorizer, PeerContext,
/// };
/// use review_protocol::service_id;
///
/// let adapter = AuthorizerV2Adapter::new(NoopAuthorizer);
/// let peer = PeerContext::new("agent-1");
/// let ctx = AuthorizationContext::from_peer_context(&peer);
/// assert!(
///     adapter
///         .authorize_with_context(
///             &ctx,
///             &service_id::NODE_POWER_REBOOT,
///         )
///         .is_ok()
/// );
/// ```
pub struct AuthorizerV2Adapter<T> {
    inner: T,
}

impl<T: Authorizer> AuthorizerV2Adapter<T> {
    /// Creates a new adapter wrapping the given [`Authorizer`].
    pub fn new(inner: T) -> Self {
        Self { inner }
    }
}

impl<T: Authorizer> AuthorizerV2 for AuthorizerV2Adapter<T> {
    fn authorize_with_context(
        &self,
        ctx: &AuthorizationContext,
        service: &ServiceId,
    ) -> Result<(), AuthorizationError> {
        let peer = ctx.to_peer_context();
        self.inner.authorize(&peer, service)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service_id;

    #[test]
    fn peer_context_builder() {
        let ctx = PeerContext::new("agent-1")
            .with_subject("CN=agent-1")
            .with_fingerprint("aa:bb:cc");
        assert_eq!(ctx.name(), "agent-1");
        assert_eq!(ctx.subject(), Some("CN=agent-1"));
        assert_eq!(ctx.fingerprint(), Some("aa:bb:cc"));
    }

    #[test]
    fn peer_context_minimal() {
        let ctx = PeerContext::new("agent-2");
        assert_eq!(ctx.name(), "agent-2");
        assert_eq!(ctx.subject(), None);
        assert_eq!(ctx.fingerprint(), None);
    }

    #[test]
    fn noop_authorizer_allows_all() {
        let auth = NoopAuthorizer;
        let peer = PeerContext::new("any-peer");
        assert!(
            auth.authorize(&peer, &service_id::NODE_POWER_REBOOT)
                .is_ok()
        );
        assert!(
            auth.authorize(&peer, &service_id::SERVER_CONFIG_GET)
                .is_ok()
        );
        assert!(auth.authorize(&peer, &service_id::COMMON_ECHO).is_ok());
    }

    #[test]
    fn deny_authorizer() {
        struct DenyAll;
        impl Authorizer for DenyAll {
            fn authorize(
                &self,
                _peer: &PeerContext,
                _service: &ServiceId,
            ) -> Result<(), AuthorizationError> {
                Err(AuthorizationError::new("denied"))
            }
        }

        let auth = DenyAll;
        let peer = PeerContext::new("any-peer");
        let err = auth
            .authorize(&peer, &service_id::NODE_POWER_REBOOT)
            .unwrap_err();
        assert_eq!(err.reason(), "denied");
        assert!(err.to_string().contains("authorization denied"));
    }

    #[test]
    fn selective_authorizer() {
        struct NodeOnly;
        impl Authorizer for NodeOnly {
            fn authorize(
                &self,
                _peer: &PeerContext,
                service: &ServiceId,
            ) -> Result<(), AuthorizationError> {
                if service.family.starts_with("node.") {
                    Ok(())
                } else {
                    Err(AuthorizationError::new("only node APIs allowed"))
                }
            }
        }

        let auth = NodeOnly;
        let peer = PeerContext::new("node-agent");
        assert!(
            auth.authorize(&peer, &service_id::NODE_POWER_REBOOT)
                .is_ok()
        );
        assert!(
            auth.authorize(&peer, &service_id::SERVER_CONFIG_GET)
                .is_err()
        );
    }

    #[test]
    fn authorization_context_from_peer_context() {
        let peer = PeerContext::new("agent-1")
            .with_subject("CN=agent-1,O=Acme")
            .with_fingerprint("aa:bb:cc");
        let ctx = AuthorizationContext::from_peer_context(&peer);

        assert_eq!(ctx.peer_identity().name(), "agent-1");
        assert_eq!(ctx.peer_identity().subject(), Some("CN=agent-1,O=Acme"));
        assert_eq!(ctx.peer_identity().fingerprint(), Some("aa:bb:cc"));
        assert!(ctx.agent_kind().is_none());
        assert!(ctx.roles().is_none());
        assert!(ctx.protocol_metadata().is_none());
        assert!(ctx.attributes().is_none());
    }

    #[test]
    fn authorization_context_from_trait() {
        let peer = PeerContext::new("agent-2");
        let ctx = AuthorizationContext::from(&peer);
        assert_eq!(ctx.peer_identity().name(), "agent-2");
        assert!(ctx.agent_kind().is_none());
    }

    #[test]
    fn authorization_context_with_authenticated_inputs() {
        let peer = PeerContext::new("proxy-1").with_subject("CN=proxy-1,O=Acme");

        let mut attrs = HashMap::new();
        attrs.insert("tenant".to_owned(), "acme-corp".to_owned());

        let meta = ProtocolMetadata {
            version: Some("0.17.0".to_owned()),
            capabilities: vec!["streaming".to_owned()],
        };

        let ctx = AuthorizationContext::from_authenticated_inputs(
            &peer,
            Some(AgentKind::Proxy),
            Some(vec!["admin".to_owned(), "reader".to_owned()]),
            Some(meta),
            Some(attrs),
        );

        assert_eq!(ctx.peer_identity().name(), "proxy-1");
        assert_eq!(ctx.agent_kind(), Some(&AgentKind::Proxy));
        assert_eq!(ctx.roles().map(<[String]>::len), Some(2));
        let meta = ctx.protocol_metadata().expect("metadata set");
        assert_eq!(meta.version.as_deref(), Some("0.17.0"));
        assert_eq!(meta.capabilities, vec!["streaming"]);
        assert_eq!(
            ctx.attributes()
                .and_then(|a| a.get("tenant"))
                .map(String::as_str),
            Some("acme-corp"),
        );
    }

    /// Demonstrates that `AuthorizationContext` constructors only
    /// accept `PeerContext` (certificate-backed) and explicit
    /// authenticated inputs — there is no API that populates
    /// fields from an untrusted request payload.
    #[test]
    fn authenticated_only_constraints() {
        // Simulate untrusted payload data.
        let untrusted_name = "evil-peer";
        let untrusted_role = "superadmin";

        // The only way to build an AuthorizationContext is via
        // PeerContext (certificate-backed) and explicit params.
        let peer = PeerContext::new("real-agent");
        let ctx = AuthorizationContext::from_peer_context(&peer);

        // The untrusted payload cannot influence the identity.
        assert_ne!(ctx.peer_identity().name(), untrusted_name);
        assert_eq!(ctx.peer_identity().name(), "real-agent");

        // Roles are None unless explicitly provided by the
        // embedding application via from_authenticated_inputs.
        assert!(ctx.roles().is_none());

        // Even with from_authenticated_inputs, the identity
        // comes from PeerContext, not from untrusted data.
        let ctx2 = AuthorizationContext::from_authenticated_inputs(
            &peer,
            None,
            Some(vec![untrusted_role.to_owned()]),
            None,
            None,
        );
        // Identity is still from the certificate.
        assert_eq!(ctx2.peer_identity().name(), "real-agent");
    }

    #[test]
    fn peer_identity_from_peer_context() {
        let peer = PeerContext::new("node-3")
            .with_subject("CN=node-3")
            .with_fingerprint("dd:ee:ff");
        let id = PeerIdentity::from(&peer);
        assert_eq!(id.name(), "node-3");
        assert_eq!(id.subject(), Some("CN=node-3"));
        assert_eq!(id.fingerprint(), Some("dd:ee:ff"));
    }

    #[test]
    fn agent_kind_display() {
        assert_eq!(AgentKind::Agent.to_string(), "agent");
        assert_eq!(AgentKind::Proxy.to_string(), "proxy");
        assert_eq!(
            AgentKind::Other("scanner".to_owned()).to_string(),
            "scanner"
        );
    }

    #[test]
    fn authorization_error_display() {
        let err = AuthorizationError::new("policy violation");
        assert_eq!(err.to_string(), "authorization denied: policy violation");
    }

    #[test]
    fn authorization_error_kind_is_forbidden() {
        use crate::protocol_error::ProtocolErrorKind;

        let err = AuthorizationError::new("denied");
        assert_eq!(err.kind(), ProtocolErrorKind::Forbidden);
    }

    #[test]
    fn authorization_context_to_peer_context_round_trip() {
        let peer = PeerContext::new("agent-1")
            .with_subject("CN=agent-1,O=Acme")
            .with_fingerprint("aa:bb:cc");
        let ctx = AuthorizationContext::from_peer_context(&peer);
        let derived = ctx.to_peer_context();
        assert_eq!(derived.name(), "agent-1");
        assert_eq!(derived.subject(), Some("CN=agent-1,O=Acme"));
        assert_eq!(derived.fingerprint(), Some("aa:bb:cc"));
    }

    #[test]
    fn authorization_context_to_peer_context_minimal() {
        let peer = PeerContext::new("agent-2");
        let ctx = AuthorizationContext::from_peer_context(&peer);
        let derived = ctx.to_peer_context();
        assert_eq!(derived.name(), "agent-2");
        assert_eq!(derived.subject(), None);
        assert_eq!(derived.fingerprint(), None);
    }

    #[test]
    fn authorizer_v2_direct_implementation() {
        struct RoleAdmin;
        impl AuthorizerV2 for RoleAdmin {
            fn authorize_with_context(
                &self,
                ctx: &AuthorizationContext,
                _service: &ServiceId,
            ) -> Result<(), AuthorizationError> {
                if ctx.roles().is_some_and(|r| r.iter().any(|s| s == "admin")) {
                    Ok(())
                } else {
                    Err(AuthorizationError::new("admin role required"))
                }
            }
        }

        let auth = RoleAdmin;
        let peer = PeerContext::new("agent-1");

        // No roles → denied.
        let ctx = AuthorizationContext::from_peer_context(&peer);
        assert!(
            auth.authorize_with_context(&ctx, &service_id::NODE_POWER_REBOOT,)
                .is_err()
        );

        // With admin role → allowed.
        let ctx = AuthorizationContext::from_authenticated_inputs(
            &peer,
            None,
            Some(vec!["admin".to_owned()]),
            None,
            None,
        );
        assert!(
            auth.authorize_with_context(&ctx, &service_id::NODE_POWER_REBOOT,)
                .is_ok()
        );
    }

    #[test]
    fn authorizer_v2_adapter_delegates_to_legacy() {
        struct NodeOnly;
        impl Authorizer for NodeOnly {
            fn authorize(
                &self,
                _peer: &PeerContext,
                service: &ServiceId,
            ) -> Result<(), AuthorizationError> {
                if service.family.starts_with("node.") {
                    Ok(())
                } else {
                    Err(AuthorizationError::new("only node APIs"))
                }
            }
        }

        let adapter = AuthorizerV2Adapter::new(NodeOnly);
        let peer = PeerContext::new("agent-1").with_subject("CN=agent-1");
        let ctx = AuthorizationContext::from_peer_context(&peer);

        assert!(
            adapter
                .authorize_with_context(&ctx, &service_id::NODE_POWER_REBOOT,)
                .is_ok()
        );
        assert!(
            adapter
                .authorize_with_context(&ctx, &service_id::SERVER_CONFIG_GET,)
                .is_err()
        );
    }

    /// Demonstrates the full migration path: a legacy `Authorizer`
    /// used via `AuthorizerV2Adapter` alongside a direct
    /// `AuthorizerV2` implementation that leverages richer context.
    #[test]
    fn migration_legacy_and_richer_context_side_by_side() {
        // --- Legacy authorizer (family-based) ---
        struct FamilyGate;
        impl Authorizer for FamilyGate {
            fn authorize(
                &self,
                _peer: &PeerContext,
                service: &ServiceId,
            ) -> Result<(), AuthorizationError> {
                if service.family.starts_with("node.") {
                    Ok(())
                } else {
                    Err(AuthorizationError::new("only node services"))
                }
            }
        }

        // --- Richer authorizer (role-based) ---
        struct RoleGate;
        impl AuthorizerV2 for RoleGate {
            fn authorize_with_context(
                &self,
                ctx: &AuthorizationContext,
                _service: &ServiceId,
            ) -> Result<(), AuthorizationError> {
                if ctx.roles().is_some_and(|r| r.iter().any(|s| s == "admin")) {
                    Ok(())
                } else {
                    Err(AuthorizationError::new("admin role required"))
                }
            }
        }

        let peer = PeerContext::new("agent-1").with_subject("CN=agent-1,O=Acme");

        // Legacy flow: PeerContext + Authorizer — unchanged.
        let legacy = FamilyGate;
        assert!(
            legacy
                .authorize(&peer, &service_id::NODE_POWER_REBOOT,)
                .is_ok()
        );
        assert!(
            legacy
                .authorize(&peer, &service_id::SERVER_CONFIG_GET,)
                .is_err()
        );

        // Wrap the legacy authorizer for _with_context sites.
        let adapted = AuthorizerV2Adapter::new(FamilyGate);
        let ctx = AuthorizationContext::from_peer_context(&peer);
        assert!(
            adapted
                .authorize_with_context(&ctx, &service_id::NODE_POWER_REBOOT,)
                .is_ok()
        );

        // Richer flow: AuthorizationContext + AuthorizerV2.
        let rich_ctx = AuthorizationContext::from_authenticated_inputs(
            &peer,
            Some(AgentKind::Agent),
            Some(vec!["admin".to_owned()]),
            None,
            None,
        );
        let role_gate = RoleGate;
        assert!(
            role_gate
                .authorize_with_context(&rich_ctx, &service_id::NODE_POWER_REBOOT,)
                .is_ok()
        );

        // Without the admin role, the richer authorizer denies.
        let no_role_ctx = AuthorizationContext::from_peer_context(&peer);
        assert!(
            role_gate
                .authorize_with_context(&no_role_ctx, &service_id::NODE_POWER_REBOOT,)
                .is_err()
        );
    }

    /// Verifies that `AuthorizationContext` constructed via the
    /// helper-adapter pattern round-trips correctly to
    /// `PeerContext` and carries the expected metadata.
    #[test]
    fn context_from_authenticated_connection_helper() {
        let peer = PeerContext::new("proxy-1")
            .with_subject("CN=proxy-1,O=Corp")
            .with_fingerprint("11:22:33");

        let meta = ProtocolMetadata {
            version: Some("0.17.0".to_owned()),
            capabilities: vec!["streaming".to_owned()],
        };

        let mut attrs = HashMap::new();
        attrs.insert("tenant".to_owned(), "acme".to_owned());

        let ctx = AuthorizationContext::from_authenticated_inputs(
            &peer,
            Some(AgentKind::Proxy),
            Some(vec!["reader".to_owned()]),
            Some(meta),
            Some(attrs),
        );

        // Identity round-trips through to_peer_context.
        let derived = ctx.to_peer_context();
        assert_eq!(derived.name(), "proxy-1");
        assert_eq!(derived.subject(), Some("CN=proxy-1,O=Corp"),);
        assert_eq!(derived.fingerprint(), Some("11:22:33"));

        // Richer metadata is accessible.
        assert_eq!(ctx.agent_kind(), Some(&AgentKind::Proxy),);
        assert_eq!(ctx.roles().map(<[String]>::len), Some(1),);
        assert_eq!(
            ctx.attributes()
                .and_then(|a| a.get("tenant"))
                .map(String::as_str),
            Some("acme"),
        );
    }

    #[test]
    fn authorizer_v2_adapter_preserves_identity() {
        use std::sync::{Arc, Mutex};

        struct Capture {
            name: Arc<Mutex<String>>,
            subject: Arc<Mutex<Option<String>>>,
        }
        impl Authorizer for Capture {
            fn authorize(
                &self,
                peer: &PeerContext,
                _service: &ServiceId,
            ) -> Result<(), AuthorizationError> {
                *self.name.lock().unwrap() = peer.name().to_owned();
                *self.subject.lock().unwrap() = peer.subject().map(str::to_owned);
                Ok(())
            }
        }

        let captured_name = Arc::new(Mutex::new(String::new()));
        let captured_subject = Arc::new(Mutex::new(None));

        let adapter = AuthorizerV2Adapter::new(Capture {
            name: Arc::clone(&captured_name),
            subject: Arc::clone(&captured_subject),
        });
        let peer = PeerContext::new("proxy-1").with_subject("CN=proxy-1,O=Corp");
        let ctx = AuthorizationContext::from_peer_context(&peer);
        adapter
            .authorize_with_context(&ctx, &service_id::NODE_POWER_REBOOT)
            .unwrap();

        assert_eq!(*captured_name.lock().unwrap(), "proxy-1");
        assert_eq!(
            *captured_subject.lock().unwrap(),
            Some("CN=proxy-1,O=Corp".to_owned()),
        );
    }
}
