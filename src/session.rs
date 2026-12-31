//! Transport-backed sessions with explicit frame budgets.
//!
//! The `session` module is enabled by `client` and/or `server`. Schema-only
//! builds do not enable transport, runtime, codec, or TLS dependencies.
//! Connections and framing are owned internally; applications use typed handles
//! and incoming stream runners with explicit limits.
//!
//! ## Roles and ownership
//!
//! `ServerHandle` is the manager's cloneable handle for calling an agent. Its node
//! methods preserve typed responses, including immediate power `Sent` outcomes and
//! terminal package preflight outcomes. It also sends the engine commands and the
//! configuration and list pushes (`send_exclusion_list`, `send_watchlist`,
//! `send_config_update_cmd`, `send_delete_customer_data_cmd`,
//! `send_filtering_rules`, `send_internal_network_list`,
//! `send_time_series_generation_policies`, `send_tor_exit_node_list`,
//! `send_trusted_domain_list`, `send_trusted_user_agent_list`), each one bounded
//! unary exchange that sends lists in the order given. The exclusion-list and
//! watchlist pushes refuse an agent below protocol `0.50.0` before sending. No
//! ping is provided: transport keepalive and idle timeout cover liveness.
//! `AgentHandle` is the agent's cloneable handle for calling the manager,
//! including configuration and model transfers. Handles expose domain operations,
//! identity, handshake metadata, certificates, and closure. They do not expose
//! protocol streams.
//!
//! With the client feature, `AgentConnector::bind` or `AgentConnector::from_socket`
//! accepts TLS policy, transport windows, and explicit session limits.
//! `client_config_from_pem` builds client-authenticated rustls configuration from
//! PEM chain, key, and roots, offering only X25519MLKEM768 over TLS 1.3 using an
//! explicit aws-lc-rs provider; `ClientPemError` distinguishes missing chain, key,
//! roots, PEM parsing, and rustls rejection.
//! `connect` takes the server name used for TLS verification and the complete agent
//! handshake claims. Established sessions retain endpoint resources after the
//! connector is dropped. Use `local_addr`, `close`, and `wait_idle` for endpoint
//! lifecycle management; applications own reconnect timing and retries.
//!
//! `AgentHandle::start_report_run` sends a report and returns an owned exchange;
//! its response can be awaited later and a cancelled read can be resumed. A
//! transmitted mutation may have an unknown outcome after transport failure.
//! `PackageReply::size` and `remaining` expose the declared and unread payload
//! byte counts for an install.
//!
//! With the server feature, use `ServerListener::bind` or
//! `ServerListener::from_socket` with application-supplied rustls configuration,
//! transport options, frame budgets, a protocol requirement, and a handshake
//! deadline. The application owns certificate verification policy and interprets
//! peer identities, including SANs. `ServerListener::reload_tls` replaces TLS
//! policy for future connections on the same socket.
//!
//! Acquire a pending-work permit before `ServerListener::accept`, then supervise
//! each `PendingSession::handshake` independently. `PendingSession::remote_addr`
//! returns the attempt's peer address before the handshake consumes the owner, so a
//! TLS or protocol-handshake failure can be logged with it. The deadline covers
//! both TLS and the protocol handshake from the moment the listener returns the
//! pending owner. `UnadmittedSession` provides agent claims, the verified
//! certificate chain where present, and `ServerSessionControl`. Dropping the owner
//! aborts the connection. `UnadmittedSession::admit` consumes it and binds the
//! application's authorization context and policy to incoming requests. Admission
//! sends no wire frame. The peer can attempt traffic once it reads the protocol
//! success reply, and the application can dispatch only after admitting it.
//!
//! To shut down, call `ServerListener::shutdown` to end listener acceptance.
//! Already accepted work retains its endpoint resources even after listener drop.
//! Each admitted server session and each connected agent session exposes a
//! cloneable `SessionLifecycle` through the handle, incoming owner, and control.
//! `ServerSessionControl` and `AgentSessionControl` add connection close, abort,
//! and close observation without exposing Quinn or oinq types. Every clone of a
//! handle or control, every accepted stream, and every owned outgoing exchange
//! for one connection shares that drain state.
//!
//! `drain` is the single admission ordering point. It stops incoming stream
//! acceptance, wakes a blocked accept, and refuses new outgoing exchanges with
//! `SessionError::Draining` and `OutcomeCertainty::NotSent`. An accept or outgoing
//! open that wins the race is registered as active before its owner is returned;
//! an outgoing open that loses opens no stream, and an accepted stream that
//! loses is reset and stopped with code one, so neither escapes untracked. Work
//! admitted before drain may complete under its existing request, frame,
//! package, or power contract. `active_work` observes the admitted count and
//! `wait_idle` resolves when it reaches zero. Neither future stops tasks or
//! applies a deadline: applications drain, join their own runners, abort and
//! join leftovers at their selected deadline, close, and then await endpoint
//! transport idleness. Repeated `drain`, `close`, and `abort` calls are
//! idempotent; close and abort also mark the lifecycle closed.
//!
//! `ServerListener::close` instead closes every connection on the endpoint at once
//! with application code zero, the code of normal shutdown, and
//! `ServerListener::abort` with code one, the code of refusal; whichever runs first
//! sets the code and reason peers observe, even if sessions are closed through
//! `ServerSessionControl` or dropped, with their accepted streams, right after. A listener or session abort
//! immediately closes transport. The application owns task cancellation and
//! joins. The listener and incoming accept futures are cancel-safe.
//! `ServerIncoming::accept_next` reports clean exhaustion as `None`.
//! `ServerListener::wait_idle` waits for transport shutdown.
//!
//! Connections are established through `AgentConnector` and `ServerListener`.
//! Session limits, application close codes, close reasons and transport failure
//! classifications are owned by this crate. `close_reason` inspects closure
//! synchronously; `closed` waits for the same reason asynchronously.
//!
//! With `server`, `ServerIncoming::accept` returns a `ServerStream` containing
//! either a request stream or an event receiver. With `client`, `AgentIncoming::accept`
//! returns an agent command stream. Acceptance reads no frame or event header;
//! applications can supervise each stream independently, so one slow stream does
//! not block acceptance of another. The server waits for both stream directions in
//! one cancel-safe accept call.
//!
//! Request streams provide `next`, returning a typed invocation or `None` at clean
//! EOF. `AgentRequestStream::next_command` additionally exposes legacy flat commands
//! through `AgentCommand`; `next` and `AgentRequest` retain their original surface.
//! Each invocation borrows its stream through a single-use `Reply` or
//! `PackageReply`; respond before reading another request on that stream. A reply
//! does not close the stream. Match each domain request, apply authorization before
//! every handler invocation, and respond with `Ok(typed_value)` or `Err(remote_text)`.
//! `AgentRequestStream::run_authorized` binds an application-supplied authenticated
//! context and `AuthorizerV2`, checks each invocation using its logical service, and
//! dispatches to an existing `request::Handler`. `run_node_authorized` accepts a
//! node-only handler. Handshake capabilities are peer claims and grant no access.
//! The runner drains unread package payload before the terminal response.
//! All three agent runners return `AgentRunError::ResponseWrite` for response
//! preparation/write failures and `AgentRunError::Session` for failures outside
//! response writing, including reading the next request. Authorization denial
//! retains its separate variant.
//! For immediate reboot/shutdown, invoke the handler and call
//! `Reply::complete_without_response` because those operations expect no reply.
//!
//! Keep request stream owners alive until clean EOF, or call `finish` at a request
//! boundary when intentionally stopping dispatch. Dropping an owner resets/stops
//! its streams; dropping an unfinished response also aborts the borrowed stream.
//! A request invocation begins with a complete request frame and ends when its
//! response is flushed. After drain, the runner finishes the current invocation
//! and its response, then stops before starting another, even if another request
//! is already buffered. A stream still idle at the frame boundary stops cleanly;
//! drain racing a partially read header or payload attempts to finish the response
//! direction. That read and subsequent reads report `SessionError::ReceiveDrained`
//! with an unknown outcome, even if queuing FIN fails.
//! Authorization still runs before every executed invocation.
//!
//! Event senders finish a prepared frame and its flush, then refuse preparation
//! of another frame with `SessionError::Draining`. Event receivers wake at a
//! frame boundary and finish any partially read frame and its callback. A stalled
//! partial frame or callback remains subject to the application's shutdown
//! deadline. Applications
//! supervise, cancel, and join tasks; these objects do not spawn background
//! runners or join application tasks. Queued FIN or transport acknowledgment does
//! not prove application processing, a successful remote mutation, or an
//! exactly-once outcome.
//!
//! Package installs use `preflight`; terminal verdicts complete the invocation,
//! while `Proceed` returns the borrowed exchange for bounded chunk reads and a
//! terminal response. An incomplete install cannot send a terminal success. After
//! completion, the owner can read the next request with its unary frame budget
//! restored. Event senders and receivers own their streams privately; the existing
//! two-byte event header is preserved. `DetectionEventSender::finish` flushes and
//! queues FIN; `finish_and_wait` additionally waits for peer receipt of all bytes
//! and FIN. Receipt does not prove application processing. A peer stop at any
//! stage returns `SessionError::StreamStopped` with its `ApplicationCode`;
//! connection loss uses the existing transport classification.
//!
//! ## Supervised server processing
//!
//! Use `ServerIncoming::with_authorization` to bind the application's authenticated
//! context and `AuthorizerV2` before accepting streams. An existing `Authorizer`
//! can be wrapped in `AuthorizerV2Adapter`. The request runner checks this policy
//! before every invocation, including subsequent requests on the same stream.
//! It passes the context's peer name to existing `server::Handler` methods that
//! take a peer argument. The detection event runner takes a
//! `server::DetectionEventStreamHandler` for a particular stream. Applications
//! can supply peer-specific behavior in that handler.
//!
//! ```no_run
//! # #[cfg(feature = "server")]
//! # async fn serve_one<H, E>(
//! #     incoming: review_protocol::session::ServerIncoming,
//! #     context: review_protocol::auth::AuthorizationContext,
//! #     policy: std::sync::Arc<dyn review_protocol::auth::AuthorizerV2>,
//! #     requests: std::sync::Arc<H>,
//! #     events: E,
//! # ) -> Result<(), Box<dyn std::error::Error>>
//! # where
//! #     H: review_protocol::server::Handler + Sync,
//! #     E: review_protocol::server::DetectionEventStreamHandler + Send,
//! # {
//! use review_protocol::session::{ServerRequestOutcome, ServerStream};
//!
//! let mut incoming = incoming.with_authorization(context, policy);
//! match incoming.accept().await? {
//!     ServerStream::Requests(stream) => {
//!         if let ServerRequestOutcome::Unhandled(request) = stream.run(requests).await? {
//!             // This application has no extension for the delegated code.
//!             request.into_stream().finish()?;
//!         }
//!     }
//!     ServerStream::DetectionEvents(stream) => stream.run(events).await?,
//! }
//! # Ok(())
//! # }
//! ```
//!
//! Each `run` future owns one stream. For concurrent service, accept another
//! stream while existing runners are supervised within the application's
//! concurrency limit. Retain and join any spawned tasks, including after
//! cancellation. Dropping an owned runner aborts the stream and cancels any
//! in-progress callback. A callback may already have performed application work.
//! To stop dispatch at a request boundary under application control, use
//! `ServerRequestStream::next` with per-invocation authorization and call
//! `finish` after the final reply. Borrowed framing reads can be suspended and
//! resumed while their owners are kept.
//!
//! Retain a handle while serving requests. Handle clones share a transport
//! connection and retain endpoint resources; streams retain connection resources.
//! Concurrent acceptors on clones of the underlying transport compete for streams;
//! they do not broadcast. Construct each session once per connection. The unique
//! incoming owner makes accidental competing session accept loops harder to create.
//! Dropping a handle does not explicitly close a connection retained elsewhere.
//! `close` closes the shared connection immediately, and `closed` supplies typed
//! `CloseReason` information with uninterpreted peer reason bytes.
//!
//! `SessionId` is a process-local correlation identifier shared by handle clones.
//! It is neither a credential nor a stable identity across reconnects.
//! `PeerCertificates::chain` exposes DER certificates in TLS order for application
//! identity resolution. The transport uses the caller's TLS configuration unchanged:
//! crypto provider, trust roots, certificate verification, server-name verification,
//! and client-certificate enforcement remain the caller's policy. Verification logic
//! continues to belong in the dedicated TLS modules. These sessions add no verifier.
//!
//! `HandshakeMetadata::Agent` contains peer claims. Capabilities, versions, trust
//! epochs, fingerprints, and audit metadata are not permissions. Applications derive
//! authorization context from verified certificate identity and corroborated policy
//! before dispatching privileged operations. This module never grants access from
//! an advertised capability.
//!
//! ## Explicit limits
//!
//! Every session constructor requires `SessionOptions`. There is no default profile.
//! `SessionOptions::legacy_compatible()` explicitly selects the existing `u32::MAX`
//! encoded payload bound for handshake, unary, event, and package-chunk frames, with
//! no deadline. It supports existing large transfers, but it is not a deployment
//! budget recommendation. Applications can replace each `FrameLimit` independently
//! or construct `SessionOptions` directly.
//!
//! ```rust
//! # #[cfg(any(feature = "client", feature = "server"))]
//! # fn example() -> Result<(), review_protocol::session::FrameError> {
//! use review_protocol::session::{FrameLimit, SessionOptions};
//!
//! let mut options = SessionOptions::legacy_compatible();
//! // Illustrative application-selected budget; measure actual payload requirements.
//! options.unary = FrameLimit::new(32 * 1024 * 1024)?;
//! # Ok(())
//! # }
//! ```
//!
//! Limits exclude the four-byte frame header; a unary request includes its four-byte
//! request code. Incoming declared lengths are checked before payload allocation.
//! Outgoing serialization is capped before any header is transmitted. Decoding
//! charges conservative in-memory collection element sizes and string/byte storage,
//! including nested collections, and hides untrusted collection allocation hints.
//! Handshake fields share a single allocation budget across base and conditional
//! tail. Encoded size alone is insufficient when selecting a budget for collections
//! of small values or strings. Custom serde deserializers remain responsible for
//! their own allocations. The internal guarded serde adapter follows oinq 0.14.0's
//! allocation guards and adds typed budget-exhaustion tracking and conditional-tail
//! support, without classifying errors by matching text.
//!
//! Frames transfer their buffers back through `Frame::into_bytes` and
//! `FramedReader::recycle`. Package chunk buffers are exchanged with the caller's
//! previous allocation rather than copied. Tests cover an 8 MiB model and 4 MiB
//! configuration under a configured 32 MiB unary budget, as well as nested allocation
//! claims and oversized declarations with no payload. Measure representative
//! collection-heavy workloads with the allocation guards enabled; these examples
//! do not prescribe consumer-specific operational limits.
//!
//! ## Errors, deadlines, and cancellation
//!
//! `SessionError` distinguishes transport failure, malformed data, incompatible
//! protocol, remote rejection, limit exhaustion, and deadline/cancellation. Original
//! sources are retained. Remote rejection text is preserved verbatim; its contents
//! are never used to infer structured wire errors. Typed domain failures, including
//! package and enrollment refusals, remain typed response values.
//!
//! `SessionError::Transport` carries `TransportFailure`: a closed connection's
//! `CloseReason`, a failed stream on an open connection, or another transport/I/O
//! failure. Close reasons distinguish peer application codes and reason bytes,
//! local closure, and `TransportCloseKind` (TLS alerts, idle timeout, reset,
//! version mismatch, connection-ID exhaustion, or other). The connection's
//! observed close state takes precedence over the individual stream error.
//! A failure of an application-supplied source, such as the package reader
//! passed to `node_package_install`, is neither a connection nor a stream
//! failure: it is reported as `TransportFailure::Other` even after the
//! connection has closed, and `close_reason` still reports the closure.
//! `AgentHandle::close_reason` and `ServerHandle::close_reason` inspect that state
//! without waiting; `closed` awaits the same owned reason type.
//! If TLS establishment fails before a connection is available, only structured
//! transport-close details can be classified. A peer application close during
//! that phase is reported as `TransportFailure::Other` because the transport
//! does not expose its application code or reason on the connect error.
//!
//! `certainty()` supplies these outcomes where applicable:
//!
//! | Certainty | Meaning |
//! | --- | --- |
//! | `NotSent` | No request bytes were submitted to the transport. |
//! | `Rejected` | The receiving side explicitly rejected the operation. |
//! | `Unknown` | The operation may have taken effect; reconcile before retrying. |
//!
//! `Malformed` and `LimitExceeded` carry the certainty of the operation that
//! observed them: an oversized local request is `NotSent`, and a response that
//! is truncated, cannot be decoded, or exceeds its budget after the request was
//! sent is `Unknown`. They carry none when raised while reading a peer's request.
//!
//! A transport failure or deadline after submitting a mutation is `Unknown`, even
//! when no response was received. It is not a remote rejection. Certainty becomes
//! conservatively unknown when flushing starts; a partial frame cannot prove that
//! the peer did nothing. A successful write or transport acknowledgment does not
//! promise application processing. Immediate power `Sent` has the same limitation.
//!
//! `operation_timeout` optionally bounds a whole outbound domain operation, including
//! stream opening, preflight, package reads/writes, and its response. Constructors
//! also honor it for handshakes and event-stream opening. The lifetime of an opened
//! event sequence and its borrowed reads/flushes remains application-controlled.
//! An expired operation returns a `Deadline` error with
//! certainty and aborts its owned exchange. Dropping an operation future returns no
//! error at all; applications must track reconciliation needs if they cancel a
//! mutation this way.
//!
//! Abandoned or misaligned exchanges explicitly reset the send stream and stop the
//! receive stream with application code 1. Generic stream drop is not relied on as
//! a reset guarantee. Dropping an incoming request or package transfer also aborts
//! its exchange. Once an exchange has failed, further reads fail without consuming
//! new frames. An undecodable event is the exception described below: its frame
//! was read completely, so the event sequence stays aligned.
//!
//! Cancelling a *borrowed sub-operation* retains progress when its owner is kept:
//! `ServerIncoming::accept`, `AgentIncoming::accept`, request stream `next`,
//! `PackageReply::next_chunk`, `DetectionEventReceiver::next`, and
//! `DetectionEventSender::flush` can resume. Prepare each event once with `start`, then
//! resume `flush` after cancellation; do not replace a pending event. Dropping the entire
//! owner aborts its streams. Application callbacks and authorization run outside the
//! framing machinery and follow the application's cancellation and lifecycle policy.
//!
//! ## Runtime and transport policy
//!
//! Connector and listener construction requires an entered Tokio runtime with
//! I/O and time enabled, including socket-based constructors. They take
//! caller-supplied rustls configurations and preserve the selected transport policy.
//!
//! Agent transport defaults provide 5-second keepalive and a
//! connection receive window of 2^62 - 1 bytes. Server defaults remain no keepalive
//! and a 10,000,000-byte connection receive window. Both default to a 30-second
//! idle timeout, 100 incoming streams per direction, a 1,250,000-byte stream
//! receive window, and a 10,000,000-byte send window. Idle timeouts are truncated to milliseconds;
//! `None` or less than one millisecond disables the local timeout. Keepalive must be
//! positive and shorter than an enabled truncated idle timeout. The peers negotiate
//! the effective idle timeout. These settings are independent of frame budgets and
//! operation deadlines. Select `AgentTransportOptions` or `ServerTransportOptions`
//! explicitly; sessions do not silently tune flow control or stream counts.
//!
//! Each `ServerListener::accept` yields an independently owned `PendingSession`;
//! a failed handshake does not terminate listener acceptance. `reload_tls` affects
//! future connections. `close` is immediate, and `wait_idle` waits for transport
//! shutdown, not application draining. Queuing FIN or receiving a transport
//! acknowledgment makes no application-processing guarantee. A rejected session
//! handshake retains its transport until the peer stops the stream or rejection
//! bytes/FIN are acknowledged (or its configured deadline expires), because the
//! failed handshake returns no session handle.
//!
//! ## Wire and rollout compatibility
//!
//! The wire remains four-byte big-endian payload lengths, four-byte little-endian
//! request codes, and bincode 2 standard serde bodies. Handshakes write the complete
//! tail, accept base-only peers and tails ending at field boundaries, and reject
//! malformed present fields. Prefix decoding preserves existing trailing-byte
//! compatibility. Request codes and representative responses have independently
//! captured release/current fixtures in `tests/fixtures`.
//!
//! The protocol is `0.90.0`. The bytes of `UpdateClusterRequest` and
//! `OutlierInfo` differ from `0.89.0`, with no fallback. A manager accepting
//! cluster or outlier updates sets its own floor to `0.90.0`. Either type
//! stored in this encoding by an earlier version must not be read. Every
//! other payload keeps its bytes. The suggested `>=0.49.0` floor is unchanged.
//! A server built on this release must not be released or installed before
//! the engine releases that write the new fields are out.
//!
//! `0.89.0` appends the `ReverseConnection` detection
//! model and detail. An earlier peer cannot decode them; existing payloads
//! keep their bytes. The suggested `>=0.49.0` floor is unchanged.
//!
//! `0.88.0` adds the `node.backup` host backup family,
//! agent request 112, and its capability tag. Managers send it only to agents
//! advertising `node.backup`. This is additive: existing request codes and
//! payloads and the suggested `>=0.49.0` floor are unchanged. An agent without
//! an implementation answers not supported and keeps the session.
//!
//! `0.87.0` adds `GetRuleOutlines`, `RuleOutlines`,
//! `RuleOutline`, `OutlineCondition`, `OutlineText`, `RuleLikeness`,
//! `NotComparedReason`, `RuleCandidate`, and `RuleMember`. The bytes of
//! `FarOutlierDetail::Prefix`, `RepeatedOutlierDetail`, `ClusterNoveltyDetail`,
//! `ClusterInflowSurgeDetail`, the detection events carrying them, and
//! `UpdateClusterRequest` differ from `0.86.0`, with no fallback. A manager
//! accepting detections or cluster updates sets its own floor to `0.87.0`.
//! Events stored in this encoding by an earlier version must not be read.
//! Every other payload keeps its bytes. The suggested floor remains `>=0.49.0`.
//!
//! `0.86.0` changes the encoding of the `Smb` and `DceRpc` raw event bodies and
//! `RemoteAdminDetail`, with no fallback. An earlier
//! peer cannot decode the new `RemoteFileEncryption` and `CredentialStoreRead`
//! models and details, or the new SMB channels and remote interfaces. A manager
//! accepting detections sets its own floor to `0.86.0`; events stored in this
//! encoding by an earlier version must not be read. The library's `>=0.49.0`
//! suggested floor is unchanged.
//!
//! `0.85.0` removes `LdapBruteForce` and appends seven
//! network account-attack and IPv6 detection models and details, plus bodyless
//! kinds `Dhcpv6` and `Ndp`. Every detail after the removed one is encoded
//! differently, with no fallback. Detection events cannot be exchanged with an
//! earlier peer in either direction. A manager accepting detections sets its own
//! floor to `0.85.0`; detection events stored in this encoding by an earlier
//! version must not be read. The library's `>=0.49.0` suggested floor is unchanged.
//!
//! `0.84.0` appends the `YaraForge` signature source,
//! `YaraSignature` model and detail, and trailing `yara` scan status in
//! `SignatureStatusReport`. The report's bytes differ, with no fallback;
//! earlier peers can decode neither the report nor the new variants. Payloads
//! this change does not alter keep their bytes. The suggested floor is unchanged.
//!
//! `0.83.0` appends the `SnortCommunity` signature source
//! and the `SnortSignature` detection model and detail. An earlier peer cannot
//! decode the new model or detail, or any payload naming the new source,
//! including rule deliveries and signature status reports. Existing payloads
//! keep their bytes. The library's `>=0.49.0` suggested floor is unchanged.
//!
//! `0.82.0` appends `dropped_records` and `script_content`
//! to `SignatureStatusReport`, reporting queue drops and partial script content.
//! The report's bytes differ from `0.81.0`, with no fallback; an earlier peer
//! cannot decode it. Every other payload keeps its bytes.
//! The library's `>=0.49.0` suggested floor is unchanged.
//!
//! `0.81.0` widens `KerberoastingDetail`, appends
//! `ListedAddressLogon` and `RoastedAccountLogon`, and adds trailing status counts.
//! The bytes of `KerberoastingDetail`, events carrying it and the status report
//! differ from `0.80.0`, with no fallback. An earlier peer cannot decode the new
//! variants. Every other payload keeps its bytes.
//! The library's `>=0.49.0` suggested floor is unchanged.
//!
//! `0.80.0` appends detection models and details 48 through 53:
//! `PeriodicConnections`, `LargeOutboundTransfer`, `NewDestinationUpload`,
//! `RemoteExecutionFirstSeen`, `RemoteAdminFirstSeen` and `RemoteAdminFanOut`.
//! Rule 15 requires host subjects for them; the remaining producer contracts
//! belong to the engine. Existing payloads keep their bytes; earlier peers
//! cannot decode these variants.
//! `0.79.0` appends detection model and detail 47,
//! `EmergingPattern`, with `EmergingPatternDetail`, `PatternColumn` and
//! `PatternValue`. Rules 14 and 15 cover its representatives and cluster
//! subject. Every existing payload keeps its bytes; an earlier peer cannot
//! decode the new variant.
//! `0.78.0` adds what the manager needs to watch the health of
//! sensors and hosts: the sensor metrics report, request 70
//! (`AgentHandle::report_sensor_metrics`, served by
//! `Handler::report_sensor_metrics`), with `SensorMetrics` and the types it
//! carries; the channel list for sensors, agent request 41
//! (`ServerHandle::set_sensor_channels`, served by
//! `Handler::set_sensor_channels`), a list of the existing `PacketChannel`; and
//! the file system list of a host, `NodeObservationRequest::Filesystems` and
//! `NodeObservationResponse::Filesystems` with `FilesystemUsage`, each variant
//! appended after every existing one. Every existing payload keeps its bytes. A
//! peer that predates `0.78.0` answers requests 41 and 70 with the unknown-code
//! answer, and the file system request with the undecodable-arguments answer.
//! `0.77.0` appends `refused_logins` to `FtpBruteForceDetail`.
//! The bytes of that detail, and of the detection events that carry it, differ
//! from `0.76.0`, with no fallback; every other payload keeps its bytes.
//! `0.76.0` adds five raw event kinds and their bodies for the
//! records of macOS endpoints, `MacosProcessExec`, `MacosProcessExit`,
//! `MacosFile`, `MacosNetwork` and `MacosEvent`, each appended after every
//! existing variant, and rule 12 of `validate` covers them. Every existing
//! payload keeps its bytes; an earlier peer cannot decode the new variants.
//! `0.75.0` adds detection scenarios, the detections a customer
//! defines: the scenario list push, agent request 40
//! (`ServerHandle::send_detection_scenarios`, served by
//! `Handler::detection_scenarios`), the scenario list pull, request 68
//! (`AgentHandle::get_detection_scenarios`), and the scenario status report,
//! request 69 (`AgentHandle::report_scenario_status`), with their types; the
//! detection models 45 and 46, `ScenarioMatch` and `PolicyScenarioMatch`, with
//! their shared `ScenarioMatchDetail`, appended after every existing `Detail`
//! variant; and `validate` rule 17. SHA-256 indicators are now documented to
//! match the files of HTTP and FTP records too. Every existing payload keeps its
//! bytes; an earlier peer cannot decode the new variants, and one that predates
//! `0.75.0` answers the three requests with the unknown-code answer.
//! `0.74.0` adds time series of customer networks:
//! `TimeSeriesGenerationPolicy` gains a trailing `owned_networks`, a list of
//! `PolicyNetwork`; `encode_network_series` and `decode_network_series` build
//! and read the network's part of a time series ID;
//! `TimeOfWeekDeviationDetail` gains a trailing `range_changed`; and rule 16 of
//! `validate` accepts a `TimeOfWeekDeviation` whose primary subject is a
//! network. The bytes of those two types, and of the detection events that
//! carry the detail, differ from `0.73.0`, with no fallback; every other
//! payload keeps its bytes.
//! `0.73.0` adds the numbers of observations left out of a slot to
//! `DaiObservationBatch`, as the trailing `left_out` and `left_out_one_device`.
//! The bytes of that type differ from `0.72.0`, with no fallback; every other
//! payload keeps its bytes.
//! `0.72.0` adds the device occupancy request, request 67
//! (`AgentHandle::get_device_occupancies`), with its types; a manager that
//! predates it answers the request with the unknown-code answer.
//! `WindowClusterShiftDetail`, `TimeOfWeekDeviationDetail` and
//! `TimeSeriesFirstSeenDetail` gain a trailing `device_history`
//! (`DeviceHistory`), whose `other_ips` rule 16 of `validate` bounds, and
//! `SiteMap` gains a trailing `closed_periods` with its lookup,
//! `SiteMap::is_closed`. The bytes of those four types, and of the detection
//! events and the `TimeSeriesGenerationPolicy` that carry them, differ from
//! `0.71.0`, with no fallback; every other payload keeps its bytes.
//! `0.71.0` changes six network raw event bodies, each before its
//! `origin`: `Ftp` and `Nfs` gain a part number, `part`, and `DceRpc`
//! (`omitted_contexts`, `omitted_requests`), `Ldap` (`omitted_operations`),
//! `Mqtt` (`omitted_subscriptions`) and `Http` (`omitted_files`) gain counts of
//! omitted list entries. The bytes of these bodies, and of the detection events
//! that carry them, differ from `0.70.0`, with no fallback; every other payload
//! keeps its bytes.
//! `0.70.0` adds the DAI kind 37 and its body,
//! `DaiObservationBody::NeighborDiscovery`, with the `DaiNeighborClaim` it
//! carries, and `DaiRangeEvidence::RouterAdvertisement`, each appended after
//! the existing variants. Every existing payload keeps its bytes; an earlier
//! peer cannot decode the new kind or variants.
//! `0.69.0` adds packet storage rules, holds and packet extraction,
//! agent requests 31 through 39 (`ServerHandle::set_packet_storage_rules`,
//! `set_packet_holds`, `hold_packets`, `release_packet_hold`,
//! `packet_storage_status`, `start_packet_extraction`,
//! `packet_extraction_status`, `upload_packets` and
//! `cancel_packet_extraction`, served by the `Handler` methods of the same
//! names), with their types. Every existing payload keeps its bytes; an agent
//! that predates `0.69.0` answers these requests with the unknown-code answer,
//! so a manager that needs them sets its own requirement.
//! `0.68.0` adds the site of records and detections: the `SiteMap`
//! type with its lookups, the site map pull, request 66
//! (`AgentHandle::get_site_map`), and the site map push, agent request 30
//! (`ServerHandle::send_site_map`, served by `Handler::site_map`).
//! `DetectionEvent` gains a trailing `site`, `TimeSeriesGenerationPolicy`
//! trailing `site_rows` and `site_map`, `DaiSensorConfig` trailing `channels`
//! and `DaiObservation` a trailing `channel`. The bytes of those four types
//! differ from `0.67.0`, with no fallback; every other payload keeps its bytes.
//! `0.67.0` changes the detection event payload: all 21 network raw
//! event bodies gain the capture point as a trailing `origin`
//! (`CaptureOrigin`), and `Arp` loses its own `vlan`, now `origin.vlan`;
//! `Conn`, `Tls`, `Http`, `FtpCommand`, `Smtp`, `Ldap` and `Smb` gain
//! per-protocol fields, and `Smb` widens `command` and `fid`; and
//! `DetectionEvent` gains a trailing `origin` (`DetectionOrigin`). The bytes of
//! every network body and every detection event differ from `0.66.0`, with no
//! fallback; the other raw event bodies keep theirs. The Community ID of a raw
//! event body is computed on demand and never carried.
//! `0.66.0` adds the DAI host evidence requests, server requests 61
//! through 65 (`AgentHandle::get_dai_host_config`,
//! `send_dai_host_observations`, `send_dai_host_snapshot`,
//! `confirm_dai_host_snapshots` and `send_dai_host_status`), with their types,
//! and the DAI kinds 13 through 16 and 23. Existing payloads keep their bytes;
//! a manager that predates `0.66.0` answers these requests with the
//! unknown-code answer. `0.65.0` adds the time-series detection models 41–44,
//! `WindowClusterNovelty`, `WindowClusterShift`, `TimeOfWeekDeviation` and
//! `TimeSeriesFirstSeen`, with their details, appended after every existing
//! `Detail` variant; the `DeviationBasis`, `DeviationHistory`,
//! `DeviatingSlot` and `DayTotal` types they carry; and `validate` rule 16.
//! Every existing payload keeps its bytes; an earlier peer cannot decode the
//! new variants. `0.64.0` adds nine DAI kinds and their bodies, the six enums
//! `DaiDhcpClientMsg`, `DaiAccountSource`, `DaiAcctStatus`, `DaiLocalNameSource`,
//! `DaiDhcpv6Msg` and `DaiDnsNameSource`, `DnsName.source`, `Ntlm.server_ip`,
//! `Kerberos.server_ip` and `DaiSensorConfig.kinds`. The bytes of those three
//! body variants and of `DaiSensorConfig` differ from `0.63.0`, with no fallback.
//! `0.63.0` adds raw event kind `EndpointVerdict` and its body,
//! the `EndpointVerdict` and `CustomerFirstSeenBinary` models and details,
//! `IndicatorKind::Sha256`, and trailing `SignatureStatusReport` fields
//! `applied_revision` and `first_seen_binary`. The status report bytes differ
//! from `0.62.0`, with no old-engine fallback.
//! `0.62.0` adds the raw-event clustering detection models 35–38,
//! `RepeatedOutlier`, `SourceConcentratedOutlier`, `ClusterNovelty` and
//! `ClusterInflowSurge`, with their details, appended after every existing
//! `Detail` variant; the `RepresentativeEvent` and `ClusterShape` types they
//! carry; and the `FarOutlierDetail::Centroid` and `Joint` forms, appended
//! after `Prefix`. Every existing payload keeps its bytes. `0.61.0` turns
//! each entry of the `GetEngineEndpoints` answer from an endpoint id into an
//! `EngineEndpoint` carrying the id and the SHA-256 digests of the endpoint's
//! policy Sysmon configurations, so the answer's bytes differ from `0.60.0`,
//! with no old-engine fallback.
//! `0.60.0` adds managed config to `node.package`: `Install` gains a
//! trailing `managed_config`, `PackageState` gains a trailing
//! `managed_config_digest` and `managed_config_listen_port`, so their bytes
//! differ from `0.59.0`; the unary `ApplyConfig` request and seven
//! `NodePackageError` variants are appended; and the `node.package.managed-config`
//! and `platform:` capability tags are added. A manager and an agent exchanging
//! `node.package` requests are built against the same release, and a manager
//! sends `managed_config` and `ApplyConfig` only to an agent advertising
//! `node.package.managed-config`. Every other payload keeps its bytes.
//! `0.59.0` adds the engine endpoint pull, request 59
//! (`AgentHandle::get_engine_endpoints`), the quiet endpoint pull, request 60
//! (`AgentHandle::get_quiet_endpoints`), and the quiet endpoint push, agent
//! request 29 (`ServerHandle::send_quiet_endpoints`, served by
//! `Handler::quiet_endpoints`); host detection models 29–34 with their
//! details; raw event kind 83, `HostState`, which has no raw event body; and
//! replaces `TruncatedCount`'s originator address with a `TruncationOrigin`
//! of an address, an endpoint id or a sensor name. Its `TruncatedCount` bytes
//! differ from `0.58.0`, with no old-engine fallback.
//! `0.58.0` adds indicator list push/pull requests 28/58, models
//! 24–26 and a shared rule/indicator status report on request 57. This is a
//! breaking wire change with no old-engine fallback; callers set their floor.
//! `0.57.0` changes the `Dns` raw event body to structured resource
//! records, header flags and EDNS metadata. Its bytes differ from `0.56.0`,
//! and earlier peers cannot decode the new layout.
//! `0.56.0` adds the `node.hosts` family, agent request 111 and its
//! request and response types. Existing payloads keep their bytes; a peer that
//! predates `0.56.0` answers it with the unknown-code answer.
//! `0.55.0` appends the ARP raw event body and the `ArpDhcpMismatch`
//! and `RogueDhcpServer` detection contracts without changing request codes or
//! existing payload bytes. Earlier peers cannot decode the new variants.
//! `0.54.0` adds endpoint source lookup and training/round record-filter
//! reports, server requests 53 through 55, and their scope, request, source and
//! count/report types. Existing payloads keep their bytes.
//! `0.53.0` changed the detection event payload again: the `Http`
//! raw event body gains six trailing request header fields
//! (`request_header_names`, `accept`, `connection`, `accept_encoding`,
//! `accept_language` and `pragma`), so its bytes differ from `0.52.0`, and the
//! three signature detection models (`EtSignature`, `EtPolicySignature` and
//! `SigmaSignature`) are added with their detail. Detection events that use
//! neither keep their `0.52.0` bytes, and an earlier peer cannot decode those
//! that do. It also adds the signature rule
//! requests: the manager's rule push, agent request 27, and a Semi-supervised
//! Engine's rule pull and status report, server requests 56 and 57; a peer
//! that predates `0.53.0` answers them with the unknown-code answer.
//! `0.52.0` changed the detection event payload: the 14 Sysmon raw
//! event bodies gained the endpoint host header as a trailing field (and
//! `ProcessCreate` the full 64-bit logon ID after it), so their bytes differ
//! from `0.51.0`; eight raw event kinds were added (five Sysmon kinds and the
//! Windows event log, journald and auditd kinds); and the endpoint primary
//! subject was added. Detection events that use none of these shapes keep
//! their `0.51.0` bytes, and an earlier peer cannot decode those that do.
//! `0.51.0` added the device identification (DAI) requests, codes 45
//! through 51, and a Semi-supervised Engine's exclusion-count report, code 52,
//! and retired the host report requests 37 and 38, which now decode as unknown
//! codes and draw the unknown-code answer; a manager that predates `0.51.0`
//! answers the DAI requests and the exclusion-count report the same way.
//! `0.50.0` replaced the detection event, exclusion-list, watchlist and
//! detector status payloads, with no path that reads the earlier shapes.
//! The floor still admits `0.49.0` peers. Because some `0.49.0` exclusion
//! lists and watchlists decode as valid `0.50.0` item lists with their hosts
//! lost, the list pulls check the handshake: `AgentHandle::get_exclusion_list`
//! and `get_watchlist` refuse locally, sending nothing, unless both the version
//! the agent advertised and the manager's reply are `0.50.0` or later, and a
//! manager's request stream answers those pulls with an error, without
//! reaching its handler, when the agent advertised an earlier version. No other
//! operation checks the peer's version, so a manager that exchanges the other
//! changed payloads with a `0.49.0` peer selects a `>=0.50.0` requirement or
//! checks `HandshakeMetadata` first.
//! Callers may still advertise `0.48.0` or select an explicit `>=0.48.0` through
//! `0.49.0` window. Protocol versions are independent of crate release versions.
//!
//! Owned server runners process multiple requests on each stream.
//! Handler results, including a default `not supported` or a service-specific
//! error, are sent as provided and dispatch continues. A policy denial or
//! unknown code ends dispatch with a typed error even if sending the wire
//! rejection text fails. Codes 2, 9, and 14 are delegated to the application with
//! their raw arguments and the still-owned stream. Complete frames with invalid
//! arguments end dispatch without a response.
//!
//! Low-level request `next` retains the foundation's behavior of answering
//! unserved codes and continuing. It answers malformed arguments with a
//! rejection naming the code before ending the stream. An install answered
//! before its payload is complete drains the rest first.
//!
//! Event runners ignore both reserved header bytes, report a complete malformed
//! event to `on_error`, and continue if the callback succeeds. Budget failures
//! surface as typed errors. Only clean frame-boundary EOF calls `on_stream_end`.
//! The bounded server path reports a partial frame header, payload, or request
//! code as malformed data. Legacy framing could treat these inputs as EOF,
//! which concealed incomplete messages. A partial two-byte event stream header
//! still reports an unexpected EOF error.
//!
//! Applications select limits based on real payload requirements.

#[cfg(feature = "client")]
mod connector;
mod events;
#[cfg(feature = "client")]
mod pem;

mod exchange;
mod lifecycle;
#[cfg(feature = "server")]
pub use events::DetectionEventReceiver;
#[cfg(feature = "client")]
pub use events::DetectionEventSender;
mod decode;
mod handshake;
#[cfg(feature = "server")]
mod listener;
mod operations;
mod transport;

use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

#[cfg(feature = "client")]
pub use connector::{AgentConnector, AgentSessionControl, AgentTransportOptions};
pub use lifecycle::{SessionActivity, SessionLifecycle};
#[cfg(feature = "server")]
pub use listener::{
    PendingSession, ProtocolWindow, ServerListener, ServerListenerOptions, ServerSessionClose,
    ServerSessionControl, ServerTransportOptions, UnadmittedSession,
};
pub use operations::Reply;
#[cfg(feature = "client")]
pub use operations::{
    AgentCommand, AgentIncoming, AgentRequest, AgentRequestStream, AgentRunError, PackageReply,
    ReportRunExchange,
};
#[cfg(feature = "server")]
pub use operations::{
    ServerIncoming, ServerRequest, ServerRequestOutcome, ServerRequestStream, ServerStream,
    UnhandledServerRequest,
};
#[cfg(feature = "client")]
pub use pem::{ClientPemError, client_config_from_pem};
use thiserror::Error;
use transport::SessionConnection;
pub use transport::{
    ApplicationCode, CloseReason, FrameError, FrameLimit, FramePart, InvalidApplicationCode,
    TransportCloseKind, TransportFailure,
};

/// The certainty of a failed operation's domain outcome.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OutcomeCertainty {
    /// No request bytes were submitted to the transport.
    NotSent,
    /// The receiving side explicitly rejected the request.
    Rejected,
    /// The operation may have taken effect; reconcile before retrying mutations.
    Unknown,
}

/// A classified session failure retaining its diagnostic source.
#[derive(Debug, Error)]
pub enum SessionError {
    /// A connection or stream failure, including I/O during framing.
    #[error("transport failure ({certainty:?}): {source}")]
    Transport {
        certainty: OutcomeCertainty,
        #[source]
        source: TransportFailure,
    },
    /// The peer stopped an outgoing stream before receipt was confirmed.
    #[error("peer stopped stream with application code {code:?}")]
    StreamStopped {
        /// The peer's uninterpreted stop code.
        code: ApplicationCode,
    },
    /// Invalid local or received protocol data.
    #[error("malformed protocol data: {source}")]
    Malformed {
        /// The outcome of the operation that observed the data, when it has one.
        ///
        /// A response that cannot be decoded after a request was sent is
        /// `Unknown`: the peer may already have applied the request.
        certainty: Option<OutcomeCertainty>,
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    /// A peer protocol version outside the caller-selected window, or a
    /// handshake version outside the range an operation requires.
    #[error("protocol {version} is incompatible with {required}")]
    IncompatibleProtocol { version: String, required: String },
    /// An uninterpreted peer rejection, never classified by matching its text.
    #[error("remote rejection: {0}")]
    RemoteRejection(String),
    /// A configured encoded-payload or allocation budget was exceeded.
    #[error("session limit exceeded: {source}")]
    LimitExceeded {
        /// The outcome of the operation that hit the limit, when it has one.
        ///
        /// An oversized local request is `NotSent`; an oversized response to a
        /// sent request is `Unknown`.
        certainty: Option<OutcomeCertainty>,
        #[source]
        source: FrameError,
    },
    /// An explicitly returned deadline/cancellation error.
    #[error("operation deadline or cancellation ({certainty:?})")]
    Deadline {
        /// Whether request submission had started.
        certainty: OutcomeCertainty,
        /// The original timeout error, when this failure comes from a deadline.
        #[source]
        source: Option<tokio::time::error::Elapsed>,
    },
    /// The connection has started draining, so an outgoing exchange was not submitted.
    ///
    /// The operation was refused locally before any request bytes reached the
    /// transport, so its outcome certainty is [`OutcomeCertainty::NotSent`].
    #[error("session is draining")]
    Draining,
    /// A local drain stopped an incoming read.
    ///
    /// This is distinct from [`Self::Draining`], which describes only an
    /// outgoing admission refusal. The certainty is `Some(Unknown)` when the
    /// read had already consumed header or payload bytes, and `None` when it
    /// stopped at a frame boundary before starting the next frame.
    #[error("session receive stopped by drain")]
    ReceiveDrained {
        /// The receive outcome when the interrupted read had consumed wire bytes.
        certainty: Option<OutcomeCertainty>,
    },
}

/// A failure while running server request or event processing.
#[cfg(feature = "server")]
#[derive(Debug, Error)]
pub enum ServerRunError {
    /// A session framing or transport failure.
    #[error(transparent)]
    Session(#[from] SessionError),
    /// The application has not bound an authorization policy to this request stream.
    #[error("server request runner requires a bound authorization policy")]
    MissingAuthorization,
    /// The injected policy denied a request before dispatch.
    #[error("authorization denied for {service}: {source}")]
    AuthorizationDenied {
        /// The service requested by the peer.
        service: crate::service_id::ServiceId,
        #[source]
        source: crate::auth::AuthorizationError,
    },
    /// The server received a request code with no protocol assignment.
    #[error("unknown request code: {code}")]
    UnknownRequestCode {
        /// The unrecognized numeric code.
        code: u32,
    },
    /// A detection event callback returned an application error.
    #[error("detection event handler failed: {0}")]
    DetectionEventHandler(#[source] std::io::Error),
}

#[cfg(feature = "server")]
impl ServerRunError {
    /// Returns outcome certainty when the failure establishes one.
    #[must_use]
    pub fn certainty(&self) -> Option<OutcomeCertainty> {
        match self {
            Self::Session(error) => error.certainty(),
            Self::AuthorizationDenied { .. } | Self::UnknownRequestCode { .. } => {
                Some(OutcomeCertainty::Rejected)
            }
            Self::MissingAuthorization | Self::DetectionEventHandler(_) => None,
        }
    }
}

impl SessionError {
    /// Returns outcome certainty when the failure establishes one.
    #[must_use]
    pub fn certainty(&self) -> Option<OutcomeCertainty> {
        match self {
            Self::StreamStopped { .. } => Some(OutcomeCertainty::Unknown),
            Self::Transport { certainty, .. } | Self::Deadline { certainty, .. } => {
                Some(*certainty)
            }
            Self::Malformed { certainty, .. }
            | Self::LimitExceeded { certainty, .. }
            | Self::ReceiveDrained { certainty } => *certainty,
            Self::RemoteRejection(_) | Self::IncompatibleProtocol { .. } => {
                Some(OutcomeCertainty::Rejected)
            }
            Self::Draining => Some(OutcomeCertainty::NotSent),
        }
    }

    pub(crate) fn malformed(source: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Self {
        Self::Malformed {
            certainty: None,
            source: source.into(),
        }
    }

    pub(crate) fn limit(source: FrameError) -> Self {
        Self::LimitExceeded {
            certainty: None,
            source,
        }
    }

    /// Records the certainty of the enclosing operation on a data or limit
    /// error that was raised without one, such as a decoding failure.
    pub(crate) fn within(mut self, outcome: OutcomeCertainty) -> Self {
        if let Self::Malformed { certainty, .. } | Self::LimitExceeded { certainty, .. } = &mut self
        {
            certainty.get_or_insert(outcome);
        }
        self
    }
}

/// Required per-family payload and conservative allocation budgets.
///
/// No default profile is selected. Limits exclude the four-byte frame header.
/// Custom deserializers remain responsible for their own allocations.
#[derive(Clone, Debug)]
pub struct SessionOptions {
    /// Handshake frame budget.
    pub handshake: FrameLimit,
    /// Unary request and response budget (including the request code).
    pub unary: FrameLimit,
    /// Detection event frame budget.
    pub detection_events: FrameLimit,
    /// Package chunk budget.
    pub package_chunks: FrameLimit,
    /// Optional deadline for a complete outbound operation, including stream opening.
    pub operation_timeout: Option<Duration>,
}

impl SessionOptions {
    /// Selects the legacy wire maximum for every family, without a deadline.
    ///
    /// # Panics
    /// Panics if the transport rejects the valid `u32` wire maximum.
    #[must_use]
    pub fn legacy_compatible() -> Self {
        let limit =
            FrameLimit::new(u32::MAX as usize).expect("the wire maximum is a valid frame limit");
        Self {
            handshake: limit,
            unary: limit,
            detection_events: limit,
            package_chunks: limit,
            operation_timeout: None,
        }
    }
}

/// A process-local connection identity, shared by all clones of a handle.
///
/// This is a correlation identifier, not a secret or authorization credential.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct SessionId(u64);

/// The peer certificate chain in TLS order, for application identity resolution.
#[derive(Clone, Debug)]
pub struct PeerCertificates(Arc<[Vec<u8>]>);

impl PeerCertificates {
    /// Returns the DER certificate chain without interpreting application identity.
    #[must_use]
    pub fn chain(&self) -> &[Vec<u8>] {
        &self.0
    }
}

/// Typed metadata returned by the application handshake.
#[derive(Clone, Debug)]
pub enum HandshakeMetadata {
    /// Agent-advertised claims, which do not grant permissions.
    Agent(crate::AgentInfo),
    /// The version advertised by the manager in its handshake reply.
    Server { protocol_version: String },
}

#[derive(Debug)]
struct Shared {
    connection: SessionConnection,
    options: SessionOptions,
    id: SessionId,
    metadata: HandshakeMetadata,
    certificates: Option<PeerCertificates>,
    /// The handshake version that keeps this session off the exclusion-list and
    /// watchlist exchanges, or `None` when both sides speak the item lists.
    network_list_blocker: Option<String>,
    /// Shared drain and active-work state for every owner of this connection.
    lifecycle: lifecycle::SessionLifecycle,
    /// The close of the listener that accepted this session, which dropping
    /// the session repeats.
    #[cfg(feature = "server")]
    listener: Option<listener::ListenerClose>,
}

impl Shared {
    fn new(
        connection: SessionConnection,
        options: SessionOptions,
        metadata: HandshakeMetadata,
        network_list_blocker: Option<String>,
    ) -> Self {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        let certificates = connection.peer_certificates().map(|chain| {
            PeerCertificates(chain.iter().map(|cert| cert.as_ref().to_vec()).collect())
        });
        Self {
            certificates,
            connection,
            options,
            id: SessionId(NEXT_ID.fetch_add(1, Ordering::Relaxed)),
            metadata,
            network_list_blocker,
            lifecycle: lifecycle::SessionLifecycle::new(),
            #[cfg(feature = "server")]
            listener: None,
        }
    }
}

/// Dropping the last handle to a connection closes it implicitly with code
/// zero and no reason, which would apply before the endpoint's asynchronous
/// listener-wide close reaches the connection. Accepted server streams retain
/// the session too, so the repeat also covers a stream that outlives every
/// other session owner.
#[cfg(feature = "server")]
impl Drop for Shared {
    fn drop(&mut self) {
        if let Some(listener) = &self.listener {
            listener::repeat_listener_close(&self.connection, listener);
        }
    }
}

/// A cloneable manager-side handle exposing domain calls to an agent.
#[cfg(feature = "server")]
#[derive(Clone, Debug)]
pub struct ServerHandle(Arc<Shared>);

/// A cloneable agent-side handle exposing domain calls to a manager.
#[cfg(feature = "client")]
#[derive(Clone, Debug)]
pub struct AgentHandle(Arc<Shared>);

macro_rules! handle_metadata {
    ($handle:ident) => {
        impl $handle {
            /// Returns the connection identity shared by clones.
            #[must_use]
            pub fn id(&self) -> SessionId {
                self.0.id
            }
            /// Returns typed handshake metadata; peer claims are not permissions.
            #[must_use]
            pub fn metadata(&self) -> &HandshakeMetadata {
                &self.0.metadata
            }
            /// Returns the verified TLS peer chain for application identity resolution.
            #[must_use]
            pub fn peer_certificates(&self) -> Option<PeerCertificates> {
                self.0.certificates.clone()
            }
            /// Returns the peer's current address.
            #[must_use]
            pub fn remote_addr(&self) -> std::net::SocketAddr {
                self.0.connection.remote_addr()
            }
            /// Returns this connection's bound local address.
            ///
            /// # Errors
            /// Returns a classified socket inspection error.
            pub fn local_addr(&self) -> Result<std::net::SocketAddr, SessionError> {
                self.0
                    .connection
                    .local_addr()
                    .map_err(|error| SessionError::transport(error, OutcomeCertainty::NotSent))
            }
            /// Waits for typed close information; cancelling this wait leaves the connection open.
            pub async fn closed(&self) -> CloseReason {
                CloseReason::from_wire(self.0.connection.closed().await)
            }
            /// Returns the close reason immediately, or `None` while the connection is open.
            #[must_use]
            pub fn close_reason(&self) -> Option<CloseReason> {
                transport::close_reason(&self.0.connection)
            }
            /// Returns the cloneable drain state shared by every connection owner.
            #[must_use]
            pub fn lifecycle(&self) -> SessionLifecycle {
                self.0.lifecycle.clone()
            }
            /// Stops incoming acceptance and refuses new outgoing exchanges.
            ///
            /// Admitted work keeps running until it completes or the application
            /// aborts it. Repeated calls are idempotent.
            pub fn drain(&self) {
                self.0.lifecycle.drain();
            }
            /// Waits until every admitted exchange belonging to this connection completes.
            ///
            /// Drain first; otherwise concurrent producers can keep the count above
            /// zero. This applies no deadline and does not abort or join tasks.
            pub async fn wait_idle(&self) {
                self.0.lifecycle.wait_idle().await;
            }
            /// Immediately closes the shared connection with a checked code and uninterpreted reason.
            pub fn close(&self, code: ApplicationCode, reason: &[u8]) {
                self.0.lifecycle.mark_closed();
                self.0.connection.close(code.wire(), reason);
            }
        }
    };
}
#[cfg(feature = "server")]
handle_metadata!(ServerHandle);
#[cfg(feature = "client")]
handle_metadata!(AgentHandle);
