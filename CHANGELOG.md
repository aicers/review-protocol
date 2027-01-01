# Changelog

This file documents recent notable changes to this project. The format of this
file is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), and
this project adheres to [Semantic
Versioning](https://semver.org/spec/v2.0.0.html).

## [0.69.1](https://github.com/aicers/review-protocol/compare/0.69.0...0.69.1) - 2027-01-01

### Other

- describe cluster radius limits and multidimension min_cluster_size ([#543](https://github.com/aicers/review-protocol/pull/543))

## [0.69.0](https://github.com/aicers/review-protocol/compare/0.68.0...0.69.0) - 2026-12-31

### Added

- [**breaking**] add cluster first-seen times, column values, and outlier addresses ([#539](https://github.com/aicers/review-protocol/pull/539))

## [0.68.0](https://github.com/aicers/review-protocol/compare/0.67.0...0.68.0) - 2026-12-30

### Added

- [**breaking**] add reverse connection detection messages ([#536](https://github.com/aicers/review-protocol/pull/536))

## [0.67.0](https://github.com/aicers/review-protocol/compare/0.66.0...0.67.0) - 2026-12-30

### Added

- add the node.backup request family for host backups ([#533](https://github.com/aicers/review-protocol/pull/533))

## [0.66.0](https://github.com/aicers/review-protocol/compare/0.65.0...0.66.0) - 2026-12-28

### Added

- [**breaking**] add rule outlines and rule likeness to the protocol ([#530](https://github.com/aicers/review-protocol/pull/530))

## [0.65.0](https://github.com/aicers/review-protocol/compare/0.64.0...0.65.0) - 2026-12-28

### Added

- [**breaking**] add SMB file detections and remote administration evidence ([#527](https://github.com/aicers/review-protocol/pull/527))

## [0.64.0](https://github.com/aicers/review-protocol/compare/0.63.0...0.64.0) - 2026-12-27

### Added

- [**breaking**] add account attack and IPv6 spoofing models, add Dhcpv6 and Ndp kinds, and remove LdapBruteForce ([#522](https://github.com/aicers/review-protocol/pull/522))

## [0.63.0](https://github.com/aicers/review-protocol/compare/0.62.0...0.63.0) - 2026-12-27

### Added

- [**breaking**] add YARA-Forge signature detections and scan status ([#523](https://github.com/aicers/review-protocol/pull/523))

## [0.62.0](https://github.com/aicers/review-protocol/compare/0.61.0...0.62.0) - 2026-12-27

### Added

- [**breaking**] add Snort Community signature detections ([#519](https://github.com/aicers/review-protocol/pull/519))
- [**breaking**] report queue drops and partial endpoint script content ([#516](https://github.com/aicers/review-protocol/pull/516))

## [0.61.0](https://github.com/aicers/review-protocol/compare/0.60.0...0.61.0) - 2026-12-27

### Added

- [**breaking**] expand Kerberoasting details and add logon models and status counts ([#512](https://github.com/aicers/review-protocol/pull/512))
- [**breaking**] add six detection models for periodic connections, outbound transfers and remote administration ([#509](https://github.com/aicers/review-protocol/pull/509))

### Other

- clarify shared detection event sites ([#513](https://github.com/aicers/review-protocol/pull/513))

## [0.60.0](https://github.com/aicers/review-protocol/compare/0.59.0...0.60.0) - 2026-12-27

### Added

- [**breaking**] add the EmergingPattern detection model ([#505](https://github.com/aicers/review-protocol/pull/505))

## [0.59.0](https://github.com/aicers/review-protocol/compare/0.58.0...0.59.0) - 2026-12-26

### Added

- [**breaking**] add the sensor metrics report, the channel list for sensors and the file system list of a host ([#502](https://github.com/aicers/review-protocol/pull/502))
- [**breaking**] add refused login counts to FTP brute-force detections ([#500](https://github.com/aicers/review-protocol/pull/500))

## [0.58.0](https://github.com/aicers/review-protocol/compare/0.57.0...0.58.0) - 2026-12-25

### Added

- [**breaking**] add raw event kinds and bodies for macOS process, file, network and other endpoint records ([#496](https://github.com/aicers/review-protocol/pull/496))
- [**breaking**] add detection scenario list push and pull requests, a scenario status report and scenario match detections ([#495](https://github.com/aicers/review-protocol/pull/495))

## [0.57.0](https://github.com/aicers/review-protocol/compare/0.56.0...0.57.0) - 2026-12-25

### Added

- [**breaking**] add customer networks to time-series policies, network series IDs and network subjects in time-of-week deviation detections ([#493](https://github.com/aicers/review-protocol/pull/493))
- [**breaking**] add the numbers of observations left out of a slot to the DAI observation batch ([#491](https://github.com/aicers/review-protocol/pull/491))

## [0.56.0](https://github.com/aicers/review-protocol/compare/0.55.0...0.56.0) - 2026-12-25

### Added

- [**breaking**] add a device occupancy request, device history in time-series detections and closed sensor periods in the site map ([#487](https://github.com/aicers/review-protocol/pull/487))
- [**breaking**] add part numbers to FTP and NFS bodies and omitted-entry counts to DCE/RPC, LDAP, MQTT and HTTP bodies ([#484](https://github.com/aicers/review-protocol/pull/484))

## [0.55.0](https://github.com/aicers/review-protocol/compare/0.54.0...0.55.0) - 2026-12-25

### Added

- [**breaking**] add IPv6 neighbor discovery observations and router advertisement range evidence to DAI messages ([#481](https://github.com/aicers/review-protocol/pull/481))

## [0.54.0](https://github.com/aicers/review-protocol/compare/0.53.0...0.54.0) - 2026-12-25

### Added

- [**breaking**] add messages for packet storage rules, holds and packet extraction ([#478](https://github.com/aicers/review-protocol/pull/478))

## [0.53.0](https://github.com/aicers/review-protocol/compare/0.52.0...0.53.0) - 2026-12-24

### Added

- [**breaking**] add the site map, site lookup and site fields to detection, policy and DAI messages ([#476](https://github.com/aicers/review-protocol/pull/476))

### Other

- update shared instruction blocks to 0.7.4 ([#473](https://github.com/aicers/review-protocol/pull/473))

## [0.52.0](https://github.com/aicers/review-protocol/compare/0.51.0...0.52.0) - 2026-12-24

### Added

- [**breaking**] add capture origin, new network fields and Community IDs to detection events ([#471](https://github.com/aicers/review-protocol/pull/471))

## [0.51.0](https://github.com/aicers/review-protocol/compare/0.50.1...0.51.0) - 2026-12-23

### Added

- [**breaking**] add DAI host evidence kinds, messages and requests ([#468](https://github.com/aicers/review-protocol/pull/468))

## [0.50.1](https://github.com/aicers/review-protocol/compare/0.50.0...0.50.1) - 2026-12-20

### Other

- *(deps)* update oinq to 0.15.1 for large ML-DSA-87 handshakes ([#464](https://github.com/aicers/review-protocol/pull/464))

## [0.50.0](https://github.com/aicers/review-protocol/compare/0.49.0...0.50.0) - 2026-12-19

### Added

- [**breaking**] add the four time-series detection models ([#462](https://github.com/aicers/review-protocol/pull/462))

## [0.49.0](https://github.com/aicers/review-protocol/compare/0.48.0...0.49.0) - 2026-12-18

### Added

- [**breaking**] add nine DAI observation kinds and per-kind enablement ([#459](https://github.com/aicers/review-protocol/pull/459))

### Other

- cover ML-DSA-87 QUIC handshakes under loss and reordering ([#456](https://github.com/aicers/review-protocol/pull/456))

## [0.48.0](https://github.com/aicers/review-protocol/compare/0.47.0...0.48.0) - 2026-12-17

### Added

- [**breaking**] add endpoint verdict and first-seen binary contracts ([#449](https://github.com/aicers/review-protocol/pull/449))

## [0.47.0](https://github.com/aicers/review-protocol/compare/0.46.0...0.47.0) - 2026-12-16

### Added

- [**breaking**] add raw-event clustering detection models and FarOutlier centroid and joint-distance forms ([#446](https://github.com/aicers/review-protocol/pull/446))

### Other

- *(deps)* pin the previous-release test dependency by its 0.46.0 tag ([#448](https://github.com/aicers/review-protocol/pull/448))
- *(session)* [**breaking**] derive handshake versions from the linked library ([#443](https://github.com/aicers/review-protocol/pull/443))
- *(deps)* update oinq to 0.15.0 ([#427](https://github.com/aicers/review-protocol/pull/427))
- *(deps)* bump release-plz/action from 0.5.148 to 0.5.149 in the github-actions-minor-patch group ([#439](https://github.com/aicers/review-protocol/pull/439))
- *(deps)* bump giganto-client from 0.36.0 to 0.37.0 ([#441](https://github.com/aicers/review-protocol/pull/441))

## [0.46.0](https://github.com/aicers/review-protocol/compare/0.45.0...0.46.0) - 2026-12-09

### Added

- [**breaking**] add policy Sysmon hashes to the engine endpoint list ([#437](https://github.com/aicers/review-protocol/pull/437))
- [**breaking**] add managed config, the apply-config request, new node package errors and platform capability tags ([#435](https://github.com/aicers/review-protocol/pull/435))
- [**breaking**] add host detection models, the host state kind and endpoint list requests ([#434](https://github.com/aicers/review-protocol/pull/434))

### Other

- update shared instruction blocks to 0.7.0 ([#430](https://github.com/aicers/review-protocol/pull/430))

## [0.45.0](https://github.com/aicers/review-protocol/compare/0.44.0...0.45.0) - 2026-12-06

### Added

- [**breaking**] add indicator-list delivery and shared detection status ([#428](https://github.com/aicers/review-protocol/pull/428))

## [0.44.0](https://github.com/aicers/review-protocol/compare/0.43.0...0.44.0) - 2026-12-06

### Added

- [**breaking**] add structured DNS records to raw event bodies ([#424](https://github.com/aicers/review-protocol/pull/424))

## [0.43.0](https://github.com/aicers/review-protocol/compare/0.42.0...0.43.0) - 2026-12-06

### Other

- [**breaking**] remove the unused ThreatLevel enum ([#422](https://github.com/aicers/review-protocol/pull/422))

## [0.42.0](https://github.com/aicers/review-protocol/compare/0.41.1...0.42.0) - 2026-12-05

### Added

- [**breaking**] add node.hosts requests for distributing host tables ([#419](https://github.com/aicers/review-protocol/pull/419))

## [0.41.1](https://github.com/aicers/review-protocol/compare/0.41.0...0.41.1) - 2026-12-05

### Fixed

- restrict client_config_from_pem to X25519MLKEM768 over TLS 1.3 ([#416](https://github.com/aicers/review-protocol/pull/416))

## [0.41.0](https://github.com/aicers/review-protocol/compare/0.40.0...0.41.0) - 2026-12-02

### Added

- [**breaking**] add Sysmon 4/16/255, AMSI and ETW raw event kinds and bodies ([#412](https://github.com/aicers/review-protocol/pull/412))

## [0.40.0](https://github.com/aicers/review-protocol/compare/0.39.0...0.40.0) - 2026-12-01

### Added

- [**breaking**] remove the quinn-based legacy client and server APIs ([#409](https://github.com/aicers/review-protocol/pull/409))

## [0.39.0](https://github.com/aicers/review-protocol/compare/0.38.0...0.39.0) - 2026-12-01

### Added

- *(session)* [**breaking**] add shared graceful drain and active-exchange tracking for both roles ([#400](https://github.com/aicers/review-protocol/pull/400))

### Other

- *(session)* describe agent accept errors after local close ([#407](https://github.com/aicers/review-protocol/pull/407))
- update shared instruction blocks to 0.6.6 ([#406](https://github.com/aicers/review-protocol/pull/406))

## [0.38.0](https://github.com/aicers/review-protocol/compare/0.37.0...0.38.0) - 2026-11-29

### Added

- [**breaking**] add ARP records and ARP/DHCP security detection contracts ([#403](https://github.com/aicers/review-protocol/pull/403))

## [0.37.0](https://github.com/aicers/review-protocol/compare/0.36.0...0.37.0) - 2026-11-28

### Added

- *(session)* [**breaking**] default agent transport to legacy keepalive and add PEM, receipt and runner-phase helpers ([#398](https://github.com/aicers/review-protocol/pull/398))
- *(session)* [**breaking**] hide oinq from the session API, classify transport errors and add close_reason ([#397](https://github.com/aicers/review-protocol/pull/397))
- *(session)* complete the agent-side protocol session API ([#381](https://github.com/aicers/review-protocol/pull/381))

### Other

- *(dependabot)* exclude git-tag dependencies from the cooldown ([#392](https://github.com/aicers/review-protocol/pull/392))

## [0.36.0](https://github.com/aicers/review-protocol/compare/0.35.0...0.36.0) - 2026-11-27

### Added

- [**breaking**] add the endpoint source lookup, the record-filter reports and the host raw event kind predicate ([#386](https://github.com/aicers/review-protocol/pull/386))

## [0.35.0](https://github.com/aicers/review-protocol/compare/0.34.0...0.35.0) - 2026-11-26

### Added

- [**breaking**] add the ET and Sigma signature detection models, their rule requests and six Http request header fields ([#382](https://github.com/aicers/review-protocol/pull/382))

## [0.34.0](https://github.com/aicers/review-protocol/compare/0.33.0...0.34.0) - 2026-11-25

### Added

- *(server)* [**breaking**] complete session API parity for application consumers ([#376](https://github.com/aicers/review-protocol/pull/376))

## [0.33.0](https://github.com/aicers/review-protocol/compare/0.32.0...0.33.0) - 2026-11-25

### Added

- [**breaking**] add the endpoint host header, eight endpoint raw event kinds and the endpoint primary subject ([#375](https://github.com/aicers/review-protocol/pull/375))

### Other

- *(server)* add a standalone server example and integrated session guide ([#371](https://github.com/aicers/review-protocol/pull/371))

## [0.32.0](https://github.com/aicers/review-protocol/compare/0.31.0...0.32.0) - 2026-11-24

### Added

- [**breaking**] rename the allowlist and blocklist to the exclusion list and watchlist and add the exclusion-count report ([#370](https://github.com/aicers/review-protocol/pull/370))

### Other

- *(deps)* [**breaking**] update structured to 0.18.0 ([#361](https://github.com/aicers/review-protocol/pull/361))

## [0.31.0](https://github.com/aicers/review-protocol/compare/0.30.0...0.31.0) - 2026-11-24

### Added

- *(server)* [**breaking**] add DAI observation and extractor requests and retire the host report requests ([#365](https://github.com/aicers/review-protocol/pull/365))
- *(server)* add listener, pending-handshake and admission lifecycle APIs ([#349](https://github.com/aicers/review-protocol/pull/349))

## [0.30.0](https://github.com/aicers/review-protocol/compare/0.29.0...0.30.0) - 2026-11-23

### Added

- *(types)* [**breaking**] add the WindowOutlier detection model ([#359](https://github.com/aicers/review-protocol/pull/359))
- *(types)* [**breaking**] replace sampling policies with time-series generation policies ([#357](https://github.com/aicers/review-protocol/pull/357))

## [0.29.0](https://github.com/aicers/review-protocol/compare/0.28.0...0.29.0) - 2026-11-23

### Added

- *(types)* [**breaking**] add LabelDbMatch and FarOutlier detection models and require every training definition value ([#352](https://github.com/aicers/review-protocol/pull/352))

## [0.28.0](https://github.com/aicers/review-protocol/compare/0.27.1...0.28.0) - 2026-11-22

### Added

- *(types)* [**breaking**] replace detection events with DetectionEvent and raise protocol to 0.50.0 ([#347](https://github.com/aicers/review-protocol/pull/347))

## [0.27.1](https://github.com/aicers/review-protocol/compare/0.27.0...0.27.1) - 2026-11-22

### Added

- *(types)* add raw event kind and body schema types ([#346](https://github.com/aicers/review-protocol/pull/346))
- *(server)* add owned server request and event runners ([#334](https://github.com/aicers/review-protocol/pull/334))

### Other

- update shared instruction blocks to 0.6.4 ([#345](https://github.com/aicers/review-protocol/pull/345))
- update shared instruction blocks to 0.6.3 ([#341](https://github.com/aicers/review-protocol/pull/341))
- automate releases with release-plz ([#337](https://github.com/aicers/review-protocol/pull/337))

## [0.27.0] - 2026-11-18

### Added

- Added opt-in transport-backed sessions with role-specific domain handles,
  unique incoming owners, peer certificate access, typed errors and outcome
  certainty, explicit per-family frame budgets, and cancellation-safe framing
  with explicit exchange aborts. Legacy Quinn APIs and protocol bytes remain
  compatible.

### Changed

- **Breaking change:** Bumped `jiff` to 1.0. The `jiff` types in this crate's
  public API (such as `EventMessage::time`, `TimeCount::time` and
  `BootstrapMaterial::expires_at`) are now jiff 1 types, so a consumer that
  names them must use jiff 1 as well. `types::ColumnStatistics`, re-exported
  from `structured` 0.17, still carries jiff 0.2's `civil::DateTime` in
  `Element::DateTime`. The wire format is unchanged.

## [0.26.0] - 2026-11-14

### Changed

- **Breaking change:** Bumped `structured` dependency to 0.17.0, which uses
  Apache Arrow 57.3.2 instead of Arrow 56. The re-exported
  `types::ColumnStatistics` now comes from `structured` 0.17, so a consumer
  that names it or passes it to `structured` must use `structured` 0.17 as
  well. Arrow 57.3.2 fixes the out-of-bounds read on RunEndEncoded arrays in
  `arrow-data` 56.2.1 (RUSTSEC-2026-0442).

## [0.25.0] - 2026-11-12

### Added

- `NodePackageError::AppliedButUnhealthy` is returned once an apply's journal
  committed and the new build did not end healthy, because its start failed,
  the apply did not complete, or the build failed its health gate. It is
  terminal for the attempt, since re-sending the same request repeats the same
  apply, so a manager can conclude the exchange instead of re-sending it. Its
  `disposition`, a new `UnhealthyDisposition`, says what the agent left in
  place: the prior build restored (`RolledBack`), the new build kept under
  `FailurePolicy::Hold` (`Held`), a first install unwound (`Unwound`), or a
  reversal that failed or was blocked and that the agent's next operation on
  the target settles first (`NotReversed`). Its `cause` is agent-asserted
  display text, carried verbatim, which a consumer logs or shows and never
  branches on.

### Changed

- `NodePackageError` has a new variant, `AppliedButUnhealthy`, so an
  exhaustive match must handle it. The encodings of the existing variants are
  unchanged. A manager built against 0.24.0 cannot decode a `Failed` frame
  that carries it and treats the exchange as one without a terminal frame; an
  agent built against 0.24.0 never sends it. `PROTOCOL_VERSION` and
  `MIN_PROTOCOL_VERSION_REQ` are unchanged and no capability tag guards the
  change.

## [0.24.0] - 2026-10-30

### Added

- `NodePackageRequest::Install::privilege_profile` selects, by name, one of
  the privilege profiles a package's unit declares, so the agent renders the
  unit with it. It is allowed on a first install and on an update; `None`
  means no profile for a package that declares none and, on an update, keeps
  the profile the instance last applied. An `Install` of the installed build
  with a different profile is a full apply rather than `AlreadyApplied`.
- `PackageState::privilege_profile` reports the name of the profile the
  instance's unit was rendered with at its last committed apply, or `None`
  for an instance whose package declares no profiles, a target that is not a
  module, or an instance that is not installed. The crate carries both
  fields' names verbatim and never parses, defaults or validates them.
- `NodePackageError::UndeclaredPrivilegeProfile` is returned when the profile
  in effect is not one the package's unit declares, and lists the declared
  ones; `NodePackageError::UnexpectedPrivilegeProfile` when a request carries
  a profile for a package whose unit declares none, a package with no unit,
  or a target that is not a module; and
  `NodePackageError::MissingPrivilegeProfile` when the unit declares profiles
  and the apply has none in effect. Each is returned after the package is
  opened and verified and before anything on the host changes, and is not
  retryable with the same request.

### Changed

- `NodePackageRequest::Install` and `PackageState` have a new field,
  `privilege_profile`. This is a breaking change: code that builds either
  with a struct literal must initialize it (`None` keeps today's behaviour),
  and a pattern that names their fields without `..` must name it too.
  `NodePackageError` has three more variants, so an exhaustive match must
  handle them. The encodings of `Install` and `PackageState` change, so a
  manager and an agent exchanging `node.package` requests must both be built
  against this release: an agent built against 0.23.0 silently ignores
  `privilege_profile`, so a manager must not send one to it; an agent built
  against this release answers an `Install` from a manager built against
  0.23.0 as undecodable; and a manager built against 0.23.0 misreads, or
  fails to decode, a `ListInstalled` answer of more than one entry from an
  agent built against this release. `PROTOCOL_VERSION` and
  `MIN_PROTOCOL_VERSION_REQ` are unchanged and no capability tag guards the
  change.

## [0.23.0] - 2026-10-22

### Added

- Requests between the Central Manager and an Unsupervised Engine. The Central
  Manager can ask an engine to train a model
  (`server::Connection::send_train_model` with a `TrainModelRequest`, whose
  `definition` is a TOML document carried as an unparsed string and whose
  schema its rustdoc states), clone a model (`send_clone_model` with a
  `CloneModelRequest`), cancel a run (`send_cancel_run`) and run a detector
  once (`send_run_detector_once`); an engine answers them through the new
  `request::Handler` methods `train_model`, `clone_model`, `cancel_run` and
  `run_detector_once`. An engine can upload a run's model
  (`client::Connection::upload_run_model`), report a run's state
  (`report_run`, with a `ReportedRunState`), report its active runs
  (`report_active_runs`) and report a detector's status
  (`report_detector_status`, with a `DetectorStatusReport` carrying
  `DetectorState`, `RoundOutcome`, `SourceStatus` and `SourceState`); the
  Central Manager answers them through the new `server::Handler` methods
  `upload_run_model`, `report_run`, `report_active_runs` and
  `report_detector_status`, each given the caller's peer name. Every new
  `Handler` method defaults to answering "not supported". The `ServiceId`s
  `ENGINE_TRAIN_MODEL`, `ENGINE_CLONE_MODEL`, `ENGINE_CANCEL_RUN`,
  `ENGINE_RUN_DETECTOR_ONCE`, `SERVER_RUN_UPLOAD_MODEL`, `SERVER_RUN_REPORT`,
  `SERVER_RUN_REPORT_ACTIVE` and `SERVER_DETECTOR_REPORT_STATUS` identify
  them. `PROTOCOL_VERSION` and `MIN_PROTOCOL_VERSION_REQ` are unchanged; an
  agent or manager built on an older release answers these requests with
  "unknown request code".

### Changed

- `NodeTimeSyncResponse::Status` now also reports whether the host is
  synchronized to its source (`synchronized`), the source in use (`server`)
  and the host's offset from it at the last measurement (`offset_micros`).
  This is a breaking change: code that builds a `Status` with a struct literal
  must initialize the three new fields, and a pattern that names its fields
  without `..` must name them too. The variant's encoding changes, so a manager
  and an agent exchanging `Status` must both be built against this release.
  `PROTOCOL_VERSION` and `MIN_PROTOCOL_VERSION_REQ` are unchanged and no
  capability tag guards the change. `NodeTimeSyncRequest` and the other
  response variants are unchanged.
- The crypto backend of the QUIC transport, certificate generation and
  `oinq` is aws-lc-rs instead of ring.
- The client endpoint now always uses the aws-lc-rs rustls provider,
  whatever providers the application compiles in or installs as the
  process-level default. It previously used the process-level default and
  panicked ("Could not automatically determine the process-level
  CryptoProvider") when none was installed and more than one provider was
  compiled in.

### Fixed

- `server::handshake` protocol-version rejection errors and agent rejection
  responses now report the full accepted range, combining `version_req` with
  `<=highest_protocol_version`. Unparsable agent protocol versions are explicitly
  rejected with the same error and response.

## [0.22.0] - 2026-10-12

### Added

- Added `HandshakeError::InvalidVersionArgument(String)` for invalid manager
  version arguments.

### Changed

- An agent that recognizes a request code but cannot decode the request's
  arguments, through either `request::handle` or `request::handle_node`, now
  answers with an error frame naming the request code before closing the
  stream, instead of closing it silently. The manager therefore reports that
  error, which suggests the two sides may be built against different
  review-protocol releases, rather than an unexpected end of file. The frame
  carries no part of the request or the decode error. The request's handler is
  still not called, and the dispatcher still returns `HandlerError::RecvError`.

### Fixed

- `server::handshake` now validates `version_req` and `highest_protocol_version`
  before accepting an agent handshake stream and returns
  `HandshakeError::InvalidVersionArgument` identifying the invalid argument and
  its value. Previously, parsing invalid arguments caused a panic, and validation
  could remain blocked waiting for the agent to send a handshake message.

## [0.21.0] - 2026-10-05

### Added

- Added `NodePackageRequest::Install::config_template`, the id of a deploy-core
  configuration template the agent renders as the instance's configuration on a
  first install. It is carried verbatim and never validated by this crate.
- Added `InstallPreflight::ConfigTemplateOnUpdate` and
  `InstallPreflight::UnknownConfigTemplate { id }`, terminal refusals reached
  before any package bytes move. Each has a matching
  `server::node::TerminalPreflight` variant that
  `server::Connection::node_package_install` returns as its own
  `InstallOutcome::Preflight`.

### Changed

- `NodePackageRequest::Install` has a new field, so code that builds one with a
  struct literal must initialize `config_template` (`None` keeps today's
  behaviour). `InstallPreflight` and `server::node::TerminalPreflight` have two
  more variants, so an exhaustive match on either must handle them.
  `PROTOCOL_VERSION` and `MIN_PROTOCOL_VERSION_REQ` are unchanged and no
  capability tag guards the field, so a manager must not send `config_template`
  to an agent built against 0.20.0, which silently ignores it.

## [0.20.0] - 2026-10-01

### Added

- Added the `PROTOCOL_VERSION` and `MIN_PROTOCOL_VERSION_REQ` constants,
  ungated by feature. `PROTOCOL_VERSION` is the wire protocol version this
  crate's surface implements, which an agent advertises and a manager passes
  as `highest_protocol_version`; `MIN_PROTOCOL_VERSION_REQ` is the requirement
  a manager that intends to route the `node.package` and `node.enroll` request
  families passes as `version_req`, so an agent too old to serve them is
  refused at the handshake rather than one request at a time. Both are `&str`
  literals in the protocol version namespace, which is not the crate version
  and is not derived from it. They are values a caller may pass;
  `server::handshake` keeps taking both from its caller and reads neither
  constant itself.
- Added the `common.delete_customer_data` (`DeleteCustomerData`) request,
  including the `CustomerDataDeletionRequest` type,
  `server::Connection::send_delete_customer_data_cmd` and
  `request::Handler::delete_customer_data`, so services can delete
  customer-owned filesystem data. Its payload contains an opaque ID and
  target service FQDN. The service implementation remains responsible for
  the actual deletion.
- Added customer-data deletion result reporting, including the
  `CustomerDataDeletionReport`, `CustomerDataDeletionReporter`, and
  `CustomerDataDeletionOutcome` types, the
  `server.customer_data_deletion.report` service identifier (request code 40),
  the typed `Connection::report_customer_data_deletion` client API, and the
  `Handler::report_customer_data_deletion` server hook.
- Added the `node.package` wire vocabulary: the `NodePackageRequest`,
  `NodePackageResponse`, `NodePackageError`, `InstallPreflight`,
  `InstalledPackage`, `PackageState`, `PackageIdentity`, `BoundAddr`,
  `BootstrapMaterial`, `Lifecycle`, `FailurePolicy`, `HostPort` and
  `Transport` types in `types::node`, together with the `node.package`,
  `node.package.install`, `node.package.remove`, `node.package.list`,
  `node.package.status` and `node.package.list_host_ports` service
  identifiers and `NodePackageRequest::service_id()`. `Lifecycle` travels as
  its `u8` discriminant and decodes an unrecognized value to
  `Lifecycle::Unknown`, so a newer agent can report a state an older reader
  has never heard of. `NodePackageRequest::Install` carries `bind_addrs`, an
  `Option<BTreeMap<String, SocketAddr>>` holding the listening addresses the
  instance must bind, keyed by the configuration key that holds each one, so
  a component that gains a listener needs no wire change; it is `None` for a
  component that binds nothing. The agent writes the values into the
  rendered configuration verbatim and never substitutes another, and honours
  the map on a first install only. `PackageState::bound_addrs` and
  `BoundAddr::addr` are observed, never intent: they are read from the
  host's live sockets and never derived from the rendered configuration, so
  an instance that failed to bind reads as not bound. Failures are carried by
  `NodePackageResponse::Failed` as structured data rather than through the
  string error channel, so a caller classifies them by pattern-matching; it
  carries apply failures and also refusals from non-apply requests, such as
  `ObservationUnavailable` from `ListHostPorts`.
  `NodePackageError::UnmanagedInstancePresent` reports an instance that is
  present on the host but that the agent holds no installed-build record for.
  `BootstrapMaterial` carries `bootstrap_artifact`, bootroot's own
  `bootstrap.json` for the enrollment, relayed verbatim and never parsed or
  validated, so the enrolling agent can invoke bootroot with exactly what
  bootroot produced. `BootstrapMaterial` redacts both that artifact and its
  wrapped one-time credential from its `Debug` output, so logging a request
  that relays it cannot leak either.
- Added the `node.package` request family (request code 109) to both agent
  dispatch entry points and to the manager API. On the agent side,
  `request::Handler` and `request::NodeHandler` gain `node_package` for the
  unary `Remove`, `ListInstalled`, `Status` and `ListHostPorts` operations,
  plus `node_package_install_preflight` and `node_package_install` for
  `Install`; each defaults to `Err("not supported")`, so an agent that
  implements none of them answers every `node.package` request that way. On
  the manager side, `server::Connection::node_package` and
  `server::Connection::node_package_install` — mirrored onto the
  `server::node::Node` handle as `package` and `package_install`, each with
  the family's `_authorized` and `_with_context` variants — call them. Each
  entry point rejects the other's variants before opening a stream, so an
  `Install` is never sent without its payload. `ListHostPorts`, answered with
  `NodePackageResponse::HostPorts`, lets a manager learn which
  `(transport, port)` pairs a host already has taken and choose bind
  addresses that do not collide. Occupancy is host-wide, so the request
  carries no target and no instance, and the answer is a deduplicated set —
  one `HostPort` per taken port, not per socket, with the same port under TCP
  and UDP counting as two entries. `HostPort` deliberately carries neither an
  address nor a socket count. When the occupancy read fails, the request is
  refused with `NodePackageError::ObservationUnavailable`, so no occupancy is
  reported rather than a short list indistinguishable from a host with fewer
  listeners.
- Added the package-install streaming exchange. `Install` is not unary: the
  agent answers the framed request with one `InstallPreflight` verdict, and
  only on `Proceed` does the manager stream the `.pkg` bytes as
  length-prefixed chunks on that same bi-stream, followed by exactly one
  terminal response. The new `request::PackageReader` hands the agent's
  handler a reader bounded to the request's `size`, so it cannot over-read
  into the next request frame and the dispatch loop stays aligned. The new
  `server::node::InstallOutcome` and `server::node::TerminalPreflight` keep
  the two terminal shapes apart: `TerminalPreflight` has no `Proceed` arm,
  so a continuation cannot be mistaken for a refusal.
  `InstallPreflight::BindAddrsOnUpdate`, `NamespaceUnconfigured` and
  `EnrollmentUnsupported` are terminal refusals, each reached before any
  package bytes move and each with a matching `TerminalPreflight` variant, so
  `server::Connection::node_package_install` hands each of them back as its
  own `InstallOutcome::Preflight` rather than behind a catch-all.
- Enabled `tokio`'s `io-util` feature under this crate's `server` feature.
  `server::Connection::node_package_install` takes its byte source as
  `tokio::io::AsyncRead`, whose `AsyncReadExt` combinators live behind
  `io-util`. No new crate enters the dependency tree, and the `client`
  feature enables neither this crate's `tokio` feature nor `io-util`.
- Added the reserved `"trust"` package target and the three outcomes a trust
  apply reports. `NodePackageRequest::Install` with `target = "trust"` delivers
  a release-signing trust-set generation — the public keys by key id, the
  revoked-key list and the withdrawn-build list — rather than an installable
  component, streaming over the existing install path with no
  `bootstrap_material`; the agent activates it only if its signed epoch is
  strictly greater than the active generation's. The apply answers with
  `NodePackageResponse::TrustActive { active_epoch }`,
  `NodePackageError::StaleTrustSet { active_epoch }` or
  `NodePackageError::UnsupportedManifestFormat { active_epoch, supported }`,
  the last being terminal for that host. All three carry the agent's active
  epoch, read through the new `NodePackageResponse::active_trust_epoch()` and
  `NodePackageError::active_trust_epoch()`, so a rollout is confirmed
  in-connection rather than at the next handshake. The epoch is agent-asserted
  and bounds a host's status downward only.
- Added the `node.enroll` request family (request code 110), a unary
  Manager-to-Agent command directed at the registrar agent. The
  `NodeEnrollRequest`, `NodeEnrollResponse`, `NodeEnrollError`, `ServiceSpec`,
  `ReloadHook`, `CertGroup`, `DeliveryMode` and `RegistrarUnavailableReason`
  types in `types::node` carry it, `Register` returning the
  `BootstrapMaterial` described above as `NodeEnrollResponse::Material` and
  `Deregister` returning `NodeEnrollResponse::Done`.
  The request carries the identity's parts — a plain `service_name`, a `host`
  and an `instance` — never a composed name, and `ReloadHook` and `CertGroup`
  are opaque newtypes over `String` that this crate never parses or validates.
  The `node.enroll`, `node.enroll.register` and `node.enroll.deregister`
  service identifiers and `NodeEnrollRequest::service_id()` name the
  operations. On the agent side, `request::Handler` and `request::NodeHandler`
  gain `node_enroll`, defaulting to `Err("not supported")`; on the manager
  side, `server::Connection::node_enroll` — mirrored onto the
  `server::node::Node` handle as `enroll`, each with the family's
  `_authorized` and `_with_context` variants — calls it.
- Added seven typed registrar failures, carried by
  `NodeEnrollResponse::Failed` as structured data rather than through the
  string error channel: `ServiceSpecConflict`, `ServiceNameCollision`,
  `ServiceInstanceMismatch`, `ServiceHostMismatch`, `RegistrarUnavailable`
  with a closed six-value `RegistrarUnavailableReason`, `RegistrarBusy` with
  the delay to honour, and `ServiceLabelInvalid`. Both classification
  properties are read through `retry_after()` and `leaves_teardown_owed()`,
  available on `NodeEnrollError` and mirrored on `NodeEnrollResponse`:
  `RegistrarBusy` is the only retryable failure and returns its own delay from
  the same call, and `RegistrarUnavailable { reason: PostMintUnrecordable }`
  is the only outcome that leaves a compensating `Deregister` owed. An
  unrecognized `RegistrarUnavailableReason` fails the decode rather than
  falling back to a catch-all value.
- Added five conditionally decoded tail fields to `AgentInfo`, appended in this
  order: `capabilities`, `active_trust_epoch`, `manifest_formats`,
  `provisioning_fingerprint` and `audit_health`. An agent uses them to advertise
  the optional request families and roles it carries, plus readings a manager
  cannot obtain any other way. The order is contractual and the fields decode
  conditionally: a decoder reads the base struct and then each tail field from
  whatever bytes are left over, each field consuming exactly its own bytes, so
  it may stop at any field boundary. A peer that sends no tail is decoded with
  an empty capability set and an unknown reading for the rest, and a peer that
  sends the full tail is decoded by an older base-only peer that ignores the
  trailing bytes. A tail that is present but does not decode fails the
  handshake rather than being read as an absent tail, so a missing-but-expected
  claim cannot pass unnoticed. Future fields follow the same discipline.
- Added the `ManifestFormatRange`, `ProvisioningFingerprint` and `AuditHealth`
  types in `types`, carried by the new `AgentInfo` fields.
- Added `types::capability`, naming the capability tags this crate knows about:
  `registrar`, `colocated:review`, `colocated:aice-web-next`, `node.package`,
  `node.enroll` and `rollback-supervisor`. These are known values, not a closed
  set — a decoder validates the tags it knows and preserves the rest untouched.
  This is unrelated to `auth::ProtocolMetadata::capabilities`, which stays a
  separate field on a separate type.
- Added `ConnectionBuilder::capabilities`,
  `ConnectionBuilder::active_trust_epoch`,
  `ConnectionBuilder::manifest_formats`,
  `ConnectionBuilder::provisioning_fingerprint` and
  `ConnectionBuilder::audit_health` to report the new fields. They default to
  advertising nothing, so a caller that sets none of them is unaffected.

### Changed

- Renamed the `AgentInfo` fields `app_name` / `version` to `agent_name` /
  `agent_version`.
- `AgentInfo` now has five more public fields, so code that builds one with a
  struct literal must initialize them.
- `AgentInfo`'s derived `Deserialize` now expects all five tail fields, so
  decoding one directly, such as through `oinq::frame::recv::<AgentInfo>`,
  fails on the shorter frame an agent built against an earlier version sends.
  `server::handshake` applies the conditional decode and accepts that frame,
  so a manager should read `AgentInfo` through it.
- `AgentInfo` and `Status` now implement `PartialEq` and `Eq`.

### Removed

- `client::send_err`, `client::send_ok`, and `client::send_request` are no
  longer part of the public API. Downstream crates should use the typed
  client APIs (for example `client::Connection` methods) instead of calling
  these low-level message helpers directly.
- `unary_request` is no longer part of the public API; it remains available
  internally for crate use. Downstream crates should use the typed client and
  server APIs (for example `client::Connection` methods or
  `server::Connection` helpers) instead of calling `unary_request` directly.

## [0.19.0] - 2026-05-19

### Added

- `NodePowerOutcome` enum to distinguish between no-response sends
  (`Sent`) and request/response operations (`Response`).  Immediate
  power operations (`Reboot`, `Shutdown`) return `Sent`; graceful
  operations (`GracefulReboot`, `GracefulShutdown`) return
  `Response(NodePowerResponse)`.
- `Node::reboot()` and `Node::shutdown()` convenience methods that
  send the request and return immediately without waiting for a
  response.  The agent may close the connection while processing
  the command.
- `Node::reboot_authorized()`, `Node::shutdown_authorized()`,
  `Node::reboot_with_context()`, and
  `Node::shutdown_with_context()` authorization variants for the
  new immediate power methods.
- `Connection::accept_uni` on the server-side `Connection` wrapper,
  mirroring `open_bi`, so callers no longer need `as_quinn` to reach
  the underlying `quinn::Connection::accept_uni`.

### Changed

- Client-side `NodePower` dispatch (`handle` and `handle_node`) no
  longer sends a response for immediate operations (`Reboot`,
  `Shutdown`). Graceful operations (`GracefulReboot`,
  `GracefulShutdown`) continue to use the request/response path.
  This matches the server-side fire-and-forget semantics introduced
  in PR #195.
- `Node::power()` now returns `anyhow::Result<NodePowerOutcome>`
  instead of `anyhow::Result<NodePowerResponse>`.  Immediate
  operations (`Reboot`, `Shutdown`) write the request frame,
  finish the send stream, and return `Sent` without waiting for a
  response.  Graceful operations continue to use the normal
  request/response path.
- `Connection::node_power()`, `Connection::node_power_authorized()`,
  and `Connection::node_power_with_context()` now return
  `NodePowerOutcome` with the same semantics.
- `EventStreamHandler` trait methods (`handle_event`, `on_error`,
  `on_stream_end`) now return `std::io::Result<()>` instead of
  `Result<(), String>`. Implementors must update their return types
  and convert errors via `std::io::Error::other`.
- `EventStreamHandler::on_error`'s default implementation is now a
  no-op. The previous default wrote to stderr via `eprintln!`, which
  bypassed the application's logging setup. Override the method to
  route stream-level errors into your own logger / metrics.
- Bumped `rcgen` (optional and dev-dependency) from 0.13 to 0.14.
  Users of the `rcgen` / `test-support` feature must update calls to
  the rcgen 0.14 API (e.g. `signing_key` instead of `key_pair`,
  `Issuer::from_params` for chained signing).

### Removed

- Removed redundant legacy flat API methods from `Connection`:
  `get_process_list`, `get_resource_usage`, `send_reboot_cmd`, and
  `send_shutdown_cmd`. Callers should use the `Node` handle (`conn.node()`)
  instead. See the `Node` module docs for migration examples.
- `Connection::accept_event_streams`. The bundled spawn loop hard-coded
  `eprintln!` for per-stream errors and flattened connection-close
  variants into a single `Ok(())`, hiding diagnostics from the caller.
  Drive `Connection::accept_uni` and dispatch each stream to
  `Connection::handle_event_stream` inside a `tokio::spawn` instead;
  bound concurrency with a `tokio::sync::Semaphore` if needed. The
  caller now owns the spawn lifetime, concurrency policy, and error
  handling. See the updated `README.md` and the module-level docs in
  `src/server.rs`.

## [0.18.1] - 2026-03-30

### Changed

- Derive `Hash` for `ThreatLevel`, enabling its use as a
  `HashMap`/`HashSet` key.

## [0.18.0] - 2026-03-30

### Added

- Documentation, examples, and tests for
  `AuthorizationContext` and the migration path from
  `Authorizer` to `AuthorizerV2`. Includes expanded rustdoc
  covering what belongs (and does not belong) in the context,
  security guidance, copy-pastable doctests for constructing
  contexts, implementing `AuthorizerV2`, and wrapping legacy
  authorizers with `AuthorizerV2Adapter`. Crate-level docs
  now describe the richer-context authorization model and
  confirm that existing `PeerContext` flows are unchanged.
- `AuthorizerV2` trait in `auth` module that receives an
  `AuthorizationContext` (instead of a bare `PeerContext`)
  at authorization decision points. Existing `Authorizer`
  implementations are unchanged and can be wrapped with
  the new `AuthorizerV2Adapter` to satisfy `AuthorizerV2`.
- `AuthorizerV2Adapter<T>` adapter that wraps any existing
  `Authorizer` as an `AuthorizerV2` by deriving a
  `PeerContext` from the `AuthorizationContext`.
- `AuthorizationContext::to_peer_context()` method for
  round-tripping back to `PeerContext`.
- `server::handle_authorized_with_context` function that
  accepts `AuthorizationContext` and `AuthorizerV2` for
  richer server-side authorization.
- Nine `_with_context` methods on `server::Connection`
  (`node_service_with_context`,
  `node_network_interface_with_context`,
  `node_hostname_with_context`,
  `node_time_sync_with_context`,
  `node_logging_with_context`,
  `node_remote_access_with_context`,
  `node_power_with_context`,
  `node_observation_with_context`,
  `node_version_with_context`) and corresponding methods
  on `server::node::Node`, accepting `AuthorizationContext`
  and `AuthorizerV2`.
- `AuthorizationContext` type in `auth` module that carries
  richer authenticated peer metadata (`PeerIdentity`,
  optional `AgentKind`, roles, `ProtocolMetadata`, and an
  authenticated attributes map) without changing the wire
  format. Includes `From<&PeerContext>` conversion,
  `from_peer_context` and `from_authenticated_inputs`
  constructors. `ServiceId` remains separate.
- `PeerIdentity` type that extracts certificate-backed
  identity fields from `PeerContext` for use in
  `AuthorizationContext`.
- `AgentKind` enum (`Agent`, `Proxy`, `Other(String)`) for
  classifying authenticated peers.
- `ProtocolMetadata` struct with optional `version` and
  `capabilities` fields for protocol-level policy decisions.
- `request::handle_node()` dispatch entry point that accepts
  `NodeHandler` directly, allowing a node-focused agent to serve
  node-family requests without implementing the full `Handler`
  trait. This is additive and does not replace `request::handle()`.
- `protocol_error` module with `ProtocolErrorKind`, a semantic
  taxonomy of protocol-level error categories (`NotSupported`,
  `Forbidden`, `InvalidArgs`, `VersionMismatch`, `Other`).
  This is an internal classification type — it does not affect
  wire encodings. Includes `From<AuthorizationError>` and
  `From<HandshakeError>` conversions.
- `ProtocolErrorKind::of_io_error` method that extracts the
  semantic classification from an `io::Error` returned by
  `handle_authorized`. Errors produced by the dispatch loop
  (authorization denials, unknown request codes) carry an
  embedded classification; other `io::Error` values are
  classified by their `ErrorKind`.
- `AuthorizationError::kind()` method that returns
  `ProtocolErrorKind::Forbidden`. Used by the dispatch loop
  to classify authorization denials.
- `ProtocolErrorKind` adopted in representative request
  handlers in both `server::handler` and `request` modules.
  Argument parse failures in selected paths are now
  classified as `InvalidArgs` internally. Wire behavior is
  unchanged.
- `HandlerError::kind()` method on the agent-side handler
  error type, returning the `ProtocolErrorKind` classification
  extracted from the underlying `io::Error`.
- `request::NodeHandler` preparatory trait that groups the nine
  node feature-family methods under their own handler surface. A
  blanket `impl<T: Handler> NodeHandler for T` preserves full
  compatibility so existing `Handler` implementations continue to
  work unchanged. The dispatch path still requires `Handler`; a
  future release may accept `NodeHandler` directly.
- `server::node` module with a `Node` handle that groups all
  node-family API calls under a single, discoverable namespace.
  Obtain a handle via `Connection::node()` and call methods
  such as `node.power(req)` or `node.power_authorized(req,
  peer, authorizer)`. Existing `Connection::node_*` methods
  and legacy flat wrappers remain available and unchanged.
- `auth` module with authorization hooks for request dispatch.
  Provides `PeerContext` (certificate-backed peer identity),
  `Authorizer` trait (allow/deny hook keyed by `ServiceId`),
  `NoopAuthorizer` (default allow-all), and
  `AuthorizationError`. Policy decisions remain outside the
  crate; only the dispatch plumbing is included.
- `server::handle_authorized` function that checks each incoming
  request against an `Authorizer` before dispatching. Denied
  requests receive a stable `"authorization denied"` error
  response and the handler returns
  `io::ErrorKind::PermissionDenied`.
- Authorized variants of each `server::Connection` node method
  (`node_service_authorized`, `node_network_interface_authorized`,
  `node_hostname_authorized`, `node_time_sync_authorized`,
  `node_logging_authorized`, `node_remote_access_authorized`,
  `node_power_authorized`, `node_observation_authorized`,
  `node_version_authorized`) that check the `Authorizer` before
  sending REview-to-agent node requests. Each authorized method
  resolves the **method-level** `ServiceId` from the typed request
  (e.g. `node.power.reboot`, not just `node.power`), enabling
  fine-grained per-operation authorization within a family.
- `service_id()` method on each node request enum
  (`NodePowerRequest`, `NodeObservationRequest`, etc.) that returns
  the method-level `ServiceId` for the specific variant.
- `service_id` module with stable logical service identifiers
  (`ServiceId`) independent of wire `RequestCode` values. Covers
  all nine node feature families (with both family-level and
  method-level identifiers), legacy common operations, and
  server-side request operations. Includes
  `from_client_request_code` and `from_server_request_code`
  mappings and an `all()` helper for capability reporting.

### Changed

- Changed `TimeSeriesUpdate::cluster_id` field type from
  `String` to `u32`.
- Changed `UpdateClusterRequest::cluster_id` field type from
  `i32` to `u32`.
- Flat host-control APIs (`send_reboot_cmd`, `send_shutdown_cmd`,
  `get_process_list`, `get_resource_usage`) now route through the
  corresponding `node_power` / `node_observation` methods
  internally. Public signatures and behavior are unchanged.
- Default `node_power` implementation delegates `Reboot` and
  `Shutdown` to the flat `reboot` / `shutdown` handler methods,
  and default `node_observation` delegates `ProcessList` and
  `ResourceUsage` to `process_list` / `resource_usage`. Agents
  that implement only the flat methods continue to work.
- Flat request codes (`Reboot`, `Shutdown`, `ProcessList`,
  `ResourceUsage`) are now dispatched through the grouped
  `node_power` / `node_observation` handler methods.

### Fixed

- `ConnectionBuilder` now preserves full client certificate chains
  (leaf + intermediates) instead of using only the first certificate.
- `ConnectionBuilder::root_certs` now loads all certificates from
  each PEM blob instead of only the first one.

## [0.17.0] - 2026-03-25

### Added

- Typed `server::Connection` methods for each `node` feature
  family (`node_service`, `node_network_interface`,
  `node_hostname`, `node_time_sync`, `node_logging`,
  `node_remote_access`, `node_power`, `node_observation`,
  `node_version`). Each accepts the corresponding
  `Node*Request` and returns `Node*Response`, keeping internal
  request-code mappings hidden from callers.
- `Connection::get_sampling_policy_list` to retrieve the sampling
  policy list from the server.
- `Handler::get_sampling_policy_list` to handle sampling policy list
  requests from clients.
- Shared `node` request and response types for nine feature families:
  service control, network interface management, hostname management,
  time synchronization, logging configuration, remote access
  configuration, power control, host observation, and version
  management. Includes auxiliary types `NodeNetworkInterfaceConfig`,
  `NodeNetworkInterface`, `NodeLoggingProtocol`, `NodeLoggingEndpoint`,
  and `NodeRemoteAccessConfig`.
- Internal wire mappings (`RequestCode` variants) for each `node`
  feature family, enabling the transport layer to route typed
  `node` request and response payloads.
- Grouped `node` handler methods on `request::Handler` — one per
  feature family (`node_service`, `node_network_interface`,
  `node_hostname`, `node_time_sync`, `node_logging`,
  `node_remote_access`, `node_power`, `node_observation`,
  `node_version`). Each accepts the corresponding typed
  `Node*Request` and returns `Result<Node*Response, String>`.
  Default implementations return "not supported" for backward
  compatibility.
- Request dispatch now routes each `node` request code through
  the corresponding grouped handler method instead of returning
  a hardcoded error.
- Default `Handler::node_power` now delegates `Reboot` and
  `Shutdown` to the flat `reboot`/`shutdown` methods, and
  default `Handler::node_observation` delegates `ProcessList`
  and `ResourceUsage` to the flat `process_list`/`resource_usage`
  methods. This lets agents that only implement the legacy flat
  handlers accept the new `node` wire requests for the
  overlapping operations (see #144).

### Changed

- Renamed `Tidb` references to `LabelDb` (including request codes/handler-client
  methods) and `TiKind`/`TiRule` to `LabelDbKind`/`LabelDbRule` (Breaking Change).

## [0.16.0] - 2025-12-22

### Changed

- `Handler::get_allowlist` and `Handler::get_blocklist` now accept the peer
  identifier so servers can return customer-specific lists. The server handler
  now forwards the peer when serving allowlist and blocklist requests.
- `Handler::update_host_ports` and `Handler::update_host_user_agents` now
  accept the peer identifier so servers can update host information for
  specific customers. The server handler now forwards the peer when serving
  these requests.

### Fixed

- Fixed server-side deserialization for `InsertModel` and `UpdateModel`
  requests so the raw model payload is correctly decoded before handling.

## [0.15.0] - 2025-12-03

### Added

- `ThreatLevel` enum to represent the threat level of detection events. The enum
  includes five variants: `VeryLow`, `Low`, `Medium`, `High`, and `VeryHigh`.
- New client-side APIs to send host information update requests to the server:
  - `Connection::update_host_ports` updates host opened ports information
  - `Connection::update_host_user_agents` updates host OS and agent software
    information
- New server-side APIs to handle host information update requests from clients:
  - `Handler::update_host_ports` handles host opened ports update requests
  - `Handler::update_host_user_agents` handles host OS and agent software
    update requests
- `UserAgent` struct to represent user agent information with name, header,
  kind, and last modification time
- `UpdateHostOpenedPorts` and `UpdateHostOsAgents` request codes to support
  host information updates

### Changed

- Changed `model_id` parameter type from `i32` to `u32` in the `Handler` trait
  methods: `get_outliers`, `insert_column_statistics`, `insert_event_labels`,
  `insert_time_series`, `update_clusters`, and `update_outliers`. This change
  is also reflected in the corresponding client API methods.
- Changed `UpdateClusterRequest::cluster_id` field type from `String` to `i32`.
- Changed `ColumnStatisticsUpdate::cluster_id` field type from `String` to `u32`.

## [0.14.0] - 2025-11-27

### Changed

- Replaced `chrono` with `jiff` for time stored in `ColumnStatistics`.

## [0.13.0] - 2025-11-16

### Added

- `EventStreamHandler` trait for handling incoming event messages from
  unidirectional streams. This trait provides a standardized interface for
  processing `EventMessage` instances and includes methods for handling events,
  stream closure, and error conditions.
- `process_event_stream()` function for low-level event stream processing.
  This function reads raw unidirectional streams, handles protocol framing,
  deserializes `EventMessage` objects, and calls `EventStreamHandler` trait
  methods appropriately.
- Three new server-side `Connection` methods for handling unidirectional
  event streams:
  - `accept_event_stream()` accepts and handles the next unidirectional
    stream using an `EventStreamHandler`
  - `handle_event_stream()` processes a specific `RecvStream` with a given
    handler (useful for testing or advanced use cases)
  - `accept_event_streams()` continuously accepts multiple unidirectional
    streams with optional concurrency limiting via semaphore
- `BlocklistRadius` variant to `EventKind` enum to support RADIUS blocklist
  events.
- `BlocklistMalformedDns` variant to `EventKind` enum to support malformed DNS
  blocklist events.
- `UnusualDestinationPattern` variant to `EventKind` enum to support detection
  of unusual destination patterns in network traffic.
- Comprehensive integration tests in `tests/unidirectional_streams.rs`
  covering protocol compatibility, error handling, concurrent streams, and
  edge cases
- Performance benchmarks in `benches/unidirectional_streams.rs` for measuring
  event throughput, event sizes, concurrent streams, and deserialization
  overhead
- Complete working example in `examples/event_handler.rs` demonstrating event
  handler implementation with metrics collection and error handling
- Migration guide in `docs/migration-guide.md` to help applications migrate
  from direct stream handling to the encapsulated API
- Enhanced API documentation with usage examples for single streams, multiple
  concurrent streams, and integration patterns

### Changed

- Replaced `chrono` with `jiff` for date/time handling. The `jiff` crate
  provides better maintenance, improved API design, and enhanced timezone
  handling. This changes the types used in the protocol:
  - `TimeCount::time` now uses `jiff::civil::DateTime` instead of
    `chrono::NaiveDateTime`
  - `EventMessage::time` now uses `jiff::Timestamp` instead of
    `chrono::DateTime<Utc>`

## [0.12.1] - 2025-09-25

### Added

- The following client-side APIs to send requests to the server:
  - `Connection::get_model`
  - `Connection::get_model_names`
  - `Connection::insert_column_statistics`
  - `Connection::insert_model`
  - `Connection::insert_time_series`
  - `Connection::remove_model`
  - `Connection::update_clusters`
  - `Connection::update_model`
  - `Connection::update_outliers`
  - `Connection::insert_event_labels`
  - `Connection::insert_data_source`
  - `Connection::get_outliers`
- The following server-side APIs to handle requests from clients:
  - `Handler::get_model`
  - `Handler::get_model_names`
  - `Handler::insert_column_statistics`
  - `Handler::insert_model`
  - `Handler::insert_time_series`
  - `Handler::remove_model`
  - `Handler::update_clusters`
  - `Handler::update_model`
  - `Handler::update_outliers`
  - `Handler::insert_event_labels`
  - `Handler::insert_data_source`
  - `Handler::get_outliers`
- New types for machine learning and data processing:
  - `ColumnStatistics`, `ColumnStatisticsUpdate`
  - `TimeCount`, `TimeSeries`, `TimeSeriesUpdate`
  - `UpdateClusterRequest`
  - `OutlierInfo`
  - `EventMessage`

### Changed

- `server::Handler::handle` requires the `peer` argument, which uniquely
  identifies the client within the application.
- `server::Handler::renew_certificate` and
  `client::Connection::renew_certificate` now take no arguments. The server
  should use the identity from the connection.

## [0.12.0] - 2025-08-28

### Added

- Added `confidence` field of type `Option<f32>` to `TiRule` structure
- Added `kind` field to `TiRule` structure

### Changed

- `ResourceUsage` struct updated for Roxy 0.5.0 compatibility:
  - Memory fields now use bytes instead of KB
  - Replaced `total_disk_space`/`used_disk_space` with
    `disk_used_bytes`/`disk_available_bytes`
- Removed `Unknown` variant from `EventCategory` enum for MITRE compatibility
- Changed `category` fields in `TiRule` and `Tidb` structs to `Option<EventCategory>`

## [0.11.0] - 2025-06-21

### Changed

- Migrated to Rust 2024 edition. It requires a minimum of Rust 1.85.0.
- `server::Handler` handles requests from the following client-side APIs:
  - `Connection::get_model_names`
  - `Connection::get_tor_exit_node_list`
  - `Connection::get_trusted_domain_list`
  - `Connection::get_trusted_user_agent_list`
- Updated the naming conventions for "allowlist" and "blocklist" to use a single
  word instead of separate words. This change affects the following:
  - `AllowList` renamed to `Allowlist`
  - `BlockList` renamed to `Blocklist`
  - `*_allow_list` renamed to `*_allowlist`
  - `*_block_list` renamed to `*_blocklist`
- Modified `EventCategory` to include all MITRE categories - `Collection`,
  `DefenseEvasion`, `Persistence`, `PrivilegeEscalation`, `ResourceDevelopment`
  are added.

### Removed

- `server::Connection::as_quinn` was provided for backward-compatibility and has
  been removed. Server applications using review-protocol should now use the
  `server::Connection` struct directly.

## [0.10.0] - 2025-02-01

### Added

- The following client-side API to send a request to the server:
  - `Connection::get_indicator`

### Changed

- `server::Handler` handles requests from the following client-side APIs:
  - `Connection::get_allow_list`
  - `Connection::get_block_list`
  - `Connection::get_indicator`

## [0.9.0] - 2025-01-20

### Added

- The following server-side APIs to send data to the client:
  - `Connection::get_process_list`
  - `Connection::get_resource_usage`
  - `Connection::send_blocklist`
  - `Connection::send_config_update_cmd`
  - `Connection::send_filtering_rules`
  - `Connection::send_internal_network_list`
  - `Connection::send_ping_cmd`
  - `Connection::send_reboot_cmd`
  - `Connection::send_shutdown_cmd`
  - `Connection::send_sampling_policies`
  - `Connection::send_tor_exit_node_list`
  - `Connection::send_trusted_user_agent_list`

### Changed

- `Handler::sampling_policy_list` and `Handler::delete_sampling_policy` accept
  `[SamplingPolicy]` and `&[u32]`, respectively, instead of raw bytes. This
  makes the API more intuitive and moves serialization concerns from the agent
  to this crate where they belong.
- Updated `client::ConnectionBuilder` and `AgentInfo` structs to accomodate the
  new `status` field, to be used in the handshake process.
  - Introduced `Status` enum to represent the status of agents.

## [0.8.1] - 2024-11-15

### Added

- The server side should call `server::handle` to handle incoming requests from
  a client. This function takes a handler, which should implement the `Handler`
  trait. The handler currently handles the following requests:
  - `GetDataSource`
  - `GetTidbPatterns`
- Types required in the requests handled by `Handler`:
  - `DataSourceKey`, `DataType`, `DataSource`
- `client::Connection` provides the following functions to send requests to the
  server:
  - `get_data_source`
  - `get_pretrained_model`
  - `renew_certificate`

### Deprecated

- `server::send_trusted_domain_list` is deprecated. The server should now call
  `server::Connection::send_trusted_domain_list` to send the list of trusted
  domains to the client.
- `server::respond_with_tidb_patterns` is deprecated. `server::handle` should be
  used to handle incoming requests from the client.

## [0.8.0] - 2024-10-11

### Added

- `server::Connection` encapsulates the QUIC connection from a client and
  provides a protocol-specific connection. This change improves encapsulation
  and makes the API more idiomatic to review-protocol. Currently it provides the
  following APIs:
  - `send_allowlist`
  - `send_trusted_domain_list`

### Changed

- Reverted the format change of `EventCategory` in the previous release to
  maintain compatibility with applications with their own deserialization logic.

## [0.7.0] - 2024-09-28

### Added

- `GetTidbPatterns` is handled by `client::get_tidb_patterns` at the client side
  and `server::respond_with_tidb_patterns` at the server side.

### Removed

- Removed the following config-related items:
  - `Config`, `HogConfig`, `PigletConfig` and `CrusherConfig`
  - `Handler::get_config` and `RequestCode::GetConfig`

## [0.6.0] - 2024-09-18

### Removed

- `client::handshake` was deprecated in version 0.4.1 and has been removed in
  this version. Applications using review-protocol should now create a
  `Connection` instance using `ConnectionBuilder` instead.

### Fixed

- Fixed the `request::Handler::trusted_domain_list` function to correctly parse
  the argument (#39).

## [0.5.0] - 2024-09-05

### Added

- Implemented new client API methods:
  - `get_allow_list`: Retrieves the list of allowed networks
  - `get_block_list`: Retrieves the list of blocked networks
  - `get_internal_network_list`: Retrieves the list of internal networks
  - `get_tor_exit_node_list`: Retrieves the list of Tor exit nodes
  - `get_trusted_domain_list`: Retrieves the list of trusted domains
  - `get_trusted_user_agent_list`: Retrieves the list of trusted user agents
- Implemented a new server API method:
  - `notify_config_update`: Notifies the client that its configuration has been
    updated

### Removed

- `Handler::set_config` is removed. The server should no longer sends a message
  that invokes this method. Instead, the server should sends a message that
  invokes `Handler::update_config`.

### Fixed

- `send_trusted_domain_list` no longer tries to receive a response twice,
  causing the "unexpected end of file" error.

## [0.4.2] - 2024-07-31

### Added

- Introduced a new method `open_uni` in the `Connection` struct. This method
  initiates an outgoing unidirectional stream and directly corresponds to the
  `open_uni` method of the underlying `quinn::Connection`. This addition is for
  backward-compatibility and will be removed when this crate provides all the
  necessary features without exposing quinn's types.

## [0.4.1] - 2024-07-30

### Added

- The `ConnectionBuilder` struct has been enhanced to allow for the setting of
  certificates, private keys, and root certificates. This includes new methods
  to set and replace these components:

  - `ConnectionBuilder::cert` sets the client certificate for the connection.
  - `ConnectionBuilder::key` sets the client's private key for the connection.
  - `root_certs` sets the root certificates for the connection.

  These additions provide more flexibility in managing secure connections by
  allowing certificates and keys to be updated dynamically.

- The `update_config` is added to the `request::Handler` trait. This function
  allows the server to notify agents to take actions to update their
  configuration.

### Deprecated

- The `handshake` function in the `client` module is deprecated. This function
  will be removed in the next major/minor release. Applications using
  review-protocol should now create a `Connection` instance using
  `ConnectionBuilder` instead of calling `quinn::Endpoint::connect` and
  `client::handshake` separately.
- The `reload_config` function in the `request::Handler` trait is deprecated.
  This function will be removed in the next major/minor release. Applications
  using review-protocol should now use the `update_config` function in the
  client API to make agents update their configuration.

## [0.4.0] - 2024-07-22

### Added

- New `ConnectionBuilder` struct in the `client` module for creating customized
  connections. This allows for more flexible configuration of TLS settings and
  root certificates.
  - `ConnectionBuilder::new` function to create a new builder with given remote
    and local configurations.
  - `ConnectionBuilder::add_root_certs` method to add root certificates to the
    endpoint's certificate store.
  - `ConnectionBuilder::local_addr` method to set a specific local address for
    binding.
  - `ConnectionBuilder::connect` method to construct the final `Connection`
    instance. This combines `quinn::Endpoint::connect` and
    `review-protocol::client::handshake`. This simplifies the connection process
    for applications using review-protocol, reducing code duplication.
    Applications using review-protocol should now create a `Connection` instance
    using `ConnectionBuilder` instead of calling `quinn::Endpoint::connect` and
    `client::handshake` separately.
- `Connection` struct in the `client` module. This provides a protocol-specific
  connection, improving encapsulation and making the API more idiomatic to
  review-protocol.
  - Methods like `local_addr`, `remote_addr`, `close_reason`, `open_bi`, and `accept_bi`
    to interact with the connection.
- Introduced `EventCategory` enum to categorize security events.
- New client API `get_config()` to fetch configuration from the server. This
  method allows clients to request and receive configuration data from the
  server. The format of the configuration is left to the caller to interpret.

### Changed

- The `handshake` function in the `client` module no longer returns the
  `SendStream` and `RecvStream` handles. These values were previously returned
  but not used by the caller, so they have been removed to simplify the
  function's return type.
- Minimized dependencies when only default features are used.
  - Made several dependencies optional and tied them to specific features.
    `anyhow`, `async-trait`, `num_enum`, `semver`, and `thiserror` are now
    optional dependencies.
  - Modified `unary_request` function to return `std::io::Result` instead of
    `anyhow::Result`.

### Removed

- Direct dependency on `quinn::Connection` in the public API. The `Connection`
  struct now encapsulates the `quinn::Connection` and `quinn::Endpoint`.
- Removed unused configurations and fields to streamline the crate and improve
  maintainability. These removals are based on the observation that these items
  were not being utilized by any applications depending on review-database.
  - `ReconvergeConfig` has been eliminated.
  - `review_address` field has been removed from `HogConfig`, `PigletConfig`,
    and `CrusherConfig`.

## [0.3.0] - 2024-05-28

### Added

- Added a public API that provides `frame` functionality to avoid exposing `oinq`'s
  `frame`. This change improves the modularity of the `review-protocol`.
- `server::send_trusted_domain_list` to facilitate sending the trusted domain
  list from the server to the client.

## Changed

- `HandshakeError::ReadError` now provides the underlying error as
  `std::io::Error`, which is more informative than the previous custom error
  type.
- Update `oinq` to version `0.13.0`. Updating to this version results in the
  following changes.
  - Bump dependencies.
    - Update quinn to version 0.11.
    - Update rustls to version 0.23.
    - Update rcgen to version 0.13.
  - Fixed the handling of the error types provided by `oinq`. `oinq` has
    changed from providing the `RecvError`/`SendError` error type to providing
    the `std::io::Error` error type. As a result, `review-protocol` has also
    been modified to `std::io::Error` or convert to the correct internally
    defined error type.

## [0.2.0] - 2024-04-04

### Added

- `AgentInfo` to represent the agent's information during the handshake process.
- `request::Handler`, `request::handle`, and other related types needed to
  implement a request handler.

### Changed

- `SendError::MessageTooLarge` no longer contains the underlying error,
  `std::num::TryFromIntError`, since it does not provide any useful information.
- Merge `SendError`'s `MessageTooLarge` and `SerializationFailure`, and
  `HandshakeError`'s `MessageTooLarge` and `SerializationFailure` into
  `MessageTooLarge`, since serialization into a memory buffer fails only when
  the message is too large.

## [0.1.2] - 2024-03-25

### Added

- Types used in the protocol:
  - `Process`
  - `TrafficFilterRule`
- `client::send_ok` and `client::send_err` methods to facilitate sending
  responses from the client to the server.

## [0.1.1] - 2024-03-21

### Added

- Types used in the protocol:
  - `Config`
  - `CrusherConfig`
  - `HogConfig`
  - `HostNetworkGroup`
  - `PigletConfig`
  - `ReconvergeConfig`
  - `ResourceUsage`
- `HandshakeError` for the handshake process.
- `frame` module for low-level protocol communication. This module provides the
  necessary communication primitives and ensures compatibility with the `oinq`
  crate until the protocol's full implementation.
- `client::send_request` method to facilitate initiating requests from the
  client to the server.

## [0.1.0] - 2024-03-15

### Added

- `unary_request` exchanges RPC-like messages between agents.
- The `request` module provides request handlers that an agent needs to
  implement.
- `client::handshake` implements the application-level handshake process for the
  client after a QUIC connection is established.

[0.27.0]: https://github.com/aicers/review-protocol/compare/0.26.0...0.27.0
[0.26.0]: https://github.com/aicers/review-protocol/compare/0.25.0...0.26.0
[0.25.0]: https://github.com/aicers/review-protocol/compare/0.24.0...0.25.0
[0.24.0]: https://github.com/aicers/review-protocol/compare/0.23.0...0.24.0
[0.23.0]: https://github.com/aicers/review-protocol/compare/0.22.0...0.23.0
[0.22.0]: https://github.com/aicers/review-protocol/compare/0.21.0...0.22.0
[0.21.0]: https://github.com/aicers/review-protocol/compare/0.20.0...0.21.0
[0.20.0]: https://github.com/aicers/review-protocol/compare/0.19.0...0.20.0
[0.19.0]: https://github.com/aicers/review-protocol/compare/0.18.1...0.19.0
[0.18.1]: https://github.com/aicers/review-protocol/compare/0.18.0...0.18.1
[0.18.0]: https://github.com/aicers/review-protocol/compare/0.17.0...0.18.0
[0.17.0]: https://github.com/aicers/review-protocol/compare/0.16.0...0.17.0
[0.16.0]: https://github.com/aicers/review-protocol/compare/0.15.0...0.16.0
[0.15.0]: https://github.com/aicers/review-protocol/compare/0.14.0...0.15.0
[0.14.0]: https://github.com/aicers/review-protocol/compare/0.13.0...0.14.0
[0.13.0]: https://github.com/aicers/review-protocol/compare/0.12.1...0.13.0
[0.12.1]: https://github.com/aicers/review-protocol/compare/0.12.0...0.12.1
[0.12.0]: https://github.com/aicers/review-protocol/compare/0.11.0...0.12.0
[0.11.0]: https://github.com/aicers/review-protocol/compare/0.10.0...0.11.0
[0.10.0]: https://github.com/aicers/review-protocol/compare/0.9.0...0.10.0
[0.9.0]: https://github.com/aicers/review-protocol/compare/0.8.1...0.9.0
[0.8.1]: https://github.com/aicers/review-protocol/compare/0.8.0...0.8.1
[0.8.0]: https://github.com/aicers/review-protocol/compare/0.7.0...0.8.0
[0.7.0]: https://github.com/aicers/review-protocol/compare/0.6.0...0.7.0
[0.6.0]: https://github.com/aicers/review-protocol/compare/0.5.0...0.6.0
[0.5.0]: https://github.com/aicers/review-protocol/compare/0.4.2...0.5.0
[0.4.2]: https://github.com/aicers/review-protocol/compare/0.4.1...0.4.2
[0.4.1]: https://github.com/aicers/review-protocol/compare/0.4.0...0.4.1
[0.4.0]: https://github.com/aicers/review-protocol/compare/0.3.0...0.4.0
[0.3.0]: https://github.com/aicers/review-protocol/compare/0.2.0...0.3.0
[0.2.0]: https://github.com/aicers/review-protocol/compare/0.1.2...0.2.0
[0.1.2]: https://github.com/aicers/review-protocol/compare/0.1.1...0.1.2
[0.1.1]: https://github.com/aicers/review-protocol/compare/0.1.0...0.1.1
[0.1.0]: https://github.com/aicers/review-protocol/tree/0.1.0
