//! Detection events, the findings a detection engine sends to `REview`.

use std::{
    fmt,
    net::{IpAddr, Ipv6Addr},
};

use num_enum::{IntoPrimitive, TryFromPrimitive};
use serde::{Deserialize, Serialize};
use serde_repr::{Deserialize_repr, Serialize_repr};
use uuid::Uuid;

use super::network_series::decode_network_series;
use super::raw_event::{CaptureOrigin, EndpointHeader, HostStateValue, NetStateSource, OsFamily};
use super::{EventCategory, RawEventBody, RawEventKind};

/// The maximum number of related IPs a [`Target::Subject`] carries.
///
/// A model that finds more drops the rest and counts them in its detail's
/// `truncated_related_ips`, or in [`EmergingPatternDetail::truncated_sources`]
/// and [`EmergingPatternDetail::truncated_destinations`] separately.
pub const MAX_RELATED_IPS: usize = 64;

/// The maximum number of representatives a
/// [`SourceConcentratedOutlierDetail`], [`ClusterNoveltyDetail`],
/// [`ClusterInflowSurgeDetail`] or [`EmergingPatternDetail`] carries
/// ([`DetectionEvent::validate`] rule 14).
pub const MAX_REPRESENTATIVES: usize = 20;

/// The maximum number of IPs in [`DeviceHistory::other_ips`]
/// ([`DetectionEvent::validate`] rule 16).
///
/// A producer that finds more drops the rest;
/// [`DeviceHistory::other_ip_count`] is their number before the cut.
pub const MAX_OTHER_IPS: usize = 16;

/// The maximum number of slots in [`WindowOutlierDetail::top_slots`],
/// [`WindowClusterNoveltyDetail::top_slots`] and
/// [`WindowClusterShiftDetail::top_slots`].
const MAX_TOP_SLOTS: usize = 3;

/// The maximum number of slots in [`TimeOfWeekDeviationDetail::slots`].
const MAX_DEVIATING_SLOTS: usize = 12;

/// The detection model that produced a [`DetectionEvent`].
///
/// A model is serialized as its number in every format, never as its name or
/// declaration index.
///
/// The numbers are permanent once released. A later model is appended at the
/// end with the next unused number, and a released number is never renumbered
/// or reused for another model, even after its model is removed.
/// Explicit numbers are independent of declaration and detail variant order.
#[derive(
    Clone,
    Copy,
    Debug,
    Deserialize_repr,
    Eq,
    Hash,
    IntoPrimitive,
    PartialEq,
    Serialize_repr,
    TryFromPrimitive,
)]
#[repr(u32)]
pub enum DetectionModel {
    WatchlistMatch = 0,
    CryptocurrencyMiningPool = 1,
    LockyRansomware = 2,
    SuspiciousTlsTraffic = 3,
    PortScan = 4,
    MultiHostPortScan = 5,
    ExternalDdos = 6,
    RdpBruteForce = 7,
    FtpBruteForce = 8,
    RepeatedHttpSessions = 10,
    FtpPlainText = 11,
    LdapPlainText = 12,
    NonBrowser = 13,
    TorExitNode = 14,
    DomainGenerationAlgorithm = 15,
    DnsCovertChannel = 16,
    UnusualDestinationPattern = 17,
    /// Label DB rules matched against the raw events in the clusters of a
    /// clustering model's round.
    ///
    /// One detection event per matched raw event and rule, carrying a
    /// [`Detail::LabelDbMatch`]. `category` is the rule's category. `score`
    /// is the rule's confidence ([`LabelDbMatchDetail::rule_confidence`])
    /// when the rule has one, otherwise the match score
    /// ([`LabelDbMatchDetail::match_score`]).
    LabelDbMatch = 18,
    /// Raw events of a new outlier far from every known cluster of a
    /// clustering model's round.
    ///
    /// A candidate becomes a detection event, carrying a
    /// [`Detail::FarOutlier`], unless the exclusion-list filter, the
    /// per-pattern cap or the per-round cap removes it. `category` is `None`.
    /// Which raw events are candidates, the `score` and the detail variant
    /// depend on the clustering type's approach.
    ///
    /// **Prefix approach.** Each raw event that is a new outlier of this
    /// round (not an outlier carried over from an earlier round), and whose
    /// token pattern is not the pattern of any carried-over outlier, is one
    /// candidate. A pattern that appeared as an outlier in an earlier round,
    /// the pattern of a carried-over outlier, is
    /// [`RepeatedOutlier`](Self::RepeatedOutlier)'s, not this model's, so in
    /// one round a pattern comes from only one of the two models. The detail
    /// is a [`FarOutlierDetail::Prefix`].
    ///
    /// The **best prefix** is chosen among the prefixes of all clusters after
    /// the round's clustering, including clusters created in this round. It
    /// is the prefix with the highest share of its tokens matched by the
    /// outlier's pattern from the first token on. Ties go to more matched
    /// tokens, then the lower cluster id, then the earlier regex.
    ///
    /// For the prefix approach, `score` is 1 − (`matched_tokens` ÷
    /// `prefix_len`) for the best prefix (see [`FarOutlierDetail::Prefix`]),
    /// and 1 when there is no cluster prefix or the pattern has no token.
    ///
    /// **Centroid and joint-distance approaches.** `RepeatedOutlier` does not
    /// run for these. Every raw event that is a new outlier of this round
    /// (carried-over outliers excluded) is one candidate, whether or not its
    /// values appeared as an outlier in earlier rounds.
    ///
    /// For the centroid approach, each cluster has a radius, the distance
    /// from its centroid that holds at least 95 % of the members it formed
    /// with. The **limit** of a cluster for a raw event is the larger of its
    /// radius and the definition's `eps`. It is `eps` alone for a raw event
    /// whose weighted `enum` columns, or the /24 (IPv4) or /64 (IPv6) network
    /// of whose weighted `ipaddr` columns, differ from those of the centroid.
    /// The **nearest cluster** is the one with the smallest distance to its
    /// centroid divided by its limit, ties going to the lower cluster id. A
    /// raw event joins that cluster if the quotient is below 1, so for an
    /// outlier `score`, which is the quotient, is 1 or more with no upper
    /// bound. It is 1 when there is no centroid. The detail is a
    /// [`FarOutlierDetail::Centroid`].
    ///
    /// For the joint-distance approach, which combines the prefix token
    /// distance and the numeric distance into one distance from 0 to 1,
    /// `score` is the distance to the nearest cluster divided by the
    /// clustering type's `eps`, 0 or more with no upper bound. The detail is a
    /// [`FarOutlierDetail::Joint`].
    FarOutlier = 19,
    /// Windows of per-IP time series that fall in no cluster of a time-series
    /// clustering model's round.
    ///
    /// A time series is one internal IP's series of a time-series generation
    /// policy, identified as `<policy id>/<IP>`
    /// ([`WindowOutlierDetail::time_series_id`]). This model does not judge the
    /// series of customer networks, those of a policy with
    /// [`GroupByUnit::OwnedNetwork`](super::GroupByUnit::OwnedNetwork). Every
    /// producer follows this contract:
    ///
    /// - One detection event per window of a time series that falls in no
    ///   cluster of the round, carrying a [`Detail::WindowOutlier`].
    /// - `time` is the window's start, `category` is `None`, and
    ///   `raw_event_kind` is the kind the time series counts, for example
    ///   [`RawEventKind::Tls`].
    /// - `sensor` is filled by `REview` on receipt from the series' policy:
    ///   its single sensor, otherwise `None`. Any value the engine sends is
    ///   overwritten.
    /// - The target is [`Target::Subject`] with `primary`
    ///   [`PrimarySubject::Host`] `{ ip, role }`, no `related_ips`, and a
    ///   `window`. `ip` is the IP part of `time_series_id`, and `role` is the
    ///   threat role of the series' time-series type.
    /// - `window` runs from the start of the earliest slot in
    ///   [`top_slots`](WindowOutlierDetail::top_slots) to the end of the
    ///   latest one, where a slot's end is its start + slot size − 1 ns. When
    ///   `top_slots` is empty, it is the whole window: from the window start
    ///   to the window start + window size − 1 ns.
    /// - `score` is [`distance`](WindowOutlierDetail::distance).
    WindowOutlier = 20,
    /// Emerging Threats Open rules ([`SignatureSource::EtOpen`]) matched
    /// against raw events, other than the policy rules
    /// [`EtPolicySignature`](Self::EtPolicySignature) reports.
    ///
    /// Every producer follows this contract:
    ///
    /// - One detection event per matched raw event and matched rule,
    ///   carrying a [`Detail::EtSignature`], with a [`Target::RawEvent`] target.
    /// - `category` is the [`EventCategory`] of the rule's first MITRE tactic
    ///   (see [`EventCategory::from_mitre_tactic_id`]), or `None` when the
    ///   rule has none.
    /// - `score` is the matched rule's severity on a 0 to 1 scale.
    EtSignature = 21,
    /// Emerging Threats Open policy rules ([`SignatureSource::EtOpen`])
    /// matched against raw events.
    ///
    /// Every producer follows this contract:
    ///
    /// - One detection event per matched raw event and matched rule,
    ///   carrying a [`Detail::EtPolicySignature`], with a [`Target::RawEvent`] target.
    /// - `category` is the [`EventCategory`] of the rule's first MITRE tactic
    ///   (see [`EventCategory::from_mitre_tactic_id`]), or `None` when the
    ///   rule has none.
    /// - `score` is the matched rule's severity on a 0 to 1 scale.
    EtPolicySignature = 22,
    /// `SigmaHQ` rules, from its releases ([`SignatureSource::SigmaHq`]) or
    /// its emerging threats rules ([`SignatureSource::SigmaHqEmerging`]),
    /// matched against raw events.
    ///
    /// Every producer follows this contract:
    ///
    /// - One detection event per matched raw event and matched rule,
    ///   carrying a [`Detail::SigmaSignature`], with a [`Target::RawEvent`] target.
    /// - `category` is the [`EventCategory`] of the rule's first MITRE tactic
    ///   (see [`EventCategory::from_mitre_tactic_id`]), or `None` when the
    ///   rule has none.
    /// - `score` is the matched rule's severity on a 0 to 1 scale.
    SigmaSignature = 23,
    /// An ARP claim conflicting with a DHCP lease or a role IP's MAC baseline.
    ArpDhcpMismatch = 27,
    /// An unauthorized DHCP server OFFER or ACK response.
    RogueDhcpServer = 28,
    /// Threat-feed indicators matched against raw events.
    ///
    /// Producers emit a [`Target::RawEvent`] and [`Detail::ThreatFeedMatch`].
    /// The score comes from the list unless the indicator has its own score.
    /// Domain and URL indicators use [`EventCategory::InitialAccess`]; IP,
    /// JA3 and User-Agent indicators use [`EventCategory::CommandAndControl`].
    /// SHA-256 indicators use [`EventCategory::Execution`] for a host record
    /// and [`EventCategory::CommandAndControl`] for an HTTP or FTP record;
    /// [`IndicatorMatchDetail`] says which records and fields they match.
    ThreatFeedMatch = 24,
    /// Agentic attack detection rules matched against raw events.
    ///
    /// Producers emit a [`Target::RawEvent`] and [`Detail::AgenticAttackSignature`]
    /// with the existing [`SignatureMatchDetail`] contract. The score is the
    /// rule's severity on a 0 to 1 scale; the category is the rule's first MITRE
    /// tactic (see [`EventCategory::from_mitre_tactic_id`]), or `None`.
    AgenticAttackSignature = 25,
    /// Agentic attack indicators matched against raw events.
    ///
    /// Producers emit a [`Target::RawEvent`] and [`Detail::AgenticAttackIndicator`].
    /// The score comes from the list unless the indicator has its own score.
    /// Domain and URL indicators use [`EventCategory::InitialAccess`]; IP,
    /// JA3 and User-Agent indicators use [`EventCategory::CommandAndControl`].
    AgenticAttackIndicator = 26,
    /// Failed logons to one account on one endpoint, read from its host
    /// records.
    ///
    /// Every producer follows this contract:
    ///
    /// - The detail is a [`Detail::HostLogonBruteForce`].
    /// - The target is [`Target::Subject`] with `primary`
    ///   [`PrimarySubject::Endpoint`] and `role` [`ThreatRole::Target`]. The
    ///   related IP is the remote source of the failed logons.
    /// - `sensor` is the endpoint id.
    /// - `raw_event_kind` is [`RawEventKind::WindowsEventLog`] or
    ///   [`RawEventKind::Journald`], the kind of the counted records.
    /// - `category` is [`EventCategory::CredentialAccess`].
    HostLogonBruteForce = 29,
    /// Failed logons from one remote source to many accounts, across
    /// endpoints, read from their host records.
    ///
    /// Every producer follows this contract:
    ///
    /// - The detail is a [`Detail::PasswordSpray`].
    /// - The target is [`Target::Subject`] with `primary`
    ///   [`PrimarySubject::Host`] whose `ip` is the remote source and `role`
    ///   is [`ThreatRole::Actor`]. There is no related IP.
    /// - `sensor` is the endpoint id of the window's latest record.
    /// - `raw_event_kind` is the kind of the window's latest record,
    ///   [`RawEventKind::WindowsEventLog`] or [`RawEventKind::Journald`].
    /// - `category` is [`EventCategory::CredentialAccess`].
    ///
    /// A receiver applies rule 13 of [`DetectionEvent::validate`] to the
    /// endpoint `sensor` names.
    PasswordSpray = 30,
    /// A Microsoft Defender malware detection or action, Windows event 1116
    /// or 1117.
    ///
    /// Every producer follows this contract:
    ///
    /// - One detection event per record, carrying a
    ///   [`Detail::DefenderAlert`], with a [`Target::RawEvent`] target whose
    ///   body is a [`RawEventBody::WindowsEventLog`].
    /// - `sensor` is the endpoint id ([`DetectionEvent::validate`] rule 12).
    /// - `raw_event_kind` is [`RawEventKind::WindowsEventLog`].
    /// - `category` is [`EventCategory::Execution`].
    DefenderAlert = 31,
    /// Kerberos service tickets one client requested for many service
    /// names, read from domain controller records.
    ///
    /// Every producer follows this contract:
    ///
    /// - The detail is a [`Detail::Kerberoasting`].
    /// - The target is [`Target::Subject`] with `primary`
    ///   [`PrimarySubject::Host`] whose `ip` is the client and `role` is
    ///   [`ThreatRole::Actor`].
    /// - `sensor` is the endpoint id of the window's latest domain
    ///   controller record.
    /// - `raw_event_kind` is [`RawEventKind::WindowsEventLog`].
    /// - `category` is [`EventCategory::CredentialAccess`].
    ///
    /// A receiver applies rule 13 of [`DetectionEvent::validate`] to the
    /// endpoint `sensor` names.
    Kerberoasting = 32,
    /// A row of an endpoint's host state that departs from the baseline
    /// snapshot.
    ///
    /// Every producer follows this contract:
    ///
    /// - The detail is a [`Detail::HostStateChange`].
    /// - The target is [`Target::Subject`] with `primary`
    ///   [`PrimarySubject::Endpoint`] and `role` [`ThreatRole::Target`].
    /// - `sensor` is the endpoint id.
    /// - `raw_event_kind` is [`RawEventKind::HostState`].
    /// - `category` depends on the detail's `table`: `startup_item`, `user`,
    ///   `group` and `kernel_module` use [`EventCategory::Persistence`];
    ///   `listening_port` uses [`EventCategory::CommandAndControl`];
    ///   `root_certificate`, `security_feature` and `firewall` use
    ///   [`EventCategory::DefenseEvasion`].
    HostStateChange = 33,
    /// An endpoint whose host records stopped arriving while its address
    /// still made network connections.
    ///
    /// Every producer follows this contract:
    ///
    /// - The detail is a [`Detail::EndpointTelemetryGap`].
    /// - The target is [`Target::Subject`] with `primary`
    ///   [`PrimarySubject::Endpoint`], filled from the endpoint's last known
    ///   host header, and `role` [`ThreatRole::Target`]. There is no related
    ///   IP.
    /// - `sensor` is the endpoint id.
    /// - `raw_event_kind` is [`RawEventKind::Conn`].
    /// - `category` is [`EventCategory::DefenseEvasion`].
    EndpointTelemetryGap = 34,
    /// Raw events of a new outlier whose token pattern was already an
    /// outlier in an earlier round of a clustering model.
    ///
    /// The prefix approach only. Every producer follows this contract:
    ///
    /// - One candidate per raw event that is a new outlier of this round
    ///   (not a carried-over outlier) and whose token pattern is the pattern
    ///   of a carried-over outlier. Such a pattern is this model's, not
    ///   [`FarOutlier`](Self::FarOutlier)'s. A candidate becomes a detection
    ///   event, carrying a [`Detail::RepeatedOutlier`], unless the per-pattern
    ///   cap or the per-round cap removes it; the caps apply as for
    ///   `FarOutlier`.
    /// - The target is [`Target::RawEvent`].
    /// - `score` is the number of analysis rounds the pattern has appeared
    ///   in as an outlier, this round included
    ///   ([`RepeatedOutlierDetail::rounds`]).
    /// - `category` is `None`, and `raw_event_kind` is the raw event kind of
    ///   the clustering type the model ran on.
    RepeatedOutlier = 35,
    /// A source whose share of new outliers in a clustering model's round
    /// exceeds the round's outlier rate.
    ///
    /// Every producer follows this contract:
    ///
    /// - One detection event per source whose share of this round's new
    ///   outliers among its new raw events exceeds the round's outlier rate,
    ///   with at least two outliers, carrying a
    ///   [`Detail::SourceConcentratedOutlier`].
    /// - The target is [`Target::Subject`] with no `related_ips`. `primary`
    ///   is [`PrimarySubject::Host`] `{ ip, role: ThreatRole::Actor }` when
    ///   the source is an IP, and [`PrimarySubject::Endpoint`] with `role`
    ///   [`ThreatRole::Actor`] when it is an endpoint.
    /// - `score` is −log10 of the binomial tail probability of that many
    ///   outliers at the round's rate, capped at 300.
    /// - [`representatives`](SourceConcentratedOutlierDetail::representatives)
    ///   are at most 3 of the source's new outliers of this round. This is a
    ///   producer contract; rule 14 of [`DetectionEvent::validate`] allows up
    ///   to [`MAX_REPRESENTATIVES`].
    /// - `time` is the start of the analysis round's raw event time range,
    ///   and `window` is that range. `sensor` is the first representative's
    ///   sensor, except for an `Endpoint` subject, where it is the endpoint
    ///   id (rule 11). Representatives may be earlier than `window`
    ///   (carried-over raw events).
    /// - `category` is `None`, and `raw_event_kind` is the raw event kind of
    ///   the clustering type the model ran on.
    SourceConcentratedOutlier = 36,
    /// A cluster created after training, not yet graduated, that received
    /// raw events in a clustering model's round.
    ///
    /// Every producer follows this contract:
    ///
    /// - One detection event per cluster created after training that has not
    ///   graduated and received raw events this round, carrying a
    ///   [`Detail::ClusterNovelty`].
    /// - The target is [`Target::Subject`] with `primary`
    ///   [`PrimarySubject::Cluster`]. `related_ips` are the cluster's
    ///   distinct sources this round, with role [`EndpointRole::Source`];
    ///   they are empty for host-record types.
    /// - `score` is exp(−age / τ), τ = 7 days, where age is the cluster's age
    ///   ([`ClusterNoveltyDetail::age_seconds`]).
    /// - `time` is the start of the analysis round's raw event time range,
    ///   and `window` is that range. `sensor` is the first representative's
    ///   sensor. Representatives may be earlier than `window` (carried-over
    ///   raw events); the earliest time is in
    ///   [`first_seen`](ClusterNoveltyDetail::first_seen).
    /// - `category` is `None`, and `raw_event_kind` is the raw event kind of
    ///   the clustering type the model ran on.
    ClusterNovelty = 37,
    /// A cluster whose inflow in a clustering model's round exceeds the
    /// expectation of its learned rate.
    ///
    /// The clusters it covers are the clusters from training and the
    /// clusters created after training that have graduated. A cluster that
    /// has not graduated is [`ClusterNovelty`](Self::ClusterNovelty)'s, so
    /// in one round a cluster is never both models'. Every producer follows
    /// this contract:
    ///
    /// - One detection event per covered cluster whose inflow exceeds the
    ///   expectation of its learned rate, carrying a
    ///   [`Detail::ClusterInflowSurge`]. The inflow includes raw events
    ///   carried from earlier rounds that could not be scored, so a detection
    ///   can be produced from that carried inflow alone, with no new member
    ///   this round.
    /// - The target is [`Target::Subject`] with `primary`
    ///   [`PrimarySubject::Cluster`]. `related_ips` are the distinct sources
    ///   of the cluster's members this round together with the sources of the
    ///   carried inflow, with role [`EndpointRole::Source`]; they are empty
    ///   for host-record types. The representatives likewise come from both.
    /// - `score` is −log10 of the negative binomial tail probability of the
    ///   inflow under the cluster's Gamma–Poisson rate, capped at 300.
    /// - `time` is the start of the analysis round's raw event time range,
    ///   and `window` is that range. `sensor` is the first representative's
    ///   sensor. Representatives may be earlier than `window` (carried-over
    ///   raw events).
    /// - `category` is `None`, and `raw_event_kind` is the raw event kind of
    ///   the clustering type the model ran on.
    ClusterInflowSurge = 38,
    /// A rule verdict evaluated on an endpoint.
    ///
    /// Producers emit one detection per verdict whose reason is not `summary`,
    /// with [`Detail::EndpointVerdict`], [`Target::RawEvent`] containing
    /// [`RawEventBody::EndpointVerdict`], kind [`RawEventKind::EndpointVerdict`],
    /// and `sensor` equal to the endpoint id (rule 12).
    /// `category` is the rule's first MITRE tactic mapped by
    /// [`EventCategory::from_mitre_tactic_id`], or `None`; `score` is the
    /// severity on a 0 to 1 scale, as for [`Self::SigmaSignature`].
    ///
    /// Summary records never produce detections. Their per-rule drop counts
    /// go to [`super::SignatureStatusReport::truncated`] as
    /// [`super::TruncatedCount`] with this model, [`super::TruncationKey::Rule`]
    /// using the source and rule id, [`super::TruncationOrigin::Endpoint`]
    /// using the endpoint id, `window_start` equal to the summary minute,
    /// and the dropped count.
    /// `sigma_hq` maps to [`SignatureSource::SigmaHq`], and
    /// `sigma_hq_emerging` to [`SignatureSource::SigmaHqEmerging`]. Other
    /// sources produce neither detections nor counts.
    EndpointVerdict = 39,
    /// A binary SHA-256 absent from the customer's baseline.
    ///
    /// Producers emit one detection per SHA-256, the first time a
    /// `ProcessCreate` or `DriverLoad` record carries an unseen hash on an endpoint
    /// that has finished learning. The same hash is never reported again.
    /// The detail is [`Detail::CustomerFirstSeenBinary`]; the target is
    /// [`Target::RawEvent`] with that record's body and `raw_event_kind`, and
    /// `sensor` is the endpoint id (rule 12).
    /// `category` is [`EventCategory::Execution`] for `ProcessCreate` and
    /// [`EventCategory::Persistence`] for `DriverLoad`. `score` is a fixed
    /// producer constant (initially 0.3); receivers do not depend on its value.
    CustomerFirstSeenBinary = 40,
    /// A cluster of a time-series clustering model created in a round.
    ///
    /// A time series is one internal IP's series of a time-series generation
    /// policy, identified as `<policy id>/<IP>`, as for
    /// [`WindowOutlier`](Self::WindowOutlier), and not that of a customer
    /// network. A slot's end is its start + slot size − 1 ns, and a window's
    /// end is its start + window size − 1 ns. Every producer follows this
    /// contract:
    ///
    /// - One detection event per cluster created in the round, in that round
    ///   only, carrying a [`Detail::WindowClusterNovelty`]. The detections a
    ///   round's output cap cuts are counted in
    ///   [`truncated`](WindowClusterNoveltyDetail::truncated).
    /// - The cluster's member windows are every window of the round in the
    ///   cluster, carried outliers it absorbed included. The representative
    ///   window is the member closest to the new centroid, ties going to the
    ///   later window, then in time-series id order; its series and start are
    ///   [`time_series_id`](WindowClusterNoveltyDetail::time_series_id) and
    ///   [`window_start`](WindowClusterNoveltyDetail::window_start).
    /// - `time` is the start of the latest member window, `category` is
    ///   `None`, and `raw_event_kind` is the kind the time series counts.
    /// - `sensor` is filled by `REview` on receipt from the representative
    ///   window's policy: its single sensor, otherwise `None`. Engines send
    ///   the same value.
    /// - The target is [`Target::Subject`] with `primary`
    ///   [`PrimarySubject::Cluster`], the new cluster. `related_ips` are the
    ///   member hosts, most member windows first, ties in IP order, at most
    ///   [`MAX_RELATED_IPS`], each with the side the series is split by as
    ///   its role ([`EndpointRole::Source`] or
    ///   [`EndpointRole::Destination`]); the number cut is in
    ///   [`truncated_related_ips`](WindowClusterNoveltyDetail::truncated_related_ips).
    /// - `window` runs from the earliest member window's start to the latest
    ///   member window's end.
    /// - The new cluster is compared with the clusters that existed before the
    ///   round. The **limit** of such a cluster is the larger of its radius,
    ///   the distance from its centroid that holds at least 95 % of the
    ///   members it formed with, and the definition's `eps`. The **nearest
    ///   cluster** is the one with the smallest distance between its centroid
    ///   and the new cluster's divided by its limit, ties going to the lower
    ///   cluster id.
    /// - `score` is that quotient for the nearest cluster,
    ///   [`distance`](WindowClusterNoveltyDetail::distance) ÷
    ///   [`eps`](WindowClusterNoveltyDetail::eps), where the field `eps`
    ///   carries the limit. The score is 0 or more with no upper bound. It can
    ///   be below 1, because it measures the centroid of the new cluster, which
    ///   can lie within the limit although the cluster's windows do not.
    WindowClusterNovelty = 41,
    /// A window of a per-IP time series whose cluster membership left the
    /// host's usual cluster.
    ///
    /// The time series, slots and windows are those of
    /// [`WindowOutlier`](Self::WindowOutlier). A **host** is an IP, or a
    /// device in a detection judged by device, one with a
    /// [`device_history`](WindowClusterShiftDetail::device_history). Every
    /// producer follows this contract, and [`DeviceHistory`] defines the terms
    /// for a detection judged by device:
    ///
    /// - One detection event per window whose membership left the host's
    ///   usual cluster, carrying a [`Detail::WindowClusterShift`]. The
    ///   detections a per-round, per-policy output cap cuts are counted in
    ///   [`truncated`](WindowClusterShiftDetail::truncated).
    /// - Judged by IP, a window is compared with the earlier windows of the same
    ///   IP. Judged by device, only the windows of the device's representative
    ///   IPs are judged, one chosen for IPv4 and one for IPv6, each against the
    ///   windows of the IPs of the same address family chosen on earlier days.
    /// - `time` is the window's start, or, judged by device, the start of the
    ///   cut time window. `category` is `None`, and `raw_event_kind` is the
    ///   kind the time series counts.
    /// - `sensor` is filled by `REview` on receipt from the series' policy:
    ///   its single sensor, otherwise `None`. Engines send the same value.
    /// - The target is [`Target::Subject`] with `primary`
    ///   [`PrimarySubject::Host`] `{ ip, role }` and no `related_ips`. `ip`
    ///   is the IP part of `time_series_id`, the representative IP when judged
    ///   by device, and `role` is the threat role of the series' time-series
    ///   type.
    /// - Judged by IP, `window` is as for `WindowOutlier`: it runs from the
    ///   start of the earliest slot in
    ///   [`top_slots`](WindowClusterShiftDetail::top_slots) to the end of the
    ///   latest one, and is the whole window when `top_slots` is empty. Judged
    ///   by device, it is that time window cut to the device's occupancies of
    ///   the representative IP, so a slot of `top_slots` can lie outside it.
    /// - `score` is [`distance`](WindowClusterShiftDetail::distance).
    WindowClusterShift = 42,
    /// A host or a customer network whose values deviate from its usual values
    /// for the time of the week.
    ///
    /// The slots and windows are those of
    /// [`WindowOutlier`](Self::WindowOutlier), and so are the time series of a
    /// policy that splits by IP. A policy with
    /// [`GroupByUnit::OwnedNetwork`](super::GroupByUnit::OwnedNetwork) has one
    /// time series per customer network instead, identified as
    /// `<policy id>/net:<encoded name>`
    /// ([`encode_network_series`](super::encode_network_series)). A detection
    /// about such a series is a **network detection**: its primary subject is a
    /// [`PrimarySubject::Network`]. Every other one is a **host detection**. A
    /// **host** is an IP, or a device in a detection judged by device, one with
    /// a [`device_history`](TimeOfWeekDeviationDetail::device_history). A
    /// network detection is never judged by device. The values are those of the
    /// IP's or the network's time series, or those of the device, summed over
    /// the time series of its IPs that are in the sum. Every producer follows
    /// this contract, and [`DeviceHistory`] defines the terms for a detection
    /// judged by device:
    ///
    /// - At most one detection event per policy, host or network, and window,
    ///   carrying a [`Detail::TimeOfWeekDeviation`]. The detections a per-window,
    ///   per-policy output cap cuts are counted in
    ///   [`truncated`](TimeOfWeekDeviationDetail::truncated).
    /// - `category` is `None`, and `raw_event_kind` is the kind the time
    ///   series counts.
    /// - `sensor` is filled by `REview` on receipt from the series' policy:
    ///   its single sensor, otherwise `None`. Engines send the same value.
    /// - The target of a host detection is [`Target::Subject`] with `primary`
    ///   [`PrimarySubject::Host`] `{ ip, role }` and no `related_ips`. `ip`
    ///   is the IP part of `time_series_id`, the representative IP when judged
    ///   by device, and `role` is the threat role of the series' time-series
    ///   type.
    /// - The target of a network detection is [`Target::Subject`] with `primary`
    ///   [`PrimarySubject::Network`] `{ customer, name, role }` and no
    ///   `related_ips`. `customer` is the policy's customer, `name` is the
    ///   network's stored name, not the encoded one in `time_series_id`, and
    ///   `role` is the threat role of the series' time-series type.
    /// - A slot's score, and the day total's, is −log10 of a
    ///   negative-binomial tail probability, capped at 300. `score` is the
    ///   larger of the top slot's score and
    ///   [`day_total`](TimeOfWeekDeviationDetail::day_total)'s score, the
    ///   slot on a tie; [`basis`](TimeOfWeekDeviationDetail::basis) says
    ///   which.
    /// - For [`DeviationBasis::Slot`], `time` is the start of the
    ///   highest-scoring slot, ties going to the larger value, then the
    ///   earlier slot. For [`DeviationBasis::DayTotal`], `time` is the window
    ///   start, or, judged by device, the start of the first slot in the cut
    ///   time window where the representative IP has a value above 0.
    /// - Judged by IP, or for a network detection, `window` is the run of
    ///   consecutive deviating slots containing the highest-scoring slot for
    ///   [`DeviationBasis::Slot`], and the whole window for
    ///   [`DeviationBasis::DayTotal`]. Judged by device, it is that time window
    ///   cut to the device's occupancies of the representative IP.
    /// - In the detail of a network detection,
    ///   [`day_total`](TimeOfWeekDeviationDetail::day_total) is `Some` for every
    ///   series type,
    ///   [`co_deviating_hosts`](TimeOfWeekDeviationDetail::co_deviating_hosts)
    ///   counts networks,
    ///   [`pcap_truncated`](TimeOfWeekDeviationDetail::pcap_truncated) is `None`
    ///   because no packets are requested, and `device_history` is `None`.
    TimeOfWeekDeviation = 43,
    /// A host active in a window after 14 idle completed windows.
    ///
    /// The time series, slots and windows are those of
    /// [`WindowOutlier`](Self::WindowOutlier). A **host** is an IP, or a
    /// device in a detection judged by device, one with a
    /// [`device_history`](TimeSeriesFirstSeenDetail::device_history). The
    /// values are those of the IP's time series, or those of the device, summed
    /// over the time series of its IPs. Every producer follows this contract,
    /// and [`DeviceHistory`] defines the terms for a detection judged by
    /// device:
    ///
    /// - One detection event per host first active in a window after 14
    ///   idle completed windows, carrying a [`Detail::TimeSeriesFirstSeen`].
    ///   The detections a per-window, per-policy output cap cuts are counted
    ///   in [`truncated`](TimeSeriesFirstSeenDetail::truncated).
    /// - `category` is `None`, and `raw_event_kind` is the kind the time
    ///   series counts.
    /// - `sensor` is filled by `REview` on receipt from the series' policy:
    ///   its single sensor, otherwise `None`. Engines send the same value.
    /// - The target is [`Target::Subject`] with `primary`
    ///   [`PrimarySubject::Host`] `{ ip, role }` and no `related_ips`. `ip`
    ///   is the IP part of `time_series_id`, the representative IP when judged
    ///   by device, and `role` is the threat role of the series' time-series
    ///   type.
    /// - Judged by IP, `time` is the start of the first slot with a value > 0,
    ///   and `window` runs from that slot's start to the end of the last slot
    ///   with a value > 0.
    /// - Judged by device, `window` is that time window, taken from the
    ///   device's values, cut to the device's occupancies of the
    ///   representative IP. `time` is the start of the first slot in the cut
    ///   time window where the representative IP has a value above 0.
    ///   [`first_slot`](TimeSeriesFirstSeenDetail::first_slot) can come from
    ///   another IP and be earlier than `time`.
    /// - `score` is [`idle_days`](TimeSeriesFirstSeenDetail::idle_days): 14
    ///   to 34, or 14 when the host has no window in the last 35 days.
    TimeSeriesFirstSeen = 44,
    /// A **threat scenario**, a detection a customer defines that has a MITRE
    /// tactic, whose threshold was reached for one key.
    ///
    /// The engine counts the network records that meet the condition of a
    /// [`DetectionScenario`](super::DetectionScenario) in its time window, for
    /// each **key** separately: the source IP, the destination IP or the pair,
    /// together with the site. A scenario in
    /// [`ScenarioState::Trial`](super::ScenarioState::Trial) sends no
    /// detection. Every producer follows this contract, which is also that of
    /// [`PolicyScenarioMatch`](Self::PolicyScenarioMatch); the detail is a
    /// [`Detail::ScenarioMatch`], and the target is a [`Target::Subject`]:
    ///
    /// | Field | Value |
    /// | --- | --- |
    /// | `category` | The scenario's tactic. `None` for a policy scenario |
    /// | `raw_event_kind` | The kind of record the scenario watches |
    /// | `time`, `sensor` | Those of the record that triggered the detection. `sensor` is filled even if other counted records came from other sensors |
    /// | `site` | The key's |
    /// | `origin` | The channel, if all counted records came from one channel of one sensor, otherwise `None` |
    /// | `primary` | A [`PrimarySubject::Host`]. The source IP as [`ThreatRole::Actor`] when grouping by source or pair, the destination IP as [`ThreatRole::Target`] when grouping by destination |
    /// | `related_ips` | For a pair, the destination. When distinct values of the peer address are counted, the up to 64 ([`MAX_RELATED_IPS`]) most recently seen of them. Otherwise the peer of the record that triggered the detection |
    /// | `window` | From the first to the last counted record, shortened at the start so that it is no longer than the scenario's time window |
    /// | `score` | [`observed`](ScenarioMatchDetail::observed) ÷ [`threshold`](ScenarioMatchDetail::threshold) |
    ///
    /// Rule 17 of [`DetectionEvent::validate`] checks a part of it.
    ScenarioMatch = 45,
    /// A **policy scenario**, a detection a customer defines that has no MITRE
    /// tactic, whose threshold was reached for one key.
    ///
    /// Every producer follows the contract of
    /// [`ScenarioMatch`](Self::ScenarioMatch), with a
    /// [`Detail::PolicyScenarioMatch`] and a `category` of `None`.
    PolicyScenarioMatch = 46,
    /// A place in a pre-existing cluster receiving more records than the
    /// cluster's earlier records explain, without changing the cluster's
    /// number, center or reach.
    ///
    /// Every producer follows this contract:
    ///
    /// - One detection event for a place in a cluster that existed before
    ///   the round, when it is found, carrying a [`Detail::EmergingPattern`].
    ///   The same place is not reported again while it stays busy. The rule,
    ///   its window and its thresholds belong to the engine.
    /// - The target is [`Target::Subject`] with `primary`
    ///   [`PrimarySubject::Cluster`]. `window` reaches from the earliest to
    ///   the latest record of the pattern, and `time` is its start.
    /// - `related_ips` are the sources and destinations of the pattern's
    ///   records, each with its role, those with the most records first,
    ///   ties by IP, at most [`MAX_RELATED_IPS`] (64). They are empty for
    ///   host-record types. [`EmergingPatternDetail::truncated_sources`] and
    ///   [`EmergingPatternDetail::truncated_destinations`] count how many of
    ///   each were left out. A consumer that hides events by address hides
    ///   the event if all sources are to be hidden and no source was left
    ///   out, or all destinations are to be hidden and no destination was
    ///   left out. A scanner has one source and often more than 64
    ///   destinations, so the two counts must be separate.
    /// - `score` is −log10 of the probability of at least this many records
    ///   there if the place is no busier than before, capped at 300.
    /// - `sensor` is the first representative's sensor. `category` is
    ///   `None`, and `raw_event_kind` is the raw event kind of the clustering
    ///   type the model ran on.
    /// - [`ClusterInflowSurge`](Self::ClusterInflowSurge) tells of a cluster
    ///   as a whole, this model of one place in it. When both would report
    ///   a cluster in one round, the surge is reported only if it would be
    ///   without the pattern's records too.
    EmergingPattern = 47,
    /// A host connects repeatedly to one external destination at regular intervals.
    ///
    /// Every producer follows this contract (only the host subject is checked
    /// by rule 15 of [`DetectionEvent::validate`]):
    ///
    /// | Field | Value |
    /// | --- | --- |
    /// | `detail` | [`Detail::PeriodicConnections`], carrying [`PeriodicConnectionsDetail`] |
    /// | `target` | [`Target::Subject`] with [`PrimarySubject::Host`], source IP and role [`ThreatRole::Actor`] |
    /// | `related_ips` | Destination addresses, role [`EndpointRole::Destination`], latest first; at most 8 |
    /// | `window` | From the start of the first to the start of the last check-in counted; when longer than 24 hours, only its last 24 hours |
    /// | `time` | When the engine sent the detection |
    /// | `sensor`, `origin` | Of the latest record; `origin` only when all records came from one channel |
    /// | `site` | The site the group was counted for |
    /// | `raw_event_kind` | `Conn` |
    /// | `score` | 0 to 1, higher is more suspicious |
    /// | `category` | `CommandAndControl`, never `None` |
    ///
    /// Earlier observations extend only as far as the engine remembers.
    /// Rules, thresholds and observation or learning periods belong to the engine.
    PeriodicConnections = 48,
    /// A host sent a large amount to one external destination, at once or over several days.
    ///
    /// Every producer follows this contract (only the host subject is checked
    /// by rule 15 of [`DetectionEvent::validate`]):
    ///
    /// | Field | Value |
    /// | --- | --- |
    /// | `detail` | [`Detail::LargeOutboundTransfer`], carrying [`OutboundTransferDetail`] |
    /// | `target` | [`Target::Subject`] with [`PrimarySubject::Host`], source IP and role [`ThreatRole::Actor`] |
    /// | `related_ips` | Destination addresses, role [`EndpointRole::Destination`], latest first; at most [`MAX_RELATED_IPS`] |
    /// | `window` | The span judged, ending no later than `time`; when longer than 24 hours, only its last 24 hours |
    /// | `time` | When the engine sent the detection |
    /// | `sensor`, `origin` | Of the latest record; `origin` only when all records came from one channel |
    /// | `site` | The site the group was counted for |
    /// | `raw_event_kind` | `Conn` |
    /// | `score` | 0 to 1, higher is more suspicious |
    /// | `category` | `Exfiltration`, never `None` |
    ///
    /// Earlier observations extend only as far as the engine remembers.
    /// Rules, thresholds and observation or learning periods belong to the engine.
    LargeOutboundTransfer = 49,
    /// A host sent a large amount to an external destination new or unusual for it that few other hosts had uploaded to before.
    ///
    /// Every producer follows this contract (only the host subject is checked
    /// by rule 15 of [`DetectionEvent::validate`]):
    ///
    /// | Field | Value |
    /// | --- | --- |
    /// | `detail` | [`Detail::NewDestinationUpload`], carrying [`OutboundTransferDetail`] |
    /// | `target` | [`Target::Subject`] with [`PrimarySubject::Host`], source IP and role [`ThreatRole::Actor`] |
    /// | `related_ips` | Destination addresses, role [`EndpointRole::Destination`], latest first; at most [`MAX_RELATED_IPS`] |
    /// | `window` | The span judged, ending no later than `time`; when longer than 24 hours, only its last 24 hours |
    /// | `time` | When the engine sent the detection |
    /// | `sensor`, `origin` | Of the latest record; `origin` only when all records came from one channel |
    /// | `site` | The site the group was counted for |
    /// | `raw_event_kind` | `Conn` |
    /// | `score` | 0 to 1, higher is more suspicious |
    /// | `category` | `Exfiltration`, never `None` |
    ///
    /// Earlier observations extend only as far as the engine remembers.
    /// Rules, thresholds and observation or learning periods belong to the engine.
    NewDestinationUpload = 50,
    /// A host used service control, task scheduler, WMI or remote registry on an
    /// internal host it had not used that interface on before. Operations can
    /// also be seen inside SMB pipes.
    ///
    /// Every producer follows this contract (only the host subject is checked
    /// by rule 15 of [`DetectionEvent::validate`]):
    ///
    /// | Field | Value |
    /// | --- | --- |
    /// | `detail` | [`Detail::RemoteExecutionFirstSeen`], carrying [`RemoteAdminDetail`] |
    /// | `target` | [`Target::Subject`] with [`PrimarySubject::Host`], source IP and role [`ThreatRole::Actor`] |
    /// | `related_ips` | Target addresses, role [`EndpointRole::Destination`], latest first; at most [`MAX_RELATED_IPS`]; repeated detections put targets not reported yet first |
    /// | `window` | From the first connection start to the last record end; when longer than 24 hours, only its last 24 hours |
    /// | `time` | When the engine sent the detection |
    /// | `sensor`, `origin` | Of the latest record; `origin` only when all records came from one channel |
    /// | `site` | The site the group was counted for |
    /// | `raw_event_kind` | `DceRpc` |
    /// | `score` | 0 to 1, higher is more suspicious |
    /// | `category` | `LateralMovement`, never `None` |
    ///
    /// Earlier observations extend only as far as the engine remembers.
    /// Rules, thresholds and observation or learning periods belong to the engine.
    RemoteExecutionFirstSeen = 51,
    /// A host used a remote administration channel it had not used to any internal host before.
    ///
    /// Every producer follows this contract (only the host subject is checked
    /// by rule 15 of [`DetectionEvent::validate`]):
    ///
    /// | Field | Value |
    /// | --- | --- |
    /// | `detail` | [`Detail::RemoteAdminFirstSeen`], carrying [`RemoteAdminDetail`] |
    /// | `target` | [`Target::Subject`] with [`PrimarySubject::Host`], source IP and role [`ThreatRole::Actor`] |
    /// | `related_ips` | Target addresses, role [`EndpointRole::Destination`], latest first; at most [`MAX_RELATED_IPS`]; repeated detections put targets not reported yet first |
    /// | `window` | From the first connection start to the last record end; when longer than 24 hours, only its last 24 hours |
    /// | `time` | When the engine sent the detection |
    /// | `sensor`, `origin` | Of the latest record; `origin` only when all records came from one channel |
    /// | `site` | The site the group was counted for |
    /// | `raw_event_kind` | The latest connection record kind: `Http`, `Conn`, `DceRpc` or `Smb` |
    /// | `score` | 0 to 1, higher is more suspicious |
    /// | `category` | `LateralMovement`, never `None` |
    ///
    /// Earlier observations extend only as far as the engine remembers.
    /// Rules, thresholds and observation or learning periods belong to the engine.
    RemoteAdminFirstSeen = 52,
    /// In a short time, a host administered more internal hosts new to it than its own past baseline.
    ///
    /// Every producer follows this contract (only the host subject is checked
    /// by rule 15 of [`DetectionEvent::validate`]):
    ///
    /// | Field | Value |
    /// | --- | --- |
    /// | `detail` | [`Detail::RemoteAdminFanOut`], carrying [`RemoteAdminDetail`] |
    /// | `target` | [`Target::Subject`] with [`PrimarySubject::Host`], source IP and role [`ThreatRole::Actor`] |
    /// | `related_ips` | Target addresses, role [`EndpointRole::Destination`], latest first; at most [`MAX_RELATED_IPS`]; repeated detections put targets not reported yet first |
    /// | `window` | From the first connection start to the last record end; when longer than 24 hours, only its last 24 hours |
    /// | `time` | When the engine sent the detection |
    /// | `sensor`, `origin` | Of the latest record; `origin` only when all records came from one channel |
    /// | `site` | The site the group was counted for |
    /// | `raw_event_kind` | The latest connection record kind: `Http`, `Conn`, `DceRpc` or `Smb` |
    /// | `score` | 0 to 1, higher is more suspicious |
    /// | `category` | `LateralMovement`, never `None` |
    ///
    /// Earlier observations extend only as far as the engine remembers.
    /// Rules, thresholds and observation or learning periods belong to the engine.
    RemoteAdminFanOut = 53,
    /// A successful endpoint logon from an address on an indicator list.
    ///
    /// One event per endpoint and account, carrying [`Detail::ListedAddressLogon`].
    /// The target is [`Target::Subject`] with [`PrimarySubject::Endpoint`] and
    /// [`ThreatRole::Target`], as for [`Self::HostLogonBruteForce`]. `related_ips`
    /// are the IPs of `sources`, each with [`EndpointRole::Source`]. `sensor` is
    /// the endpoint id. `raw_event_kind` is [`RawEventKind::WindowsEventLog`] for
    /// [`LogonKind::Windows`] and [`RawEventKind::Journald`] for [`LogonKind::Ssh`].
    /// `category` is [`EventCategory::InitialAccess`]. `score` is the highest
    /// `list_score`; when an address matches several entries, its source names
    /// the entry with the highest score. `window` reaches from the first to the
    /// last counted logon, and `time` is its end.
    ListedAddressLogon = 54,
    /// A logon of an account whose service ticket was requested in the requests
    /// behind a Kerberoasting detection, from an address new for that account.
    ///
    /// One event per account and source address, carrying
    /// [`Detail::RoastedAccountLogon`]. The target is [`Target::Subject`] with
    /// [`PrimarySubject::Host`], whose `ip` is the source address, and
    /// [`ThreatRole::Actor`]. There is no related IP; `endpoint_ids` says where
    /// the logons were. `sensor` is the endpoint id of the latest counted record;
    /// [`DetectionEvent::validate`] rule 13 applies, as for [`Self::PasswordSpray`].
    /// `raw_event_kind` is [`RawEventKind::WindowsEventLog`], and `category` is
    /// [`EventCategory::LateralMovement`]. `window` reaches from the first to the
    /// last counted logon, and `time` is its end.
    RoastedAccountLogon = 55,
    /// Snort Community rules matched against an HTTP raw event.
    ///
    /// Every producer sends one detection event per matched raw event and
    /// matched rule, carrying [`Detail::SnortSignature`] with a
    /// [`Target::RawEvent`] target. The detail's `source` is
    /// [`SignatureSource::SnortCommunity`], and `raw_event_kind` is
    /// [`RawEventKind::Http`]. `category` is `None`, because the source gives
    /// no MITRE tactic for its rules. `score` is the matched rule's severity
    /// on a 0 to 1 scale.
    SnortSignature = 56,
    /// YARA-Forge core rules matched against script content that ran.
    ///
    /// Producers send one detection per script content, however many rules match,
    /// with a [`Target::RawEvent`] target, [`RawEventKind::Amsi`], and source
    /// [`SignatureSource::YaraForge`]. `category` is always
    /// [`EventCategory::Execution`]: the script ran and the rules name no tactic.
    /// The event score is the highest matched rule score divided by 100; a missing
    /// score counts as zero. Severity is `Major` at 80 or above, `Minor` at 65–79,
    /// and `Informational` below 65 or without a score.
    ///
    /// A rule id is its name in the package. Disabled and `private` rules are
    /// neither reported nor counted. `rules` holds at most 16 rules, highest score
    /// first (missing scores count as zero), then by id. Remaining rules are taken
    /// one by one in that order into `other_rules`, grouped by author, stopping
    /// before a rule would bring the combined bytes of its authors and ids above
    /// 64 KiB. `omitted_rules` counts the rest. Ids and authors are never cut and
    /// no id travels without its author. Every other text in a `YaraMatchedRule`
    /// and its `strings` is cut at 256 bytes on a character boundary; at most
    /// eight matched strings are included per rule.
    ///
    /// The detail contains no script text or matched string values. `truncated`
    /// copies the record's flag, which can be true even for complete text because
    /// the endpoint also sets it when limiting what it sends. When
    /// `endpoint_cap_reached` is true, further detections of this model for that
    /// endpoint may be withheld for a while; [`super::YaraScanStatus::detections_over_cap`]
    /// counts them. These producer duties are not checked beyond the existing
    /// rules of [`DetectionEvent::validate`].
    YaraSignature = 57,
    /// One source tried wrong passwords on many accounts.
    ///
    /// Producer contract (only the host-subject target is checked by rule 15):
    ///
    /// - `detail` is [`Detail::NetworkPasswordSpray`], carrying [`NetworkPasswordSprayDetail`].
    /// - `target` is [`Target::Subject`] with [`PrimarySubject::Host`].
    /// - `primary`: The source, with [`ThreatRole::Actor`].
    /// - `related_ips`: The servers, each with [`EndpointRole::Destination`]; at most [`MAX_RELATED_IPS`].
    /// - `window`: first to last counted record; only the last 24 hours when longer.
    /// - `time`: when the engine sent the detection.
    /// - `sensor` and `origin`: of the latest record; `origin` only when all records came from one channel.
    /// - `site`: the site the group was counted for.
    /// - `raw_event_kind`: the kind of the latest record counted: `Kerberos`, `Ldap`, `Ntlm` or `Smb` (see [`RawEventKind`]). `Smb` is an SMB2 or SMB3 logon; `Ntlm` remains SMB1.
    /// - `score`: 0 to 1; higher is more suspicious.
    /// - `category`: [`EventCategory::CredentialAccess`], never `None`.
    ///
    /// For `Prefix`, primary is the address with most failures, or the first address of the /64 if none has.
    ///
    /// Rules, thresholds and observation or learning periods belong to the engine.
    NetworkPasswordSpray = 58,
    /// Wrong passwords were tried again and again on one account.
    ///
    /// Producer contract (only the host-subject target is checked by rule 15):
    ///
    /// - `detail` is [`Detail::NetworkPasswordGuessing`], carrying [`NetworkPasswordGuessingDetail`].
    /// - `target` is [`Target::Subject`] with [`PrimarySubject::Host`].
    /// - `primary`: The source, with [`ThreatRole::Actor`].
    /// - `related_ips`: The servers, each with [`EndpointRole::Destination`]; at most [`MAX_RELATED_IPS`].
    /// - `window`: first to last counted record; only the last 24 hours when longer.
    /// - `time`: when the engine sent the detection.
    /// - `sensor` and `origin`: of the latest record; `origin` only when all records came from one channel.
    /// - `site`: the site the group was counted for.
    /// - `raw_event_kind`: the kind of the latest record counted: `Kerberos`, `Ldap`, `Ntlm` or `Smb` (see [`RawEventKind`]). `Smb` is an SMB2 or SMB3 logon; `Ntlm` remains SMB1.
    /// - `score`: 0 to 1; higher is more suspicious.
    /// - `category`: [`EventCategory::CredentialAccess`], never `None`.
    ///
    /// For `AllSources`, primary is the source with most failures.
    ///
    /// Rules, thresholds and observation or learning periods belong to the engine.
    NetworkPasswordGuessing = 59,
    /// One source probed which accounts exist.
    ///
    /// Producer contract (only the host-subject target is checked by rule 15):
    ///
    /// - `detail` is [`Detail::AccountEnumeration`], carrying [`AccountEnumerationDetail`].
    /// - `target` is [`Target::Subject`] with [`PrimarySubject::Host`].
    /// - `primary`: The source, with [`ThreatRole::Actor`].
    /// - `related_ips`: The servers, each with [`EndpointRole::Destination`]; at most [`MAX_RELATED_IPS`].
    /// - `window`: first to last counted record; only the last 24 hours when longer.
    /// - `time`: when the engine sent the detection.
    /// - `sensor` and `origin`: of the latest record; `origin` only when all records came from one channel.
    /// - `site`: the site the group was counted for.
    /// - `raw_event_kind`: the kind of the latest record counted: `Kerberos`, `Ldap` or `Ntlm` (see [`RawEventKind`]).
    /// - `score`: 0 to 1; higher is more suspicious.
    /// - `category`: [`EventCategory::Discovery`], never `None`.
    ///
    /// For `Prefix`, primary is the address with most names, or the first address of the /64 if none has.
    ///
    /// Rules, thresholds and observation or learning periods belong to the engine.
    AccountEnumeration = 60,
    /// One account collected Kerberos service tickets.
    ///
    /// Producer contract (only the host-subject target is checked by rule 15):
    ///
    /// - `detail` is [`Detail::NetworkKerberoasting`], carrying [`NetworkKerberoastingDetail`].
    /// - `target` is [`Target::Subject`] with [`PrimarySubject::Host`].
    /// - `primary`: The source that received the most counted tickets, with [`ThreatRole::Actor`].
    /// - `related_ips`: The servers, each with [`EndpointRole::Destination`]; at most [`MAX_RELATED_IPS`].
    /// - `window`: first to last counted record; only the last 24 hours when longer.
    /// - `time`: when the engine sent the detection.
    /// - `sensor` and `origin`: of the latest record; `origin` only when all records came from one channel.
    /// - `site`: the site the group was counted for.
    /// - `raw_event_kind`: the kind of the latest record counted: `Kerberos` (see [`RawEventKind`]).
    /// - `score`: 0 to 1; higher is more suspicious.
    /// - `category`: [`EventCategory::CredentialAccess`], never `None`.
    ///
    /// Rules, thresholds and observation or learning periods belong to the engine.
    NetworkKerberoasting = 61,
    /// A source received Kerberos AS replies without pre-authentication.
    ///
    /// Producer contract (only the host-subject target is checked by rule 15):
    ///
    /// - `detail` is [`Detail::AsRepRoasting`], carrying [`AsRepRoastingDetail`].
    /// - `target` is [`Target::Subject`] with [`PrimarySubject::Host`].
    /// - `primary`: The source, with [`ThreatRole::Actor`].
    /// - `related_ips`: The servers, each with [`EndpointRole::Destination`]; at most [`MAX_RELATED_IPS`].
    /// - `window`: first to last counted record; only the last 24 hours when longer.
    /// - `time`: when the engine sent the detection.
    /// - `sensor` and `origin`: of the latest record; `origin` only when all records came from one channel.
    /// - `site`: the site the group was counted for.
    /// - `raw_event_kind`: the kind of the latest record counted: `Kerberos` (see [`RawEventKind`]).
    /// - `score`: 0 to 1; higher is more suspicious.
    /// - `category`: [`EventCategory::CredentialAccess`], never `None`.
    ///
    /// For `WholeRealm`, primary is that of the latest record counted.
    ///
    /// Rules, thresholds and observation or learning periods belong to the engine.
    AsRepRoasting = 62,
    /// An unknown or changed IPv6 router or `DHCPv6` server.
    ///
    /// Producer contract (only the host-subject target is checked by rule 15):
    ///
    /// - `detail` is [`Detail::RogueIpv6Router`], carrying [`RogueIpv6RouterDetail`].
    /// - `target` is [`Target::Subject`] with [`PrimarySubject::Host`].
    /// - `primary`: The sender, with [`ThreatRole::Actor`].
    /// - `related_ips`: Empty.
    /// - `window`: first to last counted record; only the last 24 hours when longer.
    /// - `time`: when the engine sent the detection.
    /// - `sensor` and `origin`: of the latest record; `origin` only when all records came from one channel.
    /// - `site`: the site the group was counted for.
    /// - `raw_event_kind`: the kind of the latest record counted: `Ndp` or `Dhcpv6` (see [`RawEventKind`]).
    /// - `score`: 0 to 1; higher is more suspicious.
    /// - `category`: [`EventCategory::CredentialAccess`], never `None`.
    ///
    /// For `Flood` and `Learned`, primary is that of the latest record counted.
    ///
    /// A sender can write another device's address, so an address in this detection is no proof of who sent it.
    ///
    /// Rules, thresholds and observation or learning periods belong to the engine.
    RogueIpv6Router = 63,
    /// A device claims an IPv6 address that another device uses.
    ///
    /// Producer contract (only the host-subject target is checked by rule 15):
    ///
    /// - `detail` is [`Detail::Ipv6AddressConflict`], carrying [`Ipv6AddressConflictDetail`].
    /// - `target` is [`Target::Subject`] with [`PrimarySubject::Host`].
    /// - `primary`: The claimed address, with [`ThreatRole::Target`].
    /// - `related_ips`: The other claimed addresses, each with [`EndpointRole::Source`], as for [`Self::ArpDhcpMismatch`]; at most [`MAX_RELATED_IPS`].
    /// - `window`: first to last counted record; only the last 24 hours when longer.
    /// - `time`: when the engine sent the detection.
    /// - `sensor` and `origin`: of the latest record; `origin` only when all records came from one channel.
    /// - `site`: the site the group was counted for.
    /// - `raw_event_kind`: the kind of the latest record counted: `Ndp` (see [`RawEventKind`]).
    /// - `score`: 0 to 1; higher is more suspicious.
    /// - `category`: [`EventCategory::CredentialAccess`], never `None`.
    ///
    /// For `ManyClaimants` and `AddressDenial`, primary is that of the latest record counted.
    ///
    /// A sender can write another device's address, so an address in this detection is no proof of who sent it.
    ///
    /// Rules, thresholds and observation or learning periods belong to the engine.
    Ipv6AddressConflict = 64,
    /// Many files on SMB shares were rewritten, renamed or deleted, as when a
    /// host encrypts them over the network.
    ///
    /// Every producer follows this contract (only the host subject is checked
    /// by rule 15 of [`DetectionEvent::validate`]):
    ///
    /// | Field | Value |
    /// | --- | --- |
    /// | `detail` | [`Detail::RemoteFileEncryption`], carrying [`RemoteFileEncryptionDetail`] |
    /// | `target` | [`Target::Subject`] with [`PrimarySubject::Host`]; the source, role [`ThreatRole::Actor`]. The server, role [`ThreatRole::Target`], for `Server`, and for `SameNewSuffix` when no source accounts for most files |
    /// | `related_ips` | The servers, role [`EndpointRole::Destination`]; when primary is the server, the sources, role [`EndpointRole::Source`]. Latest first, at most [`MAX_RELATED_IPS`] |
    /// | `window` | From the start of the first to the end of the last record counted; when longer than 24 hours, only its last 24 hours |
    /// | `time` | When the engine sent the detection |
    /// | `sensor`, `origin` | Of the latest record; `origin` only when all records came from one channel |
    /// | `site` | The site the group was counted for |
    /// | `raw_event_kind` | `Smb` |
    /// | `score` | 0 to 1; higher is more suspicious |
    /// | `category` | [`EventCategory::Impact`], never `None` |
    ///
    /// Rules, thresholds and observation or learning periods belong to the engine.
    RemoteFileEncryption = 65,
    /// A host copied Windows credential stores over SMB, from or to a server,
    /// or asked a server to save registry keys remotely.
    ///
    /// Every producer follows this contract (only the host subject is checked
    /// by rule 15 of [`DetectionEvent::validate`]):
    ///
    /// | Field | Value |
    /// | --- | --- |
    /// | `detail` | [`Detail::CredentialStoreRead`], carrying [`CredentialStoreReadDetail`] |
    /// | `target` | [`Target::Subject`] with [`PrimarySubject::Host`]; the source, role [`ThreatRole::Actor`] |
    /// | `related_ips` | The servers, role [`EndpointRole::Destination`]. Latest first, at most [`MAX_RELATED_IPS`] |
    /// | `window` | From the start of the first to the end of the last record counted; when longer than 24 hours, only its last 24 hours |
    /// | `time` | When the engine sent the detection |
    /// | `sensor`, `origin` | Of the latest record; `origin` only when all records came from one channel |
    /// | `site` | The site the group was counted for |
    /// | `raw_event_kind` | `Smb`; `DceRpc` for a registry save alone |
    /// | `score` | 0 to 1; higher is more suspicious |
    /// | `category` | [`EventCategory::CredentialAccess`], never `None` |
    ///
    /// Rules, thresholds and observation or learning periods belong to the engine.
    CredentialStoreRead = 66,
    /// An internal host accepted a connection from an external address and,
    /// during that connection or shortly after it, opened a connection back.
    ///
    /// Every producer follows this contract (only the host subject is checked
    /// by rule 15 of [`DetectionEvent::validate`]):
    ///
    /// | Field | Value |
    /// | --- | --- |
    /// | `detail` | [`Detail::ReverseConnection`], carrying [`ReverseConnectionDetail`] |
    /// | `target` | [`Target::Subject`] with [`PrimarySubject::Host`]: the internal host that connected back, role [`ThreatRole::Actor`] |
    /// | `related_ips` | The external addresses, role [`EndpointRole::Destination`], at most [`MAX_RELATED_IPS`]. `peer` first, then `inbound_peer` if there is one, then the others of a grouped detection |
    /// | `window` | From the start of `inbound` to the start of `outbound`, in a grouped detection too. When longer than 24 hours, only its last 24 hours. Its end is always `outbound.start_time` |
    /// | `time` | When the engine sent the detection |
    /// | `sensor`, `origin` | Those of `outbound`, also when other connections covered came from another sensor or channel |
    /// | `site` | The site the connections were counted for |
    /// | `raw_event_kind` | `Conn` |
    /// | `score` | 0 to 1; higher is more suspicious |
    /// | `category` | [`EventCategory::CommandAndControl`], never `None` |
    ReverseConnection = 67,
}

/// The detail of a [`DetectionModel::ReverseConnection`] detection.
///
/// In a grouped detection, `peer` through `inbound_connections` describe the
/// highest-scoring peer not reported yet.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ReverseConnectionDetail {
    /// The external address of `outbound`.
    pub peer: IpAddr,
    /// The external address of `inbound` when it differs from `peer`, which
    /// happens only for IPv6 addresses of the same network; otherwise `None`.
    pub inbound_peer: Option<IpAddr>,
    /// The destination port of `outbound`.
    pub port: u16,
    /// The IP protocol number of `outbound`.
    pub proto: u8,
    /// The connection that the external address opened to the host.
    pub inbound: ReverseConnectionLeg,
    /// The connection that the host opened back. When a peer is reported again
    /// because data was exchanged later, the connection that exchanged data.
    pub outbound: ReverseConnectionLeg,
    /// How `outbound` went.
    pub result: ReverseConnectionResult,
    /// Nanoseconds from the end of `inbound` to the start of `outbound`;
    /// 0 when `outbound` started while `inbound` was still open.
    pub delay_ns: i64,
    /// Connections from the peer to the host in the same period of contact,
    /// `inbound` included.
    pub inbound_connections: u64,
    /// External peers in this grouped detection; 1 when it is not grouped.
    pub new_destinations: u64,
    /// Other peers to which this host recently connected back in the same way.
    /// The engine stops counting at a small number, so this is a lower bound.
    /// 0 means that it counted no other such peer. When `limit_reached` is true,
    /// 0 can also mean that the engine could not tell, so it does not show that
    /// this is unusual for the host.
    pub usual_reverse_connections: u64,
    /// External addresses that this host recently opened connections to;
    /// an estimate.
    pub opened_destinations: u64,
    /// When the engine first saw this host accept a connection from outside,
    /// as far as it remembers, in nanoseconds since the Unix epoch, UTC.
    pub host_accepting_since: i64,
    /// A limit kept the engine from remembering everything, so it is uncertain
    /// whether the connection is new or which inbound connection led to it.
    pub limit_reached: bool,
    /// The MITRE ATT&CK technique ID: `T1071` when data was exchanged and the
    /// sensor recognized the service of `outbound`, `T1095` when data was
    /// exchanged and it did not; empty when no data was exchanged.
    pub technique: String,
    /// This reports again something already reported, because it grew or went
    /// on; also true when data was exchanged with a peer reported earlier
    /// without data.
    pub repeated: bool,
    /// Detections of this model at this site dropped by the engine's output
    /// limit since the last one it sent for them.
    pub suppressed_detections: u64,
    /// Addresses omitted from `related_ips` because of the model's maximum
    /// (see its producer contract). An address omitted more than once can
    /// count more than once.
    pub truncated_related_ips: u64,
}

/// A connection leg of a [`ReverseConnectionDetail`].
///
/// `orig` is the side that opened this connection: the external address for
/// `inbound` and the host for `outbound`. A connection can span several records
/// and be seen by several sensors; `sensor` and `origin` say where it was captured.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ReverseConnectionLeg {
    /// The port of the side that opened the connection.
    pub orig_port: u16,
    /// The port of the side that received the connection.
    pub resp_port: u16,
    /// The IP protocol number.
    pub proto: u8,
    /// The service as in the `Conn` record, empty when not recognized.
    pub service: String,
    /// The earliest start, in nanoseconds since the Unix epoch, UTC.
    pub start_time: i64,
    /// The latest end, in nanoseconds since the Unix epoch, UTC.
    pub end_time: i64,
    /// Bytes sent by the side that opened the connection.
    pub orig_bytes: u64,
    /// Bytes sent by the side that received the connection.
    pub resp_bytes: u64,
    /// The sensor where the connection was captured.
    pub sensor: String,
    /// The capture channel of the connection.
    pub origin: CaptureOrigin,
}

/// The outcome of the outbound connection in a [`ReverseConnectionDetail`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReverseConnectionResult {
    /// No answer came.
    Unanswered,
    /// The peer refused.
    Refused,
    /// Established, but at most one side sent data.
    Connected,
    /// Both sides sent data.
    DataExchanged,
}

/// One entry per SMB server address.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SmbServer {
    /// The server address.
    pub address: IpAddr,
    /// Of the files counted, those at this server: lost files in
    /// [`RemoteFileEncryptionDetail`], files read or written in [`CredentialStoreReadDetail`].
    pub files: u64,
    /// The sensor of the latest record counted at this server.
    pub sensor: String,
}

/// A file used as an example in a [`RemoteFileEncryptionDetail`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RenamedFile {
    /// The share path, as in [`RemoteFileEncryptionDetail::shares`].
    pub share: String,
    /// The name with its path inside the share, as in the record.
    pub name: String,
    /// The new name, or that of the file written in its place; `None` if the
    /// name stayed or no new name is known.
    pub new_name: Option<String>,
}

/// The detail of a [`DetectionModel::RemoteFileEncryption`] detection.
///
/// List limits and field relationships are producer obligations, not checked by
/// [`DetectionEvent::validate`]. `lost_files`, `written_files` and the byte
/// counts cover the event's window. A number in `counts` covers its basis's time
/// span, so it can be smaller. Here and in `servers`, "most files first" counts
/// lost files.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RemoteFileEncryptionDetail {
    /// Every basis met, each once, in enum order. `HighBaseline` always stands alone.
    pub bases: Vec<RemoteFileEncryptionBasis>,
    /// Distinct files that were there before and were renamed, deleted or had
    /// content overwritten or cut off.
    pub lost_files: u64,
    /// The number judged for each of `bases`, in the same order. With
    /// `HighBaseline`, instead names the bases that would have been met without
    /// the usual level, in enum order; `usual_level` belongs to the first of those.
    pub counts: Vec<(RemoteFileEncryptionBasis, u64)>,
    /// Files newly created and still there.
    pub written_files: u64,
    /// Servers, most files first, at most 64.
    pub servers: Vec<SmbServer>,
    /// Sources, most files first, at most 16.
    pub sources: Vec<IpAddr>,
    /// Share paths as in the record, most files first, at most 16.
    pub shares: Vec<String>,
    /// `SameNewSuffix` only: the suffix the files got, as one of them has it.
    pub new_suffix: Option<String>,
    /// Some of the files, at most 16.
    pub examples: Vec<RenamedFile>,
    /// Bytes the sources read from files of the shares.
    pub read_bytes: u64,
    /// Bytes the sources wrote to files of the shares.
    pub written_bytes: u64,
    /// The highest count the engine takes as usual here, for the first of
    /// `bases`; for `HighBaseline`, for the first basis in `counts`. `None`
    /// when the engine has no usual level.
    pub usual_level: Option<u64>,
    /// Days on which `usual_level` rests.
    pub history_days: u32,
    /// The account with most lost files, counted as in `lost_files`; `None`
    /// when the records show none. Only `name`, `form`, `domain` and `last`
    /// (when last seen) are filled. Counts are 0, `correct_credential_at` is
    /// `None` and `possibly_correct` is false.
    pub account: Option<AuthAccount>,
    /// Servers left out of `servers`.
    pub truncated_servers: u64,
    /// This reports again something already reported, because it grew or went on.
    pub repeated: bool,
    /// Detections of this model at this site that the engine's output limit
    /// dropped since the last one it sent for them.
    pub suppressed_detections: u64,
    /// Addresses left out of `related_ips` because of its limit.
    pub truncated_related_ips: u64,
}

/// The basis of a [`RemoteFileEncryptionDetail`].
///
/// A file is rewritten when its content was overwritten or cut off, or when it
/// is gone and another file was newly written. Each variant says what its number
/// in [`RemoteFileEncryptionDetail::counts`] counts.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum RemoteFileEncryptionBasis {
    /// One source rewrote many files within minutes; counts rewritten files.
    Burst,
    /// One source rewrote many files within an hour; counts rewritten files.
    Hour,
    /// One source rewrote many files within a day; counts rewritten files.
    Day,
    /// One source made many files disappear or change within a day, rewritten
    /// or not; counts lost files. This can be moving or deleting and does not
    /// say that they were encrypted.
    Mass,
    /// Many files got the same new suffix; counts files with it.
    SameNewSuffix,
    /// Several sources together rewrote many files of one share; counts rewritten files.
    Server,
    /// One source read and overwrote several very large files; counts those files.
    HugeFiles,
    /// Many files, but not more than usual for this source and share; something
    /// to check, not an attack. Stands alone in `bases`; `counts` instead lists
    /// the bases that would have been met without the usual level, in enum
    /// order, and `usual_level` belongs to the first of those.
    HighBaseline,
}

/// The detail of a [`DetectionModel::CredentialStoreRead`] detection.
///
/// List limits are producer obligations, not checked by [`DetectionEvent::validate`].
/// The file and byte counts cover the event's window. Here and in `servers`,
/// "most files first" counts files read or written.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CredentialStoreReadDetail {
    /// Servers, most files first, at most 64.
    pub servers: Vec<SmbServer>,
    /// The share path of the latest file counted; empty if unknown or no file was counted.
    pub share: String,
    /// Names with paths inside the share, at most 16; empty for a registry save alone.
    pub files: Vec<String>,
    /// Saving registry keys was requested; records show neither which key nor
    /// whether the request was accepted.
    pub registry_save: bool,
    /// Bytes read from the files counted.
    pub read_bytes: u64,
    /// Bytes written to the files counted.
    pub written_bytes: u64,
    /// The account of the latest record counted; `None` when the records show
    /// none. Only `name`, `form`, `domain` and `last` (when last seen) are filled.
    /// Counts are 0, `correct_credential_at` is `None` and `possibly_correct` is false.
    pub account: Option<AuthAccount>,
    /// Earlier days on which the engine saw this source do the same with this server.
    pub previous_days: u32,
    /// Servers left out of `servers`.
    pub truncated_servers: u64,
    /// This reports again something already reported, because it grew or went on.
    pub repeated: bool,
    /// Detections of this model at this site that the engine's output limit
    /// dropped since the last one it sent for them.
    pub suppressed_detections: u64,
    /// Addresses left out of `related_ips` because of its limit.
    pub truncated_related_ips: u64,
}

/// One entry per address, port and authentication protocol.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AuthServer {
    /// The server address.
    pub ip: IpAddr,
    /// The server port.
    pub port: u16,
    /// The authentication protocol.
    pub protocol: AuthProtocol,
    /// Everything counted at this server came over UDP. A sender can write another device's address, so an address is no proof of who sent it.
    pub udp: bool,
    /// The sensor of the latest record counted at this server.
    pub sensor: String,
    /// Of the counted failures, those at this server.
    pub failures: u64,
}

/// An account as written in a record; different name forms are different accounts, even if they may belong to one person.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AuthAccount {
    /// The account name as in the record, at most 256 bytes.
    pub name: String,
    /// How the record wrote the name.
    pub form: AccountForm,
    /// The domain or realm, if present; `None` for a distinguished name.
    pub domain: Option<String>,
    /// Attempts answered with "wrong password".
    pub wrong_password: u64,
    /// Attempts answered with "account locked".
    pub locked: u64,
    /// Attempts answered with "no such account".
    pub unknown: u64,
    /// The latest attempt counted. Time is nanoseconds since the Unix epoch, UTC.
    pub last: i64,
    /// When a logon with valid credentials was seen; these can be a certificate, not only a password. Time is nanoseconds since the Unix epoch, UTC.
    pub correct_credential_at: Option<i64>,
    /// An answer was seen that some servers give only for valid credentials.
    pub possibly_correct: bool,
}

/// A network link as a sensor sees it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SegmentRef {
    /// The sensor that sees this link.
    pub sensor: String,
    /// As in `DetectionOrigin`.
    pub input_port: String,
    /// As in `DetectionOrigin`.
    pub channel_vlan: Option<u16>,
    /// The VLAN of the traffic itself.
    pub vlan: Option<u16>,
}

/// The detail of a [`DetectionModel::NetworkPasswordSpray`] detection.
///
/// List limits and the remaining producer contract are not checked by
/// [`DetectionEvent::validate`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NetworkPasswordSprayDetail {
    /// Distinct accounts with a failure.
    pub accounts: u64,
    /// Accounts, at most 64; those with `correct_credential_at` first, then those with the most failures.
    pub account_list: Vec<AuthAccount>,
    /// Servers, at most 64; one entry per address, port and protocol, ordered by most failures.
    pub servers: Vec<AuthServer>,
    /// Attempts answered with "wrong password" or "account locked".
    pub failures: u64,
    /// Failures whose account the records do not show.
    pub unattributed_failures: u64,
    /// The source's own usual value of the number judged; `None` if not used.
    pub usual_level: Option<f64>,
    /// Days that `usual_level` rests on.
    pub history_days: u32,
    /// Share of the accounts that failed only a few times each, 0 to 1.
    pub low_per_account_share: f64,
    /// For `Prefix`, the first address of the IPv6 /64; otherwise `None`.
    pub prefix: Option<IpAddr>,
    /// Accounts omitted from `account_list`.
    pub truncated_accounts: u64,
    /// Servers omitted from `servers`.
    pub truncated_servers: u64,
    /// Why the engine reported this detection.
    pub basis: NetworkPasswordSprayBasis,
    /// Reports again something already reported, because it grew, changed or went on.
    pub repeated: bool,
    /// Detections of this model dropped by the engine's output limit since the last one sent.
    pub suppressed_detections: u64,
    /// Related IPs omitted because of [`MAX_RELATED_IPS`].
    pub truncated_related_ips: u64,
}

/// The detail of a [`DetectionModel::NetworkPasswordGuessing`] detection.
///
/// List limits and the remaining producer contract are not checked by
/// [`DetectionEvent::validate`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NetworkPasswordGuessingDetail {
    /// More than 1 only for `NameForms` and `Grouped`.
    pub accounts: u64,
    /// Accounts, at most 64; those with `correct_credential_at` first, then those with the most failures.
    pub account_list: Vec<AuthAccount>,
    /// Servers, at most 64; one entry per address, port and protocol, ordered by most failures.
    pub servers: Vec<AuthServer>,
    /// Attempts answered with "wrong password" or "account locked".
    pub failures: u64,
    /// Distinct sources of the failures.
    pub sources: u64,
    /// The first "account locked" answer. Time is nanoseconds since the Unix epoch, UTC.
    pub locked_at: Option<i64>,
    /// Looks like a client that keeps sending an old password.
    pub stale: bool,
    /// Whether all attempts sent one password; None if the records do not show it.
    pub same_password: Option<bool>,
    /// The last successful logon before the failures that the engine remembers. Time is nanoseconds since the Unix epoch, UTC.
    pub last_success_before: Option<i64>,
    /// Failures per hour.
    pub per_hour: f64,
    /// Accounts omitted from `account_list`.
    pub truncated_accounts: u64,
    /// Servers omitted from `servers`.
    pub truncated_servers: u64,
    /// Why the engine reported this detection.
    pub basis: NetworkPasswordGuessingBasis,
    /// Reports again something already reported, because it grew, changed or went on.
    pub repeated: bool,
    /// Detections of this model dropped by the engine's output limit since the last one sent.
    pub suppressed_detections: u64,
    /// Related IPs omitted because of [`MAX_RELATED_IPS`].
    pub truncated_related_ips: u64,
}

/// The detail of a [`DetectionModel::AccountEnumeration`] detection.
///
/// List limits and the remaining producer contract are not checked by
/// [`DetectionEvent::validate`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AccountEnumerationDetail {
    /// Distinct names counted.
    pub names: u64,
    /// Of them, those answered with "no such account".
    pub unknown_names: u64,
    /// Of them, those whose answer shows that the account exists, without a logon after it.
    pub existing_names: u64,
    /// Accounts, at most 64; those with `correct_credential_at` first, then those with the most failures.
    pub account_list: Vec<AuthAccount>,
    /// Servers, at most 64; one entry per address, port and protocol, ordered by most failures.
    pub servers: Vec<AuthServer>,
    /// The source's own usual value of the number judged; `None` if not used.
    pub usual_level: Option<f64>,
    /// Days that `usual_level` rests on.
    pub history_days: u32,
    /// For `Prefix`, the first address of the IPv6 /64; otherwise `None`.
    pub prefix: Option<IpAddr>,
    /// Accounts omitted from `account_list`.
    pub truncated_accounts: u64,
    /// Servers omitted from `servers`.
    pub truncated_servers: u64,
    /// Why the engine reported this detection.
    pub basis: AccountEnumerationBasis,
    /// Reports again something already reported, because it grew, changed or went on.
    pub repeated: bool,
    /// Detections of this model dropped by the engine's output limit since the last one sent.
    pub suppressed_detections: u64,
    /// Related IPs omitted because of [`MAX_RELATED_IPS`].
    pub truncated_related_ips: u64,
}

/// A service ticket received by an account.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RequestedServiceTicket {
    /// The service name (SPN), as in the record.
    pub name: String,
    /// The ticket encryption type, as Kerberos numbers it; 0 if the record has none.
    pub encryption_type: i32,
    /// When the account first received it, among the tickets counted. Time is nanoseconds since the Unix epoch, UTC.
    pub first: i64,
}

/// The detail of a [`DetectionModel::NetworkKerberoasting`] detection.
///
/// List limits and the remaining producer contract are not checked by
/// [`DetectionEvent::validate`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NetworkKerberoastingDetail {
    /// The account name as in the record.
    pub account: String,
    /// The Kerberos realm, if present.
    pub realm: Option<String>,
    /// Distinct services counted.
    pub services: u64,
    /// The requested service tickets, at most 64.
    pub service_list: Vec<RequestedServiceTicket>,
    /// Of `services`, those with an RC4 ticket.
    pub weak_services: u64,
    /// Services left out of `service_list`.
    pub truncated_services: u64,
    /// The source addresses that received the tickets, at most 64.
    pub sources: Vec<IpAddr>,
    /// The ticket servers, at most 64; one entry per address, port and protocol, with `failures` set to 0.
    pub servers: Vec<AuthServer>,
    /// Servers omitted from `servers`.
    pub truncated_servers: u64,
    /// Why the engine reported this detection.
    pub basis: NetworkKerberoastingBasis,
    /// Reports again something already reported, because it grew, changed or went on.
    pub repeated: bool,
    /// Detections of this model dropped by the engine's output limit since the last one sent.
    pub suppressed_detections: u64,
    /// Related IPs omitted because of [`MAX_RELATED_IPS`].
    pub truncated_related_ips: u64,
}

/// The detail of a [`DetectionModel::AsRepRoasting`] detection.
///
/// List limits and the remaining producer contract are not checked by
/// [`DetectionEvent::validate`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AsRepRoastingDetail {
    /// The Kerberos realm, if present.
    pub realm: Option<String>,
    /// Distinct accounts with such a reply.
    pub accounts: u64,
    /// Accounts, at most 64; those with `correct_credential_at` first, then those with the most failures.
    pub account_list: Vec<AuthAccount>,
    /// The encryption types of the replies' encrypted part, each once, as Kerberos numbers them.
    pub encryption_types: Vec<i32>,
    /// The ticket servers, at most 64; one entry per address, port and protocol, with `failures` set to 0.
    pub servers: Vec<AuthServer>,
    /// Accounts of the realm that the engine saw receive a ticket.
    pub realm_accounts: u64,
    /// Of them, those that received one without pre-authentication.
    pub realm_without_preauth: u64,
    /// Accounts omitted from `account_list`.
    pub truncated_accounts: u64,
    /// Servers omitted from `servers`.
    pub truncated_servers: u64,
    /// Why the engine reported this detection.
    pub basis: AsRepRoastingBasis,
    /// Reports again something already reported, because it grew, changed or went on.
    pub repeated: bool,
    /// Detections of this model dropped by the engine's output limit since the last one sent.
    pub suppressed_detections: u64,
    /// Related IPs omitted because of [`MAX_RELATED_IPS`].
    pub truncated_related_ips: u64,
}

/// A router or `DHCPv6` server learned on a network link.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LearnedRouter {
    /// The router or `DHCPv6` server role.
    pub role: RouterRole,
    /// The IPv6 address, if known.
    pub address: Option<Ipv6Addr>,
    /// The Ethernet MAC address, if known.
    pub mac: Option<[u8; 6]>,
    /// The `DHCPv6` server identifier, if known.
    pub duid: Option<Vec<u8>>,
    /// The advertised or handed-out DNS servers.
    pub dns_servers: Vec<Ipv6Addr>,
    /// The network link as seen by the sensor.
    pub segment: SegmentRef,
}

/// The detail of a [`DetectionModel::RogueIpv6Router`] detection.
///
/// List limits and the remaining producer contract are not checked by
/// [`DetectionEvent::validate`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RogueIpv6RouterDetail {
    /// The router or `DHCPv6` server role.
    pub role: RouterRole,
    /// The router's or server's link-local address.
    pub address: Option<Ipv6Addr>,
    /// The sender MAC address from the Ethernet header.
    pub mac: Option<[u8; 6]>,
    /// The MAC address from the advertisement's source link-layer address option.
    pub option_mac: Option<[u8; 6]>,
    /// The `DHCPv6` server identifier.
    pub duid: Option<Vec<u8>>,
    /// The network links where the router or server was seen, at most 64.
    pub segments: Vec<SegmentRef>,
    /// The total number of segments.
    pub segments_total: u64,
    /// Advertised prefixes with their lengths.
    pub prefixes: Vec<(Ipv6Addr, u8)>,
    /// The advertised or handed-out DNS servers, at most 64.
    pub dns_servers: Vec<Ipv6Addr>,
    /// The DNS servers the engine previously knew for this router or server.
    pub known_dns_servers: Vec<Ipv6Addr>,
    /// The advertisement's M flag.
    pub managed: bool,
    /// The advertisement's O flag.
    pub other_config: bool,
    /// The router lifetime in seconds; `None` if not from an advertisement.
    pub router_lifetime: Option<u16>,
    /// The target of the redirect, if present.
    pub redirect_target: Option<Ipv6Addr>,
    /// Distinct senders; for Flood.
    pub senders: u64,
    /// The learned routers and servers for `Learned`, otherwise empty; at most 256.
    pub learned: Vec<LearnedRouter>,
    /// The total number of learned routers and servers.
    pub learned_total: u64,
    /// Why the engine reported this detection.
    pub basis: RogueIpv6RouterBasis,
    /// Reports again something already reported, because it grew, changed or went on.
    pub repeated: bool,
    /// Detections of this model dropped by the engine's output limit since the last one sent.
    pub suppressed_detections: u64,
    /// Related IPs omitted because of [`MAX_RELATED_IPS`].
    pub truncated_related_ips: u64,
}

/// The detail of a [`DetectionModel::Ipv6AddressConflict`] detection.
///
/// List limits and the remaining producer contract are not checked by
/// [`DetectionEvent::validate`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)] // Independent wire flags describe simultaneous observations.
pub struct Ipv6AddressConflictDetail {
    /// The claimed address.
    pub address: Ipv6Addr,
    /// The MAC that used it before, if one.
    pub owner_mac: Option<[u8; 6]>,
    /// The claiming MAC; for `ManyClaimants` and `AddressDenial`, the last one that claimed.
    pub claiming_mac: [u8; 6],
    /// All addresses the detection covers, at most 64.
    pub addresses: Vec<Ipv6Addr>,
    /// The total number of covered addresses.
    pub addresses_total: u64,
    /// Claims counted against the owner.
    pub claims: u64,
    /// The owner's claims after the first of them.
    pub owner_claims_after: u64,
    /// The address is that of a known router.
    pub is_router: bool,
    /// The address is that of a known DNS server.
    pub is_dns_server: bool,
    /// A counted advertisement had the Override flag.
    pub override_seen: bool,
    /// The claiming MAC is in a range reserved for VRRP or HSRP.
    pub virtual_mac: bool,
    /// Several networks look like one segment, as when a mirror removes VLAN tags.
    pub mixed_segment: bool,
    /// The network link as seen by the sensor.
    pub segment: SegmentRef,
    /// Why the engine reported this detection.
    pub basis: Ipv6AddressConflictBasis,
    /// Reports again something already reported, because it grew, changed or went on.
    pub repeated: bool,
    /// Detections of this model dropped by the engine's output limit since the last one sent.
    pub suppressed_detections: u64,
    /// Related IPs omitted because of [`MAX_RELATED_IPS`].
    pub truncated_related_ips: u64,
}

/// The authentication protocol of a network record.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum AuthProtocol {
    /// Kerberos authentication.
    Kerberos,
    /// `LdapSimple` authentication.
    LdapSimple,
    /// `LdapNtlm` authentication.
    LdapNtlm,
    /// `HttpNtlm` authentication.
    HttpNtlm,
    /// NTLM authentication over any SMB version.
    SmbNtlm,
}

/// How a record wrote an account name.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum AccountForm {
    /// A name with or without a domain, such as `DOMAIN\name`, or a Kerberos name and realm.
    Sam,
    /// A name in `name@domain` form.
    Upn,
    /// An LDAP distinguished name, whole in `name`; `domain` is `None`.
    Dn,
}

/// The role of an IPv6 sender.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum RouterRole {
    /// An IPv6 router.
    Router,
    /// A `DHCPv6` server.
    Dhcpv6Server,
}

/// The reason for a [`NetworkPasswordSprayDetail`] detection.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum NetworkPasswordSprayBasis {
    /// Many accounts within minutes.
    Burst,
    /// Many accounts within an hour.
    Hour,
    /// Many accounts within a day.
    Day,
    /// Addresses of one IPv6 /64 counted together.
    Prefix,
    /// Many failures without a known account.
    Unattributed,
    /// Many accounts, but not more than usual for this source; something to check, not an attack.
    HighBaseline,
}

/// The reason for a [`NetworkPasswordGuessingDetail`] detection.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum NetworkPasswordGuessingBasis {
    /// Failures within an hour.
    Hour,
    /// Failures within a day.
    Day,
    /// Names beginning alike but differing in form or domain, counted together; this does not say they are one person.
    NameForms,
    /// One account, from all sources together.
    AllSources,
    /// Further accounts of a source, reported as one.
    Grouped,
}

/// The reason for a [`AccountEnumerationDetail`] detection.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum AccountEnumerationBasis {
    /// Names within an hour.
    Hour,
    /// Names within a day.
    Day,
    /// Addresses of one IPv6 /64 counted together.
    Prefix,
    /// Many names, but not more than usual for this source; something to check, not an attack.
    HighBaseline,
}

/// The reason for a [`NetworkKerberoastingDetail`] detection.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum NetworkKerberoastingBasis {
    /// RC4 tickets for services new to the account.
    WeakTickets,
    /// Tickets for many services new to the account.
    NewServices,
    /// Tickets for many web and database services new to the account, counted apart.
    NewWebAndSqlServices,
    /// Tickets requested by account name instead of service name.
    AccountNames,
    /// A service ticket issued directly in an AS exchange.
    TicketWithoutTgt,
    /// One RC4 ticket for a service whose other tickets use AES.
    SingleWeakTicket,
}

/// The reason for a [`AsRepRoastingDetail`] detection.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum AsRepRoastingBasis {
    /// One account.
    Account,
    /// Several accounts from one source.
    Several,
    /// A realm that seems not to require pre-authentication, reported once instead of each account; something to check, not an attack.
    WholeRealm,
}

/// The reason for a [`RogueIpv6RouterDetail`] detection.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum RogueIpv6RouterBasis {
    /// A message of the kind attack tools send.
    ToolLike,
    /// A DNS server new for a known router or server.
    NewDns,
    /// A known router's lifetime keeps changing between zero and nonzero.
    LifetimeFlapping,
    /// An unknown router or server.
    Unknown,
    /// A known router's new prefix or changed M or O flag.
    ContentChanged,
    /// An unknown router that advertises only a prefix.
    LocalOnly,
    /// A suspicious redirect.
    Redirect,
    /// A `DHCPv6` server learned later than the segment's routers.
    LateServer,
    /// Two servers answered one request.
    TwoServers,
    /// Many unknown routers in a short time.
    Flood,
    /// What the engine has learned, for the operator to check; not an attack.
    Learned,
}

/// The reason for a [`Ipv6AddressConflictDetail`] detection.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Ipv6AddressConflictBasis {
    /// Another device keeps claiming the address while the owner claims it too.
    Contested,
    /// Two devices claimed it in turn.
    Alternating,
    /// The address of a router or DNS server moved to another device.
    Taken,
    /// Many MACs claimed one address.
    ManyClaimants,
    /// Checks whether an address is free were answered or repeated by another device, so that hosts give the address up.
    AddressDenial,
}

/// A detection: what a detection model found, about which target, and why.
///
/// Decoding never checks the rules [`validate`](Self::validate) states: every
/// decodable event is delivered as is. The endpoints call `validate`, the
/// engine before sending and `REview` after receiving, so that a receiver can
/// log and skip one bad event without failing the rest.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DetectionEvent {
    /// The detection's time.
    ///
    /// For a [`Target::RawEvent`] this must be the raw event's time, the
    /// Giganto key timestamp, the same value as that target's `time`, even
    /// when the detection is made later or from historical data;
    /// [`validate`](Self::validate) rejects any other value (rule 7), and a
    /// receiver skips the event.
    #[serde(with = "jiff::fmt::serde::timestamp::nanosecond::required")]
    pub time: jiff::Timestamp,
    /// The sensor the detection's raw events came from, if one.
    ///
    /// For a [`DetectionModel::ScenarioMatch`] or
    /// [`DetectionModel::PolicyScenarioMatch`] detection, it is the sensor of
    /// the raw event that triggered the detection, also when other raw events
    /// it covers came from other sensors.
    ///
    /// For [`DetectionModel::PeriodicConnections`],
    /// [`DetectionModel::LargeOutboundTransfer`], [`DetectionModel::NewDestinationUpload`],
    /// [`DetectionModel::RemoteExecutionFirstSeen`], [`DetectionModel::RemoteAdminFirstSeen`]
    /// and [`DetectionModel::RemoteAdminFanOut`], it is the latest record's sensor,
    /// also when other records came from other sensors.
    ///
    /// For [`DetectionModel::ReverseConnection`], it is `outbound.sensor`,
    /// also when other connections covered came from other sensors.
    ///
    /// For a [`PrimarySubject::Endpoint`] subject, or a [`Target::RawEvent`]
    /// whose body has a host header, it is the endpoint id as a lowercase
    /// hyphenated UUID string, whichever sensor the underlying raw events
    /// were read from ([`validate`](Self::validate) rules 11 and 12).
    ///
    /// A [`PrimarySubject::Host`] event whose `sensor` is a registered
    /// endpoint id, such as a [`DetectionModel::PasswordSpray`],
    /// [`DetectionModel::Kerberoasting`] or [`DetectionModel::RoastedAccountLogon`]
    /// detection, is a detection about that
    /// endpoint, and the receiver applies rule 13 to it.
    pub sensor: Option<String>,
    /// The model that made the detection.
    pub detection_model: DetectionModel,
    /// The kind of the raw events the detection covers.
    ///
    /// For [`DetectionModel::RemoteAdminFirstSeen`] and
    /// [`DetectionModel::RemoteAdminFanOut`], it is the latest connection's
    /// record kind, also when the detection covers records of other kinds.
    pub raw_event_kind: RawEventKind,
    /// The MITRE tactic; `None` when the model has no assigned tactic. That of
    /// a [`DetectionModel::ScenarioMatch`] detection is assigned by the
    /// customer's scenario, not by the model.
    pub category: Option<EventCategory>,
    /// What the detection is about.
    pub target: Target,
    /// How suspicious the detection is; higher is more suspicious.
    ///
    /// For a [`DetectionModel::ScenarioMatch`] or
    /// [`DetectionModel::PolicyScenarioMatch`] detection, it is only the ratio
    /// of what was counted to the scenario's threshold.
    pub score: f64,
    /// The model-specific detail.
    pub detail: Detail,
    /// The capture channel of the detection's raw events, when tracked by its
    /// model. `sensor` names its sensor.
    ///
    /// This is a contract for producers; [`validate`](Self::validate) does not
    /// check it.
    ///
    /// - For [`DetectionModel::ReverseConnection`], it is the channel of
    ///   `outbound`, also when other connections covered came from another
    ///   sensor or channel.
    /// - For any other [`Target::Subject`], it is `Some` only when every raw event the
    ///   detection covers came from the same sensor and the same channel, and
    ///   `sensor` names that sensor. It is `None` when channels are mixed.
    /// - It is `None` when `sensor` is absent or is not a network sensor, as in
    ///   [`DetectionModel::EndpointTelemetryGap`], where it is an endpoint id.
    /// - It is `None` for models that do not track the channel of the raw
    ///   events they group: the time-series and clustering models with a
    ///   [`Target::Subject`].
    /// - For a [`Target::RawEvent`], it is `None`. The body's own `origin`, a
    ///   [`CaptureOrigin`](super::raw_event::CaptureOrigin), names the channel.
    pub origin: Option<DetectionOrigin>,
    /// The site the detection belongs to, if it is known: the token of a site
    /// in the [`SiteMap`](super::SiteMap) the engine received.
    ///
    /// This is a contract for producers; [`validate`](Self::validate) does not
    /// check it.
    ///
    /// | Detection | `site` |
    /// | --- | --- |
    /// | About one network raw event | The site of that record |
    /// | Detection from network records that groups raw events, other than a time series detection | The site the group was counted for. It can be present while `origin` is `None` because channels of one site are mixed |
    /// | Time series detection whose subject is not a cluster | The policy's site in effect at the end of the window. `None` when the map has no such policy |
    /// | [`DetectionModel::SourceConcentratedOutlier`] | The site it was counted for |
    /// | Detection whose subject is a cluster | `None` |
    /// | Detection from host records or about an endpoint | `None` |
    /// | Any detection when the site is unknown or the engine has received no map | `None` |
    pub site: Option<String>,
}

/// The part of a capture channel that a [`DetectionEvent`]'s `sensor` does not
/// name.
///
/// The sensor, `input_port` and `channel_vlan` together identify a capture
/// channel. Both fields mean the same as in
/// [`CaptureOrigin`](super::raw_event::CaptureOrigin).
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub struct DetectionOrigin {
    /// The device name of the sensor's input port, e.g. `0000:3b:00.0`. Empty
    /// when there is none, as for imported data.
    pub input_port: String,
    /// The ID of the outermost VLAN tag when the sensor reads that tag as a
    /// channel tag, else `None`.
    pub channel_vlan: Option<u16>,
}

/// What a [`DetectionEvent`] is about.
// `RawEvent` carries a whole raw event body and is the larger variant by
// design; boxing it would change the public field type the schema fixes.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Target {
    /// A single raw event, identified by its time together with the event's
    /// `raw_event_kind` and `sensor`.
    RawEvent {
        /// The raw event's time, the Giganto key timestamp. The header's
        /// [`DetectionEvent::time`] must carry the same value.
        #[serde(with = "jiff::fmt::serde::timestamp::nanosecond::required")]
        time: jiff::Timestamp,
        /// The raw event itself.
        body: RawEventBody,
    },
    /// A subject observed across raw events.
    Subject {
        /// The subject the detection is about.
        primary: PrimarySubject,
        /// Other IPs involved, at most [`MAX_RELATED_IPS`].
        related_ips: Vec<RelatedIp>,
        /// The times of the raw events the detection covers.
        ///
        /// For a [`DetectionModel::ScenarioMatch`] or
        /// [`DetectionModel::PolicyScenarioMatch`] detection, the start can be
        /// later than the first of them: the window is no longer than the
        /// scenario's time window.
        /// For periodic connections it runs between the first and last check-in
        /// starts. For transfers it is the span judged, ending no later than
        /// the detection time. For remote administration it runs from the first
        /// connection start to the last record end. For all six models, when
        /// the window is longer than 24 hours, only its last 24 hours are kept.
        /// For [`DetectionModel::ReverseConnection`], it runs from
        /// `inbound.start_time` to `outbound.start_time`, in a grouped detection
        /// too. When longer than 24 hours, only its last 24 hours are kept;
        /// its end is always `outbound.start_time`.
        window: TimeWindow,
    },
}

/// The subject a [`Target::Subject`] is about.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum PrimarySubject {
    /// A host.
    Host {
        /// The host's address.
        ip: IpAddr,
        /// Whether the host causes or suffers the threat.
        role: ThreatRole,
    },
    /// A cluster of a clustering model.
    Cluster {
        /// The clustering model's id.
        clustering_model: u32,
        /// The cluster's id within that model.
        cluster_id: u32,
    },
    /// The sensor named by the event's `sensor`.
    Sensor,
    /// A customer network.
    ///
    /// Of the time-series detection models, only
    /// [`DetectionModel::TimeOfWeekDeviation`] has such a subject.
    Network {
        /// The customer's id.
        customer: u32,
        /// The network's name as stored, never the encoded form a time series
        /// ID carries.
        name: String,
        /// Whether the network causes or suffers the threat.
        role: ThreatRole,
    },
    /// One endpoint, a host running Clumit Endpoint, that the detection is
    /// about.
    ///
    /// The event's `sensor` must be the endpoint id, as a lowercase
    /// hyphenated UUID string ([`DetectionEvent::validate`] rule 11).
    ///
    /// `ips`, `default_route_ip` and `net_state_source` are copied unchanged,
    /// with no filtering or reordering, from the host header
    /// ([`EndpointHeader`]) of the bundled raw event with the latest raw
    /// event time, ties going to the one the engine received last. When no
    /// bundled raw event has a header, the detection model's own
    /// specification decides the values, and failing that they are an empty
    /// list, `None` and [`NetStateSource::Unknown`].
    Endpoint {
        /// The endpoint's id, [`EndpointHeader::endpoint_id`].
        endpoint_id: Uuid,
        /// The endpoint's addresses, [`EndpointHeader::ips`]; not capped.
        ips: Vec<IpAddr>,
        /// The endpoint's default route address,
        /// [`EndpointHeader::default_route_ip`].
        default_route_ip: Option<IpAddr>,
        /// How the endpoint's network state was obtained,
        /// [`EndpointHeader::net_state_source`].
        net_state_source: NetStateSource,
        /// Whether the endpoint is the actor or the target of the threat.
        role: ThreatRole,
    },
}

/// An IP related to a detection, with the endpoint role it was observed in.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RelatedIp {
    /// The address.
    pub ip: IpAddr,
    /// Whether the address was the observed source or destination.
    pub role: EndpointRole,
}

/// A closed range of times, both ends included.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TimeWindow {
    /// The earliest time in the range.
    #[serde(with = "jiff::fmt::serde::timestamp::nanosecond::required")]
    pub start: jiff::Timestamp,
    /// The latest time in the range.
    #[serde(with = "jiff::fmt::serde::timestamp::nanosecond::required")]
    pub end: jiff::Timestamp,
}

/// The model's interpretation of a primary subject's part in a threat.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ThreatRole {
    /// The subject causes the threat.
    Actor,
    /// The subject suffers the threat.
    Target,
}

/// A fact read from a raw event: which endpoint of the connection an IP was.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EndpointRole {
    /// The observed source of the connection.
    Source,
    /// The observed destination of the connection.
    Destination,
}

/// The model-specific detail of a [`DetectionEvent`], one variant per
/// [`DetectionModel`] with the same name.
///
/// Bincode uses the declaration position as the tag, independently of the model
/// number. Model number 9 is unused. Removing its detail lowered every later
/// tag by one relative to the preceding encoding; a detail tag need not equal
/// its model number. The seven account-attack and IPv6 detail tags are one
/// lower than their model numbers.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Detail {
    WatchlistMatch(WatchlistMatchDetail),
    CryptocurrencyMiningPool(CryptocurrencyMiningPoolDetail),
    LockyRansomware,
    SuspiciousTlsTraffic,
    PortScan(PortScanDetail),
    MultiHostPortScan(MultiHostPortScanDetail),
    ExternalDdos(ExternalDdosDetail),
    RdpBruteForce(RdpBruteForceDetail),
    FtpBruteForce(FtpBruteForceDetail),
    RepeatedHttpSessions(RepeatedHttpSessionsDetail),
    FtpPlainText,
    LdapPlainText,
    NonBrowser,
    TorExitNode,
    DomainGenerationAlgorithm,
    DnsCovertChannel,
    UnusualDestinationPattern(UnusualDestinationPatternDetail),
    LabelDbMatch(LabelDbMatchDetail),
    FarOutlier(FarOutlierDetail),
    WindowOutlier(WindowOutlierDetail),
    EtSignature(SignatureMatchDetail),
    EtPolicySignature(SignatureMatchDetail),
    SigmaSignature(SignatureMatchDetail),
    ArpDhcpMismatch(ArpDhcpMismatchDetail),
    RogueDhcpServer(RogueDhcpServerDetail),
    ThreatFeedMatch(IndicatorMatchDetail),
    AgenticAttackSignature(SignatureMatchDetail),
    AgenticAttackIndicator(IndicatorMatchDetail),
    HostLogonBruteForce(HostLogonBruteForceDetail),
    PasswordSpray(PasswordSprayDetail),
    DefenderAlert(DefenderAlertDetail),
    Kerberoasting(KerberoastingDetail),
    HostStateChange(HostStateChangeDetail),
    EndpointTelemetryGap(EndpointTelemetryGapDetail),
    RepeatedOutlier(RepeatedOutlierDetail),
    SourceConcentratedOutlier(SourceConcentratedOutlierDetail),
    ClusterNovelty(ClusterNoveltyDetail),
    ClusterInflowSurge(ClusterInflowSurgeDetail),
    EndpointVerdict(EndpointVerdictDetail),
    CustomerFirstSeenBinary(CustomerFirstSeenBinaryDetail),
    WindowClusterNovelty(WindowClusterNoveltyDetail),
    WindowClusterShift(WindowClusterShiftDetail),
    TimeOfWeekDeviation(TimeOfWeekDeviationDetail),
    TimeSeriesFirstSeen(TimeSeriesFirstSeenDetail),
    ScenarioMatch(ScenarioMatchDetail),
    PolicyScenarioMatch(ScenarioMatchDetail),
    EmergingPattern(EmergingPatternDetail),
    /// The detail for [`DetectionModel::PeriodicConnections`]; its producer contract applies.
    PeriodicConnections(PeriodicConnectionsDetail),
    /// The detail for [`DetectionModel::LargeOutboundTransfer`]; its producer contract applies.
    LargeOutboundTransfer(OutboundTransferDetail),
    /// The detail for [`DetectionModel::NewDestinationUpload`]; its producer contract applies.
    NewDestinationUpload(OutboundTransferDetail),
    /// The detail for [`DetectionModel::RemoteExecutionFirstSeen`]; its producer contract applies.
    RemoteExecutionFirstSeen(RemoteAdminDetail),
    /// The detail for [`DetectionModel::RemoteAdminFirstSeen`]; its producer contract applies.
    RemoteAdminFirstSeen(RemoteAdminDetail),
    /// The detail for [`DetectionModel::RemoteAdminFanOut`]; its producer contract applies.
    RemoteAdminFanOut(RemoteAdminDetail),
    /// The detail for [`DetectionModel::ListedAddressLogon`]; its producer contract applies.
    ListedAddressLogon(ListedAddressLogonDetail),
    /// The detail for [`DetectionModel::RoastedAccountLogon`]; its producer contract applies.
    RoastedAccountLogon(RoastedAccountLogonDetail),
    /// The detail for [`DetectionModel::SnortSignature`]; its producer contract applies.
    SnortSignature(SignatureMatchDetail),
    /// The YARA script detection detail; its producer contract applies.
    YaraSignature(YaraSignatureDetail),
    /// The detail for [`DetectionModel::NetworkPasswordSpray`]; its producer contract applies.
    NetworkPasswordSpray(NetworkPasswordSprayDetail),
    /// The detail for [`DetectionModel::NetworkPasswordGuessing`]; its producer contract applies.
    NetworkPasswordGuessing(NetworkPasswordGuessingDetail),
    /// The detail for [`DetectionModel::AccountEnumeration`]; its producer contract applies.
    AccountEnumeration(AccountEnumerationDetail),
    /// The detail for [`DetectionModel::NetworkKerberoasting`]; its producer contract applies.
    NetworkKerberoasting(NetworkKerberoastingDetail),
    /// The detail for [`DetectionModel::AsRepRoasting`]; its producer contract applies.
    AsRepRoasting(AsRepRoastingDetail),
    /// The detail for [`DetectionModel::RogueIpv6Router`]; its producer contract applies.
    RogueIpv6Router(RogueIpv6RouterDetail),
    /// The detail for [`DetectionModel::Ipv6AddressConflict`]; its producer contract applies.
    Ipv6AddressConflict(Ipv6AddressConflictDetail),
    /// The detail for [`DetectionModel::RemoteFileEncryption`]; its producer contract applies.
    RemoteFileEncryption(RemoteFileEncryptionDetail),
    /// The detail for [`DetectionModel::CredentialStoreRead`]; its producer contract applies.
    CredentialStoreRead(CredentialStoreReadDetail),
    /// The detail for [`DetectionModel::ReverseConnection`]; its producer contract applies.
    ReverseConnection(ReverseConnectionDetail),
}

impl Detail {
    /// Returns the detection model this detail belongs to.
    #[must_use]
    pub fn detection_model(&self) -> DetectionModel {
        match self {
            Self::WatchlistMatch(_) => DetectionModel::WatchlistMatch,
            Self::CryptocurrencyMiningPool(_) => DetectionModel::CryptocurrencyMiningPool,
            Self::LockyRansomware => DetectionModel::LockyRansomware,
            Self::SuspiciousTlsTraffic => DetectionModel::SuspiciousTlsTraffic,
            Self::PortScan(_) => DetectionModel::PortScan,
            Self::MultiHostPortScan(_) => DetectionModel::MultiHostPortScan,
            Self::ExternalDdos(_) => DetectionModel::ExternalDdos,
            Self::RdpBruteForce(_) => DetectionModel::RdpBruteForce,
            Self::FtpBruteForce(_) => DetectionModel::FtpBruteForce,
            Self::RepeatedHttpSessions(_) => DetectionModel::RepeatedHttpSessions,
            Self::FtpPlainText => DetectionModel::FtpPlainText,
            Self::LdapPlainText => DetectionModel::LdapPlainText,
            Self::NonBrowser => DetectionModel::NonBrowser,
            Self::TorExitNode => DetectionModel::TorExitNode,
            Self::DomainGenerationAlgorithm => DetectionModel::DomainGenerationAlgorithm,
            Self::DnsCovertChannel => DetectionModel::DnsCovertChannel,
            Self::UnusualDestinationPattern(_) => DetectionModel::UnusualDestinationPattern,
            Self::LabelDbMatch(_) => DetectionModel::LabelDbMatch,
            Self::FarOutlier(_) => DetectionModel::FarOutlier,
            Self::WindowOutlier(_) => DetectionModel::WindowOutlier,
            Self::EtSignature(_) => DetectionModel::EtSignature,
            Self::EtPolicySignature(_) => DetectionModel::EtPolicySignature,
            Self::SigmaSignature(_) => DetectionModel::SigmaSignature,
            Self::ArpDhcpMismatch(_) => DetectionModel::ArpDhcpMismatch,
            Self::RogueDhcpServer(_) => DetectionModel::RogueDhcpServer,
            Self::ThreatFeedMatch(_) => DetectionModel::ThreatFeedMatch,
            Self::AgenticAttackSignature(_) => DetectionModel::AgenticAttackSignature,
            Self::AgenticAttackIndicator(_) => DetectionModel::AgenticAttackIndicator,
            Self::HostLogonBruteForce(_) => DetectionModel::HostLogonBruteForce,
            Self::PasswordSpray(_) => DetectionModel::PasswordSpray,
            Self::DefenderAlert(_) => DetectionModel::DefenderAlert,
            Self::Kerberoasting(_) => DetectionModel::Kerberoasting,
            Self::HostStateChange(_) => DetectionModel::HostStateChange,
            Self::EndpointTelemetryGap(_) => DetectionModel::EndpointTelemetryGap,
            Self::RepeatedOutlier(_) => DetectionModel::RepeatedOutlier,
            Self::SourceConcentratedOutlier(_) => DetectionModel::SourceConcentratedOutlier,
            Self::ClusterNovelty(_) => DetectionModel::ClusterNovelty,
            Self::ClusterInflowSurge(_) => DetectionModel::ClusterInflowSurge,
            Self::EndpointVerdict(_) => DetectionModel::EndpointVerdict,
            Self::CustomerFirstSeenBinary(_) => DetectionModel::CustomerFirstSeenBinary,
            Self::WindowClusterNovelty(_) => DetectionModel::WindowClusterNovelty,
            Self::WindowClusterShift(_) => DetectionModel::WindowClusterShift,
            Self::TimeOfWeekDeviation(_) => DetectionModel::TimeOfWeekDeviation,
            Self::TimeSeriesFirstSeen(_) => DetectionModel::TimeSeriesFirstSeen,
            Self::ScenarioMatch(_) => DetectionModel::ScenarioMatch,
            Self::PolicyScenarioMatch(_) => DetectionModel::PolicyScenarioMatch,
            Self::EmergingPattern(_) => DetectionModel::EmergingPattern,
            Self::PeriodicConnections(_) => DetectionModel::PeriodicConnections,
            Self::LargeOutboundTransfer(_) => DetectionModel::LargeOutboundTransfer,
            Self::NewDestinationUpload(_) => DetectionModel::NewDestinationUpload,
            Self::RemoteExecutionFirstSeen(_) => DetectionModel::RemoteExecutionFirstSeen,
            Self::RemoteAdminFirstSeen(_) => DetectionModel::RemoteAdminFirstSeen,
            Self::RemoteAdminFanOut(_) => DetectionModel::RemoteAdminFanOut,
            Self::ListedAddressLogon(_) => DetectionModel::ListedAddressLogon,
            Self::RoastedAccountLogon(_) => DetectionModel::RoastedAccountLogon,
            Self::SnortSignature(_) => DetectionModel::SnortSignature,
            Self::YaraSignature(_) => DetectionModel::YaraSignature,
            Self::NetworkPasswordSpray(_) => DetectionModel::NetworkPasswordSpray,
            Self::NetworkPasswordGuessing(_) => DetectionModel::NetworkPasswordGuessing,
            Self::AccountEnumeration(_) => DetectionModel::AccountEnumeration,
            Self::NetworkKerberoasting(_) => DetectionModel::NetworkKerberoasting,
            Self::AsRepRoasting(_) => DetectionModel::AsRepRoasting,
            Self::RogueIpv6Router(_) => DetectionModel::RogueIpv6Router,
            Self::Ipv6AddressConflict(_) => DetectionModel::Ipv6AddressConflict,
            Self::RemoteFileEncryption(_) => DetectionModel::RemoteFileEncryption,
            Self::CredentialStoreRead(_) => DetectionModel::CredentialStoreRead,
            Self::ReverseConnection(_) => DetectionModel::ReverseConnection,
        }
    }

    /// Returns the id of the time series the detection is about, if the
    /// detail carries one.
    ///
    /// Receivers use it to find the time-series generation policy behind a
    /// time-series detection: the id is `<policy id>/<IP>`, or
    /// `<policy id>/net:<encoded name>` for a [`Detail::TimeOfWeekDeviation`]
    /// about a customer network, whose name
    /// [`decode_network_series`](super::decode_network_series) reads from the
    /// part after the first `/`. It is `Some` for
    /// [`Detail::WindowOutlier`], [`Detail::WindowClusterNovelty`] (the
    /// representative window's series), [`Detail::WindowClusterShift`],
    /// [`Detail::TimeOfWeekDeviation`] and [`Detail::TimeSeriesFirstSeen`],
    /// and `None` for every other variant.
    #[must_use]
    pub fn time_series_id(&self) -> Option<&str> {
        match self {
            Self::WindowOutlier(detail) => Some(&detail.time_series_id),
            Self::WindowClusterNovelty(detail) => Some(&detail.time_series_id),
            Self::WindowClusterShift(detail) => Some(&detail.time_series_id),
            Self::TimeOfWeekDeviation(detail) => Some(&detail.time_series_id),
            Self::TimeSeriesFirstSeen(detail) => Some(&detail.time_series_id),
            Self::WatchlistMatch(_)
            | Self::CryptocurrencyMiningPool(_)
            | Self::LockyRansomware
            | Self::SuspiciousTlsTraffic
            | Self::PortScan(_)
            | Self::MultiHostPortScan(_)
            | Self::ExternalDdos(_)
            | Self::RdpBruteForce(_)
            | Self::FtpBruteForce(_)
            | Self::RepeatedHttpSessions(_)
            | Self::FtpPlainText
            | Self::LdapPlainText
            | Self::NonBrowser
            | Self::TorExitNode
            | Self::DomainGenerationAlgorithm
            | Self::DnsCovertChannel
            | Self::UnusualDestinationPattern(_)
            | Self::LabelDbMatch(_)
            | Self::FarOutlier(_)
            | Self::EtSignature(_)
            | Self::EtPolicySignature(_)
            | Self::SigmaSignature(_)
            | Self::ArpDhcpMismatch(_)
            | Self::RogueDhcpServer(_)
            | Self::ThreatFeedMatch(_)
            | Self::AgenticAttackSignature(_)
            | Self::AgenticAttackIndicator(_)
            | Self::HostLogonBruteForce(_)
            | Self::PasswordSpray(_)
            | Self::DefenderAlert(_)
            | Self::Kerberoasting(_)
            | Self::HostStateChange(_)
            | Self::EndpointTelemetryGap(_)
            | Self::RepeatedOutlier(_)
            | Self::SourceConcentratedOutlier(_)
            | Self::ClusterNovelty(_)
            | Self::ClusterInflowSurge(_)
            | Self::EndpointVerdict(_)
            | Self::CustomerFirstSeenBinary(_)
            | Self::ScenarioMatch(_)
            | Self::PolicyScenarioMatch(_)
            | Self::EmergingPattern(_)
            | Self::PeriodicConnections(_)
            | Self::LargeOutboundTransfer(_)
            | Self::NewDestinationUpload(_)
            | Self::RemoteExecutionFirstSeen(_)
            | Self::RemoteAdminFirstSeen(_)
            | Self::NetworkPasswordSpray(_)
            | Self::NetworkPasswordGuessing(_)
            | Self::AccountEnumeration(_)
            | Self::NetworkKerberoasting(_)
            | Self::AsRepRoasting(_)
            | Self::RogueIpv6Router(_)
            | Self::RemoteFileEncryption(_)
            | Self::ReverseConnection(_)
            | Self::CredentialStoreRead(_)
            | Self::Ipv6AddressConflict(_)
            | Self::RemoteAdminFanOut(_)
            | Self::ListedAddressLogon(_)
            | Self::RoastedAccountLogon(_)
            | Self::SnortSignature(_)
            | Self::YaraSignature(_) => None,
        }
    }
}

/// The rule metadata of an endpoint verdict detection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointVerdictRuleDetail {
    /// The recognized Sigma source.
    pub source: SignatureSource,
    /// The Sigma `id`.
    pub rule_id: String,
    /// The source rule version.
    pub source_version: String,
    /// The rule title.
    pub title: String,
    /// The verbatim severity.
    pub severity: String,
    /// The rule author.
    pub author: Option<String>,
    /// The rule license.
    pub license: Option<String>,
    /// The MITRE technique ids.
    pub techniques: Vec<String>,
    /// The MITRE tactic ids, in rule order.
    pub tactics: Vec<String>,
}

/// The detail of an endpoint verdict detection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointVerdictDetail {
    /// The matching rule.
    pub rule: EndpointVerdictRuleDetail,
    /// The version of the signed document delivering the pack.
    pub pack_version: u64,
    /// The evidence record's senta kind number.
    pub matched_kind: u16,
    /// Matched field names, never values.
    pub matched_fields: Vec<String>,
    /// `not_sent`, `fields_excluded` or `fields_changed`.
    pub reason: super::raw_event::EndpointVerdictReason,
    /// The endpoint action, `none` in this version.
    pub action: super::raw_event::EndpointVerdictAction,
    /// The evidence process GUID.
    pub process_guid: Option<String>,
    /// The evidence parent process GUID.
    pub parent_process_guid: Option<String>,
    /// The evidence image.
    pub image: Option<String>,
    /// The evidence target filename.
    pub target_filename: Option<String>,
    /// The evidence SHA-256.
    pub sha256: Option<String>,
    /// The evidence event log record id.
    pub event_record_id: Option<u64>,
}

/// The detail of a customer first-seen binary detection.
///
/// Collection limits are producer obligations, not validation rules.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomerFirstSeenBinaryDetail {
    /// Lowercase hexadecimal SHA-256, 64 characters.
    pub sha256: String,
    /// `ProcessCreate` or `DriverLoad`.
    pub kind: RawEventKind,
    /// `ProcessCreate` `image`, or `DriverLoad` `image_loaded`.
    pub image: String,
    /// First observation in UTC nanoseconds since the Unix epoch, optionally
    /// rounded down to the start of the UTC day.
    pub first_seen: i64,
    /// Endpoints that sent the hash, at most eight.
    pub endpoints_seen: Vec<Uuid>,
    /// Whether more endpoints sent the hash than are listed.
    pub endpoints_seen_overflow: bool,
    /// `DriverLoad` signing status; `None` for `ProcessCreate`.
    pub signed: Option<bool>,
    /// `DriverLoad` signature; `None` for `ProcessCreate`.
    pub signature: Option<String>,
    /// Detections of this model cut by the output cap since the previous detection.
    pub truncated: u64,
}

/// The detail of a [`DetectionModel::ArpDhcpMismatch`] detection.
///
/// Collection limits, technique IDs and flags are producer contracts, not
/// additional validation rules.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArpDhcpMismatchDetail {
    /// Whether a grouped ARP claims a lease IP with a different MAC (condition 1).
    pub lease_conflict: bool,
    /// Whether a grouped ARP claims a role IP with a MAC outside its baseline
    /// (condition 2).
    pub role_ip_conflict: bool,
    /// The ARP sender IP in the group key.
    pub claimed_ip: IpAddr,
    /// The ARP sender MAC in the group key.
    pub claiming_mac: [u8; 6],
    /// Expected lease MAC and learned or configured role-IP MACs, at most 16.
    pub expected_macs: Vec<[u8; 6]>,
    /// The lease matched by condition 1, if any.
    pub lease: Option<ArpDhcpLease>,
    /// Whether the representative ARP's Ethernet source differs from its
    /// sender MAC; absent when the Ethernet source is absent.
    pub eth_src_mac_differs: Option<bool>,
    /// The first ARP admitted to the group.
    pub representative: super::raw_event::Arp,
    /// The representative ARP timestamp in nanoseconds.
    pub representative_time: i64,
    /// The number of grouped conflicting ARPs, including requests.
    pub arp_count: u64,
    /// Grouped conflicting ARPs with `op == 2` or `gratuitous == true`,
    /// each counted once.
    pub reply_count: u64,
    /// The MITRE ATT&CK technique ID, `"T1557.002"`.
    pub technique_id: String,
    /// Related IPs omitted beyond [`MAX_RELATED_IPS`] (64).
    pub truncated_related_ips: u64,
    /// Whether the open-group limit forced the group to close early.
    pub closed_early: bool,
}

/// A DHCP lease matched by an ARP claim conflict.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArpDhcpLease {
    /// The leased client IP address.
    pub yiaddr: IpAddr,
    /// The client's variable-length hardware address.
    pub chaddr: Vec<u8>,
    /// The DHCP transaction ID.
    pub xid: u32,
    /// The ACK timestamp in nanoseconds.
    pub acked_at: i64,
    /// The lease time in seconds, or 0 when the DHCP option was absent.
    pub lease_time: u32,
    /// Whether the ACK was judged to come from a known server.
    pub verified: bool,
}

/// The detail of a [`DetectionModel::RogueDhcpServer`] detection.
///
/// The representative is the last conflicting response in the group window.
/// Conflict flags summarize the whole group; representative fields describe
/// that single response. Collection limits, technique IDs and flags are
/// producer contracts, not additional validation rules.
// Independent producer flags summarize different conflicts across a group.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RogueDhcpServerDetail {
    /// The representative's server-side port-67 IP: `resp_addr` for 67→68
    /// traffic and `orig_addr` for 67→67 relay traffic.
    pub server_ip: IpAddr,
    /// The representative response's source MAC.
    pub src_mac: Option<[u8; 6]>,
    /// The representative response's DHCP option 54.
    pub server_id: IpAddr,
    /// The representative response's relay address.
    pub giaddr: IpAddr,
    /// The representative response's transaction ID.
    pub xid: u32,
    /// Whether the representative response has nonzero `giaddr`.
    pub relayed: bool,
    /// Whether a grouped response has an unknown server-side IP (the relay
    /// IP on a relayed segment).
    pub unknown_server_ip: bool,
    /// Whether a grouped response has a known server-side IP but a mismatching MAC.
    pub mac_mismatch: bool,
    /// Whether a grouped response has an unknown server ID behind its relay,
    /// or an unknown (server-side IP, server ID) pair when judged without MAC.
    pub server_id_mismatch: bool,
    /// Whether a grouped response was judged without MAC comparison because
    /// `src_mac` was absent.
    pub judged_without_mac: bool,
    /// Distinct conflicting client hardware addresses in first-seen order,
    /// at most 64.
    pub client_chaddrs: Vec<Vec<u8>>,
    /// Distinct client hardware addresses omitted beyond the limit of 64.
    pub truncated_client_chaddrs: u64,
    /// The number of grouped conflicting OFFER/ACK responses.
    pub response_count: u64,
    /// The MITRE ATT&CK technique ID, `"T1557.003"`.
    pub technique_id: String,
    /// Related IPs omitted beyond [`MAX_RELATED_IPS`] (64).
    pub truncated_related_ips: u64,
    /// Whether the open-group limit forced the group to close early.
    pub closed_early: bool,
}

/// The detail of a [`DetectionModel::WatchlistMatch`] detection.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WatchlistMatchDetail {
    /// The id of the matched watchlist entry.
    pub entry_id: u64,
    /// Which endpoint of the raw events matched the entry.
    pub matched_side: EndpointRole,
    /// The number of raw events grouped into the detection.
    pub raw_event_count: u64,
    /// The number of related IPs dropped to stay within [`MAX_RELATED_IPS`].
    pub truncated_related_ips: u64,
    /// Whether the engine's open-group limit forced the group to close.
    pub closed_early: bool,
}

/// The detail of a [`DetectionModel::CryptocurrencyMiningPool`] detection.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CryptocurrencyMiningPoolDetail {
    /// The coins the pool mines.
    pub coins: Vec<String>,
}

/// The detail of a [`DetectionModel::PortScan`] detection.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PortScanDetail {
    /// The scanned responder ports.
    pub resp_ports: Vec<u16>,
    /// The IP protocol number.
    pub proto: u8,
}

/// The detail of a [`DetectionModel::MultiHostPortScan`] detection.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MultiHostPortScanDetail {
    /// The scanned responder port.
    pub resp_port: u16,
    /// The IP protocol number.
    pub proto: u8,
    /// The number of related IPs dropped to stay within [`MAX_RELATED_IPS`].
    pub truncated_related_ips: u64,
}

/// The detail of a [`DetectionModel::ExternalDdos`] detection.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ExternalDdosDetail {
    /// The IP protocol number.
    pub proto: u8,
    /// The number of related IPs dropped to stay within [`MAX_RELATED_IPS`].
    pub truncated_related_ips: u64,
}

/// The detail of a [`DetectionModel::RdpBruteForce`] detection.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RdpBruteForceDetail {
    /// The IP protocol number.
    pub proto: u8,
    /// The number of related IPs dropped to stay within [`MAX_RELATED_IPS`].
    pub truncated_related_ips: u64,
}

/// The detail of a [`DetectionModel::FtpBruteForce`] detection.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FtpBruteForceDetail {
    /// The responder port.
    pub resp_port: u16,
    /// The IP protocol number.
    pub proto: u8,
    /// The distinct user names of the refused logins counted, in first-seen order.
    ///
    /// The list can be shorter than `refused_logins`: repeated user names are
    /// listed once, and logins without a user name or with one beyond the
    /// producer's limit are counted but not listed. The list can be empty.
    pub user_list: Vec<String>,
    /// Whether the attempts came from an internal network.
    pub is_internal: bool,
    /// The number of logins that the FTP server refused and that the producer
    /// counted for this detection.
    ///
    /// What the producer counts is its own matter. The crate neither computes
    /// nor validates this number.
    pub refused_logins: u64,
}

/// The detail of a [`DetectionModel::RepeatedHttpSessions`] detection.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RepeatedHttpSessionsDetail {
    /// The originator port.
    pub orig_port: u16,
    /// The responder port.
    pub resp_port: u16,
    /// The IP protocol number.
    pub proto: u8,
}

/// The detail of a [`DetectionModel::UnusualDestinationPattern`] detection.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct UnusualDestinationPatternDetail {
    /// The observed count.
    pub count: u64,
    /// The expected mean of the count.
    pub expected_mean: f64,
    /// The standard deviation of the count.
    pub std_deviation: f64,
    /// How many standard deviations the count lies from the mean.
    pub z_score: f64,
    /// The number of related IPs dropped to stay within [`MAX_RELATED_IPS`].
    pub truncated_related_ips: u64,
}

/// The detail of a [`DetectionModel::LabelDbMatch`] detection.
///
/// `Debug` is derived: `matched_to` is printed as is, because RFC 0008 leaves
/// its classification and masking to RFC 0010 D112.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LabelDbMatchDetail {
    /// The name of the label DB that holds the matched rule.
    ///
    /// Rule ids are assigned per label DB, so the name is needed to identify
    /// the rule.
    pub label_db: String,
    /// The matched rule's id within [`label_db`](Self::label_db).
    pub rule_id: u32,
    /// The matched rule's name.
    pub rule_name: String,
    /// The signature that matched.
    pub matched_to: String,
    /// The cluster of the round that the raw event belongs to.
    pub cluster_id: u32,
    /// The rule's confidence, 0–1; `None` when the rule has none.
    pub rule_confidence: Option<f32>,
    /// How well the rule matched, 0–1.
    ///
    /// For token rules it is the share of the rule's tokens that matched. For
    /// exact, URL, IP and regex rules it is 1.0.
    pub match_score: f32,
}

/// The detail of a [`DetectionModel::FarOutlier`] detection, one variant per
/// approach that measures how far the outlier is.
///
/// `Debug` is derived: `nearest_signature` and `diverged_token` are printed
/// as is, because RFC 0008 leaves their classification and masking to
/// RFC 0010 D112.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum FarOutlierDetail {
    /// The prefix-approach form, measured against the best prefix that
    /// [`DetectionModel::FarOutlier`] defines.
    Prefix {
        /// The cluster of the best prefix; `None` when there is no cluster
        /// prefix.
        nearest_cluster_id: Option<u32>,
        /// The signature of the best prefix's cluster; `None` when there is
        /// no cluster prefix.
        nearest_signature: Option<String>,
        /// The number of leading tokens of the outlier's pattern equal to the
        /// best prefix's.
        ///
        /// It is also the 0-based position where the two diverge.
        matched_tokens: u32,
        /// The best prefix's length in tokens.
        prefix_len: u32,
        /// The outlier's token at the position
        /// [`matched_tokens`](Self::Prefix::matched_tokens) names; `None`
        /// when the pattern has no token there.
        diverged_token: Option<String>,
        /// The number of the round's raw events with this pattern, counted
        /// before the exclusion-list filter.
        pattern_count: u64,
        /// The number of this pattern's detection events dropped by the
        /// per-pattern cap, counted after the exclusion-list filter.
        ///
        /// Events dropped by the per-round cap are not counted here. The
        /// round's [`DetectionModelStatus::truncated`] counts the drops of
        /// both caps.
        ///
        /// [`DetectionModelStatus::truncated`]: super::DetectionModelStatus::truncated
        truncated_in_pattern: u64,
        /// The rule comparison; `None` means it does not exist for this clustering type.
        rule_likeness: Option<super::RuleLikeness>,
    },
    /// The centroid-approach form, measured against the centroid of the
    /// nearest cluster that [`DetectionModel::FarOutlier`] defines.
    Centroid {
        /// The nearest cluster, the one with the smallest distance over its
        /// limit; `None` when there is no centroid.
        nearest_cluster_id: Option<u32>,
        /// The distance from the outlier to the centroid of
        /// [`nearest_cluster_id`](Self::Centroid::nearest_cluster_id); 1 when
        /// there is no centroid.
        distance: f64,
        /// The limit of the nearest cluster for the outlier: the larger of the
        /// cluster's radius and the definition's `eps`, or the definition's
        /// `eps` when the outlier's `enum` values or networks differ from the
        /// centroid's, as [`DetectionModel::FarOutlier`] states. It is the
        /// definition's `eps` when there is no centroid.
        eps: f64,
        /// At most 3 columns, each with its share of the squared distance.
        top_columns: Vec<(String, f64)>,
    },
    /// The joint-distance form: the prefix token distance and the numeric
    /// distance combined into one distance from 0 to 1, measured against the
    /// nearest cluster by that distance.
    Joint {
        /// The nearest cluster by joint distance; `None` when there is no
        /// core row.
        nearest_cluster_id: Option<u32>,
        /// The joint distance from the outlier to the nearest cluster.
        distance: f64,
        /// The clustering type's `eps`.
        eps: f64,
        /// The share of the weighted squared distance from prefix columns.
        ///
        /// It and [`numeric_share`](Self::Joint::numeric_share) sum to 1, and
        /// both are 0 when the distance is 0.
        prefix_share: f64,
        /// The share of the weighted squared distance from numeric columns.
        numeric_share: f64,
        /// At most 3 columns, each with its share of the weighted squared
        /// distance.
        top_columns: Vec<(String, f64)>,
    },
}

/// The detail of a [`DetectionModel::WindowOutlier`] detection.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WindowOutlierDetail {
    /// The time series the window belongs to, `<policy id>/<IP>`, with the IP
    /// in the form Rust's [`IpAddr`] `Display` prints.
    pub time_series_id: String,
    /// The start of the window that is the outlier.
    #[serde(with = "jiff::fmt::serde::timestamp::nanosecond::required")]
    pub window_start: jiff::Timestamp,
    /// The cluster whose centroid is nearest to the window.
    pub nearest_cluster_id: u32,
    /// The Euclidean distance from the window, after the time-series type's
    /// input transform, to the centroid of
    /// [`nearest_cluster_id`](Self::nearest_cluster_id).
    pub distance: f64,
    /// At most 3 slots of the window that differ most from the centroid.
    pub top_slots: Vec<SlotDeviation>,
    /// The number of [`DetectionModel::WindowOutlier`] detections of this
    /// round and this policy that the per-round output cap cut.
    pub truncated: u64,
    /// The number of sessions in the detection's time window that were not
    /// requested as PCAP because of the PCAP request cap; `None` when the
    /// session lookup failed.
    pub pcap_truncated: Option<u64>,
}

/// The kind of a normalized indicator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IndicatorKind {
    /// An IP network in CIDR notation.
    IpNetwork,
    /// A domain, including matches on its subdomains.
    Domain,
    /// A URL.
    Url,
    /// A JA3 TLS fingerprint.
    Ja3,
    /// A User-Agent value.
    UserAgent,
    /// A file SHA-256: 64 hexadecimal characters normalized to lowercase.
    Sha256,
}

/// Optional metadata from an agent-indicator source.
///
/// Producers represent missing or blank source cells as `None`. The context
/// object itself is optional independently of its fields.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndicatorContext {
    /// The source framework.
    pub framework: Option<String>,
    /// The actor named by the source.
    pub actor: Option<String>,
    /// The source name.
    pub source: Option<String>,
    /// The source URL.
    pub source_url: Option<String>,
    /// The source's UTC `YYYY-MM-DD` date, without timestamp conversion.
    pub review_by: Option<String>,
}

/// The normalized list indicator that matched a raw event.
///
/// SHA-256 indicators match the file hashes of these records:
///
/// | Record | Matched | `matched_field` | Category |
/// | --- | --- | --- | --- |
/// | Host: `ProcessCreate`, `DriverLoad`, `ImageLoad`, `FileDelete`, `FileDeleteDetected` | `hashes` | For example `process_create.hashes` | [`EventCategory::Execution`] |
/// | Host: `FileCreateStreamHash` | `hash` | `file_create_stream_hash.hash` | [`EventCategory::Execution`] |
/// | `Http` | [`Http::file_sha256`] | `http.file_sha256` | [`EventCategory::CommandAndControl`] |
/// | `Ftp` | [`FtpCommand::file_sha256`] of each command | `ftp.commands.file_sha256` | [`EventCategory::CommandAndControl`] |
///
/// The category of an HTTP or FTP record is not `Execution`, because the file
/// was brought in and not executed. `matched_side` is `None` for all of them,
/// and `indicator` is lowercase hexadecimal. A record gives one detection for
/// each list and indicator that matched, however many of its files have that
/// hash. [`Smtp::message_sha256`] is not matched, because it is the hash of the
/// whole message.
///
/// [`Http::file_sha256`]: super::raw_event::Http::file_sha256
/// [`FtpCommand::file_sha256`]: super::raw_event::FtpCommand::file_sha256
/// [`Smtp::message_sha256`]: super::raw_event::Smtp::message_sha256
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndicatorMatchDetail {
    /// The list identifier.
    pub list_id: String,
    /// The list name.
    pub list_name: String,
    /// The applied list version time.
    pub list_version_time: i64,
    /// The kind of indicator that matched.
    pub indicator_kind: IndicatorKind,
    /// The normalized list value: the CIDR or matched parent domain rather
    /// than the observed IP or subdomain.
    pub indicator: String,
    /// The raw kind and field, for example `conn.orig_addr`, `dns.query`,
    /// `tls.server_name`, `http.host`, `http.host+uri` or `http.file_sha256`.
    pub matched_field: String,
    /// The source or destination for an IP match.
    pub matched_side: Option<EndpointRole>,
    /// The source reference identifier.
    pub reference: Option<String>,
    /// Optional agent-indicator metadata.
    pub context: Option<IndicatorContext>,
}

/// The publisher of a signature rule set.
///
/// A source is serialized as its number in every format, never as its name or
/// declaration index. The numbers are permanent once released; a later source
/// is appended with the next unused number.
#[derive(
    Clone,
    Copy,
    Debug,
    Deserialize_repr,
    Eq,
    Hash,
    IntoPrimitive,
    PartialEq,
    Serialize_repr,
    TryFromPrimitive,
)]
#[repr(u32)]
pub enum SignatureSource {
    /// Emerging Threats Open.
    EtOpen = 0,
    /// The `SigmaHQ` rule releases.
    SigmaHq = 1,
    /// The `SigmaHQ` emerging threats rules.
    SigmaHqEmerging = 2,
    /// Agentic attack detection rules.
    AgenticAttackDetections = 3,
    /// Snort Community rules.
    SnortCommunity = 4,
    /// The YARA-Forge `core` package.
    YaraForge = 5,
}

/// The matched rules for one script detected by [`DetectionModel::YaraSignature`].
///
/// Producers send one detection per script content, however many rules match,
/// with a [`Target::RawEvent`] target, [`RawEventKind::Amsi`], and source
/// [`SignatureSource::YaraForge`]. `category` is always
/// [`EventCategory::Execution`]: the script ran and the rules name no tactic.
/// The event score is the highest matched rule score divided by 100; a missing
/// score counts as zero. Severity is `Major` at 80 or above, `Minor` at 65–79,
/// and `Informational` below 65 or without a score.
///
/// A rule id is its name in the package. Disabled and `private` rules are
/// neither reported nor counted. `rules` holds at most 16 rules, highest score
/// first (missing scores count as zero), then by id. Remaining rules are taken
/// one by one in that order into `other_rules`, grouped by author, stopping
/// before a rule would bring the combined bytes of its authors and ids above
/// 64 KiB. `omitted_rules` counts the rest. Ids and authors are never cut and
/// no id travels without its author. Every other text in a `YaraMatchedRule`
/// and its `strings` is cut at 256 bytes on a character boundary; at most
/// eight matched strings are included per rule.
///
/// The detail contains no script text or matched string values. `truncated`
/// copies the record's flag, which can be true even for complete text because
/// the endpoint also sets it when limiting what it sends. When
/// `endpoint_cap_reached` is true, further detections of this model for that
/// endpoint may be withheld for a while; [`super::YaraScanStatus::detections_over_cap`]
/// counts them. These producer duties are not checked beyond the existing
/// rules of [`DetectionEvent::validate`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct YaraSignatureDetail {
    /// The package's source, always `YaraForge`.
    pub source: SignatureSource,
    /// The source package version.
    pub source_version: String,
    /// The converter version.
    pub converter_version: String,
    /// At most 16 matched rules, the highest score first, then by id.
    pub rules: Vec<YaraMatchedRule>,
    /// The matched rules beyond `rules`, grouped by author.
    pub other_rules: Vec<YaraRulesByAuthor>,
    /// The matched rules that are in neither list.
    pub omitted_rules: u64,
    /// The bytes of content scanned.
    pub scanned_bytes: u64,
    /// The record's own `truncated`.
    pub truncated: bool,
    /// Whether this detection reached the engine's limit for the endpoint.
    pub endpoint_cap_reached: bool,
}

/// One matched rule and its attribution, without matched content.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct YaraMatchedRule {
    /// The rule's name in the package.
    pub id: String,
    /// The rule's title.
    pub title: String,
    /// The rule's author, always accompanying its id.
    pub author: String,
    /// `Major`, `Minor` or `Informational`.
    pub severity: String,
    /// The rule's score, 0 to 100, if it has one.
    pub score: Option<u8>,
    /// The rule's reference, if any.
    pub reference: Option<String>,
    /// The rule's license URL.
    pub license_url: String,
    /// At most 8 matched strings.
    pub strings: Vec<YaraMatchedString>,
}

/// A matched string's location, without its value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct YaraMatchedString {
    /// The string's name in the rule, never its value.
    pub name: String,
    /// The byte offset of its first match in the scanned content.
    pub offset: u64,
    /// The length of that match in bytes.
    pub length: u64,
}

/// Additional matched rule ids with their author.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct YaraRulesByAuthor {
    /// The author of every listed rule.
    pub author: String,
    /// The rules' names in the package.
    pub ids: Vec<String>,
}

/// The detail of a [`DetectionModel::EtSignature`],
/// [`DetectionModel::EtPolicySignature`], [`DetectionModel::SigmaSignature`],
/// [`DetectionModel::AgenticAttackSignature`] or [`DetectionModel::SnortSignature`]
/// detection: the rule that matched and where it came from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureMatchDetail {
    /// The source of the rule set that holds the matched rule.
    pub source: SignatureSource,
    /// The version of the source's rule set the rule was taken from.
    pub source_version: String,
    /// The version of the converter that compiled the rule set.
    pub converter_version: String,
    /// The matched rule's id: the ET or Snort `sid`, or the Sigma `id`.
    pub rule_id: String,
    /// The matched rule's revision: the ET or Snort `rev`; `None` for Sigma.
    pub rule_revision: Option<String>,
    /// The matched rule's title.
    pub rule_title: String,
    /// The matched rule's classification, if it has one.
    pub classification: Option<String>,
    /// The MITRE ATT&CK technique ids the rule names, such as `T1059.001`.
    pub techniques: Vec<String>,
    /// The rule's own severity value, verbatim, except for Snort Community.
    ///
    /// For [`SignatureSource::SnortCommunity`], this is `Major`, `Minor` or
    /// `Informational`, derived by the converter from the rule's priority:
    /// Snort rules carry no severity of their own.
    pub severity: String,
    /// The rule's author, if it names one.
    pub author: Option<String>,
    /// The names of the fields whose conditions were true; never their
    /// values.
    ///
    /// Producers send at most 16 names. The limit is not checked here.
    pub matched_fields: Vec<String>,
    /// Whether the rule's home network was replaced by the private address
    /// ranges when the rule was matched.
    pub home_net_fallback: bool,
    /// The Windows event log channel of the matched record.
    ///
    /// Reserved for matches on Windows event log records; `None` otherwise.
    pub event_channel: Option<String>,
    /// The Windows event ID of the matched record.
    ///
    /// Reserved for matches on Windows event log records; `None` otherwise.
    pub event_id: Option<u32>,
}

/// The detail of a [`DetectionModel::HostLogonBruteForce`] detection.
///
/// The collection limits are producer obligations, not validation rules.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostLogonBruteForceDetail {
    /// The endpoint's operating system family.
    pub os_family: OsFamily,
    /// The account the failed logons named.
    pub account: String,
    /// The number of failed logons.
    pub failures: u64,
    /// The Windows logon types seen; empty on Linux.
    pub logon_types: Vec<u32>,
    /// The Windows `Status` and `SubStatus` pairs seen, at most 8; empty on
    /// Linux.
    pub statuses: Vec<(String, String)>,
    /// When a logon to the account then succeeded, in nanoseconds since the
    /// Unix epoch, UTC; `None` when none did.
    pub succeeded_at: Option<i64>,
    /// The number of detections of this model that the producer's output
    /// caps cut.
    pub truncated: u64,
}

/// The detail of a [`DetectionModel::PasswordSpray`] detection.
///
/// The collection limits are producer obligations, not validation rules.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordSprayDetail {
    /// The number of distinct accounts tried.
    pub accounts: u64,
    /// Some of the accounts tried, at most 16.
    pub account_sample: Vec<String>,
    /// The number of failed logons.
    pub failures: u64,
    /// Ids of the endpoints the logons targeted, at most 16.
    pub endpoints: Vec<Uuid>,
    /// The number of distinct endpoints the logons targeted.
    pub endpoints_total: u64,
    /// The logons that succeeded, at most 4.
    pub succeeded: Vec<PasswordSpraySuccess>,
    /// The number of detections of this model that the producer's output
    /// caps cut.
    pub truncated: u64,
}

/// A logon that succeeded during a [`DetectionModel::PasswordSpray`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordSpraySuccess {
    /// The id of the endpoint logged on to.
    pub endpoint_id: Uuid,
    /// The account logged on as.
    pub account: String,
    /// When the logon succeeded, in nanoseconds since the Unix epoch, UTC.
    pub time: i64,
}

/// The detail of a [`DetectionModel::DefenderAlert`] detection: Windows event
/// 1116 or 1117 from Microsoft Defender.
///
/// Text fields carry the record's value as read; each is `None` when the
/// record lacks it. The collection limit is a producer obligation, not a
/// validation rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefenderAlertDetail {
    /// The Windows event id, 1116 or 1117.
    pub event_id: u32,
    /// The threat's name.
    pub threat_name: Option<String>,
    /// The threat's id.
    pub threat_id: Option<String>,
    /// The severity name.
    pub severity: Option<String>,
    /// The threat's category.
    pub category: Option<String>,
    /// The detection's id.
    pub detection_id: Option<String>,
    /// The user the detection names.
    pub detection_user: Option<String>,
    /// The process name the detection names.
    pub process_name: Option<String>,
    /// The action taken.
    pub action: Option<String>,
    /// The error code.
    pub error_code: Option<String>,
    /// The detection origin.
    pub origin: Option<String>,
    /// The engine version.
    pub engine_version: Option<String>,
    /// The signature version.
    pub signature_version: Option<String>,
    /// The paths the detection names, at most 8.
    pub paths: Vec<String>,
}

/// The detail of a [`DetectionModel::Kerberoasting`] detection.
///
/// The collection limit is a producer obligation, not a validation rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KerberoastingDetail {
    /// Ids of the domain controllers whose records were counted.
    pub dc_endpoint_ids: Vec<Uuid>,
    /// The account that requested the service tickets.
    pub account: String,
    /// All distinct services requested in the window.
    pub services: u64,
    /// Requested services, at most 100; fewer than `services` if cut.
    /// New services of `burst` come first, then the others in first-request order.
    pub services_requested: Vec<RequestedService>,
    /// The 60 consecutive seconds with the most first requests of services not
    /// reported before; ties prefer most services in all, then the earliest.
    pub burst: ServiceBurst,
    /// Since when the engine remembers what it reported, in nanoseconds since
    /// the Unix epoch, UTC. Time-limited memory means `reported_before` can be
    /// false for a service reported long ago or before this time.
    pub history_since: i64,
    /// The ticket encryption types seen.
    pub encryption_types: Vec<String>,
    /// The number of detections of this model that the producer's output
    /// caps cut.
    pub truncated: u64,
}

/// A service requested in a Kerberoasting window.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestedService {
    /// The service name.
    pub name: String,
    /// The first request in the window, in nanoseconds since the Unix epoch, UTC.
    pub first_time: i64,
    /// As in `encryption_types`: RC4 if any ticket in the window was RC4, else
    /// the first encryption type; `None` if no record had one.
    pub encryption_type: Option<String>,
    /// Whether an earlier detection of the same account and client contained it.
    /// False can also mean the engine no longer remembers the earlier report;
    /// see [`KerberoastingDetail::history_since`].
    pub reported_before: bool,
}

/// The 60 seconds of a Kerberoasting window in which the most services not
/// reported before were first requested.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceBurst {
    /// The start in nanoseconds since the Unix epoch, UTC.
    pub start: i64,
    /// The number of distinct services first requested during the burst.
    pub services: u64,
    /// Those of `services` whose `reported_before` is false.
    pub new_services: u64,
}

/// The kind of a successful logon.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LogonKind {
    /// A Windows logon.
    Windows,
    /// An SSH logon.
    Ssh,
}

/// The detail of a listed-address logon.
///
/// Collection limits are producer obligations, not validation rules.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ListedAddressLogonDetail {
    /// The account that logged on.
    pub account: String,
    /// The logon kind.
    pub logon_kind: LogonKind,
    /// At most 16 sources, highest `list_score` first.
    pub sources: Vec<ListedLogonSource>,
    /// Sources counted up to 64; 64 means 64 or more.
    pub sources_total: u64,
    /// Detections of this model dropped before sending since the previous one sent.
    pub truncated: u64,
}

/// A source address matched to an indicator list.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ListedLogonSource {
    /// The source address.
    pub ip: IpAddr,
    /// The first logon in nanoseconds since the Unix epoch, UTC.
    pub first_time: i64,
    /// The last logon in nanoseconds since the Unix epoch, UTC.
    pub last_time: i64,
    /// The number of logons.
    pub logons: u64,
    /// The indicator list id.
    pub list_id: String,
    /// The indicator list name.
    pub list_name: String,
    /// The indicator's own score, otherwise the list's.
    pub list_score: f64,
    /// The normalized list value, as in [`IndicatorMatchDetail`].
    pub indicator: String,
}

/// The detail of a roasted-account logon.
///
/// Collection limits are producer obligations, not validation rules.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoastedAccountLogonDetail {
    /// The account in lower case, without domain.
    pub account: String,
    /// Domains seen with the name, at most 4.
    pub domains: Vec<String>,
    /// Counted logons by record kind.
    pub logons_by_kind: LogonsByKind,
    /// Endpoints whose records were counted, at most 16. For a `kerberos`
    /// record this is the domain controller, not the server logged on to.
    pub endpoint_ids: Vec<Uuid>,
    /// Endpoints counted up to 64; 64 means 64 or more.
    pub endpoints_total: u64,
    /// The first logon in nanoseconds since the Unix epoch, UTC.
    pub first_time: i64,
    /// The last logon in nanoseconds since the Unix epoch, UTC.
    pub last_time: i64,
    /// At most 32 ticket requesters; can be empty.
    pub requests: Vec<TicketRequester>,
    /// Whether requesters may be missing from `requests`.
    pub requests_truncated: bool,
    /// Whether the source is a client that requested the account's ticket before.
    pub same_client: bool,
    /// Detections of this model dropped before sending since the previous one sent.
    pub truncated: u64,
}

/// Logon counts grouped by Windows record kind.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogonsByKind {
    /// Event 4624 logons; `None` if none was seen.
    pub windows: Option<LogonCount>,
    /// Event 4768 logons; `None` if none was seen.
    pub kerberos: Option<LogonCount>,
}

/// The count and time range of logons.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogonCount {
    /// The number of logons.
    pub count: u64,
    /// The first logon in nanoseconds since the Unix epoch, UTC.
    pub first_time: i64,
    /// The last logon in nanoseconds since the Unix epoch, UTC.
    pub last_time: i64,
}

/// A requester of a watched account's service ticket.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketRequester {
    /// The account, written as [`KerberoastingDetail::account`].
    pub account: String,
    /// The client address.
    pub client: IpAddr,
    /// The start in nanoseconds since the Unix epoch, UTC. This range contains
    /// all requests of this requester the engine still remembers; the start
    /// can precede the first request, back to the start of its UTC day.
    pub first_time: i64,
    /// The end of the remembered requests, in nanoseconds since the Unix epoch, UTC.
    pub last_time: i64,
}

/// How a [`HostStateChangeDetail`]'s row departs from the baseline.
///
/// A variant is serialized as its declaration index, so a variant added later
/// is appended after every existing one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum HostStateChange {
    /// The row is not in the baseline.
    Added,
    /// The row's fields differ from the baseline's.
    Modified,
    /// The row gained a member.
    MemberAdded,
    /// The row became disabled.
    Disabled,
}

/// The detail of a [`DetectionModel::HostStateChange`] detection: one row of
/// a host state table that departs from the baseline snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostStateChangeDetail {
    /// The host state table, such as `startup_item` or `listening_port`.
    pub table: String,
    /// How the row departs from the baseline.
    pub change: HostStateChange,
    /// The row's key fields.
    pub key: Vec<(String, HostStateValue)>,
    /// The row in the baseline; `None` when the baseline has no such row.
    pub before: Option<Vec<(String, HostStateValue)>>,
    /// The row in the current snapshot.
    pub after: Vec<(String, HostStateValue)>,
    /// The baseline snapshot's number.
    pub baseline_snapshot: u64,
    /// The baseline snapshot's time, in nanoseconds since the Unix epoch,
    /// UTC.
    pub baseline_time: i64,
    /// The current snapshot's number.
    pub snapshot: u64,
    /// The number of detections of this model that the producer's output
    /// caps cut.
    pub truncated: u64,
}

/// The detail of a [`DetectionModel::EndpointTelemetryGap`] detection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointTelemetryGapDetail {
    /// When a record from the endpoint was last received, in nanoseconds
    /// since the Unix epoch, UTC.
    pub last_received: i64,
    /// Since when the endpoint has been quiet: its quiet entry's
    /// [`alive_until`](super::QuietEndpoint::alive_until), in nanoseconds
    /// since the Unix epoch, UTC.
    pub quiet_since: i64,
    /// The time of the endpoint's last known host header, in nanoseconds
    /// since the Unix epoch, UTC.
    pub last_header_time: i64,
    /// The endpoint address the network connections matched.
    pub matched_ip: IpAddr,
    /// The network sensor that saw the connections.
    pub network_sensor: String,
    /// The time of the first connection after the gap began, in
    /// nanoseconds since the Unix epoch, UTC.
    pub first_conn_after_gap: i64,
    /// The number of connections seen during the gap.
    pub conn_count: u64,
    /// The number of detections of this model that the producer's output
    /// caps cut.
    pub truncated: u64,
}

/// The key of a raw event a [`Target::Subject`] detection rests on.
///
/// The raw event's kind is the event's
/// [`raw_event_kind`](DetectionEvent::raw_event_kind) and is not repeated.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepresentativeEvent {
    /// The sensor the raw event came from.
    pub sensor: String,
    /// The raw event's time, in nanoseconds since the Unix epoch, UTC.
    pub time: i64,
}

/// What a cluster of a clustering model is.
///
/// `Debug` is derived: the signature, the column names and the value
/// summaries are printed as is, because RFC 0008 leaves their classification
/// and masking to RFC 0010 D112.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClusterShape {
    /// The prefix approach: the cluster's signature.
    Prefix {
        /// The cluster signature.
        signature: String,
    },
    /// The centroid and joint-distance approaches: a summary of the cluster's
    /// members this round.
    Profile {
        /// For each feature column (weight > 0), in format order, the column
        /// name and a summary of the original values of the cluster's members
        /// this round: the median for a numeric column, the lower one for an
        /// even count; otherwise the most frequent value, ties going to the
        /// lower in string order.
        columns: Vec<(String, String)>,
    },
}

/// The detail of a [`DetectionModel::RepeatedOutlier`] detection.
///
/// `Debug` is derived: `pattern` and `top_sources` are printed as is, because
/// RFC 0008 leaves their classification and masking to RFC 0010 D112. The
/// `top_sources` limit is a producer contract. Rule likeness limits are checked
/// by [`DetectionEvent::validate`] rule 18.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RepeatedOutlierDetail {
    /// The token pattern, its tokens joined by spaces.
    pub pattern: String,
    /// The earliest raw event time among the pattern's carried-over
    /// outliers, in nanoseconds since the Unix epoch, UTC.
    ///
    /// An approximation: only the carried-over outliers `REview` returned
    /// are seen.
    pub first_seen: i64,
    /// The number of analysis rounds the pattern has appeared in as an
    /// outlier, this round included; the event's `score`.
    pub rounds: u32,
    /// The number of the pattern's outliers: the carried-over ones and this
    /// round's.
    pub cumulative: u64,
    /// The number of the pattern's outliers this round.
    pub this_round: u64,
    /// The number of distinct sources, this round and among the carried-over
    /// outliers.
    pub sources: u32,
    /// The 3 sources with the most raw events, each an IP or an endpoint id
    /// string, ties going to the lower in string order.
    pub top_sources: Vec<String>,
    /// The number of this pattern's detection events dropped by the
    /// per-pattern cap, as in [`FarOutlierDetail::Prefix`]'s
    /// `truncated_in_pattern`.
    pub truncated_in_pattern: u64,
    /// The rule comparison; `None` means it does not exist for this clustering type.
    pub rule_likeness: Option<super::RuleLikeness>,
}

/// The detail of a [`DetectionModel::SourceConcentratedOutlier`] detection.
///
/// `Debug` is derived: `top_shapes` and `top_destinations` are printed as
/// is, because RFC 0008 leaves their classification and masking to RFC 0010
/// D112. The top-3 lists break ties by string order. The collection limits,
/// other than [`MAX_REPRESENTATIVES`], are producer contracts, not
/// validation rules.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SourceConcentratedOutlierDetail {
    /// The number of the source's new outliers this round.
    pub outliers: u64,
    /// The number of the source's new raw events this round.
    pub events: u64,
    /// The round's outlier rate.
    pub base_rate: f64,
    /// The number of distinct token patterns among the source's outliers for
    /// the prefix approach, and of distinct nearest clusters otherwise.
    pub distinct_shapes: u32,
    /// The 3 most frequent token patterns, or nearest cluster ids as strings.
    pub top_shapes: Vec<String>,
    /// The 3 most frequent `resp_addr` values for network types; empty for
    /// host-record types.
    pub top_destinations: Vec<String>,
    /// At most 3 of the source's new outliers this round; never more than
    /// [`MAX_REPRESENTATIVES`] ([`DetectionEvent::validate`] rule 14).
    pub representatives: Vec<RepresentativeEvent>,
}

/// The detail of a [`DetectionModel::ClusterNovelty`] detection.
///
/// `Debug` is derived: `top_sources` and `shape` are printed as is, because
/// RFC 0008 leaves their classification and masking to RFC 0010 D112. The
/// collection limits, other than [`MAX_REPRESENTATIVES`] and the rule likeness
/// limits ([`DetectionEvent::validate`] rules 14 and 18), are producer contracts.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ClusterNoveltyDetail {
    /// When the cluster was created, in nanoseconds since the Unix epoch,
    /// UTC.
    pub created_at: i64,
    /// The cluster's age in seconds.
    pub age_seconds: u64,
    /// The earliest time of the carried-over outliers absorbed into the
    /// cluster when it was created, in nanoseconds since the Unix epoch, UTC;
    /// `None` when it absorbed none.
    pub first_seen: Option<i64>,
    /// The number of earlier rounds the absorbed carried-over outliers were
    /// outliers in; `None` when the cluster absorbed none.
    pub outlier_rounds: Option<u32>,
    /// The number of the cluster's raw events, this round included.
    pub cumulative: u64,
    /// The number of the cluster's raw events this round.
    pub this_round: u64,
    /// The number of distinct sources seen; counting stops at 64.
    pub sources: u32,
    /// The 3 sources with the most raw events this round, ties going to the
    /// lower in string order.
    pub top_sources: Vec<String>,
    /// The number of related IPs dropped to stay within [`MAX_RELATED_IPS`];
    /// greater than 0 whenever the related IPs were cut.
    pub truncated_related_ips: u64,
    /// What the cluster is.
    pub shape: ClusterShape,
    /// The raw events the detection rests on, at most
    /// [`MAX_REPRESENTATIVES`] ([`DetectionEvent::validate`] rule 14).
    pub representatives: Vec<RepresentativeEvent>,
    /// The rule comparison; `None` means it does not exist for this clustering type.
    pub rule_likeness: Option<super::RuleLikeness>,
}

/// The detail of a [`DetectionModel::ClusterInflowSurge`] detection.
///
/// `Debug` is derived: `top_sources` and `shape` are printed as is, because
/// RFC 0008 leaves their classification and masking to RFC 0010 D112. The
/// collection limits, other than [`MAX_REPRESENTATIVES`] and the rule likeness
/// limits ([`DetectionEvent::validate`] rules 14 and 18), are producer contracts.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ClusterInflowSurgeDetail {
    /// The inflow scored, k.
    pub inflow: u64,
    /// The part of [`inflow`](Self::inflow) carried from rounds that could
    /// not be scored.
    pub carried_inflow: u64,
    /// The inflow expected from the cluster's learned rate.
    pub expected: f64,
    /// The ratio of the inflow to the expected inflow.
    pub ratio: f64,
    /// The 5 sources with the most raw events, each with its count, ties
    /// going to the lower in string order.
    pub top_sources: Vec<(String, u64)>,
    /// The number of related IPs dropped to stay within [`MAX_RELATED_IPS`];
    /// greater than 0 whenever the related IPs were cut.
    pub truncated_related_ips: u64,
    /// What the cluster is.
    pub shape: ClusterShape,
    /// The raw events the detection rests on, from this round's members and
    /// the carried inflow, at most [`MAX_REPRESENTATIVES`]
    /// ([`DetectionEvent::validate`] rule 14).
    pub representatives: Vec<RepresentativeEvent>,
    /// The rule comparison; `None` means it does not exist for this clustering type.
    pub rule_likeness: Option<super::RuleLikeness>,
}

/// The detail of a [`DetectionModel::EmergingPattern`] detection.
///
/// `truncated_sources` and `truncated_destinations` count omitted related
/// IPs separately so a consumer hiding events by address can distinguish a
/// complete side from a cut one. Collection limits other than
/// [`MAX_REPRESENTATIVES`] are producer contracts, not validation rules.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EmergingPatternDetail {
    /// The records of the pattern in the target's window.
    pub records: u64,
    /// The records expected there in that time, from what the cluster
    /// received before.
    pub usual_records: f64,
    /// All records that joined the cluster in the same time.
    pub cluster_records: u64,
    /// The earlier records of the cluster that the comparison rests on.
    pub known_records: u64,
    /// The earliest of the known records, serialized as a nanosecond integer.
    #[serde(with = "jiff::fmt::serde::timestamp::nanosecond::required")]
    pub known_since: jiff::Timestamp,
    /// The place: each feature column with weight greater than zero, in
    /// format order.
    pub columns: Vec<PatternColumn>,
    /// At most 5 sources with the most records, each with its count, ties
    /// going to the lower in string order.
    pub top_sources: Vec<(String, u64)>,
    /// At most 5 destinations with the most records, each with its count,
    /// ties going to the lower in string order. Values are `address`, or
    /// `address:port` where the type has a port, with IPv6 as `[address]:port`.
    pub top_destinations: Vec<(String, u64)>,
    /// The sources that `related_ips` left out to stay within
    /// [`MAX_RELATED_IPS`].
    pub truncated_sources: u64,
    /// The destinations that `related_ips` left out to stay within
    /// [`MAX_RELATED_IPS`].
    pub truncated_destinations: u64,
    /// What the cluster is, as in [`ClusterInflowSurgeDetail::shape`].
    pub shape: ClusterShape,
    /// The raw events of the pattern, at most [`MAX_REPRESENTATIVES`]
    /// ([`DetectionEvent::validate`] rule 14).
    pub representatives: Vec<RepresentativeEvent>,
    /// The events cut by the engine's cap for a round.
    pub truncated: u64,
}

/// An external destination, grouped by name.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Destination {
    /// The group, usually the lowercase registrable domain; a network in CIDR notation with
    /// `name_source` None when the engine has no name. The peer chooses a TLS, HTTP or DNS
    /// name and can forge it: display `name_source` and the addresses in `related_ips` beside
    /// it.
    pub name: String,
    /// Where the name came from.
    pub name_source: DestinationNameSource,
    /// The destination ports, at most 8.
    pub ports: Vec<u16>,
    /// Internal hosts that recently connected to it, this host included.
    pub internal_hosts: u64,
    /// Their share of internal hosts recently connected to any external destination, 0 to 1.
    pub internal_share: f64,
    /// When this host first connected to it, as far as the engine remembers, in nanoseconds
    /// since the Unix epoch, UTC.
    pub first_seen: i64,
}

/// The detail of a periodic connections detection.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PeriodicConnectionsDetail {
    /// The external destination.
    pub destination: Destination,
    /// The destination port.
    pub port: u16,
    /// The IP protocol number.
    pub proto: u8,
    /// Check-ins counted; connections started close together count as one.
    pub check_ins: u64,
    /// The median seconds between check-in starts.
    pub median_interval_secs: f64,
    /// How much intervals scatter for their usual length, as the engine measures it; 0 is
    /// perfectly regular. Not computable from the other fields.
    pub dispersion: f64,
    /// The median bytes sent per check-in.
    pub median_sent_bytes: u64,
    /// How much bytes sent per check-in scatter relative to their median; 0 when that median
    /// is 0.
    pub sent_dispersion: f64,
    /// Hours of the last 24 with a check-in.
    pub active_hours: u8,
    /// The share of check-ins without an answer, 0 to 1.
    pub unanswered_share: f64,
    /// Other hosts that recently did the same to this destination and port and were not
    /// reported.
    pub other_hosts: u64,
    /// This reports again something already reported, because it grew or went on.
    pub repeated: bool,
    /// Detections of this model at this site dropped by the engine's output limit since the
    /// last one it sent for them.
    pub suppressed_detections: u64,
    /// Addresses omitted from `related_ips` because of the model's maximum (see its producer
    /// contract). An address omitted more than once can count more than once.
    pub truncated_related_ips: u64,
}

/// The detail of a large outbound transfer or new destination upload.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OutboundTransferDetail {
    /// The span the amount was judged over; always Day for `NewDestinationUpload`.
    pub basis: TransferBasis,
    /// The external destination.
    pub destination: Destination,
    /// Bytes sent to this destination in that span; for Week only on the days counted,
    /// excluding days already reported on their own.
    pub sent_bytes: u64,
    /// Bytes received from this destination over the same span and counted days.
    pub received_bytes: u64,
    /// Week only, otherwise empty: each counted UTC day start in nanoseconds since the Unix
    /// epoch and bytes sent, oldest first, at most 7.
    pub daily_sent: Vec<(i64, u64)>,
    /// The most this host sent to this destination in one earlier day.
    pub previous_daily_max: u64,
    /// The most this host sent to any one external destination in one earlier day; for
    /// display only.
    pub host_daily_max: u64,
    /// Other internal hosts that uploaded to this destination around the same days; an
    /// estimate when large.
    pub other_uploading_hosts: u64,
    /// When the engine first saw this host, in nanoseconds since the Unix epoch, UTC.
    pub host_first_seen: i64,
    /// This reports again something already reported, because it grew or went on.
    pub repeated: bool,
    /// Detections of this model at this site dropped by the engine's output limit since the
    /// last one it sent for them.
    pub suppressed_detections: u64,
    /// Addresses omitted from `related_ips` because of the model's maximum (see its producer
    /// contract). An address omitted more than once can count more than once.
    pub truncated_related_ips: u64,
}

/// The detail of a remote administration detection. Earlier observations extend only as far as the engine remembers.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RemoteAdminDetail {
    /// Each used channel once.
    pub channels: Vec<RemoteAdminChannel>,
    /// The destination ports, at most 8.
    pub ports: Vec<u16>,
    /// `RemoteExecution` only, at most 16 operations.
    pub operations: Vec<RemoteOperation>,
    /// Distinct internal hosts: for `RemoteExecutionFirstSeen`, hosts the source had not used
    /// this interface on before, even if administered over another interface or channel; for
    /// `RemoteAdminFirstSeen`, hosts reached over the newly used channel up to detection time,
    /// even if administered over another channel; for `RemoteAdminFanOut`, hosts never
    /// administered over any channel before, all channels together.
    pub new_targets: u64,
    /// Hosts it administered in the period before.
    pub usual_targets: u64,
    /// The source's past baseline of new targets compared by `RemoteAdminFanOut`; not
    /// necessarily its highest past count.
    pub previous_max: u64,
    /// When the engine first saw the source, in nanoseconds since the Unix epoch, UTC.
    pub source_first_seen: i64,
    /// The engine could not remember every target: whether one is new is uncertain, or
    /// `new_targets` is an estimate.
    pub target_limit_reached: bool,
    /// The name of the latest executable or other new file the source was seen
    /// writing to an administrative share of the target shortly before the operation.
    /// Supporting evidence; `None` does not mean nothing was uploaded. Always
    /// `None` for `RemoteAdminFirstSeen` and `RemoteAdminFanOut`.
    pub uploaded_file: Option<String>,
    /// This reports again something already reported, because it grew or went on.
    pub repeated: bool,
    /// Detections of this model at this site dropped by the engine's output limit since the
    /// last one it sent for them.
    pub suppressed_detections: u64,
    /// Addresses omitted from `related_ips` because of the model's maximum (see its producer
    /// contract).
    pub truncated_related_ips: u64,
}

/// A remote execution operation.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RemoteOperation {
    /// The remote execution interface.
    pub interface: RemoteInterface,
    /// The DCE-RPC operation number.
    pub opnum: u16,
    /// The operation action.
    pub action: RemoteAction,
    /// The MITRE ATT&CK technique ID, such as T1569.002.
    pub technique: String,
}

/// The source of a destination name.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum DestinationNameSource {
    /// TLS name.
    Tls,
    /// HTTP name.
    Http,
    /// DNS name.
    Dns,
    /// No name; the destination is a network.
    None,
}

/// The span over which an outbound amount was judged.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum TransferBasis {
    /// An hour.
    Hour,
    /// A day.
    Day,
    /// A week.
    Week,
}

/// A remote administration channel.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum RemoteAdminChannel {
    /// Windows Remote Management.
    WinRm,
    /// Remote Desktop Protocol.
    Rdp,
    /// Secure Shell.
    Ssh,
    /// A remote execution interface.
    RemoteExecution,
    /// An accepted connection to `ADMIN$` or a drive administrative share such as `C$`.
    AdminShare,
    /// An SMB session encrypted although the server did not require it;
    /// `RemoteAdminFanOut` only.
    EncryptedSmb,
}

/// A remote execution interface.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum RemoteInterface {
    /// Service control.
    ServiceControl,
    /// Task scheduler.
    TaskScheduler,
    /// Windows Management Instrumentation.
    Wmi,
    /// The older task scheduler interface, `atsvc`.
    LegacyTask,
    /// Remote registry, `winreg`.
    RemoteRegistry,
}

/// A remote execution action.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum RemoteAction {
    /// Create a resource.
    Create,
    /// Start a resource.
    Start,
    /// Change a resource.
    Change,
    /// Execute an operation.
    Execute,
}

/// One feature column describing the place of an emerging pattern.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PatternColumn {
    /// The column's name in the clustering format.
    pub name: String,
    /// The pattern's value and, for a number, the cluster's usual range.
    pub value: PatternValue,
}

/// The value of one feature column of an emerging pattern.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum PatternValue {
    /// A category or a network: the one all records of the pattern have.
    Same {
        /// The shared category or network.
        value: String,
    },
    /// A number in the column's original unit: the pattern's lowest and
    /// highest values and the range containing the middle 90% of the
    /// cluster's known records.
    Range {
        /// The pattern's lowest value.
        low: f64,
        /// The pattern's highest value.
        high: f64,
        /// The lower bound of the cluster's usual range.
        usual_low: f64,
        /// The upper bound of the cluster's usual range.
        usual_high: f64,
    },
}

/// One slot of a window and how far it lies from a centroid.
///
/// What the two values are depends on the detail carrying it:
///
/// - [`WindowOutlierDetail::top_slots`]: `value` is the window's and
///   `centroid_value` the nearest centroid's.
/// - [`WindowClusterNoveltyDetail::top_slots`]: `value` is the new cluster's
///   centroid's and `centroid_value` the nearest pre-existing cluster's
///   centroid's.
/// - [`WindowClusterShiftDetail::top_slots`]: `value` is the window's and
///   `centroid_value` the usual cluster's centroid's.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SlotDeviation {
    /// The slot's start.
    #[serde(with = "jiff::fmt::serde::timestamp::nanosecond::required")]
    pub slot_start: jiff::Timestamp,
    /// The slot's value: a window's before the time-series type's input
    /// transform, a centroid's with the input transform reversed.
    pub value: f64,
    /// The compared centroid's value for this slot, with the input transform
    /// reversed.
    pub centroid_value: f64,
}

/// The detail of a [`DetectionModel::WindowClusterNovelty`] detection.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WindowClusterNoveltyDetail {
    /// The representative window's time series, `<policy id>/<IP>`, with the
    /// IP in the form Rust's [`IpAddr`] `Display` prints.
    pub time_series_id: String,
    /// The representative window's start.
    #[serde(with = "jiff::fmt::serde::timestamp::nanosecond::required")]
    pub window_start: jiff::Timestamp,
    /// The pre-existing cluster nearest to the new one: the one with the
    /// smallest distance between the two centroids over its limit, as
    /// [`DetectionModel::WindowClusterNovelty`] defines it.
    pub nearest_cluster_id: u32,
    /// The distance between the new cluster's centroid and the centroid of
    /// [`nearest_cluster_id`](Self::nearest_cluster_id).
    pub distance: f64,
    /// The limit of [`nearest_cluster_id`](Self::nearest_cluster_id): the
    /// larger of that cluster's radius and the definition's `eps`.
    pub eps: f64,
    /// The number of member windows, absorbed carried outliers included.
    pub windows: u64,
    /// The number of distinct member hosts.
    pub hosts: u64,
    /// At most 3 slots where the new cluster's centroid differs most from
    /// the nearest pre-existing cluster's.
    pub top_slots: Vec<SlotDeviation>,
    /// The number of related IPs dropped to stay within [`MAX_RELATED_IPS`].
    pub truncated_related_ips: u64,
    /// The number of [`DetectionModel::WindowClusterNovelty`] detections of
    /// this round that the per-round output cap cut.
    pub truncated: u64,
    /// The number of sessions in the detection's time window that were not
    /// requested as PCAP because of the PCAP request cap; `None` when the
    /// session lookup failed.
    pub pcap_truncated: Option<u64>,
}

/// The detail of a [`DetectionModel::WindowClusterShift`] detection.
///
/// With a [`device_history`](Self::device_history), the host is a device, and
/// the window is that of the device's representative IP (see
/// [`DeviceHistory`]). The history windows are then those of the IPs of the
/// same address family chosen on earlier days, which can differ from the IP in
/// [`time_series_id`](Self::time_series_id).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WindowClusterShiftDetail {
    /// The time series the window belongs to, `<policy id>/<IP>`, with the IP
    /// in the form Rust's [`IpAddr`] `Display` prints.
    pub time_series_id: String,
    /// The start of the window that left the usual cluster. It is the start of
    /// the window also when the detection's time window is cut.
    #[serde(with = "jiff::fmt::serde::timestamp::nanosecond::required")]
    pub window_start: jiff::Timestamp,
    /// The host's usual cluster.
    pub usual_cluster_id: u32,
    /// The number of history windows in the usual cluster.
    pub usual_windows: u32,
    /// The number of history windows in total.
    pub history_windows: u32,
    /// The cluster the window is in; `None` when the window is an outlier.
    pub current_cluster_id: Option<u32>,
    /// The distance from the window, after the time-series type's input
    /// transform, to the usual cluster's centroid.
    pub distance: f64,
    /// At most 3 slots of the window that differ most from the usual
    /// cluster's centroid.
    pub top_slots: Vec<SlotDeviation>,
    /// The number of [`DetectionModel::WindowClusterShift`] detections of
    /// this round and this policy that the per-round, per-policy output cap
    /// cut.
    pub truncated: u64,
    /// The number of sessions in the detection's time window that were not
    /// requested as PCAP because of the PCAP request cap; `None` when the
    /// session lookup failed.
    pub pcap_truncated: Option<u64>,
    /// What a detection judged by device says about the device. `None` for a
    /// detection judged by IP, so always for a customer with DAI off.
    pub device_history: Option<DeviceHistory>,
}

/// The detail of a [`DetectionModel::TimeOfWeekDeviation`] detection.
///
/// With a [`device_history`](Self::device_history), the host is a device, and
/// every value, usual value and slot is that of the device, summed over the
/// IPs whose values are in the sum (see [`DeviceHistory`]). In a network
/// detection, one whose primary subject is a [`PrimarySubject::Network`], they
/// are those of the network.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TimeOfWeekDeviationDetail {
    /// The time series of the primary subject.
    ///
    /// For a host detection it is that of the subject's IP, `<policy id>/<IP>`,
    /// with the IP in the form Rust's [`IpAddr`] `Display` prints. With a
    /// `device_history`, it names the representative IP only, while the values
    /// are the device's.
    ///
    /// For a network detection it is `<policy id>/net:<encoded name>`, whose
    /// part after the `/` is what
    /// [`encode_network_series`](super::encode_network_series) returns for the
    /// subject's `name`.
    pub time_series_id: String,
    /// The start of the window that deviates. It is the start of the window
    /// also when the detection's time window is cut.
    #[serde(with = "jiff::fmt::serde::timestamp::nanosecond::required")]
    pub window_start: jiff::Timestamp,
    /// Which judgement decided the score; [`value`](Self::value) and the
    /// `usual_*` fields are that judgement's.
    pub basis: DeviationBasis,
    /// Which earlier windows the usual values come from.
    pub history: DeviationHistory,
    /// The number of windows the usual values were computed from.
    pub history_windows: u32,
    /// The value of [`basis`](Self::basis): the top slot's value or the day
    /// total.
    pub value: f64,
    /// The usual maximum of [`basis`](Self::basis).
    pub usual_max: f64,
    /// The usual mean of [`basis`](Self::basis).
    pub usual_mean: f64,
    /// The usual standard deviation of [`basis`](Self::basis).
    pub usual_std_dev: f64,
    /// At most 12 deviating slots of the window, highest score first.
    pub slots: Vec<DeviatingSlot>,
    /// The number of all deviating slots of the window.
    pub slot_count: u32,
    /// The window's day total. For a host detection, `Some` only for
    /// `sum_orig_bytes` and `sum_resp_bytes` series; for a network detection,
    /// `Some` for every series type.
    pub day_total: Option<DayTotal>,
    /// The number of other hosts, or of other networks for a network
    /// detection, that qualified in the same slot
    /// ([`DeviationBasis::Slot`]) or on the same day total
    /// ([`DeviationBasis::DayTotal`]), counted before the output cap. With
    /// a `device_history`, a host is a device, or an IP without a known device.
    pub co_deviating_hosts: u64,
    /// The number of [`DetectionModel::TimeOfWeekDeviation`] detections of
    /// this window and this policy that the per-window, per-policy output cap
    /// cut.
    pub truncated: u64,
    /// The number of sessions in the detection's time window that were not
    /// requested as PCAP because of the PCAP request cap; `None` when the
    /// session lookup failed, and always for a network detection, for which no
    /// packets are requested.
    ///
    /// With a `device_history`, the sessions counted are those of all the
    /// summed IPs inside the device's occupancies, over the time window before
    /// the cut.
    pub pcap_truncated: Option<u64>,
    /// What a detection judged by device says about the device. `None` for a
    /// detection judged by IP, so always for a customer with DAI off, and
    /// always `None` for a network detection.
    pub device_history: Option<DeviceHistory>,
    /// The last time before the window, and at most 35 days before
    /// [`window_start`](Self::window_start), at which the set of addresses
    /// counted for the network of a network detection changed; `None` when
    /// there was no such change.
    ///
    /// Engines always send `None`, and `REview` fills it on receipt. It is
    /// always `None` for a host detection. This crate does not check it.
    #[serde(
        default,
        serialize_with = "jiff::fmt::serde::timestamp::nanosecond::optional::serialize",
        deserialize_with = "deserialize_optional_nanosecond"
    )]
    pub range_changed: Option<jiff::Timestamp>,
}

/// The judgement that decided a [`TimeOfWeekDeviationDetail`]'s score.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DeviationBasis {
    /// The highest-scoring slot.
    Slot,
    /// The window's day total.
    DayTotal,
}

/// The earlier windows a [`TimeOfWeekDeviationDetail`]'s usual values come
/// from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DeviationHistory {
    /// Windows on the same day of the week.
    SameWeekday,
    /// Weekday windows for a weekday, weekend windows for a weekend day.
    WeekdayOrWeekend,
}

/// A slot of a [`TimeOfWeekDeviationDetail`]'s window that deviates from its
/// usual values.
///
/// The values are those of the IP or the network, or, with a
/// [`device_history`](TimeOfWeekDeviationDetail::device_history), those of the
/// device, summed over the summed IPs.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DeviatingSlot {
    /// The slot's start.
    #[serde(with = "jiff::fmt::serde::timestamp::nanosecond::required")]
    pub slot_start: jiff::Timestamp,
    /// The slot's value.
    pub value: f64,
    /// The slot's usual maximum.
    pub usual_max: f64,
    /// The slot's score.
    pub score: f64,
}

/// The day total of a [`TimeOfWeekDeviationDetail`]'s window: that of the IP
/// or the network, or, with a
/// [`device_history`](TimeOfWeekDeviationDetail::device_history), that of the
/// device, summed over the summed IPs.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DayTotal {
    /// The window's total.
    pub value: f64,
    /// The usual maximum of the total.
    pub usual_max: f64,
    /// The usual mean of the total.
    pub usual_mean: f64,
    /// The total's score; `None` when the day total did not qualify.
    pub score: Option<f64>,
}

/// The detail of a [`DetectionModel::TimeSeriesFirstSeen`] detection.
///
/// With a [`device_history`](Self::device_history), the host is a device, and
/// the values, slots and idle days are those of the device, summed over its
/// IPs (see [`DeviceHistory`]).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TimeSeriesFirstSeenDetail {
    /// The time series of the primary subject's IP, `<policy id>/<IP>`, with
    /// the IP in the form Rust's [`IpAddr`] `Display` prints. With a
    /// `device_history`, it names the representative IP only, while the values
    /// are the device's.
    pub time_series_id: String,
    /// The start of the window the host is active in. It is the start of the
    /// window also when the detection's time window is cut.
    #[serde(with = "jiff::fmt::serde::timestamp::nanosecond::required")]
    pub window_start: jiff::Timestamp,
    /// The start of the last earlier window with a row for the host; `None`
    /// when there is none in the last 35 days.
    #[serde(
        serialize_with = "jiff::fmt::serde::timestamp::nanosecond::optional::serialize",
        deserialize_with = "deserialize_optional_nanosecond"
    )]
    pub last_seen: Option<jiff::Timestamp>,
    /// The number of days the host was idle: 14 to 34, or 14 when
    /// [`last_seen`](Self::last_seen) is `None`.
    pub idle_days: u32,
    /// The start of the host's first slot with a value > 0. With a
    /// `device_history`, it can come from another IP than the representative
    /// one and be earlier than the detection's `time`.
    #[serde(with = "jiff::fmt::serde::timestamp::nanosecond::required")]
    pub first_slot: jiff::Timestamp,
    /// The number of the host's slots with a value > 0.
    pub active_slots: u32,
    /// The host's total in the window.
    pub value: f64,
    /// The number of qualifying hosts of this policy in the window, this one
    /// included, counted before the output cap. With a `device_history`, a host
    /// is a device, or an IP without a known device.
    pub new_hosts: u64,
    /// The number of [`DetectionModel::TimeSeriesFirstSeen`] detections of
    /// this window and this policy that the per-window, per-policy output cap
    /// cut.
    pub truncated: u64,
    /// The number of sessions in the detection's time window that were not
    /// requested as PCAP because of the PCAP request cap; `None` when the
    /// session lookup failed.
    ///
    /// With a `device_history`, the sessions counted are those of all the
    /// device's IPs inside its occupancies, over the time window before the
    /// cut.
    pub pcap_truncated: Option<u64>,
    /// What a detection judged by device says about the device. `None` for a
    /// detection judged by IP, so always for a customer with DAI off.
    pub device_history: Option<DeviceHistory>,
}

/// What a time-series detection judged by device says about the device.
///
/// A [`WindowClusterShiftDetail`], [`TimeOfWeekDeviationDetail`] or
/// [`TimeSeriesFirstSeenDetail`] carries it when the engine compared the
/// window with the history of the device that used the IP, and not with that of
/// the IP. A detection judged by IP carries none, so none does for a customer
/// with DAI (device and account identification) off. A
/// [`TimeOfWeekDeviation`](DetectionModel::TimeOfWeekDeviation) detection about
/// a customer network carries none either.
///
/// It only explains the detection. It is what the manager answered to the
/// [`DeviceOccupancyRequest`](super::DeviceOccupancyRequest) when the engine
/// judged, so a later lookup can differ. Receivers show it and never use it to
/// choose the subject, to group, to match lists or to respond. It carries no
/// device ID or name.
///
/// [`DetectionEvent::validate`] checks only the number of
/// [`other_ips`](Self::other_ips) (rule 16).
///
/// # Producer contract
///
/// For a detection judged by device, the producer contracts of
/// [`WindowClusterShift`](DetectionModel::WindowClusterShift),
/// [`TimeOfWeekDeviation`](DetectionModel::TimeOfWeekDeviation) and
/// [`TimeSeriesFirstSeen`](DetectionModel::TimeSeriesFirstSeen) use these
/// terms. For one judged by IP or about a customer network, nothing here
/// applies. An **occupancy**, a time range in which the device used one IP, and
/// its `bound` and `shared_adapter` marks are those of
/// [`Occupancy`](super::Occupancy).
///
/// **Host.** A host in the counts
/// ([`co_deviating_hosts`](TimeOfWeekDeviationDetail::co_deviating_hosts),
/// [`new_hosts`](TimeSeriesFirstSeenDetail::new_hosts)) and in "one detection
/// per host" is a device, or an IP without a known device.
///
/// **Representative IP.** The primary subject and `time_series_id` name one IP
/// of the device.
///
/// - `WindowClusterShift`: of the device's IPs, the one with the largest day
///   total, chosen for IPv4 and IPv6 separately, ties in IP order. IPs that
///   another device also occupied that day, and IPs on the engine exclusion
///   list, are left out. Only the windows of chosen IPs are judged, each
///   against the IPs of the same address family chosen on earlier days. The
///   other fields are those of the chosen IP's window.
/// - `TimeOfWeekDeviation` and `TimeSeriesFirstSeen`: the IP with the largest
///   value in what decided the score, ties in IP order. That is the slot for
///   [`DeviationBasis::Slot`], and otherwise the day's total inside the
///   device's occupancies. For `TimeOfWeekDeviation`, only the IPs whose values
///   are in the sum are candidates; an IP left out of the sum is never the
///   subject. If any candidate has such a value in slots that lie wholly in
///   `bound` time, only those are considered.
///
/// **Values.** In `TimeOfWeekDeviation` and `TimeSeriesFirstSeen`, `value`,
/// `usual_*`, `slots`, `slot_count`, `day_total`, `first_slot`,
/// `active_slots`, `last_seen` and `idle_days` are those of the device, summed
/// over its IPs (for `TimeOfWeekDeviation`, over the summed ones).
/// `first_slot` can come from another IP and be earlier than `time`.
///
/// **Time window.** The target's `window` is the one the model defines for a
/// detection judged by IP, the original time window, cut to the device's
/// occupancies of the representative IP.
///
/// - Only slots wholly inside an occupancy stay, and the end is the last
///   slot's start + slot size − 1 ns, as for every time window of these
///   models.
/// - The cut uses the `bound` occupancies if the representative IP was chosen
///   by `bound` time, or, for `WindowClusterShift`, if a slot of the original
///   time window lies wholly in one of them. Otherwise it uses all of the
///   device's occupancies of that IP. Adjoining occupancies among those used
///   are one piece, so a change of `shared_adapter` alone never shortens the
///   time window.
/// - If several pieces remain, it is the one with the scoring slot
///   ([`DeviationBasis::Slot`]), the one with the largest total of the
///   representative IP ([`DeviationBasis::DayTotal`], `TimeSeriesFirstSeen`),
///   or the one that overlaps the original time window longest
///   (`WindowClusterShift`). Ties go to the earliest.
/// - If none remains for `WindowClusterShift`, it is the longest piece within
///   the window, counted in whole slots, the earliest of equal ones. If no
///   piece holds a whole slot, the original time window stays.
///
/// **`time`.** For [`DeviationBasis::Slot`], the start of the scoring slot. For
/// [`DeviationBasis::DayTotal`] and `TimeSeriesFirstSeen`, the start of the
/// first slot in the cut time window where the representative IP has a value
/// above 0. For `WindowClusterShift`, the start of the cut time window.
/// `window_start` stays the start of the window.
///
/// **`pcap_truncated`.** For the two models that sum, `TimeOfWeekDeviation` and
/// `TimeSeriesFirstSeen`, the sessions counted are those of all the device's
/// IPs (for `TimeOfWeekDeviation`, of the summed IPs) inside its occupancies,
/// over the time window before the cut.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceHistory {
    /// Other IPs that had a value above 0 in the window inside an occupancy of
    /// the same device.
    ///
    /// Largest total first, ties in IP order, at most [`MAX_OTHER_IPS`]. For
    /// `TimeOfWeekDeviation`, only IPs whose values are in the sum. IPs on the
    /// engine exclusion list are left out.
    pub other_ips: Vec<IpAddr>,
    /// The number of other IPs before the cut to [`MAX_OTHER_IPS`].
    pub other_ip_count: u64,
    /// Whether any occupancy whose values were used, in the window or in the
    /// history it was compared with, is marked
    /// [`shared_adapter`](super::Occupancy::shared_adapter) and has a slot with
    /// a value above 0.
    ///
    /// **Exception:** the history of `WindowClusterShift` is judged by the day,
    /// because only day totals are kept. It counts if, on a past day used in
    /// the comparison, the chosen IP's day total is above 0 and an occupancy of
    /// the device on that IP that overlaps the day is marked. Occupancies on
    /// the device's other IPs do not count. The window itself is judged by its
    /// slots, as in the other two models.
    pub shared_adapter: bool,
}

/// Deserializes an optional integer number of nanoseconds from the Unix
/// epoch, as `jiff::fmt::serde::timestamp::nanosecond::optional` serializes
/// it: an `i128` inside `Some`.
///
/// Jiff's own deserializer reads that integer as an `i64`, so it rejects
/// every timestamp beyond the `i64` range that its serializer writes and that
/// `jiff::fmt::serde::timestamp::nanosecond::required` reads back. This one
/// reads it as the `i128` it was written as.
fn deserialize_optional_nanosecond<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<jiff::Timestamp>, D::Error> {
    Option::<i128>::deserialize(deserializer)?
        .map(|nanos| jiff::Timestamp::from_nanosecond(nanos).map_err(serde::de::Error::custom))
        .transpose()
}

/// The detail of a [`DetectionModel::ScenarioMatch`] or
/// [`DetectionModel::PolicyScenarioMatch`] detection: the scenario, and what the
/// engine counted for the key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenarioMatchDetail {
    /// The scenario's id,
    /// [`DetectionScenario::id`](super::DetectionScenario::id).
    pub scenario_id: Uuid,
    /// The revision of the scenario's content that made the detection,
    /// [`DetectionScenario::revision`](super::DetectionScenario::revision).
    pub scenario_revision: u64,
    /// The scenario's name in that revision.
    pub scenario_name: String,
    /// What the scenario counts.
    pub method: ScenarioMethod,
    /// The counted field, for example `orig_bytes`; `None` for
    /// [`ScenarioMethod::EventCount`].
    pub field: Option<String>,
    /// What the scenario counts for separately, always together with the site.
    pub group_by: ScenarioGroupBy,
    /// The length of the scenario's time window, in seconds.
    pub timespan_secs: u32,
    /// The scenario's threshold.
    pub threshold: u64,
    /// What was counted for the key in the window, at least
    /// [`threshold`](Self::threshold) ([`DetectionEvent::validate`] rule 17).
    pub observed: u64,
    /// Whether the number of distinct values reached the engine's limit, so
    /// that the real number can be higher than [`observed`](Self::observed).
    pub observed_capped: bool,
    /// The number of records counted.
    pub record_count: u64,
    /// The number of related IPs left out.
    pub truncated_related_ips: u64,
    /// Whether the engine still remembered an earlier detection of the same key
    /// when it emitted this one.
    pub repeated: bool,
}

/// What a detection scenario counts for a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ScenarioMethod {
    /// The number of records.
    EventCount,
    /// The number of distinct values of a field.
    ValueCount,
    /// The sum of the values of a field.
    ValueSum,
}

/// The addresses in the key a detection scenario counts for. The site is always
/// a part of the key too.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ScenarioGroupBy {
    /// The source IP.
    Source,
    /// The destination IP.
    Destination,
    /// The source IP and the destination IP together.
    Pair,
}

impl DetectionEvent {
    /// Checks the rules a well-formed detection event follows.
    ///
    /// The rules, numbered as [`DetectionEventError::rule`] reports them:
    ///
    /// 1. `detail`'s variant matches `detection_model`.
    /// 2. For [`Target::RawEvent`]: `sensor` is `Some`, and `body`'s variant
    ///    matches `raw_event_kind`.
    /// 3. For [`PrimarySubject::Sensor`]: `sensor` is `Some`.
    /// 4. For [`Target::Subject`]: `window.start <= window.end`.
    /// 5. For [`Target::Subject`]: at most [`MAX_RELATED_IPS`] related IPs.
    /// 6. `score` is finite.
    /// 7. For [`Target::RawEvent`]: `time` equals the raw event's time, the
    ///    Giganto key timestamp in that target's `time`.
    ///
    /// Rules 8 and 9 are not checked here: they are the checks `REview` makes
    /// on receipt, against its own state.
    ///
    /// 10. For [`Detail::WindowOutlier`]: the target is [`Target::Subject`]
    ///     with a [`PrimarySubject::Host`] primary subject; `top_slots` has at
    ///     most 3 entries; and `time_series_id` contains `/`, the part after
    ///     the first `/` parses as an [`IpAddr`], and that address equals the
    ///     host's `ip`. The part before `/` is not checked.
    /// 11. For [`PrimarySubject::Endpoint`]: `sensor` is `Some` and equals
    ///     `endpoint_id` as a lowercase hyphenated UUID string
    ///     (`endpoint_id.to_string()`).
    /// 12. For [`Target::RawEvent`] whose body has a host header (a Sysmon
    ///     body whose `endpoint` is `Some`, or a [`WindowsEventLog`],
    ///     [`Journald`], [`Auditd`], [`super::raw_event::Amsi`],
    ///     [`super::raw_event::Etw`], [`super::raw_event::EndpointVerdict`],
    ///     [`super::raw_event::MacosProcessExec`],
    ///     [`super::raw_event::MacosProcessExit`],
    ///     [`super::raw_event::MacosFile`], [`super::raw_event::MacosNetwork`]
    ///     or [`super::raw_event::MacosEvent`] body): `sensor` equals the
    ///     header's `endpoint_id` as a lowercase hyphenated UUID string. A
    ///     Sysmon body whose `endpoint` is `None` is not checked by this rule,
    ///     and a Sysmon body's `agent_id` is never compared.
    ///
    /// Rules 11 and 12 compare strings exactly: an uppercase or unhyphenated
    /// form of the same UUID breaks them.
    ///
    /// Rule 13 is not checked here either; like rules 8 and 9 it is a check
    /// the receiver makes against its own state:
    ///
    /// 13. The receiver accepts an event with a [`PrimarySubject::Endpoint`]
    ///     subject only when the endpoint is registered, its customer is the
    ///     sending engine node's current customer, and that customer has no
    ///     customer data deletion job. A [`PrimarySubject::Host`] event whose
    ///     `sensor` is a registered endpoint id is a detection about that
    ///     endpoint, and the receiver applies the same check to it: the
    ///     endpoint is registered, its customer is the sending engine node's
    ///     current customer, and that customer has no customer data deletion
    ///     job.
    ///
    /// Rules 14 and 15 are checked after rule 12, rule 14 first:
    ///
    /// 14. For [`Detail::SourceConcentratedOutlier`],
    ///     [`Detail::ClusterNovelty`], [`Detail::ClusterInflowSurge`] or
    ///     [`Detail::EmergingPattern`]:
    ///     `representatives` has at most [`MAX_REPRESENTATIVES`] entries.
    /// 15. For [`Detail::ClusterNovelty`], [`Detail::ClusterInflowSurge`] or
    ///     [`Detail::EmergingPattern`]:
    ///     the target is [`Target::Subject`] with a
    ///     [`PrimarySubject::Cluster`] primary subject. For
    ///     [`Detail::SourceConcentratedOutlier`]: the target is
    ///     [`Target::Subject`] with a [`PrimarySubject::Host`] or
    ///     [`PrimarySubject::Endpoint`] primary subject.
    ///
    ///     For [`Detail::PeriodicConnections`], [`Detail::LargeOutboundTransfer`],
    ///     [`Detail::NewDestinationUpload`], [`Detail::RemoteExecutionFirstSeen`],
    ///     [`Detail::RemoteAdminFirstSeen`], [`Detail::RemoteAdminFanOut`],
    ///     [`Detail::RemoteFileEncryption`], [`Detail::CredentialStoreRead`] and
    ///     [`Detail::ReverseConnection`]:
    ///     the target is [`Target::Subject`] with a [`PrimarySubject::Host`].
    ///
    /// The seven network account-attack and IPv6 details also require a host subject
    /// under rule 15; their other producer obligations are not checked.
    ///
    /// Rule 16 is checked after rule 15:
    ///
    /// 16. For [`Detail::WindowClusterNovelty`],
    ///     [`Detail::WindowClusterShift`], [`Detail::TimeOfWeekDeviation`] or
    ///     [`Detail::TimeSeriesFirstSeen`]: the target is [`Target::Subject`]
    ///     with a [`PrimarySubject::Cluster`] primary subject for
    ///     `WindowClusterNovelty`, a [`PrimarySubject::Host`] one for the
    ///     other three, or, for `TimeOfWeekDeviation` only, a
    ///     [`PrimarySubject::Network`] one; `top_slots` has at most 3 entries
    ///     and `slots` at most 12; a `TimeOfWeekDeviation` has a nonempty
    ///     `slots` or a `day_total` whose `score` is `Some`; and
    ///     `time_series_id` contains `/`. For a cluster or host subject, the
    ///     part after the first `/` parses as an [`IpAddr`], and that address
    ///     equals the subject's `ip` when it is a host. For a network subject,
    ///     `related_ips` is empty, and the name that
    ///     [`decode_network_series`](super::decode_network_series) reads from
    ///     that part is exactly the subject's `name`; its `customer` and `role`
    ///     are not checked. The part before `/` is not checked. In a
    ///     detection judged by device, one with a `device_history`, the
    ///     subject's `ip` and `time_series_id` both name the device's
    ///     representative IP, while the values can be those of several IPs
    ///     (see [`DeviceHistory`]). A `device_history` has at most
    ///     [`MAX_OTHER_IPS`] `other_ips`; nothing else about it is checked.
    ///     Rule 15 does not cover these four details, so this rule reports
    ///     their target checks too.
    ///
    /// Rule 17 is checked after rule 16:
    ///
    /// 17. For [`Detail::ScenarioMatch`] or [`Detail::PolicyScenarioMatch`]:
    ///     the target is [`Target::Subject`] with a [`PrimarySubject::Host`]
    ///     primary subject; `category` is `None` for `PolicyScenarioMatch`; and
    ///     `observed` is at least `threshold`. Whether a `ScenarioMatch` has a
    ///     `category` is not checked.
    ///
    /// 18. Rule likeness on the four clustering details satisfies
    ///     [`super::RuleLikeness::validate`].
    ///
    /// Where rules 10, 15, 16 and 17 do not name the subjects a detail allows, it
    /// accepts [`PrimarySubject::Network`] and [`PrimarySubject::Cluster`]
    /// subjects. For every detail, whether to take those depends on the
    /// connection and request, which the receiver checks. A
    /// [`PrimarySubject::Endpoint`] subject falls under none of rules 3, 8 and
    /// 9; rules 4 to 6 apply to it as to every subject.
    ///
    /// [`WindowsEventLog`]: super::raw_event::WindowsEventLog
    /// [`Journald`]: super::raw_event::Journald
    /// [`Auditd`]: super::raw_event::Auditd
    ///
    /// # Errors
    ///
    /// Returns the first rule, in the order 1 to 7, 10, 11, 12, 14, 15, 16,
    /// 17, 18, that the event breaks.
    pub fn validate(&self) -> Result<(), DetectionEventError> {
        let detail = self.detail.detection_model();
        if detail != self.detection_model {
            return Err(DetectionEventError::DetailMismatch {
                detection_model: self.detection_model,
                detail,
            });
        }
        match &self.target {
            Target::RawEvent { body, .. } => {
                if self.sensor.is_none() {
                    return Err(DetectionEventError::RawEventWithoutSensor);
                }
                let body = raw_event_body_kind(body);
                if body != self.raw_event_kind {
                    return Err(DetectionEventError::RawEventBodyMismatch {
                        raw_event_kind: self.raw_event_kind,
                        body,
                    });
                }
            }
            Target::Subject {
                primary,
                related_ips,
                window,
            } => {
                if matches!(primary, PrimarySubject::Sensor) && self.sensor.is_none() {
                    return Err(DetectionEventError::SensorSubjectWithoutSensor);
                }
                if window.start > window.end {
                    return Err(DetectionEventError::InvertedWindow {
                        start: window.start,
                        end: window.end,
                    });
                }
                if related_ips.len() > MAX_RELATED_IPS {
                    return Err(DetectionEventError::TooManyRelatedIps {
                        count: related_ips.len(),
                    });
                }
            }
        }
        if !self.score.is_finite() {
            return Err(DetectionEventError::NonFiniteScore { score: self.score });
        }
        if let Target::RawEvent { time, .. } = &self.target
            && *time != self.time
        {
            return Err(DetectionEventError::RawEventTimeMismatch {
                time: self.time,
                raw_event_time: *time,
            });
        }
        if let Detail::WindowOutlier(detail) = &self.detail {
            validate_window_outlier(&self.target, detail)?;
        }
        if let Target::Subject {
            primary: PrimarySubject::Endpoint { endpoint_id, .. },
            ..
        } = &self.target
            && !self
                .sensor
                .as_deref()
                .is_some_and(|sensor| names_endpoint(sensor, endpoint_id))
        {
            return Err(DetectionEventError::EndpointSensorMismatch {
                endpoint_id: *endpoint_id,
                sensor: self.sensor.clone(),
            });
        }
        if let Target::RawEvent { body, .. } = &self.target
            && let Some(header) = raw_event_body_endpoint(body)
            && let Some(sensor) = &self.sensor
            && !names_endpoint(sensor, &header.endpoint_id)
        {
            return Err(DetectionEventError::RawEventEndpointSensorMismatch {
                endpoint_id: header.endpoint_id,
                sensor: sensor.clone(),
            });
        }
        if let Some(representatives) = detail_representatives(&self.detail)
            && representatives.len() > MAX_REPRESENTATIVES
        {
            return Err(DetectionEventError::TooManyRepresentatives {
                count: representatives.len(),
            });
        }
        if !detail_allows_target(&self.detail, &self.target) {
            return Err(DetectionEventError::TargetMismatch {
                detection_model: self.detail.detection_model(),
            });
        }
        validate_time_series_detail(&self.target, &self.detail)
            .map_err(DetectionEventError::InvalidTimeSeriesDetail)?;
        validate_scenario_match(&self.target, self.category, &self.detail)
            .map_err(DetectionEventError::InvalidScenarioMatch)?;
        validate_rule_likeness(&self.detail)?;
        Ok(())
    }
}

/// Checks rule 18 after all other detection validation rules.
fn validate_rule_likeness(detail: &Detail) -> Result<(), DetectionEventError> {
    let likeness = match detail {
        Detail::FarOutlier(FarOutlierDetail::Prefix { rule_likeness, .. }) => rule_likeness,
        Detail::RepeatedOutlier(detail) => &detail.rule_likeness,
        Detail::ClusterNovelty(detail) => &detail.rule_likeness,
        Detail::ClusterInflowSurge(detail) => &detail.rule_likeness,
        _ => return Ok(()),
    };
    if let Some(likeness) = likeness {
        likeness
            .validate()
            .map_err(DetectionEventError::InvalidRuleLikeness)?;
    }
    Ok(())
}

/// Returns the representatives of a detail that carries them, the details
/// rule 14 of [`DetectionEvent::validate`] bounds.
fn detail_representatives(detail: &Detail) -> Option<&[RepresentativeEvent]> {
    match detail {
        Detail::SourceConcentratedOutlier(detail) => Some(&detail.representatives),
        Detail::ClusterNovelty(detail) => Some(&detail.representatives),
        Detail::ClusterInflowSurge(detail) => Some(&detail.representatives),
        Detail::EmergingPattern(detail) => Some(&detail.representatives),
        _ => None,
    }
}

/// Returns whether `target` is one rule 15 of [`DetectionEvent::validate`]
/// allows for `detail`; every target is allowed for a detail the rule does
/// not cover.
fn detail_allows_target(detail: &Detail, target: &Target) -> bool {
    let primary = match target {
        Target::Subject { primary, .. } => Some(primary),
        Target::RawEvent { .. } => None,
    };
    match detail {
        Detail::ClusterNovelty(_) | Detail::ClusterInflowSurge(_) | Detail::EmergingPattern(_) => {
            matches!(primary, Some(PrimarySubject::Cluster { .. }))
        }
        Detail::PeriodicConnections(_)
        | Detail::LargeOutboundTransfer(_)
        | Detail::NewDestinationUpload(_)
        | Detail::RemoteExecutionFirstSeen(_)
        | Detail::RemoteAdminFirstSeen(_)
        | Detail::NetworkPasswordSpray(_)
        | Detail::NetworkPasswordGuessing(_)
        | Detail::AccountEnumeration(_)
        | Detail::NetworkKerberoasting(_)
        | Detail::AsRepRoasting(_)
        | Detail::RogueIpv6Router(_)
        | Detail::RemoteFileEncryption(_)
        | Detail::ReverseConnection(_)
        | Detail::CredentialStoreRead(_)
        | Detail::Ipv6AddressConflict(_)
        | Detail::RemoteAdminFanOut(_) => matches!(primary, Some(PrimarySubject::Host { .. })),
        Detail::SourceConcentratedOutlier(_) => matches!(
            primary,
            Some(PrimarySubject::Host { .. } | PrimarySubject::Endpoint { .. })
        ),
        _ => true,
    }
}

/// Returns whether `sensor` is `endpoint_id` as a lowercase hyphenated UUID
/// string, the form rules 11 and 12 of [`DetectionEvent::validate`] require.
fn names_endpoint(sensor: &str, endpoint_id: &Uuid) -> bool {
    sensor
        == endpoint_id
            .hyphenated()
            .encode_lower(&mut Uuid::encode_buffer())
}

/// Checks rule 10 of [`DetectionEvent::validate`] for a
/// [`Detail::WindowOutlier`] event.
fn validate_window_outlier(
    target: &Target,
    detail: &WindowOutlierDetail,
) -> Result<(), DetectionEventError> {
    let Target::Subject { primary, .. } = target else {
        return Err(DetectionEventError::InvalidWindowOutlier(
            WindowOutlierViolation::NotSubjectTarget,
        ));
    };
    let PrimarySubject::Host { ip: host, .. } = primary else {
        return Err(DetectionEventError::InvalidWindowOutlier(
            WindowOutlierViolation::NotHostSubject,
        ));
    };
    if detail.top_slots.len() > MAX_TOP_SLOTS {
        return Err(DetectionEventError::InvalidWindowOutlier(
            WindowOutlierViolation::TooManyTopSlots {
                count: detail.top_slots.len(),
            },
        ));
    }
    let Some((_, ip)) = detail.time_series_id.split_once('/') else {
        return Err(DetectionEventError::InvalidWindowOutlier(
            WindowOutlierViolation::TimeSeriesIdWithoutSlash,
        ));
    };
    let Ok(ip) = ip.parse::<IpAddr>() else {
        return Err(DetectionEventError::InvalidWindowOutlier(
            WindowOutlierViolation::TimeSeriesIdWithoutIp,
        ));
    };
    if ip != *host {
        return Err(DetectionEventError::InvalidWindowOutlier(
            WindowOutlierViolation::TimeSeriesIpMismatch {
                time_series_ip: ip,
                host: *host,
            },
        ));
    }
    Ok(())
}

/// Checks rule 16 of [`DetectionEvent::validate`] for a
/// [`Detail::WindowClusterNovelty`], [`Detail::WindowClusterShift`],
/// [`Detail::TimeOfWeekDeviation`] or [`Detail::TimeSeriesFirstSeen`] event;
/// every other detail passes.
fn validate_time_series_detail(
    target: &Target,
    detail: &Detail,
) -> Result<(), TimeSeriesDetailViolation> {
    let (time_series_id, top_slots, slots) = match detail {
        Detail::WindowClusterNovelty(detail) => (&detail.time_series_id, detail.top_slots.len(), 0),
        Detail::WindowClusterShift(detail) => (&detail.time_series_id, detail.top_slots.len(), 0),
        Detail::TimeOfWeekDeviation(detail) => (&detail.time_series_id, 0, detail.slots.len()),
        Detail::TimeSeriesFirstSeen(detail) => (&detail.time_series_id, 0, 0),
        _ => return Ok(()),
    };
    let device_history = match detail {
        Detail::WindowClusterShift(detail) => detail.device_history.as_ref(),
        Detail::TimeOfWeekDeviation(detail) => detail.device_history.as_ref(),
        Detail::TimeSeriesFirstSeen(detail) => detail.device_history.as_ref(),
        _ => None,
    };
    let detection_model = detail.detection_model();
    let Target::Subject {
        primary,
        related_ips,
        ..
    } = target
    else {
        return Err(TimeSeriesDetailViolation::NotSubjectTarget { detection_model });
    };
    let allowed = match primary {
        PrimarySubject::Cluster { .. } => detection_model == DetectionModel::WindowClusterNovelty,
        PrimarySubject::Host { .. } => detection_model != DetectionModel::WindowClusterNovelty,
        PrimarySubject::Network { .. } => detection_model == DetectionModel::TimeOfWeekDeviation,
        PrimarySubject::Sensor | PrimarySubject::Endpoint { .. } => false,
    };
    if !allowed {
        return Err(TimeSeriesDetailViolation::WrongPrimarySubject { detection_model });
    }
    if top_slots > MAX_TOP_SLOTS {
        return Err(TimeSeriesDetailViolation::TooManyTopSlots { count: top_slots });
    }
    if slots > MAX_DEVIATING_SLOTS {
        return Err(TimeSeriesDetailViolation::TooManySlots { count: slots });
    }
    if let Some(history) = device_history
        && history.other_ips.len() > MAX_OTHER_IPS
    {
        return Err(TimeSeriesDetailViolation::TooManyOtherIps {
            count: history.other_ips.len(),
        });
    }
    if let Detail::TimeOfWeekDeviation(detail) = detail
        && detail.slots.is_empty()
        && detail
            .day_total
            .as_ref()
            .is_none_or(|total| total.score.is_none())
    {
        return Err(TimeSeriesDetailViolation::NoDeviation);
    }
    if matches!(primary, PrimarySubject::Network { .. }) && !related_ips.is_empty() {
        return Err(TimeSeriesDetailViolation::NetworkWithRelatedIps {
            count: related_ips.len(),
        });
    }
    let Some((_, series)) = time_series_id.split_once('/') else {
        return Err(TimeSeriesDetailViolation::TimeSeriesIdWithoutSlash);
    };
    if let PrimarySubject::Network { name, .. } = primary {
        let Some(time_series_network) = decode_network_series(series) else {
            return Err(TimeSeriesDetailViolation::TimeSeriesIdWithoutNetwork);
        };
        if time_series_network != *name {
            return Err(TimeSeriesDetailViolation::TimeSeriesNetworkMismatch {
                time_series_network,
                network: name.clone(),
            });
        }
        return Ok(());
    }
    let Ok(ip) = series.parse::<IpAddr>() else {
        return Err(TimeSeriesDetailViolation::TimeSeriesIdWithoutIp);
    };
    if let PrimarySubject::Host { ip: host, .. } = primary
        && ip != *host
    {
        return Err(TimeSeriesDetailViolation::TimeSeriesIpMismatch {
            time_series_ip: ip,
            host: *host,
        });
    }
    Ok(())
}

/// Checks rule 17 of [`DetectionEvent::validate`] for a
/// [`Detail::ScenarioMatch`] or [`Detail::PolicyScenarioMatch`] event; every
/// other detail passes.
fn validate_scenario_match(
    target: &Target,
    category: Option<EventCategory>,
    detail: &Detail,
) -> Result<(), ScenarioMatchViolation> {
    let (Detail::ScenarioMatch(scenario) | Detail::PolicyScenarioMatch(scenario)) = detail else {
        return Ok(());
    };
    let Target::Subject { primary, .. } = target else {
        return Err(ScenarioMatchViolation::NotSubjectTarget);
    };
    if !matches!(primary, PrimarySubject::Host { .. }) {
        return Err(ScenarioMatchViolation::NotHostSubject);
    }
    if matches!(detail, Detail::PolicyScenarioMatch(_))
        && let Some(category) = category
    {
        return Err(ScenarioMatchViolation::PolicyScenarioWithCategory { category });
    }
    if scenario.observed < scenario.threshold {
        return Err(ScenarioMatchViolation::ObservedBelowThreshold {
            observed: scenario.observed,
            threshold: scenario.threshold,
        });
    }
    Ok(())
}

/// Returns the kind a raw event body belongs to. The match has no wildcard,
/// so a variant added to `RawEventBody` must be handled here.
fn raw_event_body_kind(body: &RawEventBody) -> RawEventKind {
    match body {
        RawEventBody::Conn(_) => RawEventKind::Conn,
        RawEventBody::Dns(_) => RawEventKind::Dns,
        RawEventBody::Http(_) => RawEventKind::Http,
        RawEventBody::Rdp(_) => RawEventKind::Rdp,
        RawEventBody::Smtp(_) => RawEventKind::Smtp,
        RawEventBody::Ntlm(_) => RawEventKind::Ntlm,
        RawEventBody::Kerberos(_) => RawEventKind::Kerberos,
        RawEventBody::Ssh(_) => RawEventKind::Ssh,
        RawEventBody::DceRpc(_) => RawEventKind::DceRpc,
        RawEventBody::Ftp(_) => RawEventKind::Ftp,
        RawEventBody::Mqtt(_) => RawEventKind::Mqtt,
        RawEventBody::Ldap(_) => RawEventKind::Ldap,
        RawEventBody::Tls(_) => RawEventKind::Tls,
        RawEventBody::Smb(_) => RawEventKind::Smb,
        RawEventBody::Nfs(_) => RawEventKind::Nfs,
        RawEventBody::Bootp(_) => RawEventKind::Bootp,
        RawEventBody::Dhcp(_) => RawEventKind::Dhcp,
        RawEventBody::Radius(_) => RawEventKind::Radius,
        RawEventBody::MalformedDns(_) => RawEventKind::MalformedDns,
        RawEventBody::Icmp(_) => RawEventKind::Icmp,
        RawEventBody::ProcessCreate(_) => RawEventKind::ProcessCreate,
        RawEventBody::FileCreateTime(_) => RawEventKind::FileCreateTime,
        RawEventBody::NetworkConnect(_) => RawEventKind::NetworkConnect,
        RawEventBody::ProcessTerminate(_) => RawEventKind::ProcessTerminate,
        RawEventBody::ImageLoad(_) => RawEventKind::ImageLoad,
        RawEventBody::FileCreate(_) => RawEventKind::FileCreate,
        RawEventBody::RegistryValueSet(_) => RawEventKind::RegistryValueSet,
        RawEventBody::RegistryKeyRename(_) => RawEventKind::RegistryKeyRename,
        RawEventBody::FileCreateStreamHash(_) => RawEventKind::FileCreateStreamHash,
        RawEventBody::PipeEvent(_) => RawEventKind::PipeEvent,
        RawEventBody::DnsQuery(_) => RawEventKind::DnsQuery,
        RawEventBody::FileDelete(_) => RawEventKind::FileDelete,
        RawEventBody::ProcessTamper(_) => RawEventKind::ProcessTamper,
        RawEventBody::FileDeleteDetected(_) => RawEventKind::FileDeleteDetected,
        RawEventBody::Netflow5(_) => RawEventKind::Netflow5,
        RawEventBody::Netflow9(_) => RawEventKind::Netflow9,
        RawEventBody::DriverLoad(_) => RawEventKind::DriverLoad,
        RawEventBody::CreateRemoteThread(_) => RawEventKind::CreateRemoteThread,
        RawEventBody::RawAccessRead(_) => RawEventKind::RawAccessRead,
        RawEventBody::ProcessAccess(_) => RawEventKind::ProcessAccess,
        RawEventBody::RegistryObjectAddDel(_) => RawEventKind::RegistryObjectAddDel,
        RawEventBody::WindowsEventLog(_) => RawEventKind::WindowsEventLog,
        RawEventBody::Journald(_) => RawEventKind::Journald,
        RawEventBody::Auditd(_) => RawEventKind::Auditd,
        RawEventBody::Arp(_) => RawEventKind::Arp,
        RawEventBody::SysmonServiceStateChange(_) => RawEventKind::SysmonServiceStateChange,
        RawEventBody::SysmonConfigChange(_) => RawEventKind::SysmonConfigChange,
        RawEventBody::SysmonError(_) => RawEventKind::SysmonError,
        RawEventBody::Amsi(_) => RawEventKind::Amsi,
        RawEventBody::Etw(_) => RawEventKind::Etw,
        RawEventBody::EndpointVerdict(_) => RawEventKind::EndpointVerdict,
        RawEventBody::MacosProcessExec(_) => RawEventKind::MacosProcessExec,
        RawEventBody::MacosProcessExit(_) => RawEventKind::MacosProcessExit,
        RawEventBody::MacosFile(_) => RawEventKind::MacosFile,
        RawEventBody::MacosNetwork(_) => RawEventKind::MacosNetwork,
        RawEventBody::MacosEvent(_) => RawEventKind::MacosEvent,
    }
}

/// Returns the host header of a raw event body: the `endpoint` of a Sysmon
/// body when it is `Some`, and that of a log, AMSI, ETW, verdict or macOS body
/// always. The match has no wildcard, so a variant added to `RawEventBody` must
/// be handled here.
fn raw_event_body_endpoint(body: &RawEventBody) -> Option<&EndpointHeader> {
    match body {
        RawEventBody::Conn(_)
        | RawEventBody::Dns(_)
        | RawEventBody::Http(_)
        | RawEventBody::Rdp(_)
        | RawEventBody::Smtp(_)
        | RawEventBody::Ntlm(_)
        | RawEventBody::Kerberos(_)
        | RawEventBody::Ssh(_)
        | RawEventBody::DceRpc(_)
        | RawEventBody::Ftp(_)
        | RawEventBody::Mqtt(_)
        | RawEventBody::Ldap(_)
        | RawEventBody::Tls(_)
        | RawEventBody::Smb(_)
        | RawEventBody::Nfs(_)
        | RawEventBody::Bootp(_)
        | RawEventBody::Dhcp(_)
        | RawEventBody::Radius(_)
        | RawEventBody::MalformedDns(_)
        | RawEventBody::Icmp(_)
        | RawEventBody::Netflow5(_)
        | RawEventBody::Netflow9(_)
        | RawEventBody::Arp(_) => None,
        RawEventBody::EndpointVerdict(body) => Some(&body.endpoint),
        RawEventBody::ProcessCreate(body) => body.endpoint.as_ref(),
        RawEventBody::FileCreateTime(body) => body.endpoint.as_ref(),
        RawEventBody::NetworkConnect(body) => body.endpoint.as_ref(),
        RawEventBody::ProcessTerminate(body) => body.endpoint.as_ref(),
        RawEventBody::ImageLoad(body) => body.endpoint.as_ref(),
        RawEventBody::FileCreate(body) => body.endpoint.as_ref(),
        RawEventBody::RegistryValueSet(body) => body.endpoint.as_ref(),
        RawEventBody::RegistryKeyRename(body) => body.endpoint.as_ref(),
        RawEventBody::FileCreateStreamHash(body) => body.endpoint.as_ref(),
        RawEventBody::PipeEvent(body) => body.endpoint.as_ref(),
        RawEventBody::DnsQuery(body) => body.endpoint.as_ref(),
        RawEventBody::FileDelete(body) => body.endpoint.as_ref(),
        RawEventBody::ProcessTamper(body) => body.endpoint.as_ref(),
        RawEventBody::FileDeleteDetected(body) => body.endpoint.as_ref(),
        RawEventBody::DriverLoad(body) => body.endpoint.as_ref(),
        RawEventBody::CreateRemoteThread(body) => body.endpoint.as_ref(),
        RawEventBody::RawAccessRead(body) => body.endpoint.as_ref(),
        RawEventBody::ProcessAccess(body) => body.endpoint.as_ref(),
        RawEventBody::RegistryObjectAddDel(body) => body.endpoint.as_ref(),
        RawEventBody::WindowsEventLog(body) => Some(&body.endpoint),
        RawEventBody::Journald(body) => Some(&body.endpoint),
        RawEventBody::Auditd(body) => Some(&body.endpoint),
        RawEventBody::SysmonServiceStateChange(body) => body.endpoint.as_ref(),
        RawEventBody::SysmonConfigChange(body) => body.endpoint.as_ref(),
        RawEventBody::SysmonError(body) => body.endpoint.as_ref(),
        RawEventBody::Amsi(body) => Some(&body.endpoint),
        RawEventBody::Etw(body) => Some(&body.endpoint),
        RawEventBody::MacosProcessExec(body) => Some(&body.endpoint),
        RawEventBody::MacosProcessExit(body) => Some(&body.endpoint),
        RawEventBody::MacosFile(body) => Some(&body.endpoint),
        RawEventBody::MacosNetwork(body) => Some(&body.endpoint),
        RawEventBody::MacosEvent(body) => Some(&body.endpoint),
    }
}

/// The rule of [`DetectionEvent::validate`] an event breaks, and how.
// `Display` and `Error` are written by hand: this type builds with no optional
// feature, and `thiserror` is a dependency of the `client` and `server`
// features only.
#[derive(Clone, Debug, PartialEq)]
pub enum DetectionEventError {
    /// Rule 18: the rule likeness exceeds a limit.
    InvalidRuleLikeness(super::RuleLikenessError),
    /// Rule 1: `detail` belongs to another model than `detection_model`.
    DetailMismatch {
        /// The event's `detection_model`.
        detection_model: DetectionModel,
        /// The model the event's `detail` belongs to.
        detail: DetectionModel,
    },
    /// Rule 2: a [`Target::RawEvent`] event has no `sensor`.
    RawEventWithoutSensor,
    /// Rule 2: a [`Target::RawEvent`] body is of another kind than
    /// `raw_event_kind`.
    RawEventBodyMismatch {
        /// The event's `raw_event_kind`.
        raw_event_kind: RawEventKind,
        /// The kind of the raw event's body.
        body: RawEventKind,
    },
    /// Rule 3: a [`PrimarySubject::Sensor`] event has no `sensor`.
    SensorSubjectWithoutSensor,
    /// Rule 4: a [`Target::Subject`] window starts after it ends.
    InvertedWindow {
        /// The window's start.
        start: jiff::Timestamp,
        /// The window's end.
        end: jiff::Timestamp,
    },
    /// Rule 5: a [`Target::Subject`] has more than [`MAX_RELATED_IPS`]
    /// related IPs.
    TooManyRelatedIps {
        /// The number of related IPs.
        count: usize,
    },
    /// Rule 6: `score` is NaN or infinite.
    NonFiniteScore {
        /// The event's `score`.
        score: f64,
    },
    /// Rule 7: a [`Target::RawEvent`] event's `time` differs from the raw
    /// event's time.
    RawEventTimeMismatch {
        /// The event's `time`.
        time: jiff::Timestamp,
        /// The raw event's time.
        raw_event_time: jiff::Timestamp,
    },
    /// Rule 10: a [`Detail::WindowOutlier`] event breaks a requirement of
    /// that detail.
    InvalidWindowOutlier(WindowOutlierViolation),
    /// Rule 11: a [`PrimarySubject::Endpoint`] event's `sensor` is not the
    /// endpoint id as a lowercase hyphenated UUID string.
    EndpointSensorMismatch {
        /// The primary subject's `endpoint_id`.
        endpoint_id: Uuid,
        /// The event's `sensor`.
        sensor: Option<String>,
    },
    /// Rule 12: a [`Target::RawEvent`] event whose body has a host header
    /// has a `sensor` that is not the header's endpoint id as a lowercase
    /// hyphenated UUID string.
    RawEventEndpointSensorMismatch {
        /// The header's `endpoint_id`.
        endpoint_id: Uuid,
        /// The event's `sensor`.
        sensor: String,
    },
    /// Rule 14: a [`Detail::SourceConcentratedOutlier`],
    /// [`Detail::ClusterNovelty`], [`Detail::ClusterInflowSurge`] or
    /// [`Detail::EmergingPattern`] has more than [`MAX_REPRESENTATIVES`]
    /// representatives.
    TooManyRepresentatives {
        /// The number of representatives.
        count: usize,
    },
    /// Rule 15: the target is not one the detail's model allows.
    TargetMismatch {
        /// The model the event's `detail` belongs to.
        detection_model: DetectionModel,
    },
    /// Rule 16: a [`Detail::WindowClusterNovelty`],
    /// [`Detail::WindowClusterShift`], [`Detail::TimeOfWeekDeviation`] or
    /// [`Detail::TimeSeriesFirstSeen`] event breaks a requirement of that
    /// detail.
    InvalidTimeSeriesDetail(TimeSeriesDetailViolation),
    /// Rule 17: a [`Detail::ScenarioMatch`] or [`Detail::PolicyScenarioMatch`]
    /// event breaks a requirement of that detail.
    InvalidScenarioMatch(ScenarioMatchViolation),
}

/// The requirement of rule 10 of [`DetectionEvent::validate`] that a
/// [`Detail::WindowOutlier`] event breaks.
#[derive(Clone, Debug, PartialEq)]
pub enum WindowOutlierViolation {
    /// The target is a [`Target::RawEvent`], not a [`Target::Subject`].
    NotSubjectTarget,
    /// The primary subject is not a [`PrimarySubject::Host`].
    NotHostSubject,
    /// `top_slots` has more than 3 entries.
    TooManyTopSlots {
        /// The number of entries in `top_slots`.
        count: usize,
    },
    /// `time_series_id` contains no `/`.
    TimeSeriesIdWithoutSlash,
    /// The part of `time_series_id` after the first `/` is not an IP address.
    TimeSeriesIdWithoutIp,
    /// The IP in `time_series_id` differs from the host's IP.
    TimeSeriesIpMismatch {
        /// The IP parsed from `time_series_id`.
        time_series_ip: IpAddr,
        /// The primary subject's host IP.
        host: IpAddr,
    },
}

impl fmt::Display for WindowOutlierViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotSubjectTarget => {
                f.write_str("a WindowOutlier detail requires a subject target")
            }
            Self::NotHostSubject => {
                f.write_str("a WindowOutlier detail requires a host primary subject")
            }
            Self::TooManyTopSlots { count } => {
                write!(f, "{count} top slots exceed the maximum of {MAX_TOP_SLOTS}")
            }
            Self::TimeSeriesIdWithoutSlash => f.write_str("time_series_id contains no '/'"),
            Self::TimeSeriesIdWithoutIp => {
                f.write_str("the part of time_series_id after '/' is not an IP address")
            }
            Self::TimeSeriesIpMismatch {
                time_series_ip,
                host,
            } => write!(
                f,
                "time_series_id IP {time_series_ip} differs from the host IP {host}"
            ),
        }
    }
}

/// The requirement of rule 16 of [`DetectionEvent::validate`] that a
/// [`Detail::WindowClusterNovelty`], [`Detail::WindowClusterShift`],
/// [`Detail::TimeOfWeekDeviation`] or [`Detail::TimeSeriesFirstSeen`] event
/// breaks.
#[derive(Clone, Debug, PartialEq)]
pub enum TimeSeriesDetailViolation {
    /// The target is a [`Target::RawEvent`], not a [`Target::Subject`].
    NotSubjectTarget {
        /// The model the event's `detail` belongs to.
        detection_model: DetectionModel,
    },
    /// The primary subject is not a [`PrimarySubject::Cluster`] for a
    /// [`Detail::WindowClusterNovelty`], not a [`PrimarySubject::Host`] or
    /// [`PrimarySubject::Network`] for a [`Detail::TimeOfWeekDeviation`], or
    /// not a [`PrimarySubject::Host`] for either of the other two details.
    WrongPrimarySubject {
        /// The model the event's `detail` belongs to.
        detection_model: DetectionModel,
    },
    /// `top_slots` has more than 3 entries.
    TooManyTopSlots {
        /// The number of entries in `top_slots`.
        count: usize,
    },
    /// `slots` has more than 12 entries.
    TooManySlots {
        /// The number of entries in `slots`.
        count: usize,
    },
    /// `other_ips` of a [`DeviceHistory`] has more than [`MAX_OTHER_IPS`]
    /// entries.
    TooManyOtherIps {
        /// The number of entries in `other_ips`.
        count: usize,
    },
    /// A [`Detail::TimeOfWeekDeviation`] has no deviating slot and no day
    /// total with a score.
    NoDeviation,
    /// The primary subject is a [`PrimarySubject::Network`], and there are
    /// `related_ips`.
    NetworkWithRelatedIps {
        /// The number of related IPs.
        count: usize,
    },
    /// `time_series_id` contains no `/`.
    TimeSeriesIdWithoutSlash,
    /// The primary subject is not a [`PrimarySubject::Network`], and the part
    /// of `time_series_id` after the first `/` is not an IP address.
    TimeSeriesIdWithoutIp,
    /// The IP in `time_series_id` differs from the host's IP.
    TimeSeriesIpMismatch {
        /// The IP parsed from `time_series_id`.
        time_series_ip: IpAddr,
        /// The primary subject's host IP.
        host: IpAddr,
    },
    /// The primary subject is a [`PrimarySubject::Network`], and
    /// [`decode_network_series`](super::decode_network_series) refuses the part
    /// of `time_series_id` after the first `/`.
    TimeSeriesIdWithoutNetwork,
    /// The network name in `time_series_id` differs from the network's name.
    TimeSeriesNetworkMismatch {
        /// The name read from `time_series_id`.
        time_series_network: String,
        /// The primary subject's network name.
        network: String,
    },
}

impl fmt::Display for TimeSeriesDetailViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotSubjectTarget { detection_model } => {
                write!(f, "a {detection_model:?} detail requires a subject target")
            }
            Self::WrongPrimarySubject { detection_model } => {
                let subject = match detection_model {
                    DetectionModel::WindowClusterNovelty => "cluster",
                    DetectionModel::TimeOfWeekDeviation => "host or network",
                    _ => "host",
                };
                write!(
                    f,
                    "a {detection_model:?} detail requires a {subject} primary subject"
                )
            }
            Self::TooManyTopSlots { count } => {
                write!(f, "{count} top slots exceed the maximum of {MAX_TOP_SLOTS}")
            }
            Self::TooManySlots { count } => write!(
                f,
                "{count} deviating slots exceed the maximum of {MAX_DEVIATING_SLOTS}"
            ),
            Self::TooManyOtherIps { count } => {
                write!(f, "{count} other IPs exceed the maximum of {MAX_OTHER_IPS}")
            }
            Self::NoDeviation => f.write_str(
                "a TimeOfWeekDeviation detail requires a deviating slot or a scored day total",
            ),
            Self::NetworkWithRelatedIps { count } => write!(
                f,
                "a network primary subject allows no related IPs, but there are {count}"
            ),
            Self::TimeSeriesIdWithoutSlash => f.write_str("time_series_id contains no '/'"),
            Self::TimeSeriesIdWithoutIp => {
                f.write_str("the part of time_series_id after '/' is not an IP address")
            }
            Self::TimeSeriesIpMismatch {
                time_series_ip,
                host,
            } => write!(
                f,
                "time_series_id IP {time_series_ip} differs from the host IP {host}"
            ),
            Self::TimeSeriesIdWithoutNetwork => {
                f.write_str("the part of time_series_id after '/' is not an encoded network name")
            }
            Self::TimeSeriesNetworkMismatch {
                time_series_network,
                network,
            } => write!(
                f,
                "time_series_id network {time_series_network:?} differs from the network \
                 {network:?}"
            ),
        }
    }
}

/// The requirement of rule 17 of [`DetectionEvent::validate`] that a
/// [`Detail::ScenarioMatch`] or [`Detail::PolicyScenarioMatch`] event breaks.
#[derive(Clone, Debug, PartialEq)]
pub enum ScenarioMatchViolation {
    /// The target is a [`Target::RawEvent`], not a [`Target::Subject`].
    NotSubjectTarget,
    /// The primary subject is not a [`PrimarySubject::Host`].
    NotHostSubject,
    /// A [`Detail::PolicyScenarioMatch`] event has a `category`.
    PolicyScenarioWithCategory {
        /// The event's `category`.
        category: EventCategory,
    },
    /// `observed` is below `threshold`.
    ObservedBelowThreshold {
        /// The detail's `observed`.
        observed: u64,
        /// The detail's `threshold`.
        threshold: u64,
    },
}

impl fmt::Display for ScenarioMatchViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotSubjectTarget => {
                f.write_str("a scenario detection requires a subject target, not a raw event")
            }
            Self::NotHostSubject => {
                f.write_str("a scenario detection requires a host primary subject")
            }
            Self::PolicyScenarioWithCategory { category } => write!(
                f,
                "a policy scenario detection has no category, but this one has {category:?}"
            ),
            Self::ObservedBelowThreshold {
                observed,
                threshold,
            } => write!(f, "observed {observed} is below the threshold {threshold}"),
        }
    }
}

impl DetectionEventError {
    /// Returns the number of the rule of [`DetectionEvent::validate`] that
    /// failed: 1 to 7, 10, 11, 12, 14, 15, 16, 17 or 18.
    ///
    /// Numbers 8, 9 and 13 are never returned: they name the checks the
    /// receiver makes on receipt, which `validate` does not make.
    #[must_use]
    pub fn rule(&self) -> u8 {
        match self {
            Self::DetailMismatch { .. } => 1,
            Self::RawEventWithoutSensor | Self::RawEventBodyMismatch { .. } => 2,
            Self::SensorSubjectWithoutSensor => 3,
            Self::InvertedWindow { .. } => 4,
            Self::TooManyRelatedIps { .. } => 5,
            Self::NonFiniteScore { .. } => 6,
            Self::RawEventTimeMismatch { .. } => 7,
            Self::InvalidWindowOutlier(_) => 10,
            Self::EndpointSensorMismatch { .. } => 11,
            Self::RawEventEndpointSensorMismatch { .. } => 12,
            Self::TooManyRepresentatives { .. } => 14,
            Self::TargetMismatch { .. } => 15,
            Self::InvalidTimeSeriesDetail(_) => 16,
            Self::InvalidScenarioMatch(_) => 17,
            Self::InvalidRuleLikeness(_) => 18,
        }
    }
}

impl fmt::Display for DetectionEventError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "detection event rule {}: ", self.rule())?;
        match self {
            Self::DetailMismatch {
                detection_model,
                detail,
            } => write!(
                f,
                "detail is for {detail:?}, but detection_model is {detection_model:?}"
            ),
            Self::RawEventWithoutSensor => f.write_str("a raw event target requires a sensor"),
            Self::RawEventBodyMismatch {
                raw_event_kind,
                body,
            } => write!(
                f,
                "raw event body is {body:?}, but raw_event_kind is {raw_event_kind:?}"
            ),
            Self::SensorSubjectWithoutSensor => {
                f.write_str("a sensor primary subject requires a sensor")
            }
            Self::InvertedWindow { start, end } => {
                write!(f, "window starts at {start}, after its end at {end}")
            }
            Self::TooManyRelatedIps { count } => write!(
                f,
                "{count} related IPs exceed the maximum of {MAX_RELATED_IPS}"
            ),
            Self::NonFiniteScore { score } => write!(f, "score {score} is not finite"),
            Self::RawEventTimeMismatch {
                time,
                raw_event_time,
            } => write!(
                f,
                "time {time} differs from the raw event's time {raw_event_time}"
            ),
            Self::InvalidWindowOutlier(violation) => violation.fmt(f),
            Self::EndpointSensorMismatch {
                endpoint_id,
                sensor,
            } => write!(
                f,
                "the endpoint primary subject {endpoint_id} is not the sensor {sensor:?}"
            ),
            Self::RawEventEndpointSensorMismatch {
                endpoint_id,
                sensor,
            } => write!(
                f,
                "the raw event's endpoint header {endpoint_id} is not the sensor {sensor}"
            ),
            Self::TooManyRepresentatives { count } => write!(
                f,
                "{count} representatives exceed the maximum of {MAX_REPRESENTATIVES}"
            ),
            Self::TargetMismatch { detection_model } => write!(
                f,
                "the target is not one a {detection_model:?} detail allows"
            ),
            Self::InvalidTimeSeriesDetail(violation) => violation.fmt(f),
            Self::InvalidScenarioMatch(violation) => violation.fmt(f),
            Self::InvalidRuleLikeness(violation) => violation.fmt(f),
        }
    }
}

impl std::error::Error for DetectionEventError {}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::*;
    use crate::types::raw_event;

    /// The models and numbers the schema commits to.
    pub(super) const TABLE: [(DetectionModel, u32); 67] = [
        (DetectionModel::WatchlistMatch, 0),
        (DetectionModel::CryptocurrencyMiningPool, 1),
        (DetectionModel::LockyRansomware, 2),
        (DetectionModel::SuspiciousTlsTraffic, 3),
        (DetectionModel::PortScan, 4),
        (DetectionModel::MultiHostPortScan, 5),
        (DetectionModel::ExternalDdos, 6),
        (DetectionModel::RdpBruteForce, 7),
        (DetectionModel::FtpBruteForce, 8),
        (DetectionModel::RepeatedHttpSessions, 10),
        (DetectionModel::FtpPlainText, 11),
        (DetectionModel::LdapPlainText, 12),
        (DetectionModel::NonBrowser, 13),
        (DetectionModel::TorExitNode, 14),
        (DetectionModel::DomainGenerationAlgorithm, 15),
        (DetectionModel::DnsCovertChannel, 16),
        (DetectionModel::UnusualDestinationPattern, 17),
        (DetectionModel::LabelDbMatch, 18),
        (DetectionModel::FarOutlier, 19),
        (DetectionModel::WindowOutlier, 20),
        (DetectionModel::EtSignature, 21),
        (DetectionModel::EtPolicySignature, 22),
        (DetectionModel::SigmaSignature, 23),
        (DetectionModel::ThreatFeedMatch, 24),
        (DetectionModel::AgenticAttackSignature, 25),
        (DetectionModel::AgenticAttackIndicator, 26),
        (DetectionModel::ArpDhcpMismatch, 27),
        (DetectionModel::RogueDhcpServer, 28),
        (DetectionModel::HostLogonBruteForce, 29),
        (DetectionModel::PasswordSpray, 30),
        (DetectionModel::DefenderAlert, 31),
        (DetectionModel::Kerberoasting, 32),
        (DetectionModel::HostStateChange, 33),
        (DetectionModel::EndpointTelemetryGap, 34),
        (DetectionModel::RepeatedOutlier, 35),
        (DetectionModel::SourceConcentratedOutlier, 36),
        (DetectionModel::ClusterNovelty, 37),
        (DetectionModel::ClusterInflowSurge, 38),
        (DetectionModel::EndpointVerdict, 39),
        (DetectionModel::CustomerFirstSeenBinary, 40),
        (DetectionModel::WindowClusterNovelty, 41),
        (DetectionModel::WindowClusterShift, 42),
        (DetectionModel::TimeOfWeekDeviation, 43),
        (DetectionModel::TimeSeriesFirstSeen, 44),
        (DetectionModel::ScenarioMatch, 45),
        (DetectionModel::PolicyScenarioMatch, 46),
        (DetectionModel::EmergingPattern, 47),
        (DetectionModel::PeriodicConnections, 48),
        (DetectionModel::LargeOutboundTransfer, 49),
        (DetectionModel::NewDestinationUpload, 50),
        (DetectionModel::RemoteExecutionFirstSeen, 51),
        (DetectionModel::RemoteAdminFirstSeen, 52),
        (DetectionModel::RemoteAdminFanOut, 53),
        (DetectionModel::ListedAddressLogon, 54),
        (DetectionModel::RoastedAccountLogon, 55),
        (DetectionModel::SnortSignature, 56),
        (DetectionModel::YaraSignature, 57),
        (DetectionModel::NetworkPasswordSpray, 58),
        (DetectionModel::NetworkPasswordGuessing, 59),
        (DetectionModel::AccountEnumeration, 60),
        (DetectionModel::NetworkKerberoasting, 61),
        (DetectionModel::AsRepRoasting, 62),
        (DetectionModel::RogueIpv6Router, 63),
        (DetectionModel::Ipv6AddressConflict, 64),
        (DetectionModel::RemoteFileEncryption, 65),
        (DetectionModel::CredentialStoreRead, 66),
        (DetectionModel::ReverseConnection, 67),
    ];

    /// The signature sources and numbers the schema commits to.
    pub(super) const SOURCES: [(SignatureSource, u32); 6] = [
        (SignatureSource::EtOpen, 0),
        (SignatureSource::SigmaHq, 1),
        (SignatureSource::SigmaHqEmerging, 2),
        (SignatureSource::AgenticAttackDetections, 3),
        (SignatureSource::SnortCommunity, 4),
        (SignatureSource::YaraForge, 5),
    ];

    /// 2026-03-15T15:00:04.12Z.
    pub(super) const NANOS: i128 = 1_773_586_804_120_000_000;
    /// A valid timestamp's nanoseconds that do not fit in an `i64`, so that
    /// its encoding tells an `i128` field from an `i64` one.
    pub(super) const WIDE_NANOS: i128 = 200_000_000_000_000_000_000;

    pub(super) fn at(nanos: i128) -> jiff::Timestamp {
        jiff::Timestamp::from_nanosecond(nanos).expect("the test timestamp is in range")
    }

    pub(super) fn conn() -> RawEventBody {
        RawEventBody::Conn(raw_event::Conn {
            orig_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            orig_port: 46378,
            resp_addr: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2)),
            resp_port: 80,
            proto: 6,
            conn_state: "SF".to_string(),
            start_time: 1_700_000_000_000_000_000,
            duration: 1_234_567,
            service: "http".to_string(),
            orig_bytes: 77,
            resp_bytes: 295,
            orig_pkts: 3,
            resp_pkts: 4,
            orig_l2_bytes: 200,
            resp_l2_bytes: 400,
            continued: true,
            orig_missed_bytes: 5,
            resp_missed_bytes: 6,
            origin: raw_event::tests::origin(1),
        })
    }

    /// A [`LabelDbMatchDetail`] whose `Option` field is `Some`.
    pub(super) fn label_db_match() -> LabelDbMatchDetail {
        LabelDbMatchDetail {
            label_db: "ldb".to_string(),
            rule_id: 300,
            rule_name: "r".to_string(),
            matched_to: "sig".to_string(),
            cluster_id: 7,
            rule_confidence: Some(0.5),
            match_score: 1.0,
        }
    }

    /// An ET Open signature match with every optional field set.
    pub(super) fn et_signature() -> SignatureMatchDetail {
        SignatureMatchDetail {
            source: SignatureSource::EtOpen,
            source_version: "10813".to_string(),
            converter_version: "1.2.0".to_string(),
            rule_id: "2013028".to_string(),
            rule_revision: Some("7".to_string()),
            rule_title: "ET POLICY curl User-Agent Outbound".to_string(),
            classification: Some("attempted-recon".to_string()),
            techniques: vec!["T1071.001".to_string(), "T1105".to_string()],
            severity: "2".to_string(),
            author: Some("Emerging Threats".to_string()),
            matched_fields: vec!["user_agent".to_string(), "resp_port".to_string()],
            home_net_fallback: true,
            event_channel: Some("Security".to_string()),
            event_id: Some(4625),
        }
    }

    /// A Sigma signature match with every optional field `None`.
    pub(super) fn sigma_signature() -> SignatureMatchDetail {
        SignatureMatchDetail {
            source: SignatureSource::SigmaHqEmerging,
            source_version: "r2026-11-01".to_string(),
            converter_version: "0.9.1".to_string(),
            rule_id: "5f1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d".to_string(),
            rule_revision: None,
            rule_title: "Suspicious PowerShell Download".to_string(),
            classification: None,
            techniques: Vec::new(),
            severity: "high".to_string(),
            author: None,
            matched_fields: Vec::new(),
            home_net_fallback: false,
            event_channel: None,
            event_id: None,
        }
    }

    /// A [`FarOutlierDetail::Prefix`] whose `Option` fields are `Some`.
    pub(super) fn far_outlier() -> FarOutlierDetail {
        FarOutlierDetail::Prefix {
            nearest_cluster_id: Some(5),
            nearest_signature: Some("ab".to_string()),
            matched_tokens: 2,
            prefix_len: 4,
            diverged_token: Some("x".to_string()),
            pattern_count: 1000,
            truncated_in_pattern: 3,
            rule_likeness: None,
        }
    }

    /// A [`FarOutlierDetail::Prefix`] whose `Option` fields are `None`: no
    /// cluster prefix and no token at the divergence.
    pub(super) fn far_outlier_without_prefix() -> FarOutlierDetail {
        FarOutlierDetail::Prefix {
            nearest_cluster_id: None,
            nearest_signature: None,
            matched_tokens: 0,
            prefix_len: 0,
            diverged_token: None,
            pattern_count: 1,
            truncated_in_pattern: 0,
            rule_likeness: None,
        }
    }

    /// A slot of [`window_outlier`]'s window, starting `offset` ns after
    /// [`NANOS`].
    fn slot(offset: i128, value: f64, centroid_value: f64) -> SlotDeviation {
        SlotDeviation {
            slot_start: at(NANOS + offset),
            value,
            centroid_value,
        }
    }

    /// A [`WindowOutlierDetail`] of the series of [`host`]'s IP, with three
    /// top slots and `pcap_truncated` `Some`.
    pub(super) fn window_outlier() -> WindowOutlierDetail {
        WindowOutlierDetail {
            time_series_id: "7/192.0.2.9".to_string(),
            window_start: at(NANOS),
            nearest_cluster_id: 5,
            distance: 2.5,
            top_slots: vec![
                slot(0, 1.0, 0.5),
                slot(60_000_000_000, 40.0, 2.0),
                slot(120_000_000_000, 0.0, 3.25),
            ],
            truncated: 3,
            pcap_truncated: Some(250),
        }
    }

    /// A [`WindowOutlierDetail`] with no top slots and `pcap_truncated`
    /// `None`.
    pub(super) fn window_outlier_without_slots() -> WindowOutlierDetail {
        WindowOutlierDetail {
            top_slots: Vec::new(),
            truncated: 0,
            pcap_truncated: None,
            ..window_outlier()
        }
    }

    /// Returns [`window_outlier`] cut to each number of top slots from 0 to
    /// 3, each with `pcap_truncated` `Some(0)`, `Some(u64::MAX)` and `None`.
    pub(super) fn window_outlier_variants() -> Vec<WindowOutlierDetail> {
        let mut variants = Vec::new();
        for count in 0..=MAX_TOP_SLOTS {
            for pcap_truncated in [Some(0), Some(u64::MAX), None] {
                let mut detail = window_outlier();
                detail.top_slots.truncate(count);
                detail.pcap_truncated = pcap_truncated;
                variants.push(detail);
            }
        }
        variants
    }

    pub(super) fn arp_dhcp_mismatch() -> ArpDhcpMismatchDetail {
        ArpDhcpMismatchDetail {
            lease_conflict: true,
            role_ip_conflict: true,
            claimed_ip: "192.0.2.9".parse().expect("test IP"),
            claiming_mac: [0, 1, 2, 128, 254, 255],
            expected_macs: (0..16).map(|n| [n, 255, 128, 0, 2, 1]).collect(),
            lease: Some(ArpDhcpLease {
                yiaddr: "192.0.2.9".parse().expect("test IP"),
                chaddr: vec![255, 128, 0, 1, 2, 3, 4, 5],
                xid: u32::MAX,
                acked_at: -1_773_586_804_120_000_001,
                lease_time: u32::MAX,
                verified: true,
            }),
            eth_src_mac_differs: Some(true),
            representative: raw_event::tests::arp(),
            representative_time: -1_773_586_804_120_000_000,
            arp_count: u64::MAX,
            reply_count: u64::MAX - 1,
            technique_id: "T1557.002".to_string(),
            truncated_related_ips: u64::MAX,
            closed_early: true,
        }
    }

    pub(super) fn rogue_dhcp_server() -> RogueDhcpServerDetail {
        RogueDhcpServerDetail {
            server_ip: "192.0.2.1".parse().expect("test IP"),
            src_mac: Some([255, 128, 3, 2, 1, 0]),
            server_id: "198.51.100.2".parse().expect("test IP"),
            giaddr: "192.0.2.1".parse().expect("test IP"),
            xid: u32::MAX - 1,
            relayed: true,
            unknown_server_ip: true,
            mac_mismatch: true,
            server_id_mismatch: true,
            judged_without_mac: true,
            client_chaddrs: (0..64).map(|n| vec![n, 255, 128, 0, 3, 2, 1]).collect(),
            truncated_client_chaddrs: u64::MAX - 2,
            response_count: u64::MAX,
            technique_id: "T1557.003".to_string(),
            truncated_related_ips: u64::MAX - 3,
            closed_early: true,
        }
    }

    pub(super) fn indicator_match() -> IndicatorMatchDetail {
        IndicatorMatchDetail {
            list_id: "agent-indicators".into(),
            list_name: "Agent indicators".into(),
            list_version_time: -1,
            indicator_kind: IndicatorKind::Domain,
            indicator: "evil.example".into(),
            matched_field: "dns.query".into(),
            matched_side: None,
            reference: Some("ref-7".into()),
            context: Some(IndicatorContext {
                framework: Some("ATT&CK".into()),
                actor: Some("actor".into()),
                source: Some("source".into()),
                source_url: Some("https://example.com/source".into()),
                review_by: Some("2026-12-07".into()),
            }),
        }
    }

    pub(super) fn agentic_signature() -> SignatureMatchDetail {
        SignatureMatchDetail {
            source: SignatureSource::AgenticAttackDetections,
            ..et_signature()
        }
    }

    /// Returns one detail per model, in [`TABLE`] order.
    pub(super) fn details() -> Vec<Detail> {
        vec![
            Detail::WatchlistMatch(WatchlistMatchDetail {
                entry_id: u64::MAX,
                matched_side: EndpointRole::Destination,
                raw_event_count: 12,
                truncated_related_ips: 3,
                closed_early: true,
            }),
            Detail::CryptocurrencyMiningPool(CryptocurrencyMiningPoolDetail {
                coins: vec!["xmr".to_string(), "btc".to_string()],
            }),
            Detail::LockyRansomware,
            Detail::SuspiciousTlsTraffic,
            Detail::PortScan(PortScanDetail {
                resp_ports: vec![22, 80, 443],
                proto: 6,
            }),
            Detail::MultiHostPortScan(MultiHostPortScanDetail {
                resp_port: 445,
                proto: 6,
                truncated_related_ips: 1,
            }),
            Detail::ExternalDdos(ExternalDdosDetail {
                proto: 17,
                truncated_related_ips: 9,
            }),
            Detail::RdpBruteForce(RdpBruteForceDetail {
                proto: 6,
                truncated_related_ips: 0,
            }),
            Detail::FtpBruteForce(FtpBruteForceDetail {
                resp_port: 21,
                proto: 6,
                user_list: vec!["user-a".to_string(), "user-b".to_string()],
                is_internal: false,
                refused_logins: 300,
            }),
            Detail::RepeatedHttpSessions(RepeatedHttpSessionsDetail {
                orig_port: 50_000,
                resp_port: 8080,
                proto: 6,
            }),
            Detail::FtpPlainText,
            Detail::LdapPlainText,
            Detail::NonBrowser,
            Detail::TorExitNode,
            Detail::DomainGenerationAlgorithm,
            Detail::DnsCovertChannel,
            Detail::UnusualDestinationPattern(UnusualDestinationPatternDetail {
                count: 40,
                expected_mean: 2.5,
                std_deviation: 1.25,
                z_score: 30.0,
                truncated_related_ips: 2,
            }),
            Detail::LabelDbMatch(label_db_match()),
            Detail::FarOutlier(far_outlier()),
            Detail::WindowOutlier(window_outlier()),
            Detail::EtSignature(et_signature()),
            Detail::EtPolicySignature(et_signature()),
            Detail::SigmaSignature(sigma_signature()),
            Detail::ThreatFeedMatch(indicator_match()),
            Detail::AgenticAttackSignature(agentic_signature()),
            Detail::AgenticAttackIndicator(indicator_match()),
            Detail::ArpDhcpMismatch(arp_dhcp_mismatch()),
            Detail::RogueDhcpServer(rogue_dhcp_server()),
            Detail::HostLogonBruteForce(host_logon_brute_force()),
            Detail::PasswordSpray(password_spray()),
            Detail::DefenderAlert(defender_alert()),
            Detail::Kerberoasting(kerberoasting()),
            Detail::HostStateChange(host_state_change()),
            Detail::EndpointTelemetryGap(endpoint_telemetry_gap()),
            Detail::RepeatedOutlier(repeated_outlier()),
            Detail::SourceConcentratedOutlier(source_concentrated_outlier()),
            Detail::ClusterNovelty(cluster_novelty()),
            Detail::ClusterInflowSurge(cluster_inflow_surge()),
        ]
        .into_iter()
        .chain(endpoint_details())
        .chain(time_series_details())
        .chain(scenario_details(&scenario_match()))
        .chain([Detail::EmergingPattern(emerging_pattern())])
        .chain(connection_details())
        .chain(credential_details())
        .chain([Detail::SnortSignature(SignatureMatchDetail {
            source: SignatureSource::SnortCommunity,
            rule_id: "1000001".to_string(),
            rule_revision: Some("1".to_string()),
            severity: "Major".to_string(),
            ..sigma_signature()
        })])
        .chain([Detail::YaraSignature(yara_detail())])
        .collect()
    }

    fn yara_detail() -> YaraSignatureDetail {
        YaraSignatureDetail {
            source: SignatureSource::YaraForge,
            source_version: "synthetic-1".into(),
            converter_version: "1.0.0".into(),
            rules: vec![],
            other_rules: vec![],
            omitted_rules: 0,
            scanned_bytes: 0,
            truncated: false,
            endpoint_cap_reached: false,
        }
    }

    fn credential_details() -> Vec<Detail> {
        vec![
            Detail::ListedAddressLogon(ListedAddressLogonDetail {
                account: "alice".into(),
                logon_kind: LogonKind::Windows,
                sources: vec![],
                sources_total: 0,
                truncated: 0,
            }),
            Detail::RoastedAccountLogon(RoastedAccountLogonDetail {
                account: "alice".into(),
                domains: vec![],
                logons_by_kind: LogonsByKind {
                    windows: None,
                    kerberos: None,
                },
                endpoint_ids: vec![],
                endpoints_total: 0,
                first_time: 0,
                last_time: 0,
                requests: vec![],
                requests_truncated: false,
                same_client: false,
                truncated: 0,
            }),
        ]
    }

    pub(super) fn connection_details() -> Vec<Detail> {
        let periodic = PeriodicConnectionsDetail {
            destination: Destination {
                name: "example.com".into(),
                name_source: DestinationNameSource::Tls,
                ports: vec![443],
                internal_hosts: 3,
                internal_share: 0.25,
                first_seen: -1,
            },
            port: 443,
            proto: 6,
            check_ins: 4,
            median_interval_secs: 30.5,
            dispersion: 0.1,
            median_sent_bytes: 50,
            sent_dispersion: 0.2,
            active_hours: 1,
            unanswered_share: 0.25,
            other_hosts: 2,
            repeated: true,
            suppressed_detections: 3,
            truncated_related_ips: 4,
        };
        let outbound = OutboundTransferDetail {
            basis: TransferBasis::Week,
            destination: Destination {
                name: "example.com".into(),
                name_source: DestinationNameSource::Tls,
                ports: vec![443],
                internal_hosts: 3,
                internal_share: 0.25,
                first_seen: -1,
            },
            sent_bytes: 1234,
            received_bytes: 234,
            daily_sent: vec![(0, 1234)],
            previous_daily_max: 100,
            host_daily_max: 200,
            other_uploading_hosts: 3,
            host_first_seen: -2,
            repeated: false,
            suppressed_detections: 4,
            truncated_related_ips: 5,
        };
        let remote = RemoteAdminDetail {
            channels: vec![RemoteAdminChannel::RemoteExecution],
            ports: vec![135],
            operations: vec![RemoteOperation {
                interface: RemoteInterface::ServiceControl,
                opnum: 12,
                action: RemoteAction::Create,
                technique: "T1569.002".into(),
            }],
            new_targets: 3,
            usual_targets: 4,
            previous_max: 2,
            source_first_seen: -3,
            target_limit_reached: true,
            uploaded_file: None,
            repeated: false,
            suppressed_detections: 5,
            truncated_related_ips: 6,
        };
        let mut upload = outbound.clone();
        upload.basis = TransferBasis::Day;
        upload.daily_sent.clear();
        upload.destination.name = "203.0.113.0/24".into();
        upload.destination.name_source = DestinationNameSource::None;
        vec![
            Detail::PeriodicConnections(periodic),
            Detail::LargeOutboundTransfer(outbound),
            Detail::NewDestinationUpload(upload),
            Detail::RemoteExecutionFirstSeen(remote.clone()),
            Detail::RemoteAdminFirstSeen(RemoteAdminDetail {
                channels: vec![RemoteAdminChannel::Ssh],
                operations: vec![],
                ports: vec![22],
                ..remote.clone()
            }),
            Detail::RemoteAdminFanOut(remote),
        ]
    }

    /// The id of the domain controller in [`kerberoasting`].
    const DC_ENDPOINT_ID: &str = "0b1c2d3e-4f50-4172-8394-a5b6c7d8e9f0";

    /// A Windows [`HostLogonBruteForceDetail`] with every list at its limit
    /// and a later success.
    pub(super) fn host_logon_brute_force() -> HostLogonBruteForceDetail {
        HostLogonBruteForceDetail {
            os_family: OsFamily::Windows,
            account: "administrator".to_string(),
            failures: u64::MAX,
            logon_types: vec![3, 10, u32::MAX],
            statuses: (0..8)
                .map(|n| (format!("0xC000006{n}"), format!("0xC000006{}", 9 - n)))
                .collect(),
            succeeded_at: Some(-1),
            truncated: 2,
        }
    }

    /// A Linux [`HostLogonBruteForceDetail`]: no Windows logon types or
    /// statuses, and no success.
    pub(super) fn linux_logon_brute_force() -> HostLogonBruteForceDetail {
        HostLogonBruteForceDetail {
            os_family: OsFamily::Linux,
            account: "root".to_string(),
            failures: 30,
            logon_types: Vec::new(),
            statuses: Vec::new(),
            succeeded_at: None,
            truncated: 0,
        }
    }

    pub(super) fn password_spray() -> PasswordSprayDetail {
        PasswordSprayDetail {
            accounts: 40,
            account_sample: (0..16).map(|n| format!("user-{n}")).collect(),
            failures: 120,
            endpoints: vec![
                ENDPOINT_ID.parse().expect("the test UUID parses"),
                Uuid::nil(),
                Uuid::max(),
            ],
            endpoints_total: 3,
            succeeded: vec![PasswordSpraySuccess {
                endpoint_id: ENDPOINT_ID.parse().expect("the test UUID parses"),
                account: "user-7".to_string(),
                time: i64::MAX,
            }],
            truncated: u64::MAX,
        }
    }

    /// A [`DefenderAlertDetail`] of event 1116 with every text field set.
    pub(super) fn defender_alert() -> DefenderAlertDetail {
        DefenderAlertDetail {
            event_id: 1116,
            threat_name: Some("Trojan:Win32/Synthetic!ml".to_string()),
            threat_id: Some("2147735503".to_string()),
            severity: Some("Severe".to_string()),
            category: Some("Trojan".to_string()),
            detection_id: Some("{8E1B6C0D-1C1A-4C3B-9E6F-2D5A7B8C9D0E}".to_string()),
            detection_user: Some("CORP\\alice".to_string()),
            process_name: Some("C:\\Windows\\explorer.exe".to_string()),
            action: Some("Quarantine".to_string()),
            error_code: Some("0x00000000".to_string()),
            origin: Some("Local machine".to_string()),
            engine_version: Some("1.1.24030.4".to_string()),
            signature_version: Some("1.409.1.0".to_string()),
            paths: (0..8)
                .map(|n| format!("file:_C:\\Users\\alice\\Downloads\\{n}.exe"))
                .collect(),
        }
    }

    /// A [`DefenderAlertDetail`] of event 1117 whose record lacks every text
    /// field.
    pub(super) fn defender_alert_without_fields() -> DefenderAlertDetail {
        DefenderAlertDetail {
            event_id: 1117,
            threat_name: None,
            threat_id: None,
            severity: None,
            category: None,
            detection_id: None,
            detection_user: None,
            process_name: None,
            action: None,
            error_code: None,
            origin: None,
            engine_version: None,
            signature_version: None,
            paths: Vec::new(),
        }
    }

    pub(super) fn kerberoasting() -> KerberoastingDetail {
        KerberoastingDetail {
            dc_endpoint_ids: vec![DC_ENDPOINT_ID.parse().expect("the test UUID parses")],
            account: "svc-scan".to_string(),
            services: 125,
            services_requested: (0..100)
                .map(|n| RequestedService {
                    name: format!("MSSQLSvc/db-{n}:1433"),
                    first_time: n,
                    encryption_type: Some("0x17".into()),
                    reported_before: false,
                })
                .collect(),
            burst: ServiceBurst {
                start: 0,
                services: 125,
                new_services: 125,
            },
            history_since: 0,
            encryption_types: vec!["0x17".to_string(), "0x12".to_string()],
            truncated: 1,
        }
    }

    /// A modified [`HostStateChangeDetail`] whose rows carry every
    /// [`HostStateValue`] variant, nested.
    pub(super) fn host_state_change() -> HostStateChangeDetail {
        let values = raw_event::tests::host_state_values();
        HostStateChangeDetail {
            table: "startup_item".to_string(),
            change: HostStateChange::Modified,
            key: vec![
                (
                    "name".to_string(),
                    HostStateValue::Text("updater".to_string()),
                ),
                ("source".to_string(), HostStateValue::Int(2)),
            ],
            before: Some(vec![(
                "path".to_string(),
                HostStateValue::Text("C:\\updater.exe".to_string()),
            )]),
            after: values
                .into_iter()
                .enumerate()
                .map(|(index, value)| (format!("field-{index}"), value))
                .collect(),
            baseline_snapshot: 7,
            baseline_time: -1,
            snapshot: u64::MAX,
            truncated: 0,
        }
    }

    pub(super) fn endpoint_telemetry_gap() -> EndpointTelemetryGapDetail {
        EndpointTelemetryGapDetail {
            last_received: 1_773_586_000_000_000_000,
            quiet_since: 1_773_586_060_000_000_000,
            last_header_time: 1_773_585_999_000_000_000,
            matched_ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x30)),
            network_sensor: "piglet-1".to_string(),
            first_conn_after_gap: i64::MAX,
            conn_count: 9,
            truncated: 4,
        }
    }

    /// `count` representatives, a nanosecond apart from [`NANOS`].
    pub(super) fn representatives(count: usize) -> Vec<RepresentativeEvent> {
        (0..count)
            .map(|index| RepresentativeEvent {
                sensor: format!("sensor-{}", index % 3),
                time: i64::try_from(NANOS).expect("NANOS fits i64")
                    + i64::try_from(index).expect("the test counts fit i64"),
            })
            .collect()
    }

    pub(super) fn repeated_outlier() -> RepeatedOutlierDetail {
        RepeatedOutlierDetail {
            pattern: "GET /a x".to_string(),
            first_seen: -1,
            rounds: 4,
            cumulative: u64::MAX,
            this_round: 2,
            sources: u32::MAX,
            top_sources: vec![
                "192.0.2.1".to_string(),
                "2001:db8::2".to_string(),
                ENDPOINT_ID.to_string(),
            ],
            truncated_in_pattern: 7,
            rule_likeness: None,
        }
    }

    /// A [`SourceConcentratedOutlierDetail`] with its 3 representatives.
    pub(super) fn source_concentrated_outlier() -> SourceConcentratedOutlierDetail {
        SourceConcentratedOutlierDetail {
            outliers: 9,
            events: 40,
            base_rate: 0.015_625,
            distinct_shapes: 2,
            top_shapes: vec!["GET /a x".to_string(), "17".to_string()],
            top_destinations: vec!["198.51.100.7".to_string()],
            representatives: representatives(3),
        }
    }

    /// A [`ClusterNoveltyDetail`] of a prefix cluster that absorbed
    /// carried-over outliers.
    pub(super) fn cluster_novelty() -> ClusterNoveltyDetail {
        ClusterNoveltyDetail {
            created_at: 1_773_500_000_000_000_000,
            age_seconds: 86_400,
            first_seen: Some(-1),
            outlier_rounds: Some(3),
            cumulative: 27,
            this_round: 6,
            sources: 64,
            top_sources: vec!["192.0.2.1".to_string(), "192.0.2.2".to_string()],
            truncated_related_ips: 5,
            shape: ClusterShape::Prefix {
                signature: "GET /api".to_string(),
            },
            representatives: representatives(2),
            rule_likeness: None,
        }
    }

    /// A [`ClusterInflowSurgeDetail`] of a profile cluster.
    pub(super) fn cluster_inflow_surge() -> ClusterInflowSurgeDetail {
        ClusterInflowSurgeDetail {
            inflow: 180,
            carried_inflow: 30,
            expected: 12.5,
            ratio: 14.4,
            top_sources: vec![
                ("192.0.2.1".to_string(), 90),
                ("192.0.2.2".to_string(), u64::MAX),
            ],
            truncated_related_ips: 0,
            shape: ClusterShape::Profile {
                columns: vec![
                    ("method".to_string(), "GET".to_string()),
                    ("resp_body_len".to_string(), "512".to_string()),
                ],
            },
            representatives: representatives(MAX_REPRESENTATIVES),
            rule_likeness: None,
        }
    }

    /// An emerging pattern with both column kinds and separate omission counts.
    pub(super) fn emerging_pattern() -> EmergingPatternDetail {
        EmergingPatternDetail {
            records: 42,
            usual_records: 1.25,
            cluster_records: 80,
            known_records: 1_000,
            known_since: at(NANOS - 86_400_000_000_000),
            columns: vec![
                PatternColumn {
                    name: "method".to_string(),
                    value: PatternValue::Same {
                        value: "GET".to_string(),
                    },
                },
                PatternColumn {
                    name: "resp_body_len".to_string(),
                    value: PatternValue::Range {
                        low: 500.0,
                        high: 600.0,
                        usual_low: 0.0,
                        usual_high: 2_000.0,
                    },
                },
            ],
            top_sources: vec![("192.0.2.1".to_string(), 42)],
            top_destinations: vec![("[2001:db8::2]:443".to_string(), 30)],
            truncated_sources: 0,
            truncated_destinations: 7,
            shape: cluster_inflow_surge().shape,
            representatives: representatives(2),
            truncated: 3,
        }
    }

    /// A [`FarOutlierDetail::Centroid`] with a nearest centroid.
    pub(super) fn far_outlier_centroid() -> FarOutlierDetail {
        FarOutlierDetail::Centroid {
            nearest_cluster_id: Some(9),
            distance: 3.5,
            eps: 0.5,
            top_columns: vec![
                ("duration".to_string(), 0.75),
                ("orig_bytes".to_string(), 0.25),
            ],
        }
    }

    /// A [`FarOutlierDetail::Joint`] with a nearest cluster.
    pub(super) fn far_outlier_joint() -> FarOutlierDetail {
        FarOutlierDetail::Joint {
            nearest_cluster_id: Some(u32::MAX),
            distance: 0.875,
            eps: 0.25,
            prefix_share: 0.375,
            numeric_share: 0.625,
            top_columns: vec![
                ("uri".to_string(), 0.375),
                ("resp_body_len".to_string(), 0.5),
                ("duration".to_string(), 0.125),
            ],
        }
    }

    /// Every `FarOutlierDetail` form, each with its nearest cluster `Some`
    /// and `None`.
    pub(super) fn far_outlier_forms() -> Vec<FarOutlierDetail> {
        vec![
            far_outlier(),
            far_outlier_without_prefix(),
            far_outlier_centroid(),
            FarOutlierDetail::Centroid {
                nearest_cluster_id: None,
                distance: 0.0,
                eps: 0.5,
                top_columns: Vec::new(),
            },
            far_outlier_joint(),
            FarOutlierDetail::Joint {
                nearest_cluster_id: None,
                distance: 0.0,
                eps: 0.25,
                prefix_share: 0.0,
                numeric_share: 0.0,
                top_columns: Vec::new(),
            },
        ]
    }

    /// Returns every clustering detail: [`details`]'s five and their
    /// variants, covering both [`ClusterShape`]s and empty lists.
    pub(super) fn clustering_details() -> Vec<Detail> {
        vec![
            Detail::RepeatedOutlier(repeated_outlier()),
            Detail::RepeatedOutlier(RepeatedOutlierDetail {
                top_sources: Vec::new(),
                ..repeated_outlier()
            }),
            Detail::SourceConcentratedOutlier(source_concentrated_outlier()),
            Detail::SourceConcentratedOutlier(SourceConcentratedOutlierDetail {
                top_shapes: Vec::new(),
                top_destinations: Vec::new(),
                representatives: Vec::new(),
                ..source_concentrated_outlier()
            }),
            Detail::ClusterNovelty(cluster_novelty()),
            Detail::ClusterNovelty(ClusterNoveltyDetail {
                first_seen: None,
                outlier_rounds: None,
                shape: cluster_inflow_surge().shape,
                ..cluster_novelty()
            }),
            Detail::ClusterInflowSurge(cluster_inflow_surge()),
            Detail::EmergingPattern(emerging_pattern()),
            Detail::EmergingPattern(EmergingPatternDetail {
                columns: Vec::new(),
                top_sources: Vec::new(),
                top_destinations: Vec::new(),
                shape: cluster_novelty().shape,
                representatives: Vec::new(),
                ..emerging_pattern()
            }),
            Detail::ClusterInflowSurge(ClusterInflowSurgeDetail {
                top_sources: Vec::new(),
                shape: cluster_novelty().shape,
                representatives: Vec::new(),
                ..cluster_inflow_surge()
            }),
            Detail::ClusterInflowSurge(ClusterInflowSurgeDetail {
                shape: ClusterShape::Profile {
                    columns: Vec::new(),
                },
                ..cluster_inflow_surge()
            }),
        ]
    }

    /// The cluster subject the clustering events are about.
    pub(super) fn cluster() -> PrimarySubject {
        PrimarySubject::Cluster {
            clustering_model: 4,
            cluster_id: 17,
        }
    }

    /// A valid event carrying `detail`, on a target its model allows: a raw
    /// event for `RepeatedOutlier` and `FarOutlier`, a cluster subject for
    /// `ClusterNovelty`, `ClusterInflowSurge`, `EmergingPattern` and
    /// `WindowClusterNovelty`, and a host subject for every other model.
    pub(super) fn event_with(detail: Detail) -> DetectionEvent {
        let mut event = match &detail {
            Detail::RepeatedOutlier(_) | Detail::FarOutlier(_) => {
                let mut event = raw_event_target();
                event.category = None;
                event
            }
            Detail::ClusterNovelty(_)
            | Detail::ClusterInflowSurge(_)
            | Detail::EmergingPattern(_)
            | Detail::WindowClusterNovelty(_) => {
                let mut event = subject(cluster());
                if let Target::Subject { related_ips, .. } = &mut event.target {
                    for related in related_ips {
                        related.role = EndpointRole::Source;
                    }
                }
                event.sensor = Some("sensor-0".to_string());
                event
            }
            Detail::SourceConcentratedOutlier(_) => {
                let mut event = subject(host());
                if let Target::Subject { related_ips, .. } = &mut event.target {
                    related_ips.clear();
                }
                event.sensor = Some("sensor-0".to_string());
                event
            }
            _ => subject(host()),
        };
        event.detection_model = detail.detection_model();
        event.detail = detail;
        event
    }

    /// Returns a mutable reference to the representatives of a detail that
    /// carries them.
    fn representatives_of(detail: &mut Detail) -> &mut Vec<RepresentativeEvent> {
        match detail {
            Detail::SourceConcentratedOutlier(detail) => &mut detail.representatives,
            Detail::ClusterNovelty(detail) => &mut detail.representatives,
            Detail::ClusterInflowSurge(detail) => &mut detail.representatives,
            Detail::EmergingPattern(detail) => &mut detail.representatives,
            _ => unreachable!("the detail carries representatives"),
        }
    }

    /// Returns every host detail: [`details`]'s six and their variants.
    pub(super) fn host_details() -> Vec<Detail> {
        let mut details = vec![
            Detail::HostLogonBruteForce(host_logon_brute_force()),
            Detail::HostLogonBruteForce(linux_logon_brute_force()),
            Detail::PasswordSpray(password_spray()),
            Detail::PasswordSpray(PasswordSprayDetail {
                account_sample: Vec::new(),
                endpoints: Vec::new(),
                succeeded: Vec::new(),
                ..password_spray()
            }),
            Detail::DefenderAlert(defender_alert()),
            Detail::DefenderAlert(defender_alert_without_fields()),
            Detail::Kerberoasting(kerberoasting()),
            Detail::EndpointTelemetryGap(endpoint_telemetry_gap()),
        ];
        for change in [
            HostStateChange::Added,
            HostStateChange::Modified,
            HostStateChange::MemberAdded,
            HostStateChange::Disabled,
        ] {
            for before in [None, host_state_change().before] {
                details.push(Detail::HostStateChange(HostStateChangeDetail {
                    change,
                    before,
                    ..host_state_change()
                }));
            }
        }
        details
    }

    /// The host state tables and the category each uses.
    pub(super) const HOST_STATE_TABLES: [(&str, EventCategory); 8] = [
        ("startup_item", EventCategory::Persistence),
        ("user", EventCategory::Persistence),
        ("group", EventCategory::Persistence),
        ("kernel_module", EventCategory::Persistence),
        ("listening_port", EventCategory::CommandAndControl),
        ("root_certificate", EventCategory::DefenseEvasion),
        ("security_feature", EventCategory::DefenseEvasion),
        ("firewall", EventCategory::DefenseEvasion),
    ];

    /// An event about [`endpoint`] as the target, as the endpoint models'
    /// contracts build it.
    fn endpoint_target_event(
        detail: Detail,
        raw_event_kind: RawEventKind,
        category: EventCategory,
        related_ips: Vec<RelatedIp>,
    ) -> DetectionEvent {
        let mut event = endpoint_event();
        if let Target::Subject {
            primary: PrimarySubject::Endpoint { role, .. },
            related_ips: related,
            ..
        } = &mut event.target
        {
            *role = ThreatRole::Target;
            *related = related_ips;
        }
        event.detection_model = detail.detection_model();
        event.raw_event_kind = raw_event_kind;
        event.category = Some(category);
        event.detail = detail;
        event
    }

    /// An event about a host as the actor, whose `sensor` is an endpoint
    /// id, as the `PasswordSpray` and `Kerberoasting` contracts build it.
    fn host_actor_event(
        detail: Detail,
        sensor: &str,
        raw_event_kind: RawEventKind,
    ) -> DetectionEvent {
        let mut event = subject(PrimarySubject::Host {
            ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
            role: ThreatRole::Actor,
        });
        if let Target::Subject { related_ips, .. } = &mut event.target {
            related_ips.clear();
        }
        event.sensor = Some(sensor.to_string());
        event.detection_model = detail.detection_model();
        event.raw_event_kind = raw_event_kind;
        event.category = Some(EventCategory::CredentialAccess);
        event.detail = detail;
        event
    }

    /// Returns one valid event per host model contract: both raw event
    /// kinds of the logon models, and every host state table.
    pub(super) fn host_detection_events() -> Vec<DetectionEvent> {
        let remote = RelatedIp {
            ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
            role: EndpointRole::Source,
        };
        let mut events = vec![
            endpoint_target_event(
                Detail::HostLogonBruteForce(host_logon_brute_force()),
                RawEventKind::WindowsEventLog,
                EventCategory::CredentialAccess,
                vec![remote.clone()],
            ),
            endpoint_target_event(
                Detail::HostLogonBruteForce(linux_logon_brute_force()),
                RawEventKind::Journald,
                EventCategory::CredentialAccess,
                vec![remote],
            ),
            host_actor_event(
                Detail::PasswordSpray(password_spray()),
                ENDPOINT_ID,
                RawEventKind::WindowsEventLog,
            ),
            host_actor_event(
                Detail::PasswordSpray(password_spray()),
                ENDPOINT_ID,
                RawEventKind::Journald,
            ),
            host_actor_event(
                Detail::Kerberoasting(kerberoasting()),
                DC_ENDPOINT_ID,
                RawEventKind::WindowsEventLog,
            ),
            endpoint_target_event(
                Detail::EndpointTelemetryGap(endpoint_telemetry_gap()),
                RawEventKind::Conn,
                EventCategory::DefenseEvasion,
                Vec::new(),
            ),
        ];
        for detail in [defender_alert(), defender_alert_without_fields()] {
            let body = raw_event::tests::bodies()
                .into_iter()
                .find_map(|body| match body {
                    RawEventBody::WindowsEventLog(mut body) => {
                        body.channel =
                            Some("Microsoft-Windows-Windows Defender/Operational".to_string());
                        body.event_id = u16::try_from(detail.event_id).ok();
                        Some(RawEventBody::WindowsEventLog(body))
                    }
                    _ => None,
                })
                .expect("bodies() has a WindowsEventLog body");
            let mut event = raw_event_with(body);
            event.detection_model = DetectionModel::DefenderAlert;
            event.category = Some(EventCategory::Execution);
            event.detail = Detail::DefenderAlert(detail);
            events.push(event);
        }
        for (table, category) in HOST_STATE_TABLES {
            events.push(endpoint_target_event(
                Detail::HostStateChange(HostStateChangeDetail {
                    table: table.to_string(),
                    ..host_state_change()
                }),
                RawEventKind::HostState,
                category,
                Vec::new(),
            ));
        }
        events
    }

    /// A valid `WindowOutlier` detection event about [`host`] carrying
    /// `detail`, whose window spans the three top slots of
    /// [`window_outlier`].
    pub(super) fn window_outlier_event(detail: WindowOutlierDetail) -> DetectionEvent {
        DetectionEvent {
            time: detail.window_start,
            sensor: None,
            detection_model: DetectionModel::WindowOutlier,
            raw_event_kind: RawEventKind::Tls,
            category: None,
            target: Target::Subject {
                primary: host(),
                related_ips: Vec::new(),
                window: TimeWindow {
                    start: at(NANOS),
                    end: at(NANOS + 180_000_000_000 - 1),
                },
            },
            score: detail.distance,
            detail: Detail::WindowOutlier(detail),
            origin: None,
            site: None,
        }
    }

    fn window_outlier_detail(event: &mut DetectionEvent) -> &mut WindowOutlierDetail {
        match &mut event.detail {
            Detail::WindowOutlier(detail) => detail,
            _ => unreachable!("the event has a WindowOutlier detail"),
        }
    }

    fn raw_event_target() -> DetectionEvent {
        DetectionEvent {
            time: at(NANOS),
            sensor: Some("sensor-1".to_string()),
            detection_model: DetectionModel::NonBrowser,
            raw_event_kind: RawEventKind::Conn,
            category: Some(EventCategory::CommandAndControl),
            target: Target::RawEvent {
                time: at(NANOS),
                body: conn(),
            },
            score: 0.75,
            detail: Detail::NonBrowser,
            origin: None,
            site: None,
        }
    }

    fn subject(primary: PrimarySubject) -> DetectionEvent {
        DetectionEvent {
            time: at(NANOS),
            sensor: None,
            detection_model: DetectionModel::PortScan,
            raw_event_kind: RawEventKind::Conn,
            category: None,
            target: Target::Subject {
                primary,
                related_ips: vec![RelatedIp {
                    ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)),
                    role: EndpointRole::Destination,
                }],
                window: TimeWindow {
                    start: at(NANOS - 1_000),
                    end: at(NANOS),
                },
            },
            score: 3.0,
            detail: Detail::PortScan(PortScanDetail {
                resp_ports: vec![22],
                proto: 6,
            }),
            origin: None,
            site: None,
        }
    }

    fn host() -> PrimarySubject {
        PrimarySubject::Host {
            ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9)),
            role: ThreatRole::Actor,
        }
    }

    fn with_related_ips(count: usize) -> DetectionEvent {
        let mut event = subject(host());
        let Target::Subject { related_ips, .. } = &mut event.target else {
            unreachable!("subject() builds a subject target");
        };
        *related_ips = (0..count)
            .map(|i| RelatedIp {
                ip: IpAddr::V6(Ipv6Addr::new(
                    0x2001,
                    0xdb8,
                    0,
                    0,
                    0,
                    0,
                    0,
                    u16::try_from(i).expect("the test counts fit u16"),
                )),
                role: EndpointRole::Source,
            })
            .collect();
        event
    }

    /// The id of [`endpoint`]'s endpoint.
    const ENDPOINT_ID: &str = "6f1d7a52-93c4-4b8e-a0f5-2c7e9b41d308";

    pub(super) fn endpoint() -> PrimarySubject {
        PrimarySubject::Endpoint {
            endpoint_id: ENDPOINT_ID.parse().expect("the test UUID parses"),
            ips: vec![
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 30)),
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x30)),
            ],
            default_route_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 30))),
            net_state_source: NetStateSource::Observed,
            role: ThreatRole::Actor,
        }
    }

    /// A valid event about [`endpoint`], whose `sensor` is the endpoint id.
    fn endpoint_event() -> DetectionEvent {
        let mut event = subject(endpoint());
        event.sensor = Some(ENDPOINT_ID.to_string());
        event
    }

    /// The forms of [`ENDPOINT_ID`] other than its lowercase hyphenated one,
    /// and other values, that rules 11 and 12 reject.
    fn not_endpoint_ids(endpoint_id: &str) -> Vec<String> {
        vec![
            endpoint_id.to_uppercase(),
            endpoint_id.replace('-', ""),
            format!("{{{endpoint_id}}}"),
            format!("urn:uuid:{endpoint_id}"),
            "00000000-0000-4000-8000-000000000000".to_string(),
            "sensor-1".to_string(),
            String::new(),
        ]
    }

    /// Returns a valid raw event detection event carrying `body`, whose
    /// `sensor` is the body's endpoint id when it has a host header.
    fn raw_event_with(body: RawEventBody) -> DetectionEvent {
        let mut event = raw_event_target();
        event.raw_event_kind = raw_event_body_kind(&body);
        if let Some(header) = raw_event_body_endpoint(&body) {
            event.sensor = Some(header.endpoint_id.to_string());
        }
        event.target = Target::RawEvent {
            time: event.time,
            body,
        };
        event
    }

    fn window_of(event: &mut DetectionEvent) -> &mut TimeWindow {
        match &mut event.target {
            Target::Subject { window, .. } => window,
            Target::RawEvent { .. } => unreachable!("the event has a subject target"),
        }
    }

    #[test]
    fn model_numbers_match_table() {
        for (index, (model, number)) in TABLE.iter().enumerate() {
            assert_eq!(u32::from(*model), *number, "{model:?}");
            assert_eq!(
                usize::try_from(*number).expect("fits usize"),
                index + usize::from(index >= 9),
                "only model number 9 is unused"
            );
            assert_eq!(DetectionModel::try_from(*number).ok(), Some(*model));
        }
        assert_eq!(u32::from(DetectionModel::LabelDbMatch), 18);
        assert_eq!(u32::from(DetectionModel::FarOutlier), 19);
        assert_eq!(u32::from(DetectionModel::WindowOutlier), 20);
        assert_eq!(u32::from(DetectionModel::EtSignature), 21);
        assert_eq!(u32::from(DetectionModel::EtPolicySignature), 22);
        assert_eq!(u32::from(DetectionModel::SigmaSignature), 23);
        assert_eq!(
            DetectionModel::try_from(21_u32).ok(),
            Some(DetectionModel::EtSignature)
        );
        assert_eq!(
            DetectionModel::try_from(22_u32).ok(),
            Some(DetectionModel::EtPolicySignature)
        );
        assert_eq!(
            DetectionModel::try_from(23_u32).ok(),
            Some(DetectionModel::SigmaSignature)
        );
        for (model, number) in [
            (DetectionModel::HostLogonBruteForce, 29_u32),
            (DetectionModel::PasswordSpray, 30),
            (DetectionModel::DefenderAlert, 31),
            (DetectionModel::Kerberoasting, 32),
            (DetectionModel::HostStateChange, 33),
            (DetectionModel::EndpointTelemetryGap, 34),
            (DetectionModel::RepeatedOutlier, 35),
            (DetectionModel::SourceConcentratedOutlier, 36),
            (DetectionModel::ClusterNovelty, 37),
            (DetectionModel::ClusterInflowSurge, 38),
            (DetectionModel::EndpointVerdict, 39),
            (DetectionModel::CustomerFirstSeenBinary, 40),
            (DetectionModel::WindowClusterNovelty, 41),
            (DetectionModel::WindowClusterShift, 42),
            (DetectionModel::TimeOfWeekDeviation, 43),
            (DetectionModel::TimeSeriesFirstSeen, 44),
            (DetectionModel::ScenarioMatch, 45),
            (DetectionModel::PolicyScenarioMatch, 46),
            (DetectionModel::EmergingPattern, 47),
        ] {
            assert_eq!(u32::from(model), number);
            assert_eq!(DetectionModel::try_from(number).ok(), Some(model));
        }
        assert!(DetectionModel::try_from(68_u32).is_err());
        assert!(DetectionModel::try_from(u32::MAX).is_err());
    }

    #[test]
    fn model_serializes_as_number_in_json() {
        for (model, number) in TABLE {
            let json = serde_json::to_string(&model).expect("serializes");
            assert_eq!(json, number.to_string(), "{model:?}");
            let decoded: DetectionModel = serde_json::from_str(&json).expect("deserializes");
            assert_eq!(decoded, model);
        }
        assert_eq!(
            serde_json::to_string(&DetectionModel::UnusualDestinationPattern).expect("serializes"),
            "17"
        );
        assert_eq!(
            serde_json::to_string(&DetectionModel::LabelDbMatch).expect("serializes"),
            "18"
        );
        assert_eq!(
            serde_json::to_string(&DetectionModel::FarOutlier).expect("serializes"),
            "19"
        );
        assert_eq!(
            serde_json::from_str::<DetectionModel>("18").ok(),
            Some(DetectionModel::LabelDbMatch)
        );
        assert_eq!(
            serde_json::from_str::<DetectionModel>("19").ok(),
            Some(DetectionModel::FarOutlier)
        );
        assert_eq!(
            serde_json::to_string(&DetectionModel::WindowOutlier).expect("serializes"),
            "20"
        );
        assert_eq!(
            serde_json::from_str::<DetectionModel>("20").ok(),
            Some(DetectionModel::WindowOutlier)
        );
        for (model, json) in [
            (DetectionModel::EtSignature, "21"),
            (DetectionModel::EtPolicySignature, "22"),
            (DetectionModel::SigmaSignature, "23"),
        ] {
            assert_eq!(serde_json::to_string(&model).expect("serializes"), json);
            assert_eq!(
                serde_json::from_str::<DetectionModel>(json).ok(),
                Some(model)
            );
        }
        assert_eq!(
            serde_json::to_string(&DetectionModel::HostLogonBruteForce).expect("serializes"),
            "29"
        );
        assert_eq!(
            serde_json::from_str::<DetectionModel>("34").ok(),
            Some(DetectionModel::EndpointTelemetryGap)
        );
        for (model, json) in [
            (DetectionModel::RepeatedOutlier, "35"),
            (DetectionModel::SourceConcentratedOutlier, "36"),
            (DetectionModel::ClusterNovelty, "37"),
            (DetectionModel::ClusterInflowSurge, "38"),
            (DetectionModel::WindowClusterNovelty, "41"),
            (DetectionModel::WindowClusterShift, "42"),
            (DetectionModel::TimeOfWeekDeviation, "43"),
            (DetectionModel::TimeSeriesFirstSeen, "44"),
            (DetectionModel::ScenarioMatch, "45"),
            (DetectionModel::PolicyScenarioMatch, "46"),
            (DetectionModel::EmergingPattern, "47"),
        ] {
            assert_eq!(serde_json::to_string(&model).expect("serializes"), json);
            assert_eq!(
                serde_json::from_str::<DetectionModel>(json).ok(),
                Some(model)
            );
        }
        assert!(serde_json::from_str::<DetectionModel>("68").is_err());
        assert!(serde_json::from_str::<DetectionModel>("\"PortScan\"").is_err());
    }

    #[test]
    fn signature_source_numbers_match_table() {
        for (source, number) in SOURCES {
            assert_eq!(u32::from(source), number, "{source:?}");
            assert_eq!(SignatureSource::try_from(number).ok(), Some(source));
            let json = serde_json::to_string(&source).expect("serializes");
            assert_eq!(json, number.to_string(), "{source:?}");
            assert_eq!(
                serde_json::from_str::<SignatureSource>(&json).ok(),
                Some(source)
            );
        }
        assert!(SignatureSource::try_from(6_u32).is_err());
        assert!(serde_json::from_str::<SignatureSource>("6").is_err());
        assert!(serde_json::from_str::<SignatureSource>("\"EtOpen\"").is_err());
    }

    #[test]
    fn signature_details_name_their_models() {
        for (detail, model) in [
            (
                Detail::EtSignature(et_signature()),
                DetectionModel::EtSignature,
            ),
            (
                Detail::EtPolicySignature(et_signature()),
                DetectionModel::EtPolicySignature,
            ),
            (
                Detail::SigmaSignature(sigma_signature()),
                DetectionModel::SigmaSignature,
            ),
        ] {
            assert_eq!(detail.detection_model(), model);
            assert_eq!(detail.time_series_id(), None);
        }
    }

    #[test]
    fn signature_detail_round_trips_through_json() {
        for detail in [et_signature(), sigma_signature()] {
            let json = serde_json::to_string(&detail).expect("serializes");
            assert_eq!(
                serde_json::from_str::<SignatureMatchDetail>(&json).ok(),
                Some(detail)
            );
        }
        assert_eq!(
            serde_json::to_string(&sigma_signature()).expect("serializes"),
            r#"{"source":2,"source_version":"r2026-11-01","converter_version":"0.9.1","rule_id":"5f1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d","rule_revision":null,"rule_title":"Suspicious PowerShell Download","classification":null,"techniques":[],"severity":"high","author":null,"matched_fields":[],"home_net_fallback":false,"event_channel":null,"event_id":null}"#
        );
    }

    #[test]
    fn validate_accepts_signature_events_on_raw_events() {
        for detail in [
            Detail::EtSignature(et_signature()),
            Detail::EtPolicySignature(et_signature()),
            Detail::SigmaSignature(sigma_signature()),
        ] {
            let mut event = raw_event_target();
            event.detection_model = detail.detection_model();
            event.category = EventCategory::from_mitre_tactic_id("TA0011");
            event.score = 0.5;
            event.detail = detail;
            assert_eq!(event.validate(), Ok(()), "{event:?}");
        }
        // The 16-name producer limit is not checked here.
        let mut detail = et_signature();
        detail.matched_fields = (0..17).map(|i| format!("field-{i}")).collect();
        let mut event = raw_event_target();
        event.detection_model = DetectionModel::EtSignature;
        event.detail = Detail::EtSignature(detail);
        assert_eq!(event.validate(), Ok(()));
        // A signature detail under another model breaks rule 1.
        event.detection_model = DetectionModel::SigmaSignature;
        assert_eq!(
            assert_rule(&event, 1),
            DetectionEventError::DetailMismatch {
                detection_model: DetectionModel::SigmaSignature,
                detail: DetectionModel::EtSignature,
            }
        );
    }

    #[test]
    fn arp_and_dhcp_detections_validate_host_subjects_and_generic_rules() {
        for (detail, kind) in [
            (
                Detail::ArpDhcpMismatch(arp_dhcp_mismatch()),
                RawEventKind::Arp,
            ),
            (
                Detail::RogueDhcpServer(rogue_dhcp_server()),
                RawEventKind::Dhcp,
            ),
        ] {
            let mut event = subject(host());
            event.detection_model = detail.detection_model();
            event.raw_event_kind = kind;
            event.detail = detail;
            assert_eq!(event.validate(), Ok(()));
            assert_eq!(event.detail.time_series_id(), None);
            event.detection_model = DetectionModel::NonBrowser;
            assert_rule(&event, 1);
            event.detection_model = event.detail.detection_model();
            event.score = f64::NAN;
            assert_rule(&event, 6);
            event.score = 1.0;
            window_of(&mut event).start = at(NANOS + 1);
            assert_rule(&event, 4);
        }
        let body = RawEventBody::Arp(raw_event::tests::arp());
        assert_eq!(raw_event_body_kind(&body), RawEventKind::Arp);
        assert_eq!(raw_event_body_endpoint(&body), None);
        assert!(!RawEventKind::Arp.is_host_kind());
        assert_eq!(raw_event_with(body).validate(), Ok(()));
    }

    #[test]
    fn security_detail_producer_contracts_add_no_validation_rules() {
        let mut arp = arp_dhcp_mismatch();
        arp.expected_macs.push([0; 6]);
        arp.technique_id = "producer-supplied".to_string();
        arp.lease_conflict = false;
        arp.role_ip_conflict = false;
        let mut dhcp = rogue_dhcp_server();
        dhcp.client_chaddrs.push(vec![0]);
        dhcp.technique_id.clear();
        dhcp.unknown_server_ip = false;
        dhcp.mac_mismatch = false;
        dhcp.server_id_mismatch = false;
        for detail in [Detail::ArpDhcpMismatch(arp), Detail::RogueDhcpServer(dhcp)] {
            let mut event = subject(host());
            event.detection_model = detail.detection_model();
            event.detail = detail;
            assert_eq!(event.validate(), Ok(()));
        }
    }

    #[test]
    fn host_details_name_their_models() {
        for (detail, model) in [
            (
                Detail::HostLogonBruteForce(host_logon_brute_force()),
                DetectionModel::HostLogonBruteForce,
            ),
            (
                Detail::PasswordSpray(password_spray()),
                DetectionModel::PasswordSpray,
            ),
            (
                Detail::DefenderAlert(defender_alert()),
                DetectionModel::DefenderAlert,
            ),
            (
                Detail::Kerberoasting(kerberoasting()),
                DetectionModel::Kerberoasting,
            ),
            (
                Detail::HostStateChange(host_state_change()),
                DetectionModel::HostStateChange,
            ),
            (
                Detail::EndpointTelemetryGap(endpoint_telemetry_gap()),
                DetectionModel::EndpointTelemetryGap,
            ),
        ] {
            assert_eq!(detail.detection_model(), model);
            assert_eq!(detail.time_series_id(), None);
        }
    }

    /// An event of each host model built per its contract is valid, and the
    /// producer limits add no validation rule.
    #[test]
    fn validate_accepts_host_detection_contracts() {
        let events = host_detection_events();
        assert_eq!(events.len(), 16);
        for event in &events {
            assert_eq!(event.validate(), Ok(()), "{event:?}");
            assert_eq!(event.detail.time_series_id(), None);
        }
        let mut seen: Vec<_> = events
            .iter()
            .map(|event| u32::from(event.detection_model))
            .collect();
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen, (29..35).collect::<Vec<_>>());
        for event in &events {
            match (&event.detail, &event.target) {
                (Detail::HostStateChange(detail), _) => {
                    let category = HOST_STATE_TABLES
                        .iter()
                        .find(|(table, _)| *table == detail.table)
                        .map(|(_, category)| *category);
                    assert_eq!(event.category, category);
                    assert_eq!(event.raw_event_kind, RawEventKind::HostState);
                }
                (Detail::DefenderAlert(_), Target::RawEvent { .. }) => {
                    assert_eq!(event.raw_event_kind, RawEventKind::WindowsEventLog);
                    assert_eq!(event.category, Some(EventCategory::Execution));
                }
                (_, Target::Subject { .. }) => {}
                _ => panic!("unexpected target: {event:?}"),
            }
        }

        // The "at most N" limits are not checked.
        let mut over = host_logon_brute_force();
        over.statuses
            .push(("0xC000006D".to_string(), "0xC000006A".to_string()));
        let mut spray = password_spray();
        spray.account_sample.push("user-16".to_string());
        spray.endpoints.extend((0..16).map(|_| Uuid::nil()));
        let success = spray.succeeded.first().cloned().expect("a success");
        spray.succeeded.extend(std::iter::repeat_n(success, 4));
        let mut defender = defender_alert();
        defender.paths.push("file:_extra".to_string());
        defender.event_id = 0;
        let mut kerberos = kerberoasting();
        kerberos
            .services_requested
            .push(kerberos.services_requested.first().unwrap().clone());
        for (index, detail) in [
            Detail::HostLogonBruteForce(over),
            Detail::PasswordSpray(spray),
            Detail::DefenderAlert(defender),
            Detail::Kerberoasting(kerberos),
        ]
        .into_iter()
        .enumerate()
        {
            let mut event = events
                .iter()
                .find(|event| event.detection_model == detail.detection_model())
                .cloned()
                .expect("an event of the model");
            event.detail = detail;
            assert_eq!(event.validate(), Ok(()), "{index}");
        }
    }

    /// The endpoint models' events follow rule 11, `DefenderAlert` rule 12,
    /// and the `Host` subject models need no particular `sensor` form.
    #[test]
    fn host_detections_follow_the_endpoint_sensor_rules() {
        for mut event in host_detection_events() {
            let rule = match (&event.target, event.detection_model) {
                (Target::RawEvent { .. }, _) => 12,
                (
                    Target::Subject {
                        primary: PrimarySubject::Endpoint { .. },
                        ..
                    },
                    _,
                ) => 11,
                (_, DetectionModel::PasswordSpray | DetectionModel::Kerberoasting) => {
                    event.sensor = Some(ENDPOINT_ID.to_uppercase());
                    assert_eq!(event.validate(), Ok(()));
                    event.sensor = None;
                    assert_eq!(event.validate(), Ok(()));
                    continue;
                }
                _ => panic!("unexpected event: {event:?}"),
            };
            event.sensor = Some(ENDPOINT_ID.to_uppercase());
            assert_rule(&event, rule);
        }
    }

    #[test]
    fn host_state_change_round_trips_through_json() {
        for (change, name) in [
            (HostStateChange::Added, "\"Added\""),
            (HostStateChange::Modified, "\"Modified\""),
            (HostStateChange::MemberAdded, "\"MemberAdded\""),
            (HostStateChange::Disabled, "\"Disabled\""),
        ] {
            assert_eq!(serde_json::to_string(&change).expect("serializes"), name);
            assert_eq!(
                serde_json::from_str::<HostStateChange>(name).ok(),
                Some(change)
            );
        }
        for value in raw_event::tests::host_state_values() {
            let json = serde_json::to_string(&value).expect("serializes");
            assert_eq!(
                serde_json::from_str::<HostStateValue>(&json).ok(),
                Some(value)
            );
        }
    }

    #[test]
    fn host_details_and_events_round_trip_through_json() {
        for detail in host_details() {
            let json = serde_json::to_string(&detail).expect("serializes");
            assert_eq!(serde_json::from_str::<Detail>(&json).ok(), Some(detail));
        }
        for event in host_detection_events() {
            let json = serde_json::to_vec(&event).expect("serializes");
            assert_eq!(
                serde_json::from_slice::<DetectionEvent>(&json).ok(),
                Some(event)
            );
        }
        assert_eq!(
            serde_json::to_string(&Detail::EndpointTelemetryGap(endpoint_telemetry_gap()))
                .expect("serializes"),
            r#"{"EndpointTelemetryGap":{"last_received":1773586000000000000,"quiet_since":1773586060000000000,"last_header_time":1773585999000000000,"matched_ip":"2001:db8::30","network_sensor":"piglet-1","first_conn_after_gap":9223372036854775807,"conn_count":9,"truncated":4}}"#
        );
    }

    #[test]
    fn indicator_metadata_and_new_detection_events_round_trip() {
        let contexts = [
            None,
            Some(IndicatorContext::default()),
            Some(IndicatorContext {
                framework: Some("ATT&CK".into()),
                ..Default::default()
            }),
            Some(IndicatorContext {
                actor: Some("actor".into()),
                ..Default::default()
            }),
            Some(IndicatorContext {
                source: Some("source".into()),
                ..Default::default()
            }),
            Some(IndicatorContext {
                source_url: Some("https://example.com".into()),
                ..Default::default()
            }),
            Some(IndicatorContext {
                review_by: Some("2026-12-07".into()),
                ..Default::default()
            }),
            indicator_match().context,
        ];
        for (kind, value, field) in [
            (IndicatorKind::IpNetwork, "192.0.2.0/24", "conn.orig_addr"),
            (IndicatorKind::Domain, "evil.example", "dns.query"),
            (
                IndicatorKind::Url,
                "https://evil.example/path",
                "http.host+uri",
            ),
            (IndicatorKind::Ja3, "ja3-fingerprint", "tls.ja3"),
            (IndicatorKind::UserAgent, "evil.example", "http.user_agent"),
        ] {
            for context in &contexts {
                for side in [
                    None,
                    Some(EndpointRole::Source),
                    Some(EndpointRole::Destination),
                ] {
                    for reference in [None, Some("ref-7".to_string())] {
                        let detail = IndicatorMatchDetail {
                            indicator_kind: kind,
                            indicator: value.into(),
                            matched_field: field.into(),
                            matched_side: side,
                            reference,
                            context: context.clone(),
                            ..indicator_match()
                        };
                        for detail in [
                            Detail::ThreatFeedMatch(detail.clone()),
                            Detail::AgenticAttackIndicator(detail),
                        ] {
                            check_new_detection_round_trip(detail);
                        }
                    }
                }
            }
        }
        check_new_detection_round_trip(Detail::AgenticAttackSignature(agentic_signature()));
    }

    fn check_new_detection_round_trip(detail: Detail) {
        let mut event = raw_event_target();
        event.detection_model = detail.detection_model();
        event.detail = detail;
        assert_eq!(event.detail.time_series_id(), None);
        assert_eq!(event.validate(), Ok(()));
        let json = serde_json::to_vec(&event).unwrap();
        assert_eq!(
            serde_json::from_slice::<DetectionEvent>(&json).unwrap(),
            event
        );
        #[cfg(any(feature = "client", feature = "server"))]
        {
            let bytes = bincode::serde::encode_to_vec(&event, bincode::config::standard()).unwrap();
            let (decoded, used): (DetectionEvent, usize) =
                bincode::serde::decode_from_slice(&bytes, bincode::config::standard()).unwrap();
            assert_eq!(used, bytes.len());
            assert_eq!(decoded, event);
        }
        event.detection_model = DetectionModel::NonBrowser;
        assert_eq!(event.validate().unwrap_err().rule(), 1);
    }

    fn endpoint_details() -> [Detail; 2] {
        [
            Detail::EndpointVerdict(EndpointVerdictDetail {
                rule: EndpointVerdictRuleDetail {
                    source: SignatureSource::SigmaHq,
                    rule_id: "id".into(),
                    source_version: "v1".into(),
                    title: "title".into(),
                    severity: "high".into(),
                    author: Some("author".into()),
                    license: Some("license".into()),
                    techniques: vec!["T1059".into()],
                    tactics: vec!["TA0002".into()],
                },
                pack_version: 123,
                matched_kind: 1,
                matched_fields: vec!["command_line".into()],
                reason: raw_event::EndpointVerdictReason::NotSent,
                action: raw_event::EndpointVerdictAction::None,
                process_guid: Some("process".into()),
                parent_process_guid: Some("parent".into()),
                image: Some("image".into()),
                target_filename: Some("target".into()),
                sha256: Some("a".repeat(64)),
                event_record_id: Some(456),
            }),
            Detail::CustomerFirstSeenBinary(CustomerFirstSeenBinaryDetail {
                sha256: "b".repeat(64),
                kind: RawEventKind::DriverLoad,
                image: "driver.sys".into(),
                first_seen: 1_700_000_000_000_000_000,
                endpoints_seen: vec![Uuid::from_u128(1)],
                endpoints_seen_overflow: true,
                signed: Some(true),
                signature: Some("publisher".into()),
                truncated: 17,
            }),
        ]
    }

    /// A [`WindowClusterNoveltyDetail`] whose representative window is in
    /// the series of [`host`]'s IP, with three top slots and every `Option`
    /// `Some`.
    pub(super) fn window_cluster_novelty() -> WindowClusterNoveltyDetail {
        WindowClusterNoveltyDetail {
            time_series_id: "7/192.0.2.9".to_string(),
            window_start: at(NANOS),
            nearest_cluster_id: 5,
            distance: 3.0,
            eps: 1.5,
            windows: 6,
            hosts: 2,
            top_slots: vec![
                slot(0, 1.0, 0.5),
                slot(60_000_000_000, 40.0, 2.0),
                slot(120_000_000_000, 0.0, 3.25),
            ],
            truncated_related_ips: 4,
            truncated: 3,
            pcap_truncated: Some(250),
        }
    }

    /// A [`WindowClusterShiftDetail`] of the series of [`host`]'s IP, with
    /// three top slots and every `Option` but `device_history` `Some`.
    pub(super) fn window_cluster_shift() -> WindowClusterShiftDetail {
        WindowClusterShiftDetail {
            time_series_id: "7/192.0.2.9".to_string(),
            window_start: at(NANOS),
            usual_cluster_id: 5,
            usual_windows: 12,
            history_windows: 14,
            current_cluster_id: Some(8),
            distance: 2.5,
            top_slots: vec![
                slot(0, 1.0, 0.5),
                slot(60_000_000_000, 40.0, 2.0),
                slot(120_000_000_000, 0.0, 3.25),
            ],
            truncated: 3,
            pcap_truncated: Some(250),
            device_history: None,
        }
    }

    /// A deviating slot starting `offset` ns after [`NANOS`].
    fn deviating_slot(offset: i128, value: f64, score: f64) -> DeviatingSlot {
        DeviatingSlot {
            slot_start: at(NANOS + offset),
            value,
            usual_max: 2.0,
            score,
        }
    }

    /// A [`TimeOfWeekDeviationDetail`] of the series of [`host`]'s IP on its
    /// top slot, with two deviating slots, a scored day total and every
    /// `Option` but `device_history` and `range_changed` `Some`.
    pub(super) fn time_of_week_deviation() -> TimeOfWeekDeviationDetail {
        TimeOfWeekDeviationDetail {
            time_series_id: "7/192.0.2.9".to_string(),
            window_start: at(NANOS),
            basis: DeviationBasis::Slot,
            history: DeviationHistory::SameWeekday,
            history_windows: 3,
            value: 40.0,
            usual_max: 2.0,
            usual_mean: 1.0,
            usual_std_dev: 0.5,
            slots: vec![
                deviating_slot(0, 40.0, 12.5),
                deviating_slot(60_000_000_000, 30.0, 8.0),
            ],
            slot_count: 5,
            day_total: Some(DayTotal {
                value: 900.0,
                usual_max: 400.0,
                usual_mean: 300.0,
                score: Some(6.0),
            }),
            co_deviating_hosts: 7,
            truncated: 3,
            pcap_truncated: Some(250),
            device_history: None,
            range_changed: None,
        }
    }

    /// The primary subject of a network detection about the network `name`.
    fn network(name: &str) -> PrimarySubject {
        PrimarySubject::Network {
            customer: 2,
            name: name.to_string(),
            role: ThreatRole::Actor,
        }
    }

    /// The details of a network detection about the network `name`, built per
    /// the producer contract: one decided by a slot, and one decided by the day
    /// total. The second has `range_changed`, as `REview` fills it.
    pub(super) fn network_deviations(name: &str) -> [TimeOfWeekDeviationDetail; 2] {
        let slot = TimeOfWeekDeviationDetail {
            time_series_id: format!("7/{}", crate::types::encode_network_series(name)),
            pcap_truncated: None,
            ..time_of_week_deviation()
        };
        let day_total = TimeOfWeekDeviationDetail {
            basis: DeviationBasis::DayTotal,
            value: 900.0,
            usual_max: 400.0,
            usual_mean: 300.0,
            slots: Vec::new(),
            slot_count: 0,
            range_changed: Some(at(NANOS - 1_728_000_000_000_000)),
            ..slot.clone()
        };
        [slot, day_total]
    }

    /// Returns a network detection about the network `name` with `detail`.
    pub(super) fn network_event(name: &str, detail: TimeOfWeekDeviationDetail) -> DetectionEvent {
        let mut event = event_with(Detail::TimeOfWeekDeviation(detail));
        if let Target::Subject {
            primary,
            related_ips,
            ..
        } = &mut event.target
        {
            *primary = network(name);
            related_ips.clear();
        }
        event
    }

    /// A [`TimeSeriesFirstSeenDetail`] of the series of [`host`]'s IP, with
    /// every `Option` but `device_history` `Some`.
    pub(super) fn time_series_first_seen() -> TimeSeriesFirstSeenDetail {
        TimeSeriesFirstSeenDetail {
            time_series_id: "7/192.0.2.9".to_string(),
            window_start: at(NANOS),
            last_seen: Some(at(NANOS - 1_728_000_000_000_000)),
            idle_days: 19,
            first_slot: at(NANOS + 60_000_000_000),
            active_slots: 4,
            value: 12.0,
            new_hosts: 2,
            truncated: 3,
            pcap_truncated: Some(250),
            device_history: None,
        }
    }

    /// A [`DeviceHistory`] with `count` other IPs, cut from one more.
    pub(super) fn device_history(count: u8) -> DeviceHistory {
        DeviceHistory {
            other_ips: (0..count)
                .map(|last| IpAddr::V4(Ipv4Addr::new(198, 51, 100, last)))
                .collect(),
            other_ip_count: u64::from(count) + 1,
            shared_adapter: true,
        }
    }

    /// Returns the three details that carry a `device_history`, each with
    /// `history` as its value.
    pub(super) fn details_with_device_history(history: Option<&DeviceHistory>) -> [Detail; 3] {
        [
            Detail::WindowClusterShift(WindowClusterShiftDetail {
                device_history: history.cloned(),
                ..window_cluster_shift()
            }),
            Detail::TimeOfWeekDeviation(TimeOfWeekDeviationDetail {
                device_history: history.cloned(),
                ..time_of_week_deviation()
            }),
            Detail::TimeSeriesFirstSeen(TimeSeriesFirstSeenDetail {
                device_history: history.cloned(),
                ..time_series_first_seen()
            }),
        ]
    }

    /// Returns one detail per time-series detection model, in model order,
    /// each with every `Option` but `device_history` and `range_changed`
    /// `Some`.
    pub(super) fn time_series_details() -> [Detail; 4] {
        [
            Detail::WindowClusterNovelty(window_cluster_novelty()),
            Detail::WindowClusterShift(window_cluster_shift()),
            Detail::TimeOfWeekDeviation(time_of_week_deviation()),
            Detail::TimeSeriesFirstSeen(time_series_first_seen()),
        ]
    }

    /// Returns [`time_series_details`] and, for each, variants with every
    /// `Option` `None`, with each list at its bounds and with a
    /// `device_history` where the detail has one, all valid under rule 16 on
    /// [`event_with`]'s target.
    pub(super) fn time_series_detail_variants() -> Vec<Detail> {
        let mut variants = time_series_details().to_vec();
        variants.push(Detail::WindowClusterNovelty(WindowClusterNoveltyDetail {
            top_slots: Vec::new(),
            truncated_related_ips: 0,
            truncated: 0,
            pcap_truncated: None,
            ..window_cluster_novelty()
        }));
        variants.push(Detail::WindowClusterShift(WindowClusterShiftDetail {
            current_cluster_id: None,
            top_slots: Vec::new(),
            truncated: 0,
            pcap_truncated: None,
            ..window_cluster_shift()
        }));
        // Slots and no day total.
        variants.push(Detail::TimeOfWeekDeviation(TimeOfWeekDeviationDetail {
            day_total: None,
            pcap_truncated: None,
            ..time_of_week_deviation()
        }));
        // Slots and a day total that did not qualify.
        let mut unscored = time_of_week_deviation();
        if let Some(total) = &mut unscored.day_total {
            total.score = None;
        }
        variants.push(Detail::TimeOfWeekDeviation(unscored));
        // No slot, and a scored day total that decided the score.
        variants.push(Detail::TimeOfWeekDeviation(TimeOfWeekDeviationDetail {
            basis: DeviationBasis::DayTotal,
            history: DeviationHistory::WeekdayOrWeekend,
            value: 900.0,
            usual_max: 400.0,
            usual_mean: 300.0,
            slots: Vec::new(),
            slot_count: 0,
            ..time_of_week_deviation()
        }));
        // Twelve slots.
        variants.push(Detail::TimeOfWeekDeviation(TimeOfWeekDeviationDetail {
            slots: (0..12)
                .map(|index| deviating_slot(index * 300_000_000_000, 40.0, 12.5))
                .collect(),
            slot_count: 12,
            ..time_of_week_deviation()
        }));
        variants.push(Detail::TimeSeriesFirstSeen(TimeSeriesFirstSeenDetail {
            last_seen: None,
            idle_days: 14,
            pcap_truncated: None,
            ..time_series_first_seen()
        }));
        // A device with no, one and the most other IPs.
        for count in [0, 1, 16] {
            variants.extend(details_with_device_history(Some(&device_history(count))));
        }
        variants
    }

    /// Returns a mutable reference to the `time_series_id` of a time-series
    /// detail.
    fn time_series_id_of(detail: &mut Detail) -> &mut String {
        match detail {
            Detail::WindowClusterNovelty(detail) => &mut detail.time_series_id,
            Detail::WindowClusterShift(detail) => &mut detail.time_series_id,
            Detail::TimeOfWeekDeviation(detail) => &mut detail.time_series_id,
            Detail::TimeSeriesFirstSeen(detail) => &mut detail.time_series_id,
            _ => unreachable!("the detail is a time-series detail"),
        }
    }

    /// Replaces the primary subject of an event with a subject target.
    fn set_primary(event: &mut DetectionEvent, subject: PrimarySubject) {
        let Target::Subject { primary, .. } = &mut event.target else {
            unreachable!("the event has a subject target");
        };
        *primary = subject;
    }

    #[test]
    fn time_series_details_name_their_models_and_series() {
        for (detail, number) in time_series_details().into_iter().zip(41_u32..) {
            let model = detail.detection_model();
            assert_eq!(u32::from(model), number);
            assert_eq!(DetectionModel::try_from(number).ok(), Some(model));
            assert_eq!(
                serde_json::to_string(&model).expect("serializes"),
                number.to_string()
            );
            assert_eq!(detail.time_series_id(), Some("7/192.0.2.9"));
        }
        for mut detail in time_series_detail_variants() {
            *time_series_id_of(&mut detail) = "12/2001:db8::10".to_string();
            assert_eq!(detail.time_series_id(), Some("12/2001:db8::10"));
        }
    }

    #[test]
    fn time_series_details_and_events_round_trip_through_json() {
        for detail in time_series_detail_variants() {
            let json = serde_json::to_string(&detail).expect("serializes");
            assert_eq!(
                serde_json::from_str::<Detail>(&json).expect("deserializes"),
                detail
            );
            let event = event_with(detail);
            assert_eq!(event.validate(), Ok(()), "{event:?}");
            let json = serde_json::to_string(&event).expect("serializes");
            assert_eq!(
                serde_json::from_str::<DetectionEvent>(&json).expect("deserializes"),
                event
            );
        }
    }

    #[test]
    fn time_series_details_encode_as_json() {
        for (detail, json) in [
            (
                Detail::WindowClusterNovelty(window_cluster_novelty()),
                r#"{"WindowClusterNovelty":{"time_series_id":"7/192.0.2.9","window_start":1773586804120000000,"nearest_cluster_id":5,"distance":3.0,"eps":1.5,"windows":6,"hosts":2,"top_slots":[{"slot_start":1773586804120000000,"value":1.0,"centroid_value":0.5},{"slot_start":1773586864120000000,"value":40.0,"centroid_value":2.0},{"slot_start":1773586924120000000,"value":0.0,"centroid_value":3.25}],"truncated_related_ips":4,"truncated":3,"pcap_truncated":250}}"#,
            ),
            (
                Detail::WindowClusterShift(WindowClusterShiftDetail {
                    top_slots: Vec::new(),
                    ..window_cluster_shift()
                }),
                r#"{"WindowClusterShift":{"time_series_id":"7/192.0.2.9","window_start":1773586804120000000,"usual_cluster_id":5,"usual_windows":12,"history_windows":14,"current_cluster_id":8,"distance":2.5,"top_slots":[],"truncated":3,"pcap_truncated":250,"device_history":null}}"#,
            ),
            (
                Detail::WindowClusterShift(WindowClusterShiftDetail {
                    current_cluster_id: None,
                    top_slots: Vec::new(),
                    pcap_truncated: None,
                    ..window_cluster_shift()
                }),
                r#"{"WindowClusterShift":{"time_series_id":"7/192.0.2.9","window_start":1773586804120000000,"usual_cluster_id":5,"usual_windows":12,"history_windows":14,"current_cluster_id":null,"distance":2.5,"top_slots":[],"truncated":3,"pcap_truncated":null,"device_history":null}}"#,
            ),
            (
                Detail::TimeOfWeekDeviation(time_of_week_deviation()),
                r#"{"TimeOfWeekDeviation":{"time_series_id":"7/192.0.2.9","window_start":1773586804120000000,"basis":"Slot","history":"SameWeekday","history_windows":3,"value":40.0,"usual_max":2.0,"usual_mean":1.0,"usual_std_dev":0.5,"slots":[{"slot_start":1773586804120000000,"value":40.0,"usual_max":2.0,"score":12.5},{"slot_start":1773586864120000000,"value":30.0,"usual_max":2.0,"score":8.0}],"slot_count":5,"day_total":{"value":900.0,"usual_max":400.0,"usual_mean":300.0,"score":6.0},"co_deviating_hosts":7,"truncated":3,"pcap_truncated":250,"device_history":null,"range_changed":null}}"#,
            ),
            (
                Detail::TimeOfWeekDeviation(TimeOfWeekDeviationDetail {
                    basis: DeviationBasis::DayTotal,
                    history: DeviationHistory::WeekdayOrWeekend,
                    slots: Vec::new(),
                    day_total: Some(DayTotal {
                        value: 900.0,
                        usual_max: 400.0,
                        usual_mean: 300.0,
                        score: None,
                    }),
                    pcap_truncated: None,
                    ..time_of_week_deviation()
                }),
                r#"{"TimeOfWeekDeviation":{"time_series_id":"7/192.0.2.9","window_start":1773586804120000000,"basis":"DayTotal","history":"WeekdayOrWeekend","history_windows":3,"value":40.0,"usual_max":2.0,"usual_mean":1.0,"usual_std_dev":0.5,"slots":[],"slot_count":5,"day_total":{"value":900.0,"usual_max":400.0,"usual_mean":300.0,"score":null},"co_deviating_hosts":7,"truncated":3,"pcap_truncated":null,"device_history":null,"range_changed":null}}"#,
            ),
            (
                Detail::TimeOfWeekDeviation(TimeOfWeekDeviationDetail {
                    slots: Vec::new(),
                    day_total: None,
                    ..time_of_week_deviation()
                }),
                r#"{"TimeOfWeekDeviation":{"time_series_id":"7/192.0.2.9","window_start":1773586804120000000,"basis":"Slot","history":"SameWeekday","history_windows":3,"value":40.0,"usual_max":2.0,"usual_mean":1.0,"usual_std_dev":0.5,"slots":[],"slot_count":5,"day_total":null,"co_deviating_hosts":7,"truncated":3,"pcap_truncated":250,"device_history":null,"range_changed":null}}"#,
            ),
            (
                Detail::TimeSeriesFirstSeen(time_series_first_seen()),
                r#"{"TimeSeriesFirstSeen":{"time_series_id":"7/192.0.2.9","window_start":1773586804120000000,"last_seen":1771858804120000000,"idle_days":19,"first_slot":1773586864120000000,"active_slots":4,"value":12.0,"new_hosts":2,"truncated":3,"pcap_truncated":250,"device_history":null}}"#,
            ),
            (
                Detail::TimeSeriesFirstSeen(TimeSeriesFirstSeenDetail {
                    last_seen: None,
                    pcap_truncated: None,
                    ..time_series_first_seen()
                }),
                r#"{"TimeSeriesFirstSeen":{"time_series_id":"7/192.0.2.9","window_start":1773586804120000000,"last_seen":null,"idle_days":19,"first_slot":1773586864120000000,"active_slots":4,"value":12.0,"new_hosts":2,"truncated":3,"pcap_truncated":null,"device_history":null}}"#,
            ),
        ] {
            assert_eq!(serde_json::to_string(&detail).expect("serializes"), json);
            assert_eq!(
                serde_json::from_str::<Detail>(json).expect("deserializes"),
                detail
            );
        }
    }

    /// The device history is the last field of the three details, in JSON as in
    /// the declaration, but for the `range_changed` of a
    /// [`TimeOfWeekDeviationDetail`], and JSON without the field reads as
    /// `None`.
    #[test]
    fn device_history_is_a_trailing_json_field_and_defaults_to_none() {
        let history = DeviceHistory {
            other_ips: vec![
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)),
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10)),
            ],
            other_ip_count: 20,
            shared_adapter: true,
        };
        let present = concat!(
            r#","device_history":{"other_ips":["192.0.2.7","2001:db8::10"],"#,
            r#""other_ip_count":20,"shared_adapter":true}"#
        );
        let absent = r#","device_history":null"#;
        for (with, without) in details_with_device_history(Some(&history))
            .into_iter()
            .zip(details_with_device_history(None))
        {
            let json = serde_json::to_string(&with).expect("serializes");
            let end = if matches!(with, Detail::TimeOfWeekDeviation(_)) {
                r#","range_changed":null}}"#
            } else {
                "}}"
            };
            let earlier = json
                .strip_suffix(end)
                .and_then(|json| json.strip_suffix(present))
                .expect("ends with the history");
            assert_eq!(
                serde_json::from_str::<Detail>(&json).expect("deserializes"),
                with
            );
            assert_eq!(
                serde_json::to_string(&without).expect("serializes"),
                format!("{earlier}{absent}{end}")
            );
            assert_eq!(
                serde_json::from_str::<Detail>(&format!("{earlier}{end}")).expect("deserializes"),
                without
            );
        }
    }

    /// `range_changed` is the last field of the detail, and JSON without the
    /// field reads as `None`.
    #[test]
    fn range_changed_is_the_last_json_field_and_defaults_to_none() {
        let detail = |range_changed| {
            Detail::TimeOfWeekDeviation(TimeOfWeekDeviationDetail {
                range_changed,
                ..time_of_week_deviation()
            })
        };
        let without = detail(None);
        let json = serde_json::to_string(&without).expect("serializes");
        let earlier = json
            .strip_suffix(r#","range_changed":null}}"#)
            .expect("ends with the field");
        for (json, expected) in [
            (json.clone(), without.clone()),
            (format!("{earlier}}}}}"), without),
            (
                format!(r#"{earlier},"range_changed":1773586804120000000}}}}"#),
                detail(Some(at(NANOS))),
            ),
            (
                format!(r#"{earlier},"range_changed":-200000000000000000000}}}}"#),
                detail(Some(at(-WIDE_NANOS))),
            ),
        ] {
            let decoded = serde_json::from_str::<Detail>(&json).expect("deserializes");
            assert_eq!(decoded, expected);
            if json.contains("range_changed") {
                assert_eq!(serde_json::to_string(&expected).expect("serializes"), json);
            }
        }
    }

    #[test]
    fn network_detections_are_valid_and_round_trip_through_json() {
        for name in ["office", "본사 1층/A(동)", "///", "100%", "192.0.2.9"] {
            for detail in network_deviations(name) {
                let event = network_event(name, detail);
                assert_eq!(event.validate(), Ok(()), "{event:?}");
                let json = serde_json::to_string(&event).expect("serializes");
                assert_eq!(
                    serde_json::from_str::<DetectionEvent>(&json).expect("deserializes"),
                    event
                );
            }
        }
        // The part before `/`, the customer, the role and `range_changed` are
        // not checked.
        let [mut detail, _] = network_deviations("office");
        detail.time_series_id = "/net:office".to_string();
        detail.range_changed = Some(at(NANOS + 1));
        let mut event = network_event("office", detail);
        set_primary(
            &mut event,
            PrimarySubject::Network {
                customer: u32::MAX,
                name: "office".to_string(),
                role: ThreatRole::Target,
            },
        );
        assert_eq!(event.validate(), Ok(()));
    }

    #[test]
    fn validate_rejects_network_detections_breaking_rule_16() {
        use TimeSeriesDetailViolation::{
            NetworkWithRelatedIps, NoDeviation, TimeSeriesIdWithoutIp, TimeSeriesIdWithoutNetwork,
            TimeSeriesIdWithoutSlash, TimeSeriesNetworkMismatch, TooManySlots,
        };
        let name = "본사 A";
        let [by_slot, by_day_total] = network_deviations(name);
        let mut cases = Vec::new();
        for (id, violation) in [
            ("7/net:%EB%B3%B8%EC%82%AC%20a", Some("본사 a")),
            ("7/net:A", Some("A")),
            // An IP, and forms that building never gives.
            ("7/192.0.2.9", None),
            ("7/본사 A", None),
            ("7/net:본사 A", None),
            ("7/net:%eb%b3%b8%ec%82%ac%20A", None),
            ("7/net:%EB%B3%B8%EC%82%AC%20%41", None),
            ("7/net:%EB%B3%B8%EC%82%AC%2", None),
            ("7/net:%EB%B3", None),
            ("7/net:", None),
            ("7/", None),
            ("7//net:%EB%B3%B8%EC%82%AC%20A", None),
        ] {
            cases.push((
                network_event(
                    name,
                    TimeOfWeekDeviationDetail {
                        time_series_id: id.to_string(),
                        ..by_slot.clone()
                    },
                ),
                violation.map_or(TimeSeriesIdWithoutNetwork, |other| {
                    TimeSeriesNetworkMismatch {
                        time_series_network: other.to_string(),
                        network: name.to_string(),
                    }
                }),
            ));
        }
        cases.push((
            network_event(
                name,
                TimeOfWeekDeviationDetail {
                    time_series_id: "net:%EB%B3%B8%EC%82%AC%20A".to_string(),
                    ..by_slot.clone()
                },
            ),
            TimeSeriesIdWithoutSlash,
        ));

        let mut related = event_with(Detail::TimeOfWeekDeviation(by_slot.clone()));
        set_primary(&mut related, network(name));
        cases.push((related, NetworkWithRelatedIps { count: 1 }));

        let too_many = TimeOfWeekDeviationDetail {
            slots: (0..13)
                .map(|index| deviating_slot(index * 300_000_000_000, 40.0, 12.5))
                .collect(),
            ..by_slot.clone()
        };
        cases.push((network_event(name, too_many), TooManySlots { count: 13 }));
        let mut unscored = by_day_total;
        if let Some(total) = &mut unscored.day_total {
            total.score = None;
        }
        cases.push((network_event(name, unscored), NoDeviation));

        // A host subject never has a network's ID.
        for mut detail in time_series_details() {
            *time_series_id_of(&mut detail) = by_slot.time_series_id.clone();
            cases.push((event_with(detail), TimeSeriesIdWithoutIp));
        }

        for (event, violation) in cases {
            assert_eq!(
                assert_rule(&event, 16),
                DetectionEventError::InvalidTimeSeriesDetail(violation),
                "{event:?}"
            );
        }
    }

    /// Every other time-series model refuses a network subject, also with a
    /// well-formed network ID and no related IPs.
    #[test]
    fn validate_rejects_a_network_subject_on_every_other_time_series_model() {
        for mut detail in time_series_details() {
            let detection_model = detail.detection_model();
            if detection_model == DetectionModel::TimeOfWeekDeviation {
                continue;
            }
            *time_series_id_of(&mut detail) = "7/net:office".to_string();
            let mut event = event_with(detail);
            if let Target::Subject { related_ips, .. } = &mut event.target {
                related_ips.clear();
            }
            set_primary(&mut event, network("office"));
            assert_eq!(
                assert_rule(&event, 16),
                DetectionEventError::InvalidTimeSeriesDetail(
                    TimeSeriesDetailViolation::WrongPrimarySubject { detection_model }
                )
            );
        }
        let mut outlier = window_outlier_event(WindowOutlierDetail {
            time_series_id: "7/net:office".to_string(),
            ..window_outlier()
        });
        set_primary(&mut outlier, network("office"));
        assert_eq!(
            assert_rule(&outlier, 10),
            DetectionEventError::InvalidWindowOutlier(WindowOutlierViolation::NotHostSubject)
        );
    }

    #[test]
    fn time_series_times_encode_beyond_i64_as_exact_json_integer() {
        let wide = at(WIDE_NANOS);
        let negative = at(-WIDE_NANOS);
        let mut novelty = window_cluster_novelty();
        novelty.window_start = wide;
        novelty.top_slots.truncate(1);
        novelty.top_slots[0].slot_start = negative;
        let mut shift = window_cluster_shift();
        shift.window_start = wide;
        shift.top_slots.truncate(1);
        shift.top_slots[0].slot_start = negative;
        let mut deviation = time_of_week_deviation();
        deviation.window_start = wide;
        deviation.slots.truncate(1);
        deviation.slots[0].slot_start = negative;
        deviation.range_changed = Some(negative);
        let mut first_seen = time_series_first_seen();
        first_seen.window_start = wide;
        first_seen.last_seen = Some(negative);
        first_seen.first_slot = wide;
        for (detail, fields) in [
            (
                Detail::WindowClusterNovelty(novelty),
                &[
                    r#""window_start":200000000000000000000,"#,
                    r#""slot_start":-200000000000000000000,"#,
                ][..],
            ),
            (
                Detail::WindowClusterShift(shift),
                &[
                    r#""window_start":200000000000000000000,"#,
                    r#""slot_start":-200000000000000000000,"#,
                ][..],
            ),
            (
                Detail::TimeOfWeekDeviation(deviation),
                &[
                    r#""window_start":200000000000000000000,"#,
                    r#""slot_start":-200000000000000000000,"#,
                    r#""range_changed":-200000000000000000000}"#,
                ][..],
            ),
            (
                Detail::TimeSeriesFirstSeen(first_seen),
                &[
                    r#""window_start":200000000000000000000,"#,
                    r#""last_seen":-200000000000000000000,"#,
                    r#""first_slot":200000000000000000000,"#,
                ][..],
            ),
        ] {
            let json = serde_json::to_string(&detail).expect("serializes");
            for field in fields {
                assert!(json.contains(field), "{field} in {json}");
            }
            assert_eq!(
                serde_json::from_str::<Detail>(&json).expect("deserializes"),
                detail
            );
        }
    }

    #[test]
    fn validate_accepts_time_series_detection_contracts() {
        let mut events: Vec<_> = time_series_detail_variants()
            .into_iter()
            .map(event_with)
            .collect();
        let v6 = PrimarySubject::Host {
            ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10)),
            role: ThreatRole::Target,
        };
        for detail in time_series_details() {
            // The part before `/` is not checked, and the IP may be written
            // in any form of the host's address.
            for (id, ipv6) in [
                ("/192.0.2.9", false),
                ("12/2001:db8::10", true),
                ("12/2001:0db8:0000:0000:0000:0000:0000:0010", true),
                ("12/2001:DB8::0:10", true),
            ] {
                let mut event = event_with(detail.clone());
                *time_series_id_of(&mut event.detail) = id.to_string();
                if ipv6 && !matches!(event.detail, Detail::WindowClusterNovelty(_)) {
                    set_primary(&mut event, v6.clone());
                }
                events.push(event);
            }
        }
        // A cluster subject's members are not compared with the series' IP.
        let mut novelty = event_with(Detail::WindowClusterNovelty(window_cluster_novelty()));
        *time_series_id_of(&mut novelty.detail) = "3/198.51.100.200".to_string();
        events.push(novelty);
        // Rule 15 does not cover the four details.
        for detail in time_series_details() {
            assert!(detail_allows_target(&detail, &raw_event_target().target));
        }
        for event in &events {
            assert_eq!(event.validate(), Ok(()), "{event:?}");
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)] // One case per rule 16 violation and model.
    fn validate_rejects_time_series_details_breaking_rule_16() {
        use TimeSeriesDetailViolation::{
            NoDeviation, NotSubjectTarget, TimeSeriesIdWithoutIp, TimeSeriesIdWithoutSlash,
            TimeSeriesIpMismatch, TooManySlots, TooManyTopSlots, WrongPrimarySubject,
        };
        let mut cases = Vec::new();
        for detail in time_series_details() {
            let detection_model = detail.detection_model();
            let is_novelty = detection_model == DetectionModel::WindowClusterNovelty;

            let mut raw = raw_event_target();
            raw.detection_model = detection_model;
            raw.detail = detail.clone();
            cases.push((raw, NotSubjectTarget { detection_model }));

            let wrong_subjects = if is_novelty {
                vec![host(), PrimarySubject::Sensor, endpoint()]
            } else if detection_model == DetectionModel::TimeOfWeekDeviation {
                vec![cluster(), PrimarySubject::Sensor, endpoint()]
            } else {
                vec![cluster(), PrimarySubject::Sensor, network("office")]
            };
            for subject in wrong_subjects {
                let mut event = event_with(detail.clone());
                if matches!(subject, PrimarySubject::Endpoint { .. }) {
                    event.sensor = Some(ENDPOINT_ID.to_string());
                } else {
                    event.sensor = Some("sensor-1".to_string());
                }
                set_primary(&mut event, subject);
                cases.push((event, WrongPrimarySubject { detection_model }));
            }

            let with_id = |id: &str| {
                let mut event = event_with(detail.clone());
                *time_series_id_of(&mut event.detail) = id.to_string();
                event
            };
            cases.push((with_id("192.0.2.9"), TimeSeriesIdWithoutSlash));
            cases.push((with_id(""), TimeSeriesIdWithoutSlash));
            cases.push((with_id("7/host-a"), TimeSeriesIdWithoutIp));
            cases.push((with_id("7/"), TimeSeriesIdWithoutIp));
            cases.push((with_id("7/192.0.2.9/24"), TimeSeriesIdWithoutIp));
            if !is_novelty {
                cases.push((
                    with_id("7/192.0.2.10"),
                    TimeSeriesIpMismatch {
                        time_series_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
                        host: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9)),
                    },
                ));
                cases.push((
                    with_id("7/::ffff:192.0.2.9"),
                    TimeSeriesIpMismatch {
                        time_series_ip: IpAddr::V6(Ipv4Addr::new(192, 0, 2, 9).to_ipv6_mapped()),
                        host: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9)),
                    },
                ));
            }
        }

        let mut novelty = window_cluster_novelty();
        novelty.top_slots.push(slot(180_000_000_000, 1.0, 1.0));
        cases.push((
            event_with(Detail::WindowClusterNovelty(novelty)),
            TooManyTopSlots { count: 4 },
        ));
        let mut shift = window_cluster_shift();
        shift.top_slots.push(slot(180_000_000_000, 1.0, 1.0));
        cases.push((
            event_with(Detail::WindowClusterShift(shift)),
            TooManyTopSlots { count: 4 },
        ));
        let deviation = TimeOfWeekDeviationDetail {
            slots: (0..13)
                .map(|index| deviating_slot(index * 300_000_000_000, 40.0, 12.5))
                .collect(),
            slot_count: 13,
            ..time_of_week_deviation()
        };
        cases.push((
            event_with(Detail::TimeOfWeekDeviation(deviation)),
            TooManySlots { count: 13 },
        ));
        cases.push((
            event_with(Detail::TimeOfWeekDeviation(TimeOfWeekDeviationDetail {
                slots: Vec::new(),
                day_total: None,
                ..time_of_week_deviation()
            })),
            NoDeviation,
        ));
        let mut unscored = TimeOfWeekDeviationDetail {
            basis: DeviationBasis::DayTotal,
            slots: Vec::new(),
            ..time_of_week_deviation()
        };
        if let Some(total) = &mut unscored.day_total {
            total.score = None;
        }
        cases.push((
            event_with(Detail::TimeOfWeekDeviation(unscored)),
            NoDeviation,
        ));

        for (event, violation) in cases {
            let error = assert_rule(&event, 16);
            assert_eq!(
                error,
                DetectionEventError::InvalidTimeSeriesDetail(violation),
                "{event:?}"
            );
        }
    }

    #[test]
    fn validate_bounds_the_other_ips_of_a_device_history() {
        for detail in details_with_device_history(Some(&device_history(16))) {
            assert_eq!(event_with(detail).validate(), Ok(()));
        }
        for detail in details_with_device_history(Some(&device_history(17))) {
            assert_eq!(
                assert_rule(&event_with(detail), 16),
                DetectionEventError::InvalidTimeSeriesDetail(
                    TimeSeriesDetailViolation::TooManyOtherIps { count: 17 }
                )
            );
        }
        // Nothing else is checked: neither the count, nor the order, nor
        // whether an IP is repeated or the subject's own.
        let unchecked = DeviceHistory {
            other_ips: vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9)); 2],
            other_ip_count: 0,
            shared_adapter: false,
        };
        for detail in details_with_device_history(Some(&unchecked)) {
            assert_eq!(event_with(detail).validate(), Ok(()));
        }
    }

    #[test]
    fn validate_describes_each_rule_16_violation() {
        for (violation, message) in [
            (
                TimeSeriesDetailViolation::NotSubjectTarget {
                    detection_model: DetectionModel::TimeSeriesFirstSeen,
                },
                "a TimeSeriesFirstSeen detail requires a subject target",
            ),
            (
                TimeSeriesDetailViolation::WrongPrimarySubject {
                    detection_model: DetectionModel::WindowClusterNovelty,
                },
                "a WindowClusterNovelty detail requires a cluster primary subject",
            ),
            (
                TimeSeriesDetailViolation::WrongPrimarySubject {
                    detection_model: DetectionModel::WindowClusterShift,
                },
                "a WindowClusterShift detail requires a host primary subject",
            ),
            (
                TimeSeriesDetailViolation::WrongPrimarySubject {
                    detection_model: DetectionModel::TimeOfWeekDeviation,
                },
                "a TimeOfWeekDeviation detail requires a host or network primary subject",
            ),
            (
                TimeSeriesDetailViolation::NetworkWithRelatedIps { count: 2 },
                "a network primary subject allows no related IPs, but there are 2",
            ),
            (
                TimeSeriesDetailViolation::TimeSeriesIdWithoutNetwork,
                "the part of time_series_id after '/' is not an encoded network name",
            ),
            (
                TimeSeriesDetailViolation::TimeSeriesNetworkMismatch {
                    time_series_network: "lab".to_string(),
                    network: "office".to_string(),
                },
                "time_series_id network \"lab\" differs from the network \"office\"",
            ),
            (
                TimeSeriesDetailViolation::TooManyTopSlots { count: 4 },
                "4 top slots exceed the maximum of 3",
            ),
            (
                TimeSeriesDetailViolation::TooManySlots { count: 13 },
                "13 deviating slots exceed the maximum of 12",
            ),
            (
                TimeSeriesDetailViolation::TooManyOtherIps { count: 17 },
                "17 other IPs exceed the maximum of 16",
            ),
            (
                TimeSeriesDetailViolation::NoDeviation,
                "a TimeOfWeekDeviation detail requires a deviating slot or a scored day total",
            ),
            (
                TimeSeriesDetailViolation::TimeSeriesIdWithoutSlash,
                "time_series_id contains no '/'",
            ),
            (
                TimeSeriesDetailViolation::TimeSeriesIdWithoutIp,
                "the part of time_series_id after '/' is not an IP address",
            ),
            (
                TimeSeriesDetailViolation::TimeSeriesIpMismatch {
                    time_series_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
                    host: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9)),
                },
                "time_series_id IP 192.0.2.10 differs from the host IP 192.0.2.9",
            ),
        ] {
            let error = DetectionEventError::InvalidTimeSeriesDetail(violation);
            assert_eq!(error.rule(), 16);
            assert_eq!(
                error.to_string(),
                format!("detection event rule 16: {message}")
            );
        }
    }

    #[test]
    fn validate_checks_rule_16_after_every_other_rule() {
        // Each event also breaks rule 16 (its IP differs from the host's or
        // its target is not the model's), so the other rule is reported.
        for detail in time_series_details() {
            let broken = || {
                let mut event = event_with(detail.clone());
                *time_series_id_of(&mut event.detail) = "7/".to_string();
                event
            };
            assert_rule(&broken(), 16);

            let mut mismatch = broken();
            mismatch.detection_model = DetectionModel::WindowOutlier;
            assert_rule(&mismatch, 1);

            let mut raw = broken();
            raw.raw_event_kind = RawEventKind::Tls;
            raw.target = Target::RawEvent {
                time: raw.time,
                body: conn(),
            };
            assert_rule(&raw, 2);
            raw.raw_event_kind = RawEventKind::Conn;
            raw.sensor = Some("sensor-1".to_string());
            raw.time = at(NANOS + 1);
            assert_rule(&raw, 7);

            let mut sensor = broken();
            sensor.sensor = None;
            set_primary(&mut sensor, PrimarySubject::Sensor);
            assert_rule(&sensor, 3);

            let mut inverted = broken();
            window_of(&mut inverted).start = at(NANOS + 1);
            assert_rule(&inverted, 4);

            let mut related = broken();
            let Target::Subject {
                related_ips: too_many,
                ..
            } = with_related_ips(MAX_RELATED_IPS + 1).target
            else {
                unreachable!("with_related_ips() builds a subject target");
            };
            let Target::Subject { related_ips, .. } = &mut related.target else {
                unreachable!("the event has a subject target");
            };
            *related_ips = too_many;
            assert_rule(&related, 5);

            let mut score = broken();
            score.score = f64::INFINITY;
            assert_rule(&score, 6);

            let mut endpoint_subject = broken();
            endpoint_subject.sensor = None;
            set_primary(&mut endpoint_subject, endpoint());
            assert_rule(&endpoint_subject, 11);

            let mut header = broken();
            let body = RawEventBody::EndpointVerdict(raw_event::tests::verdict());
            header.raw_event_kind = RawEventKind::EndpointVerdict;
            header.sensor = Some(Uuid::nil().to_string());
            header.target = Target::RawEvent {
                time: header.time,
                body,
            };
            assert_rule(&header, 12);
        }
    }

    /// A well-formed detail of a scenario that sums `orig_bytes` per pair.
    pub(super) fn scenario_match() -> ScenarioMatchDetail {
        ScenarioMatchDetail {
            scenario_id: Uuid::from_u128(0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10),
            scenario_revision: 3,
            scenario_name: "s".to_string(),
            method: ScenarioMethod::ValueSum,
            field: Some("orig_bytes".to_string()),
            group_by: ScenarioGroupBy::Pair,
            timespan_secs: 60,
            threshold: 100,
            observed: 200,
            observed_capped: true,
            record_count: 5,
            truncated_related_ips: 6,
            repeated: false,
        }
    }

    /// Returns `detail` as the detail of each of the two scenario models.
    pub(super) fn scenario_details(detail: &ScenarioMatchDetail) -> [Detail; 2] {
        [
            Detail::ScenarioMatch(detail.clone()),
            Detail::PolicyScenarioMatch(detail.clone()),
        ]
    }

    /// Returns a scenario detail for each method and grouping.
    pub(super) fn scenario_match_variants() -> Vec<ScenarioMatchDetail> {
        [
            (ScenarioMethod::EventCount, None),
            (ScenarioMethod::ValueCount, Some("resp_addr")),
            (ScenarioMethod::ValueSum, Some("orig_bytes")),
        ]
        .into_iter()
        .flat_map(|(method, field)| {
            [
                ScenarioGroupBy::Source,
                ScenarioGroupBy::Destination,
                ScenarioGroupBy::Pair,
            ]
            .map(|group_by| ScenarioMatchDetail {
                method,
                field: field.map(str::to_string),
                group_by,
                ..scenario_match()
            })
        })
        .collect()
    }

    /// Returns the violation of rule 17 that `event` commits.
    fn scenario_violation(event: &DetectionEvent) -> ScenarioMatchViolation {
        let DetectionEventError::InvalidScenarioMatch(violation) = assert_rule(event, 17) else {
            unreachable!("only a scenario violation is rule 17");
        };
        violation
    }

    #[test]
    fn scenario_details_and_events_round_trip_through_json() {
        for detail in scenario_match_variants() {
            for detail in scenario_details(&detail) {
                assert_eq!(detail.time_series_id(), None);
                let event = event_with(detail);
                assert_eq!(event.validate(), Ok(()));
                let json = serde_json::to_string(&event).expect("serializes");
                assert_eq!(
                    serde_json::from_str::<DetectionEvent>(&json).expect("deserializes"),
                    event
                );
            }
        }
        assert_eq!(
            serde_json::to_string(&Detail::ScenarioMatch(scenario_match())).expect("serializes"),
            concat!(
                r#"{"ScenarioMatch":{"scenario_id":"01020304-0506-0708-090a-0b0c0d0e0f10","#,
                r#""scenario_revision":3,"scenario_name":"s","method":"ValueSum","#,
                r#""field":"orig_bytes","group_by":"Pair","timespan_secs":60,"threshold":100,"#,
                r#""observed":200,"observed_capped":true,"record_count":5,"#,
                r#""truncated_related_ips":6,"repeated":false}}"#
            )
        );
    }

    #[test]
    fn validate_accepts_scenario_detections() {
        for detail in scenario_details(&scenario_match()) {
            assert_eq!(event_with(detail).validate(), Ok(()));
        }
        // `observed` equal to the threshold.
        for detail in scenario_details(&ScenarioMatchDetail {
            observed: 100,
            ..scenario_match()
        }) {
            assert_eq!(event_with(detail).validate(), Ok(()));
        }
        // A threat scenario's category is not checked, neither present nor
        // absent.
        let mut event = event_with(Detail::ScenarioMatch(scenario_match()));
        for category in [None, Some(EventCategory::Exfiltration)] {
            event.category = category;
            assert_eq!(event.validate(), Ok(()));
        }
    }

    #[test]
    fn validate_rejects_scenario_detections_breaking_rule_17() {
        for detail in scenario_details(&scenario_match()) {
            let mut raw = event_with(detail.clone());
            raw.sensor = Some("sensor-1".to_string());
            raw.target = Target::RawEvent {
                time: raw.time,
                body: conn(),
            };
            assert_eq!(
                scenario_violation(&raw),
                ScenarioMatchViolation::NotSubjectTarget
            );
            assert_eq!(
                raw.validate().expect_err("breaks rule 17").to_string(),
                "detection event rule 17: a scenario detection requires a subject target, not a \
                 raw event"
            );

            for primary in [
                cluster(),
                PrimarySubject::Sensor,
                network("office"),
                endpoint(),
            ] {
                let mut event = event_with(detail.clone());
                event.sensor = Some(ENDPOINT_ID.to_string());
                set_primary(&mut event, primary);
                assert_eq!(
                    scenario_violation(&event),
                    ScenarioMatchViolation::NotHostSubject
                );
                assert_eq!(
                    event.validate().expect_err("breaks rule 17").to_string(),
                    "detection event rule 17: a scenario detection requires a host primary subject"
                );
            }
        }

        let mut policy = event_with(Detail::PolicyScenarioMatch(scenario_match()));
        policy.category = Some(EventCategory::Exfiltration);
        assert_eq!(
            scenario_violation(&policy),
            ScenarioMatchViolation::PolicyScenarioWithCategory {
                category: EventCategory::Exfiltration
            }
        );
        assert_eq!(
            policy.validate().expect_err("breaks rule 17").to_string(),
            "detection event rule 17: a policy scenario detection has no category, but this one \
             has Exfiltration"
        );

        for detail in scenario_details(&ScenarioMatchDetail {
            observed: 99,
            ..scenario_match()
        }) {
            let event = event_with(detail);
            assert_eq!(
                scenario_violation(&event),
                ScenarioMatchViolation::ObservedBelowThreshold {
                    observed: 99,
                    threshold: 100
                }
            );
            assert_eq!(
                event.validate().expect_err("breaks rule 17").to_string(),
                "detection event rule 17: observed 99 is below the threshold 100"
            );
        }
    }

    #[test]
    fn validate_bounds_the_related_ips_of_scenario_detections() {
        for detail in scenario_details(&scenario_match()) {
            for (count, expected) in [(MAX_RELATED_IPS, None), (MAX_RELATED_IPS + 1, Some(5))] {
                let mut event = event_with(detail.clone());
                event.target = with_related_ips(count).target;
                assert_eq!(
                    event.validate().err().map(|error| error.rule()),
                    expected,
                    "{count}"
                );
            }
        }
    }

    #[test]
    fn validate_checks_rule_17_after_the_other_rules() {
        // Each event also breaks rule 17, so the lower-numbered rule is the one
        // reported.
        for detail in scenario_details(&ScenarioMatchDetail {
            observed: 0,
            ..scenario_match()
        }) {
            let broken = event_with(detail);
            assert_rule(&broken, 17);

            let mut mismatch = broken.clone();
            mismatch.detection_model = DetectionModel::PortScan;
            assert_rule(&mismatch, 1);

            let mut raw = broken.clone();
            raw.target = Target::RawEvent {
                time: raw.time,
                body: conn(),
            };
            raw.sensor = None;
            assert_rule(&raw, 2);
            raw.sensor = Some("sensor-1".to_string());
            raw.time = at(NANOS + 1);
            assert_rule(&raw, 7);

            let mut sensor = broken.clone();
            sensor.sensor = None;
            set_primary(&mut sensor, PrimarySubject::Sensor);
            assert_rule(&sensor, 3);

            let mut inverted = broken.clone();
            window_of(&mut inverted).start = at(NANOS + 1);
            assert_rule(&inverted, 4);

            let mut score = broken.clone();
            score.score = f64::NAN;
            assert_rule(&score, 6);

            let mut endpoint_subject = broken;
            endpoint_subject.sensor = None;
            set_primary(&mut endpoint_subject, endpoint());
            assert_rule(&endpoint_subject, 11);
        }
    }

    #[test]
    fn new_endpoint_models_validate_and_round_trip() {
        for (detail, model, number) in endpoint_details()
            .into_iter()
            .zip([
                DetectionModel::EndpointVerdict,
                DetectionModel::CustomerFirstSeenBinary,
            ])
            .zip([39_u32, 40])
            .map(|((d, m), n)| (d, m, n))
        {
            assert_eq!(u32::from(model), number);
            assert_eq!(detail.detection_model(), model);
            assert_eq!(detail.time_series_id(), None);
            let mut event = raw_event_target();
            event.detection_model = model;
            event.detail = detail;
            let body = if model == DetectionModel::EndpointVerdict {
                RawEventBody::EndpointVerdict(raw_event::tests::verdict())
            } else {
                raw_event::tests::bodies()
                    .into_iter()
                    .find(|body| matches!(body, RawEventBody::DriverLoad(_)))
                    .unwrap()
            };
            event.sensor = Some(
                raw_event_body_endpoint(&body)
                    .unwrap()
                    .endpoint_id
                    .to_string(),
            );
            event.raw_event_kind = raw_event_body_kind(&body);
            event.target = Target::RawEvent {
                time: event.time,
                body,
            };
            assert_eq!(event.validate(), Ok(()));
            let json = serde_json::to_vec(&event).unwrap();
            assert_eq!(
                serde_json::from_slice::<DetectionEvent>(&json).unwrap(),
                event
            );
            #[cfg(any(feature = "client", feature = "server"))]
            {
                let bytes =
                    bincode::serde::encode_to_vec(&event, bincode::config::standard()).unwrap();
                let (decoded, used): (DetectionEvent, usize) =
                    bincode::serde::decode_from_slice(&bytes, bincode::config::standard()).unwrap();
                assert_eq!(used, bytes.len());
                assert_eq!(decoded, event);
                assert_eq!(
                    bincode::serde::encode_to_vec(model, bincode::config::standard()).unwrap(),
                    vec![u8::try_from(number).unwrap()]
                );
                let detail_bytes =
                    bincode::serde::encode_to_vec(&event.detail, bincode::config::standard())
                        .unwrap();
                assert_eq!(
                    detail_bytes.first(),
                    Some(&u8::try_from(number - 1).unwrap())
                );
            }
            event.sensor = Some(Uuid::nil().to_string());
            assert_eq!(event.validate().unwrap_err().rule(), 12);
            for other in [
                DetectionModel::NonBrowser,
                DetectionModel::EndpointVerdict,
                DetectionModel::CustomerFirstSeenBinary,
            ] {
                if other == model {
                    continue;
                }
                event.detection_model = other;
                assert_eq!(event.validate().unwrap_err().rule(), 1);
            }
        }
    }

    #[test]
    fn sha256_indicator_round_trips() {
        let mut detail = indicator_match();
        detail.indicator_kind = IndicatorKind::Sha256;
        detail.indicator = "a".repeat(64);
        detail.matched_field = "process_create.hashes".into();
        detail.matched_side = None;
        let key = super::super::TruncationKey::Indicator {
            list_id: "feed".into(),
            indicator_kind: IndicatorKind::Sha256,
            indicator: detail.indicator.clone(),
        };
        let json = serde_json::to_vec(&detail).unwrap();
        assert_eq!(
            serde_json::from_slice::<IndicatorMatchDetail>(&json).unwrap(),
            detail
        );
        let json = serde_json::to_vec(&key).unwrap();
        assert_eq!(
            serde_json::from_slice::<super::super::TruncationKey>(&json).unwrap(),
            key
        );
        #[cfg(any(feature = "client", feature = "server"))]
        {
            let value = (detail, key);
            let bytes = bincode::serde::encode_to_vec(&value, bincode::config::standard()).unwrap();
            let (decoded, used): ((IndicatorMatchDetail, super::super::TruncationKey), usize) =
                bincode::serde::decode_from_slice(&bytes, bincode::config::standard()).unwrap();
            assert_eq!(decoded, value);
            assert_eq!(used, bytes.len());
        }
    }

    #[test]
    fn detail_names_its_model() {
        let details = details();
        #[cfg(any(feature = "client", feature = "server"))]
        let details: Vec<_> = details
            .into_iter()
            .chain(
                crate::test::detection_events()
                    .into_iter()
                    .filter(|e| u32::from(e.detection_model) >= 58)
                    .map(|e| e.detail),
            )
            .collect();
        #[cfg(any(feature = "client", feature = "server"))]
        assert_eq!(details.len(), TABLE.len());
        #[cfg(not(any(feature = "client", feature = "server")))]
        assert_eq!(details.len(), TABLE.len() - 10);
        for (detail, (model, _)) in details.iter().zip(TABLE) {
            assert_eq!(detail.detection_model(), model);
        }
    }

    #[test]
    fn max_related_ips_is_64() {
        assert_eq!(MAX_RELATED_IPS, 64);
    }

    #[test]
    fn validate_accepts_every_target_and_subject_shape() {
        raw_event_target().validate().expect("raw event target");
        subject(host()).validate().expect("host subject");
        subject(PrimarySubject::Cluster {
            clustering_model: 4,
            cluster_id: 17,
        })
        .validate()
        .expect("cluster subject");
        let mut sensor = subject(PrimarySubject::Sensor);
        sensor.sensor = Some("sensor-1".to_string());
        sensor.validate().expect("sensor subject");
        subject(PrimarySubject::Network {
            customer: 2,
            name: "office".to_string(),
            role: ThreatRole::Target,
        })
        .validate()
        .expect("network subject");
        endpoint_event().validate().expect("endpoint subject");
    }

    #[test]
    fn validate_accepts_every_detail_with_its_model() {
        for (detail, (model, _)) in details().into_iter().zip(TABLE) {
            let event = event_with(detail);
            assert_eq!(event.detection_model, model);
            event.validate().expect("matching detail");
        }
    }

    fn assert_rule(event: &DetectionEvent, rule: u8) -> DetectionEventError {
        let error = event.validate().expect_err("the event breaks a rule");
        assert_eq!(error.rule(), rule, "{error}");
        assert!(
            error
                .to_string()
                .starts_with(&format!("detection event rule {rule}: ")),
            "{error}"
        );
        error
    }

    #[test]
    fn validate_rejects_detail_of_another_model() {
        let mut event = subject(host());
        event.detail = Detail::LockyRansomware;
        let error = assert_rule(&event, 1);
        assert_eq!(
            error,
            DetectionEventError::DetailMismatch {
                detection_model: DetectionModel::PortScan,
                detail: DetectionModel::LockyRansomware,
            }
        );
        assert_eq!(
            error.to_string(),
            "detection event rule 1: detail is for LockyRansomware, but detection_model is \
             PortScan"
        );
    }

    #[test]
    fn validate_accepts_new_models_with_their_detail() {
        for detail in [
            Detail::LabelDbMatch(label_db_match()),
            Detail::LabelDbMatch(LabelDbMatchDetail {
                rule_confidence: None,
                ..label_db_match()
            }),
            Detail::FarOutlier(far_outlier()),
            Detail::FarOutlier(far_outlier_without_prefix()),
        ] {
            let mut event = raw_event_target();
            event.detection_model = detail.detection_model();
            event.category = None;
            event.detail = detail;
            assert_eq!(event.validate(), Ok(()), "{event:?}");
        }
    }

    #[test]
    fn validate_rejects_new_model_with_another_models_detail() {
        for (detection_model, detail, detail_model) in [
            (
                DetectionModel::LabelDbMatch,
                Detail::FarOutlier(far_outlier()),
                DetectionModel::FarOutlier,
            ),
            (
                DetectionModel::FarOutlier,
                Detail::LabelDbMatch(label_db_match()),
                DetectionModel::LabelDbMatch,
            ),
            (
                DetectionModel::LabelDbMatch,
                Detail::NonBrowser,
                DetectionModel::NonBrowser,
            ),
            (
                DetectionModel::FarOutlier,
                Detail::NonBrowser,
                DetectionModel::NonBrowser,
            ),
        ] {
            let mut event = raw_event_target();
            event.detection_model = detection_model;
            event.detail = detail;
            let error = assert_rule(&event, 1);
            assert_eq!(
                error,
                DetectionEventError::DetailMismatch {
                    detection_model,
                    detail: detail_model,
                }
            );
        }
    }

    #[test]
    fn validate_rejects_existing_model_with_a_new_detail() {
        for (detail, detail_model) in [
            (
                Detail::LabelDbMatch(label_db_match()),
                DetectionModel::LabelDbMatch,
            ),
            (
                Detail::FarOutlier(far_outlier()),
                DetectionModel::FarOutlier,
            ),
            (
                Detail::WindowOutlier(window_outlier()),
                DetectionModel::WindowOutlier,
            ),
        ] {
            let mut event = raw_event_target();
            event.detail = detail;
            let error = assert_rule(&event, 1);
            assert_eq!(
                error,
                DetectionEventError::DetailMismatch {
                    detection_model: DetectionModel::NonBrowser,
                    detail: detail_model,
                }
            );
        }
        let mut event = raw_event_target();
        event.detail = Detail::FarOutlier(far_outlier());
        assert_eq!(
            assert_rule(&event, 1).to_string(),
            "detection event rule 1: detail is for FarOutlier, but detection_model is NonBrowser"
        );
    }

    #[test]
    fn validate_rejects_raw_event_without_sensor() {
        let mut event = raw_event_target();
        event.sensor = None;
        let error = assert_rule(&event, 2);
        assert_eq!(error, DetectionEventError::RawEventWithoutSensor);
        assert_eq!(
            error.to_string(),
            "detection event rule 2: a raw event target requires a sensor"
        );
    }

    #[test]
    fn validate_rejects_raw_event_body_of_another_kind() {
        let mut event = raw_event_target();
        event.raw_event_kind = RawEventKind::Http;
        let error = assert_rule(&event, 2);
        assert_eq!(
            error,
            DetectionEventError::RawEventBodyMismatch {
                raw_event_kind: RawEventKind::Http,
                body: RawEventKind::Conn,
            }
        );
        assert_eq!(
            error.to_string(),
            "detection event rule 2: raw event body is Conn, but raw_event_kind is Http"
        );
        assert_ne!(error, DetectionEventError::RawEventWithoutSensor);
    }

    #[test]
    fn validate_matches_every_raw_event_body_to_its_kind() {
        let mut covered = Vec::new();
        for body in raw_event::tests::bodies() {
            // The body's serde variant name is an oracle independent of
            // `raw_event_body_kind`: it must name the same kind.
            // Read from the text: some bodies hold integers that
            // `serde_json::Value` cannot represent.
            let json = serde_json::to_string(&body).expect("serializes");
            let name = json
                .strip_prefix("{\"")
                .and_then(|rest| rest.split_once("\":"))
                .map(|(name, _)| name.to_string())
                .expect("a body serializes as an externally tagged variant");
            let kind = raw_event_body_kind(&body);
            assert_eq!(format!("{kind:?}"), name);
            covered.push(u32::from(kind));

            let mut event = raw_event_target();
            event.raw_event_kind = kind;
            if let Some(header) = raw_event_body_endpoint(&body) {
                event.sensor = Some(header.endpoint_id.to_string());
            }
            event.target = Target::RawEvent {
                time: event.time,
                body: body.clone(),
            };
            assert_eq!(event.validate(), Ok(()), "{name}");

            let other = if kind == RawEventKind::Conn {
                RawEventKind::Dns
            } else {
                RawEventKind::Conn
            };
            event.raw_event_kind = other;
            assert_eq!(
                event.validate(),
                Err(DetectionEventError::RawEventBodyMismatch {
                    raw_event_kind: other,
                    body: kind,
                }),
                "{name}"
            );
        }
        let total = covered.len();
        covered.sort_unstable();
        covered.dedup();
        assert_eq!(covered.len(), total, "one body per kind");
        // Every kind that has a body.
        assert!(!covered.contains(&u32::from(RawEventKind::HostState)));
        assert_eq!(covered.len(), 56, "every raw event kind with a body");
    }

    #[test]
    fn validate_requires_the_endpoint_id_as_sensor() {
        let event = endpoint_event();
        assert_eq!(event.validate(), Ok(()));
        let endpoint_id: Uuid = ENDPOINT_ID.parse().expect("the test UUID parses");
        assert_eq!(endpoint_id.to_string(), ENDPOINT_ID);

        let mut sensors: Vec<Option<String>> = not_endpoint_ids(ENDPOINT_ID)
            .into_iter()
            .map(Some)
            .collect();
        sensors.push(None);
        for sensor in sensors {
            let mut event = endpoint_event();
            event.sensor.clone_from(&sensor);
            let error = assert_rule(&event, 11);
            assert_eq!(
                error,
                DetectionEventError::EndpointSensorMismatch {
                    endpoint_id,
                    sensor: sensor.clone(),
                }
            );
        }

        let mut event = endpoint_event();
        event.sensor = None;
        assert_eq!(
            assert_rule(&event, 11).to_string(),
            "detection event rule 11: the endpoint primary subject \
             6f1d7a52-93c4-4b8e-a0f5-2c7e9b41d308 is not the sensor None"
        );
        event.sensor = Some(ENDPOINT_ID.to_uppercase());
        assert_eq!(
            assert_rule(&event, 11).to_string(),
            "detection event rule 11: the endpoint primary subject \
             6f1d7a52-93c4-4b8e-a0f5-2c7e9b41d308 is not the sensor \
             Some(\"6F1D7A52-93C4-4B8E-A0F5-2C7E9B41D308\")"
        );
    }

    #[test]
    fn validate_requires_the_header_endpoint_id_as_raw_event_sensor() {
        let mut checked = 0;
        for body in raw_event::tests::bodies_with_and_without_endpoint() {
            let event = raw_event_with(body.clone());
            assert_eq!(event.validate(), Ok(()), "{body:?}");
            let Some(header) = raw_event_body_endpoint(&body) else {
                continue;
            };
            checked += 1;
            let endpoint_id = header.endpoint_id.to_string();
            assert_eq!(event.sensor.as_deref(), Some(endpoint_id.as_str()));
            for sensor in not_endpoint_ids(&endpoint_id) {
                let mut event = event.clone();
                event.sensor = Some(sensor.clone());
                let error = assert_rule(&event, 12);
                assert_eq!(
                    error,
                    DetectionEventError::RawEventEndpointSensorMismatch {
                        endpoint_id: header.endpoint_id,
                        sensor: sensor.clone(),
                    }
                );
                assert_eq!(
                    error.to_string(),
                    format!(
                        "detection event rule 12: the raw event's endpoint header \
                         {endpoint_id} is not the sensor {sensor}"
                    )
                );
            }
            // A missing sensor is rule 2's to report, before rule 12.
            let mut event = event.clone();
            event.sensor = None;
            assert_eq!(
                assert_rule(&event, 2),
                DetectionEventError::RawEventWithoutSensor
            );
        }
        // 22 Sysmon bodies with headers, 3 logs, and AMSI/ETW with
        // optional fields present and absent, plus the endpoint verdict body
        // and three forms of each macOS body.
        assert_eq!(checked, 22 + 3 + 2 * 2 + 1 + 5 * 3);
    }

    #[test]
    fn validate_checks_the_kind_and_sensor_of_every_macos_body() {
        let mut checked = 0;
        for (body, kind) in raw_event::tests::macos_bodies().into_iter().zip([
            RawEventKind::MacosProcessExec,
            RawEventKind::MacosProcessExit,
            RawEventKind::MacosFile,
            RawEventKind::MacosNetwork,
            RawEventKind::MacosEvent,
        ]) {
            let header = raw_event_body_endpoint(&body).expect("a macOS body has a header");
            let endpoint_id = header.endpoint_id.to_string();
            let mut event = raw_event_target();
            event.raw_event_kind = kind;
            event.sensor = Some(endpoint_id.clone());
            event.target = Target::RawEvent {
                time: event.time,
                body,
            };
            assert_eq!(event.validate(), Ok(()), "{kind:?}");

            for sensor in [Uuid::nil().to_string(), endpoint_id.to_uppercase()] {
                assert_ne!(sensor, endpoint_id);
                let mut event = event.clone();
                event.sensor = Some(sensor);
                assert_rule(&event, 12);
            }
            for number in (87..=91).chain([0, 31]) {
                let other = RawEventKind::try_from(number).expect("a known kind");
                if other != kind {
                    let mut event = event.clone();
                    event.raw_event_kind = other;
                    assert_rule(&event, 2);
                }
            }
            checked += 1;
        }
        assert_eq!(checked, 5);
    }

    #[test]
    fn debug_of_an_event_hides_the_secrets_of_macos_bodies() {
        let mut checked = 0;
        for body in raw_event::tests::macos_bodies() {
            let (redacted, kept): (_, &[&str]) = match &body {
                RawEventBody::MacosProcessExec(_) => (3, &["/usr/bin/curl", "/bin/zsh"]),
                RawEventBody::MacosEvent(_) => (3, &[r#"name: "message""#, r#"name: "path""#]),
                _ => (0, &[]),
            };
            let event = raw_event_with(body);
            for rendered in [format!("{event:?}"), format!("{event:#?}")] {
                assert_eq!(rendered.matches("<redacted>").count(), redacted);
                assert!(!rendered.contains("secret"), "{rendered}");
                for kept in kept {
                    assert!(rendered.contains(kept), "{rendered}");
                }
            }
            checked += 1;
        }
        assert_eq!(checked, 5);
    }

    #[test]
    fn validate_skips_rule_12_for_sysmon_bodies_without_header() {
        let mut checked = 0;
        for body in raw_event::tests::bodies_with_and_without_endpoint() {
            // Sysmon error is 285; the other Sysmon kinds are 31 to 56.
            let number = u32::from(raw_event_body_kind(&body));
            let sysmon = (31..=56).contains(&number) || number == 285;
            if !sysmon || raw_event_body_endpoint(&body).is_some() {
                continue;
            }
            checked += 1;
            let mut event = raw_event_with(body);
            // Neither the sensor's form nor the body's `agent_id` is
            // compared.
            for sensor in [
                "sensor-1".to_string(),
                "not a UUID".to_string(),
                ENDPOINT_ID.to_string(),
                ENDPOINT_ID.to_uppercase(),
                String::new(),
            ] {
                event.sensor = Some(sensor);
                assert_eq!(event.validate(), Ok(()));
            }
            event.sensor = None;
            assert_eq!(
                assert_rule(&event, 2),
                DetectionEventError::RawEventWithoutSensor
            );
        }
        // Every Sysmon kind, without its header.
        assert_eq!(checked, 22);
    }

    #[test]
    fn validate_checks_rules_11_and_12_last() {
        // Each event also breaks rule 11, so the lower-numbered rule is the
        // one reported.
        let broken = || {
            let mut event = endpoint_event();
            event.sensor = Some("sensor-1".to_string());
            event
        };
        assert_rule(&broken(), 11);

        let mut mismatch = broken();
        mismatch.detection_model = DetectionModel::FarOutlier;
        assert_rule(&mismatch, 1);

        let mut inverted = broken();
        window_of(&mut inverted).start = at(NANOS + 1);
        assert_rule(&inverted, 4);

        let mut related = broken();
        let Target::Subject {
            related_ips: too_many,
            ..
        } = with_related_ips(MAX_RELATED_IPS + 1).target
        else {
            unreachable!("with_related_ips() builds a subject target");
        };
        let Target::Subject { related_ips, .. } = &mut related.target else {
            unreachable!("the event has a subject target");
        };
        *related_ips = too_many;
        assert_rule(&related, 5);

        let mut score = broken();
        score.score = f64::INFINITY;
        assert_rule(&score, 6);

        // Rule 10 before rule 11: a WindowOutlier detail with an endpoint
        // subject breaks both.
        let mut window = broken();
        window.detection_model = DetectionModel::WindowOutlier;
        window.detail = Detail::WindowOutlier(window_outlier());
        assert_eq!(
            assert_rule(&window, 10),
            DetectionEventError::InvalidWindowOutlier(WindowOutlierViolation::NotHostSubject)
        );

        // Each raw event also breaks rule 12.
        let header_body = raw_event::tests::bodies()
            .into_iter()
            .find(|body| matches!(body, RawEventBody::Journald(_)))
            .expect("bodies() has a Journald body");
        let broken = || {
            let mut event = raw_event_with(header_body.clone());
            event.sensor = Some("sensor-1".to_string());
            event
        };
        assert_rule(&broken(), 12);

        let mut mismatch = broken();
        mismatch.detection_model = DetectionModel::FarOutlier;
        assert_rule(&mismatch, 1);

        let mut kind = broken();
        kind.raw_event_kind = RawEventKind::Auditd;
        assert_rule(&kind, 2);

        let mut score = broken();
        score.score = f64::NAN;
        assert_rule(&score, 6);

        let mut time = broken();
        time.time = at(NANOS + 1);
        assert_rule(&time, 7);

        let mut window = broken();
        window.detection_model = DetectionModel::WindowOutlier;
        window.detail = Detail::WindowOutlier(window_outlier());
        assert_eq!(
            assert_rule(&window, 10),
            DetectionEventError::InvalidWindowOutlier(WindowOutlierViolation::NotSubjectTarget)
        );
    }

    #[test]
    fn rule_numbers_of_the_endpoint_errors() {
        let endpoint_id: Uuid = ENDPOINT_ID.parse().expect("the test UUID parses");
        let rule_11 = DetectionEventError::EndpointSensorMismatch {
            endpoint_id,
            sensor: Some("s".to_string()),
        };
        assert_eq!(rule_11.rule(), 11);
        assert_eq!(
            rule_11.to_string(),
            "detection event rule 11: the endpoint primary subject \
             6f1d7a52-93c4-4b8e-a0f5-2c7e9b41d308 is not the sensor Some(\"s\")"
        );
        let rule_12 = DetectionEventError::RawEventEndpointSensorMismatch {
            endpoint_id,
            sensor: "s".to_string(),
        };
        assert_eq!(rule_12.rule(), 12);
        assert_eq!(
            rule_12.to_string(),
            "detection event rule 12: the raw event's endpoint header \
             6f1d7a52-93c4-4b8e-a0f5-2c7e9b41d308 is not the sensor s"
        );
    }

    #[test]
    fn endpoint_subject_round_trips_through_json() {
        let event = endpoint_event();
        let json = serde_json::to_string(&event).expect("serializes");
        assert!(
            json.contains(
                r#""primary":{"Endpoint":{"endpoint_id":"6f1d7a52-93c4-4b8e-a0f5-2c7e9b41d308","ips":["192.0.2.30","2001:db8::30"],"default_route_ip":"192.0.2.30","net_state_source":"Observed","role":"Actor"}}"#
            ),
            "{json}"
        );
        let decoded: DetectionEvent = serde_json::from_str(&json).expect("deserializes");
        assert_eq!(decoded, event);
    }

    #[test]
    fn validate_rejects_sensor_subject_without_sensor() {
        let error = assert_rule(&subject(PrimarySubject::Sensor), 3);
        assert_eq!(error, DetectionEventError::SensorSubjectWithoutSensor);
    }

    #[test]
    fn validate_checks_window_order_inclusively() {
        let mut event = subject(host());
        let window = window_of(&mut event);
        window.start = at(NANOS);
        window.end = at(NANOS);
        event.validate().expect("start == end is a valid window");

        window_of(&mut event).start = at(NANOS + 1);
        let error = assert_rule(&event, 4);
        assert_eq!(
            error,
            DetectionEventError::InvertedWindow {
                start: at(NANOS + 1),
                end: at(NANOS),
            }
        );
        assert_eq!(
            error.to_string(),
            "detection event rule 4: window starts at 2026-03-15T15:00:04.120000001Z, after its \
             end at 2026-03-15T15:00:04.12Z"
        );
    }

    #[test]
    fn validate_bounds_related_ips_at_the_maximum() {
        with_related_ips(MAX_RELATED_IPS)
            .validate()
            .expect("64 related IPs");
        let error = assert_rule(&with_related_ips(MAX_RELATED_IPS + 1), 5);
        assert_eq!(error, DetectionEventError::TooManyRelatedIps { count: 65 });
        assert_eq!(
            error.to_string(),
            "detection event rule 5: 65 related IPs exceed the maximum of 64"
        );
    }

    #[test]
    fn validate_rejects_non_finite_score() {
        for score in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let mut event = raw_event_target();
            event.score = score;
            let error = assert_rule(&event, 6);
            assert!(matches!(
                error,
                DetectionEventError::NonFiniteScore { score: s } if s.to_bits() == score.to_bits()
            ));
        }
        let mut event = raw_event_target();
        event.score = -1.0e300;
        event.validate().expect("any finite score");
    }

    #[test]
    fn validate_rejects_raw_event_time_mismatch() {
        let mut event = raw_event_target();
        event.time = at(NANOS + 1);
        let error = assert_rule(&event, 7);
        assert_eq!(
            error,
            DetectionEventError::RawEventTimeMismatch {
                time: at(NANOS + 1),
                raw_event_time: at(NANOS),
            }
        );
    }

    #[test]
    fn validate_accepts_window_outlier_events() {
        let v6 = PrimarySubject::Host {
            ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10)),
            role: ThreatRole::Target,
        };
        let mut events = Vec::new();
        for detail in window_outlier_variants() {
            events.push(window_outlier_event(detail));
        }
        let mut ipv6 = window_outlier_event(window_outlier());
        window_outlier_detail(&mut ipv6).time_series_id = "12/2001:db8::10".to_string();
        let Target::Subject { primary, .. } = &mut ipv6.target else {
            unreachable!("the event has a subject target");
        };
        *primary = v6.clone();
        events.push(ipv6.clone());
        // Written differently, but the same address as the host's.
        for written in [
            "12/2001:0db8:0000:0000:0000:0000:0000:0010",
            "12/2001:DB8::0:10",
        ] {
            let mut event = ipv6.clone();
            window_outlier_detail(&mut event).time_series_id = written.to_string();
            events.push(event);
        }
        // The part before `/` is not checked, and only the first `/` splits.
        let mut any_policy = window_outlier_event(window_outlier());
        window_outlier_detail(&mut any_policy).time_series_id = "/192.0.2.9".to_string();
        events.push(any_policy);
        let mut empty = window_outlier_event(window_outlier_without_slots());
        *window_of(&mut empty) = TimeWindow {
            start: at(NANOS),
            end: at(NANOS + 3_600_000_000_000 - 1),
        };
        events.push(empty);
        for event in events {
            assert_eq!(event.validate(), Ok(()), "{event:?}");
        }
    }

    #[test]
    fn validate_rejects_window_outlier_breaking_rule_10() {
        let raw = {
            let mut event = window_outlier_event(window_outlier());
            event.sensor = Some("sensor-1".to_string());
            event.raw_event_kind = RawEventKind::Conn;
            event.target = Target::RawEvent {
                time: event.time,
                body: conn(),
            };
            event
        };
        let with_primary = |primary: PrimarySubject| {
            let mut event = window_outlier_event(window_outlier());
            event.sensor = Some("sensor-1".to_string());
            let Target::Subject { primary: p, .. } = &mut event.target else {
                unreachable!("the event has a subject target");
            };
            *p = primary;
            event
        };
        let with_id = |id: &str| {
            let mut event = window_outlier_event(window_outlier());
            window_outlier_detail(&mut event).time_series_id = id.to_string();
            event
        };
        let mut four_slots = window_outlier_event(window_outlier());
        window_outlier_detail(&mut four_slots)
            .top_slots
            .push(slot(180_000_000_000, 1.0, 1.0));

        let cases = [
            (raw, WindowOutlierViolation::NotSubjectTarget),
            (
                with_primary(PrimarySubject::Sensor),
                WindowOutlierViolation::NotHostSubject,
            ),
            (
                with_primary(PrimarySubject::Cluster {
                    clustering_model: 4,
                    cluster_id: 17,
                }),
                WindowOutlierViolation::NotHostSubject,
            ),
            (
                with_primary(PrimarySubject::Network {
                    customer: 2,
                    name: "office".to_string(),
                    role: ThreatRole::Actor,
                }),
                WindowOutlierViolation::NotHostSubject,
            ),
            (
                four_slots,
                WindowOutlierViolation::TooManyTopSlots { count: 4 },
            ),
            (
                with_id("192.0.2.9"),
                WindowOutlierViolation::TimeSeriesIdWithoutSlash,
            ),
            (
                with_id("7/host-a"),
                WindowOutlierViolation::TimeSeriesIdWithoutIp,
            ),
            (with_id("7/"), WindowOutlierViolation::TimeSeriesIdWithoutIp),
            (
                with_id("7/192.0.2.9/24"),
                WindowOutlierViolation::TimeSeriesIdWithoutIp,
            ),
            (
                with_id("7/192.0.2.10"),
                WindowOutlierViolation::TimeSeriesIpMismatch {
                    time_series_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
                    host: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9)),
                },
            ),
            (
                with_id("7/::ffff:192.0.2.9"),
                WindowOutlierViolation::TimeSeriesIpMismatch {
                    time_series_ip: IpAddr::V6(Ipv4Addr::new(192, 0, 2, 9).to_ipv6_mapped()),
                    host: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9)),
                },
            ),
        ];
        for (event, violation) in cases {
            let error = assert_rule(&event, 10);
            assert_eq!(
                error,
                DetectionEventError::InvalidWindowOutlier(violation),
                "{event:?}"
            );
        }
    }

    #[test]
    fn validate_describes_each_rule_10_violation() {
        for (violation, message) in [
            (
                WindowOutlierViolation::NotSubjectTarget,
                "a WindowOutlier detail requires a subject target",
            ),
            (
                WindowOutlierViolation::NotHostSubject,
                "a WindowOutlier detail requires a host primary subject",
            ),
            (
                WindowOutlierViolation::TooManyTopSlots { count: 4 },
                "4 top slots exceed the maximum of 3",
            ),
            (
                WindowOutlierViolation::TimeSeriesIdWithoutSlash,
                "time_series_id contains no '/'",
            ),
            (
                WindowOutlierViolation::TimeSeriesIdWithoutIp,
                "the part of time_series_id after '/' is not an IP address",
            ),
            (
                WindowOutlierViolation::TimeSeriesIpMismatch {
                    time_series_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
                    host: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9)),
                },
                "time_series_id IP 192.0.2.10 differs from the host IP 192.0.2.9",
            ),
        ] {
            let error = DetectionEventError::InvalidWindowOutlier(violation);
            assert_eq!(error.rule(), 10);
            assert_eq!(
                error.to_string(),
                format!("detection event rule 10: {message}")
            );
        }
    }

    #[test]
    fn validate_checks_rule_10_after_rules_1_to_7() {
        // Each event also breaks rule 10 (its IP differs from the host's),
        // so the lower-numbered rule is the one reported.
        let broken = || {
            let mut event = window_outlier_event(window_outlier());
            window_outlier_detail(&mut event).time_series_id = "7/192.0.2.10".to_string();
            event
        };
        assert_rule(&broken(), 10);

        let mut mismatch = broken();
        mismatch.detection_model = DetectionModel::FarOutlier;
        assert_rule(&mismatch, 1);

        let mut raw = broken();
        raw.raw_event_kind = RawEventKind::Conn;
        raw.target = Target::RawEvent {
            time: raw.time,
            body: conn(),
        };
        assert_rule(&raw, 2);
        raw.sensor = Some("sensor-1".to_string());
        raw.time = at(NANOS + 1);
        assert_rule(&raw, 7);

        let mut sensor = broken();
        let Target::Subject { primary, .. } = &mut sensor.target else {
            unreachable!("the event has a subject target");
        };
        *primary = PrimarySubject::Sensor;
        assert_rule(&sensor, 3);

        let mut inverted = broken();
        window_of(&mut inverted).start = at(NANOS + 180_000_000_000);
        assert_rule(&inverted, 4);

        let mut related = broken();
        let Target::Subject {
            related_ips: too_many,
            ..
        } = with_related_ips(MAX_RELATED_IPS + 1).target
        else {
            unreachable!("with_related_ips() builds a subject target");
        };
        let Target::Subject { related_ips, .. } = &mut related.target else {
            unreachable!("the event has a subject target");
        };
        *related_ips = too_many;
        assert_rule(&related, 5);

        let mut score = broken();
        score.score = f64::NAN;
        assert_rule(&score, 6);
    }

    #[test]
    fn time_series_id_names_the_series_of_time_series_details_only() {
        let details = details();
        for detail in &details {
            let expected = match detail {
                Detail::WindowOutlier(_)
                | Detail::WindowClusterNovelty(_)
                | Detail::WindowClusterShift(_)
                | Detail::TimeOfWeekDeviation(_)
                | Detail::TimeSeriesFirstSeen(_) => Some("7/192.0.2.9"),
                _ => None,
            };
            assert_eq!(detail.time_series_id(), expected, "{detail:?}");
        }
        assert_eq!(
            details
                .iter()
                .filter(|detail| detail.time_series_id().is_some())
                .count(),
            5
        );
        for detail in window_outlier_variants() {
            let id = detail.time_series_id.clone();
            assert_eq!(
                Detail::WindowOutlier(detail).time_series_id(),
                Some(id.as_str())
            );
        }
    }

    #[test]
    fn window_outlier_times_encode_as_nanosecond_number_in_json() {
        let expected = serde_json::Value::from(
            i64::try_from(NANOS).expect("the test timestamp fits i64 nanoseconds"),
        );
        let event = window_outlier_event(window_outlier());
        let value = serde_json::to_value(&event).expect("serializes");
        let detail = &value["detail"]["WindowOutlier"];
        assert_eq!(detail["window_start"], expected);
        assert_eq!(detail["top_slots"][0]["slot_start"], expected);
        assert_eq!(
            detail["top_slots"][1]["slot_start"],
            serde_json::Value::from(
                i64::try_from(NANOS + 60_000_000_000).expect("fits i64 nanoseconds")
            )
        );

        let mut wide = window_outlier();
        wide.window_start = at(WIDE_NANOS);
        wide.top_slots = vec![SlotDeviation {
            slot_start: at(-WIDE_NANOS),
            value: 1.0,
            centroid_value: 0.5,
        }];
        let json = serde_json::to_string(&wide).expect("serializes");
        assert!(
            json.contains(r#""window_start":200000000000000000000,"#),
            "{json}"
        );
        assert!(
            json.contains(r#""slot_start":-200000000000000000000,"#),
            "{json}"
        );
        assert_eq!(
            serde_json::from_str::<WindowOutlierDetail>(&json).expect("deserializes"),
            wide
        );
        let decoded: DetectionEvent =
            serde_json::from_str(&serde_json::to_string(&event).expect("serializes"))
                .expect("deserializes");
        assert_eq!(decoded, event);
    }

    #[test]
    fn time_fields_encode_as_nanosecond_number_in_json() {
        let expected = serde_json::Value::from(
            i64::try_from(NANOS).expect("the test timestamp fits i64 nanoseconds"),
        );
        let raw = serde_json::to_value(raw_event_target()).expect("serializes");
        assert_eq!(raw["time"], expected);
        assert_eq!(raw["target"]["RawEvent"]["time"], expected);

        let mut event = subject(host());
        *window_of(&mut event) = TimeWindow {
            start: at(NANOS),
            end: at(NANOS + 5),
        };
        let value = serde_json::to_value(&event).expect("serializes");
        let window = &value["target"]["Subject"]["window"];
        assert_eq!(window["start"], expected);
        assert_eq!(
            window["end"],
            serde_json::Value::from(i64::try_from(NANOS + 5).expect("fits i64"))
        );

        for event in [raw_event_target(), event] {
            let json = serde_json::to_string(&event).expect("serializes");
            let decoded: DetectionEvent = serde_json::from_str(&json).expect("deserializes");
            assert_eq!(decoded, event);
        }
    }

    #[test]
    fn time_fields_encode_beyond_i64_as_exact_json_integer() {
        assert!(i64::try_from(WIDE_NANOS).is_err());
        assert!(i64::try_from(-WIDE_NANOS).is_err());

        let mut raw = raw_event_target();
        raw.time = at(WIDE_NANOS);
        raw.target = Target::RawEvent {
            time: at(-WIDE_NANOS),
            body: conn(),
        };
        let json = serde_json::to_string(&raw).expect("serializes");
        assert!(
            json.starts_with(r#"{"time":200000000000000000000,"#),
            "{json}"
        );
        assert!(
            json.contains(r#""RawEvent":{"time":-200000000000000000000,"body":"#),
            "{json}"
        );
        let decoded: DetectionEvent = serde_json::from_str(&json).expect("deserializes");
        assert_eq!(decoded, raw);

        let mut subject = subject(host());
        *window_of(&mut subject) = TimeWindow {
            start: at(-WIDE_NANOS),
            end: at(WIDE_NANOS),
        };
        let json = serde_json::to_string(&subject).expect("serializes");
        assert!(
            json.contains(
                r#""window":{"start":-200000000000000000000,"end":200000000000000000000}"#
            ),
            "{json}"
        );
        let decoded: DetectionEvent = serde_json::from_str(&json).expect("deserializes");
        assert_eq!(decoded, subject);
    }

    #[test]
    fn new_details_debug_print_their_strings_as_is() {
        assert_eq!(
            format!("{:?}", label_db_match()),
            r#"LabelDbMatchDetail { label_db: "ldb", rule_id: 300, rule_name: "r", matched_to: "sig", cluster_id: 7, rule_confidence: Some(0.5), match_score: 1.0 }"#
        );
        assert_eq!(
            format!("{:?}", far_outlier()),
            r#"Prefix { nearest_cluster_id: Some(5), nearest_signature: Some("ab"), matched_tokens: 2, prefix_len: 4, diverged_token: Some("x"), pattern_count: 1000, truncated_in_pattern: 3, rule_likeness: None }"#
        );
    }

    #[test]
    fn new_details_encode_as_json() {
        for (detail, json) in [
            (
                Detail::LabelDbMatch(label_db_match()),
                r#"{"LabelDbMatch":{"label_db":"ldb","rule_id":300,"rule_name":"r","matched_to":"sig","cluster_id":7,"rule_confidence":0.5,"match_score":1.0}}"#,
            ),
            (
                Detail::LabelDbMatch(LabelDbMatchDetail {
                    rule_confidence: None,
                    ..label_db_match()
                }),
                r#"{"LabelDbMatch":{"label_db":"ldb","rule_id":300,"rule_name":"r","matched_to":"sig","cluster_id":7,"rule_confidence":null,"match_score":1.0}}"#,
            ),
            (
                Detail::FarOutlier(far_outlier()),
                r#"{"FarOutlier":{"Prefix":{"nearest_cluster_id":5,"nearest_signature":"ab","matched_tokens":2,"prefix_len":4,"diverged_token":"x","pattern_count":1000,"truncated_in_pattern":3,"rule_likeness":null}}}"#,
            ),
            (
                Detail::FarOutlier(far_outlier_without_prefix()),
                r#"{"FarOutlier":{"Prefix":{"nearest_cluster_id":null,"nearest_signature":null,"matched_tokens":0,"prefix_len":0,"diverged_token":null,"pattern_count":1,"truncated_in_pattern":0,"rule_likeness":null}}}"#,
            ),
            (
                Detail::WindowOutlier(window_outlier()),
                r#"{"WindowOutlier":{"time_series_id":"7/192.0.2.9","window_start":1773586804120000000,"nearest_cluster_id":5,"distance":2.5,"top_slots":[{"slot_start":1773586804120000000,"value":1.0,"centroid_value":0.5},{"slot_start":1773586864120000000,"value":40.0,"centroid_value":2.0},{"slot_start":1773586924120000000,"value":0.0,"centroid_value":3.25}],"truncated":3,"pcap_truncated":250}}"#,
            ),
            (
                Detail::WindowOutlier(window_outlier_without_slots()),
                r#"{"WindowOutlier":{"time_series_id":"7/192.0.2.9","window_start":1773586804120000000,"nearest_cluster_id":5,"distance":2.5,"top_slots":[],"truncated":0,"pcap_truncated":null}}"#,
            ),
        ] {
            assert_eq!(serde_json::to_string(&detail).expect("serializes"), json);
            let decoded: Detail = serde_json::from_str(json).expect("deserializes");
            assert_eq!(decoded, detail);
        }
    }

    #[test]
    fn every_detail_round_trips_through_json() {
        let window_outliers = window_outlier_variants()
            .into_iter()
            .map(Detail::WindowOutlier);
        for detail in details().into_iter().chain(window_outliers) {
            let json = serde_json::to_string(&detail).expect("serializes");
            let decoded: Detail = serde_json::from_str(&json).expect("deserializes");
            assert_eq!(decoded, detail);
        }
    }

    #[test]
    fn clustering_details_name_their_models() {
        for (detail, model) in [
            (
                Detail::RepeatedOutlier(repeated_outlier()),
                DetectionModel::RepeatedOutlier,
            ),
            (
                Detail::SourceConcentratedOutlier(source_concentrated_outlier()),
                DetectionModel::SourceConcentratedOutlier,
            ),
            (
                Detail::ClusterNovelty(cluster_novelty()),
                DetectionModel::ClusterNovelty,
            ),
            (
                Detail::ClusterInflowSurge(cluster_inflow_surge()),
                DetectionModel::ClusterInflowSurge,
            ),
            (
                Detail::EmergingPattern(emerging_pattern()),
                DetectionModel::EmergingPattern,
            ),
        ] {
            assert_eq!(detail.detection_model(), model);
            assert_eq!(detail.time_series_id(), None);
        }
        for detail in far_outlier_forms() {
            let detail = Detail::FarOutlier(detail);
            assert_eq!(detail.detection_model(), DetectionModel::FarOutlier);
            assert_eq!(detail.time_series_id(), None);
        }
    }

    #[test]
    fn emerging_pattern_json_uses_nanoseconds_and_both_column_kinds() {
        let detail = emerging_pattern();
        let json = serde_json::to_value(&detail).expect("serializes");
        assert_eq!(
            json["known_since"],
            i64::try_from(NANOS - 86_400_000_000_000).expect("fits i64")
        );
        assert_eq!(
            json["columns"],
            serde_json::json!([
                {"name": "method", "value": {"Same": {"value": "GET"}}},
                {"name": "resp_body_len", "value": {"Range": {
                    "low": 500.0, "high": 600.0, "usual_low": 0.0, "usual_high": 2000.0
                }}}
            ])
        );
        assert_eq!(
            serde_json::from_value::<EmergingPatternDetail>(json).expect("deserializes"),
            detail
        );
    }

    #[test]
    fn max_representatives_is_20() {
        assert_eq!(MAX_REPRESENTATIVES, 20);
    }

    #[test]
    fn rule_likeness_limits_apply_to_each_detail_last() {
        use crate::types::rule_likeness::tests::limit_cases;
        let details = [
            Detail::FarOutlier(far_outlier()),
            Detail::RepeatedOutlier(repeated_outlier()),
            Detail::ClusterNovelty(cluster_novelty()),
            Detail::ClusterInflowSurge(cluster_inflow_surge()),
        ];
        for detail in details {
            for (value, expected) in limit_cases() {
                let mut detail = detail.clone();
                match &mut detail {
                    Detail::FarOutlier(FarOutlierDetail::Prefix { rule_likeness, .. }) => {
                        *rule_likeness = Some(value);
                    }
                    Detail::RepeatedOutlier(d) => d.rule_likeness = Some(value),
                    Detail::ClusterNovelty(d) => d.rule_likeness = Some(value),
                    Detail::ClusterInflowSurge(d) => d.rule_likeness = Some(value),
                    _ => unreachable!(),
                }
                let mut event = event_with(detail);
                assert_eq!(
                    event.validate(),
                    expected.map_err(DetectionEventError::InvalidRuleLikeness)
                );
                if expected.is_err() {
                    assert_eq!(event.validate().unwrap_err().rule(), 18);
                    event.detection_model = DetectionModel::WindowOutlier;
                    assert!(matches!(
                        event.validate(),
                        Err(DetectionEventError::DetailMismatch { .. })
                    ));
                }
                if expected.is_ok() {
                    let json = serde_json::to_vec(&event).unwrap();
                    assert_eq!(
                        serde_json::from_slice::<DetectionEvent>(&json).unwrap(),
                        event
                    );
                    #[cfg(any(feature = "client", feature = "server"))]
                    {
                        let bytes =
                            bincode::serde::encode_to_vec(&event, bincode::config::standard())
                                .unwrap();
                        let (decoded, len): (DetectionEvent, usize) =
                            bincode::serde::decode_from_slice(&bytes, bincode::config::standard())
                                .unwrap();
                        assert_eq!(decoded, event);
                        assert_eq!(len, bytes.len());
                    }
                }
            }
        }
    }

    /// An event of each clustering model built per its contract is valid, as
    /// is a `FarOutlier` event with each detail form, and the producer
    /// limits other than rules 14 and 18 add no validation rule.
    #[test]
    fn validate_accepts_clustering_detection_contracts() {
        for detail in clustering_details() {
            let event = event_with(detail);
            assert_eq!(event.validate(), Ok(()), "{event:?}");
        }
        for detail in far_outlier_forms() {
            let event = event_with(Detail::FarOutlier(detail));
            assert!(matches!(event.target, Target::RawEvent { .. }));
            assert_eq!(event.validate(), Ok(()), "{event:?}");
        }

        // A `SourceConcentratedOutlier` about an endpoint, whose `sensor` is
        // the endpoint id; rule 11 still applies to it.
        let mut event = endpoint_event();
        if let Target::Subject { related_ips, .. } = &mut event.target {
            related_ips.clear();
        }
        event.detection_model = DetectionModel::SourceConcentratedOutlier;
        event.detail = Detail::SourceConcentratedOutlier(source_concentrated_outlier());
        assert_eq!(event.sensor.as_deref(), Some(ENDPOINT_ID));
        assert_eq!(event.validate(), Ok(()));
        event.sensor = Some("sensor-0".to_string());
        assert_rule(&event, 11);

        // `RepeatedOutlier` gets no target rule.
        let mut event = subject(host());
        event.detection_model = DetectionModel::RepeatedOutlier;
        event.detail = Detail::RepeatedOutlier(repeated_outlier());
        assert_eq!(event.validate(), Ok(()));

        // The top-N lists, the 64-source cap and `SourceConcentratedOutlier`'s
        // 3 representatives are not checked.
        let many = |count: usize| (0..count).map(|n| format!("s-{n}")).collect::<Vec<_>>();
        for detail in [
            Detail::RepeatedOutlier(RepeatedOutlierDetail {
                top_sources: many(4),
                ..repeated_outlier()
            }),
            Detail::SourceConcentratedOutlier(SourceConcentratedOutlierDetail {
                top_shapes: many(4),
                top_destinations: many(4),
                representatives: representatives(MAX_REPRESENTATIVES),
                ..source_concentrated_outlier()
            }),
            Detail::ClusterNovelty(ClusterNoveltyDetail {
                sources: u32::MAX,
                top_sources: many(4),
                ..cluster_novelty()
            }),
            Detail::ClusterInflowSurge(ClusterInflowSurgeDetail {
                top_sources: many(6).into_iter().map(|source| (source, 1)).collect(),
                ..cluster_inflow_surge()
            }),
            Detail::EmergingPattern(EmergingPatternDetail {
                top_sources: many(6).into_iter().map(|source| (source, 1)).collect(),
                top_destinations: many(6)
                    .into_iter()
                    .map(|destination| (destination, 1))
                    .collect(),
                ..emerging_pattern()
            }),
            Detail::FarOutlier(FarOutlierDetail::Centroid {
                nearest_cluster_id: None,
                distance: 1.0e300,
                eps: 0.5,
                top_columns: many(4).into_iter().map(|column| (column, 0.25)).collect(),
            }),
        ] {
            let event = event_with(detail);
            assert_eq!(event.validate(), Ok(()), "{event:?}");
        }
    }

    #[test]
    fn validate_bounds_representatives_at_the_maximum() {
        for detail in [
            Detail::SourceConcentratedOutlier(source_concentrated_outlier()),
            Detail::ClusterNovelty(cluster_novelty()),
            Detail::ClusterInflowSurge(cluster_inflow_surge()),
            Detail::EmergingPattern(emerging_pattern()),
        ] {
            let mut event = event_with(detail);
            *representatives_of(&mut event.detail) = representatives(MAX_REPRESENTATIVES);
            assert_eq!(event.validate(), Ok(()), "{event:?}");
            *representatives_of(&mut event.detail) = representatives(MAX_REPRESENTATIVES + 1);
            let error = assert_rule(&event, 14);
            assert_eq!(
                error,
                DetectionEventError::TooManyRepresentatives { count: 21 }
            );
            assert_eq!(
                error.to_string(),
                "detection event rule 14: 21 representatives exceed the maximum of 20"
            );
        }
    }

    #[test]
    fn connection_producer_limits_are_not_validation_rules() {
        for mut detail in connection_details() {
            match &mut detail {
                Detail::PeriodicConnections(d) => {
                    d.destination.ports = vec![443; 9];
                    d.active_hours = 25;
                    d.unanswered_share = 2.0;
                }
                Detail::LargeOutboundTransfer(d) | Detail::NewDestinationUpload(d) => {
                    d.destination.ports = vec![443; 9];
                    d.basis = TransferBasis::Hour;
                    d.daily_sent = vec![(0, 1); 8];
                }
                Detail::RemoteExecutionFirstSeen(d)
                | Detail::RemoteAdminFirstSeen(d)
                | Detail::RemoteAdminFanOut(d) => {
                    d.channels = vec![RemoteAdminChannel::RemoteExecution; 2];
                    d.ports = vec![135; 9];
                    d.operations = vec![
                        RemoteOperation {
                            interface: RemoteInterface::ServiceControl,
                            opnum: 12,
                            action: RemoteAction::Create,
                            technique: "T1569.002".into(),
                        };
                        17
                    ];
                }
                _ => unreachable!("only the six connection models are supplied"),
            }
            let mut event = event_with(detail);
            event.category = None;
            event.score = 2.0;
            event.raw_event_kind = RawEventKind::Dns;
            if let Target::Subject {
                primary: PrimarySubject::Host { role, .. },
                related_ips,
                ..
            } = &mut event.target
            {
                *role = ThreatRole::Target;
                related_ips.resize(
                    9,
                    RelatedIp {
                        ip: "203.0.113.1".parse().expect("valid test address"),
                        role: EndpointRole::Source,
                    },
                );
            }
            assert_eq!(event.validate(), Ok(()), "{:?}", event.detection_model);
        }
    }

    #[test]
    fn connection_details_require_host_subjects_under_rule_15() {
        let mut sensor = subject(PrimarySubject::Sensor);
        sensor.sensor = Some("sensor-1".into());
        let network = subject(PrimarySubject::Network {
            customer: 2,
            name: "office".into(),
            role: ThreatRole::Target,
        });
        for detail in connection_details() {
            let valid = event_with(detail.clone());
            assert_eq!(valid.validate(), Ok(()));
            assert_eq!(detail.time_series_id(), None);
            for mut event in [
                raw_event_target(),
                subject(cluster()),
                sensor.clone(),
                network.clone(),
                endpoint_event(),
            ] {
                event.detection_model = detail.detection_model();
                event.detail = detail.clone();
                assert_eq!(
                    assert_rule(&event, 15),
                    DetectionEventError::TargetMismatch {
                        detection_model: detail.detection_model()
                    }
                );
                let mut mismatch = event.clone();
                mismatch.detection_model = DetectionModel::NonBrowser;
                assert_rule(&mismatch, 1);
                event.score = f64::NAN;
                assert_rule(&event, 6);
            }
            let mut endpoint = endpoint_event();
            endpoint.detection_model = detail.detection_model();
            endpoint.detail = detail;
            endpoint.sensor = None;
            assert_rule(&endpoint, 11);
        }
    }

    #[test]
    fn validate_requires_the_target_each_clustering_model_allows() {
        let raw_event = || {
            let mut event = raw_event_target();
            event.category = None;
            event
        };
        let mut sensor = subject(PrimarySubject::Sensor);
        sensor.sensor = Some("sensor-1".to_string());
        let network = subject(PrimarySubject::Network {
            customer: 2,
            name: "office".to_string(),
            role: ThreatRole::Target,
        });
        let mut cases = Vec::new();
        for detail in [
            Detail::ClusterNovelty(cluster_novelty()),
            Detail::ClusterInflowSurge(cluster_inflow_surge()),
            Detail::EmergingPattern(emerging_pattern()),
        ] {
            for event in [
                subject(host()),
                endpoint_event(),
                raw_event(),
                sensor.clone(),
                network.clone(),
            ] {
                cases.push((event, detail.clone()));
            }
        }
        for event in [subject(cluster()), raw_event(), sensor, network] {
            cases.push((
                event,
                Detail::SourceConcentratedOutlier(source_concentrated_outlier()),
            ));
        }
        for (mut event, detail) in cases {
            let detection_model = detail.detection_model();
            event.detection_model = detection_model;
            event.detail = detail;
            let error = assert_rule(&event, 15);
            assert_eq!(
                error,
                DetectionEventError::TargetMismatch { detection_model },
                "{event:?}"
            );
            assert_eq!(
                error.to_string(),
                format!(
                    "detection event rule 15: the target is not one a {detection_model:?} detail \
                     allows"
                )
            );
        }
    }

    #[test]
    fn validate_rejects_clustering_details_under_another_model() {
        for detail in [
            Detail::RepeatedOutlier(repeated_outlier()),
            Detail::SourceConcentratedOutlier(source_concentrated_outlier()),
            Detail::ClusterNovelty(cluster_novelty()),
            Detail::ClusterInflowSurge(cluster_inflow_surge()),
            Detail::EmergingPattern(emerging_pattern()),
        ] {
            let detail_model = detail.detection_model();
            let mut event = event_with(detail);
            event.detection_model = DetectionModel::FarOutlier;
            assert_eq!(
                assert_rule(&event, 1),
                DetectionEventError::DetailMismatch {
                    detection_model: DetectionModel::FarOutlier,
                    detail: detail_model,
                }
            );
        }
        for detail in [far_outlier_centroid(), far_outlier_joint()] {
            let mut event = event_with(Detail::FarOutlier(detail));
            event.detection_model = DetectionModel::RepeatedOutlier;
            assert_eq!(
                assert_rule(&event, 1),
                DetectionEventError::DetailMismatch {
                    detection_model: DetectionModel::RepeatedOutlier,
                    detail: DetectionModel::FarOutlier,
                }
            );
        }
    }

    #[test]
    fn validate_checks_rules_14_and_15_after_rule_12() {
        let too_many = || {
            let mut detail = Detail::ClusterNovelty(cluster_novelty());
            *representatives_of(&mut detail) = representatives(MAX_REPRESENTATIVES + 1);
            detail
        };
        // Rule 14 before rule 15: a host subject breaks rule 15 too.
        let mut event = subject(host());
        event.detection_model = DetectionModel::ClusterNovelty;
        event.detail = too_many();
        assert_rule(&event, 14);
        if let Target::Subject { primary, .. } = &mut event.target {
            *primary = cluster();
        }
        assert_rule(&event, 14);

        // Lower-numbered rules first.
        let mut event = subject(host());
        event.detection_model = DetectionModel::ClusterNovelty;
        event.detail = too_many();
        let mut mismatch = event.clone();
        mismatch.detection_model = DetectionModel::FarOutlier;
        assert_rule(&mismatch, 1);
        let mut inverted = event.clone();
        window_of(&mut inverted).start = at(NANOS + 1);
        assert_rule(&inverted, 4);
        let mut score = event.clone();
        score.score = f64::NAN;
        assert_rule(&score, 6);

        let mut endpoint = endpoint_event();
        endpoint.sensor = Some("sensor-1".to_string());
        endpoint.detection_model = DetectionModel::ClusterNovelty;
        endpoint.detail = too_many();
        assert_rule(&endpoint, 11);

        let header_body = raw_event::tests::bodies()
            .into_iter()
            .find(|body| matches!(body, RawEventBody::Journald(_)))
            .expect("bodies() has a Journald body");
        let mut raw = raw_event_with(header_body);
        raw.detection_model = DetectionModel::ClusterInflowSurge;
        raw.detail = Detail::ClusterInflowSurge(cluster_inflow_surge());
        assert_rule(&raw, 15);
        raw.sensor = Some("sensor-1".to_string());
        assert_rule(&raw, 12);
    }

    #[test]
    fn rule_numbers_of_the_clustering_errors() {
        let rule_14 = DetectionEventError::TooManyRepresentatives { count: 25 };
        assert_eq!(rule_14.rule(), 14);
        assert_eq!(
            rule_14.to_string(),
            "detection event rule 14: 25 representatives exceed the maximum of 20"
        );
        let rule_15 = DetectionEventError::TargetMismatch {
            detection_model: DetectionModel::SourceConcentratedOutlier,
        };
        assert_eq!(rule_15.rule(), 15);
        assert_eq!(
            rule_15.to_string(),
            "detection event rule 15: the target is not one a SourceConcentratedOutlier detail \
             allows"
        );
    }

    #[test]
    fn clustering_details_and_events_round_trip_through_json() {
        let far_outliers = far_outlier_forms().into_iter().map(Detail::FarOutlier);
        for detail in clustering_details().into_iter().chain(far_outliers) {
            let json = serde_json::to_string(&detail).expect("serializes");
            assert_eq!(
                serde_json::from_str::<Detail>(&json).ok(),
                Some(detail.clone())
            );
            let event = event_with(detail);
            let json = serde_json::to_vec(&event).expect("serializes");
            assert_eq!(
                serde_json::from_slice::<DetectionEvent>(&json).ok(),
                Some(event)
            );
        }
        for (value, json) in [
            (
                RepresentativeEvent {
                    sensor: "sensor-0".to_string(),
                    time: -1,
                },
                r#"{"sensor":"sensor-0","time":-1}"#,
            ),
            (
                RepresentativeEvent {
                    sensor: String::new(),
                    time: i64::MAX,
                },
                r#"{"sensor":"","time":9223372036854775807}"#,
            ),
        ] {
            assert_eq!(serde_json::to_string(&value).expect("serializes"), json);
            assert_eq!(
                serde_json::from_str::<RepresentativeEvent>(json).ok(),
                Some(value)
            );
        }
        for (shape, json) in [
            (
                cluster_novelty().shape,
                r#"{"Prefix":{"signature":"GET /api"}}"#,
            ),
            (
                cluster_inflow_surge().shape,
                r#"{"Profile":{"columns":[["method","GET"],["resp_body_len","512"]]}}"#,
            ),
        ] {
            assert_eq!(serde_json::to_string(&shape).expect("serializes"), json);
            assert_eq!(serde_json::from_str::<ClusterShape>(json).ok(), Some(shape));
        }
        for (detail, json) in [
            (
                far_outlier_centroid(),
                r#"{"Centroid":{"nearest_cluster_id":9,"distance":3.5,"eps":0.5,"top_columns":[["duration",0.75],["orig_bytes",0.25]]}}"#,
            ),
            (
                far_outlier_joint(),
                r#"{"Joint":{"nearest_cluster_id":4294967295,"distance":0.875,"eps":0.25,"prefix_share":0.375,"numeric_share":0.625,"top_columns":[["uri",0.375],["resp_body_len",0.5],["duration",0.125]]}}"#,
            ),
        ] {
            assert_eq!(serde_json::to_string(&detail).expect("serializes"), json);
            assert_eq!(
                serde_json::from_str::<FarOutlierDetail>(json).ok(),
                Some(detail)
            );
        }
        assert_eq!(
            serde_json::to_string(&Detail::RepeatedOutlier(repeated_outlier()))
                .expect("serializes"),
            r#"{"RepeatedOutlier":{"pattern":"GET /a x","first_seen":-1,"rounds":4,"cumulative":18446744073709551615,"this_round":2,"sources":4294967295,"top_sources":["192.0.2.1","2001:db8::2","6f1d7a52-93c4-4b8e-a0f5-2c7e9b41d308"],"truncated_in_pattern":7,"rule_likeness":null}}"#
        );
    }

    #[test]
    fn clustering_details_debug_print_their_strings_as_is() {
        let rendered = format!("{:?}", repeated_outlier());
        assert!(rendered.contains(r#"pattern: "GET /a x""#), "{rendered}");
        assert!(rendered.contains(r#""2001:db8::2""#), "{rendered}");
        let rendered = format!("{:?}", source_concentrated_outlier());
        assert!(
            rendered.contains(r#"top_shapes: ["GET /a x", "17"]"#),
            "{rendered}"
        );
        assert!(
            rendered.contains(r#"top_destinations: ["198.51.100.7"]"#),
            "{rendered}"
        );
        let rendered = format!("{:?}", cluster_novelty());
        assert!(
            rendered.contains(r#"shape: Prefix { signature: "GET /api" }"#),
            "{rendered}"
        );
        assert!(rendered.contains(r#""192.0.2.2""#), "{rendered}");
        let rendered = format!("{:?}", cluster_inflow_surge());
        assert!(
            rendered.contains(r#"("method", "GET"), ("resp_body_len", "512")"#),
            "{rendered}"
        );
        assert!(rendered.contains(r#"("192.0.2.1", 90)"#), "{rendered}");
    }

    #[test]
    fn origin_and_site_are_not_validated_and_round_trip_through_json() {
        for event in [subject(host()), raw_event_target(), endpoint_event()] {
            for (origin, json) in [
                (None, "null"),
                (
                    Some(DetectionOrigin {
                        input_port: "0000:3b:00.0".to_string(),
                        channel_vlan: Some(300),
                    }),
                    r#"{"input_port":"0000:3b:00.0","channel_vlan":300}"#,
                ),
                (
                    Some(DetectionOrigin {
                        input_port: String::new(),
                        channel_vlan: None,
                    }),
                    r#"{"input_port":"","channel_vlan":null}"#,
                ),
            ] {
                for (site, site_json) in [(None, "null"), (Some("seoul"), r#""seoul""#)] {
                    let event = DetectionEvent {
                        origin: origin.clone(),
                        site: site.map(str::to_string),
                        ..event.clone()
                    };
                    assert_eq!(event.validate(), Ok(()));
                    let encoded = serde_json::to_string(&event).expect("serializes");
                    assert!(
                        encoded.ends_with(&format!(r#","origin":{json},"site":{site_json}}}"#)),
                        "{encoded}"
                    );
                    assert_eq!(
                        serde_json::from_str::<DetectionEvent>(&encoded).ok(),
                        Some(event)
                    );
                }
            }
        }
    }

    #[test]
    fn ftp_refused_logins_round_trip_through_json_and_are_not_validated() {
        for detail in details() {
            let mut event = DetectionEvent {
                detection_model: detail.detection_model(),
                detail,
                ..raw_event_target()
            };
            let expected_validation = event.validate();
            for refused_logins in [0, 1, 300, u64::MAX] {
                for empty in [false, true] {
                    if let Detail::FtpBruteForce(detail) = &mut event.detail {
                        detail.refused_logins = refused_logins;
                        detail.user_list = if empty {
                            Vec::new()
                        } else {
                            vec!["user-a".to_string(), "user-b".to_string()]
                        };
                        let json = serde_json::to_string(detail).expect("serializes");
                        assert_eq!(
                            serde_json::from_str::<FtpBruteForceDetail>(&json)
                                .expect("deserializes"),
                            *detail
                        );
                        assert!(
                            json.ends_with(&format!(r#","refused_logins":{refused_logins}}}"#))
                        );
                        assert!(
                            format!("{detail:?}")
                                .contains(&format!("refused_logins: {refused_logins}"))
                        );
                    }
                    assert_eq!(event.validate(), expected_validation);
                    let json = serde_json::to_string(&event).expect("serializes");
                    assert_eq!(
                        serde_json::from_str::<DetectionEvent>(&json).expect("deserializes"),
                        event
                    );
                }
            }
        }
    }

    #[test]
    fn error_is_a_std_error() {
        fn assert_error<E: std::error::Error + Send + Sync + 'static>() {}
        assert_error::<DetectionEventError>();
    }
}

#[cfg(all(test, any(feature = "client", feature = "server")))]
mod bincode_tests {
    use std::net::{IpAddr, Ipv4Addr};

    use serde::{Serialize, de::DeserializeOwned};

    use super::tests::{
        NANOS, SOURCES, TABLE, WIDE_NANOS, arp_dhcp_mismatch, at, conn, details, endpoint,
        et_signature, far_outlier, far_outlier_without_prefix, label_db_match, rogue_dhcp_server,
        sigma_signature, window_outlier, window_outlier_event, window_outlier_variants,
        window_outlier_without_slots,
    };
    use super::*;
    use crate::types::raw_event;

    /// The events of `test::detection_events()` as of tag `0.32.0` that carry
    /// no network body, each encoded and the encodings concatenated. They
    /// predate `origin` and `site`.
    const RELEASED_EVENTS: &[u8] =
        include_bytes!("../../tests/fixtures/0.32.0/detection-events.bin");

    /// One raw event detection event per Netflow body of
    /// `raw_event::tests::bodies()` as of tag `0.32.0`, built by
    /// [`released_raw_event`], each encoded and the encodings concatenated. They
    /// predate `origin` and `site`.
    const RELEASED_RAW_EVENTS: &[u8] =
        include_bytes!("../../tests/fixtures/0.32.0/raw-event-detection-events.bin");

    /// The raw event detection event [`released_raw_event`] builds for the
    /// `Http` body of `raw_event::tests::bodies()`, in the layout protocol
    /// `0.71.0` gives the event: the `0.32.0` capture of that event with the
    /// six request header fields, `file_sha256`, `omitted_files` and `origin`
    /// inserted after `state`, and an absent event `origin` and `site` appended.
    const HTTP_EVENT: &[u8] =
        include_bytes!("../../tests/fixtures/current/http-detection-event.bin");

    /// The crate's bincode 2 encoding of [`NANOS`] as an `i128`: the
    /// zigzagged value in a `u64` varint.
    const NANOS_BYTES: [u8; 9] = [0xfd, 0x00, 0x2c, 0xc9, 0x5b, 0x9a, 0x17, 0x3a, 0x31];

    /// The crate's bincode 2 encoding of [`WIDE_NANOS`] as an `i128`: the
    /// zigzagged value in a `u128` varint, which no `i64` encodes to.
    const WIDE_NANOS_BYTES: [u8; 17] = [
        0xfe, 0x00, 0x00, 0x40, 0x8c, 0xb5, 0x78, 0x1d, 0xaf, 0x15, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ];

    fn encode<T: Serialize + ?Sized>(value: &T) -> Vec<u8> {
        bincode::serde::encode_to_vec(value, bincode::config::standard())
            .expect("serialization should succeed")
    }

    fn decode<T: DeserializeOwned>(bytes: &[u8]) -> T {
        let (value, len): (T, usize) =
            bincode::serde::decode_from_slice(bytes, bincode::config::standard())
                .expect("deserialization should succeed");
        assert_eq!(len, bytes.len());
        value
    }

    /// Builds the raw event detection event the `0.32.0` fixture holds for
    /// `body`.
    fn released_raw_event(body: RawEventBody) -> DetectionEvent {
        DetectionEvent {
            time: at(NANOS),
            sensor: Some("sensor-1".to_string()),
            detection_model: DetectionModel::NonBrowser,
            raw_event_kind: raw_event_body_kind(&body),
            category: Some(EventCategory::CommandAndControl),
            target: Target::RawEvent {
                time: at(NANOS),
                body,
            },
            score: 0.75,
            detail: Detail::NonBrowser,
            origin: None,
            site: None,
        }
    }

    /// Checks that `events`, which have no `origin` and no `site`, encode, one
    /// after another, to `fixture` with `00 00` after each event: the bytes
    /// captured before protocol `0.67.0` appended `origin` and protocol
    /// `0.68.0` appended `site`.
    fn assert_encodes_to_released(events: &[DetectionEvent], fixture: &[u8]) {
        let mut rest = fixture;
        for (index, event) in events.iter().enumerate() {
            let mut bytes = encode(event);
            assert_eq!(&decode::<DetectionEvent>(&bytes), event);
            for field in ["site", "origin"] {
                assert_eq!(bytes.pop(), Some(0), "{field} of event {index}: {event:?}");
            }
            let Some((released, after)) = rest.split_at_checked(bytes.len()) else {
                panic!("the fixture ends inside event {index}: {event:?}");
            };
            assert_eq!(bytes, released, "event {index}: {event:?}");
            rest = after;
        }
        assert!(rest.is_empty(), "the fixture holds more events");
    }

    #[test]
    fn released_detection_events_keep_their_bytes() {
        let mut events = crate::test::detection_events();
        assert!(matches!(
            events.get(crate::test::RELEASED_DETECTION_EVENTS),
            Some(DetectionEvent {
                target: Target::Subject {
                    primary: PrimarySubject::Endpoint { .. },
                    ..
                },
                ..
            })
        ));
        events.truncate(crate::test::RELEASED_DETECTION_EVENTS);
        // The others carry a network body, whose bytes protocol 0.67.0 changes.
        events.retain(|event| matches!(event.target, Target::Subject { .. }));
        assert_eq!(events.len(), 9);
        assert_encodes_to_released(&events, RELEASED_EVENTS);
    }

    #[test]
    fn released_raw_event_bodies_keep_their_bytes() {
        let events: Vec<_> = raw_event::tests::bodies()
            .into_iter()
            .filter(|body| matches!(body, RawEventBody::Netflow5(_) | RawEventBody::Netflow9(_)))
            .map(released_raw_event)
            .collect();
        assert_eq!(events.len(), 2);
        for event in &events {
            assert_eq!(event.validate(), Ok(()));
        }
        assert_encodes_to_released(&events, RELEASED_RAW_EVENTS);
    }

    #[test]
    fn origin_and_site_are_the_last_fields_and_independent_of_the_target() {
        let tagged = DetectionOrigin {
            input_port: "0000:3b:00.0".to_string(),
            channel_vlan: Some(300),
        };
        let mut tagged_bytes = vec![1, 12];
        tagged_bytes.extend(b"0000:3b:00.0");
        tagged_bytes.extend([1, 0xfb, 0x2c, 0x01]);
        let untagged = DetectionOrigin {
            channel_vlan: None,
            ..tagged.clone()
        };
        let mut untagged_bytes = vec![1, 12];
        untagged_bytes.extend(b"0000:3b:00.0");
        untagged_bytes.push(0);
        let no_port = DetectionOrigin {
            input_port: String::new(),
            channel_vlan: None,
        };

        let mut events = crate::test::detection_events();
        events.truncate(crate::test::RELEASED_DETECTION_EVENTS);
        events.retain(|event| matches!(event.target, Target::Subject { .. }));
        let mut released = RELEASED_EVENTS;
        for event in events {
            let len = encode(&event).len() - 2;
            let bytes = released.split_off(..len).expect("the event is captured");
            for (origin, origin_bytes) in [
                (None, vec![0]),
                (Some(tagged.clone()), tagged_bytes.clone()),
                (Some(untagged.clone()), untagged_bytes.clone()),
                (Some(no_port.clone()), vec![1, 0, 0]),
            ] {
                let event = DetectionEvent {
                    origin,
                    ..event.clone()
                };
                // The bytes of protocol 0.67.0, which `site` follows.
                let mut released = bytes.to_vec();
                released.extend(origin_bytes);
                for (site, site_bytes) in [
                    (None, vec![0]),
                    (Some("seoul"), vec![1, 5, b's', b'e', b'o', b'u', b'l']),
                    (Some(""), vec![1, 0]),
                ] {
                    let event = DetectionEvent {
                        site: site.map(str::to_string),
                        ..event.clone()
                    };
                    let expected = [released.as_slice(), &site_bytes].concat();
                    assert_eq!(encode(&event), expected);
                    assert_eq!(decode::<DetectionEvent>(&expected), event);
                }
            }
        }
    }

    #[test]
    fn network_bodies_round_trip_in_a_detection_event() {
        for body in raw_event::tests::network_bodies()
            .into_iter()
            .chain(raw_event::tests::network_bodies_with_unknown_values())
        {
            let event = released_raw_event(body);
            assert_eq!(event.validate(), Ok(()));
            assert_eq!(decode::<DetectionEvent>(&encode(&event)), event);
        }
    }

    #[test]
    fn structured_dns_detection_events_round_trip() {
        for dns in raw_event::tests::dns_variants() {
            let event = released_raw_event(RawEventBody::Dns(dns));
            assert_eq!(event.validate(), Ok(()));
            assert_eq!(decode::<DetectionEvent>(&encode(&event)), event);
        }
    }

    #[test]
    fn http_body_encodes_its_later_fields_after_state() {
        let events: Vec<_> = raw_event::tests::bodies()
            .into_iter()
            .filter(|body| matches!(body, RawEventBody::Http(_)))
            .map(released_raw_event)
            .collect();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].validate(), Ok(()));
        assert_eq!(encode(&events[0]), HTTP_EVENT);
        assert_eq!(decode::<DetectionEvent>(HTTP_EVENT), events[0]);

        // These fields are the last bytes of the body, after `state`
        // ("done"), and before the score, detail and the event's `origin` and
        // `site`.
        let RawEventBody::Http(http) = raw_event::tests::bodies()
            .into_iter()
            .find(|body| matches!(body, RawEventBody::Http(_)))
            .expect("bodies() has an Http body")
        else {
            unreachable!("the Http body was found");
        };
        let mut tail = encode(&http.state);
        tail.extend(encode(&http.request_header_names));
        tail.extend(encode(&http.accept));
        tail.extend(encode(&http.connection));
        tail.extend(encode(&http.accept_encoding));
        tail.extend(encode(&http.accept_language));
        tail.extend(encode(&http.pragma));
        tail.extend(encode(&http.file_sha256));
        // `omitted_files`, 300.
        tail.extend([0xfb, 0x2c, 0x01]);
        tail.extend(encode(&(
            &http.origin.input_port,
            http.origin.channel_vlan,
            http.origin.vlan,
        )));
        tail.extend(0.75_f64.to_le_bytes());
        tail.extend([12, 0, 0]);
        assert!(HTTP_EVENT.ends_with(&tail));
    }

    #[test]
    fn endpoint_subject_encodes_after_every_existing_variant() {
        let mut expected = vec![4];
        expected.extend([
            16, 0x6f, 0x1d, 0x7a, 0x52, 0x93, 0xc4, 0x4b, 0x8e, 0xa0, 0xf5, 0x2c, 0x7e, 0x9b, 0x41,
            0xd3, 0x08,
        ]);
        expected.extend([2, 0, 192, 0, 2, 30, 1]);
        expected.extend([
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x30,
        ]);
        expected.extend([1, 0, 192, 0, 2, 30]);
        expected.extend([0, 0]);
        let primary = endpoint();
        assert_eq!(encode(&primary), expected);
        assert_eq!(decode::<PrimarySubject>(&expected), primary);

        let PrimarySubject::Endpoint {
            endpoint_id, role, ..
        } = primary
        else {
            unreachable!("endpoint() is an endpoint subject");
        };
        for (net_state_source, tag) in [
            (NetStateSource::Observed, vec![0]),
            (NetStateSource::Inferred, vec![1]),
            (NetStateSource::Unknown, vec![2]),
            (NetStateSource::Other("x".to_string()), vec![3, 1, b'x']),
        ] {
            let primary = PrimarySubject::Endpoint {
                endpoint_id,
                ips: Vec::new(),
                default_route_ip: None,
                net_state_source,
                role,
            };
            let mut expected = vec![4];
            expected.extend(encode(&endpoint_id));
            expected.extend([0, 0]);
            expected.extend(tag);
            expected.push(0);
            assert_eq!(encode(&primary), expected);
            assert_eq!(decode::<PrimarySubject>(&expected), primary);
        }
    }

    #[test]
    fn model_serializes_as_number_in_bincode() {
        for (model, number) in TABLE {
            let bytes = encode(&model);
            assert_eq!(bytes, encode(&number), "{model:?}");
            assert_eq!(decode::<DetectionModel>(&bytes), model);
        }
        assert_eq!(encode(&DetectionModel::UnusualDestinationPattern), [17]);
        assert_eq!(encode(&DetectionModel::LabelDbMatch), [18]);
        assert_eq!(encode(&DetectionModel::FarOutlier), [19]);
        assert_eq!(
            decode::<DetectionModel>(&[18]),
            DetectionModel::LabelDbMatch
        );
        assert_eq!(decode::<DetectionModel>(&[19]), DetectionModel::FarOutlier);
        assert_eq!(encode(&DetectionModel::WindowOutlier), [20]);
        assert_eq!(
            decode::<DetectionModel>(&[20]),
            DetectionModel::WindowOutlier
        );
        assert_eq!(encode(&DetectionModel::EtSignature), [21]);
        assert_eq!(encode(&DetectionModel::EtPolicySignature), [22]);
        assert_eq!(encode(&DetectionModel::SigmaSignature), [23]);
        assert_eq!(decode::<DetectionModel>(&[21]), DetectionModel::EtSignature);
        assert_eq!(
            decode::<DetectionModel>(&[22]),
            DetectionModel::EtPolicySignature
        );
        assert_eq!(
            decode::<DetectionModel>(&[23]),
            DetectionModel::SigmaSignature
        );
        assert!(
            bincode::serde::decode_from_slice::<DetectionModel, _>(
                &encode(&68_u32),
                bincode::config::standard(),
            )
            .is_err()
        );
        assert_eq!(encode(&DetectionModel::HostLogonBruteForce), [29]);
        assert_eq!(
            decode::<DetectionModel>(&[34]),
            DetectionModel::EndpointTelemetryGap
        );
        assert_eq!(encode(&DetectionModel::RepeatedOutlier), [35]);
        assert_eq!(
            decode::<DetectionModel>(&[38]),
            DetectionModel::ClusterInflowSurge
        );
        for (model, number) in [
            (DetectionModel::WindowClusterNovelty, 41_u8),
            (DetectionModel::WindowClusterShift, 42),
            (DetectionModel::TimeOfWeekDeviation, 43),
            (DetectionModel::TimeSeriesFirstSeen, 44),
            (DetectionModel::ScenarioMatch, 45),
            (DetectionModel::PolicyScenarioMatch, 46),
            (DetectionModel::EmergingPattern, 47),
        ] {
            assert_eq!(encode(&model), [number]);
            assert_eq!(decode::<DetectionModel>(&[number]), model);
        }
    }

    #[test]
    fn yara_signature_contract_and_wire_layout() {
        let mut event = crate::test::detection_events()
            .into_iter()
            .find(|e| e.detection_model == DetectionModel::YaraSignature)
            .unwrap();
        assert_eq!(event.detection_model, DetectionModel::YaraSignature);
        assert_eq!(event.raw_event_kind, RawEventKind::Amsi);
        assert_eq!(event.category, Some(EventCategory::Execution));
        assert_eq!(event.score, 0.9);
        assert!(matches!(
            event.target,
            Target::RawEvent {
                body: RawEventBody::Amsi(_),
                ..
            }
        ));
        assert_eq!(event.validate(), Ok(()));
        assert_eq!(
            event.detail.detection_model(),
            DetectionModel::YaraSignature
        );
        assert_eq!(event.detail.time_series_id(), None);
        assert_eq!(decode::<DetectionEvent>(&encode(&event)), event);
        let Detail::YaraSignature(mut detail) = event.detail.clone() else {
            panic!("YARA detail")
        };
        assert_eq!(detail.rules.len(), 16);
        assert_eq!(detail.source, SignatureSource::YaraForge);
        let mut expected = vec![56];
        expected.extend(encode(&detail));
        assert_eq!(encode(&event.detail), expected);
        assert_eq!(decode::<Detail>(&expected), event.detail);
        for empty in [false, true] {
            if empty {
                detail.rules.clear();
                detail.other_rules.clear();
            } else {
                detail.rules.first_mut().unwrap().author = "가".repeat(100);
            }
            assert_eq!(decode::<YaraSignatureDetail>(&encode(&detail)), detail);
            let json = serde_json::to_string(&detail).unwrap();
            assert_eq!(
                serde_json::from_str::<YaraSignatureDetail>(&json).unwrap(),
                detail
            );
            assert_eq!(
                encode(&detail),
                encode(&(
                    detail.source,
                    &detail.source_version,
                    &detail.converter_version,
                    &detail.rules,
                    &detail.other_rules,
                    detail.omitted_rules,
                    detail.scanned_bytes,
                    detail.truncated,
                    detail.endpoint_cap_reached,
                ))
            );
        }
        let rule = match &event.detail {
            Detail::YaraSignature(d) => d.rules.first().unwrap(),
            _ => unreachable!(),
        };
        assert_eq!(
            encode(rule),
            encode(&(
                &rule.id,
                &rule.title,
                &rule.author,
                &rule.severity,
                rule.score,
                &rule.reference,
                &rule.license_url,
                &rule.strings
            ))
        );
        let string = rule.strings.first().unwrap();
        assert_eq!(
            encode(string),
            encode(&(&string.name, string.offset, string.length))
        );
        let group = YaraRulesByAuthor {
            author: "Example".into(),
            ids: vec!["Synthetic".into()],
        };
        assert_eq!(encode(&group), encode(&(&group.author, &group.ids)));
        event.detection_model = DetectionModel::EtSignature;
        assert_eq!(
            event.validate(),
            Err(DetectionEventError::DetailMismatch {
                detection_model: DetectionModel::EtSignature,
                detail: DetectionModel::YaraSignature,
            })
        );
    }

    #[test]
    fn yara_detail_preserves_optional_fields_and_string_boundaries() {
        let mut event = crate::test::detection_events()
            .into_iter()
            .find(|e| e.detection_model == DetectionModel::YaraSignature)
            .unwrap();
        let Detail::YaraSignature(detail) = &mut event.detail else {
            panic!("the selected event must have a YARA detail");
        };
        let rule = detail.rules.first_mut().unwrap();
        rule.id = "SyntheticRule".repeat(32);
        rule.author = "가".repeat(100);
        rule.score = None;
        rule.reference = None;
        rule.severity = "Informational".into();
        rule.strings = (0..8)
            .map(|offset| YaraMatchedString {
                name: format!("$synthetic_{offset}"),
                offset,
                length: 1,
            })
            .collect();
        detail.omitted_rules = u64::MAX;
        detail.scanned_bytes = u64::MAX;
        detail.truncated = true;
        detail.endpoint_cap_reached = true;
        for strings_present in [true, false] {
            if !strings_present {
                let Detail::YaraSignature(detail) = &mut event.detail else {
                    unreachable!();
                };
                detail.rules.first_mut().unwrap().strings.clear();
            }
            assert_eq!(decode::<DetectionEvent>(&encode(&event)), event);
            let json = serde_json::to_string(&event).unwrap();
            assert_eq!(
                serde_json::from_str::<DetectionEvent>(&json).unwrap(),
                event
            );
        }
    }

    #[test]
    fn yara_source_survives_delivery_and_status() {
        use crate::types::{SignatureRules, SignatureStatusReport, YaraScanStatus};
        let mut rules = crate::test::signature_rules().remove(0);
        rules.sets.first_mut().unwrap().source = SignatureSource::YaraForge;
        rules.disabled_rules.first_mut().unwrap().0 = SignatureSource::YaraForge;
        assert_eq!(decode::<SignatureRules>(&encode(&rules)), rules);
        assert_eq!(
            serde_json::from_str::<SignatureRules>(&serde_json::to_string(&rules).unwrap())
                .unwrap(),
            rules
        );
        let mut report = crate::test::signature_status_reports().remove(0);
        report.loaded.first_mut().unwrap().source = SignatureSource::YaraForge;
        let full = report.yara.clone().unwrap();
        assert_eq!(full.affected.len(), 16);
        let zero = YaraScanStatus {
            scanned: 0,
            dropped_queue_full: 0,
            dropped_timeout: 0,
            dropped_reload: 0,
            dropped_error: 0,
            detections_over_cap: 0,
            affected: vec![],
            affected_others: (0, 0),
        };
        for status in [None, Some(zero), Some(full)] {
            report.yara = status;
            assert_eq!(decode::<SignatureStatusReport>(&encode(&report)), report);
            assert_eq!(
                serde_json::from_str::<SignatureStatusReport>(
                    &serde_json::to_string(&report).unwrap()
                )
                .unwrap(),
                report
            );
            if let Some(yara) = &report.yara {
                assert_eq!(
                    encode(yara),
                    encode(&(
                        yara.scanned,
                        yara.dropped_queue_full,
                        yara.dropped_timeout,
                        yara.dropped_reload,
                        yara.dropped_error,
                        yara.detections_over_cap,
                        &yara.affected,
                        yara.affected_others
                    ))
                );
                assert!(encode(&report).ends_with(&encode(&report.yara)));
            }
        }
        let mut json = serde_json::to_value(&report).unwrap();
        json.as_object_mut().unwrap().remove("yara");
        report.yara = None;
        assert_eq!(
            serde_json::from_value::<SignatureStatusReport>(json).unwrap(),
            report
        );
    }

    #[test]
    fn snort_signature_follows_producer_contract_and_round_trips() {
        let mut event = crate::test::detection_events()
            .into_iter()
            .find(|e| e.detection_model == DetectionModel::SnortSignature)
            .unwrap();
        assert_eq!(event.detection_model, DetectionModel::SnortSignature);
        assert_eq!(event.raw_event_kind, RawEventKind::Http);
        assert_eq!(event.category, None);
        assert!((0.0..=1.0).contains(&event.score));
        assert!(matches!(
            event.target,
            Target::RawEvent {
                body: RawEventBody::Http(_),
                ..
            }
        ));
        let Detail::SnortSignature(detail) = &event.detail else {
            panic!("the last event must be a Snort signature match");
        };
        assert_eq!(detail.source, SignatureSource::SnortCommunity);
        assert_eq!(detail.rule_id, "1000001");
        assert_eq!(detail.rule_revision.as_deref(), Some("1"));
        assert_eq!(detail.severity, "Major");
        let mut expected = vec![55];
        expected.extend(encode(detail));
        assert_eq!(encode(&event.detail), expected);
        assert_eq!(decode::<Detail>(&expected), event.detail);
        let json = serde_json::to_string(&event.detail).unwrap();
        assert_eq!(serde_json::from_str::<Detail>(&json).unwrap(), event.detail);
        assert_eq!(
            event.detail.detection_model(),
            DetectionModel::SnortSignature
        );
        assert_eq!(event.detail.time_series_id(), None);
        assert_eq!(event.validate(), Ok(()));
        assert_eq!(decode::<DetectionEvent>(&encode(&event)), event);
        event.detection_model = DetectionModel::EtSignature;
        assert_eq!(
            event.validate(),
            Err(DetectionEventError::DetailMismatch {
                detection_model: DetectionModel::EtSignature,
                detail: DetectionModel::SnortSignature,
            })
        );
    }

    #[test]
    fn snort_source_survives_rule_delivery_and_status_report() {
        use crate::types::{SignatureRules, SignatureStatusReport};
        let mut rules = crate::test::signature_rules().remove(0);
        rules.sets.first_mut().unwrap().source = SignatureSource::SnortCommunity;
        rules.disabled_rules.first_mut().unwrap().0 = SignatureSource::SnortCommunity;
        assert_eq!(decode::<SignatureRules>(&encode(&rules)), rules);
        let json = serde_json::to_string(&rules).unwrap();
        assert_eq!(
            serde_json::from_str::<SignatureRules>(&json).unwrap(),
            rules
        );
        let mut report = crate::test::signature_status_reports().remove(0);
        report.loaded.first_mut().unwrap().source = SignatureSource::SnortCommunity;
        assert_eq!(decode::<SignatureStatusReport>(&encode(&report)), report);
        let json = serde_json::to_string(&report).unwrap();
        assert_eq!(
            serde_json::from_str::<SignatureStatusReport>(&json).unwrap(),
            report
        );
    }

    #[test]
    fn signature_source_serializes_as_number_in_bincode() {
        for (source, number) in SOURCES {
            assert_eq!(encode(&source), encode(&number), "{source:?}");
            assert_eq!(decode::<SignatureSource>(&encode(&number)), source);
        }
        assert_eq!(encode(&SignatureSource::SigmaHqEmerging), [2]);
        assert!(
            bincode::serde::decode_from_slice::<SignatureSource, _>(
                &encode(&6_u32),
                bincode::config::standard(),
            )
            .is_err()
        );
    }

    #[test]
    fn indicator_details_append_after_arp_and_dhcp() {
        use super::tests::{agentic_signature, indicator_match};
        for (tag, detail) in [
            (23, Detail::ArpDhcpMismatch(arp_dhcp_mismatch())),
            (24, Detail::RogueDhcpServer(rogue_dhcp_server())),
            (25, Detail::ThreatFeedMatch(indicator_match())),
            (26, Detail::AgenticAttackSignature(agentic_signature())),
            (27, Detail::AgenticAttackIndicator(indicator_match())),
        ] {
            let bytes = encode(&detail);
            assert_eq!(bytes.first(), Some(&tag));
            assert_eq!(decode::<Detail>(&bytes), detail);
        }
    }

    /// The host details are declared after every existing variant, in model
    /// order, and each struct encodes its fields in declaration order.
    #[test]
    #[allow(clippy::too_many_lines)] // One expected field encoding per host detail.
    fn host_details_append_after_every_existing_variant() {
        use super::tests::{
            defender_alert, endpoint_telemetry_gap, host_logon_brute_force, host_state_change,
            kerberoasting, password_spray,
        };
        let logon = host_logon_brute_force();
        let spray = password_spray();
        let defender = defender_alert();
        let kerberos = kerberoasting();
        let state = host_state_change();
        let gap = endpoint_telemetry_gap();
        for (tag, detail, fields) in [
            (
                28_u8,
                Detail::HostLogonBruteForce(logon.clone()),
                encode(&(
                    &logon.os_family,
                    &logon.account,
                    logon.failures,
                    &logon.logon_types,
                    &logon.statuses,
                    logon.succeeded_at,
                    logon.truncated,
                )),
            ),
            (
                29,
                Detail::PasswordSpray(spray.clone()),
                encode(&(
                    spray.accounts,
                    &spray.account_sample,
                    spray.failures,
                    &spray.endpoints,
                    spray.endpoints_total,
                    spray
                        .succeeded
                        .iter()
                        .map(|success| (success.endpoint_id, &success.account, success.time))
                        .collect::<Vec<_>>(),
                    spray.truncated,
                )),
            ),
            (
                30,
                Detail::DefenderAlert(defender.clone()),
                encode(&(
                    defender.event_id,
                    (
                        &defender.threat_name,
                        &defender.threat_id,
                        &defender.severity,
                        &defender.category,
                        &defender.detection_id,
                        &defender.detection_user,
                    ),
                    (
                        &defender.process_name,
                        &defender.action,
                        &defender.error_code,
                        &defender.origin,
                        &defender.engine_version,
                        &defender.signature_version,
                    ),
                    &defender.paths,
                )),
            ),
            (
                31,
                Detail::Kerberoasting(kerberos.clone()),
                encode(&(
                    &kerberos.dc_endpoint_ids,
                    &kerberos.account,
                    kerberos.services,
                    &kerberos.services_requested,
                    &kerberos.burst,
                    kerberos.history_since,
                    &kerberos.encryption_types,
                    kerberos.truncated,
                )),
            ),
            (
                32,
                Detail::HostStateChange(state.clone()),
                encode(&(
                    &state.table,
                    state.change,
                    &state.key,
                    &state.before,
                    &state.after,
                    state.baseline_snapshot,
                    state.baseline_time,
                    state.snapshot,
                    state.truncated,
                )),
            ),
            (
                33,
                Detail::EndpointTelemetryGap(gap.clone()),
                encode(&(
                    gap.last_received,
                    gap.quiet_since,
                    gap.last_header_time,
                    gap.matched_ip,
                    &gap.network_sensor,
                    gap.first_conn_after_gap,
                    gap.conn_count,
                    gap.truncated,
                )),
            ),
        ] {
            let mut expected = vec![tag];
            expected.extend(fields);
            if matches!(tag, 34 | 36 | 37) {
                expected.push(0);
            }
            assert_eq!(encode(&detail), expected, "{detail:?}");
            assert_eq!(decode::<Detail>(&expected), detail);
        }
        for (tag, change) in [
            (0_u8, HostStateChange::Added),
            (1, HostStateChange::Modified),
            (2, HostStateChange::MemberAdded),
            (3, HostStateChange::Disabled),
        ] {
            assert_eq!(encode(&change), [tag]);
            assert_eq!(decode::<HostStateChange>(&[tag]), change);
        }
    }

    #[test]
    fn host_details_and_events_round_trip_through_bincode() {
        use super::tests::{host_details, host_detection_events};
        for detail in host_details() {
            assert_eq!(decode::<Detail>(&encode(&detail)), detail);
        }
        for event in host_detection_events() {
            assert_eq!(decode::<DetectionEvent>(&encode(&event)), event);
        }
        for value in raw_event::tests::host_state_values() {
            assert_eq!(decode::<raw_event::HostStateValue>(&encode(&value)), value);
        }
    }

    #[test]
    fn signature_details_encode_after_every_existing_variant() {
        let mut sigma = vec![1, 2];
        for text in [
            "r2026-11-01",
            "0.9.1",
            "5f1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        ] {
            sigma.extend(encode(text));
        }
        sigma.push(0);
        sigma.extend(encode("Suspicious PowerShell Download"));
        sigma.extend([0, 0]);
        sigma.extend(encode("high"));
        sigma.extend([0, 0, 0, 0, 0]);
        let detail = sigma_signature();
        assert_eq!(encode(&detail), sigma[1..]);
        assert_eq!(decode::<SignatureMatchDetail>(&sigma[1..]), detail);
        sigma[0] = 22;
        let detail = Detail::SigmaSignature(sigma_signature());
        assert_eq!(encode(&detail), sigma);
        assert_eq!(decode::<Detail>(&sigma), detail);

        let mut et = vec![0];
        for text in ["10813", "1.2.0", "2013028"] {
            et.extend(encode(text));
        }
        et.push(1);
        et.extend(encode("7"));
        et.extend(encode("ET POLICY curl User-Agent Outbound"));
        et.push(1);
        et.extend(encode("attempted-recon"));
        et.push(2);
        et.extend(encode("T1071.001"));
        et.extend(encode("T1105"));
        et.extend(encode("2"));
        et.push(1);
        et.extend(encode("Emerging Threats"));
        et.push(2);
        et.extend(encode("user_agent"));
        et.extend(encode("resp_port"));
        et.push(1);
        et.push(1);
        et.extend(encode("Security"));
        et.extend([1, 0xfb, 0x11, 0x12]);
        let detail = et_signature();
        assert_eq!(encode(&detail), et);
        assert_eq!(decode::<SignatureMatchDetail>(&et), detail);
        for (tag, detail) in [
            (20, Detail::EtSignature(et_signature())),
            (21, Detail::EtPolicySignature(et_signature())),
        ] {
            let mut expected = vec![tag];
            expected.extend(&et);
            assert_eq!(encode(&detail), expected, "{detail:?}");
            assert_eq!(decode::<Detail>(&expected), detail);
        }
    }

    #[test]
    fn nanos_bytes_are_the_i128_encoding() {
        assert_eq!(encode(&NANOS), NANOS_BYTES);
        assert_eq!(encode(&WIDE_NANOS), WIDE_NANOS_BYTES);
    }

    fn header(event: &DetectionEvent) -> Vec<u8> {
        let mut bytes = encode(&event.sensor);
        bytes.extend(encode(&event.detection_model));
        bytes.extend(encode(&event.raw_event_kind));
        bytes.extend(encode(&event.category));
        bytes
    }

    #[test]
    fn raw_event_times_encode_as_nanosecond_i128() {
        // Each case pins the header time to its expected bytes; the
        // wide one needs an `i128` for both times.
        for (time, time_bytes, raw_time) in [
            (NANOS, NANOS_BYTES.as_slice(), NANOS - 7),
            (WIDE_NANOS, WIDE_NANOS_BYTES.as_slice(), -WIDE_NANOS),
        ] {
            let event = DetectionEvent {
                time: at(time),
                sensor: Some("sensor-1".to_string()),
                detection_model: DetectionModel::NonBrowser,
                raw_event_kind: RawEventKind::Conn,
                category: None,
                target: Target::RawEvent {
                    time: at(raw_time),
                    body: conn(),
                },
                score: 1.5,
                detail: Detail::NonBrowser,
                origin: None,
                site: None,
            };

            let mut target = encode(&0_u32);
            target.extend(encode(&raw_time));
            target.extend(encode(&conn()));
            assert_eq!(encode(&event.target), target);

            let mut expected = time_bytes.to_vec();
            expected.extend(header(&event));
            expected.extend(target);
            expected.extend(encode(&1.5_f64));
            expected.extend(encode(&event.detail));
            expected.extend([0, 0]); // `origin: None`, `site: None`
            assert_eq!(encode(&event), expected);
            assert_eq!(decode::<DetectionEvent>(&expected), event);
        }
    }

    #[test]
    fn subject_window_times_encode_as_nanosecond_i128() {
        // Each case pins the window start to its expected bytes; the wide
        // one needs an `i128` for every time.
        for (start, start_bytes, end, time) in [
            (NANOS, NANOS_BYTES.as_slice(), NANOS + 1, -NANOS),
            (
                WIDE_NANOS,
                WIDE_NANOS_BYTES.as_slice(),
                WIDE_NANOS + 1,
                -WIDE_NANOS,
            ),
        ] {
            let window = TimeWindow {
                start: at(start),
                end: at(end),
            };
            let mut expected_window = start_bytes.to_vec();
            expected_window.extend(encode(&end));
            assert_eq!(encode(&window), expected_window);
            assert_eq!(decode::<TimeWindow>(&expected_window), window);

            let primary = PrimarySubject::Sensor;
            let event = DetectionEvent {
                time: at(time),
                sensor: Some("sensor-1".to_string()),
                detection_model: DetectionModel::TorExitNode,
                raw_event_kind: RawEventKind::Tls,
                category: Some(EventCategory::CommandAndControl),
                target: Target::Subject {
                    primary: primary.clone(),
                    related_ips: vec![RelatedIp {
                        ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
                        role: EndpointRole::Source,
                    }],
                    window: window.clone(),
                },
                score: 0.0,
                detail: Detail::TorExitNode,
                origin: None,
                site: None,
            };
            let Target::Subject { related_ips, .. } = &event.target else {
                unreachable!("the event has a subject target");
            };

            let mut expected = encode(&time);
            expected.extend(header(&event));
            expected.extend(encode(&1_u32));
            expected.extend(encode(&primary));
            expected.extend(encode(related_ips));
            expected.extend(expected_window);
            expected.extend(encode(&0.0_f64));
            expected.extend(encode(&event.detail));
            expected.extend([0, 0]); // `origin: None`, `site: None`
            assert_eq!(encode(&event), expected);
            assert_eq!(decode::<DetectionEvent>(&expected), event);
        }
    }

    #[test]
    fn detail_encodings_match_the_protocol() {
        // The protocol encodings: each variant's tag is its declaration
        // index, a one-byte varint, followed by its payload.
        let expected: [&[u8]; 17] = [
            &[
                0, 0xfd, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1, 12, 3, 1,
            ],
            &[1, 2, 3, b'x', b'm', b'r', 3, b'b', b't', b'c'],
            &[2],
            &[3],
            &[4, 3, 22, 80, 0xfb, 0xbb, 0x01, 6],
            &[5, 0xfb, 0xbd, 0x01, 6, 1],
            &[6, 17, 9],
            &[7, 6, 0],
            &[
                8, 21, 6, 2, 6, b'u', b's', b'e', b'r', b'-', b'a', 6, b'u', b's', b'e', b'r',
                b'-', b'b', 0, 0xfb, 0x2c, 0x01,
            ],
            &[9, 0xfb, 0x50, 0xc3, 0xfb, 0x90, 0x1f, 6],
            &[10],
            &[11],
            &[12],
            &[13],
            &[14],
            &[15],
            &[
                16, 40, 0, 0, 0, 0, 0, 0, 0x04, 0x40, 0, 0, 0, 0, 0, 0, 0xf4, 0x3f, 0, 0, 0, 0, 0,
                0, 0x3e, 0x40, 2,
            ],
        ];
        let details = details();
        for (detail, bytes) in details.iter().zip(expected) {
            assert_eq!(encode(detail), bytes, "{detail:?}");
            assert_eq!(&decode::<Detail>(bytes), detail);
        }
    }

    #[test]
    fn new_details_encode_after_every_existing_variant() {
        for (detail, bytes) in [
            (
                Detail::LabelDbMatch(label_db_match()),
                &[
                    17, 3, b'l', b'd', b'b', 0xfb, 0x2c, 0x01, 1, b'r', 3, b's', b'i', b'g', 7, 1,
                    0x00, 0x00, 0x00, 0x3f, 0x00, 0x00, 0x80, 0x3f,
                ][..],
            ),
            (
                Detail::LabelDbMatch(LabelDbMatchDetail {
                    rule_confidence: None,
                    ..label_db_match()
                }),
                &[
                    17, 3, b'l', b'd', b'b', 0xfb, 0x2c, 0x01, 1, b'r', 3, b's', b'i', b'g', 7, 0,
                    0x00, 0x00, 0x80, 0x3f,
                ][..],
            ),
            (
                Detail::FarOutlier(far_outlier()),
                &[
                    18, 0, 1, 5, 1, 2, b'a', b'b', 2, 4, 1, 1, b'x', 0xfb, 0xe8, 0x03, 3, 0,
                ][..],
            ),
            (
                Detail::FarOutlier(far_outlier_without_prefix()),
                &[18, 0, 0, 0, 0, 0, 0, 1, 0, 0][..],
            ),
        ] {
            assert_eq!(encode(&detail), bytes, "{detail:?}");
            assert_eq!(decode::<Detail>(bytes), detail);
        }
    }

    #[test]
    fn window_outlier_encodes_after_every_existing_variant() {
        let slot = |offset: i128, value: f64, centroid_value: f64| {
            let mut bytes = encode(&(NANOS + offset));
            bytes.extend(value.to_le_bytes());
            bytes.extend(centroid_value.to_le_bytes());
            bytes
        };
        let mut prefix = vec![19, 11];
        prefix.extend(b"7/192.0.2.9");
        prefix.extend(NANOS_BYTES);
        prefix.push(5);
        prefix.extend([0, 0, 0, 0, 0, 0, 0x04, 0x40]);

        let mut full = prefix.clone();
        full.push(3);
        full.extend(NANOS_BYTES);
        full.extend([0, 0, 0, 0, 0, 0, 0xf0, 0x3f, 0, 0, 0, 0, 0, 0, 0xe0, 0x3f]);
        full.extend(slot(60_000_000_000, 40.0, 2.0));
        full.extend(slot(120_000_000_000, 0.0, 3.25));
        full.extend([3, 1, 250]);

        let mut empty = prefix;
        empty.extend([0, 0, 0]);

        for (detail, bytes) in [
            (Detail::WindowOutlier(window_outlier()), full),
            (Detail::WindowOutlier(window_outlier_without_slots()), empty),
        ] {
            assert_eq!(encode(&detail), bytes, "{detail:?}");
            assert_eq!(decode::<Detail>(&bytes), detail);
        }
    }

    #[test]
    fn window_outlier_times_encode_as_nanosecond_i128() {
        let mut detail = window_outlier();
        detail.window_start = at(WIDE_NANOS);
        detail.top_slots.truncate(1);
        detail.top_slots[0].slot_start = at(WIDE_NANOS);
        let mut expected = vec![19, 11];
        expected.extend(b"7/192.0.2.9");
        expected.extend(WIDE_NANOS_BYTES);
        expected.push(5);
        expected.extend(2.5_f64.to_le_bytes());
        expected.push(1);
        expected.extend(WIDE_NANOS_BYTES);
        expected.extend(1.0_f64.to_le_bytes());
        expected.extend(0.5_f64.to_le_bytes());
        expected.extend([3, 1, 250]);
        let detail = Detail::WindowOutlier(detail);
        assert_eq!(encode(&detail), expected);
        assert_eq!(decode::<Detail>(&expected), detail);
    }

    #[test]
    fn arp_dhcp_details_preserve_wire_order_options_and_counters() {
        for lease in [None, arp_dhcp_mismatch().lease] {
            for eth_src_mac_differs in [None, Some(false), Some(true)] {
                for (lease_conflict, role_ip_conflict) in
                    [(true, false), (false, true), (true, true)]
                {
                    let detail = ArpDhcpMismatchDetail {
                        lease: lease.clone(),
                        eth_src_mac_differs,
                        lease_conflict,
                        role_ip_conflict,
                        ..arp_dhcp_mismatch()
                    };
                    if let Some(lease) = &detail.lease {
                        assert_eq!(
                            encode(lease),
                            encode(&(
                                lease.yiaddr,
                                &lease.chaddr,
                                lease.xid,
                                lease.acked_at,
                                lease.lease_time,
                                lease.verified,
                            ))
                        );
                        assert_eq!(decode::<ArpDhcpLease>(&encode(lease)), *lease);
                    }
                    let arp = &detail.representative;
                    let mut expected = vec![23];
                    expected.extend(encode(&(
                        detail.lease_conflict,
                        detail.role_ip_conflict,
                        detail.claimed_ip,
                        detail.claiming_mac,
                        &detail.expected_macs,
                        &detail.lease,
                        detail.eth_src_mac_differs,
                        (
                            arp.start_time,
                            arp.op,
                            arp.sender_mac,
                            arp.sender_ip,
                            arp.target_mac,
                            arp.target_ip,
                            arp.eth_src_mac,
                            arp.eth_dst_mac,
                            arp.gratuitous,
                            (
                                &arp.origin.input_port,
                                arp.origin.channel_vlan,
                                arp.origin.vlan,
                            ),
                        ),
                        detail.representative_time,
                        detail.arp_count,
                        detail.reply_count,
                        &detail.technique_id,
                        detail.truncated_related_ips,
                        detail.closed_early,
                    )));
                    let detail = Detail::ArpDhcpMismatch(detail);
                    assert_eq!(encode(&detail), expected);
                    assert_eq!(decode::<Detail>(&expected), detail);
                }
            }
        }
        for chaddr in [Vec::new(), vec![0, 1, 2, 3, 4, 255], vec![128; 16]] {
            let lease = ArpDhcpLease {
                chaddr,
                lease_time: 0,
                verified: false,
                ..arp_dhcp_mismatch().lease.expect("fixture has a lease")
            };
            let detail = Detail::ArpDhcpMismatch(ArpDhcpMismatchDetail {
                lease: Some(lease),
                expected_macs: Vec::new(),
                arp_count: 0,
                reply_count: 0,
                truncated_related_ips: 0,
                closed_early: false,
                ..arp_dhcp_mismatch()
            });
            assert_eq!(decode::<Detail>(&encode(&detail)), detail);
        }
    }

    #[test]
    fn rogue_dhcp_detail_preserves_wire_order_options_and_counters() {
        for src_mac in [None, rogue_dhcp_server().src_mac] {
            for flags in [
                [false; 6],
                [true; 6],
                [true, false, false, false, false, false],
                [false, true, false, false, false, false],
                [false, false, true, false, false, false],
                [false, false, false, true, false, false],
                [false, false, false, false, true, false],
                [false, false, false, false, false, true],
            ] {
                let [
                    relayed,
                    unknown_server_ip,
                    mac_mismatch,
                    server_id_mismatch,
                    judged_without_mac,
                    closed_early,
                ] = flags;
                let full = flags.iter().any(|flag| *flag);
                let detail = RogueDhcpServerDetail {
                    src_mac,
                    relayed,
                    unknown_server_ip,
                    mac_mismatch,
                    server_id_mismatch,
                    judged_without_mac,
                    client_chaddrs: if full {
                        rogue_dhcp_server().client_chaddrs
                    } else {
                        Vec::new()
                    },
                    truncated_client_chaddrs: if full { u64::MAX - 2 } else { 0 },
                    response_count: if full { u64::MAX } else { 1 },
                    truncated_related_ips: if full { u64::MAX - 3 } else { 0 },
                    closed_early,
                    ..rogue_dhcp_server()
                };
                let mut expected = vec![24];
                expected.extend(encode(&(
                    detail.server_ip,
                    detail.src_mac,
                    detail.server_id,
                    detail.giaddr,
                    detail.xid,
                    detail.relayed,
                    detail.unknown_server_ip,
                    detail.mac_mismatch,
                    detail.server_id_mismatch,
                    detail.judged_without_mac,
                    &detail.client_chaddrs,
                    detail.truncated_client_chaddrs,
                    detail.response_count,
                    &detail.technique_id,
                    detail.truncated_related_ips,
                    detail.closed_early,
                )));
                let detail = Detail::RogueDhcpServer(detail);
                assert_eq!(encode(&detail), expected);
                assert_eq!(decode::<Detail>(&expected), detail);
            }
        }
    }

    #[test]
    fn ftp_refused_logins_follow_the_previous_detail_bytes() {
        let detail = FtpBruteForceDetail {
            resp_port: 21,
            proto: 6,
            user_list: vec!["user-a".to_string(), "user-b".to_string()],
            is_internal: false,
            refused_logins: 300,
        };
        // Protocol 0.76.0's fields, followed by the varint for 300 (fb 2c 01).
        let bytes = b"\x15\x06\x02\x06user-a\x06user-b\x00\xfb\x2c\x01";
        assert_eq!(encode(&detail), bytes);
        assert_eq!(decode::<FtpBruteForceDetail>(bytes), detail);
        // The previous layout is no longer accepted.
        assert!(
            bincode::serde::decode_from_slice::<FtpBruteForceDetail, _>(
                &bytes[..bytes.len() - 3],
                bincode::config::standard()
            )
            .is_err()
        );
    }

    #[test]
    fn ftp_refused_logins_round_trip_through_bincode() {
        let mut event = crate::test::detection_events()
            .into_iter()
            .find(|event| matches!(event.detail, Detail::FtpBruteForce(_)))
            .expect("the event batch includes FTP brute force");
        for refused_logins in [0, 1, 300, u64::MAX] {
            for user_list in [Vec::new(), vec!["user-a".to_string(), "user-b".to_string()]] {
                let Detail::FtpBruteForce(detail) = &mut event.detail else {
                    unreachable!("the selected event is FTP brute force");
                };
                detail.user_list = user_list;
                detail.refused_logins = refused_logins;
                assert_eq!(decode::<FtpBruteForceDetail>(&encode(detail)), *detail);
                assert_eq!(event.validate(), Ok(()));
                assert_eq!(decode::<DetectionEvent>(&encode(&event)), event);
            }
        }
    }

    #[test]
    fn every_detail_round_trips_through_bincode() {
        use super::tests::{clustering_details, far_outlier_forms};
        let window_outliers = window_outlier_variants()
            .into_iter()
            .map(Detail::WindowOutlier);
        let far_outliers = far_outlier_forms().into_iter().map(Detail::FarOutlier);
        for detail in details()
            .into_iter()
            .chain(window_outliers)
            .chain(clustering_details())
            .chain(far_outliers)
        {
            assert_eq!(decode::<Detail>(&encode(&detail)), detail);
        }
    }

    #[test]
    fn emerging_pattern_keeps_shifted_tag_and_fields_in_wire_order() {
        use super::tests::emerging_pattern;

        let mut detail = emerging_pattern();
        // Exercise nanoseconds on both sides of the epoch and above i64's range.
        for nanos in [-1, 1_773_600_000_000_000_001, i128::from(i64::MAX) + 1] {
            detail.known_since = jiff::Timestamp::from_nanosecond(nanos).expect("in range");
            let mut expected = vec![46];
            expected.extend(encode(&(
                detail.records,
                detail.usual_records,
                detail.cluster_records,
                detail.known_records,
                nanos,
            )));
            // Two columns, with independently pinned enum tags and field order.
            expected.extend(encode(&2_u64));
            expected.extend(encode(&"method"));
            expected.push(0);
            expected.extend(encode(&"GET"));
            expected.extend(encode(&"resp_body_len"));
            expected.push(1);
            expected.extend(encode(&(500.0_f64, 600.0_f64, 0.0_f64, 2_000.0_f64)));
            expected.extend(encode(&(
                &detail.top_sources,
                &detail.top_destinations,
                detail.truncated_sources,
                detail.truncated_destinations,
                &detail.shape,
                &detail.representatives,
                detail.truncated,
            )));
            let wrapped = Detail::EmergingPattern(detail.clone());
            assert_eq!(encode(&wrapped), expected);
            assert_eq!(decode::<Detail>(&expected), wrapped);
            assert_eq!(encode(&DetectionModel::EmergingPattern), [47]);
            assert_eq!(wrapped.detection_model(), DetectionModel::EmergingPattern);
            assert_eq!(wrapped.time_series_id(), None);
        }
    }

    /// The clustering details are declared after every existing variant, in
    /// model order, and each struct encodes its fields in declaration order.
    #[test]
    #[allow(clippy::too_many_lines)] // One expected field encoding per clustering detail.
    fn clustering_details_append_after_every_existing_variant() {
        use super::tests::{
            cluster_inflow_surge, cluster_novelty, repeated_outlier, source_concentrated_outlier,
        };
        let representatives = |list: &[RepresentativeEvent]| {
            encode(
                &list
                    .iter()
                    .map(|representative| (&representative.sensor, representative.time))
                    .collect::<Vec<_>>(),
            )
        };
        let shape = |shape: &ClusterShape| match shape {
            ClusterShape::Prefix { signature } => {
                let mut bytes = vec![0];
                bytes.extend(encode(signature));
                bytes
            }
            ClusterShape::Profile { columns } => {
                let mut bytes = vec![1];
                bytes.extend(encode(columns));
                bytes
            }
        };
        let repeated = repeated_outlier();
        let source = source_concentrated_outlier();
        let novelty = cluster_novelty();
        let surge = cluster_inflow_surge();
        let mut novelty_fields = encode(&(
            novelty.created_at,
            novelty.age_seconds,
            novelty.first_seen,
            novelty.outlier_rounds,
            novelty.cumulative,
            novelty.this_round,
            novelty.sources,
            &novelty.top_sources,
            novelty.truncated_related_ips,
        ));
        novelty_fields.extend(shape(&novelty.shape));
        novelty_fields.extend(representatives(&novelty.representatives));
        let mut surge_fields = encode(&(
            surge.inflow,
            surge.carried_inflow,
            surge.expected,
            surge.ratio,
            &surge.top_sources,
            surge.truncated_related_ips,
        ));
        surge_fields.extend(shape(&surge.shape));
        surge_fields.extend(representatives(&surge.representatives));
        let mut source_fields = encode(&(
            source.outliers,
            source.events,
            source.base_rate,
            source.distinct_shapes,
            &source.top_shapes,
            &source.top_destinations,
        ));
        source_fields.extend(representatives(&source.representatives));
        for (tag, detail, fields) in [
            (
                34_u8,
                Detail::RepeatedOutlier(repeated.clone()),
                encode(&(
                    &repeated.pattern,
                    repeated.first_seen,
                    repeated.rounds,
                    repeated.cumulative,
                    repeated.this_round,
                    repeated.sources,
                    &repeated.top_sources,
                    repeated.truncated_in_pattern,
                )),
            ),
            (
                35,
                Detail::SourceConcentratedOutlier(source.clone()),
                source_fields,
            ),
            (36, Detail::ClusterNovelty(novelty.clone()), novelty_fields),
            (37, Detail::ClusterInflowSurge(surge.clone()), surge_fields),
        ] {
            let mut expected = vec![tag];
            expected.extend(fields);
            if matches!(tag, 34 | 36 | 37) {
                expected.push(0);
            }
            assert_eq!(encode(&detail), expected, "{detail:?}");
            assert_eq!(decode::<Detail>(&expected), detail);
        }

        // The shared types, byte by byte.
        let representative = RepresentativeEvent {
            sensor: "s".to_string(),
            time: -1,
        };
        assert_eq!(encode(&representative), [1, b's', 1]);
        assert_eq!(decode::<RepresentativeEvent>(&[1, b's', 1]), representative);
        for (shape, bytes) in [
            (
                ClusterShape::Prefix {
                    signature: "ab".to_string(),
                },
                &[0, 2, b'a', b'b'][..],
            ),
            (
                ClusterShape::Profile {
                    columns: vec![("a".to_string(), "b".to_string())],
                },
                &[1, 1, 1, b'a', 1, b'b'][..],
            ),
            (
                ClusterShape::Profile {
                    columns: Vec::new(),
                },
                &[1, 0][..],
            ),
        ] {
            assert_eq!(encode(&shape), bytes, "{shape:?}");
            assert_eq!(decode::<ClusterShape>(bytes), shape);
        }
    }

    #[test]
    fn rule_likeness_appends_after_existing_detail_bytes() {
        use crate::types::rule_likeness::tests::{compared, member};
        let full = compared(vec![crate::types::RuleCandidate {
            matched_words: vec!["word".into()],
            matched_total: 1,
            members: vec![member()],
            members_total: 2,
            members_max_severity: Some("high".into()),
        }]);
        for likeness in [None, Some(full)] {
            let mut d = super::tests::repeated_outlier();
            let mut expected = encode(&(
                &d.pattern,
                &d.first_seen,
                &d.rounds,
                &d.cumulative,
                &d.this_round,
                &d.sources,
                &d.top_sources,
                &d.truncated_in_pattern,
            ));
            d.rule_likeness = likeness.clone();
            expected.extend(encode(&likeness));
            assert_eq!(encode(&d), expected);
            assert_eq!(decode::<RepeatedOutlierDetail>(&expected), d);
            let mut d = super::tests::cluster_novelty();
            let mut expected = encode(&(
                &d.created_at,
                &d.age_seconds,
                &d.first_seen,
                &d.outlier_rounds,
                &d.cumulative,
                &d.this_round,
                &d.sources,
                &d.top_sources,
                &d.truncated_related_ips,
                &d.shape,
                &d.representatives,
            ));
            d.rule_likeness = likeness.clone();
            expected.extend(encode(&likeness));
            assert_eq!(encode(&d), expected);
            assert_eq!(decode::<ClusterNoveltyDetail>(&expected), d);
            let mut d = super::tests::cluster_inflow_surge();
            let mut expected = encode(&(
                &d.inflow,
                &d.carried_inflow,
                &d.expected,
                &d.ratio,
                &d.top_sources,
                &d.truncated_related_ips,
                &d.shape,
                &d.representatives,
            ));
            d.rule_likeness = likeness.clone();
            expected.extend(encode(&likeness));
            assert_eq!(encode(&d), expected);
            assert_eq!(decode::<ClusterInflowSurgeDetail>(&expected), d);
            let mut d = super::tests::far_outlier();
            if let FarOutlierDetail::Prefix {
                nearest_cluster_id,
                nearest_signature,
                matched_tokens,
                prefix_len,
                diverged_token,
                pattern_count,
                truncated_in_pattern,
                rule_likeness,
            } = &mut d
            {
                let mut expected = vec![0];
                expected.extend(encode(&(
                    nearest_cluster_id,
                    nearest_signature,
                    matched_tokens,
                    prefix_len,
                    diverged_token,
                    pattern_count,
                    truncated_in_pattern,
                )));
                *rule_likeness = likeness.clone();
                expected.extend(encode(&likeness));
                assert_eq!(encode(&d), expected);
                assert_eq!(decode::<FarOutlierDetail>(&expected), d);
            }
        }
    }

    /// `Centroid` and `Joint` follow `Prefix`, whose tag stays 0, and each
    /// encodes its fields in declaration order.
    #[test]
    fn far_outlier_forms_append_after_prefix() {
        use super::tests::far_outlier_forms;
        let mut tags = Vec::new();
        for form in far_outlier_forms() {
            let (tag, fields) = match &form {
                FarOutlierDetail::Prefix {
                    nearest_cluster_id,
                    nearest_signature,
                    matched_tokens,
                    prefix_len,
                    diverged_token,
                    pattern_count,
                    truncated_in_pattern,
                    rule_likeness,
                } => (
                    0_u8,
                    encode(&(
                        nearest_cluster_id,
                        nearest_signature,
                        matched_tokens,
                        prefix_len,
                        diverged_token,
                        pattern_count,
                        truncated_in_pattern,
                        rule_likeness,
                    )),
                ),
                FarOutlierDetail::Centroid {
                    nearest_cluster_id,
                    distance,
                    eps,
                    top_columns,
                } => (1, encode(&(nearest_cluster_id, distance, eps, top_columns))),
                FarOutlierDetail::Joint {
                    nearest_cluster_id,
                    distance,
                    eps,
                    prefix_share,
                    numeric_share,
                    top_columns,
                } => (
                    2,
                    encode(&(
                        nearest_cluster_id,
                        distance,
                        eps,
                        prefix_share,
                        numeric_share,
                        top_columns,
                    )),
                ),
            };
            tags.push(tag);
            let mut expected = vec![tag];
            expected.extend(fields);
            assert_eq!(encode(&form), expected, "{form:?}");
            assert_eq!(decode::<FarOutlierDetail>(&expected), form);
            let mut wrapped = vec![18];
            wrapped.extend(&expected);
            let detail = Detail::FarOutlier(form);
            assert_eq!(encode(&detail), wrapped);
            assert_eq!(decode::<Detail>(&wrapped), detail);
        }
        assert_eq!(tags, [0, 0, 1, 1, 2, 2]);

        // Byte by byte, with no nearest cluster and no columns.
        let mut centroid = vec![18, 1, 0];
        centroid.extend(0.0_f64.to_le_bytes());
        centroid.extend(0.5_f64.to_le_bytes());
        centroid.push(0);
        let mut joint = vec![18, 2, 1, 7];
        joint.extend(1.0_f64.to_le_bytes());
        joint.extend(0.25_f64.to_le_bytes());
        joint.extend(1.0_f64.to_le_bytes());
        joint.extend(0.0_f64.to_le_bytes());
        joint.extend([1, 1, b'x']);
        joint.extend(1.0_f64.to_le_bytes());
        for (detail, bytes) in [
            (
                FarOutlierDetail::Centroid {
                    nearest_cluster_id: None,
                    distance: 0.0,
                    eps: 0.5,
                    top_columns: Vec::new(),
                },
                centroid,
            ),
            (
                FarOutlierDetail::Joint {
                    nearest_cluster_id: Some(7),
                    distance: 1.0,
                    eps: 0.25,
                    prefix_share: 1.0,
                    numeric_share: 0.0,
                    top_columns: vec![("x".to_string(), 1.0)],
                },
                joint,
            ),
        ] {
            let detail = Detail::FarOutlier(detail);
            assert_eq!(encode(&detail), bytes, "{detail:?}");
            assert_eq!(decode::<Detail>(&bytes), detail);
        }
    }

    #[test]
    fn clustering_events_round_trip_through_bincode() {
        use super::tests::{clustering_details, event_with, far_outlier_forms};
        let far_outliers = far_outlier_forms().into_iter().map(Detail::FarOutlier);
        for detail in clustering_details().into_iter().chain(far_outliers) {
            let event = event_with(detail);
            assert_eq!(event.validate(), Ok(()));
            assert_eq!(decode::<DetectionEvent>(&encode(&event)), event);
        }
    }

    #[test]
    fn shared_detection_events_include_connection_models() {
        let events: Vec<_> = crate::test::detection_events()
            .into_iter()
            .filter(|e| u32::from(e.detection_model) < 58)
            .collect();
        let last = &events[events.len() - 10..events.len() - 4];
        let expected = [
            (
                DetectionModel::PeriodicConnections,
                RawEventKind::Conn,
                EventCategory::CommandAndControl,
            ),
            (
                DetectionModel::LargeOutboundTransfer,
                RawEventKind::Conn,
                EventCategory::Exfiltration,
            ),
            (
                DetectionModel::NewDestinationUpload,
                RawEventKind::Conn,
                EventCategory::Exfiltration,
            ),
            (
                DetectionModel::RemoteExecutionFirstSeen,
                RawEventKind::DceRpc,
                EventCategory::LateralMovement,
            ),
            (
                DetectionModel::RemoteAdminFirstSeen,
                RawEventKind::Conn,
                EventCategory::LateralMovement,
            ),
            (
                DetectionModel::RemoteAdminFanOut,
                RawEventKind::DceRpc,
                EventCategory::LateralMovement,
            ),
        ];
        for (event, (model, kind, category)) in last.iter().zip(expected) {
            assert_eq!(event.detection_model, model);
            assert_eq!(event.raw_event_kind, kind);
            assert_eq!(event.category, Some(category));
            assert_eq!(event.validate(), Ok(()));
            assert!(matches!(
                event.target,
                Target::Subject {
                    primary: PrimarySubject::Host {
                        role: ThreatRole::Actor,
                        ..
                    },
                    ..
                }
            ));
            assert!((0.0..=1.0).contains(&event.score));
            let Target::Subject { window, .. } = &event.target else {
                unreachable!("the target was checked above");
            };
            assert!(
                window.end.as_nanosecond() - window.start.as_nanosecond() <= 86_400_000_000_000
            );
            let truncated = match &event.detail {
                Detail::PeriodicConnections(d) => d.truncated_related_ips,
                Detail::LargeOutboundTransfer(d) | Detail::NewDestinationUpload(d) => {
                    d.truncated_related_ips
                }
                Detail::RemoteExecutionFirstSeen(d)
                | Detail::RemoteAdminFirstSeen(d)
                | Detail::RemoteAdminFanOut(d) => d.truncated_related_ips,
                _ => unreachable!("only the six connection models are selected"),
            };
            assert_eq!(truncated, 0);
        }
        let Target::Subject { window, .. } = &last[1].target else {
            unreachable!("the target was checked above");
        };
        assert_eq!(window.start.as_nanosecond(), 518_400_000_000_000);
        assert_eq!(window.end.as_nanosecond(), 604_800_000_000_000);
        assert!(
            matches!(&last[0].detail, Detail::PeriodicConnections(d) if d.destination.name_source == DestinationNameSource::Tls)
        );
        assert!(
            matches!(&last[1].detail, Detail::LargeOutboundTransfer(d) if !d.daily_sent.is_empty())
        );
        assert!(
            matches!(&last[2].detail, Detail::NewDestinationUpload(d) if d.destination.name_source == DestinationNameSource::None)
        );
        assert!(
            matches!(&last[3].detail, Detail::RemoteExecutionFirstSeen(d) if !d.operations.is_empty())
        );
    }

    #[test]
    fn shared_detection_events_include_emerging_pattern() {
        let events: Vec<_> = crate::test::detection_events()
            .into_iter()
            .filter(|e| u32::from(e.detection_model) < 58)
            .collect();
        let last = events
            .iter()
            .find(|event| matches!(event.detail, Detail::EmergingPattern(_)))
            .expect("the batch contains an emerging pattern");
        let Detail::EmergingPattern(pattern) = &last.detail else {
            panic!("the selected event must be an EmergingPattern");
        };
        assert!(matches!(
            pattern.columns.first().map(|column| &column.value),
            Some(PatternValue::Same { .. })
        ));
        assert!(matches!(
            pattern.columns.get(1).map(|column| &column.value),
            Some(PatternValue::Range { .. })
        ));
        let Target::Subject {
            primary, window, ..
        } = &last.target
        else {
            panic!("the pattern must have a subject target");
        };
        assert!(matches!(primary, PrimarySubject::Cluster { .. }));
        assert_eq!(last.time, window.start);
        assert_eq!(
            last.sensor.as_deref(),
            pattern
                .representatives
                .first()
                .map(|event| event.sensor.as_str())
        );
        assert_eq!(last.category, None);
    }

    #[test]
    fn shared_detection_events_are_valid_and_carry_window_outlier() {
        let events: Vec<_> = crate::test::detection_events()
            .into_iter()
            .filter(|e| u32::from(e.detection_model) < 58)
            .collect();
        for (index, event) in events.iter().enumerate() {
            assert_eq!(
                event.validate().is_err(),
                index == crate::test::INVALID_DETECTION_EVENT,
                "{index}: {event:?}"
            );
        }
        let pcap_truncated: Vec<_> = events
            .iter()
            .filter_map(|event| match &event.detail {
                Detail::WindowOutlier(detail) => Some(detail.pcap_truncated.is_some()),
                _ => None,
            })
            .collect();
        assert_eq!(pcap_truncated, [true, false]);

        // The two events before the emerging pattern name a capture channel,
        // one with a channel tag and one without. Both name a sensor and
        // cover raw events.
        let channels: Vec<_> = events
            .iter()
            .enumerate()
            .filter_map(|(index, event)| Some((index, event.origin.as_ref()?.channel_vlan)))
            .collect();
        assert_eq!(
            channels,
            [(events.len() - 13, Some(100)), (events.len() - 12, None)]
        );
        for (index, _) in channels {
            assert_eq!(events[index].sensor.as_deref(), Some("sensor-1"));
            assert!(matches!(events[index].target, Target::Subject { .. }));
        }

        // Only the tagged one of them and the two scenario events before them
        // have a site among the earlier events; all six connection models do too.
        let sites: Vec<_> = events
            .iter()
            .enumerate()
            .filter_map(|(index, event)| Some((index, event.site.as_deref()?)))
            .collect();
        assert_eq!(
            sites,
            [15, 14, 13, 10, 9, 8, 7, 6, 5].map(|from_end| (events.len() - from_end, "seoul"))
        );

        // The removed LDAP event was the only sensor subject in the batch.
        let mut subjects = Vec::new();
        for event in &events {
            if let Target::Subject { primary, .. } = &event.target {
                let index = encode(primary).first().copied();
                if !subjects.contains(&index) {
                    subjects.push(index);
                }
            }
        }
        subjects.sort_unstable();
        assert_eq!(subjects, [Some(0), Some(1), Some(3), Some(4)]);
        assert!(matches!(
            events.get(crate::test::RELEASED_DETECTION_EVENTS),
            Some(DetectionEvent {
                target: Target::Subject {
                    primary: PrimarySubject::Endpoint { .. },
                    ..
                },
                ..
            })
        ));

        // Every detail variant appears, by its encoded tag; the three signature
        // events, two ARP/DHCP events, three indicator/agentic events, six
        // host events, four raw-event clustering events, two endpoint
        // verdict/binary events and four time-series events follow it, then a
        // time-of-week deviation of a customer network, the two scenario events
        // and the two watchlist events that name a capture channel, then the
        // emerging pattern.
        let mut tags: Vec<_> = events
            .iter()
            .map(|event| encode(&event.detail).first().copied())
            .collect();
        let appended = tags.split_off(crate::test::RELEASED_DETECTION_EVENTS + 1);
        assert_eq!(
            appended,
            (20..44)
                .chain([42, 44, 45, 0, 0, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56])
                .map(Some)
                .collect::<Vec<_>>()
        );
        tags.extend(appended);
        tags.sort_unstable();
        tags.dedup();
        assert_eq!(tags, (0..57).map(Some).collect::<Vec<_>>());
        assert_eq!(tags.len(), TABLE.len() - 10);
    }

    /// The time-series details are declared after every existing variant, in
    /// model order, and each struct encodes its fields in declaration order.
    #[test]
    #[allow(clippy::too_many_lines)] // One expected field encoding per time-series detail.
    fn time_series_details_append_after_every_existing_variant() {
        use super::tests::{
            time_of_week_deviation, time_series_first_seen, window_cluster_novelty,
            window_cluster_shift,
        };
        let id = |tag: u8| {
            let mut bytes = vec![tag, 11];
            bytes.extend(b"7/192.0.2.9");
            bytes.extend(NANOS_BYTES);
            bytes
        };
        let top_slots = || {
            let mut bytes = vec![3];
            for (offset, value, centroid_value) in [
                (0, 1.0_f64, 0.5_f64),
                (60_000_000_000, 40.0, 2.0),
                (120_000_000_000, 0.0, 3.25),
            ] {
                bytes.extend(encode(&(NANOS + offset)));
                bytes.extend(value.to_le_bytes());
                bytes.extend(centroid_value.to_le_bytes());
            }
            bytes
        };
        let f = |value: f64| value.to_le_bytes();

        let mut novelty = id(40);
        novelty.push(5);
        novelty.extend(f(3.0));
        novelty.extend(f(1.5));
        novelty.extend([6, 2]);
        novelty.extend(top_slots());
        novelty.extend([4, 3, 1, 250]);
        let mut novelty_none = id(40);
        novelty_none.push(5);
        novelty_none.extend(f(3.0));
        novelty_none.extend(f(1.5));
        novelty_none.extend([6, 2, 0, 4, 3, 0]);

        let mut shift = id(41);
        shift.extend([5, 12, 14, 1, 8]);
        shift.extend(f(2.5));
        shift.extend(top_slots());
        shift.extend([3, 1, 250, 0]);
        let mut shift_none = id(41);
        shift_none.extend([5, 12, 14, 0]);
        shift_none.extend(f(2.5));
        shift_none.extend([0, 3, 0, 0]);

        let deviation_head = |basis: u8, history: u8| {
            let mut bytes = id(42);
            bytes.extend([basis, history, 3]);
            bytes.extend(f(40.0));
            bytes.extend(f(2.0));
            bytes.extend(f(1.0));
            bytes.extend(f(0.5));
            bytes
        };
        let mut deviation = deviation_head(0, 0);
        deviation.push(2);
        for (offset, value, score) in [(0, 40.0, 12.5), (60_000_000_000, 30.0, 8.0)] {
            deviation.extend(encode(&(NANOS + offset)));
            deviation.extend(f(value));
            deviation.extend(f(2.0));
            deviation.extend(f(score));
        }
        deviation.extend([5, 1]);
        deviation.extend(f(900.0));
        deviation.extend(f(400.0));
        deviation.extend(f(300.0));
        deviation.push(1);
        deviation.extend(f(6.0));
        deviation.extend([7, 3, 1, 250, 0, 0]);
        let mut deviation_unscored = deviation_head(1, 1);
        deviation_unscored.extend([0, 5, 1]);
        deviation_unscored.extend(f(900.0));
        deviation_unscored.extend(f(400.0));
        deviation_unscored.extend(f(300.0));
        deviation_unscored.extend([0, 7, 3, 0, 0, 0]);
        let mut deviation_without_total = deviation_head(0, 0);
        deviation_without_total.extend([0, 5, 0, 7, 3, 1, 250, 0, 0]);

        let mut first_seen = id(43);
        first_seen.push(1);
        first_seen.extend(encode(&(NANOS - 1_728_000_000_000_000)));
        first_seen.push(19);
        first_seen.extend(encode(&(NANOS + 60_000_000_000)));
        first_seen.push(4);
        first_seen.extend(f(12.0));
        first_seen.extend([2, 3, 1, 250, 0]);
        let mut first_seen_none = id(43);
        first_seen_none.extend([0, 19]);
        first_seen_none.extend(encode(&(NANOS + 60_000_000_000)));
        first_seen_none.push(4);
        first_seen_none.extend(f(12.0));
        first_seen_none.extend([2, 3, 0, 0]);

        let mut unscored = time_of_week_deviation();
        unscored.basis = DeviationBasis::DayTotal;
        unscored.history = DeviationHistory::WeekdayOrWeekend;
        unscored.slots = Vec::new();
        unscored.pcap_truncated = None;
        if let Some(total) = &mut unscored.day_total {
            total.score = None;
        }
        for (detail, bytes) in [
            (
                Detail::WindowClusterNovelty(window_cluster_novelty()),
                novelty,
            ),
            (
                Detail::WindowClusterNovelty(WindowClusterNoveltyDetail {
                    top_slots: Vec::new(),
                    pcap_truncated: None,
                    ..window_cluster_novelty()
                }),
                novelty_none,
            ),
            (Detail::WindowClusterShift(window_cluster_shift()), shift),
            (
                Detail::WindowClusterShift(WindowClusterShiftDetail {
                    current_cluster_id: None,
                    top_slots: Vec::new(),
                    pcap_truncated: None,
                    ..window_cluster_shift()
                }),
                shift_none,
            ),
            (
                Detail::TimeOfWeekDeviation(time_of_week_deviation()),
                deviation,
            ),
            (Detail::TimeOfWeekDeviation(unscored), deviation_unscored),
            (
                Detail::TimeOfWeekDeviation(TimeOfWeekDeviationDetail {
                    slots: Vec::new(),
                    day_total: None,
                    ..time_of_week_deviation()
                }),
                deviation_without_total,
            ),
            (
                Detail::TimeSeriesFirstSeen(time_series_first_seen()),
                first_seen,
            ),
            (
                Detail::TimeSeriesFirstSeen(TimeSeriesFirstSeenDetail {
                    last_seen: None,
                    pcap_truncated: None,
                    ..time_series_first_seen()
                }),
                first_seen_none,
            ),
        ] {
            assert_eq!(encode(&detail), bytes, "{detail:?}");
            assert_eq!(decode::<Detail>(&bytes), detail);
        }
    }

    /// The device history is the last bytes of the three details, after the
    /// bytes of the earlier layout, but for the `range_changed` of a
    /// [`TimeOfWeekDeviationDetail`].
    #[test]
    fn device_history_is_a_trailing_field_of_three_details() {
        use super::tests::details_with_device_history;
        let history = DeviceHistory {
            other_ips: vec![
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)),
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 8)),
            ],
            other_ip_count: 300,
            shared_adapter: true,
        };
        #[rustfmt::skip]
        let history_bytes = [
            1, 2, // Some, two other IPs
            0, 192, 0, 2, 7, 0, 192, 0, 2, 8,
            0xfb, 0x2c, 0x01, 1, // 300, shared adapter
        ];
        for (with, without) in details_with_device_history(Some(&history))
            .into_iter()
            .zip(details_with_device_history(None))
        {
            let range_changed = matches!(with, Detail::TimeOfWeekDeviation(_)).then_some(0);
            let mut bytes = encode(&without);
            if range_changed.is_some() {
                assert_eq!(bytes.pop(), range_changed);
            }
            assert_eq!(bytes.pop(), Some(0));
            bytes.extend(history_bytes);
            bytes.extend(range_changed);
            assert_eq!(encode(&with), bytes, "{with:?}");
            assert_eq!(decode::<Detail>(&bytes), with);
        }
    }

    /// `range_changed` is the last bytes of the detail, and only one byte when
    /// it is `None`.
    #[test]
    fn range_changed_is_the_last_field_of_the_deviation_detail() {
        use super::tests::time_of_week_deviation;
        let without = time_of_week_deviation();
        let bytes = encode(&without);
        let (last, earlier) = bytes.split_last().expect("the detail has bytes");
        assert_eq!(*last, 0);
        assert_eq!(decode::<TimeOfWeekDeviationDetail>(&bytes), without);
        for (nanos, nanos_bytes) in [
            (NANOS, NANOS_BYTES.to_vec()),
            (WIDE_NANOS, WIDE_NANOS_BYTES.to_vec()),
        ] {
            let with = TimeOfWeekDeviationDetail {
                range_changed: Some(at(nanos)),
                ..without.clone()
            };
            let mut expected = earlier.to_vec();
            expected.push(1);
            expected.extend(nanos_bytes);
            assert_eq!(encode(&with), expected);
            assert_eq!(decode::<TimeOfWeekDeviationDetail>(&expected), with);
        }
    }

    /// The scenario details are declared after every existing variant, in model
    /// order, and the struct and its enums encode in declaration order.
    #[test]
    fn scenario_details_append_after_every_existing_variant() {
        use super::tests::{scenario_details, scenario_match};
        let mut fields = vec![16];
        fields.extend(1..=16);
        fields.extend([3, 1, b's', 2, 1, 10]);
        fields.extend(b"orig_bytes");
        fields.extend([2, 60, 100, 200, 1, 5, 6, 0]);
        for (tag, detail) in [44_u8, 45]
            .into_iter()
            .zip(scenario_details(&scenario_match()))
        {
            let mut expected = vec![tag];
            expected.extend(&fields);
            assert_eq!(encode(&detail), expected, "{detail:?}");
            assert_eq!(decode::<Detail>(&expected), detail);
        }
        for (tag, method, group_by) in [
            (0_u8, ScenarioMethod::EventCount, ScenarioGroupBy::Source),
            (1, ScenarioMethod::ValueCount, ScenarioGroupBy::Destination),
            (2, ScenarioMethod::ValueSum, ScenarioGroupBy::Pair),
        ] {
            assert_eq!(encode(&method), [tag]);
            assert_eq!(encode(&group_by), [tag]);
        }
    }

    #[test]
    fn scenario_details_and_events_round_trip_through_bincode() {
        use super::tests::{event_with, scenario_details, scenario_match_variants};
        for detail in scenario_match_variants() {
            for detail in scenario_details(&detail) {
                let event = event_with(detail);
                assert_eq!(event.validate(), Ok(()));
                assert_eq!(decode::<DetectionEvent>(&encode(&event)), event);
            }
        }
    }

    #[test]
    fn network_detections_round_trip_through_bincode() {
        use super::tests::{network_deviations, network_event};
        for name in ["office", "본사 1층/A(동)"] {
            for detail in network_deviations(name) {
                let event = network_event(name, detail);
                assert_eq!(event.validate(), Ok(()));
                assert_eq!(decode::<DetectionEvent>(&encode(&event)), event);
            }
        }
    }

    #[test]
    fn time_series_times_encode_as_nanosecond_i128() {
        use super::tests::{
            time_of_week_deviation, time_series_first_seen, window_cluster_novelty,
            window_cluster_shift,
        };
        let mut novelty = window_cluster_novelty();
        novelty.window_start = at(WIDE_NANOS);
        novelty.top_slots.truncate(1);
        novelty.top_slots[0].slot_start = at(WIDE_NANOS);
        let mut shift = window_cluster_shift();
        shift.window_start = at(WIDE_NANOS);
        shift.top_slots.truncate(1);
        shift.top_slots[0].slot_start = at(WIDE_NANOS);
        let mut deviation = time_of_week_deviation();
        deviation.window_start = at(WIDE_NANOS);
        deviation.slots.truncate(1);
        deviation.slots[0].slot_start = at(WIDE_NANOS);
        deviation.range_changed = Some(at(WIDE_NANOS));
        let mut first_seen = time_series_first_seen();
        first_seen.window_start = at(WIDE_NANOS);
        first_seen.last_seen = Some(at(WIDE_NANOS));
        first_seen.first_slot = at(WIDE_NANOS);
        for (detail, count) in [
            (Detail::WindowClusterNovelty(novelty), 2),
            (Detail::WindowClusterShift(shift), 2),
            (Detail::TimeOfWeekDeviation(deviation), 3),
            (Detail::TimeSeriesFirstSeen(first_seen), 3),
        ] {
            let bytes = encode(&detail);
            let found = bytes
                .windows(WIDE_NANOS_BYTES.len())
                .filter(|window| *window == WIDE_NANOS_BYTES)
                .count();
            assert_eq!(found, count, "{detail:?}");
            assert_eq!(decode::<Detail>(&bytes), detail);
        }
    }

    #[test]
    fn last_seen_encodes_as_jiff_optional_nanosecond() {
        #[derive(Serialize)]
        struct Jiff {
            #[serde(with = "jiff::fmt::serde::timestamp::nanosecond::optional")]
            last_seen: Option<jiff::Timestamp>,
        }
        #[derive(Debug, PartialEq, Serialize, Deserialize)]
        struct Ours {
            #[serde(
                serialize_with = "jiff::fmt::serde::timestamp::nanosecond::optional::serialize",
                deserialize_with = "deserialize_optional_nanosecond"
            )]
            last_seen: Option<jiff::Timestamp>,
        }
        for last_seen in [
            None,
            Some(at(NANOS)),
            Some(at(WIDE_NANOS)),
            Some(at(-WIDE_NANOS)),
        ] {
            let ours = Ours { last_seen };
            let jiff = Jiff { last_seen };
            assert_eq!(encode(&ours), encode(&jiff));
            assert_eq!(decode::<Ours>(&encode(&ours)), ours);
            let json = serde_json::to_string(&ours).expect("serializes");
            assert_eq!(json, serde_json::to_string(&jiff).expect("serializes"));
            assert_eq!(
                serde_json::from_str::<Ours>(&json).expect("deserializes"),
                ours
            );
        }
        let mut wide = vec![1];
        wide.extend(WIDE_NANOS_BYTES);
        assert_eq!(
            encode(&Ours {
                last_seen: Some(at(WIDE_NANOS))
            }),
            wide
        );
        assert_eq!(encode(&Ours { last_seen: None }), [0]);
    }

    #[test]
    fn time_series_details_and_events_round_trip_through_bincode() {
        use super::tests::{event_with, time_series_detail_variants};
        for detail in time_series_detail_variants() {
            assert_eq!(decode::<Detail>(&encode(&detail)), detail);
            let event = event_with(detail);
            assert_eq!(event.validate(), Ok(()));
            assert_eq!(decode::<DetectionEvent>(&encode(&event)), event);
        }
    }

    #[test]
    fn window_outlier_events_round_trip_through_bincode() {
        for detail in window_outlier_variants() {
            let event = window_outlier_event(detail);
            assert_eq!(event.validate(), Ok(()));
            assert_eq!(decode::<DetectionEvent>(&encode(&event)), event);
        }
    }

    #[test]
    fn decoding_does_not_validate() {
        let event = DetectionEvent {
            time: at(NANOS),
            sensor: None,
            detection_model: DetectionModel::PortScan,
            raw_event_kind: RawEventKind::Conn,
            category: None,
            target: Target::Subject {
                primary: PrimarySubject::Sensor,
                related_ips: Vec::new(),
                window: TimeWindow {
                    start: at(NANOS + 1),
                    end: at(NANOS),
                },
            },
            score: f64::INFINITY,
            detail: Detail::DnsCovertChannel,
            origin: None,
            site: None,
        };
        assert!(event.validate().is_err());
        assert_eq!(decode::<DetectionEvent>(&encode(&event)), event);
    }
}

#[cfg(test)]
mod connection_tests {
    use super::*;

    fn forms() -> Vec<Detail> {
        let filled = super::tests::connection_details();
        let mut empty = filled.clone();
        for detail in &mut empty {
            match detail {
                Detail::PeriodicConnections(d) => d.destination.ports.clear(),
                Detail::LargeOutboundTransfer(d) | Detail::NewDestinationUpload(d) => {
                    d.destination.ports.clear();
                    d.daily_sent.clear();
                }
                Detail::RemoteExecutionFirstSeen(d)
                | Detail::RemoteAdminFirstSeen(d)
                | Detail::RemoteAdminFanOut(d) => {
                    d.channels.clear();
                    d.ports.clear();
                    d.operations.clear();
                    d.uploaded_file = None;
                }
                _ => unreachable!(),
            }
        }
        for source in [
            DestinationNameSource::Tls,
            DestinationNameSource::Http,
            DestinationNameSource::Dns,
            DestinationNameSource::None,
        ] {
            for mut detail in filled.clone() {
                match &mut detail {
                    Detail::PeriodicConnections(d) => d.destination.name_source = source,
                    Detail::LargeOutboundTransfer(d) | Detail::NewDestinationUpload(d) => {
                        d.destination.name_source = source;
                    }
                    _ => (),
                }
                empty.push(detail);
            }
        }
        for basis in [TransferBasis::Hour, TransferBasis::Day, TransferBasis::Week] {
            for mut detail in filled.clone() {
                if let Detail::LargeOutboundTransfer(d) | Detail::NewDestinationUpload(d) =
                    &mut detail
                {
                    d.basis = basis;
                    empty.push(detail);
                }
            }
        }
        for interface in [
            RemoteInterface::ServiceControl,
            RemoteInterface::TaskScheduler,
            RemoteInterface::Wmi,
            RemoteInterface::LegacyTask,
            RemoteInterface::RemoteRegistry,
        ] {
            for action in [
                RemoteAction::Create,
                RemoteAction::Start,
                RemoteAction::Change,
                RemoteAction::Execute,
            ] {
                for mut detail in filled.clone() {
                    if let Detail::RemoteExecutionFirstSeen(d)
                    | Detail::RemoteAdminFirstSeen(d)
                    | Detail::RemoteAdminFanOut(d) = &mut detail
                    {
                        d.channels = vec![
                            RemoteAdminChannel::WinRm,
                            RemoteAdminChannel::Rdp,
                            RemoteAdminChannel::Ssh,
                            RemoteAdminChannel::RemoteExecution,
                            RemoteAdminChannel::AdminShare,
                            RemoteAdminChannel::EncryptedSmb,
                        ];
                        d.uploaded_file = Some(r"Windows\new-tool.exe".into());
                        d.operations = vec![RemoteOperation {
                            interface,
                            opnum: 17,
                            action,
                            technique: "T1569.002".into(),
                        }];
                        empty.push(detail);
                    }
                }
            }
        }
        empty.extend(filled);
        empty
    }

    fn round_trip<T: Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug>(
        value: &T,
    ) {
        let json = serde_json::to_vec(value).expect("valid test value");
        assert_eq!(
            &serde_json::from_slice::<T>(&json).expect("valid test value"),
            value
        );
        #[cfg(any(feature = "client", feature = "server"))]
        {
            let bytes = encode(value);
            let (decoded, used): (T, usize) =
                bincode::serde::decode_from_slice(&bytes, bincode::config::standard())
                    .expect("valid test value");
            assert_eq!(&decoded, value);
            assert_eq!(used, bytes.len());
        }
    }

    #[test]
    fn empty_and_filled_connection_details_round_trip() {
        for detail in forms() {
            round_trip(&detail);
        }
    }

    #[cfg(any(feature = "client", feature = "server"))]
    fn encode<T: Serialize + ?Sized>(value: &T) -> Vec<u8> {
        bincode::serde::encode_to_vec(value, bincode::config::standard()).expect("valid test value")
    }

    #[cfg(any(feature = "client", feature = "server"))]
    fn destination_bytes(d: &Destination) -> Vec<u8> {
        let mut bytes = encode(&d.name);
        bytes.extend(encode(&match d.name_source {
            DestinationNameSource::Tls => 0_u32,
            DestinationNameSource::Http => 1,
            DestinationNameSource::Dns => 2,
            DestinationNameSource::None => 3,
        }));
        bytes.extend(encode(&(
            &d.ports,
            d.internal_hosts,
            d.internal_share,
            d.first_seen,
        )));
        assert_eq!(encode(d), bytes);
        bytes
    }

    #[cfg(any(feature = "client", feature = "server"))]
    fn operation_bytes(o: &RemoteOperation) -> Vec<u8> {
        let mut bytes = encode(&match o.interface {
            RemoteInterface::ServiceControl => 0_u32,
            RemoteInterface::TaskScheduler => 1,
            RemoteInterface::Wmi => 2,
            RemoteInterface::LegacyTask => 3,
            RemoteInterface::RemoteRegistry => 4,
        });
        bytes.extend(encode(&o.opnum));
        bytes.extend(encode(&match o.action {
            RemoteAction::Create => 0_u32,
            RemoteAction::Start => 1,
            RemoteAction::Change => 2,
            RemoteAction::Execute => 3,
        }));
        bytes.extend(encode(&o.technique));
        assert_eq!(encode(o), bytes);
        bytes
    }

    #[cfg(any(feature = "client", feature = "server"))]
    #[test]
    #[allow(clippy::too_many_lines)] // Independently specifies all six wire layouts.
    fn connection_fields_and_nested_types_keep_wire_order() {
        for detail in forms() {
            let mut bytes = match &detail {
                Detail::PeriodicConnections(d) => {
                    let mut b = destination_bytes(&d.destination);
                    b.extend(encode(&(
                        d.port,
                        d.proto,
                        d.check_ins,
                        d.median_interval_secs,
                        d.dispersion,
                        d.median_sent_bytes,
                        d.sent_dispersion,
                        d.active_hours,
                        d.unanswered_share,
                        d.other_hosts,
                        d.repeated,
                        d.suppressed_detections,
                        d.truncated_related_ips,
                    )));
                    assert_eq!(encode(d), b);
                    b
                }
                Detail::LargeOutboundTransfer(d) | Detail::NewDestinationUpload(d) => {
                    let mut b = encode(&match d.basis {
                        TransferBasis::Hour => 0_u32,
                        TransferBasis::Day => 1,
                        TransferBasis::Week => 2,
                    });
                    b.extend(destination_bytes(&d.destination));
                    b.extend(encode(&(
                        d.sent_bytes,
                        d.received_bytes,
                        &d.daily_sent,
                        d.previous_daily_max,
                        d.host_daily_max,
                        d.other_uploading_hosts,
                        d.host_first_seen,
                        d.repeated,
                        d.suppressed_detections,
                        d.truncated_related_ips,
                    )));
                    assert_eq!(encode(d), b);
                    b
                }
                Detail::RemoteExecutionFirstSeen(d)
                | Detail::RemoteAdminFirstSeen(d)
                | Detail::RemoteAdminFanOut(d) => {
                    let mut b = encode(&u64::try_from(d.channels.len()).expect("valid test value"));
                    for c in &d.channels {
                        b.extend(encode(&match c {
                            RemoteAdminChannel::WinRm => 0_u32,
                            RemoteAdminChannel::Rdp => 1,
                            RemoteAdminChannel::Ssh => 2,
                            RemoteAdminChannel::RemoteExecution => 3,
                            RemoteAdminChannel::AdminShare => 4,
                            RemoteAdminChannel::EncryptedSmb => 5,
                        }));
                    }
                    b.extend(encode(&d.ports));
                    b.extend(encode(
                        &u64::try_from(d.operations.len()).expect("valid test value"),
                    ));
                    for o in &d.operations {
                        b.extend(operation_bytes(o));
                    }
                    b.extend(encode(&(
                        d.new_targets,
                        d.usual_targets,
                        d.previous_max,
                        d.source_first_seen,
                        d.target_limit_reached,
                        &d.uploaded_file,
                        d.repeated,
                        d.suppressed_detections,
                        d.truncated_related_ips,
                    )));
                    assert_eq!(encode(d), b);
                    b
                }
                _ => unreachable!(),
            };
            let tag = match detail {
                Detail::PeriodicConnections(_) => 47,
                Detail::LargeOutboundTransfer(_) => 48,
                Detail::NewDestinationUpload(_) => 49,
                Detail::RemoteExecutionFirstSeen(_) => 50,
                Detail::RemoteAdminFirstSeen(_) => 51,
                Detail::RemoteAdminFanOut(_) => 52,
                _ => unreachable!(),
            };
            bytes.insert(0, tag);
            assert_eq!(encode(&detail), bytes);
            assert_eq!(encode(&detail.detection_model()), [tag + 1]);
        }
        assert!(
            bincode::serde::decode_from_slice::<Detail, _>(&[64], bincode::config::standard())
                .is_err()
        );
    }
    #[test]
    fn destinationnamesource_variants_keep_tags_and_round_trip() {
        for (tag, value) in [
            (0_u8, DestinationNameSource::Tls),
            (1_u8, DestinationNameSource::Http),
            (2_u8, DestinationNameSource::Dns),
            (3_u8, DestinationNameSource::None),
        ] {
            round_trip(&value);
            assert!(
                serde_json::to_string(&value)
                    .expect("valid test value")
                    .contains(match value {
                        DestinationNameSource::Tls => "Tls",
                        DestinationNameSource::Http => "Http",
                        DestinationNameSource::Dns => "Dns",
                        DestinationNameSource::None => "None",
                    })
            );
            #[cfg(any(feature = "client", feature = "server"))]
            assert_eq!(encode(&value), [tag]);
            #[cfg(not(any(feature = "client", feature = "server")))]
            let _ = tag;
        }
    }
    #[test]
    fn transferbasis_variants_keep_tags_and_round_trip() {
        for (tag, value) in [
            (0_u8, TransferBasis::Hour),
            (1_u8, TransferBasis::Day),
            (2_u8, TransferBasis::Week),
        ] {
            round_trip(&value);
            assert!(
                serde_json::to_string(&value)
                    .expect("valid test value")
                    .contains(match value {
                        TransferBasis::Hour => "Hour",
                        TransferBasis::Day => "Day",
                        TransferBasis::Week => "Week",
                    })
            );
            #[cfg(any(feature = "client", feature = "server"))]
            assert_eq!(encode(&value), [tag]);
            #[cfg(not(any(feature = "client", feature = "server")))]
            let _ = tag;
        }
    }
    #[test]
    fn remoteadminchannel_variants_keep_tags_and_round_trip() {
        for (tag, value) in [
            (0_u8, RemoteAdminChannel::WinRm),
            (1_u8, RemoteAdminChannel::Rdp),
            (2_u8, RemoteAdminChannel::Ssh),
            (3_u8, RemoteAdminChannel::RemoteExecution),
            (4_u8, RemoteAdminChannel::AdminShare),
            (5_u8, RemoteAdminChannel::EncryptedSmb),
        ] {
            round_trip(&value);
            assert!(
                serde_json::to_string(&value)
                    .expect("valid test value")
                    .contains(match value {
                        RemoteAdminChannel::WinRm => "WinRm",
                        RemoteAdminChannel::Rdp => "Rdp",
                        RemoteAdminChannel::Ssh => "Ssh",
                        RemoteAdminChannel::RemoteExecution => "RemoteExecution",
                        RemoteAdminChannel::AdminShare => "AdminShare",
                        RemoteAdminChannel::EncryptedSmb => "EncryptedSmb",
                    })
            );
            #[cfg(any(feature = "client", feature = "server"))]
            assert_eq!(encode(&value), [tag]);
            #[cfg(not(any(feature = "client", feature = "server")))]
            let _ = tag;
        }
    }
    #[test]
    fn remoteinterface_variants_keep_tags_and_round_trip() {
        for (tag, value) in [
            (0_u8, RemoteInterface::ServiceControl),
            (1_u8, RemoteInterface::TaskScheduler),
            (2_u8, RemoteInterface::Wmi),
            (3_u8, RemoteInterface::LegacyTask),
            (4_u8, RemoteInterface::RemoteRegistry),
        ] {
            round_trip(&value);
            assert!(
                serde_json::to_string(&value)
                    .expect("valid test value")
                    .contains(match value {
                        RemoteInterface::ServiceControl => "ServiceControl",
                        RemoteInterface::TaskScheduler => "TaskScheduler",
                        RemoteInterface::Wmi => "Wmi",
                        RemoteInterface::LegacyTask => "LegacyTask",
                        RemoteInterface::RemoteRegistry => "RemoteRegistry",
                    })
            );
            #[cfg(any(feature = "client", feature = "server"))]
            assert_eq!(encode(&value), [tag]);
            #[cfg(not(any(feature = "client", feature = "server")))]
            let _ = tag;
        }
    }
    #[test]
    fn remoteaction_variants_keep_tags_and_round_trip() {
        for (tag, value) in [
            (0_u8, RemoteAction::Create),
            (1_u8, RemoteAction::Start),
            (2_u8, RemoteAction::Change),
            (3_u8, RemoteAction::Execute),
        ] {
            round_trip(&value);
            assert!(
                serde_json::to_string(&value)
                    .expect("valid test value")
                    .contains(match value {
                        RemoteAction::Create => "Create",
                        RemoteAction::Start => "Start",
                        RemoteAction::Change => "Change",
                        RemoteAction::Execute => "Execute",
                    })
            );
            #[cfg(any(feature = "client", feature = "server"))]
            assert_eq!(encode(&value), [tag]);
            #[cfg(not(any(feature = "client", feature = "server")))]
            let _ = tag;
        }
    }
}

#[cfg(all(test, any(feature = "client", feature = "server")))]
mod credential_logon_tests {
    use super::*;

    fn encode(value: &impl Serialize) -> Vec<u8> {
        bincode::serde::encode_to_vec(value, bincode::config::standard())
            .expect("valid test fixture")
    }

    fn round_trip(detail: &Detail) {
        let bytes = encode(detail);
        let (decoded, used): (Detail, usize) =
            bincode::serde::decode_from_slice(&bytes, bincode::config::standard())
                .expect("valid test fixture");
        assert_eq!(&decoded, detail);
        assert_eq!(used, bytes.len());
        let json = serde_json::to_string(detail).expect("valid test fixture");
        assert_eq!(
            &serde_json::from_str::<Detail>(&json).expect("valid test fixture"),
            detail
        );
        assert_eq!(detail.time_series_id(), None);
    }

    #[test]
    fn shared_logon_events_follow_producer_contracts() {
        let mut events: Vec<_> = crate::test::detection_events()
            .into_iter()
            .filter(|event| {
                matches!(
                    event.detail,
                    Detail::ListedAddressLogon(_) | Detail::RoastedAccountLogon(_)
                )
            })
            .collect();
        let roasted = events
            .pop()
            .expect("the last logon fixture is a roasted logon");
        let mut listed = events
            .pop()
            .expect("the preceding fixture is a listed logon");
        let Detail::ListedAddressLogon(detail) = &listed.detail else {
            panic!("the listed logon must precede the roasted logon");
        };
        assert_eq!(listed.category, Some(EventCategory::InitialAccess));
        assert_eq!(listed.raw_event_kind, RawEventKind::WindowsEventLog);
        assert_eq!(listed.score, detail.sources.first().unwrap().list_score);
        let Target::Subject {
            primary,
            related_ips,
            window,
        } = &listed.target
        else {
            panic!("a listed logon has a subject target");
        };
        assert!(matches!(
            primary,
            PrimarySubject::Endpoint {
                role: ThreatRole::Target,
                ..
            }
        ));
        assert_eq!(listed.time, window.end);
        assert_eq!(
            window.start.as_nanosecond(),
            i128::from(detail.sources.first().unwrap().first_time)
        );
        assert_eq!(related_ips.len(), detail.sources.len());
        for (related, source) in related_ips.iter().zip(&detail.sources) {
            assert_eq!(related.ip, source.ip);
            assert_eq!(related.role, EndpointRole::Source);
        }
        if let Detail::ListedAddressLogon(detail) = &mut listed.detail {
            detail.logon_kind = LogonKind::Ssh;
        }
        listed.raw_event_kind = RawEventKind::Journald;
        assert_eq!(listed.validate(), Ok(()));
        round_trip(&listed.detail);

        let Detail::RoastedAccountLogon(detail) = &roasted.detail else {
            panic!("the last fixture must be a roasted logon");
        };
        assert_eq!(roasted.category, Some(EventCategory::LateralMovement));
        assert_eq!(roasted.raw_event_kind, RawEventKind::WindowsEventLog);
        let Target::Subject {
            primary,
            related_ips,
            window,
        } = &roasted.target
        else {
            panic!("a roasted logon has a subject target");
        };
        assert!(matches!(
            primary,
            PrimarySubject::Host {
                role: ThreatRole::Actor,
                ..
            }
        ));
        assert_eq!(related_ips.as_slice(), []);
        assert_eq!(roasted.time, window.end);
        assert_eq!(window.start.as_nanosecond(), i128::from(detail.first_time));
        assert_eq!(window.end.as_nanosecond(), i128::from(detail.last_time));
        assert!(
            detail
                .endpoint_ids
                .iter()
                .any(|id| roasted.sensor.as_deref() == Some(id.to_string().as_str()))
        );
        for windows in [false, true] {
            for kerberos in [false, true] {
                let mut detail = detail.clone();
                detail.logons_by_kind.windows =
                    windows.then(|| detail.logons_by_kind.windows.take().unwrap());
                detail.logons_by_kind.kerberos =
                    kerberos.then(|| detail.logons_by_kind.kerberos.take().unwrap());
                round_trip(&Detail::RoastedAccountLogon(detail));
            }
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)] // Pins each nested field independently in one wire-contract test.
    fn credential_details_round_trip_and_pin_field_order() {
        assert_eq!(encode(&LogonKind::Windows), [0]);
        assert_eq!(encode(&LogonKind::Ssh), [1]);
        for mut event in crate::test::detection_events().into_iter().filter(|e| {
            matches!(
                e.detail,
                Detail::Kerberoasting(_)
                    | Detail::ListedAddressLogon(_)
                    | Detail::RoastedAccountLogon(_)
            )
        }) {
            assert_eq!(event.validate(), Ok(()));
            for present in [true, false] {
                let (tag, fields) = match &mut event.detail {
                    Detail::Kerberoasting(d) => {
                        d.burst.new_services = 7;
                        for s in &mut d.services_requested {
                            s.encryption_type = present.then(|| "0x17".into());
                            s.reported_before = present;
                        }
                        let services: Vec<_> = d
                            .services_requested
                            .iter()
                            .map(|s| (&s.name, s.first_time, &s.encryption_type, s.reported_before))
                            .collect();
                        (
                            31,
                            encode(&(
                                &d.dc_endpoint_ids,
                                &d.account,
                                d.services,
                                services,
                                (d.burst.start, d.burst.services, d.burst.new_services),
                                d.history_since,
                                &d.encryption_types,
                                d.truncated,
                            )),
                        )
                    }
                    Detail::ListedAddressLogon(d) => {
                        d.logon_kind = if present {
                            LogonKind::Windows
                        } else {
                            LogonKind::Ssh
                        };
                        for s in &mut d.sources {
                            s.ip = if present { "192.0.2.1" } else { "2001:db8::1" }
                                .parse()
                                .expect("valid test fixture");
                        }
                        let sources: Vec<_> = d
                            .sources
                            .iter()
                            .map(|s| {
                                (
                                    s.ip,
                                    s.first_time,
                                    s.last_time,
                                    s.logons,
                                    &s.list_id,
                                    &s.list_name,
                                    s.list_score,
                                    &s.indicator,
                                )
                            })
                            .collect();
                        (
                            53,
                            encode(&(
                                &d.account,
                                d.logon_kind,
                                sources,
                                d.sources_total,
                                d.truncated,
                            )),
                        )
                    }
                    Detail::RoastedAccountLogon(d) => {
                        d.requests_truncated = present;
                        d.same_client = !present;
                        if let Some(count) = &mut d.logons_by_kind.windows {
                            count.count = 2;
                        }
                        if !present {
                            d.logons_by_kind.windows = None;
                            d.logons_by_kind.kerberos = None;
                            d.requests.clear();
                        }
                        let counts = |c: &Option<LogonCount>| {
                            c.as_ref().map(|c| (c.count, c.first_time, c.last_time))
                        };
                        for ip in ["192.0.2.1", "2001:db8::1"] {
                            for r in &mut d.requests {
                                r.client = ip.parse().expect("valid test fixture");
                            }
                            round_trip(&Detail::RoastedAccountLogon(d.clone()));
                        }
                        let requests: Vec<_> = d
                            .requests
                            .iter()
                            .map(|r| (&r.account, r.client, r.first_time, r.last_time))
                            .collect();
                        (
                            54,
                            encode(&(
                                &d.account,
                                &d.domains,
                                (
                                    counts(&d.logons_by_kind.windows),
                                    counts(&d.logons_by_kind.kerberos),
                                ),
                                &d.endpoint_ids,
                                d.endpoints_total,
                                d.first_time,
                                d.last_time,
                                requests,
                                d.requests_truncated,
                                d.same_client,
                                d.truncated,
                            )),
                        )
                    }
                    _ => unreachable!(),
                };
                let mut expected = vec![tag];
                expected.extend(fields);
                assert_eq!(encode(&event.detail), expected);
                assert_eq!(encode(&event.detail.detection_model()), [tag + 1]);
                round_trip(&event.detail);
            }
        }
    }

    /// Literal bytes also pin the nested layouts independently of tuple encoding.
    #[test]
    fn credential_detail_bytes_are_pinned() {
        let ip = "192.0.2.1".parse().expect("valid test IP");
        let details = [
            (
                Detail::Kerberoasting(KerberoastingDetail {
                    dc_endpoint_ids: vec![],
                    account: "a".into(),
                    services: 5,
                    services_requested: vec![RequestedService {
                        name: "b".into(),
                        first_time: -1,
                        encryption_type: Some("c".into()),
                        reported_before: true,
                    }],
                    burst: ServiceBurst {
                        start: 2,
                        services: 3,
                        new_services: 1,
                    },
                    history_since: -2,
                    encryption_types: vec!["d".into()],
                    truncated: 7,
                }),
                vec![
                    31, 0, 1, 97, 5, 1, 1, 98, 1, 1, 1, 99, 1, 4, 3, 1, 3, 1, 1, 100, 7,
                ],
            ),
            (
                Detail::ListedAddressLogon(ListedAddressLogonDetail {
                    account: "a".into(),
                    logon_kind: LogonKind::Ssh,
                    sources: vec![ListedLogonSource {
                        ip,
                        first_time: -1,
                        last_time: 2,
                        logons: 3,
                        list_id: "b".into(),
                        list_name: "c".into(),
                        list_score: 0.5,
                        indicator: "d".into(),
                    }],
                    sources_total: 4,
                    truncated: 5,
                }),
                vec![
                    53, 1, 97, 1, 1, 0, 192, 0, 2, 1, 1, 4, 3, 1, 98, 1, 99, 0, 0, 0, 0, 0, 0, 224,
                    63, 1, 100, 4, 5,
                ],
            ),
            (
                Detail::RoastedAccountLogon(RoastedAccountLogonDetail {
                    account: "a".into(),
                    domains: vec!["b".into()],
                    logons_by_kind: LogonsByKind {
                        windows: Some(LogonCount {
                            count: 2,
                            first_time: -1,
                            last_time: 2,
                        }),
                        kerberos: None,
                    },
                    endpoint_ids: vec![],
                    endpoints_total: 3,
                    first_time: 4,
                    last_time: 5,
                    requests: vec![TicketRequester {
                        account: "c".into(),
                        client: ip,
                        first_time: 6,
                        last_time: 7,
                    }],
                    requests_truncated: true,
                    same_client: false,
                    truncated: 8,
                }),
                vec![
                    54, 1, 97, 1, 1, 98, 1, 2, 1, 4, 0, 0, 3, 8, 10, 1, 1, 99, 0, 192, 0, 2, 1, 12,
                    14, 1, 0, 8,
                ],
            ),
        ];
        for (detail, bytes) in details {
            assert_eq!(encode(&detail), bytes);
            round_trip(&detail);
        }
    }

    #[test]
    fn producer_list_limits_are_not_validation_rules() {
        for mut event in crate::test::detection_events().into_iter().filter(|e| {
            matches!(
                e.detail,
                Detail::Kerberoasting(_)
                    | Detail::ListedAddressLogon(_)
                    | Detail::RoastedAccountLogon(_)
            )
        }) {
            match &mut event.detail {
                Detail::Kerberoasting(d) => d.services_requested.resize(
                    101,
                    d.services_requested
                        .first()
                        .expect("valid test fixture")
                        .clone(),
                ),
                Detail::ListedAddressLogon(d) => {
                    d.sources
                        .resize(17, d.sources.first().expect("valid test fixture").clone());
                    d.sources_total = 65;
                }
                Detail::RoastedAccountLogon(d) => {
                    d.domains.resize(5, "example.test".into());
                    d.endpoint_ids.resize(17, Uuid::nil());
                    d.endpoints_total = 65;
                    d.requests
                        .resize(33, d.requests.first().expect("valid test fixture").clone());
                }
                _ => unreachable!(),
            }
            assert_eq!(event.validate(), Ok(()));
            if event.detection_model == DetectionModel::ListedAddressLogon {
                event.sensor = Some(Uuid::nil().to_string());
                assert_eq!(event.validate().unwrap_err().rule(), 11);
            }
        }
    }
}

#[cfg(test)]
mod account_ipv6_tests {
    #[cfg(any(feature = "client", feature = "server"))]
    use super::tests::{cluster, conn};
    use super::*;
    #[cfg(any(feature = "client", feature = "server"))]
    fn encode<T: Serialize + ?Sized>(v: &T) -> Vec<u8> {
        bincode::serde::encode_to_vec(v, bincode::config::standard()).unwrap()
    }
    #[cfg(any(feature = "client", feature = "server"))]
    fn decode<T: serde::de::DeserializeOwned>(b: &[u8]) -> T {
        let (v, n) = bincode::serde::decode_from_slice(b, bincode::config::standard()).unwrap();
        assert_eq!(n, b.len());
        v
    }
    #[cfg(any(feature = "client", feature = "server"))]
    fn subject(primary: PrimarySubject) -> DetectionEvent {
        let mut e = crate::test::detection_events().pop().unwrap();
        if let Target::Subject { primary: p, .. } = &mut e.target {
            *p = primary;
        }
        e
    }
    #[test]
    #[allow(clippy::too_many_lines)] // Each field and enum tag is pinned independently.
    fn account_ipv6_schema_round_trips_and_keeps_wire_order() {
        fn schema_round_trip<
            T: Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
        >(
            d: &T,
        ) {
            let json = serde_json::to_string(d).unwrap();
            assert_eq!(&serde_json::from_str::<T>(&json).unwrap(), d);
            #[cfg(any(feature = "client", feature = "server"))]
            assert_eq!(&decode::<T>(&encode(d)), d);
        }
        {
            let d = AuthServer {
                ip: "2001:db8::1".parse().unwrap(),
                port: 2,
                protocol: AuthProtocol::Kerberos,
                udp: false,
                sensor: String::new(),
                failures: 6,
            };
            schema_round_trip(&d);
            #[cfg(any(feature = "client", feature = "server"))]
            {
                let mut b = Vec::new();
                b.extend(encode(&d.ip));
                b.extend(encode(&d.port));
                b.extend(encode(&d.protocol));
                b.extend(encode(&d.udp));
                b.extend(encode(&d.sensor));
                b.extend(encode(&d.failures));
                assert_eq!(encode(&d), b);
            }
        }
        {
            let d = AuthServer {
                ip: "2001:db8::1".parse().unwrap(),
                port: 2,
                protocol: AuthProtocol::Kerberos,
                udp: true,
                sensor: "sample-5".into(),
                failures: 6,
            };
            schema_round_trip(&d);
            #[cfg(any(feature = "client", feature = "server"))]
            {
                let mut b = Vec::new();
                b.extend(encode(&d.ip));
                b.extend(encode(&d.port));
                b.extend(encode(&d.protocol));
                b.extend(encode(&d.udp));
                b.extend(encode(&d.sensor));
                b.extend(encode(&d.failures));
                assert_eq!(encode(&d), b);
            }
        }
        {
            let d = AuthAccount {
                name: String::new(),
                form: AccountForm::Sam,
                domain: None,
                wrong_password: 4,
                locked: 5,
                unknown: 6,
                last: 7,
                correct_credential_at: None,
                possibly_correct: false,
            };
            schema_round_trip(&d);
            #[cfg(any(feature = "client", feature = "server"))]
            {
                let mut b = Vec::new();
                b.extend(encode(&d.name));
                b.extend(encode(&d.form));
                b.extend(encode(&d.domain));
                b.extend(encode(&d.wrong_password));
                b.extend(encode(&d.locked));
                b.extend(encode(&d.unknown));
                b.extend(encode(&d.last));
                b.extend(encode(&d.correct_credential_at));
                b.extend(encode(&d.possibly_correct));
                assert_eq!(encode(&d), b);
            }
        }
        {
            let d = AuthAccount {
                name: "sample-1".into(),
                form: AccountForm::Sam,
                domain: Some("sample-3".into()),
                wrong_password: 4,
                locked: 5,
                unknown: 6,
                last: 7,
                correct_credential_at: Some(8),
                possibly_correct: true,
            };
            schema_round_trip(&d);
            #[cfg(any(feature = "client", feature = "server"))]
            {
                let mut b = Vec::new();
                b.extend(encode(&d.name));
                b.extend(encode(&d.form));
                b.extend(encode(&d.domain));
                b.extend(encode(&d.wrong_password));
                b.extend(encode(&d.locked));
                b.extend(encode(&d.unknown));
                b.extend(encode(&d.last));
                b.extend(encode(&d.correct_credential_at));
                b.extend(encode(&d.possibly_correct));
                assert_eq!(encode(&d), b);
            }
        }
        {
            let d = SegmentRef {
                sensor: String::new(),
                input_port: String::new(),
                channel_vlan: None,
                vlan: None,
            };
            schema_round_trip(&d);
            #[cfg(any(feature = "client", feature = "server"))]
            {
                let mut b = Vec::new();
                b.extend(encode(&d.sensor));
                b.extend(encode(&d.input_port));
                b.extend(encode(&d.channel_vlan));
                b.extend(encode(&d.vlan));
                assert_eq!(encode(&d), b);
            }
        }
        {
            let d = SegmentRef {
                sensor: "sample-1".into(),
                input_port: "sample-2".into(),
                channel_vlan: Some(3),
                vlan: Some(4),
            };
            schema_round_trip(&d);
            #[cfg(any(feature = "client", feature = "server"))]
            {
                let mut b = Vec::new();
                b.extend(encode(&d.sensor));
                b.extend(encode(&d.input_port));
                b.extend(encode(&d.channel_vlan));
                b.extend(encode(&d.vlan));
                assert_eq!(encode(&d), b);
            }
        }
        {
            let d = NetworkPasswordSprayDetail {
                accounts: 1,
                account_list: vec![],
                servers: vec![],
                failures: 4,
                unattributed_failures: 5,
                usual_level: None,
                history_days: 7,
                low_per_account_share: 0.25,
                prefix: None,
                truncated_accounts: 10,
                truncated_servers: 11,
                basis: NetworkPasswordSprayBasis::Burst,
                repeated: false,
                suppressed_detections: 14,
                truncated_related_ips: 15,
            };
            schema_round_trip(&d);
            #[cfg(any(feature = "client", feature = "server"))]
            {
                let mut b = Vec::new();
                b.extend(encode(&d.accounts));
                b.extend(encode(&d.account_list));
                b.extend(encode(&d.servers));
                b.extend(encode(&d.failures));
                b.extend(encode(&d.unattributed_failures));
                b.extend(encode(&d.usual_level));
                b.extend(encode(&d.history_days));
                b.extend(encode(&d.low_per_account_share));
                b.extend(encode(&d.prefix));
                b.extend(encode(&d.truncated_accounts));
                b.extend(encode(&d.truncated_servers));
                b.extend(encode(&d.basis));
                b.extend(encode(&d.repeated));
                b.extend(encode(&d.suppressed_detections));
                b.extend(encode(&d.truncated_related_ips));
                assert_eq!(encode(&d), b);
            }
        }
        {
            let d = NetworkPasswordSprayDetail {
                accounts: 1,
                account_list: vec![AuthAccount {
                    name: "sample-1".into(),
                    form: AccountForm::Sam,
                    domain: Some("sample-3".into()),
                    wrong_password: 4,
                    locked: 5,
                    unknown: 6,
                    last: 7,
                    correct_credential_at: Some(8),
                    possibly_correct: true,
                }],
                servers: vec![AuthServer {
                    ip: "2001:db8::1".parse().unwrap(),
                    port: 2,
                    protocol: AuthProtocol::Kerberos,
                    udp: true,
                    sensor: "sample-5".into(),
                    failures: 6,
                }],
                failures: 4,
                unattributed_failures: 5,
                usual_level: Some(0.25),
                history_days: 7,
                low_per_account_share: 0.25,
                prefix: Some("2001:db8::9".parse().unwrap()),
                truncated_accounts: 10,
                truncated_servers: 11,
                basis: NetworkPasswordSprayBasis::Burst,
                repeated: true,
                suppressed_detections: 14,
                truncated_related_ips: 15,
            };
            schema_round_trip(&d);
            #[cfg(any(feature = "client", feature = "server"))]
            {
                let mut b = Vec::new();
                b.extend(encode(&d.accounts));
                b.extend(encode(&d.account_list));
                b.extend(encode(&d.servers));
                b.extend(encode(&d.failures));
                b.extend(encode(&d.unattributed_failures));
                b.extend(encode(&d.usual_level));
                b.extend(encode(&d.history_days));
                b.extend(encode(&d.low_per_account_share));
                b.extend(encode(&d.prefix));
                b.extend(encode(&d.truncated_accounts));
                b.extend(encode(&d.truncated_servers));
                b.extend(encode(&d.basis));
                b.extend(encode(&d.repeated));
                b.extend(encode(&d.suppressed_detections));
                b.extend(encode(&d.truncated_related_ips));
                assert_eq!(encode(&d), b);
            }
        }
        {
            let d = NetworkPasswordGuessingDetail {
                accounts: 1,
                account_list: vec![],
                servers: vec![],
                failures: 4,
                sources: 5,
                locked_at: None,
                stale: false,
                same_password: None,
                last_success_before: None,
                per_hour: 0.25,
                truncated_accounts: 11,
                truncated_servers: 12,
                basis: NetworkPasswordGuessingBasis::Hour,
                repeated: false,
                suppressed_detections: 15,
                truncated_related_ips: 16,
            };
            schema_round_trip(&d);
            #[cfg(any(feature = "client", feature = "server"))]
            {
                let mut b = Vec::new();
                b.extend(encode(&d.accounts));
                b.extend(encode(&d.account_list));
                b.extend(encode(&d.servers));
                b.extend(encode(&d.failures));
                b.extend(encode(&d.sources));
                b.extend(encode(&d.locked_at));
                b.extend(encode(&d.stale));
                b.extend(encode(&d.same_password));
                b.extend(encode(&d.last_success_before));
                b.extend(encode(&d.per_hour));
                b.extend(encode(&d.truncated_accounts));
                b.extend(encode(&d.truncated_servers));
                b.extend(encode(&d.basis));
                b.extend(encode(&d.repeated));
                b.extend(encode(&d.suppressed_detections));
                b.extend(encode(&d.truncated_related_ips));
                assert_eq!(encode(&d), b);
            }
        }
        for (same_password, repeated) in [(Some(true), true), (Some(false), false)] {
            let d = NetworkPasswordGuessingDetail {
                accounts: 1,
                account_list: vec![AuthAccount {
                    name: "sample-1".into(),
                    form: AccountForm::Sam,
                    domain: Some("sample-3".into()),
                    wrong_password: 4,
                    locked: 5,
                    unknown: 6,
                    last: 7,
                    correct_credential_at: Some(8),
                    possibly_correct: true,
                }],
                servers: vec![AuthServer {
                    ip: "2001:db8::1".parse().unwrap(),
                    port: 2,
                    protocol: AuthProtocol::Kerberos,
                    udp: true,
                    sensor: "sample-5".into(),
                    failures: 6,
                }],
                failures: 4,
                sources: 5,
                locked_at: Some(6),
                stale: true,
                same_password,
                last_success_before: Some(9),
                per_hour: 0.25,
                truncated_accounts: 11,
                truncated_servers: 12,
                basis: NetworkPasswordGuessingBasis::Hour,
                repeated,
                suppressed_detections: 15,
                truncated_related_ips: 16,
            };
            schema_round_trip(&d);
            #[cfg(any(feature = "client", feature = "server"))]
            {
                let mut b = Vec::new();
                b.extend(encode(&d.accounts));
                b.extend(encode(&d.account_list));
                b.extend(encode(&d.servers));
                b.extend(encode(&d.failures));
                b.extend(encode(&d.sources));
                b.extend(encode(&d.locked_at));
                b.extend(encode(&d.stale));
                b.extend(encode(&d.same_password));
                b.extend(encode(&d.last_success_before));
                b.extend(encode(&d.per_hour));
                b.extend(encode(&d.truncated_accounts));
                b.extend(encode(&d.truncated_servers));
                b.extend(encode(&d.basis));
                b.extend(encode(&d.repeated));
                b.extend(encode(&d.suppressed_detections));
                b.extend(encode(&d.truncated_related_ips));
                assert_eq!(encode(&d), b);
            }
        }
        {
            let d = AccountEnumerationDetail {
                names: 1,
                unknown_names: 2,
                existing_names: 3,
                account_list: vec![],
                servers: vec![],
                usual_level: None,
                history_days: 7,
                prefix: None,
                truncated_accounts: 9,
                truncated_servers: 10,
                basis: AccountEnumerationBasis::Hour,
                repeated: false,
                suppressed_detections: 13,
                truncated_related_ips: 14,
            };
            schema_round_trip(&d);
            #[cfg(any(feature = "client", feature = "server"))]
            {
                let mut b = Vec::new();
                b.extend(encode(&d.names));
                b.extend(encode(&d.unknown_names));
                b.extend(encode(&d.existing_names));
                b.extend(encode(&d.account_list));
                b.extend(encode(&d.servers));
                b.extend(encode(&d.usual_level));
                b.extend(encode(&d.history_days));
                b.extend(encode(&d.prefix));
                b.extend(encode(&d.truncated_accounts));
                b.extend(encode(&d.truncated_servers));
                b.extend(encode(&d.basis));
                b.extend(encode(&d.repeated));
                b.extend(encode(&d.suppressed_detections));
                b.extend(encode(&d.truncated_related_ips));
                assert_eq!(encode(&d), b);
            }
        }
        {
            let d = AccountEnumerationDetail {
                names: 1,
                unknown_names: 2,
                existing_names: 3,
                account_list: vec![AuthAccount {
                    name: "sample-1".into(),
                    form: AccountForm::Sam,
                    domain: Some("sample-3".into()),
                    wrong_password: 4,
                    locked: 5,
                    unknown: 6,
                    last: 7,
                    correct_credential_at: Some(8),
                    possibly_correct: true,
                }],
                servers: vec![AuthServer {
                    ip: "2001:db8::1".parse().unwrap(),
                    port: 2,
                    protocol: AuthProtocol::Kerberos,
                    udp: true,
                    sensor: "sample-5".into(),
                    failures: 6,
                }],
                usual_level: Some(0.25),
                history_days: 7,
                prefix: Some("2001:db8::8".parse().unwrap()),
                truncated_accounts: 9,
                truncated_servers: 10,
                basis: AccountEnumerationBasis::Hour,
                repeated: true,
                suppressed_detections: 13,
                truncated_related_ips: 14,
            };
            schema_round_trip(&d);
            #[cfg(any(feature = "client", feature = "server"))]
            {
                let mut b = Vec::new();
                b.extend(encode(&d.names));
                b.extend(encode(&d.unknown_names));
                b.extend(encode(&d.existing_names));
                b.extend(encode(&d.account_list));
                b.extend(encode(&d.servers));
                b.extend(encode(&d.usual_level));
                b.extend(encode(&d.history_days));
                b.extend(encode(&d.prefix));
                b.extend(encode(&d.truncated_accounts));
                b.extend(encode(&d.truncated_servers));
                b.extend(encode(&d.basis));
                b.extend(encode(&d.repeated));
                b.extend(encode(&d.suppressed_detections));
                b.extend(encode(&d.truncated_related_ips));
                assert_eq!(encode(&d), b);
            }
        }
        {
            let d = RequestedServiceTicket {
                name: String::new(),
                encryption_type: 2,
                first: 3,
            };
            schema_round_trip(&d);
            #[cfg(any(feature = "client", feature = "server"))]
            {
                let mut b = Vec::new();
                b.extend(encode(&d.name));
                b.extend(encode(&d.encryption_type));
                b.extend(encode(&d.first));
                assert_eq!(encode(&d), b);
            }
        }
        {
            let d = RequestedServiceTicket {
                name: "sample-1".into(),
                encryption_type: 2,
                first: 3,
            };
            schema_round_trip(&d);
            #[cfg(any(feature = "client", feature = "server"))]
            {
                let mut b = Vec::new();
                b.extend(encode(&d.name));
                b.extend(encode(&d.encryption_type));
                b.extend(encode(&d.first));
                assert_eq!(encode(&d), b);
            }
        }
        {
            let d = NetworkKerberoastingDetail {
                account: String::new(),
                realm: None,
                services: 3,
                service_list: vec![],
                weak_services: 5,
                truncated_services: 6,
                sources: vec![],
                servers: vec![],
                truncated_servers: 9,
                basis: NetworkKerberoastingBasis::WeakTickets,
                repeated: false,
                suppressed_detections: 12,
                truncated_related_ips: 13,
            };
            schema_round_trip(&d);
            #[cfg(any(feature = "client", feature = "server"))]
            {
                let mut b = Vec::new();
                b.extend(encode(&d.account));
                b.extend(encode(&d.realm));
                b.extend(encode(&d.services));
                b.extend(encode(&d.service_list));
                b.extend(encode(&d.weak_services));
                b.extend(encode(&d.truncated_services));
                b.extend(encode(&d.sources));
                b.extend(encode(&d.servers));
                b.extend(encode(&d.truncated_servers));
                b.extend(encode(&d.basis));
                b.extend(encode(&d.repeated));
                b.extend(encode(&d.suppressed_detections));
                b.extend(encode(&d.truncated_related_ips));
                assert_eq!(encode(&d), b);
            }
        }
        {
            let d = NetworkKerberoastingDetail {
                account: "sample-1".into(),
                realm: Some("sample-2".into()),
                services: 3,
                service_list: vec![RequestedServiceTicket {
                    name: "sample-1".into(),
                    encryption_type: 2,
                    first: 3,
                }],
                weak_services: 5,
                truncated_services: 6,
                sources: vec!["2001:db8::7".parse().unwrap()],
                servers: vec![AuthServer {
                    ip: "2001:db8::1".parse().unwrap(),
                    port: 2,
                    protocol: AuthProtocol::Kerberos,
                    udp: true,
                    sensor: "sample-5".into(),
                    failures: 6,
                }],
                truncated_servers: 9,
                basis: NetworkKerberoastingBasis::WeakTickets,
                repeated: true,
                suppressed_detections: 12,
                truncated_related_ips: 13,
            };
            schema_round_trip(&d);
            #[cfg(any(feature = "client", feature = "server"))]
            {
                let mut b = Vec::new();
                b.extend(encode(&d.account));
                b.extend(encode(&d.realm));
                b.extend(encode(&d.services));
                b.extend(encode(&d.service_list));
                b.extend(encode(&d.weak_services));
                b.extend(encode(&d.truncated_services));
                b.extend(encode(&d.sources));
                b.extend(encode(&d.servers));
                b.extend(encode(&d.truncated_servers));
                b.extend(encode(&d.basis));
                b.extend(encode(&d.repeated));
                b.extend(encode(&d.suppressed_detections));
                b.extend(encode(&d.truncated_related_ips));
                assert_eq!(encode(&d), b);
            }
        }
        {
            let d = AsRepRoastingDetail {
                realm: None,
                accounts: 2,
                account_list: vec![],
                encryption_types: vec![],
                servers: vec![],
                realm_accounts: 6,
                realm_without_preauth: 7,
                truncated_accounts: 8,
                truncated_servers: 9,
                basis: AsRepRoastingBasis::Account,
                repeated: false,
                suppressed_detections: 12,
                truncated_related_ips: 13,
            };
            schema_round_trip(&d);
            #[cfg(any(feature = "client", feature = "server"))]
            {
                let mut b = Vec::new();
                b.extend(encode(&d.realm));
                b.extend(encode(&d.accounts));
                b.extend(encode(&d.account_list));
                b.extend(encode(&d.encryption_types));
                b.extend(encode(&d.servers));
                b.extend(encode(&d.realm_accounts));
                b.extend(encode(&d.realm_without_preauth));
                b.extend(encode(&d.truncated_accounts));
                b.extend(encode(&d.truncated_servers));
                b.extend(encode(&d.basis));
                b.extend(encode(&d.repeated));
                b.extend(encode(&d.suppressed_detections));
                b.extend(encode(&d.truncated_related_ips));
                assert_eq!(encode(&d), b);
            }
        }
        {
            let d = AsRepRoastingDetail {
                realm: Some("sample-1".into()),
                accounts: 2,
                account_list: vec![AuthAccount {
                    name: "sample-1".into(),
                    form: AccountForm::Sam,
                    domain: Some("sample-3".into()),
                    wrong_password: 4,
                    locked: 5,
                    unknown: 6,
                    last: 7,
                    correct_credential_at: Some(8),
                    possibly_correct: true,
                }],
                encryption_types: vec![4],
                servers: vec![AuthServer {
                    ip: "2001:db8::1".parse().unwrap(),
                    port: 2,
                    protocol: AuthProtocol::Kerberos,
                    udp: true,
                    sensor: "sample-5".into(),
                    failures: 6,
                }],
                realm_accounts: 6,
                realm_without_preauth: 7,
                truncated_accounts: 8,
                truncated_servers: 9,
                basis: AsRepRoastingBasis::Account,
                repeated: true,
                suppressed_detections: 12,
                truncated_related_ips: 13,
            };
            schema_round_trip(&d);
            #[cfg(any(feature = "client", feature = "server"))]
            {
                let mut b = Vec::new();
                b.extend(encode(&d.realm));
                b.extend(encode(&d.accounts));
                b.extend(encode(&d.account_list));
                b.extend(encode(&d.encryption_types));
                b.extend(encode(&d.servers));
                b.extend(encode(&d.realm_accounts));
                b.extend(encode(&d.realm_without_preauth));
                b.extend(encode(&d.truncated_accounts));
                b.extend(encode(&d.truncated_servers));
                b.extend(encode(&d.basis));
                b.extend(encode(&d.repeated));
                b.extend(encode(&d.suppressed_detections));
                b.extend(encode(&d.truncated_related_ips));
                assert_eq!(encode(&d), b);
            }
        }
        {
            let d = LearnedRouter {
                role: RouterRole::Router,
                address: None,
                mac: None,
                duid: None,
                dns_servers: vec![],
                segment: SegmentRef {
                    sensor: String::new(),
                    input_port: String::new(),
                    channel_vlan: None,
                    vlan: None,
                },
            };
            schema_round_trip(&d);
            #[cfg(any(feature = "client", feature = "server"))]
            {
                let mut b = Vec::new();
                b.extend(encode(&d.role));
                b.extend(encode(&d.address));
                b.extend(encode(&d.mac));
                b.extend(encode(&d.duid));
                b.extend(encode(&d.dns_servers));
                b.extend(encode(&d.segment));
                assert_eq!(encode(&d), b);
            }
        }
        {
            let d = LearnedRouter {
                role: RouterRole::Router,
                address: Some("2001:db8::2".parse().unwrap()),
                mac: Some([2, 3, 4, 5, 6, 7]),
                duid: Some(vec![4]),
                dns_servers: vec!["2001:db8::5".parse().unwrap()],
                segment: SegmentRef {
                    sensor: "sample-1".into(),
                    input_port: "sample-2".into(),
                    channel_vlan: Some(3),
                    vlan: Some(4),
                },
            };
            schema_round_trip(&d);
            #[cfg(any(feature = "client", feature = "server"))]
            {
                let mut b = Vec::new();
                b.extend(encode(&d.role));
                b.extend(encode(&d.address));
                b.extend(encode(&d.mac));
                b.extend(encode(&d.duid));
                b.extend(encode(&d.dns_servers));
                b.extend(encode(&d.segment));
                assert_eq!(encode(&d), b);
            }
        }
        {
            let d = RogueIpv6RouterDetail {
                role: RouterRole::Router,
                address: None,
                mac: None,
                option_mac: None,
                duid: None,
                segments: vec![],
                segments_total: 7,
                prefixes: vec![],
                dns_servers: vec![],
                known_dns_servers: vec![],
                managed: false,
                other_config: false,
                router_lifetime: None,
                redirect_target: None,
                senders: 15,
                learned: vec![],
                learned_total: 17,
                basis: RogueIpv6RouterBasis::ToolLike,
                repeated: false,
                suppressed_detections: 20,
                truncated_related_ips: 21,
            };
            schema_round_trip(&d);
            #[cfg(any(feature = "client", feature = "server"))]
            {
                let mut b = Vec::new();
                b.extend(encode(&d.role));
                b.extend(encode(&d.address));
                b.extend(encode(&d.mac));
                b.extend(encode(&d.option_mac));
                b.extend(encode(&d.duid));
                b.extend(encode(&d.segments));
                b.extend(encode(&d.segments_total));
                b.extend(encode(&d.prefixes));
                b.extend(encode(&d.dns_servers));
                b.extend(encode(&d.known_dns_servers));
                b.extend(encode(&d.managed));
                b.extend(encode(&d.other_config));
                b.extend(encode(&d.router_lifetime));
                b.extend(encode(&d.redirect_target));
                b.extend(encode(&d.senders));
                b.extend(encode(&d.learned));
                b.extend(encode(&d.learned_total));
                b.extend(encode(&d.basis));
                b.extend(encode(&d.repeated));
                b.extend(encode(&d.suppressed_detections));
                b.extend(encode(&d.truncated_related_ips));
                assert_eq!(encode(&d), b);
            }
        }
        for flag in 0..3 {
            let d = RogueIpv6RouterDetail {
                role: RouterRole::Dhcpv6Server,
                address: Some("2001:db8::2".parse().unwrap()),
                mac: Some([2, 3, 4, 5, 6, 7]),
                option_mac: Some([8, 9, 10, 11, 12, 13]),
                duid: Some(vec![5]),
                segments: vec![SegmentRef {
                    sensor: "sample-1".into(),
                    input_port: "sample-2".into(),
                    channel_vlan: Some(3),
                    vlan: Some(4),
                }],
                segments_total: 7,
                prefixes: vec![("2001:db8::".parse().unwrap(), 64)],
                dns_servers: vec!["2001:db8::9".parse().unwrap()],
                known_dns_servers: vec!["2001:db8::10".parse().unwrap()],
                managed: flag == 0,
                other_config: flag == 1,
                router_lifetime: Some(13),
                redirect_target: Some("2001:db8::14".parse().unwrap()),
                senders: 15,
                learned: vec![LearnedRouter {
                    role: RouterRole::Router,
                    address: Some("2001:db8::2".parse().unwrap()),
                    mac: Some([2, 3, 4, 5, 6, 7]),
                    duid: Some(vec![4]),
                    dns_servers: vec!["2001:db8::5".parse().unwrap()],
                    segment: SegmentRef {
                        sensor: "sample-1".into(),
                        input_port: "sample-2".into(),
                        channel_vlan: Some(3),
                        vlan: Some(4),
                    },
                }],
                learned_total: 17,
                basis: RogueIpv6RouterBasis::ToolLike,
                repeated: flag == 2,
                suppressed_detections: 20,
                truncated_related_ips: 21,
            };
            schema_round_trip(&d);
            #[cfg(any(feature = "client", feature = "server"))]
            {
                let mut b = Vec::new();
                b.extend(encode(&d.role));
                b.extend(encode(&d.address));
                b.extend(encode(&d.mac));
                b.extend(encode(&d.option_mac));
                b.extend(encode(&d.duid));
                b.extend(encode(&d.segments));
                b.extend(encode(&d.segments_total));
                b.extend(encode(&d.prefixes));
                b.extend(encode(&d.dns_servers));
                b.extend(encode(&d.known_dns_servers));
                b.extend(encode(&d.managed));
                b.extend(encode(&d.other_config));
                b.extend(encode(&d.router_lifetime));
                b.extend(encode(&d.redirect_target));
                b.extend(encode(&d.senders));
                b.extend(encode(&d.learned));
                b.extend(encode(&d.learned_total));
                b.extend(encode(&d.basis));
                b.extend(encode(&d.repeated));
                b.extend(encode(&d.suppressed_detections));
                b.extend(encode(&d.truncated_related_ips));
                assert_eq!(encode(&d), b);
            }
        }
        {
            let d = Ipv6AddressConflictDetail {
                address: "2001:db8::1".parse().unwrap(),
                owner_mac: None,
                claiming_mac: [2, 3, 4, 5, 6, 7],
                addresses: vec![],
                addresses_total: 5,
                claims: 6,
                owner_claims_after: 7,
                is_router: false,
                is_dns_server: false,
                override_seen: false,
                virtual_mac: false,
                mixed_segment: false,
                segment: SegmentRef {
                    sensor: String::new(),
                    input_port: String::new(),
                    channel_vlan: None,
                    vlan: None,
                },
                basis: Ipv6AddressConflictBasis::Contested,
                repeated: false,
                suppressed_detections: 16,
                truncated_related_ips: 17,
            };
            schema_round_trip(&d);
            #[cfg(any(feature = "client", feature = "server"))]
            {
                let mut b = Vec::new();
                b.extend(encode(&d.address));
                b.extend(encode(&d.owner_mac));
                b.extend(encode(&d.claiming_mac));
                b.extend(encode(&d.addresses));
                b.extend(encode(&d.addresses_total));
                b.extend(encode(&d.claims));
                b.extend(encode(&d.owner_claims_after));
                b.extend(encode(&d.is_router));
                b.extend(encode(&d.is_dns_server));
                b.extend(encode(&d.override_seen));
                b.extend(encode(&d.virtual_mac));
                b.extend(encode(&d.mixed_segment));
                b.extend(encode(&d.segment));
                b.extend(encode(&d.basis));
                b.extend(encode(&d.repeated));
                b.extend(encode(&d.suppressed_detections));
                b.extend(encode(&d.truncated_related_ips));
                assert_eq!(encode(&d), b);
            }
        }
        for flag in 0..6 {
            let d = Ipv6AddressConflictDetail {
                address: "2001:db8::1".parse().unwrap(),
                owner_mac: Some([8, 9, 10, 11, 12, 13]),
                claiming_mac: [2, 3, 4, 5, 6, 7],
                addresses: vec!["2001:db8::4".parse().unwrap()],
                addresses_total: 5,
                claims: 6,
                owner_claims_after: 7,
                is_router: flag == 0,
                is_dns_server: flag == 1,
                override_seen: flag == 2,
                virtual_mac: flag == 3,
                mixed_segment: flag == 4,
                segment: SegmentRef {
                    sensor: "sample-1".into(),
                    input_port: "sample-2".into(),
                    channel_vlan: Some(3),
                    vlan: Some(4),
                },
                basis: Ipv6AddressConflictBasis::Contested,
                repeated: flag == 5,
                suppressed_detections: 16,
                truncated_related_ips: 17,
            };
            schema_round_trip(&d);
            #[cfg(any(feature = "client", feature = "server"))]
            {
                let mut b = Vec::new();
                b.extend(encode(&d.address));
                b.extend(encode(&d.owner_mac));
                b.extend(encode(&d.claiming_mac));
                b.extend(encode(&d.addresses));
                b.extend(encode(&d.addresses_total));
                b.extend(encode(&d.claims));
                b.extend(encode(&d.owner_claims_after));
                b.extend(encode(&d.is_router));
                b.extend(encode(&d.is_dns_server));
                b.extend(encode(&d.override_seen));
                b.extend(encode(&d.virtual_mac));
                b.extend(encode(&d.mixed_segment));
                b.extend(encode(&d.segment));
                b.extend(encode(&d.basis));
                b.extend(encode(&d.repeated));
                b.extend(encode(&d.suppressed_detections));
                b.extend(encode(&d.truncated_related_ips));
                assert_eq!(encode(&d), b);
            }
        }
        for (tag, d) in [
            (0_u32, AuthProtocol::Kerberos),
            (1_u32, AuthProtocol::LdapSimple),
            (2_u32, AuthProtocol::LdapNtlm),
            (3_u32, AuthProtocol::HttpNtlm),
            (4_u32, AuthProtocol::SmbNtlm),
        ] {
            schema_round_trip(&d);
            #[cfg(any(feature = "client", feature = "server"))]
            assert_eq!(encode(&d), encode(&tag));
            #[cfg(not(any(feature = "client", feature = "server")))]
            let _ = tag;
        }
        for (tag, d) in [
            (0_u32, AccountForm::Sam),
            (1_u32, AccountForm::Upn),
            (2_u32, AccountForm::Dn),
        ] {
            schema_round_trip(&d);
            #[cfg(any(feature = "client", feature = "server"))]
            assert_eq!(encode(&d), encode(&tag));
            #[cfg(not(any(feature = "client", feature = "server")))]
            let _ = tag;
        }
        for (tag, d) in [
            (0_u32, RouterRole::Router),
            (1_u32, RouterRole::Dhcpv6Server),
        ] {
            schema_round_trip(&d);
            #[cfg(any(feature = "client", feature = "server"))]
            assert_eq!(encode(&d), encode(&tag));
            #[cfg(not(any(feature = "client", feature = "server")))]
            let _ = tag;
        }
        for (tag, d) in [
            (0_u32, NetworkPasswordSprayBasis::Burst),
            (1_u32, NetworkPasswordSprayBasis::Hour),
            (2_u32, NetworkPasswordSprayBasis::Day),
            (3_u32, NetworkPasswordSprayBasis::Prefix),
            (4_u32, NetworkPasswordSprayBasis::Unattributed),
            (5_u32, NetworkPasswordSprayBasis::HighBaseline),
        ] {
            schema_round_trip(&d);
            #[cfg(any(feature = "client", feature = "server"))]
            assert_eq!(encode(&d), encode(&tag));
            #[cfg(not(any(feature = "client", feature = "server")))]
            let _ = tag;
        }
        for (tag, d) in [
            (0_u32, NetworkPasswordGuessingBasis::Hour),
            (1_u32, NetworkPasswordGuessingBasis::Day),
            (2_u32, NetworkPasswordGuessingBasis::NameForms),
            (3_u32, NetworkPasswordGuessingBasis::AllSources),
            (4_u32, NetworkPasswordGuessingBasis::Grouped),
        ] {
            schema_round_trip(&d);
            #[cfg(any(feature = "client", feature = "server"))]
            assert_eq!(encode(&d), encode(&tag));
            #[cfg(not(any(feature = "client", feature = "server")))]
            let _ = tag;
        }
        for (tag, d) in [
            (0_u32, AccountEnumerationBasis::Hour),
            (1_u32, AccountEnumerationBasis::Day),
            (2_u32, AccountEnumerationBasis::Prefix),
            (3_u32, AccountEnumerationBasis::HighBaseline),
        ] {
            schema_round_trip(&d);
            #[cfg(any(feature = "client", feature = "server"))]
            assert_eq!(encode(&d), encode(&tag));
            #[cfg(not(any(feature = "client", feature = "server")))]
            let _ = tag;
        }
        for (tag, d) in [
            (0_u32, NetworkKerberoastingBasis::WeakTickets),
            (1_u32, NetworkKerberoastingBasis::NewServices),
            (2_u32, NetworkKerberoastingBasis::NewWebAndSqlServices),
            (3_u32, NetworkKerberoastingBasis::AccountNames),
            (4_u32, NetworkKerberoastingBasis::TicketWithoutTgt),
            (5_u32, NetworkKerberoastingBasis::SingleWeakTicket),
        ] {
            schema_round_trip(&d);
            #[cfg(any(feature = "client", feature = "server"))]
            assert_eq!(encode(&d), encode(&tag));
            #[cfg(not(any(feature = "client", feature = "server")))]
            let _ = tag;
        }
        for (tag, d) in [
            (0_u32, AsRepRoastingBasis::Account),
            (1_u32, AsRepRoastingBasis::Several),
            (2_u32, AsRepRoastingBasis::WholeRealm),
        ] {
            schema_round_trip(&d);
            #[cfg(any(feature = "client", feature = "server"))]
            assert_eq!(encode(&d), encode(&tag));
            #[cfg(not(any(feature = "client", feature = "server")))]
            let _ = tag;
        }
        for (tag, d) in [
            (0_u32, RogueIpv6RouterBasis::ToolLike),
            (1_u32, RogueIpv6RouterBasis::NewDns),
            (2_u32, RogueIpv6RouterBasis::LifetimeFlapping),
            (3_u32, RogueIpv6RouterBasis::Unknown),
            (4_u32, RogueIpv6RouterBasis::ContentChanged),
            (5_u32, RogueIpv6RouterBasis::LocalOnly),
            (6_u32, RogueIpv6RouterBasis::Redirect),
            (7_u32, RogueIpv6RouterBasis::LateServer),
            (8_u32, RogueIpv6RouterBasis::TwoServers),
            (9_u32, RogueIpv6RouterBasis::Flood),
            (10_u32, RogueIpv6RouterBasis::Learned),
        ] {
            schema_round_trip(&d);
            #[cfg(any(feature = "client", feature = "server"))]
            assert_eq!(encode(&d), encode(&tag));
            #[cfg(not(any(feature = "client", feature = "server")))]
            let _ = tag;
        }
        for (tag, d) in [
            (0_u32, Ipv6AddressConflictBasis::Contested),
            (1_u32, Ipv6AddressConflictBasis::Alternating),
            (2_u32, Ipv6AddressConflictBasis::Taken),
            (3_u32, Ipv6AddressConflictBasis::ManyClaimants),
            (4_u32, Ipv6AddressConflictBasis::AddressDenial),
        ] {
            schema_round_trip(&d);
            #[cfg(any(feature = "client", feature = "server"))]
            assert_eq!(encode(&d), encode(&tag));
            #[cfg(not(any(feature = "client", feature = "server")))]
            let _ = tag;
        }
    }

    #[test]
    #[cfg(any(feature = "client", feature = "server"))]
    #[allow(clippy::too_many_lines)] // Covers each model's basis independently.
    fn all_account_ipv6_bases_round_trip_in_their_details() {
        {
            let template = crate::test::detection_events()
                .into_iter()
                .find(|e| e.detection_model == DetectionModel::NetworkPasswordSpray)
                .unwrap()
                .detail;
            for basis in [
                NetworkPasswordSprayBasis::Burst,
                NetworkPasswordSprayBasis::Hour,
                NetworkPasswordSprayBasis::Day,
                NetworkPasswordSprayBasis::Prefix,
                NetworkPasswordSprayBasis::Unattributed,
                NetworkPasswordSprayBasis::HighBaseline,
            ] {
                let mut detail = template.clone();
                if let Detail::NetworkPasswordSpray(d) = &mut detail {
                    d.basis = basis;
                }
                let json = serde_json::to_string(&detail).unwrap();
                assert_eq!(serde_json::from_str::<Detail>(&json).unwrap(), detail);
                #[cfg(any(feature = "client", feature = "server"))]
                assert_eq!(decode::<Detail>(&encode(&detail)), detail);
            }
        }
        {
            let template = crate::test::detection_events()
                .into_iter()
                .find(|e| e.detection_model == DetectionModel::NetworkPasswordGuessing)
                .unwrap()
                .detail;
            for basis in [
                NetworkPasswordGuessingBasis::Hour,
                NetworkPasswordGuessingBasis::Day,
                NetworkPasswordGuessingBasis::NameForms,
                NetworkPasswordGuessingBasis::AllSources,
                NetworkPasswordGuessingBasis::Grouped,
            ] {
                let mut detail = template.clone();
                if let Detail::NetworkPasswordGuessing(d) = &mut detail {
                    d.basis = basis;
                }
                let json = serde_json::to_string(&detail).unwrap();
                assert_eq!(serde_json::from_str::<Detail>(&json).unwrap(), detail);
                #[cfg(any(feature = "client", feature = "server"))]
                assert_eq!(decode::<Detail>(&encode(&detail)), detail);
            }
        }
        {
            let template = crate::test::detection_events()
                .into_iter()
                .find(|e| e.detection_model == DetectionModel::AccountEnumeration)
                .unwrap()
                .detail;
            for basis in [
                AccountEnumerationBasis::Hour,
                AccountEnumerationBasis::Day,
                AccountEnumerationBasis::Prefix,
                AccountEnumerationBasis::HighBaseline,
            ] {
                let mut detail = template.clone();
                if let Detail::AccountEnumeration(d) = &mut detail {
                    d.basis = basis;
                }
                let json = serde_json::to_string(&detail).unwrap();
                assert_eq!(serde_json::from_str::<Detail>(&json).unwrap(), detail);
                #[cfg(any(feature = "client", feature = "server"))]
                assert_eq!(decode::<Detail>(&encode(&detail)), detail);
            }
        }
        {
            let template = crate::test::detection_events()
                .into_iter()
                .find(|e| e.detection_model == DetectionModel::NetworkKerberoasting)
                .unwrap()
                .detail;
            for basis in [
                NetworkKerberoastingBasis::WeakTickets,
                NetworkKerberoastingBasis::NewServices,
                NetworkKerberoastingBasis::NewWebAndSqlServices,
                NetworkKerberoastingBasis::AccountNames,
                NetworkKerberoastingBasis::TicketWithoutTgt,
                NetworkKerberoastingBasis::SingleWeakTicket,
            ] {
                let mut detail = template.clone();
                if let Detail::NetworkKerberoasting(d) = &mut detail {
                    d.basis = basis;
                }
                let json = serde_json::to_string(&detail).unwrap();
                assert_eq!(serde_json::from_str::<Detail>(&json).unwrap(), detail);
                #[cfg(any(feature = "client", feature = "server"))]
                assert_eq!(decode::<Detail>(&encode(&detail)), detail);
            }
        }
        {
            let template = crate::test::detection_events()
                .into_iter()
                .find(|e| e.detection_model == DetectionModel::AsRepRoasting)
                .unwrap()
                .detail;
            for basis in [
                AsRepRoastingBasis::Account,
                AsRepRoastingBasis::Several,
                AsRepRoastingBasis::WholeRealm,
            ] {
                let mut detail = template.clone();
                if let Detail::AsRepRoasting(d) = &mut detail {
                    d.basis = basis;
                }
                let json = serde_json::to_string(&detail).unwrap();
                assert_eq!(serde_json::from_str::<Detail>(&json).unwrap(), detail);
                #[cfg(any(feature = "client", feature = "server"))]
                assert_eq!(decode::<Detail>(&encode(&detail)), detail);
            }
        }
        {
            let template = crate::test::detection_events()
                .into_iter()
                .find(|e| e.detection_model == DetectionModel::RogueIpv6Router)
                .unwrap()
                .detail;
            for basis in [
                RogueIpv6RouterBasis::ToolLike,
                RogueIpv6RouterBasis::NewDns,
                RogueIpv6RouterBasis::LifetimeFlapping,
                RogueIpv6RouterBasis::Unknown,
                RogueIpv6RouterBasis::ContentChanged,
                RogueIpv6RouterBasis::LocalOnly,
                RogueIpv6RouterBasis::Redirect,
                RogueIpv6RouterBasis::LateServer,
                RogueIpv6RouterBasis::TwoServers,
                RogueIpv6RouterBasis::Flood,
                RogueIpv6RouterBasis::Learned,
            ] {
                let mut detail = template.clone();
                if let Detail::RogueIpv6Router(d) = &mut detail {
                    d.basis = basis;
                }
                let json = serde_json::to_string(&detail).unwrap();
                assert_eq!(serde_json::from_str::<Detail>(&json).unwrap(), detail);
                #[cfg(any(feature = "client", feature = "server"))]
                assert_eq!(decode::<Detail>(&encode(&detail)), detail);
            }
        }
        {
            let template = crate::test::detection_events()
                .into_iter()
                .find(|e| e.detection_model == DetectionModel::Ipv6AddressConflict)
                .unwrap()
                .detail;
            for basis in [
                Ipv6AddressConflictBasis::Contested,
                Ipv6AddressConflictBasis::Alternating,
                Ipv6AddressConflictBasis::Taken,
                Ipv6AddressConflictBasis::ManyClaimants,
                Ipv6AddressConflictBasis::AddressDenial,
            ] {
                let mut detail = template.clone();
                if let Detail::Ipv6AddressConflict(d) = &mut detail {
                    d.basis = basis;
                }
                let json = serde_json::to_string(&detail).unwrap();
                assert_eq!(serde_json::from_str::<Detail>(&json).unwrap(), detail);
                #[cfg(any(feature = "client", feature = "server"))]
                assert_eq!(decode::<Detail>(&encode(&detail)), detail);
            }
        }
    }
    #[test]
    #[cfg(any(feature = "client", feature = "server"))]
    fn account_ipv6_list_limits_remain_producer_obligations() {
        let events = crate::test::detection_events()
            .into_iter()
            .filter(|event| (58..=64).contains(&u32::from(event.detection_model)));
        let mut checked = 0;
        for mut event in events {
            match &mut event.detail {
                Detail::NetworkPasswordSpray(d) => {
                    d.account_list
                        .resize(65, d.account_list.first().unwrap().clone());
                    d.servers.resize(65, d.servers.first().unwrap().clone());
                }
                Detail::NetworkPasswordGuessing(d) => {
                    d.account_list
                        .resize(65, d.account_list.first().unwrap().clone());
                    d.servers.resize(65, d.servers.first().unwrap().clone());
                }
                Detail::AccountEnumeration(d) => {
                    d.account_list
                        .resize(65, d.account_list.first().unwrap().clone());
                    d.servers.resize(65, d.servers.first().unwrap().clone());
                }
                Detail::NetworkKerberoasting(d) => {
                    d.service_list
                        .resize(65, d.service_list.first().unwrap().clone());
                    d.sources.resize(65, *d.sources.first().unwrap());
                    d.servers.resize(65, d.servers.first().unwrap().clone());
                }
                Detail::AsRepRoasting(d) => {
                    d.account_list
                        .resize(65, d.account_list.first().unwrap().clone());
                    d.servers.resize(65, d.servers.first().unwrap().clone());
                }
                Detail::RogueIpv6Router(d) => {
                    d.segments.resize(65, d.segments.first().unwrap().clone());
                    d.dns_servers.resize(65, *d.dns_servers.first().unwrap());
                    d.learned.resize(
                        257,
                        LearnedRouter {
                            role: d.role,
                            address: d.address,
                            mac: d.mac,
                            duid: d.duid.clone(),
                            dns_servers: d.dns_servers.clone(),
                            segment: d.segments.first().unwrap().clone(),
                        },
                    );
                }
                Detail::Ipv6AddressConflict(d) => {
                    d.addresses.resize(65, d.address);
                }
                _ => unreachable!("only the seven new models are selected"),
            }
            assert_eq!(event.validate(), Ok(()), "{:?}", event.detection_model);
            checked += 1;
        }
        assert_eq!(checked, 7);
    }

    #[test]
    #[cfg(any(feature = "client", feature = "server"))]
    #[allow(clippy::too_many_lines)] // Every model uses each forbidden target and its wire tag.
    fn account_ipv6_targets_and_number_gap() {
        assert!(serde_json::from_str::<DetectionModel>("9").is_err());
        assert!(serde_json::from_str::<DetectionModel>("68").is_err());
        #[cfg(any(feature = "client", feature = "server"))]
        for n in [9_u32, 68] {
            assert!(
                bincode::serde::decode_from_slice::<DetectionModel, _>(
                    &encode(&n),
                    bincode::config::standard()
                )
                .is_err()
            );
        }
        #[cfg(any(feature = "client", feature = "server"))]
        {
            let mut tags: Vec<_> = crate::test::detection_events()
                .iter()
                .map(|e| encode(&e.detail)[0])
                .collect();
            tags.sort_unstable();
            tags.dedup();
            assert_eq!(tags, (0..67).collect::<Vec<u8>>());
        }
        let events: Vec<_> = crate::test::detection_events()
            .into_iter()
            .filter(|e| (58..=64).contains(&u32::from(e.detection_model)))
            .collect();
        assert_eq!(events.len(), 7);
        for (i, mut event) in events.into_iter().enumerate() {
            assert_eq!(event.validate(), Ok(()));
            assert_eq!(
                u32::from(event.detection_model),
                58 + u32::try_from(i).unwrap()
            );
            assert_eq!(event.detail.time_series_id(), None);
            let json = serde_json::to_string(&event.detail).unwrap();
            assert_eq!(serde_json::from_str::<Detail>(&json).unwrap(), event.detail);
            #[cfg(any(feature = "client", feature = "server"))]
            assert_eq!(
                encode(&event.detail).first(),
                Some(&u8::try_from(57 + i).unwrap())
            );
            let mut endpoint_raw = crate::test::detection_events()
                .into_iter()
                .find(|candidate| {
                    matches!(&candidate.target, Target::RawEvent { body, .. }
                        if raw_event_body_endpoint(body).is_some())
                })
                .unwrap();
            endpoint_raw.detection_model = event.detection_model;
            endpoint_raw.detail = event.detail.clone();
            endpoint_raw.sensor = Some("sensor-1".into());
            assert_eq!(endpoint_raw.validate().unwrap_err().rule(), 12);
            if let Target::RawEvent { body, .. } = &endpoint_raw.target {
                endpoint_raw.sensor = Some(
                    raw_event_body_endpoint(body)
                        .unwrap()
                        .endpoint_id
                        .to_string(),
                );
            }
            assert_eq!(endpoint_raw.validate().unwrap_err().rule(), 15);
            let targets = [
                subject(cluster()).target,
                subject(PrimarySubject::Sensor).target,
                subject(PrimarySubject::Network {
                    customer: 1,
                    name: "network".into(),
                    role: ThreatRole::Target,
                })
                .target,
                Target::Subject {
                    primary: PrimarySubject::Endpoint {
                        endpoint_id: Uuid::nil(),
                        ips: vec![],
                        default_route_ip: None,
                        net_state_source: NetStateSource::Observed,
                        role: ThreatRole::Target,
                    },
                    related_ips: vec![],
                    window: TimeWindow {
                        start: event.time,
                        end: event.time,
                    },
                },
                Target::RawEvent {
                    time: event.time,
                    body: conn(),
                },
            ];
            for target in targets {
                event.raw_event_kind = if matches!(target, Target::RawEvent { .. }) {
                    RawEventKind::Conn
                } else {
                    RawEventKind::Kerberos
                };
                event.sensor = if matches!(
                    target,
                    Target::Subject {
                        primary: PrimarySubject::Endpoint { .. },
                        ..
                    }
                ) {
                    Some(Uuid::nil().to_string())
                } else {
                    Some("sensor-1".into())
                };
                event.target = target;
                assert_eq!(event.validate().unwrap_err().rule(), 15);
                event.score = f64::NAN;
                assert_eq!(event.validate().unwrap_err().rule(), 6);
                event.score = 0.5;
                if matches!(
                    event.target,
                    Target::Subject {
                        primary: PrimarySubject::Endpoint { .. },
                        ..
                    }
                ) {
                    // A mismatched endpoint sensor must fail before the host-only rule.
                    event.sensor = Some("sensor-1".into());
                    assert_eq!(event.validate().unwrap_err().rule(), 11);
                }
            }
        }
        for (kind, n) in [(RawEventKind::Dhcpv6, 75_u32), (RawEventKind::Ndp, 77)] {
            assert_eq!(u32::from(kind), n);
            assert_eq!(RawEventKind::try_from(n).unwrap(), kind);
            assert!(!kind.is_host_kind());
            assert_eq!(serde_json::to_string(&kind).unwrap(), n.to_string());
            assert_eq!(
                serde_json::from_str::<RawEventKind>(&n.to_string()).unwrap(),
                kind
            );
            #[cfg(any(feature = "client", feature = "server"))]
            {
                assert_eq!(encode(&kind), encode(&n));
                assert_eq!(decode::<RawEventKind>(&encode(&n)), kind);
            }
        }
    }
}

#[cfg(test)]
mod smb_tests {
    use super::*;

    const BASES: [RemoteFileEncryptionBasis; 8] = [
        RemoteFileEncryptionBasis::Burst,
        RemoteFileEncryptionBasis::Hour,
        RemoteFileEncryptionBasis::Day,
        RemoteFileEncryptionBasis::Mass,
        RemoteFileEncryptionBasis::SameNewSuffix,
        RemoteFileEncryptionBasis::Server,
        RemoteFileEncryptionBasis::HugeFiles,
        RemoteFileEncryptionBasis::HighBaseline,
    ];

    fn filled_details() -> [Detail; 2] {
        let servers = vec![SmbServer {
            address: "2001:db8::2".parse().unwrap(),
            files: 11,
            sensor: "sensor-smb".into(),
        }];
        let account = Some(AuthAccount {
            name: "smb-account".into(),
            form: AccountForm::Sam,
            domain: Some("smb-domain".into()),
            wrong_password: 0,
            locked: 0,
            unknown: 0,
            last: -17,
            correct_credential_at: None,
            possibly_correct: false,
        });
        [
            Detail::RemoteFileEncryption(RemoteFileEncryptionDetail {
                bases: vec![
                    RemoteFileEncryptionBasis::Burst,
                    RemoteFileEncryptionBasis::Hour,
                ],
                lost_files: 12,
                counts: vec![
                    (RemoteFileEncryptionBasis::Burst, 3),
                    (RemoteFileEncryptionBasis::Hour, 4),
                ],
                written_files: 13,
                servers: servers.clone(),
                sources: vec!["192.0.2.1".parse().unwrap()],
                shares: vec![r"\\server\share".into()],
                new_suffix: Some(".locked".into()),
                examples: vec![RenamedFile {
                    share: r"\\server\share".into(),
                    name: r"docs\old.txt".into(),
                    new_name: Some(r"docs\new.txt.locked".into()),
                }],
                read_bytes: 14,
                written_bytes: 15,
                usual_level: Some(16),
                history_days: 17,
                account: account.clone(),
                truncated_servers: 18,
                repeated: true,
                suppressed_detections: 19,
                truncated_related_ips: 20,
            }),
            Detail::CredentialStoreRead(CredentialStoreReadDetail {
                servers,
                share: r"\\server\C$".into(),
                files: vec![r"Windows\System32\config\SAM".into()],
                registry_save: true,
                read_bytes: 21,
                written_bytes: 22,
                account,
                previous_days: 23,
                truncated_servers: 24,
                repeated: false,
                suppressed_detections: 25,
                truncated_related_ips: 26,
            }),
        ]
    }

    fn forms() -> Vec<Detail> {
        let filled = filled_details();
        let mut forms = filled.to_vec();
        for mut detail in filled {
            match &mut detail {
                Detail::RemoteFileEncryption(d) => {
                    for basis in BASES {
                        let mut d = d.clone();
                        d.bases = vec![basis];
                        d.counts = vec![(
                            if basis == RemoteFileEncryptionBasis::HighBaseline {
                                RemoteFileEncryptionBasis::Burst
                            } else {
                                basis
                            },
                            3,
                        )];
                        forms.push(Detail::RemoteFileEncryption(d));
                    }
                    d.bases.clear();
                    d.counts.clear();
                    d.servers.clear();
                    d.sources.clear();
                    d.shares.clear();
                    d.new_suffix = None;
                    d.examples.clear();
                    d.usual_level = None;
                    d.account = None;
                    forms.push(Detail::RemoteFileEncryption(d.clone()));
                    d.examples.push(RenamedFile {
                        share: String::new(),
                        name: String::new(),
                        new_name: None,
                    });
                    d.usual_level = Some(u64::MAX);
                    d.history_days = u32::MAX;
                }
                Detail::CredentialStoreRead(d) => {
                    d.servers.clear();
                    d.share.clear();
                    d.files.clear();
                    d.account = None;
                    d.previous_days = u32::MAX;
                }
                _ => unreachable!("only the two SMB details"),
            }
            forms.push(detail);
        }
        forms
    }

    #[test]
    fn smb_details_round_trip_and_print_names() {
        for detail in forms() {
            let json = serde_json::to_string(&detail).unwrap();
            assert_eq!(serde_json::from_str::<Detail>(&json).unwrap(), detail);
            assert_eq!(detail.time_series_id(), None);
            #[cfg(any(feature = "client", feature = "server"))]
            assert_eq!(decode::<Detail>(&encode(&detail)), detail);
        }
        for detail in filled_details() {
            for debug in [format!("{detail:?}"), format!("{detail:#?}")] {
                for name in ["smb-account", "smb-domain", "server"] {
                    assert!(debug.contains(name), "{debug}");
                }
                let file = if matches!(detail, Detail::RemoteFileEncryption(_)) {
                    "new.txt.locked"
                } else {
                    "SAM"
                };
                assert!(debug.contains(file), "{debug}");
                assert!(!debug.contains("<redacted>"), "{debug}");
            }
        }
        for (i, basis) in BASES.into_iter().enumerate() {
            let json = serde_json::to_string(&basis).unwrap();
            assert_eq!(json, format!("\"{basis:?}\""));
            assert_eq!(
                serde_json::from_str::<RemoteFileEncryptionBasis>(&json).unwrap(),
                basis
            );
            #[cfg(any(feature = "client", feature = "server"))]
            {
                let bytes = encode(&u32::try_from(i).unwrap());
                assert_eq!(encode(&basis), bytes);
                assert_eq!(decode::<RemoteFileEncryptionBasis>(&bytes), basis);
            }
            #[cfg(not(any(feature = "client", feature = "server")))]
            let _ = i;
        }
        #[cfg(any(feature = "client", feature = "server"))]
        assert!(
            bincode::serde::decode_from_slice::<RemoteFileEncryptionBasis, _>(
                &[8],
                bincode::config::standard()
            )
            .is_err()
        );
    }

    #[cfg(any(feature = "client", feature = "server"))]
    fn encode<T: Serialize + ?Sized>(value: &T) -> Vec<u8> {
        bincode::serde::encode_to_vec(value, bincode::config::standard()).unwrap()
    }

    #[cfg(any(feature = "client", feature = "server"))]
    fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> T {
        let (value, used) =
            bincode::serde::decode_from_slice(bytes, bincode::config::standard()).unwrap();
        assert_eq!(used, bytes.len());
        value
    }

    #[cfg(any(feature = "client", feature = "server"))]
    fn servers_bytes(servers: &[SmbServer]) -> Vec<u8> {
        let mut bytes = encode(&u64::try_from(servers.len()).unwrap());
        for server in servers {
            let fields = encode(&(server.address, server.files, &server.sensor));
            assert_eq!(encode(server), fields);
            bytes.extend(fields);
        }
        bytes
    }

    #[cfg(any(feature = "client", feature = "server"))]
    fn basis_tag(basis: RemoteFileEncryptionBasis) -> u32 {
        match basis {
            RemoteFileEncryptionBasis::Burst => 0,
            RemoteFileEncryptionBasis::Hour => 1,
            RemoteFileEncryptionBasis::Day => 2,
            RemoteFileEncryptionBasis::Mass => 3,
            RemoteFileEncryptionBasis::SameNewSuffix => 4,
            RemoteFileEncryptionBasis::Server => 5,
            RemoteFileEncryptionBasis::HugeFiles => 6,
            RemoteFileEncryptionBasis::HighBaseline => 7,
        }
    }

    #[test]
    #[cfg(any(feature = "client", feature = "server"))]
    fn smb_detail_fields_and_tags_keep_wire_order() {
        for detail in forms() {
            let mut expected = Vec::new();
            let (tag, model) = match &detail {
                Detail::RemoteFileEncryption(d) => {
                    expected.extend(encode(&u64::try_from(d.bases.len()).unwrap()));
                    for basis in &d.bases {
                        expected.extend(encode(&basis_tag(*basis)));
                    }
                    expected.extend(encode(&d.lost_files));
                    expected.extend(encode(&u64::try_from(d.counts.len()).unwrap()));
                    for (basis, count) in &d.counts {
                        expected.extend(encode(&(basis_tag(*basis), count)));
                    }
                    expected.extend(encode(&d.written_files));
                    expected.extend(servers_bytes(&d.servers));
                    expected.extend(encode(&(&d.sources, &d.shares, &d.new_suffix)));
                    expected.extend(encode(&u64::try_from(d.examples.len()).unwrap()));
                    for example in &d.examples {
                        let fields = encode(&(&example.share, &example.name, &example.new_name));
                        assert_eq!(encode(example), fields);
                        assert_eq!(decode::<RenamedFile>(&fields), *example);
                        expected.extend(fields);
                    }
                    expected.extend(encode(&(
                        d.read_bytes,
                        d.written_bytes,
                        d.usual_level,
                        d.history_days,
                        &d.account,
                        d.truncated_servers,
                        d.repeated,
                        d.suppressed_detections,
                        d.truncated_related_ips,
                    )));
                    assert_eq!(encode(d), expected);
                    (64, DetectionModel::RemoteFileEncryption)
                }
                Detail::CredentialStoreRead(d) => {
                    expected.extend(servers_bytes(&d.servers));
                    expected.extend(encode(&(
                        &d.share,
                        &d.files,
                        d.registry_save,
                        d.read_bytes,
                        d.written_bytes,
                        &d.account,
                        d.previous_days,
                        d.truncated_servers,
                        d.repeated,
                        d.suppressed_detections,
                        d.truncated_related_ips,
                    )));
                    assert_eq!(encode(d), expected);
                    (65, DetectionModel::CredentialStoreRead)
                }
                _ => unreachable!("only the two SMB details"),
            };
            expected.insert(0, tag);
            assert_eq!(encode(&detail), expected);
            assert_eq!(decode::<Detail>(&expected), detail);
            assert_eq!(detail.detection_model(), model);
            assert_eq!(encode(&model), [tag + 1]);
            assert_eq!(decode::<DetectionModel>(&[tag + 1]), model);
            assert_eq!(
                serde_json::to_string(&model).unwrap(),
                (tag + 1).to_string()
            );
            assert_eq!(
                serde_json::from_str::<DetectionModel>(&(tag + 1).to_string()).unwrap(),
                model
            );
        }
        assert!(serde_json::from_str::<DetectionModel>("68").is_err());
        assert!(
            bincode::serde::decode_from_slice::<DetectionModel, _>(
                &[68],
                bincode::config::standard()
            )
            .is_err()
        );
        assert!(
            bincode::serde::decode_from_slice::<Detail, _>(&[67], bincode::config::standard())
                .is_err()
        );
    }

    #[test]
    #[cfg(any(feature = "client", feature = "server"))]
    #[allow(clippy::too_many_lines)] // Both models exercise every target and preceding validation rule.
    fn smb_targets_and_rule_order() {
        let events: Vec<_> = crate::test::detection_events()
            .into_iter()
            .filter(|event| (65..=66).contains(&u32::from(event.detection_model)))
            .collect();
        assert_eq!(events.len(), 2);
        for (i, mut event) in events.into_iter().enumerate() {
            assert_eq!(
                u32::from(event.detection_model),
                65 + u32::try_from(i).unwrap()
            );
            assert_eq!(event.validate(), Ok(()));
            assert_eq!(decode::<DetectionEvent>(&encode(&event)), event);
            for role in [ThreatRole::Actor, ThreatRole::Target] {
                let Target::Subject { primary, .. } = &mut event.target else {
                    unreachable!()
                };
                *primary = PrimarySubject::Host {
                    ip: "192.0.2.1".parse().unwrap(),
                    role,
                };
                assert_eq!(event.validate(), Ok(()));
            }
            let mut endpoint_raw = crate::test::detection_events()
                .into_iter()
                .find(|candidate| {
                    matches!(&candidate.target, Target::RawEvent { body, .. }
                    if raw_event_body_endpoint(body).is_some())
                })
                .unwrap();
            endpoint_raw.detection_model = event.detection_model;
            endpoint_raw.detail = event.detail.clone();
            endpoint_raw.sensor = Some("sensor-1".into());
            assert_eq!(endpoint_raw.validate().unwrap_err().rule(), 12);
            if let Target::RawEvent { body, .. } = &endpoint_raw.target {
                endpoint_raw.sensor = Some(
                    raw_event_body_endpoint(body)
                        .unwrap()
                        .endpoint_id
                        .to_string(),
                );
            }
            assert_eq!(endpoint_raw.validate().unwrap_err().rule(), 15);
            let window = TimeWindow {
                start: event.time,
                end: event.time,
            };
            let subject = |primary| Target::Subject {
                primary,
                related_ips: vec![],
                window: window.clone(),
            };
            for target in [
                Target::RawEvent {
                    time: event.time,
                    body: super::tests::conn(),
                },
                subject(PrimarySubject::Cluster {
                    clustering_model: 1,
                    cluster_id: 2,
                }),
                subject(PrimarySubject::Sensor),
                subject(PrimarySubject::Network {
                    customer: 1,
                    name: "network".into(),
                    role: ThreatRole::Target,
                }),
                subject(PrimarySubject::Endpoint {
                    endpoint_id: Uuid::nil(),
                    ips: vec![],
                    default_route_ip: None,
                    net_state_source: NetStateSource::Observed,
                    role: ThreatRole::Actor,
                }),
            ] {
                event.sensor = Some(
                    if matches!(
                        &target,
                        Target::Subject {
                            primary: PrimarySubject::Endpoint { .. },
                            ..
                        }
                    ) {
                        Uuid::nil().to_string()
                    } else {
                        "sensor-1".into()
                    },
                );
                event.raw_event_kind = if matches!(target, Target::RawEvent { .. }) {
                    RawEventKind::Conn
                } else {
                    RawEventKind::Smb
                };
                event.target = target;
                assert_eq!(event.validate().unwrap_err().rule(), 15);
                event.score = f64::NAN;
                assert_eq!(event.validate().unwrap_err().rule(), 6);
                event.score = 0.5;
                if matches!(
                    &event.target,
                    Target::Subject {
                        primary: PrimarySubject::Endpoint { .. },
                        ..
                    }
                ) {
                    event.sensor = Some("sensor-1".into());
                    assert_eq!(event.validate().unwrap_err().rule(), 11);
                }
            }
        }
    }

    #[test]
    #[cfg(any(feature = "client", feature = "server"))]
    fn smb_list_limits_and_other_contracts_remain_producer_obligations() {
        for mut event in crate::test::detection_events()
            .into_iter()
            .filter(|e| (65..=66).contains(&u32::from(e.detection_model)))
        {
            match &mut event.detail {
                Detail::RemoteFileEncryption(d) => {
                    d.servers.resize(65, d.servers.first().unwrap().clone());
                    d.sources.resize(17, *d.sources.first().unwrap());
                    d.shares.resize(17, "share".into());
                    d.examples.resize(17, d.examples.first().unwrap().clone());
                    d.bases = vec![
                        RemoteFileEncryptionBasis::HighBaseline,
                        RemoteFileEncryptionBasis::Burst,
                    ];
                    d.counts.clear();
                }
                Detail::CredentialStoreRead(d) => {
                    d.servers.resize(65, d.servers.first().unwrap().clone());
                    d.files.resize(17, "file".into());
                }
                _ => unreachable!(),
            }
            assert_eq!(event.validate(), Ok(()));
        }
    }
}

#[cfg(test)]
mod reverse_connection_tests;
