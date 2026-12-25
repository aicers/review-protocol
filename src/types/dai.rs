//! Device identification (DAI): the observations an agent extracts from
//! sensor records and the per-day address range counts it reports to the
//! manager.
//!
//! An agent reads sensor records, reduces them to observations per 5-minute
//! slot and sends each slot with [`DaiObservationBatch`]. The manager keeps
//! the read cursors ([`DaiCursors`]) and decides which devices own which IP
//! addresses. Per sensor and per UTC day, the agent also sends range counts
//! with [`DaiRangeDay`], so the manager can propose unregistered ranges. A
//! day counts either the private and CGNAT addresses the sensor saw outside
//! the customer's registered networks, or the IPv6 prefixes that routers
//! advertised, public ones included; [`DaiRangeEvidence`] says which.
//!
//! Evidence from the records endpoints produce travels in messages of its
//! own, such as [`DaiHostObservationBatch`](super::DaiHostObservationBatch)
//! and [`DaiHostSnapshot`](super::DaiHostSnapshot). An endpoint is not a DAI
//! sensor, and nothing below applies to it.
//!
//! # Units
//!
//! Every time is an `i64` count of nanoseconds since the UNIX epoch, and
//! every date an `i32` count of days since the UNIX epoch, in UTC.
//!
//! # Sensor lists
//!
//! `get_dai_extractor_config` and `get_dai_cursors` take the names of the
//! sensors the agent takes. A list that is exactly `["all"]` stands for every
//! sensor that belongs to a customer. Any other list is answered for only the
//! named sensors that belong to a customer; the other names are left out of
//! the answer, not reported as errors.
//!
//! # Channels
//!
//! [`DaiSensorConfig::channels`] lists the capture channels of a sensor that
//! the agent counts apart. An observation from a listed channel carries that
//! channel in [`DaiObservation::channel`]. Observations from all other
//! channels of the sensor are merged together and carry none.
//!
//! Only observations are split by channel. Slots, cursors, late slots,
//! re-extraction marks and range days stay per sensor.
//!
//! # Hashes
//!
//! This crate computes none of the values below; the agent and the manager
//! do, by these rules. "The encoding" of a value is its bincode 2 serde
//! encoding under `bincode::config::standard()`, the encoding of every
//! request of this protocol.
//!
//! - **Identifier hash** of an observation: the first 16 bytes of SHA-256
//!   over the encoding of the tuple of its body's identifier fields (see
//!   [`DaiObservationBody`]), in declaration order. Neither the kind nor the
//!   channel is part of it.
//! - **Config revision** ([`DaiExtractorConfig::revision`], and
//!   `config_revision` in every [`DaiStoreAck`]): the first 8 bytes of
//!   SHA-256, read as a little-endian `u64`, over the encoding of the
//!   `sensors` list of the config returned to that agent, that is, the
//!   config without `revision`.
//! - **Network digest** (`network_digest`): the first 8 bytes of SHA-256,
//!   read as a little-endian `u64`, over the encoding of the tuple
//!   `(internal, registered)` of the sensor's customer (see
//!   [`DaiSensorConfig`]), after sorting each list inside both groups
//!   ascending — `hosts` and `networks` by their `Ord`, `ip_ranges` by
//!   `(start, end)` — without removing duplicates.

use std::net::IpAddr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_repr::{Deserialize_repr, Serialize_repr};

use super::HostNetworkGroup;

/// The extractor configuration the manager answers to
/// `get_dai_extractor_config`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaiExtractorConfig {
    /// The config revision: the first 8 bytes of SHA-256, read as a
    /// little-endian `u64`, over the bincode 2 standard-config serde encoding
    /// of `sensors`. Every [`DaiStoreAck`] carries the manager's current
    /// value as `config_revision`, so an agent sees when to refetch.
    pub revision: u64,
    /// One entry per sensor that belongs to a customer, of those the request
    /// named (or of all such sensors for `["all"]`), sorted by `sensor`
    /// ascending, so the same content always gives the same `revision`.
    pub sensors: Vec<DaiSensorConfig>,
}

/// The configuration of one sensor in a [`DaiExtractorConfig`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaiSensorConfig {
    /// The sensor name.
    pub sensor: String,
    /// The sensor's configuration epoch. It rises by one whenever the
    /// sensor's customer, site, channel assignment, `channels`, enabled flag,
    /// networks or enabled kinds change, and never falls.
    pub config_epoch: u64,
    /// The network digest of the sensor's customer: the first 8 bytes of
    /// SHA-256, read as a little-endian `u64`, over the bincode 2
    /// standard-config serde encoding of the tuple `(internal, registered)`,
    /// after sorting each list inside both groups ascending (`hosts` and
    /// `networks` by their `Ord`, `ip_ranges` by `(start, end)`), without
    /// removing duplicates.
    pub network_digest: u64,
    /// The customer the sensor belongs to.
    pub customer_id: u32,
    /// The sensor's site.
    pub site: String,
    /// Whether extraction is enabled for the sensor.
    pub enabled: bool,
    /// The customer's Intranet and Gateway networks.
    pub internal: HostNetworkGroup,
    /// All of the customer's registered networks, of any kind.
    pub registered: HostNetworkGroup,
    /// The new observation kinds enabled for the sensor's customer, in
    /// ascending number order: 2, 6, 19, 20, 21, 27, 28, 29, 31 and 37.
    /// The eight existing kinds are always on and never listed here, and
    /// neither are the kinds that do not come from a sensor: 13 through 16
    /// and 23.
    pub kinds: Vec<DaiObservationKind>,
    /// The sensor's channels that the agent counts apart, sorted by
    /// (`input_port`, `channel_vlan`) ascending, the `Ord` of [`DaiChannel`],
    /// without duplicates. It is part of `sensors`, so it enters
    /// [`DaiExtractorConfig::revision`].
    pub channels: Vec<DaiChannel>,
}

/// A capture channel of a sensor.
///
/// The sensor, `input_port` and `channel_vlan` together identify the channel.
/// Both fields mean the same as in
/// [`CaptureOrigin`](super::raw_event::CaptureOrigin).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DaiChannel {
    /// The device name of the sensor's input port, e.g. `0000:3b:00.0`.
    pub input_port: String,
    /// The ID of the channel's VLAN tag, or `None` for the untagged channel,
    /// which is a channel of its own.
    pub channel_vlan: Option<u16>,
}

/// The read cursors the manager answers to `get_dai_cursors`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaiCursors {
    /// The manager's restore generation. Every send carries the value the
    /// agent held; a different one is answered with a resync.
    pub restore_generation: u64,
    /// One entry per (sensor, kind), excluding kinds disabled for the
    /// sensor's customer. An agent sends no slot for a (sensor, kind)
    /// without a cursor entry.
    pub entries: Vec<DaiCursorEntry>,
    /// The range days the agent still has to collect or recollect.
    ///
    /// Only days within the last 30 days are listed, and of those only days
    /// that carry a recollect mark or are not stored yet, that are after the
    /// sensor's first cursor date, and whose end plus the allowed delay plus
    /// one hour has passed.
    pub range_days: Vec<DaiRangeDayState>,
}

/// The cursor of one (sensor, kind) in [`DaiCursors`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaiCursorEntry {
    /// The sensor name.
    pub sensor: String,
    /// The observation kind.
    pub kind: DaiObservationKind,
    /// The slot boundary up to which every slot of this (sensor, kind) is
    /// stored. Nanoseconds since the UNIX epoch.
    pub cursor: i64,
    /// The time before which the agent counts no record. Nanoseconds since
    /// the UNIX epoch.
    pub read_floor: i64,
    /// The slots marked for re-extraction, with their marks.
    pub reextract: Vec<DaiReextractMark>,
}

/// A slot marked for re-extraction, and the mark it carries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaiReextractMark {
    /// The observation kind of the slot.
    pub kind: DaiObservationKind,
    /// The start of the slot. Nanoseconds since the UNIX epoch.
    pub slot_start: i64,
    /// The mark. A batch that re-extracts this slot carries it as
    /// [`DaiObservationBatch::reextract_mark`].
    pub mark: u64,
}

/// A range day listed in [`DaiCursors::range_days`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaiRangeDayState {
    /// The sensor name.
    pub sensor: String,
    /// The day. Days since the UNIX epoch, in UTC.
    pub date: i32,
    /// The evidence the day is counted from.
    pub evidence: DaiRangeEvidence,
    /// The recollect mark the day carries, if any. A [`DaiRangeDay`] that
    /// recollects the day carries the mark it had here at the start of the
    /// round.
    pub mark: Option<u64>,
    /// The version stored for the day, if any.
    pub stored_version: Option<u64>,
}

/// One part of one send of the observations of one slot, the argument of
/// `send_dai_observations`.
///
/// One send of one slot has one random `send_id` and parts
/// `0..part_count`. The metadata of a send, `last_record_time`, `late_slots`,
/// `reextract_mark`, `lost_before`, `counted_from`, `left_out` and
/// `left_out_one_device`, is identical across its parts. A part whose metadata
/// disagrees with the earlier parts is answered with [`DaiStoreAck::Resync`].
///
/// # Observations left out
///
/// A sender can limit how many observations it holds for a slot. `left_out`
/// and `left_out_one_device` say how many it left out of the slot. Both are 0
/// if nothing was left out, which is the normal case. A send with a number
/// above 0 is otherwise an ordinary one, and it completes the slot.
///
/// "Device" here is the value an observation is about, such as its MAC or IP
/// address. It is not a device of the manager's inventory.
///
/// The numbers count how often an observation was left out: one that is left
/// out twice counts twice. So only whether a number is 0 is exact.
///
/// A sender sends at most a fixed number of addresses for one MAC address in
/// [`DaiObservationBody::NeighborDiscovery`]. An address beyond that number is
/// not counted for that reason alone.
///
/// # Receiver filtering
///
/// The receiver drops, one observation at a time, an observation whose body
/// variant disagrees with `kind`, whose times fall outside the slot (including
/// `time` in `DhcpLease`, `RadiusSession` and `Dhcpv6Lease`), or that has a
/// string field, byte field (`Vec<u8>`), or element of a string list longer
/// than 512 bytes, and keeps the rest of the batch. The sender trims
/// [`DaiObservationBody::SoftwareString`]'s `text` and cuts it at 512 bytes;
/// it also cuts [`DaiObservationBody::AccountString`]'s `account` and each
/// string of [`DaiObservationBody::MdnsAdvert`]'s `txt` at 512 bytes.
/// Other oversized fields are not cut; their observation is dropped.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaiObservationBatch {
    /// The restore generation the agent held when it counted the slot.
    pub restore_generation: u64,
    /// The sensor's config epoch the agent held when it counted the slot.
    pub config_epoch: u64,
    /// The network digest the agent held when it counted the slot.
    pub network_digest: u64,
    /// The sensor name.
    pub sensor: String,
    /// The observation kind of every observation in the batch.
    pub kind: DaiObservationKind,
    /// The start of the slot. Nanoseconds since the UNIX epoch.
    pub slot_start: i64,
    /// The slot length in seconds (300).
    pub slot_len_secs: u32,
    /// The random identifier of this send, shared by all its parts.
    pub send_id: u64,
    /// The index of this part, in `0..part_count`.
    pub part: u32,
    /// The number of parts of this send.
    pub part_count: u32,
    /// The observations of this part.
    pub observations: Vec<DaiObservation>,
    /// The time of the last record the agent received from the sensor.
    /// Nanoseconds since the UNIX epoch.
    pub last_record_time: Option<i64>,
    /// Slots to be re-extracted because a record for them arrived after they
    /// were closed or counted.
    pub late_slots: Vec<DaiLateSlot>,
    /// Set when the batch is the result of re-extracting a slot, to that
    /// slot's mark (from [`DaiCursorEntry::reextract`]).
    pub reextract_mark: Option<u64>,
    /// Set when the agent skipped everything before this time. Nanoseconds
    /// since the UNIX epoch.
    pub lost_before: Option<i64>,
    /// The later of `slot_start` and the read floor the agent used.
    /// Nanoseconds since the UNIX epoch.
    pub counted_from: i64,
    /// How many observations the sender left out of the slot because of a
    /// limit that applies to many devices or to the whole slot. The receiver
    /// cannot tell which devices they were about.
    pub left_out: u64,
    /// How many observations the sender left out of the slot only because a
    /// single device had more observations of the kind than the sender keeps
    /// for one device. The observations of all other devices are complete as
    /// far as this number goes.
    pub left_out_one_device: u64,
}

/// A slot to be re-extracted, listed in [`DaiObservationBatch::late_slots`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaiLateSlot {
    /// The observation kind of the slot.
    pub kind: DaiObservationKind,
    /// The start of the slot. Nanoseconds since the UNIX epoch.
    pub slot_start: i64,
    /// The difference between the receive time and the record time of the
    /// late record. In nanoseconds.
    pub delay_ns: i64,
}

/// One observation in a slot.
///
/// Observations with the same (sensor, `channel`, kind, identifier) in one slot
/// are sent once, with their values merged: `first_seen` is the minimum,
/// `last_seen` the maximum, `count` the sum, and
/// [`DaiObservationBody::Service`]'s `external_client` the logical OR. A
/// `DhcpLease`, `RadiusSession` and `Dhcpv6Lease` each carry their record
/// time in `time`, with `first_seen` = `last_seen` = `time` and `count` 1.
/// They merge only when both observations have the same `channel` and the same
/// identifier, including `time`. A `Dhcpv6Lease` is one observation per address
/// or prefix of a record; the other two are one observation per record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaiObservation {
    /// The time of the earliest record merged into this observation.
    /// Nanoseconds since the UNIX epoch.
    pub first_seen: i64,
    /// The time of the latest record merged into this observation.
    /// Nanoseconds since the UNIX epoch.
    pub last_seen: i64,
    /// The number of records merged into this observation.
    pub count: u32,
    /// What was observed.
    pub body: DaiObservationBody,
    /// The channel the observation came from, when it is one of the sensor's
    /// [`DaiSensorConfig::channels`]. `None` for an observation from any other
    /// channel; those are merged together. It is not part of the identifier
    /// hash.
    pub channel: Option<DaiChannel>,
}

/// The kind of an observation or of another source of evidence.
///
/// A sensor's observations have the kind of their [`DaiObservationBody`]. The
/// kinds 13 through 16 are evidence from endpoints and travel only in the host
/// messages: 13, 14 and 15 in a
/// [`DaiHostObservationBatch`](super::DaiHostObservationBatch) and 16 in a
/// [`DaiHostSnapshot`](super::DaiHostSnapshot). The kind 23 only names a
/// source of evidence inside the manager and is never sent in any message.
/// None of these five appears in [`DaiSensorConfig::kinds`], [`DaiCursors`] or
/// [`DaiObservationBatch`].
///
/// A kind is serialized as its number in every format, never as its name or
/// declaration index, and an unknown number fails to deserialize. The
/// numbers are fixed; number 36 is reserved for a later stage.
#[derive(
    Clone, Copy, Debug, Deserialize_repr, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize_repr,
)]
#[repr(u8)]
pub enum DaiObservationKind {
    /// [`DaiObservationBody::DhcpLease`].
    DhcpLease = 1,
    /// [`DaiObservationBody::DhcpFingerprint`].
    DhcpFingerprint = 2,
    /// [`DaiObservationBody::DhcpServer`].
    DhcpServer = 3,
    /// [`DaiObservationBody::Kerberos`].
    Kerberos = 4,
    /// [`DaiObservationBody::Ntlm`].
    Ntlm = 5,
    /// [`DaiObservationBody::AccountString`].
    AccountString = 6,
    /// [`DaiObservationBody::Service`].
    Service = 7,
    /// [`DaiObservationBody::SoftwareString`].
    SoftwareString = 8,
    /// Domain controller logs:
    /// [`DaiHostObservationBody::DcKerberos`](super::DaiHostObservationBody::DcKerberos)
    /// and
    /// [`DaiHostObservationBody::DcGroupMember`](super::DaiHostObservationBody::DcGroupMember).
    DcLog = 13,
    /// Windows logons:
    /// [`DaiHostObservationBody::Logon`](super::DaiHostObservationBody::Logon)
    /// with `os` Windows.
    WindowsLogon = 14,
    /// Linux logons:
    /// [`DaiHostObservationBody::Logon`](super::DaiHostObservationBody::Logon)
    /// with `os` Linux, and
    /// [`DaiHostObservationBody::Sudo`](super::DaiHostObservationBody::Sudo).
    LinuxLogon = 15,
    /// Host state tables, [`DaiHostSnapshot`](super::DaiHostSnapshot).
    HostState = 16,
    /// [`DaiObservationBody::MdnsAdvert`].
    MdnsAdvert = 19,
    /// [`DaiObservationBody::ArpPair`].
    ArpPair = 20,
    /// [`DaiObservationBody::SynFingerprint`].
    SynFingerprint = 21,
    /// [`DaiObservationBody::DnsName`].
    DnsName = 22,
    /// What an endpoint reports, as a source of evidence inside the manager.
    /// Never sent in any message.
    EndpointReport = 23,
    /// [`DaiObservationBody::RadiusSession`].
    RadiusSession = 27,
    /// [`DaiObservationBody::NbnsLlmnrName`].
    NbnsLlmnrName = 28,
    /// [`DaiObservationBody::SsdpAdvert`].
    SsdpAdvert = 29,
    /// [`DaiObservationBody::Dhcpv6Lease`].
    Dhcpv6Lease = 31,
    /// [`DaiObservationBody::IpActivity`].
    IpActivity = 34,
    /// [`DaiObservationBody::NeighborDiscovery`].
    NeighborDiscovery = 37,
}

/// What an observation saw.
///
/// Each variant's fields split into the identifier and the values. In
/// `DhcpLease` the identifier is `time` through `giaddr`, and `client_id`,
/// `hostname`, `lease_secs`, `subnet_mask` and `routers` are values. In
/// `Service`, `external_client` is a value and the other fields are the
/// identifier. In every other variant all fields are the identifier.
///
/// The identifier hash is the first 16 bytes of SHA-256 over the bincode 2
/// standard-config serde encoding of the tuple of the identifier fields, in
/// declaration order; neither the kind nor the observation's channel is part of
/// it. `DhcpLease`, `RadiusSession` and `Dhcpv6Lease` carry `time` in that
/// identifier and merge only with an observation of the same channel with an
/// identical identifier, including `time` (see [`DaiObservation`]).
/// A `Dhcpv6Lease` represents one address or prefix of a record.
/// No field of any variant carries a password or other credential, including
/// an LDAP simple-bind password or a RADIUS `User-Password`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DaiObservationBody {
    /// A DHCP message about a lease, one observation per record.
    DhcpLease {
        /// The record time. Nanoseconds since the UNIX epoch.
        time: i64,
        /// The DHCP message.
        msg: DaiDhcpMsg,
        /// The leased address.
        ip: IpAddr,
        /// The client hardware address.
        chaddr: Vec<u8>,
        /// The transaction ID.
        xid: u32,
        /// The address of the server that sent the message.
        server_ip: IpAddr,
        /// The server identifier option, if present.
        server_id: Option<IpAddr>,
        /// The relay agent address.
        giaddr: IpAddr,
        /// The client identifier option, if present. A value.
        client_id: Option<Vec<u8>>,
        /// The host name option, if present. A value.
        hostname: Option<String>,
        /// The lease time in seconds, if present. A value.
        lease_secs: Option<u32>,
        /// The subnet mask option, if present. A value.
        subnet_mask: Option<IpAddr>,
        /// The router option. A value.
        routers: Vec<IpAddr>,
    },
    /// A DHCP server.
    DhcpServer {
        /// The server's address.
        server_ip: IpAddr,
        /// The server identifier option, if present.
        server_id: Option<IpAddr>,
    },
    /// A Kerberos exchange.
    Kerberos {
        /// The client's address.
        client_ip: IpAddr,
        /// The realm.
        realm: String,
        /// The client principal name components.
        cname: Vec<String>,
        /// The service principal name components.
        sname: Vec<String>,
        /// The Kerberos message type.
        msg_type: u8,
        /// Whether the exchange was accepted.
        accepted: bool,
        /// The pre-authentication type.
        preauth: u8,
        /// The Kerberos error code, if the exchange failed.
        error_code: Option<u32>,
        /// The KDC that answered.
        server_ip: IpAddr,
    },
    /// An NTLM authentication.
    Ntlm {
        /// The client's address.
        ip: IpAddr,
        /// The workstation name.
        workstation: String,
        /// The user name.
        user: String,
        /// The domain name.
        domain: String,
        /// Whether the authentication succeeded.
        success: bool,
        /// The server of the authentication.
        server_ip: IpAddr,
    },
    /// A service a host answered on.
    Service {
        /// The server's address.
        server_ip: IpAddr,
        /// The server port.
        port: u16,
        /// The IP protocol number.
        proto: u8,
        /// A value: true if any record in the slot had a client outside the
        /// customer's registered networks. Merged with the logical OR.
        external_client: bool,
    },
    /// A software identification string.
    SoftwareString {
        /// The address of the host the string identifies.
        ip: IpAddr,
        /// Which side of the connection the host was.
        side: DaiSide,
        /// Where the string came from.
        source: DaiSoftwareSource,
        /// The string, trimmed and cut at 512 bytes by the sender.
        text: String,
    },
    /// A DNS name resolved to an address.
    DnsName {
        /// The name.
        name: String,
        /// The address.
        ip: IpAddr,
        /// Whether this is a query name, a canonical name reached through a
        /// CNAME chain, or a PTR name.
        source: DaiDnsNameSource,
    },
    /// Activity of an address.
    IpActivity {
        /// The address.
        ip: IpAddr,
        /// Which side of the connection the address was.
        side: DaiSide,
    },
    /// A DHCPDISCOVER or DHCPREQUEST sent by the client.
    DhcpFingerprint {
        /// The client MAC address.
        mac: [u8; 6],
        /// The client message.
        msg: DaiDhcpClientMsg,
        /// Option 55, in the order sent.
        param_req_list: Vec<u8>,
        /// Option 60, the vendor class identifier.
        class_id: Vec<u8>,
        /// The type byte of option 61; `None` when the option is absent.
        client_id_type: Option<u8>,
        /// Option 93's architecture list.
        client_arch: Vec<u16>,
        /// The requested lease time in seconds.
        lease_secs: Option<u32>,
        /// The hardware address type.
        htype: u8,
        /// The relay hop count.
        hops: u8,
        /// The DHCP flags.
        flags: u16,
        /// The server host name field.
        sname: String,
        /// The boot file name field.
        file: String,
        /// The IP TTL of the packet, when available.
        ip_ttl: Option<u8>,
        /// True for a REQUEST with a non-zero `ciaddr`.
        renewing: bool,
    },
    /// An account name seen in cleartext.
    AccountString {
        /// The client's address.
        client_ip: IpAddr,
        /// The server's address.
        server_ip: IpAddr,
        /// The protocol that carried the name.
        source: DaiAccountSource,
        /// The name only, never a password or credential; cut at 512 bytes by the sender.
        account: String,
        /// The LDAP bind result; `None` when unknown or not applicable.
        success: Option<bool>,
    },
    /// A host name advertised for an address by mDNS.
    MdnsAdvert {
        /// The host's address.
        ip: IpAddr,
        /// The advertised host name.
        host: String,
        /// The service types the host advertised.
        services: Vec<String>,
        /// Selected `key=value` TXT strings, each cut at 512 bytes by the sender.
        txt: Vec<String>,
    },
    /// The sender MAC and IP of an ARP packet.
    ArpPair {
        /// The sender's MAC address.
        mac: [u8; 6],
        /// The sender's IP address.
        ip: IpAddr,
        /// The VLAN identifier, if present.
        vlan: Option<u16>,
        /// Whether this is a gratuitous ARP.
        gratuitous: bool,
    },
    /// The source of a TCP SYN and its header fingerprint fields.
    SynFingerprint {
        /// The source IP address.
        ip: IpAddr,
        /// The frame's Ethernet source MAC, if available.
        mac: Option<[u8; 6]>,
        /// The IP TTL.
        ip_ttl: u8,
        /// The IP don't-fragment flag.
        df: bool,
        /// The TCP flags.
        tcp_flags: u8,
        /// The TCP window size.
        window: u16,
        /// The TCP window scale option.
        window_scale: Option<u8>,
        /// The TCP maximum segment size option.
        mss: Option<u16>,
        /// The TCP options fingerprint.
        options: Vec<u8>,
    },
    /// One RADIUS accounting request (Start, Stop or Interim-Update).
    RadiusSession {
        /// The record time. Nanoseconds since the UNIX epoch.
        time: i64,
        /// The accounting status.
        status: DaiAcctStatus,
        /// The accounting session identifier.
        session_id: String,
        /// The user name only, never a credential.
        user: String,
        /// The calling station identifier.
        calling_station_id: String,
        /// `calling_station_id` parsed as a MAC when it has that form.
        calling_mac: Option<[u8; 6]>,
        /// The called station identifier.
        called_station_id: String,
        /// The framed IP address, if present.
        framed_ip: Option<IpAddr>,
        /// The network access server address.
        nas_ip: IpAddr,
        /// The network access server identifier.
        nas_id: String,
        /// The network access server port number.
        nas_port: u32,
        /// The network access server port identifier.
        nas_port_id: String,
        /// The network access server port type.
        nas_port_type: u32,
        /// The accounting server that answered.
        server_ip: IpAddr,
    },
    /// A unique name for an address from NBNS or LLMNR.
    NbnsLlmnrName {
        /// The address the name identifies.
        ip: IpAddr,
        /// The unique name.
        name: String,
        /// The protocol that supplied the name.
        source: DaiLocalNameSource,
        /// The `NetBIOS` suffix byte (NBNS only).
        suffix: Option<u8>,
        /// The unit ID of a node-status response, if present.
        unit_id: Option<[u8; 6]>,
    },
    /// An SSDP advertisement.
    SsdpAdvert {
        /// The advertising host's address.
        ip: IpAddr,
        /// The `NT` of a NOTIFY or the `ST` of a search response.
        kind: String,
        /// The `USN` header.
        usn: String,
        /// The `SERVER` header.
        server: String,
    },
    /// One address (`IA_NA`) or delegated prefix (`IA_PD`) of a Reply, Release or Decline.
    Dhcpv6Lease {
        /// The record time. Nanoseconds since the UNIX epoch.
        time: i64,
        /// The `DHCPv6` message.
        msg: DaiDhcpv6Msg,
        /// The client DUID.
        duid: Vec<u8>,
        /// The first two bytes of `duid`.
        duid_type: u16,
        /// The link-layer address inside a DUID-LLT or DUID-LL with Ethernet hardware type.
        duid_mac: Option<[u8; 6]>,
        /// The identity association identifier.
        iaid: u32,
        /// The address or delegated prefix.
        ip: IpAddr,
        /// The prefix length, set for a delegated prefix (`IA_PD`).
        prefix_len: Option<u8>,
        /// The valid lifetime in seconds.
        valid_lifetime: u32,
        /// The preferred lifetime in seconds.
        preferred_lifetime: u32,
        /// The server DUID.
        server_duid: Vec<u8>,
        /// The `DHCPv6` server's address.
        server_ip: IpAddr,
        /// The innermost relay's link address, if present.
        link_addr: Option<IpAddr>,
    },
    /// The MAC and IPv6 address of a neighbor solicitation (NS, `ICMPv6` type
    /// 135) or neighbor advertisement (NA, type 136).
    ///
    /// [`DaiNeighborClaim`] says which records give an observation, and which
    /// address of the record `ip` is.
    NeighborDiscovery {
        /// The Ethernet source MAC of the frame, not the link-layer address
        /// option.
        mac: [u8; 6],
        /// The IPv6 address: the target address of an NA or of an NS from
        /// `::`, the source address of any other NS.
        ip: IpAddr,
        /// The VLAN ID of the original network, as in
        /// [`CaptureOrigin::vlan`](super::raw_event::CaptureOrigin::vlan).
        vlan: Option<u16>,
        /// How strongly the record ties `ip` to `mac`.
        claim: DaiNeighborClaim,
        /// The R (Router) flag of an NA; false for an NS.
        router: bool,
    },
}

/// How strongly a [`DaiObservationBody::NeighborDiscovery`] ties its `ip` to
/// its `mac`.
///
/// NS is a neighbor solicitation (`ICMPv6` type 135) and NA a neighbor
/// advertisement (type 136).
///
/// | Record | `ip` | `claim` | Meaning |
/// | --- | --- | --- | --- |
/// | NA with the O (Override) flag | target address | `Claimed` | The host says it uses the address |
/// | NS from a unicast source | source address | `Claimed` | The host is asking from the address |
/// | NA without the O flag and without a link-layer address option | target address | `Confirmed` | The host answers a peer that already knows it. A device answering for another one can send this too |
/// | NS from `::` | target address | `Tentative` | The host checks whether the address is free before using it (duplicate address detection) |
///
/// An NA without the O flag that has a link-layer address option gives no
/// observation, because it can be a proxy or anycast answer. Router
/// solicitations, router advertisements and Redirect messages give none
/// either. The sender applies these rules; this crate does not check them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DaiNeighborClaim {
    /// The host says it uses the address, or asks from it.
    Claimed,
    /// The host answers a peer that already knows it. A device answering for
    /// another one can send this too.
    Confirmed,
    /// The host checks whether the address is free before using it.
    Tentative,
}

/// The DHCP client message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DaiDhcpClientMsg {
    /// DHCPDISCOVER.
    Discover,
    /// DHCPREQUEST.
    Request,
}

/// The protocol carrying an account name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DaiAccountSource {
    /// Remote Desktop Protocol.
    Rdp,
    /// Lightweight Directory Access Protocol.
    Ldap,
    /// Hypertext Transfer Protocol.
    Http,
    /// File Transfer Protocol.
    Ftp,
}

/// The RADIUS accounting status.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DaiAcctStatus {
    /// The start of a session.
    Start,
    /// The end of a session.
    Stop,
    /// An Interim-Update for a session.
    Interim,
}

/// The protocol supplying a local name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DaiLocalNameSource {
    /// `NetBIOS` Name Service.
    Nbns,
    /// Link-Local Multicast Name Resolution.
    Llmnr,
}

/// The `DHCPv6` message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DaiDhcpv6Msg {
    /// A Reply message.
    Reply,
    /// A Release message.
    Release,
    /// A Decline message.
    Decline,
}

/// The origin of a DNS name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DaiDnsNameSource {
    /// The query name.
    Query,
    /// A canonical name reached through a CNAME chain.
    Canonical,
    /// A PTR name.
    Ptr,
}

/// The DHCP message a [`DaiObservationBody::DhcpLease`] records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DaiDhcpMsg {
    /// DHCPACK to a DHCPREQUEST.
    Ack,
    /// DHCPACK to a DHCPINFORM.
    InformAck,
    /// DHCPRELEASE.
    Release,
    /// DHCPDECLINE.
    Decline,
}

/// The side of a connection a host was on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DaiSide {
    /// The client side.
    Client,
    /// The server side.
    Server,
}

/// Where a [`DaiObservationBody::SoftwareString`] came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DaiSoftwareSource {
    /// An SSH version string.
    Ssh,
    /// An HTTP `User-Agent` header.
    HttpUserAgent,
    /// A TLS certificate subject.
    TlsCertSubject,
}

/// The manager's answer to `send_dai_observations` and `send_dai_range_day`.
///
/// Every variant carries the manager's current restore generation and
/// config revision. The config revision is computed as
/// [`DaiExtractorConfig::revision`] is, over the config the manager returns
/// to that agent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DaiStoreAck {
    /// The part was accepted and the send is not complete yet; cursors and
    /// marks are unchanged. Used only for observation sends.
    Staged {
        /// The manager's restore generation.
        restore_generation: u64,
        /// The manager's config revision.
        config_revision: u64,
    },
    /// The send is complete and the slot (or day) is stored.
    Stored {
        /// The manager's restore generation.
        restore_generation: u64,
        /// The manager's config revision.
        config_revision: u64,
        /// The marks assigned to the send's `late_slots`. A repeated part of
        /// a completed send gets the same marks again.
        marks: Vec<DaiReextractMark>,
    },
    /// Nothing advanced; retry after `retry_after_ms`.
    Wait {
        /// How long to wait before retrying, in milliseconds.
        retry_after_ms: u32,
        /// The manager's restore generation.
        restore_generation: u64,
        /// The manager's config revision.
        config_revision: u64,
    },
    /// Nothing was written; the agent refetches cursors or config and
    /// recounts.
    ///
    /// The manager answers this when the restore generation, the sensor's
    /// config epoch or the network digest differs from its own, or when a
    /// part's `part_count` or send metadata (`last_record_time`,
    /// `late_slots`, `reextract_mark`, `lost_before`, `counted_from`,
    /// `left_out` or `left_out_one_device`) differs from the earlier parts of
    /// the same send; on such a part mismatch the send's earlier parts are
    /// also discarded.
    Resync {
        /// The manager's restore generation.
        restore_generation: u64,
        /// The manager's config revision.
        config_revision: u64,
    },
}

/// The evidence a range day is counted from.
///
/// It decides what the fields of a [`DaiRangeDay`] and its [`DaiRangeBlock`]s
/// mean:
///
/// | Field | `Sensor` | `RouterAdvertisement` |
/// | --- | --- | --- |
/// | [`DaiRangeBlock::block`] | An address block seen outside the customer's registered networks | The advertised prefix with its host bits cleared, IPv6 only, 48 to 64 bits long. It can be a public prefix |
/// | [`DaiRangeBlock::distinct_addrs`] | The number of distinct addresses seen in the block | The number of distinct routers (MAC addresses) that advertised the prefix |
/// | [`DaiRangeBlock::conns`] | The number of connections seen in the block | The number of router advertisements that carried the prefix |
/// | [`DaiRangeBlock::saturated`] | Whether the distinct address count reached its limit | Always false |
/// | [`DaiRangeDay::subnets`] | The subnets seen outside the customer's registered networks | Always empty |
///
/// The sender keeps to these meanings and limits; this crate does not check
/// them. Later variants are appended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DaiRangeEvidence {
    /// The private and CGNAT addresses in the sensor's own records.
    Sensor,
    /// The prefixes that routers advertised in router advertisements
    /// (`ICMPv6` type 134).
    RouterAdvertisement,
}

/// A range day: one sensor, one UTC day, one kind of evidence.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DaiRangeUnit {
    /// The sensor name.
    pub sensor: String,
    /// The day. Days since the UNIX epoch, in UTC.
    pub date: i32,
    /// The evidence the day is counted from.
    pub evidence: DaiRangeEvidence,
}

/// The manager's answer to `begin_dai_range_day`.
///
/// A granted round raises the unit's version and grants a lease with a fresh
/// random `lease_token`. While the round runs, the agent renews the lease
/// with `renew_dai_range_day`, which answers the new lease end, or `None`
/// when the token is no longer the unit's current one; the agent then stops.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DaiRangeGrant {
    /// The round is granted.
    Granted {
        /// The unit's new version, carried by the [`DaiRangeDay`] of this
        /// round.
        version: u64,
        /// The lease token, carried by the [`DaiRangeDay`] of this round and
        /// by every renewal.
        lease_token: u64,
        /// When the lease ends. Nanoseconds since the UNIX epoch.
        lease_expires_at: i64,
    },
    /// Another agent holds a live lease on the unit.
    InProgress {
        /// When that lease ends. Nanoseconds since the UNIX epoch.
        lease_expires_at: i64,
    },
    /// The restore generation differs from the manager's.
    Resync,
}

/// The counts of one range day, the argument of `send_dai_range_day`.
///
/// It always carries the whole day's `blocks` and `subnets`, whose meaning
/// depends on the `evidence` of `unit`; see [`DaiRangeEvidence`]. The manager
/// answers [`DaiStoreAck::Stored`] also for a result from a superseded
/// lease, which it discards.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaiRangeDay {
    /// The restore generation the agent held when it counted the day.
    pub restore_generation: u64,
    /// The sensor's config epoch the agent held when it counted the day.
    pub config_epoch: u64,
    /// The network digest the agent held when it counted the day.
    pub network_digest: u64,
    /// The range day.
    pub unit: DaiRangeUnit,
    /// The `version` of the grant.
    pub version: u64,
    /// When the round recollects a marked day, the `mark` the day had in
    /// [`DaiCursors::range_days`] at the start of the round; `None`
    /// otherwise.
    pub mark: Option<u64>,
    /// The `lease_token` of the grant.
    pub lease_token: u64,
    /// For [`DaiRangeEvidence::Sensor`], the address blocks seen outside the
    /// customer's registered networks. For
    /// [`DaiRangeEvidence::RouterAdvertisement`], the prefixes that routers
    /// advertised.
    pub blocks: Vec<DaiRangeBlock>,
    /// For [`DaiRangeEvidence::Sensor`], the subnets seen outside the
    /// customer's registered networks. For
    /// [`DaiRangeEvidence::RouterAdvertisement`], always empty.
    pub subnets: Vec<IpNet>,
}

/// The counts of one address block or advertised prefix in a [`DaiRangeDay`].
///
/// The meaning of the fields depends on the day's [`DaiRangeEvidence`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaiRangeBlock {
    /// For [`DaiRangeEvidence::Sensor`], the address block. For
    /// [`DaiRangeEvidence::RouterAdvertisement`], the advertised prefix with
    /// its host bits cleared, IPv6 only, 48 to 64 bits long. It can be a
    /// public prefix.
    pub block: IpNet,
    /// For [`DaiRangeEvidence::Sensor`], the number of distinct addresses
    /// seen in the block. For [`DaiRangeEvidence::RouterAdvertisement`], the
    /// number of distinct routers (MAC addresses) that advertised the prefix.
    pub distinct_addrs: u32,
    /// For [`DaiRangeEvidence::Sensor`], the number of connections seen in
    /// the block. For [`DaiRangeEvidence::RouterAdvertisement`], the number of
    /// router advertisements that carried the prefix.
    pub conns: u64,
    /// For [`DaiRangeEvidence::Sensor`], whether the distinct address count
    /// reached its limit. For [`DaiRangeEvidence::RouterAdvertisement`],
    /// always false.
    pub saturated: bool,
}

/// Records that arrived after their range day was counted, the argument of
/// `report_dai_range_late`.
///
/// The manager answers the marks it assigned to `late_days`; `late_subnets`
/// are recorded without a mark. An `Err` answer (for example when the
/// restore generation differs) means nothing was recorded, and the agent
/// calls `get_dai_cursors` again before reporting.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaiRangeLate {
    /// The restore generation the agent held.
    pub restore_generation: u64,
    /// The sensor name.
    pub sensor: String,
    /// The days a late record arrived for.
    pub late_days: Vec<DaiLateDay>,
    /// The subnets late records were seen in.
    pub late_subnets: Vec<DaiLateSubnet>,
}

/// A range day a late record arrived for, listed in
/// [`DaiRangeLate::late_days`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaiLateDay {
    /// The day. Days since the UNIX epoch, in UTC.
    pub date: i32,
    /// The evidence the day is counted from.
    pub evidence: DaiRangeEvidence,
    /// The difference between the receive time and the record time of the
    /// late record. In nanoseconds.
    pub delay_ns: i64,
}

/// A subnet a late record was seen in, listed in
/// [`DaiRangeLate::late_subnets`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaiLateSubnet {
    /// The day. Days since the UNIX epoch, in UTC.
    pub date: i32,
    /// The subnet.
    pub subnet: IpNet,
}

/// A recollect mark the manager assigned to a late range day, answered by
/// `report_dai_range_late`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaiRangeMark {
    /// The day. Days since the UNIX epoch, in UTC.
    pub date: i32,
    /// The evidence the day is counted from.
    pub evidence: DaiRangeEvidence,
    /// The mark.
    pub mark: u64,
}

#[cfg(all(test, any(feature = "client", feature = "server")))]
mod bincode_tests {
    use std::fmt::Debug;

    use serde::{Serialize, de::DeserializeOwned};

    use super::*;
    use crate::test::{
        dai_cursors, dai_extractor_config, dai_observation_batches, dai_observations,
        dai_range_days, dai_range_grants, dai_range_late, dai_range_marks, dai_range_unit,
        dai_sensors, dai_store_acks,
    };

    /// Every kind of a sensor's observation with its fixed number.
    const KINDS: [(DaiObservationKind, u8); 18] = [
        (DaiObservationKind::DhcpLease, 1),
        (DaiObservationKind::DhcpFingerprint, 2),
        (DaiObservationKind::DhcpServer, 3),
        (DaiObservationKind::Kerberos, 4),
        (DaiObservationKind::Ntlm, 5),
        (DaiObservationKind::AccountString, 6),
        (DaiObservationKind::Service, 7),
        (DaiObservationKind::SoftwareString, 8),
        (DaiObservationKind::MdnsAdvert, 19),
        (DaiObservationKind::ArpPair, 20),
        (DaiObservationKind::SynFingerprint, 21),
        (DaiObservationKind::DnsName, 22),
        (DaiObservationKind::RadiusSession, 27),
        (DaiObservationKind::NbnsLlmnrName, 28),
        (DaiObservationKind::SsdpAdvert, 29),
        (DaiObservationKind::Dhcpv6Lease, 31),
        (DaiObservationKind::IpActivity, 34),
        (DaiObservationKind::NeighborDiscovery, 37),
    ];

    /// The kinds that do not come from a sensor, with their fixed numbers.
    const HOST_KINDS: [(DaiObservationKind, u8); 5] = [
        (DaiObservationKind::DcLog, 13),
        (DaiObservationKind::WindowsLogon, 14),
        (DaiObservationKind::LinuxLogon, 15),
        (DaiObservationKind::HostState, 16),
        (DaiObservationKind::EndpointReport, 23),
    ];

    /// Returns every number that belongs to no kind, the reserved 36 included.
    fn unassigned_numbers() -> Vec<u8> {
        let numbers: Vec<u8> = (0..=u8::MAX)
            .filter(|number| {
                KINDS
                    .iter()
                    .chain(&HOST_KINDS)
                    .all(|(_, assigned)| assigned != number)
            })
            .collect();
        assert!(numbers.contains(&36));
        assert!(numbers.contains(&38));
        numbers
    }

    fn encode<T: Serialize + ?Sized>(value: &T) -> Vec<u8> {
        bincode::serde::encode_to_vec(value, bincode::config::standard())
            .expect("serialization should succeed")
    }

    /// Encodes `value`, decodes it back as `T`, and asserts the result equals
    /// `value` and consumed every byte.
    fn round_trip<T: Serialize + DeserializeOwned + Debug + PartialEq>(value: &T) {
        let bytes = encode(value);
        let (decoded, len): (T, usize) =
            bincode::serde::decode_from_slice(&bytes, bincode::config::standard())
                .expect("deserialization should succeed");
        assert_eq!(len, bytes.len());
        assert_eq!(&decoded, value);
    }

    fn json_round_trip<T: Serialize + DeserializeOwned + Debug + PartialEq>(value: &T) {
        let json = serde_json::to_string(value).expect("serialization should succeed");
        let decoded: T = serde_json::from_str(&json).expect("deserialization should succeed");
        assert_eq!(&decoded, value);
    }

    #[test]
    fn kind_serializes_as_its_number() {
        for (kind, number) in KINDS {
            assert_eq!(encode(&kind), [number], "{kind:?}");
            round_trip(&kind);
        }
        for number in unassigned_numbers() {
            assert!(
                bincode::serde::decode_from_slice::<DaiObservationKind, _>(
                    &[number],
                    bincode::config::standard(),
                )
                .is_err(),
                "{number} must not decode as a kind"
            );
        }
    }

    #[test]
    fn kind_serializes_as_its_number_in_json() {
        for (kind, number) in KINDS {
            assert_eq!(serde_json::to_string(&kind).unwrap(), number.to_string());
        }
        for (kind, number) in KINDS {
            assert_eq!(
                serde_json::from_str::<DaiObservationKind>(&number.to_string()).unwrap(),
                kind
            );
        }
        for number in unassigned_numbers() {
            assert!(serde_json::from_str::<DaiObservationKind>(&number.to_string()).is_err());
        }
    }

    #[test]
    fn host_kinds_serialize_as_their_numbers() {
        for (kind, number) in HOST_KINDS {
            assert_eq!(encode(&kind), [number], "{kind:?}");
            round_trip(&kind);
            let json = serde_json::to_string(&kind).unwrap();
            assert_eq!(json, number.to_string());
            assert_eq!(
                serde_json::from_str::<DaiObservationKind>(&json).unwrap(),
                kind
            );
        }
    }

    /// Every number, in both formats, reads back as the kind it is assigned
    /// to or is rejected.
    #[test]
    fn only_assigned_kind_numbers_decode() {
        for number in 0..=u8::MAX {
            let expected = KINDS
                .iter()
                .chain(&HOST_KINDS)
                .find(|(_, assigned)| *assigned == number)
                .map(|(kind, _)| *kind);
            let decoded = bincode::serde::decode_from_slice::<DaiObservationKind, _>(
                &[number],
                bincode::config::standard(),
            );
            assert_eq!(decoded.ok(), expected.map(|kind| (kind, 1)), "{number}");
            let decoded = serde_json::from_str::<DaiObservationKind>(&number.to_string());
            assert_eq!(decoded.ok(), expected, "{number}");
        }
    }

    /// The samples carry every `DaiObservationBody` variant, so a missing
    /// one fails here rather than going untested.
    #[test]
    fn samples_cover_every_body_variant() {
        let mut kinds: Vec<DaiObservationKind> = dai_observations()
            .iter()
            .map(|observation| match observation.body {
                DaiObservationBody::DhcpLease { .. } => DaiObservationKind::DhcpLease,
                DaiObservationBody::DhcpServer { .. } => DaiObservationKind::DhcpServer,
                DaiObservationBody::Kerberos { .. } => DaiObservationKind::Kerberos,
                DaiObservationBody::Ntlm { .. } => DaiObservationKind::Ntlm,
                DaiObservationBody::Service { .. } => DaiObservationKind::Service,
                DaiObservationBody::SoftwareString { .. } => DaiObservationKind::SoftwareString,
                DaiObservationBody::DnsName { .. } => DaiObservationKind::DnsName,
                DaiObservationBody::IpActivity { .. } => DaiObservationKind::IpActivity,
                DaiObservationBody::DhcpFingerprint { .. } => DaiObservationKind::DhcpFingerprint,
                DaiObservationBody::AccountString { .. } => DaiObservationKind::AccountString,
                DaiObservationBody::MdnsAdvert { .. } => DaiObservationKind::MdnsAdvert,
                DaiObservationBody::ArpPair { .. } => DaiObservationKind::ArpPair,
                DaiObservationBody::SynFingerprint { .. } => DaiObservationKind::SynFingerprint,
                DaiObservationBody::RadiusSession { .. } => DaiObservationKind::RadiusSession,
                DaiObservationBody::NbnsLlmnrName { .. } => DaiObservationKind::NbnsLlmnrName,
                DaiObservationBody::SsdpAdvert { .. } => DaiObservationKind::SsdpAdvert,
                DaiObservationBody::Dhcpv6Lease { .. } => DaiObservationKind::Dhcpv6Lease,
                DaiObservationBody::NeighborDiscovery { .. } => {
                    DaiObservationKind::NeighborDiscovery
                }
            })
            .collect();
        kinds.sort_unstable();
        kinds.dedup();
        assert_eq!(kinds, KINDS.map(|(kind, _)| kind));
    }

    #[test]
    fn body_variant_indices_are_pinned() {
        let mut seen = [false; 18];
        for observation in dai_observations() {
            let index: u8 = match observation.body {
                DaiObservationBody::DhcpLease { .. } => 0,
                DaiObservationBody::DhcpServer { .. } => 1,
                DaiObservationBody::Kerberos { .. } => 2,
                DaiObservationBody::Ntlm { .. } => 3,
                DaiObservationBody::Service { .. } => 4,
                DaiObservationBody::SoftwareString { .. } => 5,
                DaiObservationBody::DnsName { .. } => 6,
                DaiObservationBody::IpActivity { .. } => 7,
                DaiObservationBody::DhcpFingerprint { .. } => 8,
                DaiObservationBody::AccountString { .. } => 9,
                DaiObservationBody::MdnsAdvert { .. } => 10,
                DaiObservationBody::ArpPair { .. } => 11,
                DaiObservationBody::SynFingerprint { .. } => 12,
                DaiObservationBody::RadiusSession { .. } => 13,
                DaiObservationBody::NbnsLlmnrName { .. } => 14,
                DaiObservationBody::SsdpAdvert { .. } => 15,
                DaiObservationBody::Dhcpv6Lease { .. } => 16,
                DaiObservationBody::NeighborDiscovery { .. } => 17,
            };
            assert_eq!(encode(&observation.body).first(), Some(&index));
            seen[usize::from(index)] = true;
        }
        assert!(seen.into_iter().all(|covered| covered));
    }

    #[test]
    fn enabled_kinds_change_config_encoding() {
        let config = dai_extractor_config();
        assert_eq!(config.sensors.first().unwrap().kinds.len(), 10);
        assert_eq!(
            config.sensors.get(1).unwrap().kinds,
            Vec::<DaiObservationKind>::new()
        );
        let mut changed = config.clone();
        changed.sensors.first_mut().unwrap().kinds.clear();
        assert_ne!(encode(&config.sensors), encode(&changed.sensors));
        round_trip(&config);
    }

    #[test]
    fn channels_change_config_encoding() {
        let config = dai_extractor_config();
        assert_eq!(config.sensors.first().unwrap().channels.len(), 2);
        assert_eq!(config.sensors.get(1).unwrap().channels, []);
        let mut changed = config.clone();
        changed.sensors.first_mut().unwrap().channels.pop();
        assert_ne!(encode(&config.sensors), encode(&changed.sensors));
    }

    /// Channels order by port and then tag, the untagged channel first.
    #[test]
    fn channels_order_by_port_then_tag() {
        let sorted = [
            ("p", None),
            ("p", Some(0)),
            ("p", Some(300)),
            ("q", None),
            ("q", Some(1)),
        ]
        .map(|(input_port, channel_vlan)| DaiChannel {
            input_port: input_port.to_string(),
            channel_vlan,
        });
        assert!(sorted.is_sorted_by(|a, b| a < b));
    }

    /// The channels are the last field of a sensor's configuration.
    #[test]
    fn sensor_config_wire_bytes_are_pinned() {
        #[rustfmt::skip]
        let earlier = [
            1, b's', // sensor
            3, 4, 5, // config epoch, network digest, customer
            1, b'x', // site
            1, // enabled
            0, 0, 0, // internal
            0, 0, 0, // registered
            1, 2, // one kind, 2
        ];
        let tagged = |channel_vlan| DaiChannel {
            input_port: "p".to_string(),
            channel_vlan,
        };
        for (channels, bytes) in [
            (Vec::new(), vec![0]),
            (
                vec![tagged(None), tagged(Some(300))],
                vec![2, 1, b'p', 0, 1, b'p', 1, 0xfb, 0x2c, 0x01],
            ),
        ] {
            let config = DaiSensorConfig {
                sensor: "s".to_string(),
                config_epoch: 3,
                network_digest: 4,
                customer_id: 5,
                site: "x".to_string(),
                enabled: true,
                internal: HostNetworkGroup::default(),
                registered: HostNetworkGroup::default(),
                kinds: vec![DaiObservationKind::DhcpFingerprint],
                channels,
            };
            assert_eq!(encode(&config), [&earlier[..], &bytes].concat());
            round_trip(&config);
            json_round_trip(&config);
        }
    }

    /// The channel is the last field of an observation, after its body.
    #[test]
    fn observation_wire_bytes_are_pinned() {
        #[rustfmt::skip]
        let earlier = [
            2, 4, 3, // first seen 1, last seen 2, count 3
            7, 0, 10, 0, 0, 1, 1, // IpActivity of 10.0.0.1 on the server side
        ];
        for (channel, bytes) in [
            (None, vec![0]),
            (Some(None), vec![1, 1, b'p', 0]),
            (Some(Some(300)), vec![1, 1, b'p', 1, 0xfb, 0x2c, 0x01]),
        ] {
            let observation = DaiObservation {
                first_seen: 1,
                last_seen: 2,
                count: 3,
                body: DaiObservationBody::IpActivity {
                    ip: "10.0.0.1".parse().unwrap(),
                    side: DaiSide::Server,
                },
                channel: channel.map(|channel_vlan| DaiChannel {
                    input_port: "p".to_string(),
                    channel_vlan,
                }),
            };
            assert_eq!(encode(&observation), [&earlier[..], &bytes].concat());
            round_trip(&observation);
            json_round_trip(&observation);
        }
    }

    #[test]
    fn samples_round_trip_through_json() {
        json_round_trip(&dai_extractor_config());
        for observation in dai_observations() {
            json_round_trip(&observation);
        }
        for some in [true, false] {
            assert!(
                dai_observations()
                    .iter()
                    .any(|observation| observation.channel.is_some() == some)
            );
        }
    }

    #[test]
    fn auxiliary_enum_indices_are_pinned() {
        assert_eq!(encode(&DaiDhcpClientMsg::Discover), [0]);
        round_trip(&DaiDhcpClientMsg::Discover);
        assert_eq!(encode(&DaiDhcpClientMsg::Request), [1]);
        round_trip(&DaiDhcpClientMsg::Request);
        assert_eq!(encode(&DaiAccountSource::Rdp), [0]);
        round_trip(&DaiAccountSource::Rdp);
        assert_eq!(encode(&DaiAccountSource::Ldap), [1]);
        round_trip(&DaiAccountSource::Ldap);
        assert_eq!(encode(&DaiAccountSource::Http), [2]);
        round_trip(&DaiAccountSource::Http);
        assert_eq!(encode(&DaiAccountSource::Ftp), [3]);
        round_trip(&DaiAccountSource::Ftp);
        assert_eq!(encode(&DaiAcctStatus::Start), [0]);
        round_trip(&DaiAcctStatus::Start);
        assert_eq!(encode(&DaiAcctStatus::Stop), [1]);
        round_trip(&DaiAcctStatus::Stop);
        assert_eq!(encode(&DaiAcctStatus::Interim), [2]);
        round_trip(&DaiAcctStatus::Interim);
        assert_eq!(encode(&DaiLocalNameSource::Nbns), [0]);
        round_trip(&DaiLocalNameSource::Nbns);
        assert_eq!(encode(&DaiLocalNameSource::Llmnr), [1]);
        round_trip(&DaiLocalNameSource::Llmnr);
        assert_eq!(encode(&DaiDhcpv6Msg::Reply), [0]);
        round_trip(&DaiDhcpv6Msg::Reply);
        assert_eq!(encode(&DaiDhcpv6Msg::Release), [1]);
        round_trip(&DaiDhcpv6Msg::Release);
        assert_eq!(encode(&DaiDhcpv6Msg::Decline), [2]);
        round_trip(&DaiDhcpv6Msg::Decline);
        assert_eq!(encode(&DaiDnsNameSource::Query), [0]);
        round_trip(&DaiDnsNameSource::Query);
        assert_eq!(encode(&DaiDnsNameSource::Canonical), [1]);
        round_trip(&DaiDnsNameSource::Canonical);
        assert_eq!(encode(&DaiDnsNameSource::Ptr), [2]);
        round_trip(&DaiDnsNameSource::Ptr);
    }

    #[test]
    fn request_arguments_round_trip() {
        round_trip(&dai_sensors());
        round_trip(&vec!["all".to_string()]);
        for batch in dai_observation_batches() {
            round_trip(&batch);
        }
        for observation in dai_observations() {
            round_trip(&observation);
        }
        round_trip(&(dai_range_unit(), 5_u64));
        round_trip(&(dai_range_unit(), u64::MAX));
        for day in dai_range_days() {
            round_trip(&day);
        }
        round_trip(&dai_range_late());
        round_trip(&DaiRangeLate {
            restore_generation: 0,
            sensor: String::new(),
            late_days: Vec::new(),
            late_subnets: Vec::new(),
        });
    }

    /// The two numbers of observations left out are the last two integers of a
    /// batch, and everything before them keeps the layout it had without them.
    #[test]
    fn batch_ends_with_the_numbers_left_out() {
        for sample in dai_observation_batches() {
            for (left_out, left_out_one_device, tail) in [
                (300, 7, &[251, 44, 1, 7][..]),
                (300, 0, &[251, 44, 1, 0]),
                (0, 7, &[0, 7]),
                (0, 0, &[0, 0]),
            ] {
                let batch = DaiObservationBatch {
                    left_out,
                    left_out_one_device,
                    ..sample.clone()
                };
                round_trip(&batch);
                let mut expected = encode(&(
                    batch.restore_generation,
                    batch.config_epoch,
                    batch.network_digest,
                    &batch.sensor,
                    batch.kind,
                    batch.slot_start,
                    batch.slot_len_secs,
                    batch.send_id,
                    batch.part,
                    batch.part_count,
                    &batch.observations,
                    batch.last_record_time,
                    &batch.late_slots,
                    batch.reextract_mark,
                    batch.lost_before,
                    batch.counted_from,
                ));
                expected.extend_from_slice(tail);
                assert_eq!(encode(&batch), expected);
            }
        }
    }

    #[test]
    fn replies_round_trip() {
        round_trip(&Ok::<_, String>(dai_extractor_config()));
        round_trip(&Ok::<_, String>(DaiExtractorConfig {
            revision: 0,
            sensors: Vec::new(),
        }));
        round_trip(&Ok::<_, String>(dai_cursors()));
        for ack in dai_store_acks() {
            round_trip(&Ok::<_, String>(ack));
        }
        for grant in dai_range_grants() {
            round_trip(&Ok::<_, String>(grant));
        }
        round_trip(&Ok::<Option<i64>, String>(Some(i64::MIN)));
        round_trip(&Ok::<Option<i64>, String>(None));
        round_trip(&Ok::<_, String>(dai_range_marks()));
        round_trip(&Err::<DaiStoreAck, _>("not supported".to_string()));
    }

    /// The samples carry every `DaiStoreAck` and `DaiRangeGrant` variant.
    #[test]
    fn samples_cover_every_ack_and_grant_variant() {
        let acks = dai_store_acks();
        assert!(matches!(
            acks.as_slice(),
            [
                DaiStoreAck::Staged { .. },
                DaiStoreAck::Stored { .. },
                DaiStoreAck::Wait { .. },
                DaiStoreAck::Resync { .. },
            ]
        ));
        let grants = dai_range_grants();
        assert!(matches!(
            grants.as_slice(),
            [
                DaiRangeGrant::Granted { .. },
                DaiRangeGrant::InProgress { .. },
                DaiRangeGrant::Resync,
            ]
        ));
    }

    /// Fields are encoded in declaration order with no framing between
    /// them: a range unit is its sensor, its date and its evidence index.
    #[test]
    fn range_unit_wire_bytes_are_pinned() {
        let unit = DaiRangeUnit {
            sensor: "s".to_string(),
            date: -1,
            evidence: DaiRangeEvidence::Sensor,
        };
        assert_eq!(encode(&unit), [1, b's', 1, 0]);
        assert_eq!(encode(&(unit, 300_u64)), [1, b's', 1, 0, 251, 44, 1]);
    }

    /// Asserts that `T` decodes from the indices `0..count` and from no other
    /// one-byte index.
    fn assert_only_indices_below<T: DeserializeOwned + Debug>(count: u8) {
        // 251 and above introduce a longer integer in bincode.
        for index in 0..=250 {
            let decoded =
                bincode::serde::decode_from_slice::<T, _>(&[index], bincode::config::standard());
            assert_eq!(decoded.is_ok(), index < count, "{index}: {decoded:?}");
        }
    }

    #[test]
    fn range_evidence_indices_are_pinned() {
        for (evidence, index) in [
            (DaiRangeEvidence::Sensor, 0),
            (DaiRangeEvidence::RouterAdvertisement, 1),
        ] {
            assert_eq!(encode(&evidence), [index]);
            round_trip(&evidence);
            json_round_trip(&evidence);
        }
        assert_only_indices_below::<DaiRangeEvidence>(2);
    }

    #[test]
    fn neighbor_claim_indices_are_pinned() {
        for (claim, index) in [
            (DaiNeighborClaim::Claimed, 0),
            (DaiNeighborClaim::Confirmed, 1),
            (DaiNeighborClaim::Tentative, 2),
        ] {
            assert_eq!(encode(&claim), [index]);
            round_trip(&claim);
            json_round_trip(&claim);
        }
        assert_only_indices_below::<DaiNeighborClaim>(3);
    }

    /// The fields are encoded in the order of the identifier.
    #[test]
    fn neighbor_discovery_wire_bytes_are_pinned() {
        let body = |vlan, claim, router| DaiObservationBody::NeighborDiscovery {
            mac: [1, 2, 3, 4, 5, 6],
            ip: "2001:db8::7".parse().unwrap(),
            vlan,
            claim,
            router,
        };
        #[rustfmt::skip]
        let earlier = [
            17, // variant
            1, 2, 3, 4, 5, 6, // mac
            1, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7, // IPv6 address
        ];
        assert_eq!(
            encode(&body(None, DaiNeighborClaim::Tentative, false)),
            [&earlier[..], &[0, 2, 0]].concat()
        );
        assert_eq!(
            encode(&body(Some(300), DaiNeighborClaim::Confirmed, true)),
            [&earlier[..], &[1, 0xfb, 0x2c, 0x01, 1, 1]].concat()
        );
        let mut unknown = encode(&body(None, DaiNeighborClaim::Tentative, false));
        let claim = unknown.len() - 2;
        *unknown.get_mut(claim).unwrap() = 3;
        assert!(
            bincode::serde::decode_from_slice::<DaiObservationBody, _>(
                &unknown,
                bincode::config::standard(),
            )
            .is_err()
        );
    }

    /// The samples carry every combination of `claim`, `router` and `vlan`
    /// presence, which the round trips above then cover.
    #[test]
    fn samples_cover_every_neighbor_discovery_form() {
        let mut forms: Vec<_> = dai_observations()
            .into_iter()
            .filter_map(|observation| match observation.body {
                DaiObservationBody::NeighborDiscovery {
                    vlan,
                    claim,
                    router,
                    ..
                } => Some((claim, router, vlan.is_some())),
                _ => None,
            })
            .collect();
        forms.sort_unstable();
        forms.dedup();
        assert_eq!(forms.len(), 3 * 2 * 2);
    }

    #[test]
    fn router_advertisement_range_messages_round_trip() {
        let evidence = DaiRangeEvidence::RouterAdvertisement;
        let day = dai_range_days()
            .into_iter()
            .find(|day| day.unit.evidence == evidence)
            .expect("the samples have a router advertisement day");
        assert_ne!(day.blocks, []);
        round_trip(&day);
        json_round_trip(&day);

        let state = DaiRangeDayState {
            sensor: "s".to_string(),
            date: 20_527,
            evidence,
            mark: Some(1),
            stored_version: None,
        };
        round_trip(&state);
        json_round_trip(&state);

        let late = DaiLateDay {
            date: 20_527,
            evidence,
            delay_ns: 1,
        };
        round_trip(&late);
        json_round_trip(&late);

        let mark = DaiRangeMark {
            date: 20_527,
            evidence,
            mark: 1,
        };
        round_trip(&mark);
        json_round_trip(&mark);
    }
}
