//! Host evidence for device and account identification (DAI): what an agent
//! extracts from the records endpoints produce and sends to the manager.
//!
//! The evidence comes from domain controller logs, Windows and Linux logons
//! and host state tables. An endpoint is not a DAI sensor: host evidence has
//! no read cursor, config epoch, network digest or re-extraction mark, and it
//! never travels in the sensor-side messages.
//!
//! # Extractor role
//!
//! Only one agent per customer extracts. An agent calls `get_dai_host_config`
//! once a minute. Each call by the agent that holds or obtains the role
//! grants it for 3 minutes or renews it. The other four requests are answered
//! `NotExtractor` when the caller does not hold the role for the `customer_id`
//! in the message.
//!
//! # Kinds
//!
//! | Kind | Number | Message |
//! | --- | --- | --- |
//! | [`DcLog`](DaiObservationKind::DcLog) | 13 | [`DaiHostObservationBatch`] |
//! | [`WindowsLogon`](DaiObservationKind::WindowsLogon) | 14 | [`DaiHostObservationBatch`] |
//! | [`LinuxLogon`](DaiObservationKind::LinuxLogon) | 15 | [`DaiHostObservationBatch`] |
//! | [`HostState`](DaiObservationKind::HostState) | 16 | [`DaiHostSnapshot`] |
//!
//! # Customer
//!
//! Each message that sends data carries the `customer_id` the agent extracted
//! the data for, not the one its node belongs to when it sends, so data queued
//! before the node moved to another customer can be told apart.
//!
//! # Units and validation
//!
//! Every time is an `i64` count of nanoseconds since the UNIX epoch, in UTC.
//! The size limits and the other obligations stated here are the sender's or
//! the receiver's to keep; this crate validates none of them.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::DaiObservationKind;

/// The host evidence configuration the manager answers to
/// `get_dai_host_config`.
///
/// Only one agent per customer extracts. The manager grants the extractor role
/// to the calling agent for 3 minutes and each call renews it, so an agent
/// calls once a minute.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaiHostConfig {
    /// The current customer of the agent's node, or `None` when it has none.
    pub customer_id: Option<u32>,
    /// Whether the agent is to extract and send host evidence for the
    /// customer.
    ///
    /// False when there is no customer, when DAI is off for it, or when
    /// another agent is its extractor.
    pub extract: bool,
    /// The kinds among 13 through 16 that the customer enabled, in ascending
    /// number order.
    pub kinds: Vec<DaiObservationKind>,
}

/// One part of one send of host observations, the argument of
/// `send_dai_host_observations`.
///
/// A send holds the observations of one kind and one 5-minute slot, split
/// into parts `0..part_count` that share every field but `part` and
/// `observations`. The manager stores each part on its own, without waiting
/// for the others.
///
/// A part holds at most 2,000 observations. The sender drops an observation
/// with a string longer than 512 bytes; it does not cut the string.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaiHostObservationBatch {
    /// The customer the agent extracted the observations for, which is not the
    /// current customer of its node if the node moved since.
    pub customer_id: u32,
    /// The kind of every observation in the batch: `DcLog`, `WindowsLogon` or
    /// `LinuxLogon`, never another.
    pub kind: DaiObservationKind,
    /// The start of the 5-minute slot. Nanoseconds since the UNIX epoch.
    pub slot_start: i64,
    /// The random identifier of this send, shared by all its parts.
    ///
    /// It is kept when the send is repeated, so a repeat is not counted
    /// twice.
    pub send_id: u64,
    /// The index of this part, in `0..part_count`.
    pub part: u32,
    /// The number of parts of this send.
    pub part_count: u32,
    /// The observations of this part, at most 2,000.
    pub observations: Vec<DaiHostObservation>,
}

/// One observation from the records of an endpoint.
///
/// Within a send, observations with equal `endpoint` and `body` are merged
/// into one: `first_seen` is the minimum, `last_seen` the maximum and `count`
/// the sum.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaiHostObservation {
    /// The id of the endpoint that produced the records.
    pub endpoint: Uuid,
    /// The time of the earliest record merged into this observation.
    /// Nanoseconds since the UNIX epoch.
    pub first_seen: i64,
    /// The time of the latest record merged into this observation.
    /// Nanoseconds since the UNIX epoch.
    pub last_seen: i64,
    /// The number of records merged into this observation.
    pub count: u32,
    /// What was observed.
    pub body: DaiHostObservationBody,
}

/// What a host observation saw.
///
/// No field of any variant carries a password, a command line or a file path.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DaiHostObservationBody {
    /// A Kerberos ticket a domain controller issued. Kind
    /// [`DcLog`](DaiObservationKind::DcLog).
    DcKerberos {
        /// The account the ticket was issued to.
        account: HostAccountName,
        /// The address of the client that asked for the ticket.
        client_ip: IpAddr,
        /// The ticket.
        ticket: DaiHostTicket,
    },
    /// A change of a group's members, logged by a domain controller. Kind
    /// [`DcLog`](DaiObservationKind::DcLog).
    DcGroupMember {
        /// The SID of the group.
        group_sid: String,
        /// The SID of the member added or removed.
        member_sid: String,
        /// True when the member was added, false when it was removed.
        added: bool,
        /// The account that made the change. Its `name` is empty when the
        /// record lacks it.
        actor: HostAccountName,
        /// The record time, if present. Nanoseconds since the UNIX epoch.
        time: Option<i64>,
    },
    /// The start or end of a logon. Kind
    /// [`WindowsLogon`](DaiObservationKind::WindowsLogon) or
    /// [`LinuxLogon`](DaiObservationKind::LinuxLogon), by `os`.
    Logon {
        /// The operating system of the endpoint.
        os: DaiHostOsFamily,
        /// How the account logged on.
        ///
        /// Not to be relied on when `phase` is `End`: a Windows record can
        /// lack it, and the agent then sends `Console`. The session is found
        /// by its number.
        way: DaiHostLogonWay,
        /// Whether the logon started or ended.
        phase: DaiHostLogonPhase,
        /// The account that logged on. In a Windows `End`, whose record is
        /// read for its SID alone, its `name` is empty.
        account: HostAccountName,
        /// The session, if known. Always `None` when `way` is `Network`.
        session: Option<DaiHostSession>,
        /// The session linked to `session`, if any.
        linked_session: Option<DaiHostSession>,
        /// The address the account logged on from, if known.
        remote_ip: Option<IpAddr>,
        /// The record time, if present. Nanoseconds since the UNIX epoch.
        ///
        /// Always `None` when `way` is `Network`, so equal network logons
        /// merge within a slot.
        time: Option<i64>,
    },
    /// A command run as another user with `sudo`. Kind
    /// [`LinuxLogon`](DaiObservationKind::LinuxLogon). The command itself is
    /// not carried.
    Sudo {
        /// The account that ran `sudo`.
        account: HostAccountName,
        /// The name of the user the command ran as.
        target: String,
    },
}

/// An account as a host record names it.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HostAccountName {
    /// The account name, without its domain.
    ///
    /// Empty only in a Windows [`Logon`](DaiHostObservationBody::Logon) whose
    /// phase is `End`, and in an `actor` whose name the record lacks.
    pub name: String,
    /// The domain of the account, or `None` when the record has none.
    pub domain: Option<String>,
    /// The SID of the account, or `None` when the record has none.
    pub sid: Option<String>,
}

/// The ticket of a [`DaiHostObservationBody::DcKerberos`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DaiHostTicket {
    /// A ticket-granting ticket.
    Tgt {
        /// The Kerberos pre-authentication type number (`padata-type`, a
        /// signed 32-bit integer).
        ///
        /// `None` when the record does not say, which is distinct from 0: 0
        /// means no pre-authentication.
        preauth_type: Option<i32>,
    },
    /// A service ticket.
    Service,
}

/// The operating system of an endpoint that logged a logon.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DaiHostOsFamily {
    /// Windows.
    Windows,
    /// Linux.
    Linux,
}

/// How an account logged on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DaiHostLogonWay {
    /// At the host's own console.
    Console,
    /// Through a remote desktop.
    Remote,
    /// Over SSH.
    Ssh,
    /// To a resource of the host over the network. It has no `session` and no
    /// `time`.
    Network,
}

/// Which end of a logon a record is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DaiHostLogonPhase {
    /// The logon started.
    Start,
    /// The logon ended.
    End,
}

/// The number that identifies a logon session on its endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DaiHostSession {
    /// A Windows session.
    Windows {
        /// The full 64-bit logon ID.
        logon_id: u64,
    },
    /// A Linux session.
    Linux {
        /// The boot ID of the running system. The manager compares it to
        /// detect a reboot.
        boot_id: Uuid,
        /// The ID of the session's process, unique only within one boot.
        pid: u32,
    },
}

/// The manager's answer to `send_dai_host_observations`, about one part of a
/// batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DaiHostObservationAck {
    /// The part is stored, whether or not the other parts have arrived. The
    /// agent does not send it again.
    Stored {
        /// The number of observations of this part the manager did not store,
        /// such as those of an unknown endpoint, another customer's endpoint
        /// or a kind that is off.
        refused: u32,
    },
    /// Nothing was stored; the agent sends the same message again after
    /// `retry_after_ms`.
    Wait {
        /// How long to wait before sending again, in milliseconds.
        retry_after_ms: u32,
    },
    /// The caller does not hold the extractor role for the message's
    /// customer, and nothing was stored. The agent learns from
    /// `get_dai_host_config` whether it is to extract.
    NotExtractor,
}

/// One part of one snapshot of a host state table, the argument of
/// `send_dai_host_snapshot`.
///
/// `taken_at` identifies the snapshot of an (endpoint, table), where the table
/// is that of `rows` ([`DaiHostRows::table`]). The parts of a snapshot are
/// `0..part_count` and share every field but `part` and `rows`; the rows of
/// all of them are of the same table. The stored table is updated once all
/// parts arrived.
///
/// A part holds at most 1,000 rows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaiHostSnapshot {
    /// The customer the agent extracted the snapshot for, which is not the
    /// current customer of its node if the node moved since.
    pub customer_id: u32,
    /// The id of the endpoint the table describes.
    pub endpoint: Uuid,
    /// When the endpoint took the snapshot. Nanoseconds since the UNIX epoch.
    pub taken_at: i64,
    /// The host name of the endpoint.
    pub host_name: String,
    /// The endpoint's own text for the content of the table. It is only
    /// compared for equality.
    pub content_hash: String,
    /// Whether rows may be missing. When true, a row absent from the snapshot
    /// does not mean it is gone from the host.
    pub partial: bool,
    /// The index of this part, in `0..part_count`.
    pub part: u32,
    /// The number of parts of this snapshot.
    pub part_count: u32,
    /// The table and the rows of it in this part, at most 1,000.
    pub rows: DaiHostRows,
}

/// The name of a host state table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DaiHostTable {
    /// The operating system, [`DaiHostOsRow`].
    Os,
    /// The hardware, [`DaiHostHardwareRow`].
    Hardware,
    /// The network interfaces, [`DaiHostInterfaceRow`].
    Interface,
    /// The listening ports, [`DaiHostListeningPortRow`].
    ListeningPort,
    /// The installed software, [`DaiHostSoftwareRow`].
    Software,
    /// The local users, [`DaiHostUserRow`].
    User,
    /// The local groups, [`DaiHostGroupRow`].
    Group,
}

/// The rows of one host state table.
///
/// The variant names the table, so an empty list still says which table is
/// empty.
///
/// In every row a column the endpoint did not report is `None`, which is
/// distinct from false, zero, empty text and an empty list. A column that is
/// not an `Option` is always present.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DaiHostRows {
    /// Rows of the [`Os`](DaiHostTable::Os) table.
    Os(Vec<DaiHostOsRow>),
    /// Rows of the [`Hardware`](DaiHostTable::Hardware) table.
    Hardware(Vec<DaiHostHardwareRow>),
    /// Rows of the [`Interface`](DaiHostTable::Interface) table.
    Interface(Vec<DaiHostInterfaceRow>),
    /// Rows of the [`ListeningPort`](DaiHostTable::ListeningPort) table.
    ListeningPort(Vec<DaiHostListeningPortRow>),
    /// Rows of the [`Software`](DaiHostTable::Software) table.
    Software(Vec<DaiHostSoftwareRow>),
    /// Rows of the [`User`](DaiHostTable::User) table.
    User(Vec<DaiHostUserRow>),
    /// Rows of the [`Group`](DaiHostTable::Group) table.
    Group(Vec<DaiHostGroupRow>),
}

impl DaiHostRows {
    /// Returns the table the rows belong to.
    #[must_use]
    pub fn table(&self) -> DaiHostTable {
        match self {
            Self::Os(_) => DaiHostTable::Os,
            Self::Hardware(_) => DaiHostTable::Hardware,
            Self::Interface(_) => DaiHostTable::Interface,
            Self::ListeningPort(_) => DaiHostTable::ListeningPort,
            Self::Software(_) => DaiHostTable::Software,
            Self::User(_) => DaiHostTable::User,
            Self::Group(_) => DaiHostTable::Group,
        }
    }
}

/// A row of the os table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaiHostOsRow {
    /// The name of the operating system.
    pub name: Option<String>,
    /// The version of the operating system.
    pub version: Option<String>,
    /// The build of the operating system.
    pub build: Option<String>,
    /// When the host last booted. Nanoseconds since the UNIX epoch.
    pub last_boot: Option<i64>,
    /// The release of the kernel.
    pub kernel_release: Option<String>,
    /// The edition. Sent for Windows only.
    pub edition: Option<String>,
    /// When the operating system was installed. Nanoseconds since the UNIX
    /// epoch. Sent for Windows only.
    pub install_time: Option<i64>,
    /// The domain the host belongs to. Sent for Windows only.
    pub domain: Option<String>,
    /// The role of the host in its domain, as the endpoint's own text; a
    /// value unknown to the receiver is not an error. Sent for Windows only.
    pub domain_role: Option<String>,
}

/// A row of the hardware table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaiHostHardwareRow {
    /// The vendor of the host.
    pub vendor: Option<String>,
    /// The model of the host.
    pub model: Option<String>,
    /// Whether the host is a virtual machine.
    pub r#virtual: Option<bool>,
}

/// A row of the interface table: an interface with at most one of its
/// addresses.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaiHostInterfaceRow {
    /// The name of the interface. Always present.
    pub name: String,
    /// The type of the interface, as the endpoint's own text; a value unknown
    /// to the receiver is not an error.
    pub r#type: Option<String>,
    /// The MAC address.
    pub mac: Option<[u8; 6]>,
    /// Whether the interface is up.
    pub up: Option<bool>,
    /// The IP address.
    pub address: Option<IpAddr>,
    /// The prefix length of `address`, in bits.
    pub prefix_len: Option<u8>,
    /// Whether the interface is configured by DHCP.
    pub dhcp: Option<bool>,
    /// Whether the default route goes through the interface.
    pub default_route: Option<bool>,
}

/// A row of the listening port table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaiHostListeningPortRow {
    /// The transport protocol, as the endpoint's own text; a value unknown to
    /// the receiver is not an error. Always present.
    pub protocol: String,
    /// The address listened on. Always present.
    pub address: IpAddr,
    /// The port listened on. Always present.
    pub port: u16,
    /// The file name of the listening process, without its path.
    pub process_name: Option<String>,
}

/// A row of the software table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaiHostSoftwareRow {
    /// The name of the software. Always present.
    pub name: String,
    /// The version of the software.
    pub version: Option<String>,
    /// The publisher of the software.
    pub publisher: Option<String>,
}

/// A row of the user table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaiHostUserRow {
    /// The name of the user. Always present.
    pub name: String,
    /// The SID of the user. Set on Windows.
    pub sid: Option<String>,
    /// The user ID. Set on Linux.
    pub uid: Option<u32>,
    /// Whether the user is enabled.
    pub enabled: Option<bool>,
    /// Whether the user is privileged.
    pub privileged: Option<bool>,
}

/// A row of the group table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaiHostGroupRow {
    /// The name of the group.
    pub name: Option<String>,
    /// The SID of the group. Set on Windows.
    pub sid: Option<String>,
    /// The group ID. Set on Linux.
    pub gid: Option<u32>,
    /// Whether the group is privileged.
    pub privileged: Option<bool>,
    /// The members: their SIDs on Windows and their names on Linux.
    ///
    /// `None` when the endpoint did not report them; an empty list is a group
    /// without members.
    pub members: Option<Vec<String>>,
    /// The names of members given by SID in `members`.
    pub member_names: Option<Vec<DaiHostMemberName>>,
}

/// The name of a group member, listed in [`DaiHostGroupRow::member_names`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaiHostMemberName {
    /// The SID of the member.
    pub sid: String,
    /// The name of the member.
    pub name: String,
}

/// The manager's answer to `send_dai_host_snapshot`, about one part of a
/// snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DaiHostSnapshotAck {
    /// The part is held and the stored table is unchanged. The agent sends
    /// the remaining parts.
    Staged,
    /// All parts arrived and the stored table was updated.
    Stored,
    /// The snapshot will not be stored. Resending it is pointless, so the
    /// agent drops it.
    Refused,
    /// Nothing was stored; the agent sends the same message again after
    /// `retry_after_ms`.
    Wait {
        /// How long to wait before sending again, in milliseconds.
        retry_after_ms: u32,
    },
    /// The caller does not hold the extractor role for the message's
    /// customer, and nothing was stored. The agent learns from
    /// `get_dai_host_config` whether it is to extract.
    NotExtractor,
}

/// Snapshots whose content the agent asks the manager to compare with what it
/// stored, the argument of `confirm_dai_host_snapshots`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaiHostConfirmation {
    /// The customer the agent extracted the snapshots for, which is not the
    /// current customer of its node if the node moved since.
    pub customer_id: u32,
    /// The snapshots to confirm, at most 500.
    pub snapshots: Vec<DaiHostSnapshotDigest>,
}

/// A snapshot without its rows, listed in [`DaiHostConfirmation::snapshots`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaiHostSnapshotDigest {
    /// The id of the endpoint the table describes.
    pub endpoint: Uuid,
    /// The table.
    pub table: DaiHostTable,
    /// When the endpoint took the snapshot, as in
    /// [`DaiHostSnapshot::taken_at`]. Nanoseconds since the UNIX epoch.
    pub taken_at: i64,
    /// The endpoint's own text for the content of the table, as in
    /// [`DaiHostSnapshot::content_hash`]. It is only compared for equality.
    pub content_hash: String,
}

/// The manager's answer to `confirm_dai_host_snapshots`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DaiHostConfirmationAck {
    /// The snapshots were compared with the stored tables.
    Compared {
        /// The confirmed tables whose hash differs from the stored one, or
        /// that are not stored. The agent sends each of them in full with
        /// `send_dai_host_snapshot`.
        need_full: Vec<DaiHostTableId>,
    },
    /// Nothing was stored; the agent sends the same message again after
    /// `retry_after_ms`.
    Wait {
        /// How long to wait before sending again, in milliseconds.
        retry_after_ms: u32,
    },
    /// The caller does not hold the extractor role for the message's
    /// customer, and nothing was stored. The agent learns from
    /// `get_dai_host_config` whether it is to extract.
    NotExtractor,
}

/// One table of one endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DaiHostTableId {
    /// The id of the endpoint.
    pub endpoint: Uuid,
    /// The table.
    pub table: DaiHostTable,
}

/// How far an agent got with a customer's host evidence, the argument of
/// `send_dai_host_status`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaiHostStatus {
    /// The customer the agent extracted the evidence for, which is not the
    /// current customer of its node if the node moved since.
    pub customer_id: u32,
    /// Since when the agent has received and extracted host records without a
    /// break, or `None` while it is not extracting. Nanoseconds since the
    /// UNIX epoch.
    pub extracting_since: Option<i64>,
    /// The time of the last record of each kind among 13 through 16. A kind
    /// without a record is left out.
    pub last_record_time: Vec<DaiHostRecordTime>,
    /// Everything the agent received up to this time has been stored by the
    /// manager. Nanoseconds since the UNIX epoch.
    pub stored_until: i64,
    /// The time ranges the agent discarded because its queue was full.
    ///
    /// The agent clears the list once the manager answers
    /// [`DaiHostStatusAck::Stored`], and keeps it on any other answer.
    pub dropped: Vec<DaiHostTimeRange>,
}

/// The time of the last record of a kind, listed in
/// [`DaiHostStatus::last_record_time`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaiHostRecordTime {
    /// The kind, among 13 through 16.
    pub kind: DaiObservationKind,
    /// The time of its last record. Nanoseconds since the UNIX epoch.
    pub time: i64,
}

/// A closed range of times, both ends included.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaiHostTimeRange {
    /// The earliest time in the range. Nanoseconds since the UNIX epoch.
    pub start: i64,
    /// The latest time in the range. Nanoseconds since the UNIX epoch.
    pub end: i64,
}

/// The manager's answer to `send_dai_host_status`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DaiHostStatusAck {
    /// The status is stored. The agent clears its list of dropped ranges.
    Stored,
    /// Nothing was stored; the agent sends the same message again after
    /// `retry_after_ms`.
    Wait {
        /// How long to wait before sending again, in milliseconds.
        retry_after_ms: u32,
    },
    /// The caller does not hold the extractor role for the message's
    /// customer, and nothing was stored. The agent learns from
    /// `get_dai_host_config` whether it is to extract.
    NotExtractor,
}

#[cfg(all(test, any(feature = "client", feature = "server")))]
mod tests {
    use std::fmt::Debug;

    use serde::{Serialize, de::DeserializeOwned};

    use super::*;
    use crate::test::{
        dai_host_configs, dai_host_confirmation, dai_host_confirmation_acks,
        dai_host_observation_acks, dai_host_observation_batches, dai_host_observations,
        dai_host_rows, dai_host_snapshot_acks, dai_host_snapshots, dai_host_status_acks,
        dai_host_statuses,
    };

    fn encode<T: Serialize>(value: &T) -> Vec<u8> {
        bincode::serde::encode_to_vec(value, bincode::config::standard())
            .expect("serialization should succeed")
    }

    /// Encodes `value` in bincode and in JSON, decodes it back as `T`, and
    /// asserts the results equal `value`, with every bincode byte consumed.
    fn round_trip<T: Serialize + DeserializeOwned + Debug + PartialEq>(value: &T) {
        let bytes = encode(value);
        let (decoded, len): (T, usize) =
            bincode::serde::decode_from_slice(&bytes, bincode::config::standard())
                .expect("deserialization should succeed");
        assert_eq!(len, bytes.len());
        assert_eq!(&decoded, value);
        let json = serde_json::to_string(value).expect("JSON serialization should succeed");
        let decoded: T = serde_json::from_str(&json).expect("JSON deserialization should succeed");
        assert_eq!(&decoded, value);
    }

    /// Round-trips `values` and asserts the encoding of each starts with its
    /// index, so the variants of an enum given in order keep their numbers.
    fn assert_pinned<T: Serialize + DeserializeOwned + Debug + PartialEq>(values: &[T]) {
        for (index, value) in (0_u8..).zip(values) {
            assert_eq!(encode(value).first(), Some(&index), "{value:?}");
            round_trip(value);
        }
    }

    #[test]
    fn request_arguments_round_trip() {
        for observation in dai_host_observations() {
            round_trip(&observation);
        }
        for batch in dai_host_observation_batches() {
            round_trip(&batch);
        }
        for snapshot in dai_host_snapshots() {
            round_trip(&snapshot);
        }
        round_trip(&dai_host_confirmation());
        round_trip(&DaiHostConfirmation {
            customer_id: 0,
            snapshots: Vec::new(),
        });
        for status in dai_host_statuses() {
            round_trip(&status);
        }
    }

    #[test]
    fn replies_round_trip() {
        for config in dai_host_configs() {
            round_trip(&Ok::<_, String>(config));
        }
        for ack in dai_host_observation_acks() {
            round_trip(&Ok::<_, String>(ack));
        }
        for ack in dai_host_snapshot_acks() {
            round_trip(&Ok::<_, String>(ack));
        }
        for ack in dai_host_confirmation_acks() {
            round_trip(&Ok::<_, String>(ack));
        }
        round_trip(&DaiHostConfirmationAck::Compared {
            need_full: Vec::new(),
        });
        for ack in dai_host_status_acks() {
            round_trip(&Ok::<_, String>(ack));
        }
    }

    /// The samples carry every `DaiHostObservationBody` variant, each encoded
    /// with its pinned index.
    #[test]
    fn body_variant_indices_are_pinned() {
        let mut seen = [false; 4];
        for observation in dai_host_observations() {
            let index: u8 = match observation.body {
                DaiHostObservationBody::DcKerberos { .. } => 0,
                DaiHostObservationBody::DcGroupMember { .. } => 1,
                DaiHostObservationBody::Logon { .. } => 2,
                DaiHostObservationBody::Sudo { .. } => 3,
            };
            assert_eq!(encode(&observation.body).first(), Some(&index));
            seen[usize::from(index)] = true;
        }
        assert_eq!(seen, [true; 4]);
    }

    #[test]
    fn auxiliary_enum_indices_are_pinned() {
        assert_pinned(&[
            DaiHostTicket::Tgt { preauth_type: None },
            DaiHostTicket::Service,
        ]);
        assert_pinned(&[DaiHostOsFamily::Windows, DaiHostOsFamily::Linux]);
        assert_pinned(&[
            DaiHostLogonWay::Console,
            DaiHostLogonWay::Remote,
            DaiHostLogonWay::Ssh,
            DaiHostLogonWay::Network,
        ]);
        assert_pinned(&[DaiHostLogonPhase::Start, DaiHostLogonPhase::End]);
        assert_pinned(&[
            DaiHostSession::Windows { logon_id: u64::MAX },
            DaiHostSession::Linux {
                boot_id: Uuid::max(),
                pid: u32::MAX,
            },
        ]);
        assert_pinned(&[
            DaiHostTable::Os,
            DaiHostTable::Hardware,
            DaiHostTable::Interface,
            DaiHostTable::ListeningPort,
            DaiHostTable::Software,
            DaiHostTable::User,
            DaiHostTable::Group,
        ]);
    }

    #[test]
    fn answer_indices_are_pinned() {
        let wait = 1_500;
        assert_pinned(&[
            DaiHostObservationAck::Stored { refused: 0 },
            DaiHostObservationAck::Wait {
                retry_after_ms: wait,
            },
            DaiHostObservationAck::NotExtractor,
        ]);
        assert_pinned(&[
            DaiHostSnapshotAck::Staged,
            DaiHostSnapshotAck::Stored,
            DaiHostSnapshotAck::Refused,
            DaiHostSnapshotAck::Wait {
                retry_after_ms: wait,
            },
            DaiHostSnapshotAck::NotExtractor,
        ]);
        assert_pinned(&[
            DaiHostConfirmationAck::Compared {
                need_full: Vec::new(),
            },
            DaiHostConfirmationAck::Wait {
                retry_after_ms: wait,
            },
            DaiHostConfirmationAck::NotExtractor,
        ]);
        assert_pinned(&[
            DaiHostStatusAck::Stored,
            DaiHostStatusAck::Wait {
                retry_after_ms: wait,
            },
            DaiHostStatusAck::NotExtractor,
        ]);
    }

    /// The rows of each table, empty or not, are encoded with the number of
    /// the table, so an empty table still says which one it is.
    #[test]
    fn rows_carry_their_table() {
        let tables = [
            DaiHostTable::Os,
            DaiHostTable::Hardware,
            DaiHostTable::Interface,
            DaiHostTable::ListeningPort,
            DaiHostTable::Software,
            DaiHostTable::User,
            DaiHostTable::Group,
        ];
        assert_eq!(
            dai_host_rows()
                .iter()
                .map(DaiHostRows::table)
                .collect::<Vec<_>>(),
            tables
        );
        assert_pinned(&dai_host_rows());

        let snapshots = dai_host_snapshots();
        let empty = snapshots.get(tables.len()..).unwrap();
        assert_eq!(empty.len(), tables.len());
        for ((index, table), snapshot) in (0_u8..).zip(tables).zip(empty) {
            assert_eq!(snapshot.rows.table(), table);
            assert_eq!(encode(&snapshot.rows), [index, 0]);
        }
    }

    /// An absent value stays distinct from false, zero, empty text and an
    /// empty list.
    #[test]
    fn absent_is_distinct_from_empty() {
        let absent = DaiHostGroupRow {
            name: None,
            sid: None,
            gid: None,
            privileged: None,
            members: None,
            member_names: None,
        };
        let empty = DaiHostGroupRow {
            name: Some(String::new()),
            sid: Some(String::new()),
            gid: Some(0),
            privileged: Some(false),
            members: Some(Vec::new()),
            member_names: Some(Vec::new()),
        };
        round_trip(&absent);
        round_trip(&empty);
        assert_eq!(encode(&absent), [0; 6]);
        assert_eq!(encode(&empty), [1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0]);
        assert_eq!(encode(&DaiHostTicket::Tgt { preauth_type: None }), [0, 0]);
        assert_eq!(
            encode(&DaiHostTicket::Tgt {
                preauth_type: Some(0)
            }),
            [0, 1, 0]
        );
    }

    /// Rows keep the column names of their table where Rust reserves the
    /// word.
    #[test]
    fn reserved_column_names_are_kept_in_json() {
        let rows = dai_host_rows();
        let json = serde_json::to_value(&rows).unwrap();
        assert_eq!(json[1]["Hardware"][0]["virtual"], true);
        assert_eq!(json[2]["Interface"][0]["type"], "ethernet");
    }
}
