//! Raw event bodies, one per [`RawEventKind`](super::RawEventKind) other than
//! [`RawEventKind::HostState`](super::RawEventKind::HostState),
//! [`RawEventKind::Dhcpv6`](super::RawEventKind::Dhcpv6) and
//! [`RawEventKind::Ndp`](super::RawEventKind::Ndp), which have none.
//!
//! Each struct copies, field for field, the ingest struct of the same kind
//! in giganto-client (from the modules `network`, `sysmon`, `netflow`,
//! `endpoint`, `endpoint_verdict`, `log` and `macos` of
//! `giganto_client::ingest`); each struct's documentation names the
//! giganto-client struct it copies.
//!
//! The copies follow different giganto-client tags:
//!
//! - The host header types ([`EndpointHeader`], [`ClockOffset`],
//!   [`NetStateSource`], [`OsFamily`] and [`CollectionMode`], from
//!   `ingest::endpoint`), the 14 Sysmon copies that carry the header as their
//!   trailing `endpoint` field, and the eight kinds added with it
//!   ([`DriverLoad`], [`CreateRemoteThread`], [`RawAccessRead`],
//!   [`ProcessAccess`], [`RegistryObjectAddDel`], and [`WindowsEventLog`],
//!   [`Journald`] and [`Auditd`] from `ingest::log`, with their inner types)
//!   follow tag `0.31.0`.
//! - The 21 network copies ([`Conn`], [`Dns`], [`MalformedDns`], [`Http`],
//!   [`Rdp`], [`Smtp`], [`Ntlm`], [`Kerberos`], [`Ssh`], [`DceRpc`], [`Ftp`],
//!   [`Mqtt`], [`Ldap`], [`Tls`], [`Smb`], [`Nfs`], [`Bootp`], [`Dhcp`],
//!   [`Radius`], [`Icmp`] and [`Arp`], from `ingest::network`), with their
//!   nested records and [`CaptureOrigin`], follow tag `0.44.0`. By deliberate
//!   exception, [`Kerberos`], [`Dhcp`] and [`Radius`] leave out fields that
//!   giganto-client added after tag `0.29.2`, other than `origin`, and [`Ftp`]
//!   leaves out `logins` and `omitted_logins`, added after tag `0.41.0`;
//!   the documentation of each names them.
//! - [`HostStateValue`], copying `ingest::host_state::HostStateValue`,
//!   follows tag `0.36.0`. It is not a raw event body, since
//!   [`RawEventKind::HostState`](super::RawEventKind::HostState) has none; it
//!   carries the field values of a
//!   [`HostStateChangeDetail`](super::HostStateChangeDetail).
//! - [`SysmonServiceStateChange`], [`SysmonConfigChange`], [`SysmonError`],
//!   [`Amsi`] and [`Etw`] follow tag `0.35.0`.
//! - [`EndpointVerdict`] and its inner types follow tag `0.38.0`.
//! - The macOS copies ([`MacosProcessExec`], [`MacosProcessExit`],
//!   [`MacosFile`], [`MacosNetwork`] and [`MacosEvent`], from `ingest::macos`)
//!   follow tag `0.42.0`.
//! - The remaining copies, [`Netflow5`] and [`Netflow9`], follow tag `0.29.2`.
//!
//! Time fields are nanosecond `i64`, as in giganto-client.
//!
//! `Debug` is derived on every type except [`Http`], [`Ftp`], [`Ldap`],
//! [`Dhcp`], [`Radius`], [`ProcessCreate`], [`RegistryValueSet`],
//! [`FileCreateStreamHash`], [`WindowsEventLog`], [`EventData`], [`LogField`],
//! [`Amsi`] and [`MacosProcessExec`], whose fields that can carry credentials
//! are printed as `<redacted>`.

use std::{fmt, net::IpAddr};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// An endpoint rule verdict or per-minute summary, copying
/// giganto-client `0.38.0`'s `ingest::endpoint_verdict::EndpointVerdict`.
///
/// Giganto builds this from a record senta has already validated; this type
/// does not enforce field presence. Summaries omit verdict-only fields,
/// including the optional evidence identifiers and body. The process GUIDs,
/// image, target filename, SHA-256 and event record ID are absent in summaries
/// and are populated in verdicts only when available in the evidence.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct EndpointVerdict {
    /// The verdict identifier.
    pub verdict_id: Uuid,
    /// The verdict reason, or `Summary` for a per-minute summary.
    pub reason: EndpointVerdictReason,
    /// The rule pack SHA-256, as 64 lowercase hexadecimal characters.
    pub pack_sha256: String,
    /// The version of the signed document pointing at the pack.
    pub pack_version: u64,
    /// The Hog rule revision used to build the pack.
    pub hog_revision: u64,
    /// The matching rule; absent only in a summary.
    pub rule: Option<EndpointVerdictRule>,
    /// The evidence senta kind number; absent only in a summary.
    pub matched_kind: Option<u16>,
    /// The matching Giganto field names, without values; empty only in a summary.
    pub matched_fields: Vec<String>,
    /// Whether a matched value hit senta's length limit; absent only in a summary.
    pub value_truncated: Option<bool>,
    /// The senta repetition key; absent only in a summary.
    pub dedup_key: Option<Vec<u8>>,
    /// The process GUID in uppercase, braced Sysmon notation, when available.
    pub process_guid: Option<String>,
    /// The parent GUID in uppercase, braced Sysmon notation, when available.
    pub parent_process_guid: Option<String>,
    /// The evidence image, when available.
    pub image: Option<String>,
    /// The evidence target filename, when available.
    pub target_filename: Option<String>,
    /// The evidence Hashes SHA-256, as 64 lowercase hexadecimal characters, when available.
    pub sha256: Option<String>,
    /// The event log record ID, when available.
    pub event_record_id: Option<u64>,
    /// The evidence body; present only for `NotSent` when senta supplied it.
    pub record: Option<EndpointVerdictRecord>,
    /// Whether the evidence body was truncated; present exactly when `record` is.
    pub record_truncated: Option<bool>,
    /// The endpoint action; absent only in a summary.
    pub action: Option<EndpointVerdictAction>,
    /// The summarized minute start, in ns since the Unix epoch; present only in a summary.
    pub minute: Option<i64>,
    /// The per-rule drop counts; non-empty only in a summary.
    pub dropped: Vec<DroppedVerdicts>,
    /// The verdict record's endpoint header.
    pub endpoint: EndpointHeader,
}

/// A matching rule's metadata.
///
/// Known sources are `sigma_hq` and `sigma_hq_emerging`; known severities are
/// `informational`, `low`, `medium`, `high`, and `critical`. Other strings are
/// preserved as received.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct EndpointVerdictRule {
    /// The rule source, preserving values beyond the known Sigma sources.
    pub source: String,
    /// The rule identifier within its source.
    pub source_rule_id: String,
    /// The version of the source rule.
    pub source_version: String,
    /// The rule title.
    pub title: String,
    /// The severity, preserving values beyond the known severity levels.
    pub severity: String,
    /// The rule author, when supplied.
    pub author: Option<String>,
    /// The rule license, when supplied.
    pub license: Option<String>,
    /// The techniques associated with the rule.
    pub techniques: Vec<String>,
    /// The tactics associated with the rule.
    pub tactics: Vec<String>,
}

/// A per-rule count of dropped verdicts.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DroppedVerdicts {
    /// The dropped rule's source.
    pub source: String,
    /// The dropped rule's identifier within its source.
    pub source_rule_id: String,
    /// The number of verdicts dropped for this rule in the summarized minute.
    pub count: u64,
}

/// An endpoint verdict reason, preserving unknown strings in `Other`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum EndpointVerdictReason {
    /// The evidence record was not sent.
    NotSent,
    /// Matching fields were excluded from the sent record.
    FieldsExcluded,
    /// Matching fields changed in the sent record.
    FieldsChanged,
    /// A per-minute summary of dropped verdicts.
    Summary,
    /// An unrecognized wire value, preserved verbatim.
    Other(String),
}

impl fmt::Display for EndpointVerdictReason {
    fn fmt(&self, f: &mut fmt::Formatter) -> std::fmt::Result {
        match self {
            Self::NotSent => f.write_str("not_sent"),
            Self::FieldsExcluded => f.write_str("fields_excluded"),
            Self::FieldsChanged => f.write_str("fields_changed"),
            Self::Summary => f.write_str("summary"),
            Self::Other(value) => f.write_str(value),
        }
    }
}

impl From<&str> for EndpointVerdictReason {
    fn from(value: &str) -> Self {
        match value {
            "not_sent" => Self::NotSent,
            "fields_excluded" => Self::FieldsExcluded,
            "fields_changed" => Self::FieldsChanged,
            "summary" => Self::Summary,
            other => Self::Other(other.to_owned()),
        }
    }
}

/// An endpoint verdict action, preserving unknown strings in `Other`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum EndpointVerdictAction {
    /// No action was taken.
    None,
    /// An unrecognized wire value, preserved verbatim.
    Other(String),
}

impl fmt::Display for EndpointVerdictAction {
    fn fmt(&self, f: &mut fmt::Formatter) -> std::fmt::Result {
        match self {
            Self::None => f.write_str("none"),
            Self::Other(value) => f.write_str(value),
        }
    }
}

impl From<&str> for EndpointVerdictAction {
    fn from(value: &str) -> Self {
        match value {
            "none" => Self::None,
            other => Self::Other(other.to_owned()),
        }
    }
}

/// An evidence record stored using its existing per-kind structure.
///
/// Giganto fills the inner struct exactly as it would have stored the evidence
/// had it been sent. Its endpoint header is the verdict's header with `schema`
/// replaced by the evidence record's schema version. Sysmon structs carry
/// `Some(endpoint)`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum EndpointVerdictRecord {
    /// A `ProcessCreate` evidence record.
    ProcessCreate(Box<ProcessCreate>),
    /// A `FileCreateTime` evidence record.
    FileCreateTime(Box<FileCreateTime>),
    /// A `NetworkConnect` evidence record.
    NetworkConnect(Box<NetworkConnect>),
    /// A `ProcessTerminate` evidence record.
    ProcessTerminate(Box<ProcessTerminate>),
    /// A `DriverLoad` evidence record.
    DriverLoad(Box<DriverLoad>),
    /// An `ImageLoad` evidence record.
    ImageLoad(Box<ImageLoad>),
    /// A `CreateRemoteThread` evidence record.
    CreateRemoteThread(Box<CreateRemoteThread>),
    /// A `RawAccessRead` evidence record.
    RawAccessRead(Box<RawAccessRead>),
    /// A `ProcessAccess` evidence record.
    ProcessAccess(Box<ProcessAccess>),
    /// A `FileCreate` evidence record.
    FileCreate(Box<FileCreate>),
    /// A `RegistryObjectAddDel` evidence record.
    RegistryObjectAddDel(Box<RegistryObjectAddDel>),
    /// A `RegistryValueSet` evidence record.
    RegistryValueSet(Box<RegistryValueSet>),
    /// A `RegistryKeyRename` evidence record.
    RegistryKeyRename(Box<RegistryKeyRename>),
    /// A `FileCreateStreamHash` evidence record.
    FileCreateStreamHash(Box<FileCreateStreamHash>),
    /// A `PipeEvent` evidence record.
    PipeEvent(Box<PipeEvent>),
    /// A `DnsQuery` evidence record.
    DnsQuery(Box<DnsQuery>),
    /// A `FileDelete` evidence record.
    FileDelete(Box<FileDelete>),
    /// A `ProcessTamper` evidence record.
    ProcessTamper(Box<ProcessTamper>),
    /// A `FileDeleteDetected` evidence record.
    FileDeleteDetected(Box<FileDeleteDetected>),
    /// A `SysmonServiceStateChange` evidence record.
    SysmonServiceStateChange(Box<SysmonServiceStateChange>),
    /// A `SysmonConfigChange` evidence record.
    SysmonConfigChange(Box<SysmonConfigChange>),
    /// A `SysmonError` evidence record.
    SysmonError(Box<SysmonError>),
    /// A `WindowsEventLog` evidence record.
    WindowsEventLog(Box<WindowsEventLog>),
    /// A `Journald` evidence record.
    Journald(Box<Journald>),
    /// An `Auditd` evidence record.
    Auditd(Box<Auditd>),
    /// An `Amsi` evidence record.
    Amsi(Box<Amsi>),
}

impl EndpointVerdictRecord {
    /// Returns the raw event kind of the evidence record.
    #[must_use]
    pub fn raw_event_kind(&self) -> super::RawEventKind {
        match self {
            Self::ProcessCreate(_) => super::RawEventKind::ProcessCreate,
            Self::FileCreateTime(_) => super::RawEventKind::FileCreateTime,
            Self::NetworkConnect(_) => super::RawEventKind::NetworkConnect,
            Self::ProcessTerminate(_) => super::RawEventKind::ProcessTerminate,
            Self::DriverLoad(_) => super::RawEventKind::DriverLoad,
            Self::ImageLoad(_) => super::RawEventKind::ImageLoad,
            Self::CreateRemoteThread(_) => super::RawEventKind::CreateRemoteThread,
            Self::RawAccessRead(_) => super::RawEventKind::RawAccessRead,
            Self::ProcessAccess(_) => super::RawEventKind::ProcessAccess,
            Self::FileCreate(_) => super::RawEventKind::FileCreate,
            Self::RegistryObjectAddDel(_) => super::RawEventKind::RegistryObjectAddDel,
            Self::RegistryValueSet(_) => super::RawEventKind::RegistryValueSet,
            Self::RegistryKeyRename(_) => super::RawEventKind::RegistryKeyRename,
            Self::FileCreateStreamHash(_) => super::RawEventKind::FileCreateStreamHash,
            Self::PipeEvent(_) => super::RawEventKind::PipeEvent,
            Self::DnsQuery(_) => super::RawEventKind::DnsQuery,
            Self::FileDelete(_) => super::RawEventKind::FileDelete,
            Self::ProcessTamper(_) => super::RawEventKind::ProcessTamper,
            Self::FileDeleteDetected(_) => super::RawEventKind::FileDeleteDetected,
            Self::SysmonServiceStateChange(_) => super::RawEventKind::SysmonServiceStateChange,
            Self::SysmonConfigChange(_) => super::RawEventKind::SysmonConfigChange,
            Self::SysmonError(_) => super::RawEventKind::SysmonError,
            Self::WindowsEventLog(_) => super::RawEventKind::WindowsEventLog,
            Self::Journald(_) => super::RawEventKind::Journald,
            Self::Auditd(_) => super::RawEventKind::Auditd,
            Self::Amsi(_) => super::RawEventKind::Amsi,
        }
    }
}

/// What a hand-written `Debug` prints in place of a credential field.
const REDACTED: &str = "<redacted>";

/// The `SysmonServiceStateChange` raw event body, copying
/// giganto-client's `ingest::sysmon::SysmonServiceStateChange`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SysmonServiceStateChange {
    pub agent_name: String,
    pub agent_id: String,
    pub state: String,
    pub version: String,
    pub schema_version: String,
    pub endpoint: Option<EndpointHeader>,
}

/// The `SysmonConfigChange` raw event body, copying
/// giganto-client's `ingest::sysmon::SysmonConfigChange`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SysmonConfigChange {
    pub agent_name: String,
    pub agent_id: String,
    pub configuration: String,
    pub configuration_file_hash: String,
    pub endpoint: Option<EndpointHeader>,
}

/// The `SysmonError` raw event body, copying
/// giganto-client's `ingest::sysmon::SysmonError`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SysmonError {
    pub agent_name: String,
    pub agent_id: String,
    pub id: String,
    pub description: String,
    pub endpoint: Option<EndpointHeader>,
}

/// The `Amsi` raw event body, copying giganto-client's `ingest::log::Amsi`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Amsi {
    pub app_name: String,
    pub app_family: String,
    pub content_name: Option<String>,
    pub session: Option<u64>,
    pub process_id: Option<u32>,
    pub process_start_time: Option<i64>,
    pub process_image: Option<String>,
    pub user_sid: Option<String>,
    pub content_state: String,
    pub content_text: Option<String>,
    pub content_bytes: Option<Vec<u8>>,
    pub original_size: u64,
    pub truncated: bool,
    pub content_sha256: String,
    pub stored_sha256: Option<String>,
    pub suppressed_count: Option<u64>,
    pub provider_dropped: u64,
    pub endpoint: EndpointHeader,
}

/// The `Etw` raw event body, copying giganto-client's `ingest::log::Etw`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Etw {
    pub provider: String,
    pub provider_guid: Uuid,
    pub event_id: u16,
    pub version: u8,
    pub level: u8,
    pub opcode: u8,
    pub task: u16,
    pub keywords: u64,
    pub process_id: u32,
    pub thread_id: u32,
    pub process_start_time: Option<i64>,
    pub process_image: Option<String>,
    pub properties: Vec<LogField>,
    pub endpoint: EndpointHeader,
}

impl fmt::Debug for Amsi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            app_name,
            app_family,
            content_name: _,
            session,
            process_id,
            process_start_time,
            process_image,
            user_sid,
            content_state,
            content_text: _,
            content_bytes: _,
            original_size,
            truncated,
            content_sha256,
            stored_sha256,
            suppressed_count,
            provider_dropped,
            endpoint,
        } = self;
        f.debug_struct("Amsi")
            .field("app_name", app_name)
            .field("app_family", app_family)
            .field("content_name", &REDACTED)
            .field("session", session)
            .field("process_id", process_id)
            .field("process_start_time", process_start_time)
            .field("process_image", process_image)
            .field("user_sid", user_sid)
            .field("content_state", content_state)
            .field("content_text", &REDACTED)
            .field("content_bytes", &REDACTED)
            .field("original_size", original_size)
            .field("truncated", truncated)
            .field("content_sha256", content_sha256)
            .field("stored_sha256", stored_sha256)
            .field("suppressed_count", suppressed_count)
            .field("provider_dropped", provider_dropped)
            .field("endpoint", endpoint)
            .finish()
    }
}

/// The `MacosProcessExec` raw event body, a process execution or fork on a
/// macOS endpoint, copying giganto-client's `ingest::macos::MacosProcessExec`.
///
/// In this and the other macOS bodies, a field that is an `Option` is absent
/// when it does not apply or was excluded from collection. The content is not
/// validated: unknown words and unusual hash or key lengths are kept.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacosProcessExec {
    /// The action: `exec` or `fork`. Unknown values are kept.
    pub action: String,
    /// The ID of the process that was executed or forked.
    pub process_id: Option<u32>,
    /// The path of the process's executable.
    pub image: Option<String>,
    /// The signing identifier of the executable's code signature.
    pub signing_id: Option<String>,
    /// The team identifier of the executable's code signature.
    pub team_id: Option<String>,
    /// Whether the binary is part of macOS.
    pub platform_binary: Option<bool>,
    /// The effective user ID of the process.
    pub user_id: Option<u32>,
    /// The name of the user `user_id` identifies.
    pub user: Option<String>,
    /// The arguments joined with spaces.
    pub command_line: Option<String>,
    /// The arguments; empty when absent.
    pub args: Vec<String>,
    /// Whether the endpoint cut `args` or `command_line`.
    pub args_truncated: Option<bool>,
    pub current_directory: Option<String>,
    /// The script that was run through its shebang line.
    pub script_path: Option<String>,
    pub tty: Option<String>,
    /// The code directory hash of the executable, as lowercase hexadecimal
    /// text.
    pub cdhash: Option<String>,
    /// The SHA-256 of the executable, as lowercase hexadecimal text.
    pub sha256: Option<String>,
    /// Whether the executable carried the macOS quarantine attribute.
    pub quarantined: Option<bool>,
    /// The key of the earlier execution under the same process ID, in the form
    /// of [`EndpointHeader::process_key`].
    pub previous_process_key: Option<Vec<u8>>,
    /// The key of the parent process, in the form of
    /// [`EndpointHeader::process_key`].
    pub parent_process_key: Option<Vec<u8>>,
    pub parent_process_id: Option<u32>,
    pub parent_image: Option<String>,
    pub parent_command_line: Option<String>,
    /// The key of the responsible process, in the form of
    /// [`EndpointHeader::process_key`].
    pub responsible_process_key: Option<Vec<u8>>,
    pub responsible_image: Option<String>,
    /// The host header of the endpoint the record was collected from.
    pub endpoint: EndpointHeader,
}

/// `command_line`, `args` and `parent_command_line` can hold a password or a
/// token, so they are redacted; every other field is printed as a derived
/// `Debug` would print it.
impl fmt::Debug for MacosProcessExec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Destructured so that a field added to the struct fails to
        // compile here until it is printed or redacted.
        let Self {
            action,
            process_id,
            image,
            signing_id,
            team_id,
            platform_binary,
            user_id,
            user,
            command_line: _,
            args: _,
            args_truncated,
            current_directory,
            script_path,
            tty,
            cdhash,
            sha256,
            quarantined,
            previous_process_key,
            parent_process_key,
            parent_process_id,
            parent_image,
            parent_command_line: _,
            responsible_process_key,
            responsible_image,
            endpoint,
        } = self;
        f.debug_struct("MacosProcessExec")
            .field("action", action)
            .field("process_id", process_id)
            .field("image", image)
            .field("signing_id", signing_id)
            .field("team_id", team_id)
            .field("platform_binary", platform_binary)
            .field("user_id", user_id)
            .field("user", user)
            .field("command_line", &REDACTED)
            .field("args", &REDACTED)
            .field("args_truncated", args_truncated)
            .field("current_directory", current_directory)
            .field("script_path", script_path)
            .field("tty", tty)
            .field("cdhash", cdhash)
            .field("sha256", sha256)
            .field("quarantined", quarantined)
            .field("previous_process_key", previous_process_key)
            .field("parent_process_key", parent_process_key)
            .field("parent_process_id", parent_process_id)
            .field("parent_image", parent_image)
            .field("parent_command_line", &REDACTED)
            .field("responsible_process_key", responsible_process_key)
            .field("responsible_image", responsible_image)
            .field("endpoint", endpoint)
            .finish()
    }
}

/// The `MacosProcessExit` raw event body, a process exit on a macOS endpoint,
/// copying giganto-client's `ingest::macos::MacosProcessExit`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacosProcessExit {
    /// The action: `exit`. Unknown values are kept.
    pub action: String,
    /// The ID of the process that exited.
    pub process_id: Option<u32>,
    /// The path of the process's executable.
    pub image: Option<String>,
    /// The signing identifier of the executable's code signature.
    pub signing_id: Option<String>,
    /// The team identifier of the executable's code signature.
    pub team_id: Option<String>,
    /// Whether the binary is part of macOS.
    pub platform_binary: Option<bool>,
    /// The effective user ID of the process.
    pub user_id: Option<u32>,
    /// The name of the user `user_id` identifies.
    pub user: Option<String>,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    /// The host header of the endpoint the record was collected from.
    pub endpoint: EndpointHeader,
}

/// The `MacosFile` raw event body, a file creation, rename or deletion on a
/// macOS endpoint, copying giganto-client's `ingest::macos::MacosFile`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacosFile {
    /// The action: `create`, `rename` or `delete`. Unknown values are kept.
    pub action: String,
    /// The ID of the process that touched the file.
    pub process_id: Option<u32>,
    /// The path of the process's executable.
    pub image: Option<String>,
    /// The signing identifier of the executable's code signature.
    pub signing_id: Option<String>,
    /// The team identifier of the executable's code signature.
    pub team_id: Option<String>,
    /// Whether the binary is part of macOS.
    pub platform_binary: Option<bool>,
    /// The effective user ID of the process.
    pub user_id: Option<u32>,
    /// The name of the user `user_id` identifies.
    pub user: Option<String>,
    /// The file acted on; the new name for a rename.
    pub target_filename: Option<String>,
    /// The old name for a rename.
    pub previous_filename: Option<String>,
    /// The host header of the endpoint the record was collected from.
    pub endpoint: EndpointHeader,
}

/// The `MacosNetwork` raw event body, a network connection or DNS query on a
/// macOS endpoint, copying giganto-client's `ingest::macos::MacosNetwork`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacosNetwork {
    /// The action: `connect` or `disconnect`. Unknown values are kept.
    pub action: String,
    /// The flow identifier, the same in the `connect` and `disconnect` records
    /// of one flow.
    pub flow_id: Uuid,
    /// The ID of the process that owns the flow.
    pub process_id: Option<u32>,
    /// The path of the process's executable.
    pub image: Option<String>,
    /// The signing identifier of the executable's code signature.
    pub signing_id: Option<String>,
    /// The team identifier of the executable's code signature.
    pub team_id: Option<String>,
    /// Whether the binary is part of macOS.
    pub platform_binary: Option<bool>,
    /// The effective user ID of the process.
    pub user_id: Option<u32>,
    /// The name of the user `user_id` identifies.
    pub user: Option<String>,
    /// The ID of the process that opened the flow on behalf of the main
    /// process.
    pub via_process_id: Option<u32>,
    /// The executable path of the process that opened the flow on behalf of
    /// the main process.
    pub via_image: Option<String>,
    /// The IP protocol number.
    pub protocol: Option<u8>,
    /// Whether the endpoint opened the connection.
    pub initiated: Option<bool>,
    pub local_ip: Option<IpAddr>,
    pub local_port: Option<u16>,
    pub remote_ip: Option<IpAddr>,
    pub remote_port: Option<u16>,
    pub remote_hostname: Option<String>,
    pub dns_query: Option<String>,
    /// The number of DNS flows merged into the record.
    pub dns_count: Option<u32>,
    /// The time the flow ended, in nanoseconds since the Unix epoch.
    pub ended_at: Option<i64>,
    pub bytes_in: Option<u64>,
    pub bytes_out: Option<u64>,
    /// The host header of the endpoint the record was collected from.
    pub endpoint: EndpointHeader,
}

/// The `MacosEvent` raw event body, any other event on a macOS endpoint,
/// copying giganto-client's `ingest::macos::MacosEvent`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacosEvent {
    /// The original record kind of Clumit Endpoint: 1204 mount, 1205 login,
    /// 1206 account, 1207 launch item, 1208 injection, 1209 library, 1210
    /// security or 1211 unified log. Unknown values are kept.
    pub senta_kind: u16,
    /// The event name within `senta_kind`. Unknown values are kept.
    pub event: String,
    /// The ID of the process that requested the action.
    pub process_id: Option<u32>,
    /// The path of the process's executable.
    pub image: Option<String>,
    /// The signing identifier of the executable's code signature.
    pub signing_id: Option<String>,
    /// The team identifier of the executable's code signature.
    pub team_id: Option<String>,
    /// Whether the binary is part of macOS.
    pub platform_binary: Option<bool>,
    /// The effective user ID of the process.
    pub user_id: Option<u32>,
    /// The name of the user `user_id` identifies.
    pub user: Option<String>,
    /// The system daemon that reported the event, when it is not the main
    /// process.
    pub submitter_image: Option<String>,
    /// The event's own fields; empty when absent. The order is kept, and a
    /// name may repeat.
    pub fields: Vec<LogField>,
    /// The host header of the endpoint the record was collected from.
    pub endpoint: EndpointHeader,
}

/// The point on a sensor where traffic was captured, and its original VLAN.
///
/// Copies giganto-client's `ingest::network::CaptureOrigin`.
///
/// The sensor, `input_port` and `channel_vlan` together identify a capture
/// channel. The sensor is not repeated here: a detection event names it in
/// [`DetectionEvent::sensor`](super::DetectionEvent::sensor).
#[derive(Clone, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub struct CaptureOrigin {
    /// The device name of the sensor's input port, e.g. `0000:3b:00.0`. Empty
    /// when there is none, as for imported data.
    pub input_port: String,
    /// The ID of the outermost VLAN tag when the sensor reads that tag as a
    /// channel tag, else `None`.
    pub channel_vlan: Option<u16>,
    /// The VLAN ID of the original network. `None` when untagged. A priority
    /// tag (ID 0) counts as untagged.
    pub vlan: Option<u16>,
}

/// The `Arp` raw event body, copying giganto-client's `ingest::network::Arp`.
///
/// Producers supply IPv4 protocol addresses, retained here as [`IpAddr`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Arp {
    /// The frame receipt time in nanoseconds, equal to the storage-key timestamp.
    pub start_time: i64,
    /// The operation: 1 for request, 2 for reply; other values are preserved.
    pub op: u16,
    /// The sender hardware address.
    pub sender_mac: [u8; 6],
    /// The sender protocol address.
    pub sender_ip: IpAddr,
    /// The target hardware address.
    pub target_mac: [u8; 6],
    /// The target protocol address.
    pub target_ip: IpAddr,
    /// The enclosing Ethernet source MAC, inner MAC for DCE; absent without
    /// an Ethernet header.
    pub eth_src_mac: Option<[u8; 6]>,
    /// The enclosing Ethernet destination MAC, inner MAC for DCE; absent
    /// without an Ethernet header.
    pub eth_dst_mac: Option<[u8; 6]>,
    /// The producer-supplied flag that sender and target IPs are equal,
    /// stored as supplied.
    pub gratuitous: bool,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

/// The `Conn` raw event body, copying giganto-client's `ingest::network::Conn`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Conn {
    pub orig_addr: IpAddr,
    pub orig_port: u16,
    pub resp_addr: IpAddr,
    pub resp_port: u16,
    pub proto: u8,
    pub conn_state: String,
    pub start_time: i64,
    pub duration: i64,
    pub service: String,
    /// The bytes sent by the originator. For TCP, they include
    /// `orig_missed_bytes`.
    pub orig_bytes: u64,
    /// The bytes sent by the responder. For TCP, they include
    /// `resp_missed_bytes`.
    pub resp_bytes: u64,
    pub orig_pkts: u64,
    pub resp_pkts: u64,
    pub orig_l2_bytes: u64,
    pub resp_l2_bytes: u64,
    /// Whether this TCP record continues an earlier record of the same
    /// connection that the idle timer closed.
    ///
    /// Always `false` when more than 300 seconds passed since that record was
    /// closed, for TCP seen in one direction only, and for UDP.
    ///
    /// Unknown value: `false`.
    pub continued: bool,
    /// The bytes from the originator that the sensor did not see, judged by
    /// TCP sequence numbers. Always `0` for UDP.
    ///
    /// Unknown value: `0`.
    pub orig_missed_bytes: u64,
    /// The bytes from the responder that the sensor did not see, judged by
    /// TCP sequence numbers. Always `0` for UDP.
    ///
    /// Unknown value: `0`.
    pub resp_missed_bytes: u64,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

/// A DNS question with its raw type and class.
///
/// Copies giganto-client's `ingest::network::DnsQuestion` at tag `0.44.0`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DnsQuestion {
    /// The decompressed question name, without a trailing dot, with case as seen.
    pub name: String,
    /// The raw question type.
    pub qtype: u16,
    /// The raw QCLASS, preserving the mDNS QU bit (`0x8000`).
    pub qclass: u16,
}

/// A DNS resource record with its owner, metadata and data.
///
/// Copies giganto-client's `ingest::network::DnsResourceRecord` at tag `0.44.0`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DnsResourceRecord {
    /// The decompressed owner name, without a trailing dot, with case as seen.
    pub name: String,
    /// The raw RR TYPE (1 for A, 5 for CNAME, 33 for SRV, etc.); 0 when unknown.
    pub rtype: u16,
    /// The raw RR CLASS, preserving the mDNS cache-flush bit (`0x8000`).
    pub class: u16,
    /// The time to live in seconds.
    pub ttl: u32,
    /// The resource record's data.
    pub data: DnsRecordData,
}

/// DNS resource record data in parsed, raw or imported text form.
///
/// Copies giganto-client's `ingest::network::DnsRecordData` at tag `0.44.0`.
///
/// Variant order is part of the bincode format. Append new variants only.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum DnsRecordData {
    /// An IPv4 or IPv6 address from an A or AAAA record.
    Address(IpAddr),
    /// A name from a CNAME, NS, PTR or DNAME record, as stored.
    Name(String),
    /// Mail exchange data from an MX record.
    Mx {
        /// The mail exchanger's preference.
        preference: u16,
        /// The mail exchanger's name.
        exchange: String,
    },
    /// Service location data from an SRV record.
    Srv {
        /// The target's priority.
        priority: u16,
        /// The target's relative weight among records of equal priority.
        weight: u16,
        /// The service's port.
        port: u16,
        /// The target host's name.
        target: String,
    },
    /// The raw bytes of each character-string in a TXT record.
    Txt(Vec<Vec<u8>>),
    /// Zone authority data from an SOA record.
    Soa {
        /// The primary name server's name.
        mname: String,
        /// The responsible mailbox's DNS name.
        rname: String,
        /// The zone's serial number.
        serial: u32,
        /// The refresh interval in seconds.
        refresh: u32,
        /// The retry interval in seconds.
        retry: u32,
        /// The expiry interval in seconds.
        expire: u32,
        /// The minimum TTL in seconds.
        minimum: u32,
    },
    /// Raw RDATA bytes when the type is not parsed or parsing failed.
    Raw(Vec<u8>),
    /// A value known only as text, for example from imported logs.
    Text(String),
}

impl fmt::Display for DnsRecordData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Address(address) => write!(f, "{address}"),
            Self::Name(name) | Self::Text(name) => f.write_str(name),
            Self::Mx {
                preference,
                exchange,
            } => write!(f, "{preference} {exchange}"),
            Self::Srv {
                priority,
                weight,
                port,
                target,
            } => {
                write!(f, "{priority} {weight} {port} {target}")
            }
            Self::Txt(strings) => {
                for (index, string) in strings.iter().enumerate() {
                    if index != 0 {
                        f.write_str(" ")?;
                    }
                    f.write_str(&String::from_utf8_lossy(string))?;
                }
                Ok(())
            }
            Self::Soa {
                mname,
                rname,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            } => {
                write!(
                    f,
                    "{mname} {rname} {serial} {refresh} {retry} {expire} {minimum}"
                )
            }
            Self::Raw(bytes) => {
                for byte in bytes {
                    write!(f, "{byte:02x}")?;
                }
                Ok(())
            }
        }
    }
}

/// EDNS metadata from an OPT pseudo-record.
///
/// Copies giganto-client's `ingest::network::DnsEdns` at tag `0.44.0`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DnsEdns {
    /// The advertised UDP payload size in bytes.
    pub udp_payload_size: u16,
    /// The extended response code from the OPT TTL field.
    pub extended_rcode: u8,
    /// The EDNS version from the OPT TTL field.
    pub version: u8,
    /// The DNSSEC OK (DO) bit from the OPT flags.
    pub dnssec_ok: bool,
    /// The EDNS options in wire order.
    pub options: Vec<DnsEdnsOption>,
}

/// An EDNS option's code and raw payload.
///
/// Copies giganto-client's `ingest::network::DnsEdnsOption` at tag `0.44.0`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DnsEdnsOption {
    /// The option code.
    pub code: u16,
    /// The raw option data.
    pub data: Vec<u8>,
}

/// The `Dns` raw event body, copying giganto-client's `ingest::network::Dns`.
///
/// The resource records are separated by response section.
///
/// The EDNS OPT pseudo-record is carried in `edns`, never in `additionals`.
/// A query with no response has all three resource record sections empty.
// DNS header bits are independent protocol flags.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Dns {
    pub orig_addr: IpAddr,
    pub orig_port: u16,
    pub resp_addr: IpAddr,
    pub resp_port: u16,
    pub proto: u8,
    pub start_time: i64,
    pub duration: i64,
    pub orig_pkts: u64,
    pub resp_pkts: u64,
    pub orig_l2_bytes: u64,
    pub resp_l2_bytes: u64,
    pub query: String,
    pub trans_id: u16,
    pub rtt: i64,
    pub qclass: u16,
    pub qtype: u16,
    pub rcode: u16,
    pub aa_flag: bool,
    pub tc_flag: bool,
    pub rd_flag: bool,
    pub ra_flag: bool,
    /// The AD flag from the response, or from the query when there is no response.
    pub ad_flag: bool,
    /// The CD flag from the response, or from the query when there is no response.
    pub cd_flag: bool,
    /// The answer-section resource records in wire order.
    pub answers: Vec<DnsResourceRecord>,
    /// The authority-section resource records in wire order.
    pub authorities: Vec<DnsResourceRecord>,
    /// The additional-section resource records in wire order, excluding OPT.
    pub additionals: Vec<DnsResourceRecord>,
    /// EDNS from the response, or from the query when there is no response.
    /// A response without OPT yields `None`, even if the query carried OPT.
    pub edns: Option<DnsEdns>,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

impl Dns {
    /// Returns record data as text, derived from the answer section only.
    #[must_use]
    pub fn answer_texts(&self) -> Vec<String> {
        self.answers
            .iter()
            .map(|record| record.data.to_string())
            .collect()
    }

    /// Returns record TTLs, derived from the answer section only.
    #[must_use]
    pub fn answer_ttls(&self) -> Vec<u32> {
        self.answers.iter().map(|record| record.ttl).collect()
    }
}

/// The `MalformedDns` raw event body, copying giganto-client's `ingest::network::MalformedDns`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MalformedDns {
    pub orig_addr: IpAddr,
    pub orig_port: u16,
    pub resp_addr: IpAddr,
    pub resp_port: u16,
    pub proto: u8,
    pub start_time: i64,
    pub duration: i64,
    pub orig_pkts: u64,
    pub resp_pkts: u64,
    pub orig_l2_bytes: u64,
    pub resp_l2_bytes: u64,
    pub trans_id: u16,
    pub flags: u16,
    pub question_count: u16,
    pub answer_count: u16,
    pub authority_count: u16,
    pub additional_count: u16,
    pub query_count: u32,
    pub resp_count: u32,
    pub query_bytes: u64,
    pub resp_bytes: u64,
    pub query_body: Vec<Vec<u8>>,
    pub resp_body: Vec<Vec<u8>>,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

/// The `Http` raw event body, copying giganto-client's `ingest::network::Http`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Http {
    pub orig_addr: IpAddr,
    pub orig_port: u16,
    pub resp_addr: IpAddr,
    pub resp_port: u16,
    pub proto: u8,
    pub start_time: i64,
    pub duration: i64,
    pub orig_pkts: u64,
    pub resp_pkts: u64,
    pub orig_l2_bytes: u64,
    pub resp_l2_bytes: u64,
    pub method: String,
    pub host: String,
    pub uri: String,
    pub referer: String,
    pub version: String,
    pub user_agent: String,
    pub request_len: usize,
    pub response_len: usize,
    pub status_code: u16,
    pub status_msg: String,
    pub username: String,
    pub password: String,
    pub cookie: String,
    pub content_encoding: String,
    pub content_type: String,
    pub cache_control: String,
    pub filenames: Vec<String>,
    pub mime_types: Vec<String>,
    pub body: Vec<u8>,
    pub state: String,
    /// The request header names in the order they were received, in their
    /// original case, with duplicates kept.
    pub request_header_names: Vec<String>,
    /// The value of the request's `Accept` header.
    pub accept: String,
    /// The value of the request's `Connection` header.
    pub connection: String,
    /// The value of the request's `Accept-Encoding` header.
    pub accept_encoding: String,
    /// The value of the request's `Accept-Language` header.
    pub accept_language: String,
    /// The value of the request's `Pragma` header.
    pub pragma: String,
    /// The SHA-256 of each file, as 64 lowercase hexadecimal characters, at
    /// the same position as in `filenames`.
    ///
    /// Unknown value: an empty string at the position of the file.
    pub file_sha256: Vec<String>,
    /// The number of entries left out at the end of each of `filenames`,
    /// `mime_types` and `file_sha256`.
    ///
    /// Unknown value: `0`.
    pub omitted_files: u64,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

/// `password` and `cookie` carry credentials captured from the
/// session, and `uri` (the full request target, query included),
/// `referer` and `body` (the raw request body, such as a submitted
/// form) can carry tokens or passwords too, so all five are redacted
/// rather than derived; every other field is printed as a derived
/// `Debug` would print it.
impl fmt::Debug for Http {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Destructured so that a field added to the struct fails to
        // compile here until it is printed or redacted.
        let Self {
            orig_addr,
            orig_port,
            resp_addr,
            resp_port,
            proto,
            start_time,
            duration,
            orig_pkts,
            resp_pkts,
            orig_l2_bytes,
            resp_l2_bytes,
            method,
            host,
            uri: _,
            referer: _,
            version,
            user_agent,
            request_len,
            response_len,
            status_code,
            status_msg,
            username,
            password: _,
            cookie: _,
            content_encoding,
            content_type,
            cache_control,
            filenames,
            mime_types,
            body: _,
            state,
            request_header_names,
            accept,
            connection,
            accept_encoding,
            accept_language,
            pragma,
            file_sha256,
            omitted_files,
            origin,
        } = self;
        f.debug_struct("Http")
            .field("orig_addr", orig_addr)
            .field("orig_port", orig_port)
            .field("resp_addr", resp_addr)
            .field("resp_port", resp_port)
            .field("proto", proto)
            .field("start_time", start_time)
            .field("duration", duration)
            .field("orig_pkts", orig_pkts)
            .field("resp_pkts", resp_pkts)
            .field("orig_l2_bytes", orig_l2_bytes)
            .field("resp_l2_bytes", resp_l2_bytes)
            .field("method", method)
            .field("host", host)
            .field("uri", &REDACTED)
            .field("referer", &REDACTED)
            .field("version", version)
            .field("user_agent", user_agent)
            .field("request_len", request_len)
            .field("response_len", response_len)
            .field("status_code", status_code)
            .field("status_msg", status_msg)
            .field("username", username)
            .field("password", &REDACTED)
            .field("cookie", &REDACTED)
            .field("content_encoding", content_encoding)
            .field("content_type", content_type)
            .field("cache_control", cache_control)
            .field("filenames", filenames)
            .field("mime_types", mime_types)
            .field("body", &REDACTED)
            .field("state", state)
            .field("request_header_names", request_header_names)
            .field("accept", accept)
            .field("connection", connection)
            .field("accept_encoding", accept_encoding)
            .field("accept_language", accept_language)
            .field("pragma", pragma)
            .field("file_sha256", file_sha256)
            .field("omitted_files", omitted_files)
            .field("origin", origin)
            .finish()
    }
}

/// The `Rdp` raw event body, copying giganto-client's `ingest::network::Rdp`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rdp {
    pub orig_addr: IpAddr,
    pub orig_port: u16,
    pub resp_addr: IpAddr,
    pub resp_port: u16,
    pub proto: u8,
    pub start_time: i64,
    pub duration: i64,
    pub orig_pkts: u64,
    pub resp_pkts: u64,
    pub orig_l2_bytes: u64,
    pub resp_l2_bytes: u64,
    pub cookie: String,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

/// The `Smtp` raw event body, copying giganto-client's `ingest::network::Smtp`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Smtp {
    pub orig_addr: IpAddr,
    pub orig_port: u16,
    pub resp_addr: IpAddr,
    pub resp_port: u16,
    pub proto: u8,
    pub start_time: i64,
    pub duration: i64,
    pub orig_pkts: u64,
    pub resp_pkts: u64,
    pub orig_l2_bytes: u64,
    pub resp_l2_bytes: u64,
    pub mailfrom: String,
    pub date: String,
    pub from: String,
    pub to: String,
    pub subject: String,
    pub agent: String,
    pub state: String,
    /// The SHA-256 of the whole mail message, not of an attachment, as 64
    /// lowercase hexadecimal characters.
    ///
    /// Unknown value: empty.
    pub message_sha256: String,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

/// The `Ntlm` raw event body, copying giganto-client's `ingest::network::Ntlm`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ntlm {
    pub orig_addr: IpAddr,
    pub orig_port: u16,
    pub resp_addr: IpAddr,
    pub resp_port: u16,
    pub proto: u8,
    pub start_time: i64,
    pub duration: i64,
    pub orig_pkts: u64,
    pub resp_pkts: u64,
    pub orig_l2_bytes: u64,
    pub resp_l2_bytes: u64,
    pub protocol: String,
    pub username: String,
    pub hostname: String,
    pub domainname: String,
    pub success: String,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

/// The `Kerberos` raw event body, copying giganto-client's `ingest::network::Kerberos`.
///
/// It leaves out these giganto-client fields: `msg_type`, `preauth`,
/// `req_etypes`, `enc_part_etype` and `ticket_etype`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Kerberos {
    pub orig_addr: IpAddr,
    pub orig_port: u16,
    pub resp_addr: IpAddr,
    pub resp_port: u16,
    pub proto: u8,
    pub start_time: i64,
    pub duration: i64,
    pub orig_pkts: u64,
    pub resp_pkts: u64,
    pub orig_l2_bytes: u64,
    pub resp_l2_bytes: u64,
    pub client_time: i64,
    pub server_time: i64,
    pub error_code: u32,
    pub client_realm: String,
    pub cname_type: u8,
    pub cname: Vec<String>,
    pub realm: String,
    pub sname_type: u8,
    pub sname: Vec<String>,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

/// The `Ssh` raw event body, copying giganto-client's `ingest::network::Ssh`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ssh {
    pub orig_addr: IpAddr,
    pub orig_port: u16,
    pub resp_addr: IpAddr,
    pub resp_port: u16,
    pub proto: u8,
    pub start_time: i64,
    pub duration: i64,
    pub orig_pkts: u64,
    pub resp_pkts: u64,
    pub orig_l2_bytes: u64,
    pub resp_l2_bytes: u64,
    pub client: String,
    pub server: String,
    pub cipher_alg: String,
    pub mac_alg: String,
    pub compression_alg: String,
    pub kex_alg: String,
    pub host_key_alg: String,
    pub hassh_algorithms: String,
    pub hassh: String,
    pub hassh_server_algorithms: String,
    pub hassh_server: String,
    pub client_shka: String,
    pub server_shka: String,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

/// The `DceRpc` raw event body, copying giganto-client `0.44.0`'s `ingest::network::DceRpc`.
///
/// Inside SMB pipes, one or more records cover each open pipe, rather than each
/// connection. Context IDs are valid only within that pipe. Later records repeat
/// accepted contexts and those whose response was not seen; operations in
/// `request` are not repeated. Over TCP too, a context whose response was not
/// seen has `acceptance` 0 and `transfer_syntax` 0.
///
/// A pipe record uses the SMB connection's addresses and ports. Its four packet
/// and byte counts are 0; `start_time` and `duration` cover the first to the last
/// DCE/RPC message in the record. A nonzero `fid` marks traffic inside a pipe,
/// even when `pipe` is empty. All four SMB fields are empty or 0 over direct TCP.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DceRpc {
    pub orig_addr: IpAddr,
    pub orig_port: u16,
    pub resp_addr: IpAddr,
    pub resp_port: u16,
    pub proto: u8,
    pub start_time: i64,
    pub duration: i64,
    pub orig_pkts: u64,
    pub resp_pkts: u64,
    pub orig_l2_bytes: u64,
    pub resp_l2_bytes: u64,
    pub context: Vec<DceRpcContext>,
    pub request: Vec<String>,
    /// The number of entries left out at the end of `context`.
    ///
    /// Unknown value: `0`.
    pub omitted_contexts: u64,
    /// The number of entries left out at the end of `request`.
    ///
    /// Unknown value: `0`.
    pub omitted_requests: u64,
    /// The SMB named pipe name from the open request; it can contain a host name.
    /// Empty over direct TCP or when the open was not seen.
    pub pipe: String,
    /// The SMB session that opened the pipe, as in [`Smb`]; 0 when unknown
    /// or over direct TCP.
    pub session_id: u64,
    /// The SMB2 file ID of the pipe; a value not all 0 marks traffic inside a pipe.
    /// All 0 over direct TCP.
    pub fid: [u8; 16],
    /// The SMB server GUID, as in [`Smb`]; all 0 when unknown or over direct TCP.
    pub server_guid: [u8; 16],
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

/// A nested record of a raw event body, copying giganto-client's `ingest::network::DceRpcContext`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DceRpcContext {
    pub id: u16,
    pub abstract_syntax: u128,
    pub abstract_major: u16,
    pub abstract_minor: u16,
    pub transfer_syntax: u128,
    pub transfer_major: u16,
    pub transfer_minor: u16,
    pub acceptance: u16,
    pub reason: u16,
}

/// The `Ftp` raw event body, copying giganto-client's `ingest::network::Ftp`.
///
/// A connection can be written as several records, its parts, numbered by
/// `part`. A record covers only its own part of the connection: `start_time`,
/// `duration`, the packet and byte counts and the lists. Only a record with
/// `part` 1 counts as a connection.
///
/// `user` and `password` are those sent during the part, and empty if none
/// were. [`FtpCommand::user`] names the user of a command, if known.
///
/// This copy deliberately leaves out `logins` and `omitted_logins`, added to
/// giganto-client after tag `0.41.0`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ftp {
    pub orig_addr: IpAddr,
    pub orig_port: u16,
    pub resp_addr: IpAddr,
    pub resp_port: u16,
    pub proto: u8,
    pub start_time: i64,
    pub duration: i64,
    pub orig_pkts: u64,
    pub resp_pkts: u64,
    pub orig_l2_bytes: u64,
    pub resp_l2_bytes: u64,
    pub user: String,
    pub password: String,
    pub commands: Vec<FtpCommand>,
    /// The number of this record among the records of its connection, starting
    /// at 1.
    ///
    /// Unknown value: `1`.
    pub part: u32,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

/// `password` carries the credential captured from the session, so
/// it is redacted rather than derived; every other
/// field is printed as a derived `Debug` would print it.
impl fmt::Debug for Ftp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Destructured so that a field added to the struct fails to
        // compile here until it is printed or redacted.
        let Self {
            orig_addr,
            orig_port,
            resp_addr,
            resp_port,
            proto,
            start_time,
            duration,
            orig_pkts,
            resp_pkts,
            orig_l2_bytes,
            resp_l2_bytes,
            user,
            password: _,
            commands,
            part,
            origin,
        } = self;
        f.debug_struct("Ftp")
            .field("orig_addr", orig_addr)
            .field("orig_port", orig_port)
            .field("resp_addr", resp_addr)
            .field("resp_port", resp_port)
            .field("proto", proto)
            .field("start_time", start_time)
            .field("duration", duration)
            .field("orig_pkts", orig_pkts)
            .field("resp_pkts", resp_pkts)
            .field("orig_l2_bytes", orig_l2_bytes)
            .field("resp_l2_bytes", resp_l2_bytes)
            .field("user", user)
            .field("password", &REDACTED)
            .field("commands", commands)
            .field("part", part)
            .field("origin", origin)
            .finish()
    }
}

/// A nested record of a raw event body, copying giganto-client's `ingest::network::FtpCommand`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FtpCommand {
    pub command: String,
    pub reply_code: String,
    pub reply_msg: String,
    pub data_passive: bool,
    pub data_orig_addr: IpAddr,
    pub data_resp_addr: IpAddr,
    pub data_resp_port: u16,
    pub file: String,
    pub file_size: u64,
    pub file_id: String,
    /// The time of the command, in nanoseconds.
    ///
    /// Unknown value: `0`.
    pub time: i64,
    /// The SHA-256 of the file the command transferred, as 64 lowercase
    /// hexadecimal characters.
    ///
    /// Unknown value: empty.
    pub file_sha256: String,
    /// The user logged in when the command was issued.
    ///
    /// Unknown value: empty.
    pub user: String,
}

/// The `Mqtt` raw event body, copying giganto-client's `ingest::network::Mqtt`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mqtt {
    pub orig_addr: IpAddr,
    pub orig_port: u16,
    pub resp_addr: IpAddr,
    pub resp_port: u16,
    pub proto: u8,
    pub start_time: i64,
    pub duration: i64,
    pub orig_pkts: u64,
    pub resp_pkts: u64,
    pub orig_l2_bytes: u64,
    pub resp_l2_bytes: u64,
    pub protocol: String,
    pub version: u8,
    pub client_id: String,
    pub connack_reason: u8,
    pub subscribe: Vec<String>,
    pub suback_reason: Vec<u8>,
    /// The number of entries left out at the end of each of `subscribe` and
    /// `suback_reason`.
    ///
    /// Unknown value: `0`.
    pub omitted_subscriptions: u64,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

/// The `Ldap` raw event body, copying giganto-client's `ingest::network::Ldap`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ldap {
    pub orig_addr: IpAddr,
    pub orig_port: u16,
    pub resp_addr: IpAddr,
    pub resp_port: u16,
    pub proto: u8,
    pub start_time: i64,
    pub duration: i64,
    pub orig_pkts: u64,
    pub resp_pkts: u64,
    pub orig_l2_bytes: u64,
    pub resp_l2_bytes: u64,
    pub message_id: u32,
    pub version: u8,
    pub opcode: Vec<String>,
    pub result: Vec<String>,
    pub diagnostic_message: Vec<String>,
    pub object: Vec<String>,
    pub argument: Vec<String>,
    /// The time of each operation in nanoseconds, at the same position as in
    /// `opcode`.
    ///
    /// Unknown value: an empty list.
    pub times: Vec<i64>,
    /// The number of entries left out at the end of each of `opcode`, `result`,
    /// `diagnostic_message`, `object`, `argument` and `times`.
    ///
    /// Unknown value: `0`.
    pub omitted_operations: u64,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

/// `argument` carries the password of a simple bind captured from the
/// session, so it is redacted rather than derived; every other field
/// is printed as a derived `Debug` would print it.
impl fmt::Debug for Ldap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Destructured so that a field added to the struct fails to
        // compile here until it is printed or redacted.
        let Self {
            orig_addr,
            orig_port,
            resp_addr,
            resp_port,
            proto,
            start_time,
            duration,
            orig_pkts,
            resp_pkts,
            orig_l2_bytes,
            resp_l2_bytes,
            message_id,
            version,
            opcode,
            result,
            diagnostic_message,
            object,
            argument: _,
            times,
            omitted_operations,
            origin,
        } = self;
        f.debug_struct("Ldap")
            .field("orig_addr", orig_addr)
            .field("orig_port", orig_port)
            .field("resp_addr", resp_addr)
            .field("resp_port", resp_port)
            .field("proto", proto)
            .field("start_time", start_time)
            .field("duration", duration)
            .field("orig_pkts", orig_pkts)
            .field("resp_pkts", resp_pkts)
            .field("orig_l2_bytes", orig_l2_bytes)
            .field("resp_l2_bytes", resp_l2_bytes)
            .field("message_id", message_id)
            .field("version", version)
            .field("opcode", opcode)
            .field("result", result)
            .field("diagnostic_message", diagnostic_message)
            .field("object", object)
            .field("argument", &REDACTED)
            .field("times", times)
            .field("omitted_operations", omitted_operations)
            .field("origin", origin)
            .finish()
    }
}

/// The `Tls` raw event body, copying giganto-client's `ingest::network::Tls`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tls {
    pub orig_addr: IpAddr,
    pub orig_port: u16,
    pub resp_addr: IpAddr,
    pub resp_port: u16,
    pub proto: u8,
    pub start_time: i64,
    pub duration: i64,
    pub orig_pkts: u64,
    pub resp_pkts: u64,
    pub orig_l2_bytes: u64,
    pub resp_l2_bytes: u64,
    pub server_name: String,
    pub alpn_protocol: String,
    pub ja3: String,
    pub version: String,
    pub client_cipher_suites: Vec<u16>,
    pub client_extensions: Vec<u16>,
    pub cipher: u16,
    pub extensions: Vec<u16>,
    pub ja3s: String,
    pub serial: String,
    pub subject_country: String,
    pub subject_org_name: String,
    pub subject_common_name: String,
    pub validity_not_before: i64,
    pub validity_not_after: i64,
    pub subject_alt_name: String,
    pub issuer_country: String,
    pub issuer_org_name: String,
    pub issuer_org_unit_name: String,
    pub issuer_common_name: String,
    pub last_alert: u8,
    /// The JA4 TLS client fingerprint, 36 characters.
    ///
    /// Unknown value: empty, also when no `ClientHello` was seen.
    pub ja4: String,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

/// The `Smb` raw event body, copying giganto-client `0.44.0`'s `ingest::network::Smb`.
///
/// A record is about one session setup, tree connect or open file, or about
/// the encrypted traffic of one session. An open file can be emitted before it
/// closes. Later records have `continued` true and repeat `file_size`,
/// `resource_type`, the four file times, `create_options` and `file_attributes`.
/// `min_write_offset`, `set_file_size`, `rename_replaces`, `read_bytes` and
/// `write_bytes` cover only the record itself, and only what the server
/// answered with success.
/// Blocks cloned into the file count in `write_bytes`; a zeroed range does not.
///
/// `duration` ends at the last command the producer reads. Commands it passes
/// over, such as queries, do not extend it. `status` and `create_action` are
/// both `0xffff_ffff` when the open or its response was not seen. When the open
/// was not seen, `file_size`, `resource_type`, `create_options` and
/// `file_attributes` are 0, meaning unknown. When only its response was not seen,
/// `continued` is false, `fid` is all 0, and the name and other request values
/// are present.
///
/// SMB1 and encrypted traffic have the unknown value in all six fields added
/// in tag `0.44.0`: `u64::MAX` in `min_write_offset` and `set_file_size`, false
/// in `rename_replaces`, and 0 in `create_options`, `file_attributes` and
/// `server_flags`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)] // Independent SMB flags copied field for field.
pub struct Smb {
    pub orig_addr: IpAddr,
    pub orig_port: u16,
    pub resp_addr: IpAddr,
    pub resp_port: u16,
    pub proto: u8,
    pub start_time: i64,
    pub duration: i64,
    pub orig_pkts: u64,
    pub resp_pkts: u64,
    pub orig_l2_bytes: u64,
    pub resp_l2_bytes: u64,
    /// The SMB1 or SMB2 command number; `dialect` tells which.
    ///
    /// Unknown value: `0xffff`, when encryption or compression hides the command header.
    pub command: u16,
    pub path: String,
    pub service: String,
    /// The file name. An open by number (`create_options` has `0x2000`) uses
    /// `#` followed by the supplied bytes in packet order, in lowercase hexadecimal.
    pub file_name: String,
    pub file_size: u64,
    /// In SMB2 and SMB3, the share type: 0 for disk or unknown, 2 for pipe,
    /// and 3 for printer.
    pub resource_type: u16,
    /// The SMB2 file ID, as the 16 bytes in the packet.
    ///
    /// An SMB1 file ID takes the first 2 bytes, little-endian, and the rest
    /// are 0.
    ///
    /// Unknown value: all 0, when the record is not about a file or the response
    /// to the open was not seen.
    pub fid: [u8; 16],
    pub create_time: i64,
    pub access_time: i64,
    pub write_time: i64,
    pub change_time: i64,
    /// The negotiated dialect. `0x0001` for SMB1, `0x02ff` when headers show
    /// SMB2 or SMB3 but the version is unknown.
    ///
    /// Unknown value: `0`.
    pub dialect: u16,
    /// The NT status of the final response to the command that started the
    /// record (session setup, tree connect or open), skipping an interim
    /// `STATUS_PENDING`.
    ///
    /// Unknown value: `0xffff_ffff`.
    pub status: u32,
    /// The session ID. The UID in SMB1.
    ///
    /// Unknown value: `0`.
    pub session_id: u64,
    /// The tree connect ID. The TID in SMB1.
    ///
    /// Unknown value: `0`.
    pub tree_id: u32,
    /// The account name seen in the session setup.
    ///
    /// Unknown value: empty.
    pub user: String,
    /// The account domain seen in the session setup.
    ///
    /// Unknown value: empty.
    pub domain: String,
    /// The access mask requested by the open.
    ///
    /// Unknown value: `0`.
    pub desired_access: u32,
    /// The create disposition requested by the open.
    ///
    /// Unknown value: `0`, which is also a real value (supersede).
    pub create_disposition: u32,
    /// The result of the open: 0 superseded, 1 opened, 2 created,
    /// 3 overwritten.
    ///
    /// Unknown value: `0xffff_ffff`.
    pub create_action: u32,
    /// The bytes read from the file during this record, including data
    /// exchanged through a named pipe.
    ///
    /// Unknown value: `0`.
    pub read_bytes: u64,
    /// The bytes written to the file during this record, including data
    /// exchanged through a named pipe and data copied into the file inside the
    /// server, including cloned blocks but excluding zeroed ranges.
    ///
    /// Unknown value: `0`.
    pub write_bytes: u64,
    /// The last new name, if the server accepted one or more renames. A hard
    /// link requested with replacement is recorded like a rename.
    ///
    /// Unknown value: empty.
    pub new_file_name: String,
    /// Whether the server accepted a request to delete the file, including
    /// delete-on-close at the open.
    ///
    /// Unknown value: `false`.
    pub deleted: bool,
    /// Whether SMB3 encryption or compression covering the command header
    /// hides the content.
    ///
    /// Unknown value: `false`.
    pub encrypted: bool,
    /// Whether this record does not start something new. When `true`, the
    /// record must not be counted as a newly opened file or a new successful
    /// logon. A refused session setup is its own attempt regardless of this flag.
    ///
    /// For a file, it is `true` when an earlier record covers the open, when
    /// the server accepted an open that resumes a file after a lost
    /// connection, or when the sensor did not see the open or no longer
    /// remembers it.
    ///
    /// For a session setup, it is `true` when the setup adds a connection to
    /// an existing session, replaces a lost session, or authenticates a
    /// session again.
    ///
    /// Unknown value: `false`.
    pub continued: bool,
    /// The ID of the lost session that this session setup replaces, as given
    /// in the request. Only in session setup records.
    ///
    /// Unknown value: `0`.
    pub previous_session_id: u64,
    /// The GUID of the server from the negotiate response, as the 16 bytes in
    /// the packet. In every record of the connection.
    ///
    /// It is the same on every connection to the server, but not a permanent
    /// name of it.
    ///
    /// Unknown value: all 0.
    pub server_guid: [u8; 16],
    /// The lowest file offset successfully written in this record, including
    /// server-side copies, zeroed ranges and cloned blocks at their affected
    /// offsets, but excluding append requests. Recorded as seen even without
    /// the open; below `file_size` with a known open means existing content was
    /// overwritten. Unknown or no write: `u64::MAX`.
    pub min_write_offset: u64,
    /// The smallest file length successfully set in this record, by setting
    /// the end of file or an allocation size that shortens it.
    /// Unknown or none: `u64::MAX`.
    pub set_file_size: u64,
    /// Whether the rename in `new_file_name` requested replacing a file already
    /// at the new name; this does not say that one existed. Unknown or none: false.
    pub rename_replaces: bool,
    /// The create options requested by the open. Unknown: 0.
    pub create_options: u32,
    /// The file attributes reported by the open response. Unknown: 0.
    pub file_attributes: u32,
    /// Session setup response `SessionFlags`, or tree connect response
    /// `ShareFlags`; 0 in every other record. Unknown: 0, also a real value.
    pub server_flags: u32,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

/// The `Nfs` raw event body, copying giganto-client's `ingest::network::Nfs`.
///
/// A connection can be written as several records, its parts, numbered by
/// `part`. A record covers only its own part of the connection: `start_time`,
/// `duration`, the packet and byte counts and the lists. Only a record with
/// `part` 1 counts as a connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Nfs {
    pub orig_addr: IpAddr,
    pub orig_port: u16,
    pub resp_addr: IpAddr,
    pub resp_port: u16,
    pub proto: u8,
    pub start_time: i64,
    pub duration: i64,
    pub orig_pkts: u64,
    pub resp_pkts: u64,
    pub orig_l2_bytes: u64,
    pub resp_l2_bytes: u64,
    pub read_files: Vec<String>,
    pub write_files: Vec<String>,
    /// The number of this record among the records of its connection, starting
    /// at 1.
    ///
    /// Unknown value: `1`.
    pub part: u32,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

/// The `Bootp` raw event body, copying giganto-client's `ingest::network::Bootp`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bootp {
    pub orig_addr: IpAddr,
    pub orig_port: u16,
    pub resp_addr: IpAddr,
    pub resp_port: u16,
    pub proto: u8,
    pub start_time: i64,
    pub duration: i64,
    pub orig_pkts: u64,
    pub resp_pkts: u64,
    pub orig_l2_bytes: u64,
    pub resp_l2_bytes: u64,
    pub op: u8,
    pub htype: u8,
    pub hops: u8,
    pub xid: u32,
    pub ciaddr: IpAddr,
    pub yiaddr: IpAddr,
    pub siaddr: IpAddr,
    pub giaddr: IpAddr,
    pub chaddr: Vec<u8>,
    pub sname: String,
    pub file: String,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

/// The `Dhcp` raw event body, copying giganto-client's `ingest::network::Dhcp`.
///
/// It leaves out these giganto-client fields: `xid`, `chaddr`, `src_mac`,
/// `op`, `htype`, `hops`, `flags`, `sname`, `file`, `ip_ttl`, `option_codes`
/// and `max_msg_size`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dhcp {
    pub orig_addr: IpAddr,
    pub orig_port: u16,
    pub resp_addr: IpAddr,
    pub resp_port: u16,
    pub proto: u8,
    pub start_time: i64,
    pub duration: i64,
    pub orig_pkts: u64,
    pub resp_pkts: u64,
    pub orig_l2_bytes: u64,
    pub resp_l2_bytes: u64,
    pub msg_type: u8,
    pub ciaddr: IpAddr,
    pub yiaddr: IpAddr,
    pub siaddr: IpAddr,
    pub giaddr: IpAddr,
    pub subnet_mask: IpAddr,
    pub router: Vec<IpAddr>,
    pub domain_name_server: Vec<IpAddr>,
    pub req_ip_addr: IpAddr,
    pub lease_time: u32,
    pub server_id: IpAddr,
    pub param_req_list: Vec<u8>,
    pub message: String,
    pub renewal_time: u32,
    pub rebinding_time: u32,
    pub class_id: Vec<u8>,
    pub client_id_type: u8,
    pub client_id: Vec<u8>,
    pub options: Vec<(u8, Vec<u8>)>,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

/// `options` keeps the raw payload of every option the sensor did not
/// decode, including the authentication option (90), whose payload can be
/// a plaintext shared token, so it is redacted rather than derived; every
/// other field is printed as a derived `Debug` would print it.
impl fmt::Debug for Dhcp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Destructured so that a field added to the struct fails to
        // compile here until it is printed or redacted.
        let Self {
            orig_addr,
            orig_port,
            resp_addr,
            resp_port,
            proto,
            start_time,
            duration,
            orig_pkts,
            resp_pkts,
            orig_l2_bytes,
            resp_l2_bytes,
            msg_type,
            ciaddr,
            yiaddr,
            siaddr,
            giaddr,
            subnet_mask,
            router,
            domain_name_server,
            req_ip_addr,
            lease_time,
            server_id,
            param_req_list,
            message,
            renewal_time,
            rebinding_time,
            class_id,
            client_id_type,
            client_id,
            options: _,
            origin,
        } = self;
        f.debug_struct("Dhcp")
            .field("orig_addr", orig_addr)
            .field("orig_port", orig_port)
            .field("resp_addr", resp_addr)
            .field("resp_port", resp_port)
            .field("proto", proto)
            .field("start_time", start_time)
            .field("duration", duration)
            .field("orig_pkts", orig_pkts)
            .field("resp_pkts", resp_pkts)
            .field("orig_l2_bytes", orig_l2_bytes)
            .field("resp_l2_bytes", resp_l2_bytes)
            .field("msg_type", msg_type)
            .field("ciaddr", ciaddr)
            .field("yiaddr", yiaddr)
            .field("siaddr", siaddr)
            .field("giaddr", giaddr)
            .field("subnet_mask", subnet_mask)
            .field("router", router)
            .field("domain_name_server", domain_name_server)
            .field("req_ip_addr", req_ip_addr)
            .field("lease_time", lease_time)
            .field("server_id", server_id)
            .field("param_req_list", param_req_list)
            .field("message", message)
            .field("renewal_time", renewal_time)
            .field("rebinding_time", rebinding_time)
            .field("class_id", class_id)
            .field("client_id_type", client_id_type)
            .field("client_id", client_id)
            .field("options", &REDACTED)
            .field("origin", origin)
            .finish()
    }
}

/// The `Radius` raw event body, copying giganto-client's `ingest::network::Radius`.
///
/// It leaves out these giganto-client fields: `acct_status_type`,
/// `framed_ip`, `calling_station_id`, `called_station_id`, `nas_port_id`,
/// `acct_session_id`, `acct_session_time`, `acct_terminate_cause`,
/// `framed_ipv6_addrs`, `framed_ipv6_prefixes` and `framed_interface_id`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Radius {
    pub orig_addr: IpAddr,
    pub orig_port: u16,
    pub resp_addr: IpAddr,
    pub resp_port: u16,
    pub proto: u8,
    pub start_time: i64,
    pub duration: i64,
    pub orig_pkts: u64,
    pub resp_pkts: u64,
    pub orig_l2_bytes: u64,
    pub resp_l2_bytes: u64,
    pub id: u8,
    pub code: u8,
    pub resp_code: u8,
    pub auth: String,
    pub resp_auth: String,
    pub user_name: Vec<u8>,
    pub user_passwd: Vec<u8>,
    pub chap_passwd: Vec<u8>,
    pub nas_ip: IpAddr,
    pub nas_port: u32,
    pub state: Vec<u8>,
    pub nas_id: Vec<u8>,
    pub nas_port_type: u32,
    pub message: String,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

/// `user_passwd` and `chap_passwd` carry credentials captured
/// from the session, so they are redacted rather than derived; every other
/// field is printed as a derived `Debug` would print it.
impl fmt::Debug for Radius {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Destructured so that a field added to the struct fails to
        // compile here until it is printed or redacted.
        let Self {
            orig_addr,
            orig_port,
            resp_addr,
            resp_port,
            proto,
            start_time,
            duration,
            orig_pkts,
            resp_pkts,
            orig_l2_bytes,
            resp_l2_bytes,
            id,
            code,
            resp_code,
            auth,
            resp_auth,
            user_name,
            user_passwd: _,
            chap_passwd: _,
            nas_ip,
            nas_port,
            state,
            nas_id,
            nas_port_type,
            message,
            origin,
        } = self;
        f.debug_struct("Radius")
            .field("orig_addr", orig_addr)
            .field("orig_port", orig_port)
            .field("resp_addr", resp_addr)
            .field("resp_port", resp_port)
            .field("proto", proto)
            .field("start_time", start_time)
            .field("duration", duration)
            .field("orig_pkts", orig_pkts)
            .field("resp_pkts", resp_pkts)
            .field("orig_l2_bytes", orig_l2_bytes)
            .field("resp_l2_bytes", resp_l2_bytes)
            .field("id", id)
            .field("code", code)
            .field("resp_code", resp_code)
            .field("auth", auth)
            .field("resp_auth", resp_auth)
            .field("user_name", user_name)
            .field("user_passwd", &REDACTED)
            .field("chap_passwd", &REDACTED)
            .field("nas_ip", nas_ip)
            .field("nas_port", nas_port)
            .field("state", state)
            .field("nas_id", nas_id)
            .field("nas_port_type", nas_port_type)
            .field("message", message)
            .field("origin", origin)
            .finish()
    }
}

/// The `Icmp` raw event body, copying giganto-client's `ingest::network::Icmp`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Icmp {
    pub orig_addr: IpAddr,
    pub resp_addr: IpAddr,
    pub proto: u8,
    pub start_time: i64,
    pub duration: i64,
    pub orig_pkts: u64,
    pub resp_pkts: u64,
    pub orig_l2_bytes: u64,
    pub resp_l2_bytes: u64,
    pub icmp_type: u8,
    pub icmp_code: u8,
    pub id: u16,
    pub seq_num: u16,
    pub data_len: u16,
    pub payload: Vec<u8>,
    /// Where the traffic was captured.
    pub origin: CaptureOrigin,
}

/// The host header of an endpoint record, copying giganto-client's
/// `ingest::endpoint::EndpointHeader`.
///
/// It identifies the host (a host running Clumit Endpoint) a record was
/// collected from and the host's network state at the time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointHeader {
    pub endpoint_id: Uuid,
    pub stream: Uuid,
    pub seq: u64,
    /// Nanoseconds since the Unix epoch.
    pub event_time: i64,
    /// Nanoseconds since the Unix epoch.
    pub collected_at: i64,
    pub clock_offset: Option<ClockOffset>,
    pub hostname: String,
    pub ips: Vec<IpAddr>,
    pub default_route_ip: Option<IpAddr>,
    pub net_state_source: NetStateSource,
    pub os_family: OsFamily,
    pub os_version: String,
    pub collection_mode: CollectionMode,
    pub process_key: Option<Vec<u8>>,
    pub schema: u16,
}

/// The measured offset of an endpoint's clock, copying giganto-client's
/// `ingest::endpoint::ClockOffset`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClockOffset {
    pub offset_ms: i64,
    pub uncertainty_ms: u32,
    /// Nanoseconds since the Unix epoch.
    pub measured_at: i64,
}

/// How an endpoint's network state was obtained, copying giganto-client's
/// `ingest::endpoint::NetStateSource`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetStateSource {
    Observed,
    Inferred,
    Unknown,
    Other(String),
}

/// An endpoint's operating system family, copying giganto-client's
/// `ingest::endpoint::OsFamily`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OsFamily {
    Windows,
    Linux,
    Macos,
    Other(String),
}

/// A host state field value, copying giganto-client's
/// `ingest::host_state::HostStateValue`.
///
/// A variant is serialized as its declaration index, in giganto-client's
/// stored bincode variant order. Nesting depth is not limited.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum HostStateValue {
    Text(String),
    Int(i64),
    Bool(bool),
    List(Vec<HostStateValue>),
    Fields(Vec<(String, HostStateValue)>),
}

/// The collection mode an endpoint ran in, copying giganto-client's
/// `ingest::endpoint::CollectionMode`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CollectionMode {
    Extended,
    Essential,
    Other(String),
}

/// The `ProcessCreate` raw event body, copying giganto-client's `ingest::sysmon::ProcessCreate`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessCreate {
    pub agent_name: String,
    pub agent_id: String,
    pub process_guid: String,
    pub process_id: u32,
    pub image: String,
    pub file_version: String,
    pub description: String,
    pub product: String,
    pub company: String,
    pub original_file_name: String,
    pub command_line: String,
    pub current_directory: String,
    pub user: String,
    pub logon_guid: String,
    pub logon_id: u32,
    pub terminal_session_id: u32,
    pub integrity_level: String,
    pub hashes: Vec<String>,
    pub parent_process_guid: String,
    pub parent_process_id: u32,
    pub parent_image: String,
    pub parent_command_line: String,
    pub parent_user: String,
    /// The host header of an endpoint record; `None` for records from any
    /// other producer.
    pub endpoint: Option<EndpointHeader>,
    /// The full 64-bit logon ID of an endpoint record.
    ///
    /// An endpoint record carries the full 64-bit `LogonId` here and puts in
    /// `logon_id` that value if it fits in `u32`, else `u32::MAX`. A record
    /// with no header (`REproduce` local mode) has both `endpoint` and
    /// `logon_id_full` as `None`.
    pub logon_id_full: Option<u64>,
}

/// `command_line` and `parent_command_line` hold every argument the
/// process was started with, which can include a password or a client
/// secret passed on the command line, so both are redacted rather than
/// derived; every other field is printed as a derived `Debug` would
/// print it.
impl fmt::Debug for ProcessCreate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Destructured so that a field added to the struct fails to
        // compile here until it is printed or redacted.
        let Self {
            agent_name,
            agent_id,
            process_guid,
            process_id,
            image,
            file_version,
            description,
            product,
            company,
            original_file_name,
            command_line: _,
            current_directory,
            user,
            logon_guid,
            logon_id,
            terminal_session_id,
            integrity_level,
            hashes,
            parent_process_guid,
            parent_process_id,
            parent_image,
            parent_command_line: _,
            parent_user,
            endpoint,
            logon_id_full,
        } = self;
        f.debug_struct("ProcessCreate")
            .field("agent_name", agent_name)
            .field("agent_id", agent_id)
            .field("process_guid", process_guid)
            .field("process_id", process_id)
            .field("image", image)
            .field("file_version", file_version)
            .field("description", description)
            .field("product", product)
            .field("company", company)
            .field("original_file_name", original_file_name)
            .field("command_line", &REDACTED)
            .field("current_directory", current_directory)
            .field("user", user)
            .field("logon_guid", logon_guid)
            .field("logon_id", logon_id)
            .field("terminal_session_id", terminal_session_id)
            .field("integrity_level", integrity_level)
            .field("hashes", hashes)
            .field("parent_process_guid", parent_process_guid)
            .field("parent_process_id", parent_process_id)
            .field("parent_image", parent_image)
            .field("parent_command_line", &REDACTED)
            .field("parent_user", parent_user)
            .field("endpoint", endpoint)
            .field("logon_id_full", logon_id_full)
            .finish()
    }
}

/// The `FileCreateTime` raw event body, copying giganto-client's `ingest::sysmon::FileCreationTimeChanged`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileCreateTime {
    pub agent_name: String,
    pub agent_id: String,
    pub process_guid: String,
    pub process_id: u32,
    pub image: String,
    pub target_filename: String,
    pub creation_utc_time: i64,
    pub previous_creation_utc_time: i64,
    pub user: String,
    /// The host header of an endpoint record; `None` for records from any
    /// other producer.
    pub endpoint: Option<EndpointHeader>,
}

/// The `NetworkConnect` raw event body, copying giganto-client's `ingest::sysmon::NetworkConnection`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkConnect {
    pub agent_name: String,
    pub agent_id: String,
    pub process_guid: String,
    pub process_id: u32,
    pub image: String,
    pub user: String,
    pub protocol: String,
    pub initiated: bool,
    pub source_is_ipv6: bool,
    pub source_ip: IpAddr,
    pub source_hostname: String,
    pub source_port: u16,
    pub source_port_name: String,
    pub destination_is_ipv6: bool,
    pub destination_ip: IpAddr,
    pub destination_hostname: String,
    pub destination_port: u16,
    pub destination_port_name: String,
    /// The host header of an endpoint record; `None` for records from any
    /// other producer.
    pub endpoint: Option<EndpointHeader>,
}

/// The `ProcessTerminate` raw event body, copying giganto-client's `ingest::sysmon::ProcessTerminated`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessTerminate {
    pub agent_name: String,
    pub agent_id: String,
    pub process_guid: String,
    pub process_id: u32,
    pub image: String,
    pub user: String,
    /// The host header of an endpoint record; `None` for records from any
    /// other producer.
    pub endpoint: Option<EndpointHeader>,
}

/// The `ImageLoad` raw event body, copying giganto-client's `ingest::sysmon::ImageLoaded`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageLoad {
    pub agent_name: String,
    pub agent_id: String,
    pub process_guid: String,
    pub process_id: u32,
    pub image: String,
    pub image_loaded: String,
    pub file_version: String,
    pub description: String,
    pub product: String,
    pub company: String,
    pub original_file_name: String,
    pub hashes: Vec<String>,
    pub signed: bool,
    pub signature: String,
    pub signature_status: String,
    pub user: String,
    /// The host header of an endpoint record; `None` for records from any
    /// other producer.
    pub endpoint: Option<EndpointHeader>,
}

/// The `FileCreate` raw event body, copying giganto-client's `ingest::sysmon::FileCreate`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileCreate {
    pub agent_name: String,
    pub agent_id: String,
    pub process_guid: String,
    pub process_id: u32,
    pub image: String,
    pub target_filename: String,
    pub creation_utc_time: i64,
    pub user: String,
    /// The host header of an endpoint record; `None` for records from any
    /// other producer.
    pub endpoint: Option<EndpointHeader>,
}

/// The `RegistryValueSet` raw event body, copying giganto-client's `ingest::sysmon::RegistryValueSet`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryValueSet {
    pub agent_name: String,
    pub agent_id: String,
    pub event_type: String,
    pub process_guid: String,
    pub process_id: u32,
    pub image: String,
    pub target_object: String,
    pub details: String,
    pub user: String,
    /// The host header of an endpoint record; `None` for records from any
    /// other producer.
    pub endpoint: Option<EndpointHeader>,
}

/// `details` holds the data written to the registry value, such as the
/// plaintext `DefaultPassword` used for automatic logon, so it is redacted
/// rather than derived; every other field is printed as a derived `Debug`
/// would print it.
impl fmt::Debug for RegistryValueSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Destructured so that a field added to the struct fails to
        // compile here until it is printed or redacted.
        let Self {
            agent_name,
            agent_id,
            event_type,
            process_guid,
            process_id,
            image,
            target_object,
            details: _,
            user,
            endpoint,
        } = self;
        f.debug_struct("RegistryValueSet")
            .field("agent_name", agent_name)
            .field("agent_id", agent_id)
            .field("event_type", event_type)
            .field("process_guid", process_guid)
            .field("process_id", process_id)
            .field("image", image)
            .field("target_object", target_object)
            .field("details", &REDACTED)
            .field("user", user)
            .field("endpoint", endpoint)
            .finish()
    }
}

/// The `RegistryKeyRename` raw event body, copying giganto-client's `ingest::sysmon::RegistryKeyValueRename`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryKeyRename {
    pub agent_name: String,
    pub agent_id: String,
    pub event_type: String,
    pub process_guid: String,
    pub process_id: u32,
    pub image: String,
    pub target_object: String,
    pub new_name: String,
    pub user: String,
    /// The host header of an endpoint record; `None` for records from any
    /// other producer.
    pub endpoint: Option<EndpointHeader>,
}

/// The `FileCreateStreamHash` raw event body, copying giganto-client's `ingest::sysmon::FileCreateStreamHash`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileCreateStreamHash {
    pub agent_name: String,
    pub agent_id: String,
    pub process_guid: String,
    pub process_id: u32,
    pub image: String,
    pub target_filename: String,
    pub creation_utc_time: i64,
    pub hash: Vec<String>,
    pub contents: String,
    pub user: String,
    /// The host header of an endpoint record; `None` for records from any
    /// other producer.
    pub endpoint: Option<EndpointHeader>,
}

/// `contents` holds the captured contents of the named stream, such as a
/// `Zone.Identifier` whose download URL can carry a signed access token,
/// so it is redacted rather than derived; every other field is printed as
/// a derived `Debug` would print it.
impl fmt::Debug for FileCreateStreamHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Destructured so that a field added to the struct fails to
        // compile here until it is printed or redacted.
        let Self {
            agent_name,
            agent_id,
            process_guid,
            process_id,
            image,
            target_filename,
            creation_utc_time,
            hash,
            contents: _,
            user,
            endpoint,
        } = self;
        f.debug_struct("FileCreateStreamHash")
            .field("agent_name", agent_name)
            .field("agent_id", agent_id)
            .field("process_guid", process_guid)
            .field("process_id", process_id)
            .field("image", image)
            .field("target_filename", target_filename)
            .field("creation_utc_time", creation_utc_time)
            .field("hash", hash)
            .field("contents", &REDACTED)
            .field("user", user)
            .field("endpoint", endpoint)
            .finish()
    }
}

/// The `PipeEvent` raw event body, copying giganto-client's `ingest::sysmon::PipeEvent`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PipeEvent {
    pub agent_name: String,
    pub agent_id: String,
    pub event_type: String,
    pub process_guid: String,
    pub process_id: u32,
    pub pipe_name: String,
    pub image: String,
    pub user: String,
    /// The host header of an endpoint record; `None` for records from any
    /// other producer.
    pub endpoint: Option<EndpointHeader>,
}

/// The `DnsQuery` raw event body, copying giganto-client's `ingest::sysmon::DnsEvent`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsQuery {
    pub agent_name: String,
    pub agent_id: String,
    pub process_guid: String,
    pub process_id: u32,
    pub query_name: String,
    pub query_status: u32,
    pub query_results: Vec<String>, // divided by ';'
    pub image: String,
    pub user: String,
    /// The host header of an endpoint record; `None` for records from any
    /// other producer.
    pub endpoint: Option<EndpointHeader>,
}

/// The `FileDelete` raw event body, copying giganto-client's `ingest::sysmon::FileDelete`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDelete {
    pub agent_name: String,
    pub agent_id: String,
    pub process_guid: String,
    pub process_id: u32,
    pub user: String,
    pub image: String,
    pub target_filename: String,
    pub hashes: Vec<String>,
    pub is_executable: bool,
    pub archived: bool,
    /// The host header of an endpoint record; `None` for records from any
    /// other producer.
    pub endpoint: Option<EndpointHeader>,
}

/// The `ProcessTamper` raw event body, copying giganto-client's `ingest::sysmon::ProcessTampering`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessTamper {
    pub agent_name: String,
    pub agent_id: String,
    pub process_guid: String,
    pub process_id: u32,
    pub image: String,
    pub tamper_type: String, // type
    pub user: String,
    /// The host header of an endpoint record; `None` for records from any
    /// other producer.
    pub endpoint: Option<EndpointHeader>,
}

/// The `FileDeleteDetected` raw event body, copying giganto-client's `ingest::sysmon::FileDeleteDetected`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDeleteDetected {
    pub agent_name: String,
    pub agent_id: String,
    pub process_guid: String,
    pub process_id: u32,
    pub user: String,
    pub image: String,
    pub target_filename: String,
    pub hashes: Vec<String>,
    pub is_executable: bool,
    /// The host header of an endpoint record; `None` for records from any
    /// other producer.
    pub endpoint: Option<EndpointHeader>,
}

/// The `DriverLoad` raw event body, copying giganto-client's `ingest::sysmon::DriverLoad`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriverLoad {
    pub agent_name: String,
    pub agent_id: String,
    pub image_loaded: String,
    pub hashes: Vec<String>,
    pub signed: bool,
    pub signature: String,
    pub signature_status: String,
    /// The host header of an endpoint record; `None` for records from any
    /// other producer.
    pub endpoint: Option<EndpointHeader>,
}

/// The `CreateRemoteThread` raw event body, copying giganto-client's `ingest::sysmon::CreateRemoteThread`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateRemoteThread {
    pub agent_name: String,
    pub agent_id: String,
    pub source_process_guid: String,
    pub source_process_id: u32,
    pub source_image: String,
    pub target_process_guid: String,
    pub target_process_id: u32,
    pub target_image: String,
    pub new_thread_id: u32,
    pub start_address: String,
    pub start_module: String,
    pub start_function: String,
    pub source_user: String,
    pub target_user: String,
    /// The host header of an endpoint record; `None` for records from any
    /// other producer.
    pub endpoint: Option<EndpointHeader>,
}

/// The `RawAccessRead` raw event body, copying giganto-client's `ingest::sysmon::RawAccessRead`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawAccessRead {
    pub agent_name: String,
    pub agent_id: String,
    pub process_guid: String,
    pub process_id: u32,
    pub image: String,
    pub device: String,
    pub user: String,
    /// The host header of an endpoint record; `None` for records from any
    /// other producer.
    pub endpoint: Option<EndpointHeader>,
}

/// The `ProcessAccess` raw event body, copying giganto-client's `ingest::sysmon::ProcessAccess`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessAccess {
    pub agent_name: String,
    pub agent_id: String,
    pub source_process_guid: String,
    pub source_process_id: u32,
    pub source_thread_id: u32,
    pub source_image: String,
    pub target_process_guid: String,
    pub target_process_id: u32,
    pub target_image: String,
    pub granted_access: u64,
    pub call_trace: String,
    pub source_user: String,
    pub target_user: String,
    /// The host header of an endpoint record; `None` for records from any
    /// other producer.
    pub endpoint: Option<EndpointHeader>,
}

/// The `RegistryObjectAddDel` raw event body, copying giganto-client's `ingest::sysmon::RegistryObjectAddDel`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryObjectAddDel {
    pub agent_name: String,
    pub agent_id: String,
    pub event_type: String,
    pub process_guid: String,
    pub process_id: u32,
    pub image: String,
    pub target_object: String,
    pub user: String,
    /// The host header of an endpoint record; `None` for records from any
    /// other producer.
    pub endpoint: Option<EndpointHeader>,
}

/// The `Netflow5` raw event body, copying giganto-client's `ingest::netflow::Netflow5`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Netflow5 {
    pub src_addr: IpAddr,
    pub dst_addr: IpAddr,
    pub next_hop: IpAddr,
    pub input: u16,
    pub output: u16,
    pub d_pkts: u32,
    pub d_octets: u32,
    pub first: u32, // milliseconds
    pub last: u32,  // milliseconds
    pub src_port: u16,
    pub dst_port: u16,
    pub tcp_flags: u8,
    pub prot: u8,
    pub tos: u8, // Hex
    pub src_as: u16,
    pub dst_as: u16,
    pub src_mask: u8,
    pub dst_mask: u8,
    pub sequence: u32,
    pub engine_type: u8,
    pub engine_id: u8,
    pub sampling_mode: u8,
    pub sampling_rate: u16,
}

/// The `Netflow9` raw event body, copying giganto-client's `ingest::netflow::Netflow9`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Netflow9 {
    pub sequence: u32,
    pub source_id: u32,
    pub template_id: u16,
    pub orig_addr: IpAddr,
    pub orig_port: u16,
    pub resp_addr: IpAddr,
    pub resp_port: u16,
    pub proto: u8,
    pub contents: String,
}

/// The `WindowsEventLog` raw event body, copying giganto-client's `ingest::log::WindowsEventLog`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsEventLog {
    pub channel: Option<String>,
    pub provider: Option<String>,
    pub event_id: Option<u16>,
    pub version: Option<u8>,
    pub level: Option<u8>,
    pub task: Option<u16>,
    pub opcode: Option<u8>,
    pub keywords: Option<u64>,
    pub record_id: Option<u64>,
    pub computer: Option<String>,
    pub user_sid: Option<String>,
    pub event_data: Option<Vec<EventData>>,
    pub user_data_xml: Option<String>,
    /// The host header of the endpoint the record was collected from.
    pub endpoint: EndpointHeader,
}

/// `user_data_xml` holds the event's provider-defined user data, which can
/// carry a command line or a credential, so it is redacted rather than
/// derived; `event_data` is printed through [`EventData`]'s `Debug`, which
/// redacts every value, and every other field is printed as a derived
/// `Debug` would print it.
impl fmt::Debug for WindowsEventLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Destructured so that a field added to the struct fails to
        // compile here until it is printed or redacted.
        let Self {
            channel,
            provider,
            event_id,
            version,
            level,
            task,
            opcode,
            keywords,
            record_id,
            computer,
            user_sid,
            event_data,
            user_data_xml: _,
            endpoint,
        } = self;
        f.debug_struct("WindowsEventLog")
            .field("channel", channel)
            .field("provider", provider)
            .field("event_id", event_id)
            .field("version", version)
            .field("level", level)
            .field("task", task)
            .field("opcode", opcode)
            .field("keywords", keywords)
            .field("record_id", record_id)
            .field("computer", computer)
            .field("user_sid", user_sid)
            .field("event_data", event_data)
            .field("user_data_xml", &REDACTED)
            .field("endpoint", endpoint)
            .finish()
    }
}

/// One `EventData` item of a [`WindowsEventLog`], copying giganto-client's
/// `ingest::log::EventData`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventData {
    pub name: Option<String>,
    pub value: String,
}

/// `value` can hold anything the event's provider records, such as a command
/// line or a password, so it is redacted rather than derived; `name` is
/// printed as a derived `Debug` would print it.
impl fmt::Debug for EventData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Destructured so that a field added to the struct fails to
        // compile here until it is printed or redacted.
        let Self { name, value: _ } = self;
        f.debug_struct("EventData")
            .field("name", name)
            .field("value", &REDACTED)
            .finish()
    }
}

/// The `Journald` raw event body, copying giganto-client's `ingest::log::Journald`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Journald {
    pub fields: Option<Vec<LogField>>,
    /// The host header of the endpoint the record was collected from.
    pub endpoint: EndpointHeader,
}

/// The `Auditd` raw event body, copying giganto-client's `ingest::log::Auditd`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Auditd {
    pub serial: Option<u64>,
    pub records: Option<Vec<AuditRecord>>,
    /// The host header of the endpoint the record was collected from.
    pub endpoint: EndpointHeader,
}

/// One record of an [`Auditd`] event, copying giganto-client's
/// `ingest::log::AuditRecord`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub record_type: String,
    pub fields: Vec<LogField>,
}

/// One named field of a [`Journald`] entry, an [`AuditRecord`], an [`Etw`]
/// event or a [`MacosEvent`], copying giganto-client's
/// `ingest::log::LogField`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogField {
    pub name: String,
    pub value: LogValue,
}

/// `value` can hold anything the logging process recorded, such as a command
/// line or a password, so it is redacted rather than derived; `name` is
/// printed as a derived `Debug` would print it.
impl fmt::Debug for LogField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Destructured so that a field added to the struct fails to
        // compile here until it is printed or redacted.
        let Self { name, value: _ } = self;
        f.debug_struct("LogField")
            .field("name", name)
            .field("value", &REDACTED)
            .finish()
    }
}

/// The value of a [`LogField`], copying giganto-client's
/// `ingest::log::LogValue`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LogValue {
    Text(String),
    Bytes(Vec<u8>),
}

#[cfg(test)]
pub(super) mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::super::{RawEventBody, RawEventKind};
    use super::*;

    const HTTP_PASSWORD: &str = "http-password-secret";
    const HTTP_COOKIE: &str = "session=http-cookie-secret";
    const HTTP_URI: &str = "/login?access_token=http-uri-secret";
    const HTTP_REFERER: &str = "https://example.net/?access_token=http-referer-secret";
    const HTTP_BODY: &[u8] = b"user=user&password=http-body-secret";
    const FTP_PASSWORD: &str = "ftp-password-secret";
    const LDAP_ARGUMENT: &str = "ldap-bind-password-secret";
    const RADIUS_USER_PASSWD: &[u8] = b"radius-user-passwd-secret";
    const RADIUS_CHAP_PASSWD: &[u8] = b"radius-chap-passwd-secret";
    const PROCESS_COMMAND_LINE: &str = "az login --password process-command-line-secret";
    const PARENT_COMMAND_LINE: &str = "cmd.exe /c login --token parent-command-line-secret";
    const DHCP_AUTH_TOKEN: &[u8] = b"dhcp-auth-token-secret";
    const REGISTRY_DETAILS: &str = "registry-default-password-secret";
    const STREAM_CONTENTS: &str =
        "[ZoneTransfer]\r\nHostUrl=https://example.net/a.zip?sig=stream-contents-secret";
    const EVENT_DATA_VALUE: &str = "event-data-value-secret";
    const UNNAMED_EVENT_DATA_VALUE: &str = "unnamed-event-data-value-secret";
    const USER_DATA_XML: &str = "<UserData><Password>user-data-xml-secret</Password></UserData>";
    const JOURNALD_TEXT: &str = "sudo -S --password journald-text-secret";
    const JOURNALD_BYTES: &[u8] = b"mysql\0--password=journald-bytes-secret";
    const AUDITD_TEXT: &str = "auditd-text-secret";
    const AUDITD_BYTES: &[u8] = b"curl\0-u\0user:auditd-bytes-secret";
    const MACOS_COMMAND_LINE: &str = "curl -u user:macos-command-line-secret";
    const MACOS_ARGUMENT: &str = "user:macos-argument-secret";
    const MACOS_PARENT_COMMAND_LINE: &str = "zsh -c 'login --token macos-parent-secret'";

    /// The kinds and numbers the schema commits to.
    const TABLE: [(RawEventKind, u32); 59] = [
        (RawEventKind::Conn, 0),
        (RawEventKind::Dns, 1),
        (RawEventKind::Http, 3),
        (RawEventKind::Rdp, 4),
        (RawEventKind::Smtp, 6),
        (RawEventKind::Ntlm, 7),
        (RawEventKind::Kerberos, 8),
        (RawEventKind::Ssh, 9),
        (RawEventKind::DceRpc, 10),
        (RawEventKind::Ftp, 14),
        (RawEventKind::Mqtt, 15),
        (RawEventKind::Ldap, 16),
        (RawEventKind::Tls, 17),
        (RawEventKind::Smb, 18),
        (RawEventKind::Nfs, 19),
        (RawEventKind::Bootp, 21),
        (RawEventKind::Dhcp, 22),
        (RawEventKind::Radius, 23),
        (RawEventKind::MalformedDns, 24),
        (RawEventKind::Icmp, 25),
        (RawEventKind::ProcessCreate, 31),
        (RawEventKind::FileCreateTime, 32),
        (RawEventKind::NetworkConnect, 33),
        (RawEventKind::SysmonServiceStateChange, 34),
        (RawEventKind::ProcessTerminate, 35),
        (RawEventKind::DriverLoad, 36),
        (RawEventKind::ImageLoad, 37),
        (RawEventKind::CreateRemoteThread, 38),
        (RawEventKind::RawAccessRead, 39),
        (RawEventKind::ProcessAccess, 40),
        (RawEventKind::FileCreate, 41),
        (RawEventKind::RegistryObjectAddDel, 42),
        (RawEventKind::RegistryValueSet, 43),
        (RawEventKind::RegistryKeyRename, 44),
        (RawEventKind::FileCreateStreamHash, 45),
        (RawEventKind::SysmonConfigChange, 46),
        (RawEventKind::PipeEvent, 47),
        (RawEventKind::DnsQuery, 52),
        (RawEventKind::FileDelete, 53),
        (RawEventKind::ProcessTamper, 55),
        (RawEventKind::FileDeleteDetected, 56),
        (RawEventKind::Netflow5, 60),
        (RawEventKind::Netflow9, 61),
        (RawEventKind::Arp, 70),
        (RawEventKind::Dhcpv6, 75),
        (RawEventKind::Ndp, 77),
        (RawEventKind::WindowsEventLog, 80),
        (RawEventKind::Journald, 81),
        (RawEventKind::Auditd, 82),
        (RawEventKind::HostState, 83),
        (RawEventKind::Amsi, 84),
        (RawEventKind::Etw, 85),
        (RawEventKind::EndpointVerdict, 86),
        (RawEventKind::MacosProcessExec, 87),
        (RawEventKind::MacosProcessExit, 88),
        (RawEventKind::MacosFile, 89),
        (RawEventKind::MacosNetwork, 90),
        (RawEventKind::MacosEvent, 91),
        (RawEventKind::SysmonError, 285),
    ];

    /// The kinds appended since the original body enum, in
    /// `RawEventBody` declaration order, with their numbers.
    pub(super) const NEW_KINDS: [(RawEventKind, u32); 20] = [
        (RawEventKind::DriverLoad, 36),
        (RawEventKind::CreateRemoteThread, 38),
        (RawEventKind::RawAccessRead, 39),
        (RawEventKind::ProcessAccess, 40),
        (RawEventKind::RegistryObjectAddDel, 42),
        (RawEventKind::WindowsEventLog, 80),
        (RawEventKind::Journald, 81),
        (RawEventKind::Auditd, 82),
        (RawEventKind::Arp, 70),
        (RawEventKind::SysmonServiceStateChange, 34),
        (RawEventKind::SysmonConfigChange, 46),
        (RawEventKind::SysmonError, 285),
        (RawEventKind::Amsi, 84),
        (RawEventKind::Etw, 85),
        (RawEventKind::EndpointVerdict, 86),
        (RawEventKind::MacosProcessExec, 87),
        (RawEventKind::MacosProcessExit, 88),
        (RawEventKind::MacosFile, 89),
        (RawEventKind::MacosNetwork, 90),
        (RawEventKind::MacosEvent, 91),
    ];

    /// Returns every `RawEventKind`, found by scanning the numbers the enum
    /// accepts rather than from a hand-kept list.
    fn scanned_kinds() -> Vec<RawEventKind> {
        (0..=u32::from(u16::MAX))
            .filter_map(|n| RawEventKind::try_from(n).ok())
            .collect()
    }

    #[test]
    fn kind_numbers_match_table() {
        for (kind, number) in TABLE {
            assert_eq!(u32::from(kind), number, "{kind:?}");
            assert_eq!(RawEventKind::try_from(number).ok(), Some(kind));
        }
        assert_eq!(
            scanned_kinds(),
            TABLE.iter().map(|(kind, _)| *kind).collect::<Vec<_>>()
        );
    }

    #[test]
    fn try_from_rejects_numbers_outside_the_subset() {
        for n in [2, 5, 11, 12, 13, 20, 26, 30, 57, 62, 79, 92, 1000, u32::MAX] {
            assert!(RawEventKind::try_from(n).is_err(), "{n} was accepted");
        }
        let accepted = (0..=u32::from(u16::MAX))
            .filter(|n| RawEventKind::try_from(*n).is_ok())
            .count();
        assert_eq!(accepted, TABLE.len());
    }

    #[test]
    fn kind_serializes_as_number_in_json() {
        assert_eq!(
            serde_json::to_string(&RawEventKind::ProcessCreate).expect("serializes"),
            "31"
        );
        for (kind, number) in TABLE {
            let json = serde_json::to_string(&kind).expect("serializes");
            assert_eq!(json, number.to_string());
            let decoded: RawEventKind = serde_json::from_str(&json).expect("deserializes");
            assert_eq!(decoded, kind);
        }
        for (kind, number) in NEW_KINDS {
            assert_eq!(
                serde_json::to_string(&kind).expect("serializes"),
                number.to_string()
            );
        }
        assert!(serde_json::from_str::<RawEventKind>("2").is_err());
        assert!(serde_json::from_str::<RawEventKind>("\"ProcessCreate\"").is_err());
    }

    #[test]
    fn every_body_round_trips_through_json() {
        for body in bodies_with_and_without_endpoint()
            .into_iter()
            .chain(network_bodies_with_unknown_values())
        {
            let json = serde_json::to_string(&body).expect("serializes");
            let decoded: RawEventBody = serde_json::from_str(&json).expect("deserializes");
            assert_eq!(decoded, body);
        }
    }

    #[test]
    fn existing_bodies_keep_their_json_bytes() {
        // Captured from bf475939, before appending E1d bodies. Protocol 0.67.0
        // cut the network bodies out, since it changes all of them.
        let fixture =
            include_bytes!("../../tests/fixtures/current/raw-event-bodies-before-e1d.json");
        let existing: Vec<_> = bodies()
            .into_iter()
            .take(45)
            .filter(|body| !is_network(body))
            .collect();
        assert_eq!(existing.len(), 24);
        assert_eq!(serde_json::to_vec(&existing).expect("serializes"), fixture);
        let decoded: Vec<RawEventBody> = serde_json::from_slice(fixture).expect("deserializes");
        assert_eq!(decoded, existing);
    }

    #[test]
    fn network_bodies_set_every_new_field() {
        let known = network_bodies();
        let unknown = network_bodies_with_unknown_values();
        assert_eq!(known.len(), 21);
        assert_eq!(unknown.len(), 21);
        let mut origins = Vec::new();
        for (mut known, mut unknown) in known.into_iter().zip(unknown) {
            // `serde_json::Value` cannot hold the `u128` syntaxes, which are
            // not new.
            for body in [&mut known, &mut unknown] {
                if let RawEventBody::DceRpc(body) = body {
                    body.context.clear();
                }
            }
            // Compares field by field, so that no new field of `bodies()` is
            // left at its unknown value.
            let known = serde_json::to_value(known).expect("serializes");
            let unknown = serde_json::to_value(unknown).expect("serializes");
            let (kind, known) = known
                .as_object()
                .and_then(|body| body.iter().next())
                .expect("a body is a map of its kind to its fields");
            let unknown = &unknown[kind];
            let new: &[&str] = match kind.as_str() {
                "Conn" => &["continued", "orig_missed_bytes", "resp_missed_bytes"],
                "Http" => &["file_sha256", "omitted_files"],
                "Smtp" => &["message_sha256"],
                "DceRpc" => &[
                    "omitted_contexts",
                    "omitted_requests",
                    "pipe",
                    "session_id",
                    "fid",
                    "server_guid",
                ],
                "Ftp" | "Nfs" => &["part"],
                "Mqtt" => &["omitted_subscriptions"],
                "Ldap" => &["times", "omitted_operations"],
                "Tls" => &["ja4"],
                "Smb" => &[
                    "command",
                    "fid",
                    "dialect",
                    "status",
                    "session_id",
                    "tree_id",
                    "user",
                    "domain",
                    "desired_access",
                    "create_disposition",
                    "create_action",
                    "read_bytes",
                    "write_bytes",
                    "new_file_name",
                    "deleted",
                    "encrypted",
                    "continued",
                    "previous_session_id",
                    "server_guid",
                    "min_write_offset",
                    "set_file_size",
                    "rename_replaces",
                    "create_options",
                    "file_attributes",
                    "server_flags",
                ],
                _ => &[],
            };
            for field in new {
                assert_ne!(known[*field], unknown[*field], "{kind}.{field}");
            }
            if kind == "Ftp" {
                for index in 0..2 {
                    for field in ["time", "file_sha256", "user"] {
                        assert_ne!(
                            known["commands"][index][field], unknown["commands"][index][field],
                            "{kind}.commands[{index}].{field}"
                        );
                    }
                }
            }
            for field in ["input_port", "channel_vlan", "vlan"] {
                assert_ne!(known["origin"][field], unknown["origin"][field], "{kind}");
            }
            assert!(!origins.contains(&known["origin"]), "{kind}");
            origins.push(known["origin"].clone());
        }
    }

    #[test]
    fn amsi_debug_redacts_content_and_keeps_every_other_field() {
        let mut checked = 0;
        for body in bodies_with_and_without_endpoint() {
            let RawEventBody::Amsi(copy) = body else {
                continue;
            };
            checked += 1;
            let upstream: giganto_client::ingest::log::Amsi =
                serde_json::from_str(&serde_json::to_string(&copy).expect("serializes"))
                    .expect("upstream reads AMSI");
            let mut expected = format!("{upstream:?}");
            for (name, value) in [
                ("content_name", format!("{:?}", copy.content_name)),
                ("content_text", format!("{:?}", copy.content_text)),
                ("content_bytes", format!("{:?}", copy.content_bytes)),
            ] {
                expected = expected.replace(
                    &format!("{name}: {value}"),
                    &format!("{name}: {REDACTED:?}"),
                );
            }
            assert_eq!(format!("{copy:?}"), expected);
            for rendered in [format!("{copy:?}"), format!("{copy:#?}")] {
                assert_eq!(rendered.matches(REDACTED).count(), 3, "{rendered}");
                for secret in ["amsi-content-name-secret", "amsi-content-text-secret"] {
                    assert!(!rendered.contains(secret), "{rendered}");
                }
                assert!(
                    !rendered.contains(&format!("{:?}", b"amsi-content-bytes-secret".to_vec()))
                );
            }
        }
        assert_eq!(checked, 2);
    }

    #[test]
    fn macos_process_exec_debug_redacts_arguments_and_keeps_every_other_field() {
        let mut checked = 0;
        for body in bodies_with_and_without_endpoint() {
            let RawEventBody::MacosProcessExec(copy) = body else {
                continue;
            };
            checked += 1;
            // giganto-client's `Debug` is derived, so it prints every field.
            let upstream: giganto_client::ingest::macos::MacosProcessExec =
                serde_json::from_str(&serde_json::to_string(&copy).expect("serializes"))
                    .expect("upstream reads the copy");
            let mut expected = format!("{upstream:?}");
            for (name, value) in [
                ("command_line", format!("{:?}", copy.command_line)),
                ("args", format!("{:?}", copy.args)),
                (
                    "parent_command_line",
                    format!("{:?}", copy.parent_command_line),
                ),
            ] {
                expected = expected.replace(
                    &format!(" {name}: {value},"),
                    &format!(" {name}: {REDACTED:?},"),
                );
            }
            assert_eq!(format!("{copy:?}"), expected);
            for rendered in [format!("{copy:?}"), format!("{copy:#?}")] {
                assert_eq!(rendered.matches(REDACTED).count(), 3, "{rendered}");
                assert!(!rendered.contains("secret"), "{rendered}");
            }
        }
        assert_eq!(checked, 3);
    }

    #[test]
    fn macos_event_keeps_field_order_and_debug_hides_only_the_values() {
        let Some(RawEventBody::MacosEvent(event)) = macos_bodies().pop() else {
            panic!("the last macOS body is MacosEvent");
        };
        let json = serde_json::to_string(&event).expect("serializes");
        let decoded: MacosEvent = serde_json::from_str(&json).expect("deserializes");
        // `message` appears twice, around `path`.
        let fields: Vec<_> = decoded
            .fields
            .iter()
            .map(|field| (field.name.as_str(), &field.value))
            .collect();
        assert_eq!(
            fields,
            [
                ("message", &LogValue::Text(s("macos-field-1-secret"))),
                ("path", &LogValue::Text(s("macos-field-2-secret"))),
                ("message", &LogValue::Text(s("macos-field-3-secret"))),
            ]
        );
        let rendered = format!("{event:?}");
        assert!(
            rendered.contains(
                r#"fields: [LogField { name: "message", value: "<redacted>" }, LogField { name: "path", value: "<redacted>" }, LogField { name: "message", value: "<redacted>" }]"#
            ),
            "{rendered}"
        );
        for rendered in [rendered, format!("{event:#?}")] {
            assert!(!rendered.contains("secret"), "{rendered}");
        }
    }

    #[test]
    fn etw_debug_redacts_property_values_and_keeps_names() {
        let mut checked = 0;
        for body in bodies() {
            let RawEventBody::Etw(copy) = body else {
                continue;
            };
            checked += 1;
            for rendered in [format!("{copy:?}"), format!("{copy:#?}")] {
                assert_eq!(rendered.matches(REDACTED).count(), 2, "{rendered}");
                assert!(rendered.contains("CommandLine"), "{rendered}");
                assert!(rendered.contains("Payload"), "{rendered}");
                assert!(!rendered.contains("etw-text-secret"), "{rendered}");
                assert!(!rendered.contains(&format!("{:?}", b"etw-bytes-secret".to_vec())));
            }
        }
        assert_eq!(checked, 1);
    }

    /// Checks one direction only: every kind here exists in giganto-client
    /// under the same number and name. Kinds only giganto-client has are not
    /// checked, so giganto-client adding a kind never breaks this crate.
    #[test]
    fn kinds_exist_in_giganto_client_with_same_number_and_name() {
        let kinds = scanned_kinds();
        assert_eq!(kinds.len(), 59);
        assert!(kinds.contains(&RawEventKind::HostState));
        for kind in kinds {
            let number = u32::from(kind);
            let giganto = giganto_client::RawEventKind::try_from(number)
                .unwrap_or_else(|_| panic!("giganto-client has no kind numbered {number}"));
            assert_eq!(
                format!("{giganto:?}"),
                format!("{kind:?}"),
                "kind {number} is named differently in giganto-client"
            );
        }
    }
    fn v4(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, last))
    }

    fn v6(last: u16) -> IpAddr {
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, last))
    }

    fn strings(prefix: &str) -> Vec<String> {
        vec![format!("{prefix}-1"), format!("{prefix}-2")]
    }

    fn s(value: &str) -> String {
        value.to_string()
    }

    pub(in crate::types) fn verdict() -> EndpointVerdict {
        EndpointVerdict {
            verdict_id: Uuid::from_u128(123),
            reason: EndpointVerdictReason::NotSent,
            pack_sha256: "a".repeat(64),
            pack_version: 42,
            hog_revision: 99,
            rule: Some(EndpointVerdictRule {
                source: s("sigma_hq"),
                source_rule_id: s("rule"),
                source_version: s("v1"),
                title: s("title"),
                severity: s("high"),
                author: Some(s("author")),
                license: Some(s("license")),
                techniques: strings("T"),
                tactics: strings("TA"),
            }),
            matched_kind: Some(1),
            matched_fields: strings("field"),
            value_truncated: Some(true),
            dedup_key: Some(vec![0, 255]),
            process_guid: Some(s("process")),
            parent_process_guid: Some(s("parent")),
            image: Some(s("image")),
            target_filename: Some(s("target")),
            sha256: Some("b".repeat(64)),
            event_record_id: Some(u64::MAX),
            record: None,
            record_truncated: None,
            action: Some(EndpointVerdictAction::None),
            minute: None,
            dropped: vec![],
            endpoint: endpoint_header(28),
        }
    }

    /// Returns every [`HostStateValue`] variant, the edge values of each
    /// scalar, and lists and fields nested in each other, empty and not.
    pub(in crate::types) fn host_state_values() -> Vec<HostStateValue> {
        let scalars = vec![
            HostStateValue::Text(s("C:\\Windows\\System32\\svc.exe -k \"net\"\t\n")),
            HostStateValue::Int(i64::MIN),
            HostStateValue::Int(i64::MAX),
            HostStateValue::Bool(true),
        ];
        let fields = HostStateValue::Fields(vec![
            (s("name"), HostStateValue::Text(s("sshd"))),
            (s("port"), HostStateValue::Int(22)),
            (s("enabled"), HostStateValue::Bool(false)),
            (s("members"), HostStateValue::List(scalars.clone())),
            (
                s("nested"),
                HostStateValue::Fields(vec![(s("empty"), HostStateValue::Fields(Vec::new()))]),
            ),
        ]);
        let mut values = scalars;
        values.extend([
            HostStateValue::List(Vec::new()),
            HostStateValue::Fields(Vec::new()),
            fields.clone(),
            HostStateValue::List(vec![fields, HostStateValue::List(Vec::new())]),
        ]);
        values
    }

    /// Returns a fully populated host header, every `Option` `Some`, told
    /// apart from the others by `seed`, which is also the last byte of its
    /// `endpoint_id`.
    pub(in crate::types) fn endpoint_header(seed: u8) -> EndpointHeader {
        EndpointHeader {
            endpoint_id: Uuid::from_bytes([
                0x0b, 0x1c, 0x2d, 0x3e, 0x4f, 0x50, 0x41, 0x72, 0x83, 0x94, 0xa5, 0xb6, 0xc7, 0xd8,
                0xe9, seed,
            ]),
            stream: Uuid::from_bytes([
                0xf0, 0xe9, 0xd8, 0xc7, 0xb6, 0xa5, 0x44, 0x93, 0x82, 0x71, 0x60, 0x5f, 0x4e, 0x3d,
                0x2c, seed,
            ]),
            seq: u64::from(seed) << 40,
            event_time: 1_700_000_000_000_000_000 + i64::from(seed),
            collected_at: 1_700_000_000_500_000_000 + i64::from(seed),
            clock_offset: Some(ClockOffset {
                offset_ms: -15,
                uncertainty_ms: 3,
                measured_at: 1_699_999_999_000_000_000,
            }),
            hostname: format!("host-{seed}"),
            ips: vec![v4(200), v6(201)],
            default_route_ip: Some(v4(200)),
            net_state_source: NetStateSource::Other(s("netlink")),
            os_family: OsFamily::Other(s("freebsd")),
            os_version: s("10.0.19045"),
            collection_mode: CollectionMode::Other(s("forensic")),
            process_key: Some(vec![0x00, 0xab, 0x0f, seed]),
            schema: 3,
        }
    }

    /// Returns `body` with its host header removed: a Sysmon body's
    /// `endpoint` (and `ProcessCreate`'s `logon_id_full`) set to `None`, as
    /// in a record from a producer other than an endpoint. Any other body is
    /// returned unchanged, since it has no header or requires one.
    pub(in crate::types) fn without_endpoint(mut body: RawEventBody) -> RawEventBody {
        match &mut body {
            RawEventBody::ProcessCreate(body) => {
                body.endpoint = None;
                body.logon_id_full = None;
            }
            RawEventBody::FileCreateTime(body) => body.endpoint = None,
            RawEventBody::NetworkConnect(body) => body.endpoint = None,
            RawEventBody::ProcessTerminate(body) => body.endpoint = None,
            RawEventBody::ImageLoad(body) => body.endpoint = None,
            RawEventBody::FileCreate(body) => body.endpoint = None,
            RawEventBody::RegistryValueSet(body) => body.endpoint = None,
            RawEventBody::RegistryKeyRename(body) => body.endpoint = None,
            RawEventBody::FileCreateStreamHash(body) => body.endpoint = None,
            RawEventBody::PipeEvent(body) => body.endpoint = None,
            RawEventBody::DnsQuery(body) => body.endpoint = None,
            RawEventBody::FileDelete(body) => body.endpoint = None,
            RawEventBody::ProcessTamper(body) => body.endpoint = None,
            RawEventBody::FileDeleteDetected(body) => body.endpoint = None,
            RawEventBody::DriverLoad(body) => body.endpoint = None,
            RawEventBody::CreateRemoteThread(body) => body.endpoint = None,
            RawEventBody::RawAccessRead(body) => body.endpoint = None,
            RawEventBody::ProcessAccess(body) => body.endpoint = None,
            RawEventBody::RegistryObjectAddDel(body) => body.endpoint = None,
            RawEventBody::SysmonServiceStateChange(body) => body.endpoint = None,
            RawEventBody::SysmonConfigChange(body) => body.endpoint = None,
            RawEventBody::SysmonError(body) => body.endpoint = None,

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
            | RawEventBody::WindowsEventLog(_)
            | RawEventBody::Journald(_)
            | RawEventBody::Auditd(_)
            | RawEventBody::Arp(_)
            | RawEventBody::Amsi(_)
            | RawEventBody::Etw(_)
            | RawEventBody::EndpointVerdict(_)
            | RawEventBody::MacosProcessExec(_)
            | RawEventBody::MacosProcessExit(_)
            | RawEventBody::MacosFile(_)
            | RawEventBody::MacosNetwork(_)
            | RawEventBody::MacosEvent(_) => {}
        }
        body
    }

    /// Returns a capture point with a channel tag and a VLAN, told apart from
    /// the others by `seed`.
    pub(in crate::types) fn origin(seed: u16) -> CaptureOrigin {
        CaptureOrigin {
            input_port: format!("0000:3b:00.{seed}"),
            channel_vlan: Some(100 + seed),
            vlan: Some(2000 + seed),
        }
    }

    /// Returns a capture point on an input port that reads no channel tag.
    fn untagged_origin() -> CaptureOrigin {
        CaptureOrigin {
            input_port: s("0000:3b:00.0"),
            channel_vlan: None,
            vlan: Some(4094),
        }
    }

    /// Returns whether `body` is one of the 21 network bodies, those that end
    /// with a [`CaptureOrigin`].
    pub(in crate::types) fn is_network(body: &RawEventBody) -> bool {
        with_origin(body.clone(), CaptureOrigin::default()).is_some()
    }

    /// Returns `body` captured at `origin`, or `None` when it is not a network
    /// body.
    pub(in crate::types) fn with_origin(
        mut body: RawEventBody,
        origin: CaptureOrigin,
    ) -> Option<RawEventBody> {
        *match &mut body {
            RawEventBody::Conn(body) => &mut body.origin,
            RawEventBody::Dns(body) => &mut body.origin,
            RawEventBody::Http(body) => &mut body.origin,
            RawEventBody::Rdp(body) => &mut body.origin,
            RawEventBody::Smtp(body) => &mut body.origin,
            RawEventBody::Ntlm(body) => &mut body.origin,
            RawEventBody::Kerberos(body) => &mut body.origin,
            RawEventBody::Ssh(body) => &mut body.origin,
            RawEventBody::DceRpc(body) => &mut body.origin,
            RawEventBody::Ftp(body) => &mut body.origin,
            RawEventBody::Mqtt(body) => &mut body.origin,
            RawEventBody::Ldap(body) => &mut body.origin,
            RawEventBody::Tls(body) => &mut body.origin,
            RawEventBody::Smb(body) => &mut body.origin,
            RawEventBody::Nfs(body) => &mut body.origin,
            RawEventBody::Bootp(body) => &mut body.origin,
            RawEventBody::Dhcp(body) => &mut body.origin,
            RawEventBody::Radius(body) => &mut body.origin,
            RawEventBody::MalformedDns(body) => &mut body.origin,
            RawEventBody::Icmp(body) => &mut body.origin,
            RawEventBody::Arp(body) => &mut body.origin,
            RawEventBody::ProcessCreate(_)
            | RawEventBody::FileCreateTime(_)
            | RawEventBody::NetworkConnect(_)
            | RawEventBody::ProcessTerminate(_)
            | RawEventBody::ImageLoad(_)
            | RawEventBody::FileCreate(_)
            | RawEventBody::RegistryValueSet(_)
            | RawEventBody::RegistryKeyRename(_)
            | RawEventBody::FileCreateStreamHash(_)
            | RawEventBody::PipeEvent(_)
            | RawEventBody::DnsQuery(_)
            | RawEventBody::FileDelete(_)
            | RawEventBody::ProcessTamper(_)
            | RawEventBody::FileDeleteDetected(_)
            | RawEventBody::Netflow5(_)
            | RawEventBody::Netflow9(_)
            | RawEventBody::DriverLoad(_)
            | RawEventBody::CreateRemoteThread(_)
            | RawEventBody::RawAccessRead(_)
            | RawEventBody::ProcessAccess(_)
            | RawEventBody::RegistryObjectAddDel(_)
            | RawEventBody::WindowsEventLog(_)
            | RawEventBody::Journald(_)
            | RawEventBody::Auditd(_)
            | RawEventBody::SysmonServiceStateChange(_)
            | RawEventBody::SysmonConfigChange(_)
            | RawEventBody::SysmonError(_)
            | RawEventBody::Amsi(_)
            | RawEventBody::Etw(_)
            | RawEventBody::EndpointVerdict(_)
            | RawEventBody::MacosProcessExec(_)
            | RawEventBody::MacosProcessExit(_)
            | RawEventBody::MacosFile(_)
            | RawEventBody::MacosNetwork(_)
            | RawEventBody::MacosEvent(_) => return None,
        } = origin;
        Some(body)
    }

    /// Returns the 21 network bodies of [`bodies`], in its order.
    pub(in crate::types) fn network_bodies() -> Vec<RawEventBody> {
        bodies().into_iter().filter(is_network).collect()
    }

    /// Returns the network bodies of [`bodies`] with the unknown value in
    /// every field protocols `0.67.0`, `0.71.0` and `0.86.0` added or retyped.
    pub(in crate::types) fn network_bodies_with_unknown_values() -> Vec<RawEventBody> {
        network_bodies()
            .into_iter()
            .filter_map(|mut body| {
                match &mut body {
                    RawEventBody::Conn(body) => {
                        body.continued = false;
                        body.orig_missed_bytes = 0;
                        body.resp_missed_bytes = 0;
                    }
                    RawEventBody::Http(body) => {
                        body.file_sha256 = vec![String::new(); body.filenames.len()];
                        body.omitted_files = 0;
                    }
                    RawEventBody::Smtp(body) => body.message_sha256.clear(),
                    RawEventBody::Ftp(body) => {
                        for command in &mut body.commands {
                            command.time = 0;
                            command.file_sha256.clear();
                            command.user.clear();
                        }
                        body.part = 1;
                    }
                    RawEventBody::DceRpc(body) => {
                        body.omitted_contexts = 0;
                        body.omitted_requests = 0;
                        body.pipe.clear();
                        body.session_id = 0;
                        body.fid = [0; 16];
                        body.server_guid = [0; 16];
                    }
                    RawEventBody::Mqtt(body) => body.omitted_subscriptions = 0,
                    RawEventBody::Ldap(body) => {
                        body.times.clear();
                        body.omitted_operations = 0;
                    }
                    RawEventBody::Nfs(body) => body.part = 1,
                    RawEventBody::Tls(body) => body.ja4.clear(),
                    RawEventBody::Smb(body) => *body = smb_with_unknown_values(),
                    _ => {}
                }
                with_origin(body, CaptureOrigin::default())
            })
            .collect()
    }

    pub(super) fn smb() -> Smb {
        bodies()
            .into_iter()
            .find_map(|body| match body {
                RawEventBody::Smb(smb) => Some(smb),
                _ => None,
            })
            .expect("bodies contains SMB")
    }

    /// Returns an SMB record whose new fields are unknown; `command`, `status`
    /// and `create_action` are then the largest values of their types.
    fn smb_with_unknown_values() -> Smb {
        Smb {
            command: 0xffff,
            fid: [0; 16],
            dialect: 0,
            status: 0xffff_ffff,
            session_id: 0,
            tree_id: 0,
            user: String::new(),
            domain: String::new(),
            desired_access: 0,
            create_disposition: 0,
            create_action: 0xffff_ffff,
            read_bytes: 0,
            write_bytes: 0,
            new_file_name: String::new(),
            deleted: false,
            encrypted: false,
            continued: false,
            previous_session_id: 0,
            server_guid: [0; 16],
            min_write_offset: u64::MAX,
            set_file_size: u64::MAX,
            rename_replaces: false,
            create_options: 0,
            file_attributes: 0,
            server_flags: 0,
            origin: CaptureOrigin::default(),
            ..smb()
        }
    }

    /// Returns SMB records of SMB2 and SMB1, one with unknown values, and ones
    /// with a single flag set.
    pub(super) fn smb_variants() -> Vec<Smb> {
        let mut fid = [0; 16];
        fid[..2].copy_from_slice(&0x4002_u16.to_le_bytes());
        let smb1 = Smb {
            command: 0xa2,
            fid,
            dialect: 0x0001,
            session_id: 0x0800,
            tree_id: 0x0801,
            server_guid: [0; 16],
            min_write_offset: u64::MAX,
            set_file_size: u64::MAX,
            rename_replaces: false,
            create_options: 0,
            file_attributes: 0,
            server_flags: 0,
            ..smb()
        };
        let mut variants = vec![smb(), smb1, smb_with_unknown_values()];
        variants.push(Smb {
            min_write_offset: u64::MAX,
            set_file_size: u64::MAX,
            rename_replaces: true,
            create_options: u32::MAX,
            file_attributes: u32::MAX,
            server_flags: u32::MAX,
            ..smb()
        });
        for flag in 0..3 {
            variants.push(Smb {
                deleted: flag == 0,
                encrypted: flag == 1,
                continued: flag == 2,
                ..smb()
            });
        }
        variants
    }

    /// Returns pipe records with and without the open name, direct TCP, and maximum IDs.
    pub(super) fn dce_rpc_variants() -> Vec<DceRpc> {
        let record = network_bodies()
            .into_iter()
            .find_map(|body| match body {
                RawEventBody::DceRpc(body) => Some(body),
                _ => None,
            })
            .expect("the bodies include DCE/RPC");
        vec![
            record.clone(),
            DceRpc {
                pipe: String::new(),
                ..record.clone()
            },
            DceRpc {
                pipe: String::new(),
                session_id: 0,
                fid: [0; 16],
                server_guid: [0; 16],
                ..record.clone()
            },
            DceRpc {
                session_id: u64::MAX,
                fid: [u8::MAX; 16],
                server_guid: [u8::MAX; 16],
                ..record
            },
        ]
    }

    #[test]
    fn smb_and_dce_rpc_variants_round_trip_through_json_and_print_names() {
        let bodies = smb_variants()
            .into_iter()
            .map(RawEventBody::Smb)
            .chain(dce_rpc_variants().into_iter().map(RawEventBody::DceRpc));
        for body in bodies {
            let json = serde_json::to_string(&body).expect("serializes");
            assert_eq!(
                serde_json::from_str::<RawEventBody>(&json).expect("deserializes"),
                body
            );
            let debug = format!("{body:?}");
            match &body {
                RawEventBody::Smb(smb) => {
                    for value in [&smb.user, &smb.path, &smb.file_name, &smb.new_file_name] {
                        assert!(debug.contains(&format!("{value:?}")));
                    }
                }
                RawEventBody::DceRpc(rpc) => {
                    assert!(debug.contains(&format!("pipe: {:?}", rpc.pipe)));
                }
                _ => unreachable!("only SMB and DCE/RPC bodies"),
            }
        }
    }

    pub(in crate::types) fn arp() -> Arp {
        Arp {
            start_time: -1_773_586_804_120_000_000,
            op: 2,
            sender_mac: [0, 1, 2, 128, 254, 255],
            sender_ip: "192.0.2.9".parse().expect("test IP"),
            target_mac: [255, 254, 128, 2, 1, 0],
            target_ip: "192.0.2.10".parse().expect("test IP"),
            eth_src_mac: Some([6, 5, 4, 3, 2, 1]),
            eth_dst_mac: Some([1, 2, 3, 4, 5, 6]),
            gratuitous: true,
            origin: origin(45),
        }
    }

    pub(in crate::types) fn arp_variants() -> Vec<Arp> {
        let mut variants = Vec::new();
        for op in [1, 2, u16::MAX] {
            for origin in [CaptureOrigin::default(), untagged_origin(), arp().origin] {
                for eth_src_mac in [None, arp().eth_src_mac] {
                    for eth_dst_mac in [None, arp().eth_dst_mac] {
                        for gratuitous in [false, true] {
                            variants.push(Arp {
                                op,
                                eth_src_mac,
                                eth_dst_mac,
                                gratuitous,
                                origin: origin.clone(),
                                ..arp()
                            });
                        }
                    }
                }
            }
        }
        variants
    }

    /// Returns AMSI and ETW with optional fields absent and ETW properties empty.
    fn e1d_log_bodies_without_options() -> Vec<RawEventBody> {
        bodies()
            .into_iter()
            .filter_map(|body| match body {
                RawEventBody::Amsi(mut body) => {
                    body.endpoint.clock_offset = None;
                    body.endpoint.default_route_ip = None;
                    body.endpoint.process_key = None;
                    body.content_name = None;
                    body.session = None;
                    body.process_id = None;
                    body.process_start_time = None;
                    body.process_image = None;
                    body.user_sid = None;
                    body.content_text = None;
                    body.content_bytes = None;
                    body.stored_sha256 = None;
                    body.suppressed_count = None;
                    Some(RawEventBody::Amsi(body))
                }
                RawEventBody::Etw(mut body) => {
                    body.endpoint.clock_offset = None;
                    body.endpoint.default_route_ip = None;
                    body.endpoint.process_key = None;
                    body.process_start_time = None;
                    body.process_image = None;
                    body.properties.clear();
                    Some(RawEventBody::Etw(body))
                }
                _ => None,
            })
            .collect()
    }

    /// Returns the header of a macOS endpoint, told apart by `seed` as
    /// [`endpoint_header`] does.
    fn macos_header(seed: u8) -> EndpointHeader {
        EndpointHeader {
            os_family: OsFamily::Macos,
            os_version: s("26.2"),
            ..endpoint_header(seed)
        }
    }

    /// Returns the five macOS bodies in `RawEventBody` declaration order, with
    /// every field filled.
    #[allow(clippy::too_many_lines)] // Every field of five structures.
    pub(in crate::types) fn macos_bodies() -> Vec<RawEventBody> {
        vec![
            RawEventBody::MacosProcessExec(MacosProcessExec {
                action: s("exec"),
                process_id: Some(2001),
                image: Some(s("/usr/bin/curl")),
                signing_id: Some(s("com.example.1")),
                team_id: Some(s("TEAM1")),
                platform_binary: Some(true),
                user_id: Some(501),
                user: Some(s("user-1")),
                command_line: Some(s(MACOS_COMMAND_LINE)),
                args: vec![s("curl"), s("-u"), s(MACOS_ARGUMENT)],
                args_truncated: Some(true),
                current_directory: Some(s("/private/tmp")),
                script_path: Some(s("/private/tmp/install.sh")),
                tty: Some(s("/dev/ttys001")),
                cdhash: Some("c1".repeat(20)),
                sha256: Some("5a".repeat(32)),
                quarantined: Some(false),
                previous_process_key: Some(vec![0x01, 0xff]),
                parent_process_key: Some(vec![0x02, 0xfe, 0x00]),
                parent_process_id: Some(1999),
                parent_image: Some(s("/bin/zsh")),
                parent_command_line: Some(s(MACOS_PARENT_COMMAND_LINE)),
                responsible_process_key: Some(vec![0x03]),
                responsible_image: Some(s("/Applications/Terminal.app")),
                endpoint: macos_header(29),
            }),
            RawEventBody::MacosProcessExit(MacosProcessExit {
                action: s("exit"),
                process_id: Some(2002),
                image: Some(s("/usr/bin/false")),
                signing_id: Some(s("com.example.2")),
                team_id: Some(s("TEAM2")),
                platform_binary: Some(true),
                user_id: Some(502),
                user: Some(s("user-2")),
                exit_code: Some(-1),
                signal: Some(9),
                endpoint: macos_header(30),
            }),
            RawEventBody::MacosFile(MacosFile {
                action: s("rename"),
                process_id: Some(2003),
                image: Some(s("/bin/mv")),
                signing_id: Some(s("com.example.3")),
                team_id: Some(s("TEAM3")),
                platform_binary: Some(true),
                user_id: Some(503),
                user: Some(s("user-3")),
                target_filename: Some(s("/private/tmp/new")),
                previous_filename: Some(s("/private/tmp/old")),
                endpoint: macos_header(31),
            }),
            RawEventBody::MacosNetwork(MacosNetwork {
                action: s("disconnect"),
                flow_id: Uuid::from_bytes([0x34; 16]),
                process_id: Some(2004),
                image: Some(s("/Applications/Browser.app")),
                signing_id: Some(s("com.example.4")),
                team_id: Some(s("TEAM4")),
                platform_binary: Some(false),
                user_id: Some(504),
                user: Some(s("user-4")),
                via_process_id: Some(3004),
                via_image: Some(s("/usr/libexec/networkd")),
                protocol: Some(17),
                initiated: Some(true),
                local_ip: Some(v4(41)),
                local_port: Some(50_041),
                remote_ip: Some(v6(42)),
                remote_port: Some(53),
                remote_hostname: Some(s("resolver.example")),
                dns_query: Some(s("www.example")),
                dns_count: Some(70_000),
                ended_at: Some(1_700_000_000_000_000_042),
                bytes_in: Some(0x1_0000_0001),
                bytes_out: Some(0x1_0000_0002),
                endpoint: macos_header(32),
            }),
            RawEventBody::MacosEvent(MacosEvent {
                senta_kind: 1211,
                event: s("log"),
                process_id: Some(2005),
                image: Some(s("/usr/libexec/logd")),
                signing_id: Some(s("com.example.5")),
                team_id: Some(s("TEAM5")),
                platform_binary: Some(true),
                user_id: Some(505),
                user: Some(s("user-5")),
                submitter_image: Some(s("/usr/libexec/submitter")),
                fields: vec![
                    LogField {
                        name: s("message"),
                        value: LogValue::Text(s("macos-field-1-secret")),
                    },
                    LogField {
                        name: s("path"),
                        value: LogValue::Text(s("macos-field-2-secret")),
                    },
                    LogField {
                        name: s("message"),
                        value: LogValue::Text(s("macos-field-3-secret")),
                    },
                ],
                endpoint: macos_header(33),
            }),
        ]
    }

    /// Returns the five macOS bodies with only their required fields.
    #[allow(clippy::too_many_lines)] // Every field of five structures.
    fn macos_bodies_with_required_fields_only() -> Vec<RawEventBody> {
        let header = |seed| EndpointHeader {
            clock_offset: None,
            default_route_ip: None,
            process_key: None,
            ..macos_header(seed)
        };
        vec![
            RawEventBody::MacosProcessExec(MacosProcessExec {
                action: s("fork"),
                process_id: None,
                image: None,
                signing_id: None,
                team_id: None,
                platform_binary: None,
                user_id: None,
                user: None,
                command_line: None,
                args: Vec::new(),
                args_truncated: None,
                current_directory: None,
                script_path: None,
                tty: None,
                cdhash: None,
                sha256: None,
                quarantined: None,
                previous_process_key: None,
                parent_process_key: None,
                parent_process_id: None,
                parent_image: None,
                parent_command_line: None,
                responsible_process_key: None,
                responsible_image: None,
                endpoint: header(34),
            }),
            RawEventBody::MacosProcessExit(MacosProcessExit {
                action: s("exit"),
                process_id: None,
                image: None,
                signing_id: None,
                team_id: None,
                platform_binary: None,
                user_id: None,
                user: None,
                exit_code: None,
                signal: None,
                endpoint: header(35),
            }),
            RawEventBody::MacosFile(MacosFile {
                action: s("create"),
                process_id: None,
                image: None,
                signing_id: None,
                team_id: None,
                platform_binary: None,
                user_id: None,
                user: None,
                target_filename: None,
                previous_filename: None,
                endpoint: header(36),
            }),
            RawEventBody::MacosNetwork(MacosNetwork {
                action: s("connect"),
                flow_id: Uuid::from_bytes([0x35; 16]),
                process_id: None,
                image: None,
                signing_id: None,
                team_id: None,
                platform_binary: None,
                user_id: None,
                user: None,
                via_process_id: None,
                via_image: None,
                protocol: None,
                initiated: None,
                local_ip: None,
                local_port: None,
                remote_ip: None,
                remote_port: None,
                remote_hostname: None,
                dns_query: None,
                dns_count: None,
                ended_at: None,
                bytes_in: None,
                bytes_out: None,
                endpoint: header(37),
            }),
            RawEventBody::MacosEvent(MacosEvent {
                senta_kind: 1204,
                event: s("mount"),
                process_id: None,
                image: None,
                signing_id: None,
                team_id: None,
                platform_binary: None,
                user_id: None,
                user: None,
                submitter_image: None,
                fields: Vec::new(),
                endpoint: header(38),
            }),
        ]
    }

    /// Returns the five macOS bodies with values this crate passes through
    /// unchecked: unknown words and kinds, empty strings, lists and keys, and
    /// the largest or smallest numbers.
    #[allow(clippy::too_many_lines)] // Every field of five structures.
    fn macos_bodies_with_unusual_values() -> Vec<RawEventBody> {
        vec![
            RawEventBody::MacosProcessExec(MacosProcessExec {
                action: s("future-action"),
                process_id: Some(u32::MAX),
                image: Some(String::new()),
                signing_id: Some(String::new()),
                team_id: Some(String::new()),
                platform_binary: Some(false),
                user_id: Some(0),
                user: Some(String::new()),
                command_line: Some(String::new()),
                args: vec![String::new(), String::new()],
                args_truncated: Some(false),
                current_directory: Some(String::new()),
                script_path: Some(String::new()),
                tty: Some(String::new()),
                cdhash: Some(s("not a hash")),
                sha256: Some(String::new()),
                quarantined: Some(true),
                previous_process_key: Some(Vec::new()),
                parent_process_key: Some(vec![0xab; 300]),
                parent_process_id: Some(0),
                parent_image: Some(String::new()),
                parent_command_line: Some(String::new()),
                responsible_process_key: Some(Vec::new()),
                responsible_image: Some(String::new()),
                endpoint: macos_header(39),
            }),
            RawEventBody::MacosProcessExit(MacosProcessExit {
                action: String::new(),
                process_id: Some(u32::MAX),
                image: Some(String::new()),
                signing_id: Some(String::new()),
                team_id: Some(String::new()),
                platform_binary: Some(false),
                user_id: Some(0),
                user: Some(String::new()),
                exit_code: Some(i32::MIN),
                signal: Some(i32::MAX),
                endpoint: macos_header(40),
            }),
            RawEventBody::MacosFile(MacosFile {
                action: s("future-action"),
                process_id: Some(u32::MAX),
                image: Some(String::new()),
                signing_id: Some(String::new()),
                team_id: Some(String::new()),
                platform_binary: Some(false),
                user_id: Some(0),
                user: Some(String::new()),
                target_filename: Some(String::new()),
                previous_filename: Some(String::new()),
                endpoint: macos_header(41),
            }),
            RawEventBody::MacosNetwork(MacosNetwork {
                action: s("future-action"),
                flow_id: Uuid::nil(),
                process_id: Some(u32::MAX),
                image: Some(String::new()),
                signing_id: Some(String::new()),
                team_id: Some(String::new()),
                platform_binary: Some(false),
                user_id: Some(0),
                user: Some(String::new()),
                via_process_id: Some(0),
                via_image: Some(String::new()),
                protocol: Some(u8::MAX),
                initiated: Some(false),
                local_ip: Some(v6(43)),
                local_port: Some(0),
                remote_ip: Some(v4(44)),
                remote_port: Some(u16::MAX),
                remote_hostname: Some(String::new()),
                dns_query: Some(String::new()),
                dns_count: Some(u32::MAX),
                ended_at: Some(i64::MIN),
                bytes_in: Some(u64::MAX),
                bytes_out: Some(0),
                endpoint: macos_header(42),
            }),
            RawEventBody::MacosEvent(MacosEvent {
                senta_kind: u16::MAX,
                event: s("future-event"),
                process_id: Some(u32::MAX),
                image: Some(String::new()),
                signing_id: Some(String::new()),
                team_id: Some(String::new()),
                platform_binary: Some(false),
                user_id: Some(0),
                user: Some(String::new()),
                submitter_image: Some(String::new()),
                fields: vec![LogField {
                    name: String::new(),
                    value: LogValue::Text(String::new()),
                }],
                endpoint: macos_header(43),
            }),
        ]
    }

    /// Returns [`bodies`] followed by every body that [`without_endpoint`]
    /// changes, so that each Sysmon kind appears with its header `Some` and
    /// `None`, plus the E1d bodies with their optional fields absent and the
    /// macOS bodies with only their required fields and with unusual values.
    pub(in crate::types) fn bodies_with_and_without_endpoint() -> Vec<RawEventBody> {
        let bodies = bodies();
        let stripped: Vec<_> = bodies
            .iter()
            .cloned()
            .map(without_endpoint)
            .filter(|body| !bodies.contains(body))
            .collect();
        bodies
            .into_iter()
            .chain(stripped)
            .chain(e1d_log_bodies_without_options())
            .chain(macos_bodies_with_required_fields_only())
            .chain(macos_bodies_with_unusual_values())
            .collect()
    }

    pub(super) fn dns_records() -> Vec<DnsResourceRecord> {
        let values = vec![
            (1, DnsRecordData::Address(v4(42))),
            (28, DnsRecordData::Address(v6(43))),
            (5, DnsRecordData::Name(s("Alias.Example"))),
            (
                15,
                DnsRecordData::Mx {
                    preference: 10,
                    exchange: s("mail.example"),
                },
            ),
            (
                33,
                DnsRecordData::Srv {
                    priority: 1,
                    weight: 2,
                    port: 443,
                    target: s("service.example"),
                },
            ),
            (
                16,
                DnsRecordData::Txt(vec![b"first".to_vec(), vec![0xff, b'x'], Vec::new()]),
            ),
            (16, DnsRecordData::Txt(Vec::new())),
            (
                6,
                DnsRecordData::Soa {
                    mname: s("ns.example"),
                    rname: s("admin.example"),
                    serial: 1234,
                    refresh: 3600,
                    retry: 600,
                    expire: 86400,
                    minimum: 60,
                },
            ),
            (65000, DnsRecordData::Raw(vec![0, 15, 128, 255])),
            (65001, DnsRecordData::Raw(Vec::new())),
            (65002, DnsRecordData::Text(s("Imported Value"))),
        ];
        values
            .into_iter()
            .enumerate()
            .map(|(index, (rtype, data))| DnsResourceRecord {
                name: format!("record-{index}.example"),
                rtype,
                class: 1,
                ttl: u32::MAX - u32::try_from(index).expect("eleven test records fit u32"),
                data,
            })
            .collect()
    }

    pub(in crate::types) fn dns_variants() -> Vec<Dns> {
        let full = bodies()
            .into_iter()
            .find_map(|body| match body {
                RawEventBody::Dns(dns) => Some(dns),
                _ => None,
            })
            .expect("bodies contains DNS");
        vec![
            full.clone(),
            Dns {
                edns: None,
                ad_flag: false,
                cd_flag: true,
                ..full.clone()
            },
            Dns {
                answers: Vec::new(),
                ..full.clone()
            },
            Dns {
                answers: Vec::new(),
                authorities: Vec::new(),
                additionals: Vec::new(),
                edns: None,
                ..full
            },
        ]
    }

    #[test]
    fn dns_display_and_answer_section_values() {
        let dns = dns_variants().remove(0);
        assert_eq!(
            dns.answer_texts(),
            [
                "192.0.2.42",
                "2001:db8::2b",
                "Alias.Example",
                "10 mail.example",
                "1 2 443 service.example",
                "first \u{fffd}x ",
                "",
                "ns.example admin.example 1234 3600 600 86400 60",
                "000f80ff",
                "",
                "Imported Value",
            ]
        );
        assert_eq!(
            dns.answer_ttls(),
            (0..11).map(|index| u32::MAX - index).collect::<Vec<_>>()
        );
        for empty in dns_variants().into_iter().skip(2) {
            assert_eq!(empty.answer_texts(), Vec::<String>::new());
            assert_eq!(empty.answer_ttls(), Vec::<u32>::new());
        }
    }

    #[allow(clippy::too_many_lines)] // One synthetic body per kind.
    pub(in crate::types) fn bodies() -> Vec<RawEventBody> {
        let mut bodies = vec![
            RawEventBody::Conn(Conn {
                orig_addr: v4(1),
                orig_port: 46378,
                resp_addr: v6(2),
                resp_port: 80,
                proto: 6,
                conn_state: s("SF"),
                start_time: 1_700_000_000_000_000_000,
                duration: 1_234_567,
                service: s("http"),
                orig_bytes: 77,
                resp_bytes: 295,
                orig_pkts: 397,
                resp_pkts: 511,
                orig_l2_bytes: 21515,
                resp_l2_bytes: 27889,
                continued: true,
                orig_missed_bytes: 11,
                resp_missed_bytes: 13,
                origin: origin(1),
            }),
            RawEventBody::Dns(Dns {
                orig_addr: v4(3),
                orig_port: 53001,
                resp_addr: v4(4),
                resp_port: 53,
                proto: 17,
                start_time: 1_700_000_000_000_000_001,
                duration: 42,
                orig_pkts: 1,
                resp_pkts: 1,
                orig_l2_bytes: 80,
                resp_l2_bytes: 120,
                query: s("example.com"),
                trans_id: 0x1234,
                rtt: 1000,
                qclass: 1,
                qtype: 28,
                rcode: 3,
                aa_flag: true,
                tc_flag: false,
                rd_flag: true,
                ra_flag: false,
                ad_flag: true,
                cd_flag: false,
                answers: dns_records(),
                authorities: vec![DnsResourceRecord {
                    name: s("authority.example"),
                    rtype: 2,
                    class: 1,
                    ttl: 86400,
                    data: DnsRecordData::Name(s("ns.example")),
                }],
                additionals: vec![DnsResourceRecord {
                    name: s("ns.example"),
                    rtype: 1,
                    class: 1,
                    ttl: 123,
                    data: DnsRecordData::Address(v4(99)),
                }],
                edns: Some(DnsEdns {
                    udp_payload_size: 1232,
                    extended_rcode: 1,
                    version: 2,
                    dnssec_ok: true,
                    options: vec![DnsEdnsOption {
                        code: 10,
                        data: vec![0, 128, 255],
                    }],
                }),
                origin: origin(2),
            }),
            RawEventBody::Http(Http {
                orig_addr: v4(5),
                orig_port: 50000,
                resp_addr: v4(6),
                resp_port: 8080,
                proto: 6,
                start_time: 1_700_000_000_000_000_002,
                duration: 7,
                orig_pkts: 3,
                resp_pkts: 4,
                orig_l2_bytes: 300,
                resp_l2_bytes: 400,
                method: s("POST"),
                host: s("example.org"),
                uri: s(HTTP_URI),
                referer: s(HTTP_REFERER),
                version: s("1.1"),
                user_agent: s("synthetic-agent"),
                request_len: 512,
                response_len: 1024,
                status_code: 302,
                status_msg: s("Found"),
                username: s("user"),
                password: s(HTTP_PASSWORD),
                cookie: s(HTTP_COOKIE),
                content_encoding: s("gzip"),
                content_type: s("text/html"),
                cache_control: s("no-cache"),
                filenames: strings("file"),
                mime_types: strings("mime"),
                body: HTTP_BODY.to_vec(),
                state: s("done"),
                request_header_names: vec![s("Host"), s("Accept"), s("Cookie"), s("Accept")],
                accept: s("text/html,application/xhtml+xml"),
                connection: s("keep-alive"),
                accept_encoding: s("gzip, deflate"),
                accept_language: s("en-US,en;q=0.9"),
                pragma: s("no-cache, x-synthetic"),
                file_sha256: vec!["10".repeat(32), "20".repeat(32)],
                omitted_files: 300,
                origin: origin(3),
            }),
            RawEventBody::Rdp(Rdp {
                orig_addr: v4(7),
                orig_port: 50001,
                resp_addr: v4(8),
                resp_port: 3389,
                proto: 6,
                start_time: 3,
                duration: 4,
                orig_pkts: 5,
                resp_pkts: 6,
                orig_l2_bytes: 7,
                resp_l2_bytes: 8,
                cookie: s("mstshash=user"),
                origin: origin(4),
            }),
            RawEventBody::Smtp(Smtp {
                orig_addr: v4(9),
                orig_port: 50002,
                resp_addr: v4(10),
                resp_port: 25,
                proto: 6,
                start_time: 9,
                duration: 10,
                orig_pkts: 11,
                resp_pkts: 12,
                orig_l2_bytes: 13,
                resp_l2_bytes: 14,
                mailfrom: s("a@example.com"),
                date: s("Mon, 1 Jan 2024"),
                from: s("A"),
                to: s("B"),
                subject: s("hello"),
                agent: s("mailer"),
                state: s("sent"),
                message_sha256: "30".repeat(32),
                origin: origin(5),
            }),
            RawEventBody::Ntlm(Ntlm {
                orig_addr: v4(11),
                orig_port: 50003,
                resp_addr: v4(12),
                resp_port: 445,
                proto: 6,
                start_time: 15,
                duration: 16,
                orig_pkts: 17,
                resp_pkts: 18,
                orig_l2_bytes: 19,
                resp_l2_bytes: 20,
                protocol: s("ntlmssp"),
                username: s("user"),
                hostname: s("host"),
                domainname: s("domain"),
                success: s("true"),
                origin: origin(6),
            }),
            RawEventBody::Kerberos(Kerberos {
                orig_addr: v4(13),
                orig_port: 50004,
                resp_addr: v4(14),
                resp_port: 88,
                proto: 17,
                start_time: 21,
                duration: 22,
                orig_pkts: 23,
                resp_pkts: 24,
                orig_l2_bytes: 25,
                resp_l2_bytes: 26,
                client_time: 27,
                server_time: 28,
                error_code: 6,
                client_realm: s("EXAMPLE.COM"),
                cname_type: 1,
                cname: strings("cname"),
                realm: s("EXAMPLE.COM"),
                sname_type: 2,
                sname: strings("sname"),
                origin: origin(7),
            }),
            RawEventBody::Ssh(Ssh {
                orig_addr: v4(15),
                orig_port: 50005,
                resp_addr: v4(16),
                resp_port: 22,
                proto: 6,
                start_time: 29,
                duration: 30,
                orig_pkts: 31,
                resp_pkts: 32,
                orig_l2_bytes: 33,
                resp_l2_bytes: 34,
                client: s("SSH-2.0-client"),
                server: s("SSH-2.0-server"),
                cipher_alg: s("aes256-gcm"),
                mac_alg: s("hmac-sha2-256"),
                compression_alg: s("none"),
                kex_alg: s("curve25519-sha256"),
                host_key_alg: s("ssh-ed25519"),
                hassh_algorithms: s("hassh-algs"),
                hassh: s("hassh"),
                hassh_server_algorithms: s("hassh-server-algs"),
                hassh_server: s("hassh-server"),
                client_shka: s("client-shka"),
                server_shka: s("server-shka"),
                origin: origin(8),
            }),
            RawEventBody::DceRpc(DceRpc {
                orig_addr: v4(17),
                orig_port: 50006,
                resp_addr: v4(18),
                resp_port: 135,
                proto: 6,
                start_time: 35,
                duration: 36,
                orig_pkts: 37,
                resp_pkts: 38,
                orig_l2_bytes: 39,
                resp_l2_bytes: 40,
                context: vec![
                    DceRpcContext {
                        id: 1,
                        abstract_syntax: u128::MAX - 1,
                        abstract_major: 2,
                        abstract_minor: 3,
                        transfer_syntax: 0x8a88_5d04_1ceb_11c9_9fe8_0800_2b10_4860,
                        transfer_major: 4,
                        transfer_minor: 5,
                        acceptance: 6,
                        reason: 7,
                    },
                    DceRpcContext {
                        id: 2,
                        abstract_syntax: 8,
                        abstract_major: 9,
                        abstract_minor: 10,
                        transfer_syntax: 11,
                        transfer_major: 12,
                        transfer_minor: 13,
                        acceptance: 14,
                        reason: 15,
                    },
                ],
                request: strings("request"),
                omitted_contexts: 3,
                omitted_requests: 70_000,
                pipe: s("host\\pipe\\winreg"),
                session_id: 0x4000_0000_0042,
                fid: [0x31; 16],
                server_guid: [0x32; 16],
                origin: origin(9),
            }),
            RawEventBody::Ftp(Ftp {
                orig_addr: v4(19),
                orig_port: 50007,
                resp_addr: v4(20),
                resp_port: 21,
                proto: 6,
                start_time: 41,
                duration: 42,
                orig_pkts: 43,
                resp_pkts: 44,
                orig_l2_bytes: 45,
                resp_l2_bytes: 46,
                user: s("anonymous"),
                password: s(FTP_PASSWORD),
                commands: vec![
                    FtpCommand {
                        command: s("RETR"),
                        reply_code: s("226"),
                        reply_msg: s("Transfer complete"),
                        data_passive: true,
                        data_orig_addr: v4(21),
                        data_resp_addr: v6(22),
                        data_resp_port: 20,
                        file: s("a.txt"),
                        file_size: 4096,
                        file_id: s("file-1"),
                        time: 1_700_000_000_000_000_101,
                        file_sha256: "40".repeat(32),
                        user: s("ftp-user-1"),
                    },
                    FtpCommand {
                        command: s("STOR"),
                        reply_code: s("550"),
                        reply_msg: s("Denied"),
                        data_passive: false,
                        data_orig_addr: v6(23),
                        data_resp_addr: v4(24),
                        data_resp_port: 2121,
                        file: s("b.txt"),
                        file_size: 1,
                        file_id: s("file-2"),
                        time: 1_700_000_000_000_000_102,
                        file_sha256: "50".repeat(32),
                        user: s("ftp-user-2"),
                    },
                ],
                part: 2,
                origin: origin(10),
            }),
            RawEventBody::Mqtt(Mqtt {
                orig_addr: v4(25),
                orig_port: 50008,
                resp_addr: v4(26),
                resp_port: 1883,
                proto: 6,
                start_time: 47,
                duration: 48,
                orig_pkts: 49,
                resp_pkts: 50,
                orig_l2_bytes: 51,
                resp_l2_bytes: 52,
                protocol: s("MQTT"),
                version: 5,
                client_id: s("client"),
                connack_reason: 1,
                subscribe: strings("topic"),
                suback_reason: vec![0, 1, 128],
                omitted_subscriptions: 6,
                origin: origin(11),
            }),
            RawEventBody::Ldap(Ldap {
                orig_addr: v4(27),
                orig_port: 50009,
                resp_addr: v4(28),
                resp_port: 389,
                proto: 6,
                start_time: 53,
                duration: 54,
                orig_pkts: 55,
                resp_pkts: 56,
                orig_l2_bytes: 57,
                resp_l2_bytes: 58,
                message_id: 59,
                version: 3,
                opcode: strings("bind"),
                result: strings("success"),
                diagnostic_message: strings("diag"),
                object: strings("cn=admin"),
                argument: vec![s(LDAP_ARGUMENT)],
                times: vec![1_700_000_000_000_000_201, 1_700_000_000_000_000_202],
                omitted_operations: 8,
                origin: origin(12),
            }),
            RawEventBody::Tls(Tls {
                orig_addr: v4(29),
                orig_port: 50010,
                resp_addr: v4(30),
                resp_port: 443,
                proto: 6,
                start_time: 60,
                duration: 61,
                orig_pkts: 62,
                resp_pkts: 63,
                orig_l2_bytes: 64,
                resp_l2_bytes: 65,
                server_name: s("example.com"),
                alpn_protocol: s("h2"),
                ja3: s("ja3"),
                version: s("TLSv1.3"),
                client_cipher_suites: vec![0x1301, 0x1302],
                client_extensions: vec![0, 10, 11],
                cipher: 0x1301,
                extensions: vec![43, 51],
                ja3s: s("ja3s"),
                serial: s("01"),
                subject_country: s("KR"),
                subject_org_name: s("Org"),
                subject_common_name: s("example.com"),
                validity_not_before: 66,
                validity_not_after: 67,
                subject_alt_name: s("www.example.com"),
                issuer_country: s("US"),
                issuer_org_name: s("CA"),
                issuer_org_unit_name: s("Unit"),
                issuer_common_name: s("CA Root"),
                last_alert: 40,
                ja4: s("t13d1516h2_8daaf6152771_b186095e22b6"),
                origin: origin(13),
            }),
            RawEventBody::Smb(Smb {
                orig_addr: v4(31),
                orig_port: 50011,
                resp_addr: v4(32),
                resp_port: 445,
                proto: 6,
                start_time: 68,
                duration: 69,
                orig_pkts: 70,
                resp_pkts: 71,
                orig_l2_bytes: 72,
                resp_l2_bytes: 73,
                command: 5,
                path: s("\\\\host\\share"),
                service: s("A:"),
                file_name: s("doc.txt"),
                file_size: 74,
                resource_type: 75,
                fid: [
                    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c,
                    0x1d, 0x1e, 0x1f,
                ],
                create_time: 77,
                access_time: 78,
                write_time: 79,
                change_time: 80,
                dialect: 0x0311,
                status: 0xc000_0043,
                session_id: 0x4000_0000_0041,
                tree_id: 81,
                user: s("smb-user"),
                domain: s("SMBDOMAIN"),
                desired_access: 0x0012_0089,
                create_disposition: 3,
                create_action: 2,
                read_bytes: 82,
                write_bytes: 83,
                new_file_name: s("renamed.txt"),
                deleted: true,
                encrypted: true,
                continued: true,
                previous_session_id: 84,
                server_guid: [
                    0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c,
                    0x2d, 0x2e, 0x2f,
                ],
                min_write_offset: 17,
                set_file_size: 300,
                rename_replaces: true,
                create_options: 0x2000,
                file_attributes: 0x80,
                server_flags: 0x8000,
                origin: origin(14),
            }),
            RawEventBody::Nfs(Nfs {
                orig_addr: v4(33),
                orig_port: 50012,
                resp_addr: v4(34),
                resp_port: 2049,
                proto: 6,
                start_time: 81,
                duration: 82,
                orig_pkts: 83,
                resp_pkts: 84,
                orig_l2_bytes: 85,
                resp_l2_bytes: 86,
                read_files: strings("read"),
                write_files: strings("write"),
                part: 4,
                origin: origin(15),
            }),
            RawEventBody::Bootp(Bootp {
                orig_addr: v4(35),
                orig_port: 68,
                resp_addr: v4(36),
                resp_port: 67,
                proto: 17,
                start_time: 87,
                duration: 88,
                orig_pkts: 89,
                resp_pkts: 90,
                orig_l2_bytes: 91,
                resp_l2_bytes: 92,
                op: 1,
                htype: 1,
                hops: 2,
                xid: 0xdead_beef,
                ciaddr: v4(37),
                yiaddr: v4(38),
                siaddr: v4(39),
                giaddr: v4(40),
                chaddr: vec![0, 1, 2, 3, 4, 5],
                sname: s("server"),
                file: s("boot.img"),
                origin: origin(16),
            }),
            RawEventBody::Dhcp(Dhcp {
                orig_addr: v4(41),
                orig_port: 68,
                resp_addr: v4(42),
                resp_port: 67,
                proto: 17,
                start_time: 93,
                duration: 94,
                orig_pkts: 95,
                resp_pkts: 96,
                orig_l2_bytes: 97,
                resp_l2_bytes: 98,
                msg_type: 5,
                ciaddr: v4(43),
                yiaddr: v4(44),
                siaddr: v4(45),
                giaddr: v4(46),
                subnet_mask: IpAddr::V4(Ipv4Addr::new(255, 255, 255, 0)),
                router: vec![v4(47), v4(48)],
                domain_name_server: vec![v4(49), v6(50)],
                req_ip_addr: v4(51),
                lease_time: 86400,
                server_id: v4(52),
                param_req_list: vec![1, 3, 6],
                message: s("ok"),
                renewal_time: 43200,
                rebinding_time: 75600,
                class_id: vec![9, 8],
                client_id_type: 1,
                client_id: vec![7, 6, 5],
                options: vec![
                    (53, vec![5]),
                    (61, vec![1, 2, 3]),
                    (90, DHCP_AUTH_TOKEN.to_vec()),
                ],
                origin: origin(17),
            }),
            RawEventBody::Radius(Radius {
                orig_addr: v4(53),
                orig_port: 50013,
                resp_addr: v4(54),
                resp_port: 1812,
                proto: 17,
                start_time: 99,
                duration: 100,
                orig_pkts: 101,
                resp_pkts: 102,
                orig_l2_bytes: 103,
                resp_l2_bytes: 104,
                id: 105,
                code: 1,
                resp_code: 2,
                auth: s("auth"),
                resp_auth: s("resp-auth"),
                user_name: vec![b'u'],
                user_passwd: RADIUS_USER_PASSWD.to_vec(),
                chap_passwd: RADIUS_CHAP_PASSWD.to_vec(),
                nas_ip: v4(55),
                nas_port: 106,
                state: vec![1],
                nas_id: vec![2],
                nas_port_type: 15,
                message: s("accepted"),
                origin: origin(18),
            }),
            RawEventBody::MalformedDns(MalformedDns {
                orig_addr: v4(56),
                orig_port: 50014,
                resp_addr: v4(57),
                resp_port: 53,
                proto: 17,
                start_time: 107,
                duration: 108,
                orig_pkts: 109,
                resp_pkts: 110,
                orig_l2_bytes: 111,
                resp_l2_bytes: 112,
                trans_id: 113,
                flags: 0x8180,
                question_count: 1,
                answer_count: 2,
                authority_count: 3,
                additional_count: 4,
                query_count: 5,
                resp_count: 6,
                query_bytes: 114,
                resp_bytes: 115,
                query_body: vec![vec![1, 2], vec![3]],
                resp_body: vec![vec![4], vec![5, 6]],
                origin: origin(19),
            }),
            RawEventBody::Icmp(Icmp {
                orig_addr: v4(58),
                resp_addr: v6(59),
                proto: 1,
                start_time: 116,
                duration: 117,
                orig_pkts: 118,
                resp_pkts: 119,
                orig_l2_bytes: 120,
                resp_l2_bytes: 121,
                icmp_type: 8,
                icmp_code: 0,
                id: 122,
                seq_num: 123,
                data_len: 3,
                payload: vec![1, 2, 3],
                origin: origin(20),
            }),
            RawEventBody::ProcessCreate(ProcessCreate {
                agent_name: s("agent"),
                agent_id: s("agent-1"),
                process_guid: s("guid"),
                process_id: 1001,
                image: s("C:\\a.exe"),
                file_version: s("1.0"),
                description: s("desc"),
                product: s("product"),
                company: s("company"),
                original_file_name: s("a.exe"),
                command_line: s(PROCESS_COMMAND_LINE),
                current_directory: s("C:\\"),
                user: s("user"),
                logon_guid: s("logon-guid"),
                // The full logon ID does not fit in `u32`.
                logon_id: u32::MAX,
                terminal_session_id: 1,
                integrity_level: s("High"),
                hashes: strings("hash"),
                parent_process_guid: s("parent-guid"),
                parent_process_id: 1003,
                parent_image: s("C:\\parent.exe"),
                parent_command_line: s(PARENT_COMMAND_LINE),
                parent_user: s("parent-user"),
                endpoint: Some(endpoint_header(1)),
                logon_id_full: Some(0x0000_0001_0000_03ea),
            }),
            RawEventBody::FileCreateTime(FileCreateTime {
                agent_name: s("agent"),
                agent_id: s("agent-2"),
                process_guid: s("guid"),
                process_id: 1004,
                image: s("C:\\b.exe"),
                target_filename: s("C:\\t.txt"),
                creation_utc_time: 124,
                previous_creation_utc_time: 125,
                user: s("user"),
                endpoint: Some(endpoint_header(2)),
            }),
            RawEventBody::NetworkConnect(NetworkConnect {
                agent_name: s("agent"),
                agent_id: s("agent-3"),
                process_guid: s("guid"),
                process_id: 1005,
                image: s("C:\\c.exe"),
                user: s("user"),
                protocol: s("tcp"),
                initiated: true,
                source_is_ipv6: false,
                source_ip: v4(60),
                source_hostname: s("src"),
                source_port: 50015,
                source_port_name: s("src-port"),
                destination_is_ipv6: true,
                destination_ip: v6(61),
                destination_hostname: s("dst"),
                destination_port: 443,
                destination_port_name: s("https"),
                endpoint: Some(endpoint_header(3)),
            }),
            RawEventBody::ProcessTerminate(ProcessTerminate {
                agent_name: s("agent"),
                agent_id: s("agent-4"),
                process_guid: s("guid"),
                process_id: 1006,
                image: s("C:\\d.exe"),
                user: s("user"),
                endpoint: Some(endpoint_header(4)),
            }),
            RawEventBody::ImageLoad(ImageLoad {
                agent_name: s("agent"),
                agent_id: s("agent-5"),
                process_guid: s("guid"),
                process_id: 1007,
                image: s("C:\\e.exe"),
                image_loaded: s("C:\\e.dll"),
                file_version: s("2.0"),
                description: s("desc"),
                product: s("product"),
                company: s("company"),
                original_file_name: s("e.dll"),
                hashes: strings("hash"),
                signed: true,
                signature: s("signer"),
                signature_status: s("Valid"),
                user: s("user"),
                endpoint: Some(endpoint_header(5)),
            }),
            RawEventBody::FileCreate(FileCreate {
                agent_name: s("agent"),
                agent_id: s("agent-6"),
                process_guid: s("guid"),
                process_id: 1008,
                image: s("C:\\f.exe"),
                target_filename: s("C:\\f.txt"),
                creation_utc_time: 126,
                user: s("user"),
                endpoint: Some(endpoint_header(6)),
            }),
            RawEventBody::RegistryValueSet(RegistryValueSet {
                agent_name: s("agent"),
                agent_id: s("agent-7"),
                event_type: s("SetValue"),
                process_guid: s("guid"),
                process_id: 1009,
                image: s("C:\\g.exe"),
                target_object: s(
                    "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\DefaultPassword",
                ),
                details: s(REGISTRY_DETAILS),
                user: s("user"),
                endpoint: Some(endpoint_header(7)),
            }),
            RawEventBody::RegistryKeyRename(RegistryKeyRename {
                agent_name: s("agent"),
                agent_id: s("agent-8"),
                event_type: s("RenameKey"),
                process_guid: s("guid"),
                process_id: 1010,
                image: s("C:\\h.exe"),
                target_object: s("HKLM\\Old"),
                new_name: s("HKLM\\New"),
                user: s("user"),
                endpoint: Some(endpoint_header(8)),
            }),
            RawEventBody::FileCreateStreamHash(FileCreateStreamHash {
                agent_name: s("agent"),
                agent_id: s("agent-9"),
                process_guid: s("guid"),
                process_id: 1011,
                image: s("C:\\i.exe"),
                target_filename: s("C:\\i.txt:Zone.Identifier"),
                creation_utc_time: 127,
                hash: strings("hash"),
                contents: s(STREAM_CONTENTS),
                user: s("user"),
                endpoint: Some(endpoint_header(9)),
            }),
            RawEventBody::PipeEvent(PipeEvent {
                agent_name: s("agent"),
                agent_id: s("agent-10"),
                event_type: s("CreatePipe"),
                process_guid: s("guid"),
                process_id: 1012,
                pipe_name: s("\\pipe"),
                image: s("C:\\j.exe"),
                user: s("user"),
                endpoint: Some(endpoint_header(10)),
            }),
            RawEventBody::DnsQuery(DnsQuery {
                agent_name: s("agent"),
                agent_id: s("agent-11"),
                process_guid: s("guid"),
                process_id: 1013,
                query_name: s("example.com"),
                query_status: 9003,
                query_results: strings("result"),
                image: s("C:\\k.exe"),
                user: s("user"),
                endpoint: Some(endpoint_header(11)),
            }),
            RawEventBody::FileDelete(FileDelete {
                agent_name: s("agent"),
                agent_id: s("agent-12"),
                process_guid: s("guid"),
                process_id: 1014,
                user: s("user"),
                image: s("C:\\l.exe"),
                target_filename: s("C:\\l.txt"),
                hashes: strings("hash"),
                is_executable: true,
                archived: true,
                endpoint: Some(endpoint_header(12)),
            }),
            RawEventBody::ProcessTamper(ProcessTamper {
                agent_name: s("agent"),
                agent_id: s("agent-13"),
                process_guid: s("guid"),
                process_id: 1015,
                image: s("C:\\m.exe"),
                tamper_type: s("Image is replaced"),
                user: s("user"),
                endpoint: Some(endpoint_header(13)),
            }),
            RawEventBody::FileDeleteDetected(FileDeleteDetected {
                agent_name: s("agent"),
                agent_id: s("agent-14"),
                process_guid: s("guid"),
                process_id: 1016,
                user: s("user"),
                image: s("C:\\n.exe"),
                target_filename: s("C:\\n.txt"),
                hashes: strings("hash"),
                is_executable: true,
                endpoint: Some(endpoint_header(14)),
            }),
            RawEventBody::Netflow5(Netflow5 {
                src_addr: v4(62),
                dst_addr: v4(63),
                next_hop: v4(64),
                input: 1,
                output: 2,
                d_pkts: 3,
                d_octets: 4,
                first: 5,
                last: 6,
                src_port: 7,
                dst_port: 8,
                tcp_flags: 0x12,
                prot: 6,
                tos: 0x10,
                src_as: 9,
                dst_as: 10,
                src_mask: 24,
                dst_mask: 16,
                sequence: 11,
                engine_type: 1,
                engine_id: 2,
                sampling_mode: 1,
                sampling_rate: 100,
            }),
            RawEventBody::Netflow9(Netflow9 {
                sequence: 12,
                source_id: 13,
                template_id: 256,
                orig_addr: v4(65),
                orig_port: 50016,
                resp_addr: v6(66),
                resp_port: 53,
                proto: 17,
                contents: s("contents"),
            }),
            RawEventBody::DriverLoad(DriverLoad {
                agent_name: s("agent"),
                agent_id: s("agent-15"),
                image_loaded: s("C:\\Windows\\System32\\drivers\\o.sys"),
                hashes: strings("hash"),
                signed: true,
                signature: s("signer"),
                signature_status: s("Valid"),
                endpoint: Some(endpoint_header(15)),
            }),
            RawEventBody::CreateRemoteThread(CreateRemoteThread {
                agent_name: s("agent"),
                agent_id: s("agent-16"),
                source_process_guid: s("source-guid"),
                source_process_id: 1017,
                source_image: s("C:\\p.exe"),
                target_process_guid: s("target-guid"),
                target_process_id: 1018,
                target_image: s("C:\\q.exe"),
                new_thread_id: 1019,
                start_address: s("0x7FF600001000"),
                start_module: s("C:\\q.dll"),
                start_function: s("start"),
                source_user: s("source-user"),
                target_user: s("target-user"),
                endpoint: Some(endpoint_header(16)),
            }),
            RawEventBody::RawAccessRead(RawAccessRead {
                agent_name: s("agent"),
                agent_id: s("agent-17"),
                process_guid: s("guid"),
                process_id: 1020,
                image: s("C:\\r.exe"),
                device: s("\\Device\\HarddiskVolume1"),
                user: s("user"),
                endpoint: Some(endpoint_header(17)),
            }),
            RawEventBody::ProcessAccess(ProcessAccess {
                agent_name: s("agent"),
                agent_id: s("agent-18"),
                source_process_guid: s("source-guid"),
                source_process_id: 1021,
                source_thread_id: 1022,
                source_image: s("C:\\s.exe"),
                target_process_guid: s("target-guid"),
                target_process_id: 1023,
                target_image: s("C:\\Windows\\System32\\lsass.exe"),
                granted_access: 0x1010,
                call_trace: s("C:\\Windows\\SYSTEM32\\ntdll.dll+9d4c4"),
                source_user: s("source-user"),
                target_user: s("target-user"),
                endpoint: Some(endpoint_header(18)),
            }),
            RawEventBody::RegistryObjectAddDel(RegistryObjectAddDel {
                agent_name: s("agent"),
                agent_id: s("agent-19"),
                event_type: s("CreateKey"),
                process_guid: s("guid"),
                process_id: 1024,
                image: s("C:\\t.exe"),
                target_object: s("HKLM\\Added"),
                user: s("user"),
                endpoint: Some(endpoint_header(19)),
            }),
            RawEventBody::WindowsEventLog(WindowsEventLog {
                channel: Some(s("Security")),
                provider: Some(s("Microsoft-Windows-Security-Auditing")),
                event_id: Some(4625),
                version: Some(0),
                level: Some(0),
                task: Some(12544),
                opcode: Some(0),
                keywords: Some(0x8010_0000_0000_0000),
                record_id: Some(u64::MAX),
                computer: Some(s("host-20")),
                user_sid: Some(s("S-1-5-18")),
                event_data: Some(vec![
                    EventData {
                        name: Some(s("TargetUserName")),
                        value: s(EVENT_DATA_VALUE),
                    },
                    EventData {
                        name: None,
                        value: s(UNNAMED_EVENT_DATA_VALUE),
                    },
                ]),
                user_data_xml: Some(s(USER_DATA_XML)),
                endpoint: endpoint_header(20),
            }),
            RawEventBody::Journald(Journald {
                fields: Some(vec![
                    LogField {
                        name: s("MESSAGE"),
                        value: LogValue::Text(s(JOURNALD_TEXT)),
                    },
                    LogField {
                        name: s("_CMDLINE"),
                        value: LogValue::Bytes(JOURNALD_BYTES.to_vec()),
                    },
                ]),
                endpoint: endpoint_header(21),
            }),
            RawEventBody::Auditd(Auditd {
                serial: Some(1025),
                records: Some(vec![
                    AuditRecord {
                        record_type: s("EXECVE"),
                        fields: vec![LogField {
                            name: s("a1"),
                            value: LogValue::Text(s(AUDITD_TEXT)),
                        }],
                    },
                    AuditRecord {
                        record_type: s("PROCTITLE"),
                        fields: vec![LogField {
                            name: s("proctitle"),
                            value: LogValue::Bytes(AUDITD_BYTES.to_vec()),
                        }],
                    },
                ]),
                endpoint: endpoint_header(22),
            }),
            RawEventBody::Arp(arp()),
            RawEventBody::SysmonServiceStateChange(SysmonServiceStateChange {
                agent_name: s("sysmon-service-agent"),
                agent_id: s("sysmon-service-id"),
                state: s("Started"),
                version: s("15.15"),
                schema_version: s("4.90"),
                endpoint: Some(endpoint_header(23)),
            }),
            RawEventBody::SysmonConfigChange(SysmonConfigChange {
                agent_name: s("sysmon-config-agent"),
                agent_id: s("sysmon-config-id"),
                configuration: s("sysmon.xml"),
                configuration_file_hash: s("SHA256=config-hash"),
                endpoint: Some(endpoint_header(24)),
            }),
            RawEventBody::SysmonError(SysmonError {
                agent_name: s("sysmon-error-agent"),
                agent_id: s("sysmon-error-id"),
                id: s("error-id"),
                description: s("error-description"),
                endpoint: Some(endpoint_header(25)),
            }),
            RawEventBody::Amsi(Amsi {
                app_name: s("PowerShell"),
                app_family: s("script"),
                content_name: Some(s("amsi-content-name-secret")),
                session: Some(0x1_0000_0001),
                process_id: Some(1234),
                process_start_time: Some(-1_700_000_000_000_000_000),
                process_image: Some(s("powershell.exe")),
                user_sid: Some(s("S-1-5-21")),
                content_state: s("captured"),
                content_text: Some(s("amsi-content-text-secret")),
                content_bytes: Some(b"amsi-content-bytes-secret".to_vec()),
                original_size: 4096,
                truncated: true,
                content_sha256: s("content-sha256"),
                stored_sha256: Some(s("stored-sha256")),
                suppressed_count: Some(13),
                provider_dropped: 17,
                endpoint: endpoint_header(26),
            }),
            RawEventBody::Etw(Etw {
                provider: s("etw-provider"),
                provider_guid: Uuid::from_bytes([0x12; 16]),
                event_id: 513,
                version: 2,
                level: 3,
                opcode: 4,
                task: 1025,
                keywords: 0x1_0000_0002,
                process_id: 5678,
                thread_id: 9012,
                process_start_time: Some(1_700_000_000_000_000_001),
                process_image: Some(s("etw.exe")),
                properties: vec![
                    LogField {
                        name: s("CommandLine"),
                        value: LogValue::Text(s("etw-text-secret")),
                    },
                    LogField {
                        name: s("Payload"),
                        value: LogValue::Bytes(b"etw-bytes-secret".to_vec()),
                    },
                ],
                endpoint: endpoint_header(27),
            }),
            RawEventBody::EndpointVerdict(verdict()),
        ];
        bodies.extend(macos_bodies());
        bodies
    }

    #[test]
    fn debug_redacts_credentials() {
        let secrets = [
            format!("{HTTP_PASSWORD:?}"),
            format!("{HTTP_COOKIE:?}"),
            format!("{HTTP_URI:?}"),
            format!("{HTTP_REFERER:?}"),
            format!("{:?}", HTTP_BODY.to_vec()),
            format!("{FTP_PASSWORD:?}"),
            format!("{LDAP_ARGUMENT:?}"),
            format!("{:?}", DHCP_AUTH_TOKEN.to_vec()),
            format!("{REGISTRY_DETAILS:?}"),
            format!("{:?}", RADIUS_USER_PASSWD.to_vec()),
            format!("{:?}", RADIUS_CHAP_PASSWD.to_vec()),
            format!("{PROCESS_COMMAND_LINE:?}"),
            format!("{PARENT_COMMAND_LINE:?}"),
            format!("{STREAM_CONTENTS:?}"),
            format!("{EVENT_DATA_VALUE:?}"),
            format!("{UNNAMED_EVENT_DATA_VALUE:?}"),
            format!("{USER_DATA_XML:?}"),
            format!("{JOURNALD_TEXT:?}"),
            format!("{:?}", JOURNALD_BYTES.to_vec()),
            format!("{AUDITD_TEXT:?}"),
            format!("{:?}", AUDITD_BYTES.to_vec()),
            format!("{:?}", "amsi-content-name-secret"),
            format!("{:?}", "amsi-content-text-secret"),
            format!("{:?}", b"amsi-content-bytes-secret".to_vec()),
            format!("{:?}", "etw-text-secret"),
            format!("{:?}", b"etw-bytes-secret".to_vec()),
            format!("{MACOS_COMMAND_LINE:?}"),
            format!("{MACOS_ARGUMENT:?}"),
            format!("{MACOS_PARENT_COMMAND_LINE:?}"),
            format!("{:?}", "macos-field-1-secret"),
            format!("{:?}", "macos-field-2-secret"),
            format!("{:?}", "macos-field-3-secret"),
        ];
        for body in bodies_with_and_without_endpoint()
            .into_iter()
            .chain(network_bodies_with_unknown_values())
        {
            let rendered = format!("{body:?}");
            for secret in &secrets {
                assert!(!rendered.contains(secret.as_str()), "{rendered}");
            }
            let (has_credentials, kept) = match &body {
                RawEventBody::Http(_) => (true, r#"username: "user""#),
                RawEventBody::Ftp(_) => (true, r#"user: "anonymous""#),
                RawEventBody::Ldap(_) => (true, r#"object: ["cn=admin-1", "cn=admin-2"]"#),
                RawEventBody::Dhcp(_) => (true, "client_id: [7, 6, 5]"),
                RawEventBody::Radius(_) => (true, "user_name: [117]"),
                RawEventBody::ProcessCreate(_) => (true, r#"parent_image: "C:\\parent.exe""#),
                RawEventBody::RegistryValueSet(_) => (true, r#"event_type: "SetValue""#),
                RawEventBody::FileCreateStreamHash(_) => {
                    (true, r#"target_filename: "C:\\i.txt:Zone.Identifier""#)
                }
                RawEventBody::WindowsEventLog(_) => (
                    true,
                    r#"event_data: Some([EventData { name: Some("TargetUserName"), value: "<redacted>" }, EventData { name: None, value: "<redacted>" }]), user_data_xml: "<redacted>""#,
                ),
                RawEventBody::Journald(_) => (
                    true,
                    r#"fields: Some([LogField { name: "MESSAGE", value: "<redacted>" }, LogField { name: "_CMDLINE", value: "<redacted>" }])"#,
                ),
                RawEventBody::Auditd(_) => (
                    true,
                    r#"records: Some([AuditRecord { record_type: "EXECVE", fields: [LogField { name: "a1", value: "<redacted>" }] }, AuditRecord { record_type: "PROCTITLE", fields: [LogField { name: "proctitle", value: "<redacted>" }] }])"#,
                ),
                RawEventBody::Amsi(_) => (true, r#"app_name: "PowerShell""#),
                RawEventBody::Etw(body) => {
                    (!body.properties.is_empty(), r#"provider: "etw-provider""#)
                }
                RawEventBody::MacosProcessExec(_) => (true, r#"action: ""#),
                RawEventBody::MacosEvent(body) => (!body.fields.is_empty(), "senta_kind: "),
                _ => (false, ""),
            };
            assert_eq!(rendered.contains(REDACTED), has_credentials, "{rendered}");
            assert!(rendered.contains(kept), "{rendered}");
        }
    }

    #[test]
    fn debug_redacts_log_values_and_keeps_names() {
        let event_data = EventData {
            name: Some(s("TargetUserName")),
            value: s(EVENT_DATA_VALUE),
        };
        assert_eq!(
            format!("{event_data:?}"),
            r#"EventData { name: Some("TargetUserName"), value: "<redacted>" }"#
        );
        for (value, secret) in [
            (
                LogValue::Text(s(JOURNALD_TEXT)),
                format!("{JOURNALD_TEXT:?}"),
            ),
            (
                LogValue::Bytes(JOURNALD_BYTES.to_vec()),
                format!("{:?}", JOURNALD_BYTES.to_vec()),
            ),
        ] {
            let field = LogField {
                name: s("MESSAGE"),
                value,
            };
            for rendered in [format!("{field:?}"), format!("{field:#?}")] {
                assert!(!rendered.contains(&secret), "{rendered}");
                assert!(rendered.contains(REDACTED), "{rendered}");
                assert!(rendered.contains(r#""MESSAGE""#), "{rendered}");
            }
        }
        // `LogValue` itself is derived, and prints its value.
        assert_eq!(
            format!("{:?}", LogValue::Text(s("plain"))),
            r#"Text("plain")"#
        );
    }

    #[test]
    fn debug_prints_endpoint_header_and_full_logon_id() {
        let header = endpoint_header(1);
        let header_debug = format!("{header:?}");
        assert!(
            header_debug.contains("endpoint_id: 0b1c2d3e-4f50-4172-8394-a5b6c7d8e901"),
            "{header_debug}"
        );
        for body in bodies() {
            let rendered = format!("{body:?}");
            match &body {
                RawEventBody::ProcessCreate(_) => {
                    assert!(
                        rendered.contains(&format!(
                            "parent_user: \"parent-user\", endpoint: Some({header_debug}), \
                             logon_id_full: Some(4294968298) }}"
                        )),
                        "{rendered}"
                    );
                }
                RawEventBody::RegistryValueSet(_) | RawEventBody::FileCreateStreamHash(_) => {
                    assert!(rendered.contains("endpoint: Some(EndpointHeader {"));
                }
                _ => {}
            }
        }
        let RawEventBody::ProcessCreate(stripped) = without_endpoint(
            bodies()
                .into_iter()
                .find(|body| matches!(body, RawEventBody::ProcessCreate(_)))
                .expect("bodies() has a ProcessCreate body"),
        ) else {
            unreachable!("without_endpoint keeps the variant");
        };
        let rendered = format!("{stripped:?}");
        assert!(
            rendered.ends_with("endpoint: None, logon_id_full: None }"),
            "{rendered}"
        );
    }

    #[test]
    fn http_debug_prints_request_headers_as_derived() {
        let RawEventBody::Http(http) = bodies()
            .into_iter()
            .find(|body| matches!(body, RawEventBody::Http(_)))
            .expect("bodies() has an Http body")
        else {
            unreachable!("the Http body was found");
        };
        let rendered = format!("{http:?}");
        let expected = format!(
            "body: {REDACTED:?}, state: \"done\", \
             request_header_names: {:?}, accept: {:?}, connection: {:?}, \
             accept_encoding: {:?}, accept_language: {:?}, pragma: {:?}, \
             file_sha256: {:?}, omitted_files: 300, origin: {:?} }}",
            http.request_header_names,
            http.accept,
            http.connection,
            http.accept_encoding,
            http.accept_language,
            http.pragma,
            http.file_sha256,
            http.origin,
        );
        assert!(rendered.ends_with(&expected), "{rendered}");
        let pretty = format!("{http:#?}");
        for secret in [HTTP_URI, HTTP_REFERER, HTTP_PASSWORD, HTTP_COOKIE] {
            assert!(!rendered.contains(secret), "{rendered}");
            assert!(!pretty.contains(secret), "{pretty}");
        }
        let body = format!("{:?}", HTTP_BODY.to_vec());
        assert!(!rendered.contains(&body), "{rendered}");
        assert_eq!(rendered.matches(REDACTED).count(), 5, "{rendered}");
    }

    #[test]
    fn debug_of_network_bodies_prints_the_new_fields() {
        let mut checked = 0;
        for body in network_bodies() {
            let rendered = format!("{body:?}");
            let (tail, redacted) = match &body {
                RawEventBody::Http(body) => (
                    format!(
                        ", file_sha256: {:?}, omitted_files: 300, origin: {:?} }})",
                        body.file_sha256, body.origin
                    ),
                    5,
                ),
                RawEventBody::Ftp(body) => (
                    format!(
                        ", commands: {:?}, part: 2, origin: {:?} }})",
                        body.commands, body.origin
                    ),
                    1,
                ),
                RawEventBody::Ldap(body) => (
                    format!(
                        ", times: {:?}, omitted_operations: 8, origin: {:?} }})",
                        body.times, body.origin
                    ),
                    1,
                ),
                RawEventBody::DceRpc(body) => (
                    format!(
                        ", request: {:?}, omitted_contexts: 3, omitted_requests: 70000, \
                         pipe: {:?}, session_id: {}, fid: {:?}, server_guid: {:?}, origin: {:?} }})",
                        body.request,
                        body.pipe,
                        body.session_id,
                        body.fid,
                        body.server_guid,
                        body.origin
                    ),
                    0,
                ),
                RawEventBody::Mqtt(body) => (
                    format!(
                        ", suback_reason: {:?}, omitted_subscriptions: 6, origin: {:?} }})",
                        body.suback_reason, body.origin
                    ),
                    0,
                ),
                RawEventBody::Nfs(body) => (
                    format!(
                        ", write_files: {:?}, part: 4, origin: {:?} }})",
                        body.write_files, body.origin
                    ),
                    0,
                ),
                RawEventBody::Dhcp(body) => (format!(", origin: {:?} }})", body.origin), 1),
                RawEventBody::Radius(body) => (format!(", origin: {:?} }})", body.origin), 2),
                _ => continue,
            };
            assert!(rendered.ends_with(&tail), "{rendered}");
            assert_eq!(rendered.matches(REDACTED).count(), redacted, "{rendered}");
            if let RawEventBody::Ftp(_) = &body {
                assert!(
                    rendered.contains(&format!(
                        "time: 1700000000000000101, file_sha256: {:?}, user: \"ftp-user-1\" }}",
                        "40".repeat(32)
                    )),
                    "{rendered}"
                );
            }
            checked += 1;
        }
        assert_eq!(checked, 8);
    }
}

/// Maps giganto-client 0.44.0's host header, Sysmon, log, endpoint verdict,
/// host state, network and macOS structs to their copies here; the module
/// documentation says which release each copy follows. Every conversion
/// destructures without `..` and every enum match has no wildcard, so a field
/// or variant giganto-client adds, removes, renames or retypes fails to compile
/// here. The fields that the `Kerberos`, `Ftp`, `Dhcp` and `Radius` copies leave out
/// are listed by name.
#[cfg(test)]
pub(super) mod giganto_field_mapping {
    use std::fmt::Debug;

    use giganto_client::ingest::{
        endpoint as g_endpoint, host_state as g_host_state, log as g_log, macos as g_macos,
        network as g_network, sysmon as g_sysmon,
    };
    use serde::{Serialize, de::DeserializeOwned};

    use super::super::RawEventBody;
    use super::tests::{
        bodies, bodies_with_and_without_endpoint, endpoint_header, network_bodies,
        network_bodies_with_unknown_values,
    };
    use super::*;

    fn dns_question(value: g_network::DnsQuestion) -> DnsQuestion {
        let g_network::DnsQuestion {
            name,
            qtype,
            qclass,
        } = value;
        DnsQuestion {
            name,
            qtype,
            qclass,
        }
    }

    fn dns_record(value: g_network::DnsResourceRecord) -> DnsResourceRecord {
        let g_network::DnsResourceRecord {
            name,
            rtype,
            class,
            ttl,
            data,
        } = value;
        DnsResourceRecord {
            name,
            rtype,
            class,
            ttl,
            data: dns_data(data),
        }
    }

    fn dns_edns_option(value: g_network::DnsEdnsOption) -> DnsEdnsOption {
        let g_network::DnsEdnsOption { code, data } = value;
        DnsEdnsOption { code, data }
    }

    fn dns_edns(value: g_network::DnsEdns) -> DnsEdns {
        let g_network::DnsEdns {
            udp_payload_size,
            extended_rcode,
            version,
            dnssec_ok,
            options,
        } = value;
        DnsEdns {
            udp_payload_size,
            extended_rcode,
            version,
            dnssec_ok,
            options: options.into_iter().map(dns_edns_option).collect(),
        }
    }

    fn dns(value: g_network::Dns) -> Dns {
        let g_network::Dns {
            orig_addr,
            orig_port,
            resp_addr,
            resp_port,
            proto,
            start_time,
            duration,
            orig_pkts,
            resp_pkts,
            orig_l2_bytes,
            resp_l2_bytes,
            query,
            trans_id,
            rtt,
            qclass,
            qtype,
            rcode,
            aa_flag,
            tc_flag,
            rd_flag,
            ra_flag,
            ad_flag,
            cd_flag,
            answers,
            authorities,
            additionals,
            edns,
            origin,
        } = value;
        Dns {
            orig_addr,
            orig_port,
            resp_addr,
            resp_port,
            proto,
            start_time,
            duration,
            orig_pkts,
            resp_pkts,
            orig_l2_bytes,
            resp_l2_bytes,
            query,
            trans_id,
            rtt,
            qclass,
            qtype,
            rcode,
            aa_flag,
            tc_flag,
            rd_flag,
            ra_flag,
            ad_flag,
            cd_flag,
            answers: answers.into_iter().map(dns_record).collect(),
            authorities: authorities.into_iter().map(dns_record).collect(),
            additionals: additionals.into_iter().map(dns_record).collect(),
            edns: edns.map(dns_edns),
            origin: capture_origin(origin),
        }
    }

    fn dns_data(value: g_network::DnsRecordData) -> DnsRecordData {
        match value {
            g_network::DnsRecordData::Address(value) => DnsRecordData::Address(value),
            g_network::DnsRecordData::Name(value) => DnsRecordData::Name(value),
            g_network::DnsRecordData::Mx {
                preference,
                exchange,
            } => DnsRecordData::Mx {
                preference,
                exchange,
            },
            g_network::DnsRecordData::Srv {
                priority,
                weight,
                port,
                target,
            } => DnsRecordData::Srv {
                priority,
                weight,
                port,
                target,
            },
            g_network::DnsRecordData::Txt(value) => DnsRecordData::Txt(value),
            g_network::DnsRecordData::Soa {
                mname,
                rname,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            } => DnsRecordData::Soa {
                mname,
                rname,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            },
            g_network::DnsRecordData::Raw(value) => DnsRecordData::Raw(value),
            g_network::DnsRecordData::Text(value) => DnsRecordData::Text(value),
        }
    }

    #[test]
    fn dns_maps_every_field_and_variant() {
        assert_maps(
            &DnsQuestion {
                name: "Question.Example".to_string(),
                qtype: 28,
                qclass: 0x8001,
            },
            dns_question,
        );
        for copy in super::tests::dns_variants() {
            assert_maps(&copy, dns);
            let upstream: g_network::Dns =
                serde_json::from_value(serde_json::to_value(&copy).expect("serializes"))
                    .expect("upstream reads DNS");
            assert_eq!(copy.answer_texts(), upstream.answer_texts());
            assert_eq!(copy.answer_ttls(), upstream.answer_ttls());
            for record in copy
                .answers
                .iter()
                .chain(&copy.authorities)
                .chain(&copy.additionals)
            {
                assert_maps(record, dns_record);
                assert_maps(&record.data, dns_data);
                let upstream: g_network::DnsRecordData =
                    serde_json::from_value(serde_json::to_value(&record.data).expect("serializes"))
                        .expect("upstream reads record data");
                assert_eq!(record.data.to_string(), upstream.to_string());
            }
            if let Some(edns) = &copy.edns {
                assert_maps(edns, dns_edns);
                for option in &edns.options {
                    assert_maps(option, dns_edns_option);
                }
            }
        }
    }

    fn capture_origin(value: g_network::CaptureOrigin) -> CaptureOrigin {
        let g_network::CaptureOrigin {
            input_port,
            channel_vlan,
            vlan,
        } = value;
        CaptureOrigin {
            input_port,
            channel_vlan,
            vlan,
        }
    }

    fn arp(value: g_network::Arp) -> Arp {
        let g_network::Arp {
            start_time,
            op,
            sender_mac,
            sender_ip,
            target_mac,
            target_ip,
            eth_src_mac,
            eth_dst_mac,
            gratuitous,
            origin,
        } = value;
        Arp {
            start_time,
            op,
            sender_mac,
            sender_ip,
            target_mac,
            target_ip,
            eth_src_mac,
            eth_dst_mac,
            gratuitous,
            origin: capture_origin(origin),
        }
    }

    fn icmp(value: g_network::Icmp) -> Icmp {
        let g_network::Icmp {
            orig_addr,
            resp_addr,
            proto,
            start_time,
            duration,
            orig_pkts,
            resp_pkts,
            orig_l2_bytes,
            resp_l2_bytes,
            icmp_type,
            icmp_code,
            id,
            seq_num,
            data_len,
            payload,
            origin,
        } = value;
        Icmp {
            orig_addr,
            resp_addr,
            proto,
            start_time,
            duration,
            orig_pkts,
            resp_pkts,
            orig_l2_bytes,
            resp_l2_bytes,
            icmp_type,
            icmp_code,
            id,
            seq_num,
            data_len,
            payload,
            origin: capture_origin(origin),
        }
    }

    // Takes its value to fit `assert_maps`'s `fn(G) -> T`; every field is `Copy`.
    #[allow(clippy::needless_pass_by_value)]
    fn dce_rpc_context(value: g_network::DceRpcContext) -> DceRpcContext {
        let g_network::DceRpcContext {
            id,
            abstract_syntax,
            abstract_major,
            abstract_minor,
            transfer_syntax,
            transfer_major,
            transfer_minor,
            acceptance,
            reason,
        } = value;
        DceRpcContext {
            id,
            abstract_syntax,
            abstract_major,
            abstract_minor,
            transfer_syntax,
            transfer_major,
            transfer_minor,
            acceptance,
            reason,
        }
    }

    fn ftp_command(value: g_network::FtpCommand) -> FtpCommand {
        let g_network::FtpCommand {
            command,
            reply_code,
            reply_msg,
            data_passive,
            data_orig_addr,
            data_resp_addr,
            data_resp_port,
            file,
            file_size,
            file_id,
            time,
            file_sha256,
            user,
        } = value;
        FtpCommand {
            command,
            reply_code,
            reply_msg,
            data_passive,
            data_orig_addr,
            data_resp_addr,
            data_resp_port,
            file,
            file_size,
            file_id,
            time,
            file_sha256,
            user,
        }
    }

    /// Defines `$name`, converting giganto-client's network struct `$kind` to
    /// its copy: the 11 fields that open every record of a flow and the listed
    /// fields move as they are, each `nested` list through its own conversion,
    /// and `origin` through [`capture_origin`]. The fields in `leaves_out`
    /// have no copy.
    macro_rules! network {
        ($name:ident: $kind:ident {
            $($field:ident,)*
        } $(nested { $($nested:ident: $convert:ident),* })? $(leaves_out {
            $($left:ident,)*
        })?) => {
            fn $name(value: g_network::$kind) -> $kind {
                let g_network::$kind {
                    orig_addr,
                    orig_port,
                    resp_addr,
                    resp_port,
                    proto,
                    start_time,
                    duration,
                    orig_pkts,
                    resp_pkts,
                    orig_l2_bytes,
                    resp_l2_bytes,
                    $($field,)*
                    $($($nested,)*)?
                    $($($left: _,)*)?
                    origin,
                } = value;
                $kind {
                    orig_addr,
                    orig_port,
                    resp_addr,
                    resp_port,
                    proto,
                    start_time,
                    duration,
                    orig_pkts,
                    resp_pkts,
                    orig_l2_bytes,
                    resp_l2_bytes,
                    $($field,)*
                    $($($nested: $nested.into_iter().map($convert).collect(),)*)?
                    origin: capture_origin(origin),
                }
            }
        };
    }

    network!(conn: Conn {
        conn_state, service, orig_bytes, resp_bytes, continued, orig_missed_bytes,
        resp_missed_bytes,
    });
    network!(malformed_dns: MalformedDns {
        trans_id, flags, question_count, answer_count, authority_count, additional_count,
        query_count, resp_count, query_bytes, resp_bytes, query_body, resp_body,
    });
    network!(http: Http {
        method, host, uri, referer, version, user_agent, request_len, response_len, status_code,
        status_msg, username, password, cookie, content_encoding, content_type, cache_control,
        filenames, mime_types, body, state, request_header_names, accept, connection,
        accept_encoding, accept_language, pragma, file_sha256, omitted_files,
    });
    network!(rdp: Rdp {
        cookie,
    });
    network!(smtp: Smtp {
        mailfrom, date, from, to, subject, agent, state, message_sha256,
    });
    network!(ntlm: Ntlm {
        protocol, username, hostname, domainname, success,
    });
    network!(kerberos: Kerberos {
        client_time, server_time, error_code, client_realm, cname_type, cname, realm,
        sname_type, sname,
    } leaves_out {
        msg_type, preauth, req_etypes, enc_part_etype, ticket_etype,
    });
    network!(ssh: Ssh {
        client, server, cipher_alg, mac_alg, compression_alg, kex_alg, host_key_alg,
        hassh_algorithms, hassh, hassh_server_algorithms, hassh_server, client_shka,
        server_shka,
    });
    network!(dce_rpc: DceRpc {
        request, omitted_contexts, omitted_requests, pipe, session_id, fid, server_guid,
    } nested { context: dce_rpc_context });
    network!(ftp: Ftp {
        user, password, part,
    } nested { commands: ftp_command } leaves_out { logins, omitted_logins, });
    network!(mqtt: Mqtt {
        protocol, version, client_id, connack_reason, subscribe, suback_reason,
        omitted_subscriptions,
    });
    network!(ldap: Ldap {
        message_id, version, opcode, result, diagnostic_message, object, argument, times,
        omitted_operations,
    });
    network!(tls: Tls {
        server_name, alpn_protocol, ja3, version, client_cipher_suites, client_extensions,
        cipher, extensions, ja3s, serial, subject_country, subject_org_name,
        subject_common_name, validity_not_before, validity_not_after, subject_alt_name,
        issuer_country, issuer_org_name, issuer_org_unit_name, issuer_common_name, last_alert,
        ja4,
    });
    network!(smb: Smb {
        command, path, service, file_name, file_size, resource_type, fid, create_time,
        access_time, write_time, change_time, dialect, status, session_id, tree_id, user,
        domain, desired_access, create_disposition, create_action, read_bytes, write_bytes,
        new_file_name, deleted, encrypted, continued, previous_session_id, server_guid,
        min_write_offset, set_file_size, rename_replaces, create_options, file_attributes, server_flags,
    });
    network!(nfs: Nfs {
        read_files, write_files, part,
    });
    network!(bootp: Bootp {
        op, htype, hops, xid, ciaddr, yiaddr, siaddr, giaddr, chaddr, sname, file,
    });
    network!(dhcp: Dhcp {
        msg_type, ciaddr, yiaddr, siaddr, giaddr, subnet_mask, router, domain_name_server,
        req_ip_addr, lease_time, server_id, param_req_list, message, renewal_time,
        rebinding_time, class_id, client_id_type, client_id, options,
    } leaves_out {
        xid, chaddr, src_mac, op, htype, hops, flags, sname, file, ip_ttl, option_codes,
        max_msg_size,
    });
    network!(radius: Radius {
        id, code, resp_code, auth, resp_auth, user_name, user_passwd, chap_passwd, nas_ip,
        nas_port, state, nas_id, nas_port_type, message,
    } leaves_out {
        acct_status_type, framed_ip, calling_station_id, called_station_id, nas_port_id,
        acct_session_id, acct_session_time, acct_terminate_cause, framed_ipv6_addrs,
        framed_ipv6_prefixes, framed_interface_id,
    });

    // The fields that the `Kerberos`, `Ftp`, `Dhcp` and `Radius` copies leave out, as
    // giganto-client serializes them in JSON: by name, in declaration order,
    // each with a value that is not its unknown value.
    pub(in crate::types) const FTP_LEAVES_OUT: &str =
        r#""logins":[{"time":17,"user":"ftp-user","reply_code":"530"}],"omitted_logins":3"#;
    pub(in crate::types) const KERBEROS_LEAVES_OUT: &str = r#""msg_type":11,"preauth":2,"req_etypes":[18,17,-133],"enc_part_etype":18,"ticket_etype":23"#;
    pub(in crate::types) const DHCP_LEAVES_OUT: &str = r#""xid":901,"chaddr":[1,2,3],"src_mac":[4,5,6,7,8,9],"op":2,"htype":1,"hops":3,"flags":32768,"sname":"server","file":"boot","ip_ttl":64,"option_codes":[53,54],"max_msg_size":1500"#;
    pub(in crate::types) const RADIUS_LEAVES_OUT: &str = r#""acct_status_type":1,"framed_ip":"192.0.2.250","calling_station_id":[1],"called_station_id":[2],"nas_port_id":[3],"acct_session_id":[4],"acct_session_time":902,"acct_terminate_cause":903,"framed_ipv6_addrs":["2001:db8::fa"],"framed_ipv6_prefixes":[["2001:db8:1::",48]],"framed_interface_id":[1,2,3,4,5,6,7,8]"#;

    /// Checks that `copy` maps from giganto-client's struct `G` field for
    /// field, as [`assert_maps`] does, except that `G` also has the fields of
    /// `left_out` just before `origin`.
    fn assert_maps_leaving_out<G, T>(copy: &T, left_out: &str, convert: fn(G) -> T)
    where
        G: Serialize + DeserializeOwned,
        T: Serialize + PartialEq + Debug,
    {
        const ORIGIN: &str = r#""origin":"#;
        let json = serde_json::to_string(copy).expect("serializes");
        assert_eq!(json.matches(ORIGIN).count(), 1, "{json}");
        let json = json.replace(ORIGIN, &format!("{left_out},{ORIGIN}"));
        let giganto: G = serde_json::from_str(&json).expect("giganto-client reads the copy");
        assert_eq!(serde_json::to_string(&giganto).expect("serializes"), json);
        assert_eq!(&convert(giganto), copy);
    }

    #[test]
    fn network_bodies_map_every_field() {
        let mut mapped = 0;
        for body in network_bodies()
            .into_iter()
            .chain(network_bodies_with_unknown_values())
        {
            match &body {
                RawEventBody::Conn(copy) => assert_maps(copy, conn),
                RawEventBody::Dns(copy) => assert_maps(copy, dns),
                RawEventBody::MalformedDns(copy) => assert_maps(copy, malformed_dns),
                RawEventBody::Http(copy) => assert_maps(copy, http),
                RawEventBody::Rdp(copy) => assert_maps(copy, rdp),
                RawEventBody::Smtp(copy) => assert_maps(copy, smtp),
                RawEventBody::Ntlm(copy) => assert_maps(copy, ntlm),
                RawEventBody::Kerberos(copy) => {
                    assert_maps_leaving_out(copy, KERBEROS_LEAVES_OUT, kerberos);
                }
                RawEventBody::Ssh(copy) => assert_maps(copy, ssh),
                RawEventBody::DceRpc(copy) => {
                    assert_maps(copy, dce_rpc);
                    for context in &copy.context {
                        assert_maps(context, dce_rpc_context);
                    }
                }
                RawEventBody::Ftp(copy) => {
                    assert_maps_leaving_out(copy, FTP_LEAVES_OUT, ftp);
                    for command in &copy.commands {
                        assert_maps(command, ftp_command);
                    }
                }
                RawEventBody::Mqtt(copy) => assert_maps(copy, mqtt),
                RawEventBody::Ldap(copy) => assert_maps(copy, ldap),
                RawEventBody::Tls(copy) => assert_maps(copy, tls),
                RawEventBody::Smb(copy) => assert_maps(copy, smb),
                RawEventBody::Nfs(copy) => assert_maps(copy, nfs),
                RawEventBody::Bootp(copy) => assert_maps(copy, bootp),
                RawEventBody::Dhcp(copy) => assert_maps_leaving_out(copy, DHCP_LEAVES_OUT, dhcp),
                RawEventBody::Radius(copy) => {
                    assert_maps_leaving_out(copy, RADIUS_LEAVES_OUT, radius);
                }
                RawEventBody::Icmp(copy) => assert_maps(copy, icmp),
                RawEventBody::Arp(copy) => {
                    assert_maps(copy, arp);
                    assert_maps(&copy.origin, capture_origin);
                }
                _ => unreachable!("network_bodies() has only network bodies"),
            }
            mapped += 1;
        }
        assert_eq!(mapped, 21 * 2);
    }

    #[test]
    fn arp_and_smb_variants_map_every_field() {
        for copy in super::tests::arp_variants() {
            assert_maps(&copy, arp);
        }
        for copy in super::tests::dce_rpc_variants() {
            assert_maps(&copy, dce_rpc);
        }
        for copy in super::tests::smb_variants() {
            assert_maps(&copy, smb);
        }
    }

    fn header(value: g_endpoint::EndpointHeader) -> EndpointHeader {
        let g_endpoint::EndpointHeader {
            endpoint_id,
            stream,
            seq,
            event_time,
            collected_at,
            clock_offset,
            hostname,
            ips,
            default_route_ip,
            net_state_source,
            os_family,
            os_version,
            collection_mode,
            process_key,
            schema,
        } = value;
        EndpointHeader {
            endpoint_id,
            stream,
            seq,
            event_time,
            collected_at,
            clock_offset: clock_offset.map(clock),
            hostname,
            ips,
            default_route_ip,
            net_state_source: net_state(net_state_source),
            os_family: os(os_family),
            os_version,
            collection_mode: mode(collection_mode),
            process_key,
            schema,
        }
    }

    // Takes its value like every other conversion here, so that it fits
    // `assert_maps`'s `fn(G) -> T`; its fields are all `Copy`.
    #[allow(clippy::needless_pass_by_value)]
    fn clock(value: g_endpoint::ClockOffset) -> ClockOffset {
        let g_endpoint::ClockOffset {
            offset_ms,
            uncertainty_ms,
            measured_at,
        } = value;
        ClockOffset {
            offset_ms,
            uncertainty_ms,
            measured_at,
        }
    }

    fn net_state(value: g_endpoint::NetStateSource) -> NetStateSource {
        match value {
            g_endpoint::NetStateSource::Observed => NetStateSource::Observed,
            g_endpoint::NetStateSource::Inferred => NetStateSource::Inferred,
            g_endpoint::NetStateSource::Unknown => NetStateSource::Unknown,
            g_endpoint::NetStateSource::Other(other) => NetStateSource::Other(other),
        }
    }

    fn os(value: g_endpoint::OsFamily) -> OsFamily {
        match value {
            g_endpoint::OsFamily::Windows => OsFamily::Windows,
            g_endpoint::OsFamily::Linux => OsFamily::Linux,
            g_endpoint::OsFamily::Macos => OsFamily::Macos,
            g_endpoint::OsFamily::Other(other) => OsFamily::Other(other),
        }
    }

    fn mode(value: g_endpoint::CollectionMode) -> CollectionMode {
        match value {
            g_endpoint::CollectionMode::Extended => CollectionMode::Extended,
            g_endpoint::CollectionMode::Essential => CollectionMode::Essential,
            g_endpoint::CollectionMode::Other(other) => CollectionMode::Other(other),
        }
    }

    /// Defines `$name`, converting giganto-client's Sysmon struct `$from` to
    /// its copy `$to`: the listed fields move as they are, `endpoint`
    /// through [`header`], and the optional trailing fields after it move as
    /// they are.
    macro_rules! sysmon {
        ($name:ident: $from:path => $to:ident {
            $($field:ident,)*
        } $(then { $($trailing:ident,)* })?) => {
            fn $name(value: $from) -> $to {
                let $from {
                    $($field,)*
                    endpoint,
                    $($($trailing,)*)?
                } = value;
                $to {
                    $($field,)*
                    endpoint: endpoint.map(header),
                    $($($trailing,)*)?
                }
            }
        };
    }

    sysmon!(sysmon_service_state_change: g_sysmon::SysmonServiceStateChange => SysmonServiceStateChange {
        agent_name, agent_id, state, version, schema_version,
    });
    sysmon!(sysmon_config_change: g_sysmon::SysmonConfigChange => SysmonConfigChange {
        agent_name, agent_id, configuration, configuration_file_hash,
    });
    sysmon!(sysmon_error: g_sysmon::SysmonError => SysmonError {
        agent_name, agent_id, id, description,
    });
    fn amsi(value: g_log::Amsi) -> Amsi {
        let g_log::Amsi {
            app_name,
            app_family,
            content_name,
            session,
            process_id,
            process_start_time,
            process_image,
            user_sid,
            content_state,
            content_text,
            content_bytes,
            original_size,
            truncated,
            content_sha256,
            stored_sha256,
            suppressed_count,
            provider_dropped,
            endpoint,
        } = value;
        Amsi {
            app_name,
            app_family,
            content_name,
            session,
            process_id,
            process_start_time,
            process_image,
            user_sid,
            content_state,
            content_text,
            content_bytes,
            original_size,
            truncated,
            content_sha256,
            stored_sha256,
            suppressed_count,
            provider_dropped,
            endpoint: header(endpoint),
        }
    }
    fn etw(value: g_log::Etw) -> Etw {
        let g_log::Etw {
            provider,
            provider_guid,
            event_id,
            version,
            level,
            opcode,
            task,
            keywords,
            process_id,
            thread_id,
            process_start_time,
            process_image,
            properties,
            endpoint,
        } = value;
        Etw {
            provider,
            provider_guid,
            event_id,
            version,
            level,
            opcode,
            task,
            keywords,
            process_id,
            thread_id,
            process_start_time,
            process_image,
            properties: properties.into_iter().map(log_field).collect(),
            endpoint: header(endpoint),
        }
    }

    sysmon!(process_create: g_sysmon::ProcessCreate => ProcessCreate {
        agent_name, agent_id, process_guid, process_id, image, file_version, description,
        product, company, original_file_name, command_line, current_directory, user,
        logon_guid, logon_id, terminal_session_id, integrity_level, hashes,
        parent_process_guid, parent_process_id, parent_image, parent_command_line,
        parent_user,
    } then { logon_id_full, });
    sysmon!(file_create_time: g_sysmon::FileCreationTimeChanged => FileCreateTime {
        agent_name, agent_id, process_guid, process_id, image, target_filename,
        creation_utc_time, previous_creation_utc_time, user,
    });
    sysmon!(network_connect: g_sysmon::NetworkConnection => NetworkConnect {
        agent_name, agent_id, process_guid, process_id, image, user, protocol, initiated,
        source_is_ipv6, source_ip, source_hostname, source_port, source_port_name,
        destination_is_ipv6, destination_ip, destination_hostname, destination_port,
        destination_port_name,
    });
    sysmon!(process_terminate: g_sysmon::ProcessTerminated => ProcessTerminate {
        agent_name, agent_id, process_guid, process_id, image, user,
    });
    sysmon!(image_load: g_sysmon::ImageLoaded => ImageLoad {
        agent_name, agent_id, process_guid, process_id, image, image_loaded, file_version,
        description, product, company, original_file_name, hashes, signed, signature,
        signature_status, user,
    });
    sysmon!(file_create: g_sysmon::FileCreate => FileCreate {
        agent_name, agent_id, process_guid, process_id, image, target_filename,
        creation_utc_time, user,
    });
    sysmon!(registry_value_set: g_sysmon::RegistryValueSet => RegistryValueSet {
        agent_name, agent_id, event_type, process_guid, process_id, image, target_object,
        details, user,
    });
    sysmon!(registry_key_rename: g_sysmon::RegistryKeyValueRename => RegistryKeyRename {
        agent_name, agent_id, event_type, process_guid, process_id, image, target_object,
        new_name, user,
    });
    sysmon!(file_create_stream_hash: g_sysmon::FileCreateStreamHash => FileCreateStreamHash {
        agent_name, agent_id, process_guid, process_id, image, target_filename,
        creation_utc_time, hash, contents, user,
    });
    sysmon!(pipe_event: g_sysmon::PipeEvent => PipeEvent {
        agent_name, agent_id, event_type, process_guid, process_id, pipe_name, image, user,
    });
    sysmon!(dns_query: g_sysmon::DnsEvent => DnsQuery {
        agent_name, agent_id, process_guid, process_id, query_name, query_status,
        query_results, image, user,
    });
    sysmon!(file_delete: g_sysmon::FileDelete => FileDelete {
        agent_name, agent_id, process_guid, process_id, user, image, target_filename, hashes,
        is_executable, archived,
    });
    sysmon!(process_tamper: g_sysmon::ProcessTampering => ProcessTamper {
        agent_name, agent_id, process_guid, process_id, image, tamper_type, user,
    });
    sysmon!(file_delete_detected: g_sysmon::FileDeleteDetected => FileDeleteDetected {
        agent_name, agent_id, process_guid, process_id, user, image, target_filename, hashes,
        is_executable,
    });
    sysmon!(driver_load: g_sysmon::DriverLoad => DriverLoad {
        agent_name, agent_id, image_loaded, hashes, signed, signature, signature_status,
    });
    sysmon!(create_remote_thread: g_sysmon::CreateRemoteThread => CreateRemoteThread {
        agent_name, agent_id, source_process_guid, source_process_id, source_image,
        target_process_guid, target_process_id, target_image, new_thread_id, start_address,
        start_module, start_function, source_user, target_user,
    });
    sysmon!(raw_access_read: g_sysmon::RawAccessRead => RawAccessRead {
        agent_name, agent_id, process_guid, process_id, image, device, user,
    });
    sysmon!(process_access: g_sysmon::ProcessAccess => ProcessAccess {
        agent_name, agent_id, source_process_guid, source_process_id, source_thread_id,
        source_image, target_process_guid, target_process_id, target_image, granted_access,
        call_trace, source_user, target_user,
    });
    sysmon!(registry_object_add_del: g_sysmon::RegistryObjectAddDel => RegistryObjectAddDel {
        agent_name, agent_id, event_type, process_guid, process_id, image, target_object, user,
    });

    fn windows_event_log(value: g_log::WindowsEventLog) -> WindowsEventLog {
        let g_log::WindowsEventLog {
            channel,
            provider,
            event_id,
            version,
            level,
            task,
            opcode,
            keywords,
            record_id,
            computer,
            user_sid,
            event_data: data,
            user_data_xml,
            endpoint,
        } = value;
        WindowsEventLog {
            channel,
            provider,
            event_id,
            version,
            level,
            task,
            opcode,
            keywords,
            record_id,
            computer,
            user_sid,
            event_data: data.map(|data| data.into_iter().map(event_data).collect()),
            user_data_xml,
            endpoint: header(endpoint),
        }
    }

    fn event_data(value: g_log::EventData) -> EventData {
        let g_log::EventData { name, value } = value;
        EventData { name, value }
    }

    fn journald(value: g_log::Journald) -> Journald {
        let g_log::Journald { fields, endpoint } = value;
        Journald {
            fields: fields.map(|fields| fields.into_iter().map(log_field).collect()),
            endpoint: header(endpoint),
        }
    }

    fn auditd(value: g_log::Auditd) -> Auditd {
        let g_log::Auditd {
            serial,
            records,
            endpoint,
        } = value;
        Auditd {
            serial,
            records: records.map(|records| records.into_iter().map(audit_record).collect()),
            endpoint: header(endpoint),
        }
    }

    fn audit_record(value: g_log::AuditRecord) -> AuditRecord {
        let g_log::AuditRecord {
            record_type,
            fields,
        } = value;
        AuditRecord {
            record_type,
            fields: fields.into_iter().map(log_field).collect(),
        }
    }

    fn log_field(value: g_log::LogField) -> LogField {
        let g_log::LogField { name, value } = value;
        LogField {
            name,
            value: log_value(value),
        }
    }

    fn log_value(value: g_log::LogValue) -> LogValue {
        match value {
            g_log::LogValue::Text(text) => LogValue::Text(text),
            g_log::LogValue::Bytes(bytes) => LogValue::Bytes(bytes),
        }
    }

    fn endpoint_verdict(
        value: giganto_client::ingest::endpoint_verdict::EndpointVerdict,
    ) -> EndpointVerdict {
        let giganto_client::ingest::endpoint_verdict::EndpointVerdict {
            verdict_id,
            reason,
            pack_sha256,
            pack_version,
            hog_revision,
            rule,
            matched_kind,
            matched_fields,
            value_truncated,
            dedup_key,
            process_guid,
            parent_process_guid,
            image,
            target_filename,
            sha256,
            event_record_id,
            record,
            record_truncated,
            action,
            minute,
            dropped,
            endpoint,
        } = value;
        EndpointVerdict {
            verdict_id,
            reason: verdict_reason(reason),
            pack_sha256,
            pack_version,
            hog_revision,
            rule: rule.map(verdict_rule),
            matched_kind,
            matched_fields,
            value_truncated,
            dedup_key,
            process_guid,
            parent_process_guid,
            image,
            target_filename,
            sha256,
            event_record_id,
            record: record.map(verdict_record),
            record_truncated,
            action: action.map(verdict_action),
            minute,
            dropped: dropped.into_iter().map(dropped_verdicts).collect(),
            endpoint: header(endpoint),
        }
    }
    fn verdict_rule(
        value: giganto_client::ingest::endpoint_verdict::EndpointVerdictRule,
    ) -> EndpointVerdictRule {
        let giganto_client::ingest::endpoint_verdict::EndpointVerdictRule {
            source,
            source_rule_id,
            source_version,
            title,
            severity,
            author,
            license,
            techniques,
            tactics,
        } = value;
        EndpointVerdictRule {
            source,
            source_rule_id,
            source_version,
            title,
            severity,
            author,
            license,
            techniques,
            tactics,
        }
    }
    fn dropped_verdicts(
        value: giganto_client::ingest::endpoint_verdict::DroppedVerdicts,
    ) -> DroppedVerdicts {
        let giganto_client::ingest::endpoint_verdict::DroppedVerdicts {
            source,
            source_rule_id,
            count,
        } = value;
        DroppedVerdicts {
            source,
            source_rule_id,
            count,
        }
    }
    fn verdict_reason(
        value: giganto_client::ingest::endpoint_verdict::EndpointVerdictReason,
    ) -> EndpointVerdictReason {
        match value {
            giganto_client::ingest::endpoint_verdict::EndpointVerdictReason::NotSent => {
                EndpointVerdictReason::NotSent
            }
            giganto_client::ingest::endpoint_verdict::EndpointVerdictReason::FieldsExcluded => {
                EndpointVerdictReason::FieldsExcluded
            }
            giganto_client::ingest::endpoint_verdict::EndpointVerdictReason::FieldsChanged => {
                EndpointVerdictReason::FieldsChanged
            }
            giganto_client::ingest::endpoint_verdict::EndpointVerdictReason::Summary => {
                EndpointVerdictReason::Summary
            }
            giganto_client::ingest::endpoint_verdict::EndpointVerdictReason::Other(value) => {
                EndpointVerdictReason::Other(value)
            }
        }
    }
    fn verdict_action(
        value: giganto_client::ingest::endpoint_verdict::EndpointVerdictAction,
    ) -> EndpointVerdictAction {
        match value {
            giganto_client::ingest::endpoint_verdict::EndpointVerdictAction::None => {
                EndpointVerdictAction::None
            }
            giganto_client::ingest::endpoint_verdict::EndpointVerdictAction::Other(value) => {
                EndpointVerdictAction::Other(value)
            }
        }
    }
    fn verdict_record(
        value: giganto_client::ingest::endpoint_verdict::EndpointVerdictRecord,
    ) -> EndpointVerdictRecord {
        use giganto_client::ingest::endpoint_verdict::EndpointVerdictRecord as Record;

        match value {
            Record::ProcessCreate(value) => {
                EndpointVerdictRecord::ProcessCreate(Box::new(process_create(*value)))
            }
            Record::FileCreateTime(value) => {
                EndpointVerdictRecord::FileCreateTime(Box::new(file_create_time(*value)))
            }
            Record::NetworkConnect(value) => {
                EndpointVerdictRecord::NetworkConnect(Box::new(network_connect(*value)))
            }
            Record::ProcessTerminate(value) => {
                EndpointVerdictRecord::ProcessTerminate(Box::new(process_terminate(*value)))
            }
            Record::DriverLoad(value) => {
                EndpointVerdictRecord::DriverLoad(Box::new(driver_load(*value)))
            }
            Record::ImageLoad(value) => {
                EndpointVerdictRecord::ImageLoad(Box::new(image_load(*value)))
            }
            Record::CreateRemoteThread(value) => {
                EndpointVerdictRecord::CreateRemoteThread(Box::new(create_remote_thread(*value)))
            }
            Record::RawAccessRead(value) => {
                EndpointVerdictRecord::RawAccessRead(Box::new(raw_access_read(*value)))
            }
            Record::ProcessAccess(value) => {
                EndpointVerdictRecord::ProcessAccess(Box::new(process_access(*value)))
            }
            Record::FileCreate(value) => {
                EndpointVerdictRecord::FileCreate(Box::new(file_create(*value)))
            }
            Record::RegistryObjectAddDel(value) => EndpointVerdictRecord::RegistryObjectAddDel(
                Box::new(registry_object_add_del(*value)),
            ),
            Record::RegistryValueSet(value) => {
                EndpointVerdictRecord::RegistryValueSet(Box::new(registry_value_set(*value)))
            }
            Record::RegistryKeyRename(value) => {
                EndpointVerdictRecord::RegistryKeyRename(Box::new(registry_key_rename(*value)))
            }
            Record::FileCreateStreamHash(value) => EndpointVerdictRecord::FileCreateStreamHash(
                Box::new(file_create_stream_hash(*value)),
            ),
            Record::PipeEvent(value) => {
                EndpointVerdictRecord::PipeEvent(Box::new(pipe_event(*value)))
            }
            Record::DnsQuery(value) => EndpointVerdictRecord::DnsQuery(Box::new(dns_query(*value))),
            Record::FileDelete(value) => {
                EndpointVerdictRecord::FileDelete(Box::new(file_delete(*value)))
            }
            Record::ProcessTamper(value) => {
                EndpointVerdictRecord::ProcessTamper(Box::new(process_tamper(*value)))
            }
            Record::FileDeleteDetected(value) => {
                EndpointVerdictRecord::FileDeleteDetected(Box::new(file_delete_detected(*value)))
            }
            Record::SysmonServiceStateChange(value) => {
                EndpointVerdictRecord::SysmonServiceStateChange(Box::new(
                    sysmon_service_state_change(*value),
                ))
            }
            Record::SysmonConfigChange(value) => {
                EndpointVerdictRecord::SysmonConfigChange(Box::new(sysmon_config_change(*value)))
            }
            Record::SysmonError(value) => {
                EndpointVerdictRecord::SysmonError(Box::new(sysmon_error(*value)))
            }
            Record::WindowsEventLog(value) => {
                EndpointVerdictRecord::WindowsEventLog(Box::new(windows_event_log(*value)))
            }
            Record::Journald(value) => EndpointVerdictRecord::Journald(Box::new(journald(*value))),
            Record::Auditd(value) => EndpointVerdictRecord::Auditd(Box::new(auditd(*value))),
            Record::Amsi(value) => EndpointVerdictRecord::Amsi(Box::new(amsi(*value))),
        }
    }

    /// Defines `$name`, converting giganto-client's macOS struct `$to` to its
    /// copy of the same name: the listed fields move as they are, `endpoint`
    /// through [`header`].
    macro_rules! macos {
        ($name:ident: $to:ident { $($field:ident,)* }) => {
            fn $name(value: g_macos::$to) -> $to {
                let g_macos::$to {
                    $($field,)*
                    endpoint,
                } = value;
                $to {
                    $($field,)*
                    endpoint: header(endpoint),
                }
            }
        };
    }

    macos!(macos_process_exec: MacosProcessExec {
        action, process_id, image, signing_id, team_id, platform_binary, user_id, user,
        command_line, args, args_truncated, current_directory, script_path, tty, cdhash,
        sha256, quarantined, previous_process_key, parent_process_key, parent_process_id,
        parent_image, parent_command_line, responsible_process_key, responsible_image,
    });
    macos!(macos_process_exit: MacosProcessExit {
        action, process_id, image, signing_id, team_id, platform_binary, user_id, user,
        exit_code, signal,
    });
    macos!(macos_file: MacosFile {
        action, process_id, image, signing_id, team_id, platform_binary, user_id, user,
        target_filename, previous_filename,
    });
    macos!(macos_network: MacosNetwork {
        action, flow_id, process_id, image, signing_id, team_id, platform_binary, user_id, user,
        via_process_id, via_image, protocol, initiated, local_ip, local_port, remote_ip,
        remote_port, remote_hostname, dns_query, dns_count, ended_at, bytes_in, bytes_out,
    });

    fn macos_event(value: g_macos::MacosEvent) -> MacosEvent {
        let g_macos::MacosEvent {
            senta_kind,
            event,
            process_id,
            image,
            signing_id,
            team_id,
            platform_binary,
            user_id,
            user,
            submitter_image,
            fields,
            endpoint,
        } = value;
        MacosEvent {
            senta_kind,
            event,
            process_id,
            image,
            signing_id,
            team_id,
            platform_binary,
            user_id,
            user,
            submitter_image,
            fields: fields.into_iter().map(log_field).collect(),
            endpoint: header(endpoint),
        }
    }

    /// Checks that `copy` maps from giganto-client's struct `G` field for
    /// field: the giganto-client value read from `copy`'s JSON serializes to
    /// the same JSON, so the two declare the same fields in the same order
    /// with the same serialized values, and `convert` turns it back into
    /// `copy`.
    fn assert_maps<G, T>(copy: &T, convert: fn(G) -> T)
    where
        G: Serialize + DeserializeOwned,
        T: Serialize + PartialEq + Debug,
    {
        let json = serde_json::to_string(copy).expect("serializes");
        let giganto: G = serde_json::from_str(&json).expect("giganto-client reads the copy");
        assert_eq!(
            serde_json::to_string(&giganto).expect("serializes"),
            json,
            "{copy:?}"
        );
        #[cfg(any(feature = "client", feature = "server"))]
        assert_eq!(
            bincode::serde::encode_to_vec(copy, bincode::config::standard()).expect("serializes"),
            bincode::serde::encode_to_vec(&giganto, bincode::config::standard())
                .expect("serializes"),
            "{copy:?} field and variant order",
        );
        assert_eq!(&convert(giganto), copy);
    }

    /// Checks decoding as well as encoding, including all nested evidence bodies.
    fn assert_verdict_maps(copy: &EndpointVerdict) {
        assert_maps(copy, endpoint_verdict);
        let json = serde_json::to_vec(copy).unwrap();
        assert_eq!(
            serde_json::from_slice::<EndpointVerdict>(&json).unwrap(),
            *copy
        );
        #[cfg(any(feature = "client", feature = "server"))]
        {
            let config = bincode::config::standard();
            let bytes = bincode::serde::encode_to_vec(copy, config).unwrap();
            let (decoded, used): (EndpointVerdict, usize) =
                bincode::serde::decode_from_slice(&bytes, config).unwrap();
            assert_eq!(decoded, *copy);
            assert_eq!(used, bytes.len());
            let (upstream, used): (
                giganto_client::ingest::endpoint_verdict::EndpointVerdict,
                usize,
            ) = bincode::serde::decode_from_slice(&bytes, config).unwrap();
            assert_eq!(endpoint_verdict(upstream), *copy);
            assert_eq!(used, bytes.len());
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)] // Exercises every evidence variant and verdict form.
    fn verdict_copies_and_nested_records() {
        let mut count = 0;
        for body in bodies() {
            let record = match body {
                RawEventBody::ProcessCreate(value) => {
                    EndpointVerdictRecord::ProcessCreate(Box::new(value))
                }
                RawEventBody::FileCreateTime(value) => {
                    EndpointVerdictRecord::FileCreateTime(Box::new(value))
                }
                RawEventBody::NetworkConnect(value) => {
                    EndpointVerdictRecord::NetworkConnect(Box::new(value))
                }
                RawEventBody::ProcessTerminate(value) => {
                    EndpointVerdictRecord::ProcessTerminate(Box::new(value))
                }
                RawEventBody::DriverLoad(value) => {
                    EndpointVerdictRecord::DriverLoad(Box::new(value))
                }
                RawEventBody::ImageLoad(value) => EndpointVerdictRecord::ImageLoad(Box::new(value)),
                RawEventBody::CreateRemoteThread(value) => {
                    EndpointVerdictRecord::CreateRemoteThread(Box::new(value))
                }
                RawEventBody::RawAccessRead(value) => {
                    EndpointVerdictRecord::RawAccessRead(Box::new(value))
                }
                RawEventBody::ProcessAccess(value) => {
                    EndpointVerdictRecord::ProcessAccess(Box::new(value))
                }
                RawEventBody::FileCreate(value) => {
                    EndpointVerdictRecord::FileCreate(Box::new(value))
                }
                RawEventBody::RegistryObjectAddDel(value) => {
                    EndpointVerdictRecord::RegistryObjectAddDel(Box::new(value))
                }
                RawEventBody::RegistryValueSet(value) => {
                    EndpointVerdictRecord::RegistryValueSet(Box::new(value))
                }
                RawEventBody::RegistryKeyRename(value) => {
                    EndpointVerdictRecord::RegistryKeyRename(Box::new(value))
                }
                RawEventBody::FileCreateStreamHash(value) => {
                    EndpointVerdictRecord::FileCreateStreamHash(Box::new(value))
                }
                RawEventBody::PipeEvent(value) => EndpointVerdictRecord::PipeEvent(Box::new(value)),
                RawEventBody::DnsQuery(value) => EndpointVerdictRecord::DnsQuery(Box::new(value)),
                RawEventBody::FileDelete(value) => {
                    EndpointVerdictRecord::FileDelete(Box::new(value))
                }
                RawEventBody::ProcessTamper(value) => {
                    EndpointVerdictRecord::ProcessTamper(Box::new(value))
                }
                RawEventBody::FileDeleteDetected(value) => {
                    EndpointVerdictRecord::FileDeleteDetected(Box::new(value))
                }
                RawEventBody::SysmonServiceStateChange(value) => {
                    EndpointVerdictRecord::SysmonServiceStateChange(Box::new(value))
                }
                RawEventBody::SysmonConfigChange(value) => {
                    EndpointVerdictRecord::SysmonConfigChange(Box::new(value))
                }
                RawEventBody::SysmonError(value) => {
                    EndpointVerdictRecord::SysmonError(Box::new(value))
                }
                RawEventBody::WindowsEventLog(value) => {
                    EndpointVerdictRecord::WindowsEventLog(Box::new(value))
                }
                RawEventBody::Journald(value) => EndpointVerdictRecord::Journald(Box::new(value)),
                RawEventBody::Auditd(value) => EndpointVerdictRecord::Auditd(Box::new(value)),
                RawEventBody::Amsi(value) => EndpointVerdictRecord::Amsi(Box::new(value)),
                _ => continue,
            };
            count += 1;
            let kind = record.raw_event_kind();
            let json = serde_json::to_string(&record).unwrap();
            assert!(json.starts_with(&format!("{{\"{kind:?}\":")));
            assert_maps(&record, verdict_record);
            let mut full = super::tests::verdict();
            full.record = Some(record);
            full.record_truncated = Some(true);
            assert_verdict_maps(&full);
        }
        assert_eq!(count, 26);
        let mut excluded = super::tests::verdict();
        excluded.reason = EndpointVerdictReason::FieldsExcluded;
        assert_verdict_maps(&excluded);
        let mut summary = super::tests::verdict();
        summary.reason = EndpointVerdictReason::Summary;
        summary.rule = None;
        summary.matched_kind = None;
        summary.matched_fields.clear();
        summary.value_truncated = None;
        summary.dedup_key = None;
        summary.process_guid = None;
        summary.parent_process_guid = None;
        summary.image = None;
        summary.target_filename = None;
        summary.sha256 = None;
        summary.event_record_id = None;
        summary.action = None;
        summary.minute = Some(1_700_000_000_000_000_000);
        summary.dropped = vec![
            DroppedVerdicts {
                source: "sigma_hq".to_string(),
                source_rule_id: "one".to_string(),
                count: 5,
            },
            DroppedVerdicts {
                source: "sigma_hq_emerging".to_string(),
                source_rule_id: "two".to_string(),
                count: 6,
            },
        ];
        assert_verdict_maps(&summary);
        for reason in [
            "not_sent",
            "fields_excluded",
            "fields_changed",
            "summary",
            "future_reason",
        ] {
            let reason = EndpointVerdictReason::from(reason);
            assert_maps(&reason, verdict_reason);
        }
        for action in ["none", "future_action"] {
            assert_maps(&EndpointVerdictAction::from(action), verdict_action);
        }
        excluded.reason = EndpointVerdictReason::from("future_reason");
        excluded.action = Some(EndpointVerdictAction::from("future_action"));
        let rule = excluded.rule.as_mut().unwrap();
        rule.source = "future_source".to_string();
        rule.severity = "future_severity".to_string();
        assert_verdict_maps(&excluded);
    }

    #[test]
    fn nested_verdict_debug_preserves_redaction() {
        let mut count = 0;
        for body in bodies() {
            let record = match body {
                RawEventBody::ProcessCreate(value) => {
                    EndpointVerdictRecord::ProcessCreate(Box::new(value))
                }
                RawEventBody::RegistryValueSet(value) => {
                    EndpointVerdictRecord::RegistryValueSet(Box::new(value))
                }
                RawEventBody::Amsi(value) => EndpointVerdictRecord::Amsi(Box::new(value)),
                _ => continue,
            };
            let mut full = super::tests::verdict();
            full.record = Some(record);
            for debug in [format!("{full:?}"), format!("{full:#?}")] {
                assert!(debug.contains(REDACTED));
                for secret in [
                    "--password command-line-secret",
                    "--token parent-command-line-secret",
                    "amsi-content-name-secret",
                    "amsi-content-text-secret",
                    "amsi-content-bytes-secret",
                    "registry-default-password-secret",
                ] {
                    assert!(!debug.contains(secret));
                }
            }
            count += 1;
        }
        assert_eq!(count, 3);
    }

    #[test]
    fn host_header_maps_every_field_and_variant() {
        let full = endpoint_header(7);
        assert!(full.clock_offset.is_some());
        assert!(full.default_route_ip.is_some());
        assert!(full.process_key.is_some());
        assert_maps(&full, header);
        for clock_offset in [None, full.clock_offset.clone()] {
            for default_route_ip in [None, full.default_route_ip] {
                for process_key in [None, Some(Vec::new())] {
                    assert_maps(
                        &EndpointHeader {
                            clock_offset: clock_offset.clone(),
                            default_route_ip,
                            process_key,
                            ..endpoint_header(8)
                        },
                        header,
                    );
                }
            }
        }
        assert_maps(full.clock_offset.as_ref().expect("Some"), clock);
        for value in [
            NetStateSource::Observed,
            NetStateSource::Inferred,
            NetStateSource::Unknown,
            NetStateSource::Other("other".to_string()),
        ] {
            assert_maps(&value, net_state);
        }
        for value in [
            OsFamily::Windows,
            OsFamily::Linux,
            OsFamily::Macos,
            OsFamily::Other("other".to_string()),
        ] {
            assert_maps(&value, os);
        }
        for value in [
            CollectionMode::Extended,
            CollectionMode::Essential,
            CollectionMode::Other("other".to_string()),
        ] {
            assert_maps(&value, mode);
        }
    }

    fn host_state_value(value: g_host_state::HostStateValue) -> HostStateValue {
        match value {
            g_host_state::HostStateValue::Text(text) => HostStateValue::Text(text),
            g_host_state::HostStateValue::Int(value) => HostStateValue::Int(value),
            g_host_state::HostStateValue::Bool(value) => HostStateValue::Bool(value),
            g_host_state::HostStateValue::List(values) => {
                HostStateValue::List(values.into_iter().map(host_state_value).collect())
            }
            g_host_state::HostStateValue::Fields(fields) => HostStateValue::Fields(
                fields
                    .into_iter()
                    .map(|(name, value)| (name, host_state_value(value)))
                    .collect(),
            ),
        }
    }

    /// Every `HostStateValue` variant, nested and empty, maps to
    /// giganto-client's with the same variant order and encoding.
    #[test]
    fn host_state_value_maps_every_variant() {
        let values = super::tests::host_state_values();
        assert_eq!(values.len(), 8);
        for value in &values {
            assert_maps(value, host_state_value);
        }
        // The variant tags are the declaration indexes 0 to 4, as in
        // giganto-client's stored bincode variant order.
        #[cfg(any(feature = "client", feature = "server"))]
        for (tag, value) in [
            (0_u8, HostStateValue::Text(String::new())),
            (1, HostStateValue::Int(0)),
            (2, HostStateValue::Bool(false)),
            (3, HostStateValue::List(Vec::new())),
            (4, HostStateValue::Fields(Vec::new())),
        ] {
            let bytes = bincode::serde::encode_to_vec(&value, bincode::config::standard())
                .expect("serializes");
            assert_eq!(bytes.first(), Some(&tag), "{value:?}");
        }
    }

    #[test]
    fn endpoint_bodies_map_every_field() {
        let mut mapped = 0;
        for body in bodies_with_and_without_endpoint() {
            match &body {
                RawEventBody::ProcessCreate(copy) => assert_maps(copy, process_create),
                RawEventBody::FileCreateTime(copy) => assert_maps(copy, file_create_time),
                RawEventBody::NetworkConnect(copy) => assert_maps(copy, network_connect),
                RawEventBody::ProcessTerminate(copy) => assert_maps(copy, process_terminate),
                RawEventBody::ImageLoad(copy) => assert_maps(copy, image_load),
                RawEventBody::FileCreate(copy) => assert_maps(copy, file_create),
                RawEventBody::RegistryValueSet(copy) => assert_maps(copy, registry_value_set),
                RawEventBody::RegistryKeyRename(copy) => assert_maps(copy, registry_key_rename),
                RawEventBody::FileCreateStreamHash(copy) => {
                    assert_maps(copy, file_create_stream_hash);
                }
                RawEventBody::PipeEvent(copy) => assert_maps(copy, pipe_event),
                RawEventBody::DnsQuery(copy) => assert_maps(copy, dns_query),
                RawEventBody::FileDelete(copy) => assert_maps(copy, file_delete),
                RawEventBody::ProcessTamper(copy) => assert_maps(copy, process_tamper),
                RawEventBody::FileDeleteDetected(copy) => {
                    assert_maps(copy, file_delete_detected);
                }
                RawEventBody::DriverLoad(copy) => assert_maps(copy, driver_load),
                RawEventBody::CreateRemoteThread(copy) => assert_maps(copy, create_remote_thread),
                RawEventBody::RawAccessRead(copy) => assert_maps(copy, raw_access_read),
                RawEventBody::ProcessAccess(copy) => assert_maps(copy, process_access),
                RawEventBody::RegistryObjectAddDel(copy) => {
                    assert_maps(copy, registry_object_add_del);
                }
                RawEventBody::WindowsEventLog(copy) => assert_maps(copy, windows_event_log),
                RawEventBody::Journald(copy) => assert_maps(copy, journald),
                RawEventBody::Auditd(copy) => assert_maps(copy, auditd),
                RawEventBody::SysmonServiceStateChange(copy) => {
                    assert_maps(copy, sysmon_service_state_change);
                }
                RawEventBody::SysmonConfigChange(copy) => assert_maps(copy, sysmon_config_change),
                RawEventBody::SysmonError(copy) => assert_maps(copy, sysmon_error),
                RawEventBody::Amsi(copy) => assert_maps(copy, amsi),
                RawEventBody::Etw(copy) => assert_maps(copy, etw),
                RawEventBody::EndpointVerdict(copy) => assert_maps(copy, endpoint_verdict),
                RawEventBody::MacosProcessExec(copy) => assert_maps(copy, macos_process_exec),
                RawEventBody::MacosProcessExit(copy) => assert_maps(copy, macos_process_exit),
                RawEventBody::MacosFile(copy) => assert_maps(copy, macos_file),
                RawEventBody::MacosNetwork(copy) => assert_maps(copy, macos_network),
                RawEventBody::MacosEvent(copy) => assert_maps(copy, macos_event),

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
                | RawEventBody::Arp(_) => continue,
            }
            mapped += 1;
        }
        // 22 Sysmon bodies with and without headers, 3 logs, and 2 E1d
        // log bodies with all optional fields present and absent, plus the
        // endpoint verdict body, and 5 macOS bodies filled, with only the
        // required fields and with unusual values.
        assert_eq!(mapped, 22 * 2 + 3 + 2 * 2 + 1 + 5 * 3);
    }

    #[test]
    fn http_body_maps_every_field() {
        let mut mapped = 0;
        for body in bodies() {
            if let RawEventBody::Http(copy) = &body {
                let Http {
                    request_header_names,
                    accept,
                    connection,
                    accept_encoding,
                    accept_language,
                    pragma,
                    ..
                } = copy;
                // Every new field is set, the six to distinct values, and a
                // repeated header name is kept.
                let values = [accept, connection, accept_encoding, accept_language, pragma];
                assert!(values.iter().all(|value| !value.is_empty()), "{copy:?}");
                for (index, value) in values.iter().enumerate() {
                    assert!(!values[index + 1..].contains(value), "{copy:?}");
                    assert!(!request_header_names.contains(value), "{copy:?}");
                }
                assert!(request_header_names.len() >= 2, "{copy:?}");
                assert!(
                    request_header_names
                        .iter()
                        .enumerate()
                        .any(|(index, name)| request_header_names[index + 1..].contains(name)),
                    "{copy:?}"
                );
                assert_maps(copy, http);
                mapped += 1;
            }
        }
        assert_eq!(mapped, 1);
    }

    #[test]
    fn log_bodies_map_with_absent_options() {
        for body in bodies() {
            match body {
                RawEventBody::WindowsEventLog(copy) => assert_maps(
                    &WindowsEventLog {
                        channel: None,
                        provider: None,
                        event_id: None,
                        version: None,
                        level: None,
                        task: None,
                        opcode: None,
                        keywords: None,
                        record_id: None,
                        computer: None,
                        user_sid: None,
                        event_data: None,
                        user_data_xml: None,
                        endpoint: copy.endpoint,
                    },
                    windows_event_log,
                ),
                RawEventBody::Journald(copy) => assert_maps(
                    &Journald {
                        fields: None,
                        endpoint: copy.endpoint,
                    },
                    journald,
                ),
                RawEventBody::Auditd(copy) => assert_maps(
                    &Auditd {
                        serial: None,
                        records: None,
                        endpoint: copy.endpoint,
                    },
                    auditd,
                ),
                _ => {}
            }
        }
    }
}

#[cfg(all(test, any(feature = "client", feature = "server")))]
mod bincode_tests {
    use serde::{Serialize, de::DeserializeOwned};

    use super::super::{RawEventBody, RawEventKind};
    use super::tests::{
        NEW_KINDS, bodies, bodies_with_and_without_endpoint, is_network, network_bodies,
        network_bodies_with_unknown_values, smb_variants,
    };
    use super::{CaptureOrigin, Smb};

    fn encode<T: Serialize>(value: &T) -> Vec<u8> {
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

    fn all_kinds() -> Vec<RawEventKind> {
        (0..=u32::from(u16::MAX))
            .filter_map(|n| RawEventKind::try_from(n).ok())
            .collect()
    }

    #[test]
    fn kind_serializes_as_number_in_bincode() {
        assert_eq!(encode(&RawEventKind::SysmonError), [0xfb, 0x1d, 0x01]);
        assert_eq!(encode(&RawEventKind::HostState), [83]);
        assert_eq!(decode::<RawEventKind>(&[83]), RawEventKind::HostState);
        let kinds = all_kinds();
        assert_eq!(kinds.len(), 59);
        for (kind, number) in NEW_KINDS {
            let bytes = encode(&number);
            assert_eq!(encode(&kind), bytes, "{kind:?}");
            assert_eq!(decode::<RawEventKind>(&bytes), kind);
        }
        for kind in kinds {
            let bytes = encode(&kind);
            assert_eq!(bytes, encode(&u32::from(kind)), "{kind:?}");
            assert_eq!(decode::<RawEventKind>(&bytes), kind);
        }
        assert_eq!(
            encode(&RawEventKind::ProcessCreate),
            encode(&31_u32),
            "a kind must not encode as its declaration index"
        );
        assert!(
            bincode::serde::decode_from_slice::<RawEventKind, _>(
                &encode(&2_u32),
                bincode::config::standard(),
            )
            .is_err(),
            "2 is not a review-protocol kind"
        );
    }

    /// Returns the kind a body belongs to. The match has no wildcard, so a
    /// variant added to `RawEventBody` must be handled here.
    fn kind_of(body: &RawEventBody) -> RawEventKind {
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

    #[test]
    fn existing_bodies_keep_their_bincode_bytes() {
        // Captured from bf475939, before appending E1d bodies. Protocol 0.67.0
        // cut the network bodies out, since it changes all of them.
        let fixture =
            include_bytes!("../../tests/fixtures/current/raw-event-bodies-before-e1d.bin");
        let existing: Vec<_> = bodies()
            .into_iter()
            .take(45)
            .filter(|body| !is_network(body))
            .collect();
        assert_eq!(existing.len(), 24);
        assert_eq!(encode(&existing), fixture);
        assert_eq!(decode::<Vec<RawEventBody>>(fixture), existing);
    }

    /// The capture point as a tuple, its fields in wire order.
    fn origin_fields(origin: &CaptureOrigin) -> (&str, Option<u16>, Option<u16>) {
        (&origin.input_port, origin.channel_vlan, origin.vlan)
    }

    #[test]
    fn network_bodies_follow_the_composed_wire_layout() {
        // Composed from captured bytes and literals, not by this crate; see
        // the fixtures' README.
        let mut rest: &[u8] =
            include_bytes!("../../tests/fixtures/current/network-raw-event-bodies.bin");
        let bodies = network_bodies();
        assert_eq!(bodies.len(), 21);
        for body in bodies {
            let bytes = encode(&body);
            let (composed, after) = rest
                .split_at_checked(bytes.len())
                .unwrap_or_else(|| panic!("the fixture ends inside {body:?}"));
            assert_eq!(bytes, composed, "{body:?}");
            assert_eq!(decode::<RawEventBody>(composed), body);
            rest = after;
        }
        assert!(rest.is_empty(), "the fixture holds more bodies");
    }

    #[test]
    fn network_bodies_end_with_their_new_fields_in_order() {
        for body in network_bodies()
            .into_iter()
            .chain(network_bodies_with_unknown_values())
        {
            let tail = match &body {
                RawEventBody::Conn(body) => encode(&(
                    body.resp_l2_bytes,
                    body.continued,
                    body.orig_missed_bytes,
                    body.resp_missed_bytes,
                    origin_fields(&body.origin),
                )),
                RawEventBody::Dns(body) => encode(&(&body.edns, origin_fields(&body.origin))),
                RawEventBody::Http(body) => encode(&(
                    &body.pragma,
                    &body.file_sha256,
                    body.omitted_files,
                    origin_fields(&body.origin),
                )),
                RawEventBody::Rdp(body) => encode(&(&body.cookie, origin_fields(&body.origin))),
                RawEventBody::Smtp(body) => encode(&(
                    &body.state,
                    &body.message_sha256,
                    origin_fields(&body.origin),
                )),
                RawEventBody::Ntlm(body) => encode(&(&body.success, origin_fields(&body.origin))),
                RawEventBody::Kerberos(body) => encode(&(&body.sname, origin_fields(&body.origin))),
                RawEventBody::Ssh(body) => {
                    encode(&(&body.server_shka, origin_fields(&body.origin)))
                }
                RawEventBody::DceRpc(body) => encode(&(
                    &body.request,
                    body.omitted_contexts,
                    body.omitted_requests,
                    &body.pipe,
                    body.session_id,
                    body.fid,
                    body.server_guid,
                    origin_fields(&body.origin),
                )),
                RawEventBody::Ftp(body) => {
                    let commands: Vec<_> = body
                        .commands
                        .iter()
                        .map(|command| {
                            (
                                &command.command,
                                &command.reply_code,
                                &command.reply_msg,
                                command.data_passive,
                                command.data_orig_addr,
                                command.data_resp_addr,
                                command.data_resp_port,
                                &command.file,
                                command.file_size,
                                &command.file_id,
                                command.time,
                                &command.file_sha256,
                                &command.user,
                            )
                        })
                        .collect();
                    encode(&(
                        &body.password,
                        commands,
                        body.part,
                        origin_fields(&body.origin),
                    ))
                }
                RawEventBody::Mqtt(body) => encode(&(
                    &body.suback_reason,
                    body.omitted_subscriptions,
                    origin_fields(&body.origin),
                )),
                RawEventBody::Ldap(body) => encode(&(
                    &body.argument,
                    &body.times,
                    body.omitted_operations,
                    origin_fields(&body.origin),
                )),
                RawEventBody::Tls(body) => {
                    encode(&(body.last_alert, &body.ja4, origin_fields(&body.origin)))
                }
                RawEventBody::Smb(body) => smb_fields(body),
                RawEventBody::Nfs(body) => {
                    encode(&(&body.write_files, body.part, origin_fields(&body.origin)))
                }
                RawEventBody::Bootp(body) => encode(&(&body.file, origin_fields(&body.origin))),
                RawEventBody::Dhcp(body) => encode(&(&body.options, origin_fields(&body.origin))),
                RawEventBody::Radius(body) => encode(&(&body.message, origin_fields(&body.origin))),
                RawEventBody::MalformedDns(body) => {
                    encode(&(&body.resp_body, origin_fields(&body.origin)))
                }
                RawEventBody::Icmp(body) => encode(&(&body.payload, origin_fields(&body.origin))),
                RawEventBody::Arp(body) => encode(&(body.gratuitous, origin_fields(&body.origin))),
                _ => unreachable!("network_bodies() has only network bodies"),
            };
            assert!(encode(&body).ends_with(&tail), "{body:?}");
        }
    }

    /// Encodes the fields of an SMB record from `command` on, one by one.
    fn smb_fields(smb: &Smb) -> Vec<u8> {
        let mut bytes = encode(&(
            smb.command,
            &smb.path,
            &smb.service,
            &smb.file_name,
            smb.file_size,
            smb.resource_type,
            smb.fid,
            smb.create_time,
            smb.access_time,
            smb.write_time,
            smb.change_time,
        ));
        bytes.extend(encode(&(
            smb.dialect,
            smb.status,
            smb.session_id,
            smb.tree_id,
            &smb.user,
            &smb.domain,
            smb.desired_access,
            smb.create_disposition,
            smb.create_action,
        )));
        bytes.extend(encode(&(
            smb.read_bytes,
            smb.write_bytes,
            &smb.new_file_name,
            smb.deleted,
            smb.encrypted,
            smb.continued,
            smb.previous_session_id,
            smb.server_guid,
            smb.min_write_offset,
            smb.set_file_size,
            smb.rename_replaces,
            smb.create_options,
            smb.file_attributes,
            smb.server_flags,
            origin_fields(&smb.origin),
        )));
        bytes
    }

    #[test]
    fn smb_wire_layout_of_both_versions_and_the_largest_values() {
        let variants = smb_variants();
        for smb in &variants {
            let bytes = encode(smb);
            assert!(bytes.ends_with(&smb_fields(smb)), "{smb:?}");
            assert_eq!(&decode::<Smb>(&bytes), smb);
        }
        // `fid` is 16 raw bytes with no length; an SMB1 ID takes the first two,
        // little-endian.
        let [smb2, smb1, unknown, ..] = variants.as_slice() else {
            unreachable!("smb_variants() has these three first");
        };
        let fid: Vec<u8> = (0x10..0x20).collect();
        assert_eq!(encode(&smb2.fid), fid);
        let mut fid = vec![0x02, 0x40];
        fid.extend([0; 14]);
        assert_eq!(encode(&smb1.fid), fid);
        assert_eq!(encode(&unknown.command), [0xfb, 0xff, 0xff]);
        for value in [unknown.status, unknown.create_action] {
            assert_eq!(encode(&value), [0xfc, 0xff, 0xff, 0xff, 0xff]);
        }
    }

    #[test]
    fn dce_rpc_pipe_fields_keep_their_wire_order() {
        for body in super::tests::dce_rpc_variants() {
            let mut expected = encode(&(
                body.orig_addr,
                body.orig_port,
                body.resp_addr,
                body.resp_port,
                body.proto,
                body.start_time,
                body.duration,
                body.orig_pkts,
                body.resp_pkts,
                body.orig_l2_bytes,
                body.resp_l2_bytes,
            ));
            expected.extend(encode(&(
                &body.context,
                &body.request,
                body.omitted_contexts,
                body.omitted_requests,
                &body.pipe,
                body.session_id,
                body.fid,
                body.server_guid,
                origin_fields(&body.origin),
            )));
            assert_eq!(encode(&body), expected);
            assert_eq!(decode::<super::DceRpc>(&expected), body);
        }
    }

    #[test]
    fn dns_keeps_its_body_variant_index() {
        for dns in super::tests::dns_variants() {
            let mut expected = vec![1];
            expected.extend(encode(&dns));
            let body = RawEventBody::Dns(dns);
            assert_eq!(encode(&body), expected);
            assert_eq!(decode::<RawEventBody>(&expected), body);
        }
    }

    #[test]
    fn e1d_bodies_follow_tag_0_35_0_wire_layout() {
        macro_rules! check {
            ($body:expr, $copy:expr, $upstream:ty, $index:expr) => {{
                let upstream: $upstream =
                    serde_json::from_str(&serde_json::to_string($copy).expect("serializes"))
                        .expect("upstream reads the copy");
                let payload = encode(&upstream);
                assert_eq!(encode($copy), payload, "tag 0.35.0 field order");
                let mut expected = vec![$index];
                expected.extend(payload);
                assert_eq!(encode($body), expected);
                assert_eq!(&decode::<RawEventBody>(&expected), $body);
            }};
        }
        let mut checked = 0;
        for body in bodies_with_and_without_endpoint() {
            match &body {
                RawEventBody::SysmonServiceStateChange(copy) => check!(
                    &body,
                    copy,
                    giganto_client::ingest::sysmon::SysmonServiceStateChange,
                    45
                ),
                RawEventBody::SysmonConfigChange(copy) => {
                    check!(
                        &body,
                        copy,
                        giganto_client::ingest::sysmon::SysmonConfigChange,
                        46
                    );
                }
                RawEventBody::SysmonError(copy) => {
                    check!(&body, copy, giganto_client::ingest::sysmon::SysmonError, 47);
                }
                RawEventBody::Amsi(copy) => {
                    check!(&body, copy, giganto_client::ingest::log::Amsi, 48);
                }
                RawEventBody::Etw(copy) => {
                    check!(&body, copy, giganto_client::ingest::log::Etw, 49);
                }
                _ => continue,
            }
            checked += 1;
        }
        assert_eq!(
            checked, 10,
            "each new body with and without optional fields"
        );
    }

    #[test]
    fn macos_bodies_follow_tag_0_42_0_wire_layout() {
        /// Checks the bytes of `body`, the variant numbered `index` holding
        /// `copy`, against giganto-client's struct `G`.
        fn check<G: Serialize + DeserializeOwned>(
            body: &RawEventBody,
            copy: &impl Serialize,
            index: u8,
        ) {
            let upstream: G =
                serde_json::from_str(&serde_json::to_string(copy).expect("serializes"))
                    .expect("upstream reads the copy");
            let payload = encode(&upstream);
            assert_eq!(encode(copy), payload, "tag 0.42.0 field order");
            assert_eq!(encode(&decode::<G>(&payload)), payload);
            let mut expected = vec![index];
            expected.extend(payload);
            assert_eq!(encode(body), expected);
            assert_eq!(&decode::<RawEventBody>(&expected), body);
        }

        use giganto_client::ingest::macos;

        let mut checked = 0;
        for body in bodies_with_and_without_endpoint() {
            match &body {
                RawEventBody::MacosProcessExec(copy) => {
                    check::<macos::MacosProcessExec>(&body, copy, 51);
                }
                RawEventBody::MacosProcessExit(copy) => {
                    check::<macos::MacosProcessExit>(&body, copy, 52);
                }
                RawEventBody::MacosFile(copy) => check::<macos::MacosFile>(&body, copy, 53),
                RawEventBody::MacosNetwork(copy) => {
                    check::<macos::MacosNetwork>(&body, copy, 54);
                }
                RawEventBody::MacosEvent(copy) => check::<macos::MacosEvent>(&body, copy, 55),
                _ => continue,
            }
            checked += 1;
        }
        assert_eq!(checked, 15, "each macOS body in three forms");
    }

    #[test]
    fn arp_wire_layout_and_optional_fields() {
        assert_eq!(encode(&RawEventKind::Arp), [70]);
        for arp in super::tests::arp_variants() {
            let expected = encode(&(
                arp.start_time,
                arp.op,
                arp.sender_mac,
                arp.sender_ip,
                arp.target_mac,
                arp.target_ip,
                arp.eth_src_mac,
                arp.eth_dst_mac,
                arp.gratuitous,
                origin_fields(&arp.origin),
            ));
            assert_eq!(encode(&arp), expected);
            let upstream: giganto_client::ingest::network::Arp =
                serde_json::from_str(&serde_json::to_string(&arp).expect("serializes"))
                    .expect("upstream reads ARP");
            assert_eq!(encode(&upstream), expected, "tag 0.44.0 field order");
            let body = RawEventBody::Arp(arp);
            let mut bytes = vec![44];
            bytes.extend(expected);
            assert_eq!(encode(&body), bytes);
            assert_eq!(decode::<RawEventBody>(&bytes), body);
        }
    }

    #[test]
    fn every_body_round_trips_through_bincode() {
        let bodies = bodies();
        let mut covered: Vec<RawEventKind> = bodies.iter().map(kind_of).collect();
        covered.sort_unstable_by_key(|kind| u32::from(*kind));
        covered.dedup();
        // These kinds have no body.
        let mut kinds = all_kinds();
        kinds.retain(|kind| {
            !matches!(
                kind,
                RawEventKind::HostState | RawEventKind::Dhcpv6 | RawEventKind::Ndp
            )
        });
        assert_eq!(covered, kinds, "one body per kind with a body");
        assert_eq!(bodies.len(), covered.len());

        for body in bodies_with_and_without_endpoint()
            .into_iter()
            .chain(network_bodies_with_unknown_values())
        {
            let decoded: RawEventBody = decode(&encode(&body));
            assert_eq!(decoded, body);
        }
    }

    #[test]
    fn bodies_encode_their_declaration_index_and_new_ones_follow_netflow9() {
        // `bodies()` lists the released variants in declaration order,
        // ending with `Netflow9`, then the new ones in declaration order.
        let bodies = bodies();
        let netflow9 = bodies
            .iter()
            .position(|body| matches!(body, RawEventBody::Netflow9(_)))
            .expect("bodies() has a Netflow9 body");
        assert_eq!(netflow9, 35);
        for (index, body) in bodies.iter().enumerate() {
            let tag = u8::try_from(index).expect("fewer than 251 variants");
            assert_eq!(encode(body).first(), Some(&tag), "{:?}", kind_of(body));
        }
        let appended: Vec<_> = bodies[netflow9 + 1..].iter().map(kind_of).collect();
        assert_eq!(
            appended,
            NEW_KINDS.iter().map(|(kind, _)| *kind).collect::<Vec<_>>()
        );
    }

    #[test]
    fn sysmon_header_is_a_trailing_option() {
        for body in bodies() {
            let stripped = super::tests::without_endpoint(body.clone());
            if stripped == body {
                continue;
            }
            let with = encode(&body);
            let without = encode(&stripped);
            if let RawEventBody::ProcessCreate(_) = body {
                // `endpoint: None` then `logon_id_full: None`.
                assert_eq!(without.last_chunk(), Some(&[0, 0]));
                // `logon_id_full: Some(0x1_0000_03ea)`, a `u64` varint.
                assert_eq!(
                    with.last_chunk(),
                    Some(&[1, 0xfd, 0xea, 0x03, 0, 0, 1, 0, 0, 0])
                );
            } else {
                assert_eq!(without.last(), Some(&0));
            }
        }
    }
}
