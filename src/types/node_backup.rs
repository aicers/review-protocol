//! Host backup messages. Enum variants are append-only; field order is wire format.
//!
//! A set is a full daily backup; a delta is a small intervening backup. The manager
//! schedules runs, choosing their UUIDs, and contacts each host's node agent in
//! turn. Hosts copy only their own data into shared mounted storage. The anchor
//! host allocates numbers and signs lists: a backup exists only once its list is
//! signed. New keys start a new generation. No message carries private keys,
//! signing keys or recovery-file secrets.
//!
//! Every answer is immediate. Long work starts with `Start` and is polled with
//! `StepStatus`, so no operation must outlast the request timeout. Receivers must
//! validate requests before acting: these values reach paths written by root.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::node::is_host_name;

const MAX_IDENTIFIER_BYTES: usize = 64;
const MAX_DIRECTORY_BYTES: usize = 4096;
const MAX_ENTRIES: usize = 1000;
const MAX_KEY_NUMBER: u16 = 1000;
const MAX_SMALL_ENTRIES: usize = 16;
const MAX_VERSION_BYTES: usize = 128;
const PUBLIC_KEY_BYTES: usize = 1216;

/// A host backup request, sent only to agents advertising `node.backup`.
///
/// Receivers must call [`Self::validate`] before acting, because values can reach
/// paths written by root. A set is a full daily backup; a delta is a small
/// intervening one. The manager schedules runs and chooses their UUIDs. The
/// anchor allocates numbers and signs lists; a backup exists only once its list
/// is signed. New keys start a new generation. Hosts copy only their own data
/// into shared mounted storage. No request carries private or signing keys or
/// recovery-file secrets. New variants must only be appended.
///
/// Answers are immediate: long work is started by `Start` and polled with
/// `StepStatus`, so no request must outlast the operation timeout.
///
/// Identifiers (`generation`, `installation`, `storage`, `folder`) contain
/// 1–64 ASCII letters, digits and hyphens, with no leading hyphen. `directory`
/// is an absolute path of at most 4,096 bytes, without `.` or `..` components
/// or control characters. Real host names must satisfy [`is_host_name`].
/// `numbers`, `outcomes`, `hosts` and each `missing` have at most 1,000 entries;
/// every `versions` and `steps` has at most 16 entries. Version keys and values
/// have at most 128 bytes. `Delta` is delta-only, `HostList` and `Complete` fit
/// both kinds, and all other steps are set-only.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum NodeBackupRequest {
    /// Queries any host's knowledge; answered with `State`.
    State,
    /// Assigns a joined host a new key number and folder at the anchor.
    ///
    /// Every request allocates a fresh number, never reused. The manager asks
    /// only when the host's generation or storage differs from the anchor's.
    /// `host` is a real host name, replaced by a folder name before storage.
    AssignHost {
        /// The real name of the joined host.
        host: String,
    },
    /// Stores the assignment on the joined host; answered with `Done`.
    SetHost(BackupHostAssignment),
    /// Allocates a number for a run at the anchor; answered with `Begun`.
    ///
    /// Sets and deltas share one ascending sequence. Repeating a run returns
    /// the same number. An earlier unfinished run of the same kind fails unless
    /// its list is signed or that cannot yet be determined. `versions` maps
    /// component keys to installed versions known to the sender: `release` is
    /// the whole product, `web` its web application, and `manager` the manager.
    Begin {
        /// The manager-chosen run ID.
        run: Uuid,
        /// The kind of backup to number.
        kind: BackupKind,
        /// The current key generation identity.
        generation: String,
        /// Installed component versions, also retained in the eventual outcome.
        versions: BTreeMap<String, String>,
    },
    /// Starts a background step on any host; answered immediately with `Accepted`.
    ///
    /// A step already held for this run succeeds without starting again. A host
    /// with nothing to do finishes immediately. `outcomes` settle the numbers
    /// in that host's `unsettled` list.
    Start(BackupStepRequest),
    /// Queries a step on any host; answered with `StepStatus`.
    ///
    /// An absent step is `Unknown`. A step whose process or host died is
    /// `Failed` with `Interrupted`, never `Running`.
    StepStatus {
        /// The run to query.
        run: Uuid,
        /// The step to query.
        step: BackupStep,
    },
    /// Ends a numbered run at the anchor; answered with its one `Outcomes` entry.
    ///
    /// An already signed run is `Completed`. If signing cannot be determined,
    /// for example because storage does not answer, returns an error instead;
    /// the manager asks again later.
    Fail {
        /// The numbered run to end.
        run: Uuid,
        /// The reason for ending the run.
        reason: BackupFailure,
    },
    /// Queries the anchor for outcomes; still-open or unknown numbers are omitted.
    ///
    /// Such numbers are never reported as failed.
    Outcomes {
        /// The generation containing these numbers.
        generation: String,
        /// Up to 1,000 numbers whose settled outcomes are wanted.
        numbers: Vec<u64>,
    },
    /// Records the latest signed list on every host away from storage; returns `Done`.
    Record(BackupListRef),
}

/// An immediate host backup response. New variants must only be appended.
///
/// Collections and version strings obey the limits documented on
/// [`NodeBackupRequest`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum NodeBackupResponse {
    /// The host's current knowledge.
    State(BackupState),
    /// A fresh assignment from the anchor.
    Assigned(BackupHostAssignment),
    /// The run's number and whether this set waits for large data before signing.
    ///
    /// When `large_data` is false the manager skips `LargeData`.
    Begun {
        /// The run's allocated number.
        number: u64,
        /// Whether this set waits for large data before signing.
        large_data: bool,
    },
    /// The background step was accepted.
    Accepted,
    /// The requested step's current status.
    StepStatus(BackupStepStatus),
    /// Known settled outcomes, omitting open and unknown numbers.
    Outcomes(Vec<BackupOutcome>),
    /// The assignment or latest-list record was stored.
    Done,
    /// The host cannot perform the request now.
    Refused(BackupRefusal),
}

/// A full set or an intervening delta. New variants must only be appended.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum BackupKind {
    /// A full daily backup.
    Set,
    /// A small backup between sets.
    Delta,
}

/// What a host currently knows about backups.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BackupState {
    /// The generation, absent until setup.
    pub generation: Option<String>,
    /// The host's folder, absent until setup.
    pub folder: Option<String>,
    /// The storage identity, absent until setup; changes when the operator replaces storage.
    pub storage: Option<String>,
    /// Why the host would refuse a step now.
    pub refusal: Option<BackupRefusal>,
    /// Known installed versions keyed by `release`, `web`, `manager`, or other components.
    pub versions: BTreeMap<String, String>,
    /// Steps running on this host.
    pub running: Vec<BackupRunningStep>,
    /// Numbers whose data is still held without a known outcome, oldest first.
    ///
    /// At most 1,000 entries; a host holding more reports the oldest 1,000.
    pub unsettled: Vec<u64>,
    /// Free room in the folder; absent when storage does not answer.
    pub free_bytes: Option<u64>,
    /// The latest signed backup list, kept away from storage.
    pub latest: Option<BackupListRef>,
    /// Anchor-only information, absent on every other host.
    pub anchor: Option<BackupAnchorState>,
}

/// A running step on a host.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BackupRunningStep {
    /// The manager-chosen run ID.
    pub run: Uuid,
    /// The active step.
    pub step: BackupStep,
}

/// Backup knowledge held only by the anchor host.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BackupAnchorState {
    /// The installation identity.
    pub installation: String,
    /// The absolute shared-storage directory.
    pub directory: String,
    /// The generation start time in nanoseconds since the Unix epoch, UTC.
    pub generation_started_at: i64,
    /// Whether recovery was confirmed.
    pub recovery_confirmed: bool,
    /// Hosts on which the installer placed a component.
    ///
    /// A set cannot complete without every one; a host joining later may be missing.
    pub installed_hosts: Vec<String>,
}

/// A joined host's assignment in the current generation.
///
/// Receivers must call [`Self::validate`] before storing or using paths as root.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BackupHostAssignment {
    /// The key generation identity.
    pub generation: String,
    /// The installation identity.
    pub installation: String,
    /// The absolute shared-storage directory.
    pub directory: String,
    /// The storage identity, changed when storage is replaced.
    pub storage: String,
    /// The host's allocated folder name.
    pub folder: String,
    /// The unique key number, from 1 through 1,000.
    pub key_number: u16,
    /// The FIPS 203 ML-KEM-768 encapsulation key (1,184 bytes), followed by
    /// the RFC 7748 X25519 public key (32 bytes).
    pub public_key: Vec<u8>,
}

/// The arguments for starting one background step.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BackupStepRequest {
    /// The manager-chosen run ID.
    pub run: Uuid,
    /// Whether this run produces a set or delta.
    pub kind: BackupKind,
    /// The generation identity.
    pub generation: String,
    /// The run's number; may be absent only for `DataBeforeAuthDb`, before `Begin`.
    pub number: Option<u64>,
    /// The step to start.
    pub step: BackupStep,
    /// Outcomes of numbers the host reported as unsettled.
    pub outcomes: Vec<BackupOutcome>,
    /// Completion input, present exactly for `Complete`.
    pub completion: Option<BackupCompletion>,
}

/// A backup step. New variants must only be appended.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum BackupStep {
    /// The web databases and files, including the local investigation-agent copy on its host.
    Data,
    /// `Data` before copying `auth_db`, including the local agent copy.
    ///
    /// No sender uses this yet; receivers answer not supported.
    DataBeforeAuthDb,
    /// The rest of `Data`, beginning with `auth_db`.
    ///
    /// No sender uses this yet; receivers answer not supported.
    DataFromAuthDb,
    /// The web key store.
    KeyStore,
    /// The manager store, certificate authority, installation values and final deletion list copy.
    ManagerData,
    /// Evidence and investigation-agent data.
    LargeData,
    /// Everything the host adds to a delta; delta-only.
    Delta,
    /// Writes the host's list for this run; valid in either kind.
    HostList,
    /// Writes and signs the whole backup list on the anchor only; valid in either kind.
    Complete,
}

/// A step's current status. New variants must only be appended.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum BackupStepStatus {
    /// No such step is known.
    Unknown,
    /// The step is alive, with its start time in Unix nanoseconds, UTC.
    Running {
        /// The start time in nanoseconds since the Unix epoch, UTC.
        since: i64,
    },
    /// The step finished successfully.
    Finished(BackupStepResult),
    /// The step failed; dead processes and hosts use `Interrupted`.
    Failed {
        /// The failure category.
        reason: BackupFailure,
        /// Operator-facing text with no secret, customer name or data content.
        detail: String,
    },
}

/// A finished step's result. New variants must only be appended.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum BackupStepResult {
    /// Copied data, with start time in Unix nanoseconds, UTC, and known installed versions.
    Copied {
        /// The start time in nanoseconds since the Unix epoch, UTC.
        started_at: i64,
        /// Installed component versions known to this host.
        versions: BTreeMap<String, String>,
        /// Large data this finished step could not copy.
        missing: Vec<BackupData>,
    },
    /// SHA-256 of the exact whole host-list file, open and encrypted parts together.
    ///
    /// `None` means the host has nothing in this run.
    HostList {
        /// The exact-file hash, or none when the host has nothing in this run.
        sha256: Option<[u8; 32]>,
    },
    /// The signed backup list and completion time in Unix nanoseconds, UTC.
    ///
    /// `large_data` says how a set was signed. False makes a follow-up set due
    /// at once; all its large data appears in the outcome's `missing`. For a
    /// delta it is false and has no meaning.
    Completed {
        /// The signed whole-backup list reference.
        list: BackupListRef,
        /// The completion time in nanoseconds since the Unix epoch, UTC.
        completed_at: i64,
        /// Whether the set was signed with large data; false and meaningless for deltas.
        large_data: bool,
    },
}

/// Input for the anchor to complete and sign a backup.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BackupCompletion {
    /// Hosts whose lists contribute to the backup.
    pub hosts: Vec<BackupHostResult>,
    /// Everything finished steps reported missing, plus large data skipped,
    /// failed, or on a host that did not answer.
    ///
    /// Every named host must already have been assigned a folder name.
    pub missing: Vec<MissingBackupData>,
}

/// A contributing host's whole list and copying steps.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BackupHostResult {
    /// The real host name; the anchor replaces it with its folder name before storage.
    pub host: String,
    /// SHA-256 of exact stored host-list bytes, open and encrypted parts together.
    ///
    /// This is the same hash as `BackupStepResult::HostList::sha256`.
    pub list_sha256: [u8; 32],
    /// Every copying step the host finished in the run, including `LargeData`.
    pub steps: Vec<BackupCopiedStep>,
}

/// A copying step finished by a host.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BackupCopiedStep {
    /// The finished step.
    pub step: BackupStep,
    /// Its start time in nanoseconds since the Unix epoch, UTC.
    pub started_at: i64,
    /// Installed versions known to the host.
    pub versions: BTreeMap<String, String>,
}

/// Large data that can be missing from a completed set. New variants are append-only.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum BackupData {
    /// Evidence data.
    Evidence,
    /// Investigation-agent data.
    InvestigationAgent,
}

/// Missing large data on a host already assigned a folder.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MissingBackupData {
    /// The real host name, replaced by the anchor with its folder name before storage.
    pub host: String,
    /// The missing data category.
    pub data: BackupData,
}

/// A reference to a signed whole-backup list.
///
/// Hashes always cover exact stored bytes, never parsed or decrypted content.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BackupListRef {
    /// The generation identity.
    pub generation: String,
    /// The backup kind.
    pub kind: BackupKind,
    /// The backup number in the shared ascending sequence.
    pub number: u64,
    /// SHA-256 of the whole-backup signed list, excluding its separate signatures file.
    pub sha256: [u8; 32],
}

/// A known settled outcome of a numbered backup.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BackupOutcome {
    /// The backup number.
    pub number: u64,
    /// The backup kind.
    pub kind: BackupKind,
    /// The settled result.
    pub result: BackupOutcomeResult,
}

/// A settled backup result. New variants must only be appended.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum BackupOutcomeResult {
    /// The backup's list was signed.
    Completed {
        /// The same exact-file hash as `BackupListRef::sha256`, so an outcome
        /// alone supplies a whole `BackupListRef` with the queried generation.
        list_sha256: [u8; 32],
        /// The completion time in nanoseconds since the Unix epoch, UTC.
        completed_at: i64,
        /// Exactly the versions given to `Begin`.
        ///
        /// Every host uses these to decide which delta fits the last completed
        /// set: its own versions cannot reveal another host's component change.
        versions: BTreeMap<String, String>,
        /// All missing large data, including all large data of a set signed without it.
        missing: Vec<MissingBackupData>,
    },
    /// The run ended without a signed list.
    Failed,
}

/// A reason for refusing a request. New variants must only be appended.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum BackupRefusal {
    /// Setup has not completed; does not count as a failed backup.
    NotSetUp,
    /// The request belongs to another generation.
    OtherGeneration,
    /// Post-restore confirmation mode; makes no backups and does not count as failure.
    ConfirmationMode,
    /// Restore state cannot be read; counts as a failed backup.
    RestoreStateUnreadable,
    /// An installation, update or removal is running; counts as a failed backup.
    InstallationRunning,
    /// The host is busy.
    Busy,
    /// This request requires the anchor host.
    NotAnchor,
    /// The run is unknown.
    UnknownRun,
    /// All key numbers have been allocated.
    NoKeyLeft,
}

/// A reason a backup step or run failed. New variants must only be appended.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum BackupFailure {
    /// Storage was not prepared.
    StorageNotPrepared,
    /// Storage does not answer.
    StorageUnavailable,
    /// Storage has no room left.
    StorageFull,
    /// The work timed out.
    TimedOut,
    /// Installation, update or removal started during the step.
    InstallationStarted,
    /// The process or host died during the step.
    Interrupted,
    /// An installed version changed.
    VersionChanged,
    /// A host did not answer.
    HostUnavailable,
    /// Another failure, explained in operator-facing detail when available.
    Other,
}

/// A backup validation error naming the offending field without echoing its value.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum BackupInvalid {
    /// An identifier is outside the permitted ASCII syntax or length.
    #[error("{field} must be 1–64 ASCII letters, digits or hyphens, without a leading hyphen")]
    Identifier {
        /// The identifier field's name.
        field: &'static str,
    },
    /// A directory is relative, too long, or contains dot components or controls.
    #[error(
        "directory must be absolute, at most 4096 bytes, without dot components or control characters"
    )]
    Directory,
    /// A real host name fails `is_host_name`.
    #[error("{field} must be a valid host name")]
    Host {
        /// The host-name field's name.
        field: &'static str,
    },
    /// A key number is outside the allocation range.
    #[error("key_number must be in 1..=1000")]
    KeyNumber,
    /// An encoded public key has the wrong length.
    #[error("public_key must contain exactly 1216 bytes")]
    PublicKey,
    /// A collection exceeds its entry limit.
    #[error("{field} has {count} entries, exceeding {limit}")]
    TooMany {
        /// The collection field's name.
        field: &'static str,
        /// The observed entry count.
        count: usize,
        /// The largest permitted entry count.
        limit: usize,
    },
    /// A version key or value exceeds its byte limit.
    #[error("{field} must be at most 128 bytes")]
    Version {
        /// The version key or value field's name.
        field: &'static str,
    },
    /// The run number is missing where required.
    #[error("number is required except in DataBeforeAuthDb")]
    Number,
    /// Completion input does not match the step.
    #[error("completion must be present exactly in Complete")]
    Completion,
    /// A step is not valid for the backup kind.
    #[error("step does not fit kind")]
    Step,
}

fn identifier(field: &'static str, value: &str) -> Result<(), BackupInvalid> {
    if !(1..=MAX_IDENTIFIER_BYTES).contains(&value.len())
        || value.starts_with('-')
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(BackupInvalid::Identifier { field });
    }
    Ok(())
}

fn count(field: &'static str, length: usize, limit: usize) -> Result<(), BackupInvalid> {
    if length > limit {
        return Err(BackupInvalid::TooMany {
            field,
            count: length,
            limit,
        });
    }
    Ok(())
}

fn host(field: &'static str, value: &str) -> Result<(), BackupInvalid> {
    if !is_host_name(value) {
        return Err(BackupInvalid::Host { field });
    }
    Ok(())
}

fn versions(values: &BTreeMap<String, String>) -> Result<(), BackupInvalid> {
    count("versions", values.len(), MAX_SMALL_ENTRIES)?;
    for (key, value) in values {
        if key.len() > MAX_VERSION_BYTES {
            return Err(BackupInvalid::Version {
                field: "versions.key",
            });
        }
        if value.len() > MAX_VERSION_BYTES {
            return Err(BackupInvalid::Version {
                field: "versions.value",
            });
        }
    }
    Ok(())
}

fn missing(values: &[MissingBackupData]) -> Result<(), BackupInvalid> {
    count("missing", values.len(), MAX_ENTRIES)?;
    for value in values {
        host("missing.host", &value.host)?;
    }
    Ok(())
}

impl BackupHostAssignment {
    /// Validates the assignment before a receiver stores or uses it as root.
    ///
    /// # Errors
    /// Returns the first invalid identifier, directory, key number or public key.
    pub fn validate(&self) -> Result<(), BackupInvalid> {
        identifier("generation", &self.generation)?;
        identifier("installation", &self.installation)?;
        identifier("storage", &self.storage)?;
        identifier("folder", &self.folder)?;
        // Check raw components: Path::components normalizes away interior `.`.
        if !self.directory.starts_with('/')
            || self.directory.len() > MAX_DIRECTORY_BYTES
            || self.directory.chars().any(char::is_control)
            || self
                .directory
                .split('/')
                .any(|part| matches!(part, "." | ".."))
        {
            return Err(BackupInvalid::Directory);
        }
        if !(1..=MAX_KEY_NUMBER).contains(&self.key_number) {
            return Err(BackupInvalid::KeyNumber);
        }
        if self.public_key.len() != PUBLIC_KEY_BYTES {
            return Err(BackupInvalid::PublicKey);
        }
        Ok(())
    }
}

impl NodeBackupRequest {
    /// Validates every path-bearing value and bounded collection before acting as root.
    ///
    /// # Errors
    /// Returns the first invalid field, nested field, size or step/kind combination.
    pub fn validate(&self) -> Result<(), BackupInvalid> {
        match self {
            Self::State | Self::StepStatus { .. } | Self::Fail { .. } => Ok(()),
            Self::AssignHost { host: value } => host("host", value),
            Self::SetHost(assignment) => assignment.validate(),
            Self::Begin {
                generation,
                versions: values,
                ..
            } => {
                identifier("generation", generation)?;
                versions(values)
            }
            Self::Start(request) => {
                identifier("generation", &request.generation)?;
                if request.number.is_none() && request.step != BackupStep::DataBeforeAuthDb {
                    return Err(BackupInvalid::Number);
                }
                if request.completion.is_some() != (request.step == BackupStep::Complete) {
                    return Err(BackupInvalid::Completion);
                }
                let fits = match request.step {
                    BackupStep::Delta => request.kind == BackupKind::Delta,
                    BackupStep::HostList | BackupStep::Complete => true,
                    _ => request.kind == BackupKind::Set,
                };
                if !fits {
                    return Err(BackupInvalid::Step);
                }
                count("outcomes", request.outcomes.len(), MAX_ENTRIES)?;
                for outcome in &request.outcomes {
                    if let BackupOutcomeResult::Completed {
                        versions: values,
                        missing: data,
                        ..
                    } = &outcome.result
                    {
                        versions(values)?;
                        missing(data)?;
                    }
                }
                if let Some(completion) = &request.completion {
                    count("hosts", completion.hosts.len(), MAX_ENTRIES)?;
                    missing(&completion.missing)?;
                    for result in &completion.hosts {
                        host("hosts.host", &result.host)?;
                        count("steps", result.steps.len(), MAX_SMALL_ENTRIES)?;
                        for step in &result.steps {
                            versions(&step.versions)?;
                        }
                    }
                }
                Ok(())
            }
            Self::Outcomes {
                generation,
                numbers,
            } => {
                identifier("generation", generation)?;
                count("numbers", numbers.len(), MAX_ENTRIES)
            }
            Self::Record(list) => identifier("generation", &list.generation),
        }
    }
}
