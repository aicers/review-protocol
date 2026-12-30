//! Stable logical service identifiers independent of wire request
//! codes.
//!
//! This module defines a semantic naming layer for the protocol's
//! service families and methods.  Each [`ServiceId`] represents
//! either a logical API operation (e.g. `"node.power.reboot"`) or
//! a service family (e.g. `"node.power"`) that remains stable even
//! if the underlying wire `RequestCode` values are renumbered or
//! reorganized.
//!
//! `ServiceId` is the public, logical identifier for a service —
//! what the service *is* from the caller's viewpoint.  Callers use
//! it to make authorization decisions, select request handlers, and
//! produce meaningful log entries.  It deliberately abstracts away
//! transport-level details so that authorization rules and routing
//! logic remain valid across protocol revisions.
//!
//! # Stability
//!
//! `ServiceId` values are treated as public identifiers and callers
//! may rely on them for long-lived authorization rules and routing
//! tables.  If this policy changes it will be documented in a
//! compatibility notice in this crate's README or CHANGELOG.
//!
//! # Typical uses
//!
//! - **Authorization keying** – map a `ServiceId` to an ACL entry
//!   to decide whether a caller may invoke a particular service.
//! - **Routing decisions** – match on a `ServiceId` to choose
//!   which handler or endpoint processes the request.
//! - **Logging / tracing** – include the `ServiceId` in log lines
//!   so that operators can filter by logical service name.
//! - **Capability reporting** – use [`all()`] to enumerate every
//!   known service identifier for discovery or audit purposes.
//!
//! ```
//! use std::collections::HashMap;
//! use review_protocol::service_id::{self, ServiceId};
//!
//! // Build an authorization table keyed by ServiceId.
//! let mut acl: HashMap<ServiceId, bool> = HashMap::new();
//! acl.insert(service_id::NODE_POWER_REBOOT, true);
//! acl.insert(service_id::NODE_POWER_SHUTDOWN, false);
//!
//! // Check whether the caller is authorized.
//! let id = service_id::NODE_POWER_REBOOT;
//! let allowed = acl.get(&id).copied().unwrap_or(false);
//! assert!(allowed);
//! ```
//!
//! # Relationship to `RequestCode`
//!
//! Both `client::RequestCode` and `server::RequestCode` remain the
//! transport dispatch mechanisms.  The identifiers defined here are
//! **not** a replacement for request codes — they are a
//! higher-level abstraction suitable for:
//!
//! - authorization decisions
//! - capability reporting
//! - service-family organization
//! - public-facing API documentation
//!
//! Do **not** conflate `ServiceId` with internal `RequestCode`
//! values.  `RequestCode` is an internal numeric code used to
//! indicate message types within the transport layer; `ServiceId`
//! is the public logical identity.  Reasoning in terms of
//! `RequestCode` for authorization or public routing is
//! discouraged — always prefer `ServiceId`.
//!
//! Use `from_client_request_code` or `from_server_request_code`
//! (crate-internal) to map a wire request code to its logical
//! identifier.
//!
//! # Family-level vs method-level identifiers
//!
//! Some wire request codes identify only a service family (e.g.
//! `client::RequestCode::NodePower`); the specific method is
//! determined later by deserializing the request payload.  For
//! these, the mapping functions return a **family-level**
//! `ServiceId` whose `method` field is empty.  Family-level
//! identifiers display as `"{family}"` (e.g. `"node.power"`),
//! while method-level identifiers display as
//! `"{family}.{method}"` (e.g. `"node.power.reboot"`).
//!
//! # Naming conventions
//!
//! - **Family** components are separated by `.`
//!   (e.g. `"node.power"`, `"common"`, `"server.model"`).
//! - **Method** names use stable `lower_snake_case`
//!   (e.g. `"reboot"`, `"process_list"`).
//! - The canonical string form is `"{family}.{method}"` for
//!   method-level or `"{family}"` for family-level identifiers.

use std::fmt;

/// A logical service identifier.
///
/// `ServiceId` names a specific API operation or service family as a
/// `(family, method)` pair of static strings.  It is the public
/// identity used by callers to make authorization decisions, to
/// select request/interaction handlers, and to produce
/// human-meaningful log entries.
///
/// `ServiceId` is **not** a transport identifier.  Do not confuse it
/// with `RequestCode`, which is the internal numeric code carried on
/// the wire.  Authorization rules, routing tables, and capability
/// reports should always be expressed in terms of `ServiceId`.
///
/// The type is `Copy`, `Clone`, `Hash`, `Eq`, and `Send + Sync`, so
/// it can be used freely as a key in hash maps and sets, passed
/// across threads, and compared with `==`.
///
/// # Examples
///
/// Constructing a `ServiceId` and comparing it to a well-known
/// constant:
///
/// ```
/// use review_protocol::service_id::{self, ServiceId};
///
/// let id = ServiceId::new("node.power", "reboot");
/// assert_eq!(id, service_id::NODE_POWER_REBOOT);
/// assert_eq!(id.to_string(), "node.power.reboot");
/// ```
///
/// Using `ServiceId` in a routing match:
///
/// ```
/// use review_protocol::service_id::{self, ServiceId};
///
/// fn handle(id: ServiceId) -> &'static str {
///     match id {
///         service_id::NODE_POWER_REBOOT => "rebooting",
///         service_id::NODE_POWER_SHUTDOWN => "shutting down",
///         _ => "unknown",
///     }
/// }
///
/// assert_eq!(handle(service_id::NODE_POWER_REBOOT), "rebooting");
/// ```
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ServiceId {
    /// The service family (e.g. `"node.power"`, `"common"`).
    pub family: &'static str,
    /// The method within the family (e.g. `"reboot"`).
    ///
    /// An empty string indicates a family-level identifier; see
    /// [`is_family`](Self::is_family).
    pub method: &'static str,
}

impl ServiceId {
    /// Creates a new `ServiceId` from a family name and a method
    /// name.
    ///
    /// Pass an empty string for `method` to create a family-level
    /// identifier.
    ///
    /// ```
    /// use review_protocol::service_id::ServiceId;
    ///
    /// let method_level = ServiceId::new("node.power", "reboot");
    /// assert!(!method_level.is_family());
    ///
    /// let family_level = ServiceId::new("node.power", "");
    /// assert!(family_level.is_family());
    /// ```
    #[must_use]
    pub const fn new(family: &'static str, method: &'static str) -> Self {
        Self { family, method }
    }

    /// Returns `true` if this is a family-level identifier (no
    /// specific method).
    ///
    /// Family-level identifiers have an empty `method` field and
    /// display as just the family name (e.g. `"node.power"`).
    ///
    /// ```
    /// use review_protocol::service_id;
    ///
    /// assert!(service_id::NODE_POWER.is_family());
    /// assert!(!service_id::NODE_POWER_REBOOT.is_family());
    /// ```
    #[must_use]
    pub const fn is_family(&self) -> bool {
        self.method.is_empty()
    }
}

impl fmt::Display for ServiceId {
    /// Formats the identifier as `"{family}.{method}"` for
    /// method-level or `"{family}"` for family-level identifiers.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.method.is_empty() {
            write!(f, "{}", self.family)
        } else {
            write!(f, "{}.{}", self.family, self.method)
        }
    }
}

// ── Node family-level identifiers ─────────────────────────────
//
// Family-level constants represent a node service family without
// specifying a particular method.  Use the corresponding
// method-level constant (e.g. [`NODE_SERVICE_START`]) when the
// exact operation is known.

pub const NODE_SERVICE: ServiceId = ServiceId::new("node.service", "");
pub const NODE_NETWORK_INTERFACE: ServiceId = ServiceId::new("node.network_interface", "");
pub const NODE_HOSTNAME: ServiceId = ServiceId::new("node.hostname", "");
pub const NODE_TIME_SYNC: ServiceId = ServiceId::new("node.time_sync", "");
/// The host-backup request family.
pub const NODE_BACKUP: ServiceId = ServiceId::new("node.backup", "");

pub const NODE_HOSTS: ServiceId = ServiceId::new("node.hosts", "");
pub const NODE_LOGGING: ServiceId = ServiceId::new("node.logging", "");
pub const NODE_REMOTE_ACCESS: ServiceId = ServiceId::new("node.remote_access", "");
pub const NODE_POWER: ServiceId = ServiceId::new("node.power", "");
pub const NODE_OBSERVATION: ServiceId = ServiceId::new("node.observation", "");
pub const NODE_VERSION: ServiceId = ServiceId::new("node.version", "");
pub const NODE_PACKAGE: ServiceId = ServiceId::new("node.package", "");
pub const NODE_ENROLL: ServiceId = ServiceId::new("node.enroll", "");

// ── node.service (method-level) ───────────────────────────────

pub const NODE_SERVICE_START: ServiceId = ServiceId::new("node.service", "start");
pub const NODE_SERVICE_STOP: ServiceId = ServiceId::new("node.service", "stop");
pub const NODE_SERVICE_STATUS: ServiceId = ServiceId::new("node.service", "status");
pub const NODE_SERVICE_RESTART: ServiceId = ServiceId::new("node.service", "restart");

// ── node.network_interface ─────────────────────────────────────

pub const NODE_NETWORK_INTERFACE_LIST: ServiceId = ServiceId::new("node.network_interface", "list");
pub const NODE_NETWORK_INTERFACE_GET: ServiceId = ServiceId::new("node.network_interface", "get");
pub const NODE_NETWORK_INTERFACE_SET: ServiceId = ServiceId::new("node.network_interface", "set");
pub const NODE_NETWORK_INTERFACE_RESET_CONFIG: ServiceId =
    ServiceId::new("node.network_interface", "reset_config");
pub const NODE_NETWORK_INTERFACE_REMOVE: ServiceId =
    ServiceId::new("node.network_interface", "remove");

// ── node.hostname ──────────────────────────────────────────────

pub const NODE_HOSTNAME_GET: ServiceId = ServiceId::new("node.hostname", "get");
pub const NODE_HOSTNAME_SET: ServiceId = ServiceId::new("node.hostname", "set");

// ── node.time_sync ─────────────────────────────────────────────

pub const NODE_TIME_SYNC_GET: ServiceId = ServiceId::new("node.time_sync", "get");
pub const NODE_TIME_SYNC_SET: ServiceId = ServiceId::new("node.time_sync", "set");
pub const NODE_TIME_SYNC_ENABLE: ServiceId = ServiceId::new("node.time_sync", "enable");
pub const NODE_TIME_SYNC_DISABLE: ServiceId = ServiceId::new("node.time_sync", "disable");
pub const NODE_TIME_SYNC_STATUS: ServiceId = ServiceId::new("node.time_sync", "status");

/// The `state` backup request.
pub const NODE_BACKUP_STATE: ServiceId = ServiceId::new("node.backup", "state");
/// The `assign_host` backup request.
pub const NODE_BACKUP_ASSIGN_HOST: ServiceId = ServiceId::new("node.backup", "assign_host");
/// The `set_host` backup request.
pub const NODE_BACKUP_SET_HOST: ServiceId = ServiceId::new("node.backup", "set_host");
/// The `begin` backup request.
pub const NODE_BACKUP_BEGIN: ServiceId = ServiceId::new("node.backup", "begin");
/// The `start` backup request.
pub const NODE_BACKUP_START: ServiceId = ServiceId::new("node.backup", "start");
/// The `step_status` backup request.
pub const NODE_BACKUP_STEP_STATUS: ServiceId = ServiceId::new("node.backup", "step_status");
/// The `fail` backup request.
pub const NODE_BACKUP_FAIL: ServiceId = ServiceId::new("node.backup", "fail");
/// The `outcomes` backup request.
pub const NODE_BACKUP_OUTCOMES: ServiceId = ServiceId::new("node.backup", "outcomes");
/// The `record` backup request.
pub const NODE_BACKUP_RECORD: ServiceId = ServiceId::new("node.backup", "record");

// ── node.hosts ───────────────────────────────────────────────

pub const NODE_HOSTS_REPLACE: ServiceId = ServiceId::new("node.hosts", "replace");

// ── node.logging ───────────────────────────────────────────────

pub const NODE_LOGGING_GET: ServiceId = ServiceId::new("node.logging", "get");
pub const NODE_LOGGING_SET: ServiceId = ServiceId::new("node.logging", "set");
pub const NODE_LOGGING_CLEAR: ServiceId = ServiceId::new("node.logging", "clear");
pub const NODE_LOGGING_RESTART: ServiceId = ServiceId::new("node.logging", "restart");

// ── node.remote_access ─────────────────────────────────────────

pub const NODE_REMOTE_ACCESS_GET: ServiceId = ServiceId::new("node.remote_access", "get");
pub const NODE_REMOTE_ACCESS_SET: ServiceId = ServiceId::new("node.remote_access", "set");
pub const NODE_REMOTE_ACCESS_RESTART: ServiceId = ServiceId::new("node.remote_access", "restart");

// ── node.power ─────────────────────────────────────────────────

pub const NODE_POWER_REBOOT: ServiceId = ServiceId::new("node.power", "reboot");
pub const NODE_POWER_SHUTDOWN: ServiceId = ServiceId::new("node.power", "shutdown");
pub const NODE_POWER_GRACEFUL_REBOOT: ServiceId = ServiceId::new("node.power", "graceful_reboot");
pub const NODE_POWER_GRACEFUL_SHUTDOWN: ServiceId =
    ServiceId::new("node.power", "graceful_shutdown");

// ── node.observation ───────────────────────────────────────────

pub const NODE_OBSERVATION_PROCESS_LIST: ServiceId =
    ServiceId::new("node.observation", "process_list");
pub const NODE_OBSERVATION_RESOURCE_USAGE: ServiceId =
    ServiceId::new("node.observation", "resource_usage");
pub const NODE_OBSERVATION_UPTIME: ServiceId = ServiceId::new("node.observation", "uptime");
pub const NODE_OBSERVATION_FILESYSTEMS: ServiceId =
    ServiceId::new("node.observation", "filesystems");

// ── node.version ───────────────────────────────────────────────

pub const NODE_VERSION_GET: ServiceId = ServiceId::new("node.version", "get");
pub const NODE_VERSION_SET_OS: ServiceId = ServiceId::new("node.version", "set_os_version");
pub const NODE_VERSION_SET_PRODUCT: ServiceId =
    ServiceId::new("node.version", "set_product_version");

// ── node.package ───────────────────────────────────────────────

pub const NODE_PACKAGE_INSTALL: ServiceId = ServiceId::new("node.package", "install");
pub const NODE_PACKAGE_REMOVE: ServiceId = ServiceId::new("node.package", "remove");
pub const NODE_PACKAGE_LIST: ServiceId = ServiceId::new("node.package", "list");
pub const NODE_PACKAGE_STATUS: ServiceId = ServiceId::new("node.package", "status");
pub const NODE_PACKAGE_LIST_HOST_PORTS: ServiceId =
    ServiceId::new("node.package", "list_host_ports");
pub const NODE_PACKAGE_APPLY_CONFIG: ServiceId = ServiceId::new("node.package", "apply_config");

// ── node.enroll ────────────────────────────────────────────────

pub const NODE_ENROLL_REGISTER: ServiceId = ServiceId::new("node.enroll", "register");
pub const NODE_ENROLL_DEREGISTER: ServiceId = ServiceId::new("node.enroll", "deregister");

// ── common ─────────────────────────────────────────────────────
//
// Legacy/common operations that are relevant for dispatch and
// compatibility during the transition to service families.

pub const COMMON_DNS_START: ServiceId = ServiceId::new("common", "dns_start");
pub const COMMON_DNS_STOP: ServiceId = ServiceId::new("common", "dns_stop");
pub const COMMON_RELOAD_CONFIG: ServiceId = ServiceId::new("common", "reload_config");
pub const COMMON_UPDATE_CONFIG: ServiceId = ServiceId::new("common", "update_config");
pub const COMMON_DELETE_CUSTOMER_DATA: ServiceId = ServiceId::new("common", "delete_customer_data");
pub const COMMON_RELOAD_TI: ServiceId = ServiceId::new("common", "reload_ti");
pub const COMMON_TOR_EXIT_NODE_LIST: ServiceId = ServiceId::new("common", "tor_exit_node_list");
pub const COMMON_TRUSTED_DOMAIN_LIST: ServiceId = ServiceId::new("common", "trusted_domain_list");
pub const COMMON_TIME_SERIES_GENERATION_POLICY_LIST: ServiceId =
    ServiceId::new("common", "time_series_generation_policy_list");
pub const COMMON_DELETE_TIME_SERIES_GENERATION_POLICY: ServiceId =
    ServiceId::new("common", "delete_time_series_generation_policy");
pub const COMMON_RELOAD_FILTER_RULE: ServiceId = ServiceId::new("common", "reload_filter_rule");
pub const COMMON_INTERNAL_NETWORK_LIST: ServiceId =
    ServiceId::new("common", "internal_network_list");
pub const COMMON_EXCLUSION_LIST: ServiceId = ServiceId::new("common", "exclusion_list");
pub const COMMON_WATCHLIST: ServiceId = ServiceId::new("common", "watchlist");
pub const COMMON_ECHO: ServiceId = ServiceId::new("common", "echo");
pub const COMMON_TRUSTED_USER_AGENT_LIST: ServiceId =
    ServiceId::new("common", "trusted_user_agent_list");
pub const COMMON_SEMI_SUPERVISED_MODELS: ServiceId =
    ServiceId::new("common", "semi_supervised_models");
pub const COMMON_RENEW_CERTIFICATE: ServiceId = ServiceId::new("common", "renew_certificate");
/// The complete indicator list push, request 28.
pub const COMMON_INDICATOR_LISTS: ServiceId = ServiceId::new("common", "indicator_lists");
/// The complete quiet endpoint list push, request 29.
pub const COMMON_QUIET_ENDPOINTS: ServiceId = ServiceId::new("common", "quiet_endpoints");
/// The complete site map push, request 30.
pub const COMMON_SITE_MAP: ServiceId = ServiceId::new("common", "site_map");
/// The complete detection scenario list push, request 40.
pub const COMMON_DETECTION_SCENARIOS: ServiceId = ServiceId::new("common", "detection_scenarios");
pub const COMMON_SIGNATURE_RULES: ServiceId = ServiceId::new("common", "signature_rules");

// ── packet ─────────────────────────────────────────────────────
//
// Packet storage rules, holds and packet extraction, which the Central
// Manager sends a sensor.

/// The complete packet storage rule list push, request 31.
pub const PACKET_SET_STORAGE_RULES: ServiceId = ServiceId::new("packet", "set_storage_rules");
/// The complete packet hold list push, request 32.
pub const PACKET_SET_HOLDS: ServiceId = ServiceId::new("packet", "set_holds");
/// The request for one packet hold, request 33.
pub const PACKET_HOLD: ServiceId = ServiceId::new("packet", "hold");
/// The release of one packet hold, request 34.
pub const PACKET_RELEASE_HOLD: ServiceId = ServiceId::new("packet", "release_hold");
/// The query of the packet storage status, request 35.
pub const PACKET_STORAGE_STATUS: ServiceId = ServiceId::new("packet", "storage_status");
/// The start of a packet extraction, request 36.
pub const PACKET_START_EXTRACTION: ServiceId = ServiceId::new("packet", "start_extraction");
/// The query of the status of a sensor job, request 37.
pub const PACKET_EXTRACTION_STATUS: ServiceId = ServiceId::new("packet", "extraction_status");
/// The upload of the file of a sensor job, request 38.
pub const PACKET_UPLOAD: ServiceId = ServiceId::new("packet", "upload");
/// The cancellation of a sensor job, whose file is deleted, request 39.
pub const PACKET_CANCEL_EXTRACTION: ServiceId = ServiceId::new("packet", "cancel_extraction");

// ── sensor ─────────────────────────────────────────────────────
//
// Requests the Central Manager sends a sensor about what it counts.

/// The complete channel list push, request 41.
pub const SENSOR_SET_CHANNELS: ServiceId = ServiceId::new("sensor", "set_channels");

// ── engine ─────────────────────────────────────────────────────
//
// Requests the Central Manager sends an Unsupervised Engine.

pub const ENGINE_TRAIN_MODEL: ServiceId = ServiceId::new("engine", "train_model");
pub const ENGINE_CLONE_MODEL: ServiceId = ServiceId::new("engine", "clone_model");
pub const ENGINE_CANCEL_RUN: ServiceId = ServiceId::new("engine", "cancel_run");
pub const ENGINE_RUN_DETECTOR_ONCE: ServiceId = ServiceId::new("engine", "run_detector_once");

// ── server.data_source ────────────────────────────────────────

pub const SERVER_DATA_SOURCE_GET: ServiceId = ServiceId::new("server.data_source", "get");
pub const SERVER_DATA_SOURCE_LIST: ServiceId = ServiceId::new("server.data_source", "list");
pub const SERVER_DATA_SOURCE_INSERT: ServiceId = ServiceId::new("server.data_source", "insert");

// ── server.model ──────────────────────────────────────────────

pub const SERVER_MODEL_GET: ServiceId = ServiceId::new("server.model", "get");
pub const SERVER_MODEL_GET_NAMES: ServiceId = ServiceId::new("server.model", "get_names");
pub const SERVER_MODEL_INSERT: ServiceId = ServiceId::new("server.model", "insert");
pub const SERVER_MODEL_REMOVE: ServiceId = ServiceId::new("server.model", "remove");
pub const SERVER_MODEL_UPDATE: ServiceId = ServiceId::new("server.model", "update");
pub const SERVER_MODEL_GET_PRETRAINED: ServiceId = ServiceId::new("server.model", "get_pretrained");

// ── server.indicator ──────────────────────────────────────────

pub const SERVER_INDICATOR_GET: ServiceId = ServiceId::new("server.indicator", "get");

// ── server.event ──────────────────────────────────────────────

pub const SERVER_EVENT_GET_MAX_ID_NUM: ServiceId = ServiceId::new("server.event", "get_max_id_num");
pub const SERVER_EVENT_INSERT_LABELS: ServiceId = ServiceId::new("server.event", "insert_labels");

// ── server.statistics ─────────────────────────────────────────

pub const SERVER_STATISTICS_INSERT_COLUMN: ServiceId =
    ServiceId::new("server.statistics", "insert_column");
pub const SERVER_STATISTICS_INSERT_TIME_SERIES: ServiceId =
    ServiceId::new("server.statistics", "insert_time_series");

// ── server.outlier ────────────────────────────────────────────

pub const SERVER_OUTLIER_GET: ServiceId = ServiceId::new("server.outlier", "get");
pub const SERVER_OUTLIER_REMOVE: ServiceId = ServiceId::new("server.outlier", "remove");
pub const SERVER_OUTLIER_UPDATE: ServiceId = ServiceId::new("server.outlier", "update");

// ── server.cluster ────────────────────────────────────────────

pub const SERVER_CLUSTER_UPDATE: ServiceId = ServiceId::new("server.cluster", "update");

// ── server.label ──────────────────────────────────────────────

pub const SERVER_LABEL_GET_DB_PATTERNS: ServiceId =
    ServiceId::new("server.label", "get_db_patterns");

// ── server.certificate ────────────────────────────────────────

pub const SERVER_CERTIFICATE_RENEW: ServiceId = ServiceId::new("server.certificate", "renew");

// ── server.config ─────────────────────────────────────────────

pub const SERVER_CONFIG_GET: ServiceId = ServiceId::new("server.config", "get");

// ── server.list ───────────────────────────────────────────────
//
// Server-side query operations for lists that the client pushes.

pub const SERVER_LIST_TRUSTED_DOMAIN: ServiceId = ServiceId::new("server.list", "trusted_domain");
pub const SERVER_LIST_TOR_EXIT_NODE: ServiceId = ServiceId::new("server.list", "tor_exit_node");
pub const SERVER_LIST_INTERNAL_NETWORK: ServiceId =
    ServiceId::new("server.list", "internal_network");
pub const SERVER_LIST_EXCLUSION_LIST: ServiceId = ServiceId::new("server.list", "exclusion_list");
pub const SERVER_LIST_WATCHLIST: ServiceId = ServiceId::new("server.list", "watchlist");
pub const SERVER_LIST_TRUSTED_USER_AGENT: ServiceId =
    ServiceId::new("server.list", "trusted_user_agent");
pub const SERVER_LIST_TIME_SERIES_GENERATION_POLICY: ServiceId =
    ServiceId::new("server.list", "time_series_generation_policy");

// ── server.customer_data_deletion ──────────────────────────────

pub const SERVER_CUSTOMER_DATA_DELETION_REPORT: ServiceId =
    ServiceId::new("server.customer_data_deletion", "report");

// ── server.run ────────────────────────────────────────────────

pub const SERVER_RUN_UPLOAD_MODEL: ServiceId = ServiceId::new("server.run", "upload_model");
pub const SERVER_RUN_REPORT: ServiceId = ServiceId::new("server.run", "report");
pub const SERVER_RUN_REPORT_ACTIVE: ServiceId = ServiceId::new("server.run", "report_active");

// ── server.detector ───────────────────────────────────────────

pub const SERVER_DETECTOR_REPORT_STATUS: ServiceId =
    ServiceId::new("server.detector", "report_status");

// ── server.exclusion_list ─────────────────────────────────────
//
// What a Semi-supervised Engine reports about its exclusion list.

pub const SERVER_EXCLUSION_LIST_REPORT_COUNTS: ServiceId =
    ServiceId::new("server.exclusion_list", "report_counts");

// ── server.signature_rules ────────────────────────────────────
//
// The signature rule sets and indicator lists a Semi-supervised Engine pulls,
// and the shared matching status it reports.

/// The complete indicator list pull, request 58.
pub const SERVER_INDICATOR_LISTS_GET: ServiceId = ServiceId::new("server.indicator_lists", "get");
pub const SERVER_SIGNATURE_RULES_GET: ServiceId = ServiceId::new("server.signature_rules", "get");
pub const SERVER_SIGNATURE_RULES_REPORT_STATUS: ServiceId =
    ServiceId::new("server.signature_rules", "report_status");

// ── server.rule_outlines ─────────────────────────────────────

/// The rule outlines pull service, request 71.
pub const SERVER_RULE_OUTLINES_GET: ServiceId = ServiceId::new("server.rule_outlines", "get");

// ── server.engine_endpoints and server.quiet_endpoints ────────
//
// The endpoints a Semi-supervised Engine node serves, and those that have
// gone quiet, which it pulls.

/// The engine endpoint list pull, request 59.
pub const SERVER_ENGINE_ENDPOINTS_GET: ServiceId = ServiceId::new("server.engine_endpoints", "get");
/// The complete quiet endpoint list pull, request 60.
pub const SERVER_QUIET_ENDPOINTS_GET: ServiceId = ServiceId::new("server.quiet_endpoints", "get");

/// The `server.endpoint_sources.get` operation.
pub const SERVER_ENDPOINT_SOURCES_GET: ServiceId = ServiceId::new("server.endpoint_sources", "get");
/// The `server.record_filter.report_training` operation.
pub const SERVER_RECORD_FILTER_REPORT_TRAINING: ServiceId =
    ServiceId::new("server.record_filter", "report_training");
/// The `server.record_filter.report_round` operation.
pub const SERVER_RECORD_FILTER_REPORT_ROUND: ServiceId =
    ServiceId::new("server.record_filter", "report_round");

// ── server.site_map ───────────────────────────────────────────
//
// The site map of its customer, which an agent pulls.

/// The complete site map pull, request 66.
pub const SERVER_SITE_MAP_GET: ServiceId = ServiceId::new("server.site_map", "get");

// ── server.device_occupancies ─────────────────────────────────
//
// Which device used which IP when, which an engine asks to judge time series
// by device.

/// The device occupancy request, request 67.
pub const SERVER_DEVICE_OCCUPANCIES_GET: ServiceId =
    ServiceId::new("server.device_occupancies", "get");

// ── server.detection_scenarios ────────────────────────────────
//
// The detection scenarios of its customer, which a Semi-supervised Engine
// pulls, and the status it reports about them.

/// The complete detection scenario list pull, request 68.
pub const SERVER_DETECTION_SCENARIOS_GET: ServiceId =
    ServiceId::new("server.detection_scenarios", "get");
/// The detection scenario status report, request 69.
pub const SERVER_DETECTION_SCENARIOS_REPORT_STATUS: ServiceId =
    ServiceId::new("server.detection_scenarios", "report_status");

// ── server.sensor_metrics ─────────────────────────────────────
//
// What a sensor counted and measured, which it reports every minute.

/// The sensor metrics report, request 70.
pub const SERVER_SENSOR_METRICS_REPORT: ServiceId =
    ServiceId::new("server.sensor_metrics", "report");

// ── server.dai ────────────────────────────────────────────────
//
// Device identification: observations and range days an agent sends, and the
// host evidence it extracts from endpoint records.

pub const SERVER_DAI_GET_EXTRACTOR_CONFIG: ServiceId =
    ServiceId::new("server.dai", "get_extractor_config");
pub const SERVER_DAI_GET_CURSORS: ServiceId = ServiceId::new("server.dai", "get_cursors");
pub const SERVER_DAI_SEND_OBSERVATIONS: ServiceId =
    ServiceId::new("server.dai", "send_observations");
pub const SERVER_DAI_BEGIN_RANGE_DAY: ServiceId = ServiceId::new("server.dai", "begin_range_day");
pub const SERVER_DAI_RENEW_RANGE_DAY: ServiceId = ServiceId::new("server.dai", "renew_range_day");
pub const SERVER_DAI_SEND_RANGE_DAY: ServiceId = ServiceId::new("server.dai", "send_range_day");
pub const SERVER_DAI_REPORT_RANGE_LATE: ServiceId =
    ServiceId::new("server.dai", "report_range_late");
/// The `server.dai.get_host_config` operation, request 61.
pub const SERVER_DAI_GET_HOST_CONFIG: ServiceId = ServiceId::new("server.dai", "get_host_config");
/// The `server.dai.send_host_observations` operation, request 62.
pub const SERVER_DAI_SEND_HOST_OBSERVATIONS: ServiceId =
    ServiceId::new("server.dai", "send_host_observations");
/// The `server.dai.send_host_snapshot` operation, request 63.
pub const SERVER_DAI_SEND_HOST_SNAPSHOT: ServiceId =
    ServiceId::new("server.dai", "send_host_snapshot");
/// The `server.dai.confirm_host_snapshots` operation, request 64.
pub const SERVER_DAI_CONFIRM_HOST_SNAPSHOTS: ServiceId =
    ServiceId::new("server.dai", "confirm_host_snapshots");
/// The `server.dai.send_host_status` operation, request 65.
pub const SERVER_DAI_SEND_HOST_STATUS: ServiceId = ServiceId::new("server.dai", "send_host_status");

// ── Node request → method-level ServiceId ──────────────────────
//
// Each node request enum variant maps to the specific method-level
// `ServiceId`, enabling fine-grained authorization when the typed
// request is available (e.g. on the REview-to-agent path).

use crate::types::node::{
    NodeBackupRequest, NodeEnrollRequest, NodeHostnameRequest, NodeHostsRequest,
    NodeLoggingRequest, NodeNetworkInterfaceRequest, NodeObservationRequest, NodePackageRequest,
    NodePowerRequest, NodeRemoteAccessRequest, NodeServiceRequest, NodeTimeSyncRequest,
    NodeVersionRequest,
};

impl NodeServiceRequest {
    /// Returns the method-level [`ServiceId`] for this request.
    #[must_use]
    pub fn service_id(&self) -> ServiceId {
        match self {
            Self::Start { .. } => NODE_SERVICE_START,
            Self::Stop { .. } => NODE_SERVICE_STOP,
            Self::Status { .. } => NODE_SERVICE_STATUS,
            Self::Restart { .. } => NODE_SERVICE_RESTART,
        }
    }
}

impl NodeNetworkInterfaceRequest {
    /// Returns the method-level [`ServiceId`] for this request.
    #[must_use]
    pub fn service_id(&self) -> ServiceId {
        match self {
            Self::List { .. } => NODE_NETWORK_INTERFACE_LIST,
            Self::Get { .. } => NODE_NETWORK_INTERFACE_GET,
            Self::Set { .. } => NODE_NETWORK_INTERFACE_SET,
            Self::ResetConfig { .. } => NODE_NETWORK_INTERFACE_RESET_CONFIG,
            Self::Remove { .. } => NODE_NETWORK_INTERFACE_REMOVE,
        }
    }
}

impl NodeHostnameRequest {
    /// Returns the method-level [`ServiceId`] for this request.
    #[must_use]
    pub fn service_id(&self) -> ServiceId {
        match self {
            Self::Get => NODE_HOSTNAME_GET,
            Self::Set { .. } => NODE_HOSTNAME_SET,
        }
    }
}

impl NodeTimeSyncRequest {
    /// Returns the method-level [`ServiceId`] for this request.
    #[must_use]
    pub fn service_id(&self) -> ServiceId {
        match self {
            Self::Get => NODE_TIME_SYNC_GET,
            Self::Set { .. } => NODE_TIME_SYNC_SET,
            Self::Enable => NODE_TIME_SYNC_ENABLE,
            Self::Disable => NODE_TIME_SYNC_DISABLE,
            Self::Status => NODE_TIME_SYNC_STATUS,
        }
    }
}

impl NodeBackupRequest {
    /// Returns the method-level [`ServiceId`] for this request.
    #[must_use]
    pub fn service_id(&self) -> ServiceId {
        match self {
            Self::State => NODE_BACKUP_STATE,
            Self::AssignHost { .. } => NODE_BACKUP_ASSIGN_HOST,
            Self::SetHost(..) => NODE_BACKUP_SET_HOST,
            Self::Begin { .. } => NODE_BACKUP_BEGIN,
            Self::Start(..) => NODE_BACKUP_START,
            Self::StepStatus { .. } => NODE_BACKUP_STEP_STATUS,
            Self::Fail { .. } => NODE_BACKUP_FAIL,
            Self::Outcomes { .. } => NODE_BACKUP_OUTCOMES,
            Self::Record(..) => NODE_BACKUP_RECORD,
        }
    }
}

impl NodeHostsRequest {
    /// Returns the method-level [`ServiceId`] for this request.
    #[must_use]
    pub fn service_id(&self) -> ServiceId {
        match self {
            Self::Replace { .. } => NODE_HOSTS_REPLACE,
        }
    }
}

impl NodeLoggingRequest {
    /// Returns the method-level [`ServiceId`] for this request.
    #[must_use]
    pub fn service_id(&self) -> ServiceId {
        match self {
            Self::Get => NODE_LOGGING_GET,
            Self::Set { .. } => NODE_LOGGING_SET,
            Self::Clear => NODE_LOGGING_CLEAR,
            Self::Restart => NODE_LOGGING_RESTART,
        }
    }
}

impl NodeRemoteAccessRequest {
    /// Returns the method-level [`ServiceId`] for this request.
    #[must_use]
    pub fn service_id(&self) -> ServiceId {
        match self {
            Self::Get => NODE_REMOTE_ACCESS_GET,
            Self::Set { .. } => NODE_REMOTE_ACCESS_SET,
            Self::Restart => NODE_REMOTE_ACCESS_RESTART,
        }
    }
}

impl NodePowerRequest {
    /// Returns the method-level [`ServiceId`] for this request.
    #[must_use]
    pub fn service_id(&self) -> ServiceId {
        match self {
            Self::Reboot => NODE_POWER_REBOOT,
            Self::Shutdown => NODE_POWER_SHUTDOWN,
            Self::GracefulReboot => NODE_POWER_GRACEFUL_REBOOT,
            Self::GracefulShutdown => NODE_POWER_GRACEFUL_SHUTDOWN,
        }
    }
}

impl NodeObservationRequest {
    /// Returns the method-level [`ServiceId`] for this request.
    #[must_use]
    pub fn service_id(&self) -> ServiceId {
        match self {
            Self::ProcessList => NODE_OBSERVATION_PROCESS_LIST,
            Self::ResourceUsage => NODE_OBSERVATION_RESOURCE_USAGE,
            Self::Uptime => NODE_OBSERVATION_UPTIME,
            Self::Filesystems => NODE_OBSERVATION_FILESYSTEMS,
        }
    }
}

impl NodeVersionRequest {
    /// Returns the method-level [`ServiceId`] for this request.
    #[must_use]
    pub fn service_id(&self) -> ServiceId {
        match self {
            Self::Get => NODE_VERSION_GET,
            Self::SetOsVersion { .. } => NODE_VERSION_SET_OS,
            Self::SetProductVersion { .. } => NODE_VERSION_SET_PRODUCT,
        }
    }
}

impl NodePackageRequest {
    /// Returns the method-level [`ServiceId`] for this request.
    #[must_use]
    pub fn service_id(&self) -> ServiceId {
        match self {
            Self::Install { .. } => NODE_PACKAGE_INSTALL,
            Self::Remove { .. } => NODE_PACKAGE_REMOVE,
            Self::ListInstalled => NODE_PACKAGE_LIST,
            Self::Status { .. } => NODE_PACKAGE_STATUS,
            Self::ListHostPorts => NODE_PACKAGE_LIST_HOST_PORTS,
            Self::ApplyConfig { .. } => NODE_PACKAGE_APPLY_CONFIG,
        }
    }
}

impl NodeEnrollRequest {
    /// Returns the method-level [`ServiceId`] for this request.
    #[must_use]
    pub fn service_id(&self) -> ServiceId {
        match self {
            Self::Register { .. } => NODE_ENROLL_REGISTER,
            Self::Deregister { .. } => NODE_ENROLL_DEREGISTER,
        }
    }
}

// ── RequestCode → ServiceId mapping ────────────────────────────
//
// Maps wire request codes to their logical service identifiers.
// This is an explicit match table so that the mapping does not
// depend on numeric request-code values.

#[cfg(any(feature = "client", feature = "server"))]
use crate::client::RequestCode as ClientRequestCode;
#[cfg(any(feature = "client", feature = "server"))]
use crate::server::RequestCode as ServerRequestCode;

/// Maps a client-side wire [`ClientRequestCode`](crate::client::RequestCode)
/// to its logical [`ServiceId`].
///
/// Returns `None` for `RequestCode::Unknown` or any code that does
/// not have a defined logical identifier.
///
/// Legacy flat codes that identify a specific operation map to a
/// **method-level** identifier.  Node family codes (e.g.
/// `NodePower`) map to a **family-level** identifier because the
/// specific method is only known after payload deserialization.
#[cfg(any(feature = "client", feature = "server"))]
#[must_use]
#[allow(dead_code)] // used by tests; retained for symmetry with from_server_request_code
pub(crate) fn from_client_request_code(code: ClientRequestCode) -> Option<ServiceId> {
    match code {
        // Legacy flat codes — these identify a specific operation.
        ClientRequestCode::DnsStart => Some(COMMON_DNS_START),
        ClientRequestCode::DnsStop => Some(COMMON_DNS_STOP),
        ClientRequestCode::Reboot => Some(NODE_POWER_REBOOT),
        ClientRequestCode::ReloadConfig => Some(COMMON_RELOAD_CONFIG),
        ClientRequestCode::ReloadTi => Some(COMMON_RELOAD_TI),
        ClientRequestCode::ResourceUsage => Some(NODE_OBSERVATION_RESOURCE_USAGE),
        ClientRequestCode::TorExitNodeList => Some(COMMON_TOR_EXIT_NODE_LIST),
        ClientRequestCode::TimeSeriesGenerationPolicyList => {
            Some(COMMON_TIME_SERIES_GENERATION_POLICY_LIST)
        }
        ClientRequestCode::ReloadFilterRule => Some(COMMON_RELOAD_FILTER_RULE),
        ClientRequestCode::UpdateConfig => Some(COMMON_UPDATE_CONFIG),
        ClientRequestCode::DeleteCustomerData => Some(COMMON_DELETE_CUSTOMER_DATA),
        ClientRequestCode::DeleteTimeSeriesGenerationPolicy => {
            Some(COMMON_DELETE_TIME_SERIES_GENERATION_POLICY)
        }
        ClientRequestCode::InternalNetworkList => Some(COMMON_INTERNAL_NETWORK_LIST),
        ClientRequestCode::ExclusionList => Some(COMMON_EXCLUSION_LIST),
        ClientRequestCode::Watchlist => Some(COMMON_WATCHLIST),
        ClientRequestCode::EchoRequest => Some(COMMON_ECHO),
        ClientRequestCode::TrustedUserAgentList => Some(COMMON_TRUSTED_USER_AGENT_LIST),
        ClientRequestCode::TrustedDomainList => Some(COMMON_TRUSTED_DOMAIN_LIST),
        ClientRequestCode::ProcessList => Some(NODE_OBSERVATION_PROCESS_LIST),
        ClientRequestCode::SemiSupervisedModels => Some(COMMON_SEMI_SUPERVISED_MODELS),
        ClientRequestCode::Shutdown => Some(NODE_POWER_SHUTDOWN),
        ClientRequestCode::SignatureRules => Some(COMMON_SIGNATURE_RULES),
        ClientRequestCode::IndicatorLists => Some(COMMON_INDICATOR_LISTS),
        ClientRequestCode::QuietEndpoints => Some(COMMON_QUIET_ENDPOINTS),
        ClientRequestCode::SiteMap => Some(COMMON_SITE_MAP),
        ClientRequestCode::DetectionScenarios => Some(COMMON_DETECTION_SCENARIOS),
        ClientRequestCode::SetPacketStorageRules => Some(PACKET_SET_STORAGE_RULES),
        ClientRequestCode::SetPacketHolds => Some(PACKET_SET_HOLDS),
        ClientRequestCode::HoldPackets => Some(PACKET_HOLD),
        ClientRequestCode::ReleasePacketHold => Some(PACKET_RELEASE_HOLD),
        ClientRequestCode::PacketStorageStatus => Some(PACKET_STORAGE_STATUS),
        ClientRequestCode::StartPacketExtraction => Some(PACKET_START_EXTRACTION),
        ClientRequestCode::PacketExtractionStatus => Some(PACKET_EXTRACTION_STATUS),
        ClientRequestCode::UploadPackets => Some(PACKET_UPLOAD),
        ClientRequestCode::CancelPacketExtraction => Some(PACKET_CANCEL_EXTRACTION),
        ClientRequestCode::SetSensorChannels => Some(SENSOR_SET_CHANNELS),

        // Node feature-family codes.  These map to the family
        // level; the specific method is determined by deserializing
        // the request payload, not by the wire code alone.
        ClientRequestCode::NodeService => Some(NODE_SERVICE),
        ClientRequestCode::NodeNetworkInterface => Some(NODE_NETWORK_INTERFACE),
        ClientRequestCode::NodeHostname => Some(NODE_HOSTNAME),
        ClientRequestCode::NodeTimeSync => Some(NODE_TIME_SYNC),
        ClientRequestCode::NodeHosts => Some(NODE_HOSTS),
        ClientRequestCode::NodeBackup => Some(NODE_BACKUP),
        ClientRequestCode::NodeLogging => Some(NODE_LOGGING),
        ClientRequestCode::NodeRemoteAccess => Some(NODE_REMOTE_ACCESS),
        ClientRequestCode::NodePower => Some(NODE_POWER),
        ClientRequestCode::NodeObservation => Some(NODE_OBSERVATION),
        ClientRequestCode::NodeVersion => Some(NODE_VERSION),
        ClientRequestCode::NodePackage => Some(NODE_PACKAGE),
        ClientRequestCode::NodeEnroll => Some(NODE_ENROLL),

        // Unsupervised Engine codes.
        ClientRequestCode::TrainModel => Some(ENGINE_TRAIN_MODEL),
        ClientRequestCode::CloneModel => Some(ENGINE_CLONE_MODEL),
        ClientRequestCode::CancelRun => Some(ENGINE_CANCEL_RUN),
        ClientRequestCode::RunDetectorOnce => Some(ENGINE_RUN_DETECTOR_ONCE),

        ClientRequestCode::Unknown => None,
    }
}

/// Maps a server-side wire [`ServerRequestCode`](crate::server::RequestCode)
/// to its logical [`ServiceId`].
///
/// Returns `None` for `RequestCode::Unknown` or any code that does
/// not have a defined logical identifier.  Each server request code
/// maps to a specific method-level identifier.
#[cfg(any(feature = "client", feature = "server"))]
#[must_use]
#[allow(dead_code)] // used by tests and the server session runner; unused under client-only builds
pub(crate) fn from_server_request_code(code: ServerRequestCode) -> Option<ServiceId> {
    match code {
        ServerRequestCode::GetDataSource => Some(SERVER_DATA_SOURCE_GET),
        ServerRequestCode::GetDataSourceList => Some(SERVER_DATA_SOURCE_LIST),
        ServerRequestCode::InsertDataSource => Some(SERVER_DATA_SOURCE_INSERT),
        ServerRequestCode::GetModel => Some(SERVER_MODEL_GET),
        ServerRequestCode::GetModelNames => Some(SERVER_MODEL_GET_NAMES),
        ServerRequestCode::InsertModel => Some(SERVER_MODEL_INSERT),
        ServerRequestCode::RemoveModel => Some(SERVER_MODEL_REMOVE),
        ServerRequestCode::UpdateModel => Some(SERVER_MODEL_UPDATE),
        ServerRequestCode::GetPretrainedModel => Some(SERVER_MODEL_GET_PRETRAINED),
        ServerRequestCode::GetIndicator => Some(SERVER_INDICATOR_GET),
        ServerRequestCode::GetMaxEventIdNum => Some(SERVER_EVENT_GET_MAX_ID_NUM),
        ServerRequestCode::InsertDetectionEvents => Some(SERVER_EVENT_INSERT_LABELS),
        ServerRequestCode::InsertColumnStatistics => Some(SERVER_STATISTICS_INSERT_COLUMN),
        ServerRequestCode::InsertTimeSeries => Some(SERVER_STATISTICS_INSERT_TIME_SERIES),
        ServerRequestCode::RemoveOutliers => Some(SERVER_OUTLIER_REMOVE),
        ServerRequestCode::UpdateOutliers => Some(SERVER_OUTLIER_UPDATE),
        ServerRequestCode::GetOutliers => Some(SERVER_OUTLIER_GET),
        ServerRequestCode::UpdateClusters => Some(SERVER_CLUSTER_UPDATE),
        ServerRequestCode::GetLabelDbPatterns => Some(SERVER_LABEL_GET_DB_PATTERNS),
        ServerRequestCode::RenewCertificate => Some(SERVER_CERTIFICATE_RENEW),
        ServerRequestCode::GetConfig => Some(SERVER_CONFIG_GET),
        ServerRequestCode::GetTrustedDomainList => Some(SERVER_LIST_TRUSTED_DOMAIN),
        ServerRequestCode::GetTorExitNodeList => Some(SERVER_LIST_TOR_EXIT_NODE),
        ServerRequestCode::GetInternalNetworkList => Some(SERVER_LIST_INTERNAL_NETWORK),
        ServerRequestCode::GetExclusionList => Some(SERVER_LIST_EXCLUSION_LIST),
        ServerRequestCode::GetWatchlist => Some(SERVER_LIST_WATCHLIST),
        ServerRequestCode::GetTrustedUserAgentList => Some(SERVER_LIST_TRUSTED_USER_AGENT),
        ServerRequestCode::GetTimeSeriesGenerationPolicyList => {
            Some(SERVER_LIST_TIME_SERIES_GENERATION_POLICY)
        }
        ServerRequestCode::ReportCustomerDataDeletion => Some(SERVER_CUSTOMER_DATA_DELETION_REPORT),
        ServerRequestCode::UploadRunModel => Some(SERVER_RUN_UPLOAD_MODEL),
        ServerRequestCode::ReportRun => Some(SERVER_RUN_REPORT),
        ServerRequestCode::ReportActiveRuns => Some(SERVER_RUN_REPORT_ACTIVE),
        ServerRequestCode::ReportDetectorStatus => Some(SERVER_DETECTOR_REPORT_STATUS),
        ServerRequestCode::GetDaiExtractorConfig => Some(SERVER_DAI_GET_EXTRACTOR_CONFIG),
        ServerRequestCode::GetDaiCursors => Some(SERVER_DAI_GET_CURSORS),
        ServerRequestCode::SendDaiObservations => Some(SERVER_DAI_SEND_OBSERVATIONS),
        ServerRequestCode::BeginDaiRangeDay => Some(SERVER_DAI_BEGIN_RANGE_DAY),
        ServerRequestCode::RenewDaiRangeDay => Some(SERVER_DAI_RENEW_RANGE_DAY),
        ServerRequestCode::SendDaiRangeDay => Some(SERVER_DAI_SEND_RANGE_DAY),
        ServerRequestCode::ReportDaiRangeLate => Some(SERVER_DAI_REPORT_RANGE_LATE),
        ServerRequestCode::GetDaiHostConfig => Some(SERVER_DAI_GET_HOST_CONFIG),
        ServerRequestCode::SendDaiHostObservations => Some(SERVER_DAI_SEND_HOST_OBSERVATIONS),
        ServerRequestCode::SendDaiHostSnapshot => Some(SERVER_DAI_SEND_HOST_SNAPSHOT),
        ServerRequestCode::ConfirmDaiHostSnapshots => Some(SERVER_DAI_CONFIRM_HOST_SNAPSHOTS),
        ServerRequestCode::SendDaiHostStatus => Some(SERVER_DAI_SEND_HOST_STATUS),
        ServerRequestCode::ReportExclusionCounts => Some(SERVER_EXCLUSION_LIST_REPORT_COUNTS),
        ServerRequestCode::GetRuleOutlines => Some(SERVER_RULE_OUTLINES_GET),
        ServerRequestCode::GetSignatureRules => Some(SERVER_SIGNATURE_RULES_GET),
        ServerRequestCode::GetIndicatorLists => Some(SERVER_INDICATOR_LISTS_GET),
        ServerRequestCode::GetEngineEndpoints => Some(SERVER_ENGINE_ENDPOINTS_GET),
        ServerRequestCode::GetQuietEndpoints => Some(SERVER_QUIET_ENDPOINTS_GET),
        ServerRequestCode::GetSiteMap => Some(SERVER_SITE_MAP_GET),
        ServerRequestCode::GetDeviceOccupancies => Some(SERVER_DEVICE_OCCUPANCIES_GET),
        ServerRequestCode::GetDetectionScenarios => Some(SERVER_DETECTION_SCENARIOS_GET),
        ServerRequestCode::ReportScenarioStatus => Some(SERVER_DETECTION_SCENARIOS_REPORT_STATUS),
        ServerRequestCode::ReportSensorMetrics => Some(SERVER_SENSOR_METRICS_REPORT),
        ServerRequestCode::ReportSignatureStatus => Some(SERVER_SIGNATURE_RULES_REPORT_STATUS),
        ServerRequestCode::GetEndpointSources => Some(SERVER_ENDPOINT_SOURCES_GET),
        ServerRequestCode::ReportTrainingFilter => Some(SERVER_RECORD_FILTER_REPORT_TRAINING),
        ServerRequestCode::ReportRoundFilter => Some(SERVER_RECORD_FILTER_REPORT_ROUND),
        ServerRequestCode::Unknown => None,
    }
}

/// Returns a slice of all known [`ServiceId`] constants.
///
/// Useful for capability reporting, audit, and testing coverage.
/// The slice includes both family-level and method-level
/// identifiers for all client (node/common) and server surfaces.
///
/// ```
/// use review_protocol::service_id;
///
/// let ids = service_id::all();
/// assert!(ids.contains(&service_id::NODE_POWER_REBOOT));
/// assert!(ids.contains(&service_id::NODE_POWER)); // family
/// ```
#[must_use]
// The body is one entry per identifier, so its length tracks the number of
// service identifiers rather than any branching to be broken up.
#[allow(clippy::too_many_lines)]
pub fn all() -> &'static [ServiceId] {
    &[
        // node family-level
        NODE_SERVICE,
        NODE_NETWORK_INTERFACE,
        NODE_HOSTNAME,
        NODE_TIME_SYNC,
        NODE_HOSTS,
        NODE_BACKUP,
        NODE_LOGGING,
        NODE_REMOTE_ACCESS,
        NODE_POWER,
        NODE_OBSERVATION,
        NODE_VERSION,
        NODE_PACKAGE,
        NODE_ENROLL,
        // node.service
        NODE_SERVICE_START,
        NODE_SERVICE_STOP,
        NODE_SERVICE_STATUS,
        NODE_SERVICE_RESTART,
        // node.network_interface
        NODE_NETWORK_INTERFACE_LIST,
        NODE_NETWORK_INTERFACE_GET,
        NODE_NETWORK_INTERFACE_SET,
        NODE_NETWORK_INTERFACE_RESET_CONFIG,
        NODE_NETWORK_INTERFACE_REMOVE,
        // node.hostname
        NODE_HOSTNAME_GET,
        NODE_HOSTNAME_SET,
        // node.time_sync
        NODE_TIME_SYNC_GET,
        NODE_TIME_SYNC_SET,
        NODE_TIME_SYNC_ENABLE,
        NODE_TIME_SYNC_DISABLE,
        NODE_TIME_SYNC_STATUS,
        // node.hosts
        NODE_HOSTS_REPLACE,
        NODE_BACKUP_STATE,
        NODE_BACKUP_ASSIGN_HOST,
        NODE_BACKUP_SET_HOST,
        NODE_BACKUP_BEGIN,
        NODE_BACKUP_START,
        NODE_BACKUP_STEP_STATUS,
        NODE_BACKUP_FAIL,
        NODE_BACKUP_OUTCOMES,
        NODE_BACKUP_RECORD,
        // node.logging
        NODE_LOGGING_GET,
        NODE_LOGGING_SET,
        NODE_LOGGING_CLEAR,
        NODE_LOGGING_RESTART,
        // node.remote_access
        NODE_REMOTE_ACCESS_GET,
        NODE_REMOTE_ACCESS_SET,
        NODE_REMOTE_ACCESS_RESTART,
        // node.power
        NODE_POWER_REBOOT,
        NODE_POWER_SHUTDOWN,
        NODE_POWER_GRACEFUL_REBOOT,
        NODE_POWER_GRACEFUL_SHUTDOWN,
        // node.observation
        NODE_OBSERVATION_PROCESS_LIST,
        NODE_OBSERVATION_RESOURCE_USAGE,
        NODE_OBSERVATION_UPTIME,
        NODE_OBSERVATION_FILESYSTEMS,
        // node.version
        NODE_VERSION_GET,
        NODE_VERSION_SET_OS,
        NODE_VERSION_SET_PRODUCT,
        // node.package
        NODE_PACKAGE_INSTALL,
        NODE_PACKAGE_REMOVE,
        NODE_PACKAGE_LIST,
        NODE_PACKAGE_STATUS,
        NODE_PACKAGE_LIST_HOST_PORTS,
        NODE_PACKAGE_APPLY_CONFIG,
        // node.enroll
        NODE_ENROLL_REGISTER,
        NODE_ENROLL_DEREGISTER,
        // common
        COMMON_DNS_START,
        COMMON_DNS_STOP,
        COMMON_RELOAD_CONFIG,
        COMMON_UPDATE_CONFIG,
        COMMON_DELETE_CUSTOMER_DATA,
        COMMON_RELOAD_TI,
        COMMON_TOR_EXIT_NODE_LIST,
        COMMON_TRUSTED_DOMAIN_LIST,
        COMMON_TIME_SERIES_GENERATION_POLICY_LIST,
        COMMON_DELETE_TIME_SERIES_GENERATION_POLICY,
        COMMON_RELOAD_FILTER_RULE,
        COMMON_INTERNAL_NETWORK_LIST,
        COMMON_EXCLUSION_LIST,
        COMMON_WATCHLIST,
        COMMON_ECHO,
        COMMON_TRUSTED_USER_AGENT_LIST,
        COMMON_SEMI_SUPERVISED_MODELS,
        COMMON_RENEW_CERTIFICATE,
        COMMON_SIGNATURE_RULES,
        COMMON_INDICATOR_LISTS,
        COMMON_QUIET_ENDPOINTS,
        COMMON_SITE_MAP,
        COMMON_DETECTION_SCENARIOS,
        // packet
        PACKET_SET_STORAGE_RULES,
        PACKET_SET_HOLDS,
        PACKET_HOLD,
        PACKET_RELEASE_HOLD,
        PACKET_STORAGE_STATUS,
        PACKET_START_EXTRACTION,
        PACKET_EXTRACTION_STATUS,
        PACKET_UPLOAD,
        PACKET_CANCEL_EXTRACTION,
        // sensor
        SENSOR_SET_CHANNELS,
        // engine
        ENGINE_TRAIN_MODEL,
        ENGINE_CLONE_MODEL,
        ENGINE_CANCEL_RUN,
        ENGINE_RUN_DETECTOR_ONCE,
        SERVER_ENDPOINT_SOURCES_GET,
        SERVER_RECORD_FILTER_REPORT_TRAINING,
        SERVER_RECORD_FILTER_REPORT_ROUND,
        // server.customer_data_deletion
        SERVER_CUSTOMER_DATA_DELETION_REPORT,
        // server.run
        SERVER_RUN_UPLOAD_MODEL,
        SERVER_RUN_REPORT,
        SERVER_RUN_REPORT_ACTIVE,
        // server.detector
        SERVER_DETECTOR_REPORT_STATUS,
        // server.exclusion_list
        SERVER_EXCLUSION_LIST_REPORT_COUNTS,
        // server.signature_rules
        SERVER_SIGNATURE_RULES_GET,
        SERVER_SIGNATURE_RULES_REPORT_STATUS,
        // server.rule_outlines
        SERVER_RULE_OUTLINES_GET,
        // server.indicator_lists
        SERVER_INDICATOR_LISTS_GET,
        // server.engine_endpoints and server.quiet_endpoints
        SERVER_ENGINE_ENDPOINTS_GET,
        SERVER_QUIET_ENDPOINTS_GET,
        // server.site_map
        SERVER_SITE_MAP_GET,
        // server.device_occupancies
        SERVER_DEVICE_OCCUPANCIES_GET,
        // server.detection_scenarios
        SERVER_DETECTION_SCENARIOS_GET,
        SERVER_DETECTION_SCENARIOS_REPORT_STATUS,
        // server.sensor_metrics
        SERVER_SENSOR_METRICS_REPORT,
        // server.dai
        SERVER_DAI_GET_EXTRACTOR_CONFIG,
        SERVER_DAI_GET_CURSORS,
        SERVER_DAI_SEND_OBSERVATIONS,
        SERVER_DAI_BEGIN_RANGE_DAY,
        SERVER_DAI_RENEW_RANGE_DAY,
        SERVER_DAI_SEND_RANGE_DAY,
        SERVER_DAI_REPORT_RANGE_LATE,
        SERVER_DAI_GET_HOST_CONFIG,
        SERVER_DAI_SEND_HOST_OBSERVATIONS,
        SERVER_DAI_SEND_HOST_SNAPSHOT,
        SERVER_DAI_CONFIRM_HOST_SNAPSHOTS,
        SERVER_DAI_SEND_HOST_STATUS,
        // server.data_source
        SERVER_DATA_SOURCE_GET,
        SERVER_DATA_SOURCE_LIST,
        SERVER_DATA_SOURCE_INSERT,
        // server.model
        SERVER_MODEL_GET,
        SERVER_MODEL_GET_NAMES,
        SERVER_MODEL_INSERT,
        SERVER_MODEL_REMOVE,
        SERVER_MODEL_UPDATE,
        SERVER_MODEL_GET_PRETRAINED,
        // server.indicator
        SERVER_INDICATOR_GET,
        // server.event
        SERVER_EVENT_GET_MAX_ID_NUM,
        SERVER_EVENT_INSERT_LABELS,
        // server.statistics
        SERVER_STATISTICS_INSERT_COLUMN,
        SERVER_STATISTICS_INSERT_TIME_SERIES,
        // server.outlier
        SERVER_OUTLIER_GET,
        SERVER_OUTLIER_REMOVE,
        SERVER_OUTLIER_UPDATE,
        // server.cluster
        SERVER_CLUSTER_UPDATE,
        // server.label
        SERVER_LABEL_GET_DB_PATTERNS,
        // server.certificate
        SERVER_CERTIFICATE_RENEW,
        // server.config
        SERVER_CONFIG_GET,
        // server.list
        SERVER_LIST_TRUSTED_DOMAIN,
        SERVER_LIST_TOR_EXIT_NODE,
        SERVER_LIST_INTERNAL_NETWORK,
        SERVER_LIST_EXCLUSION_LIST,
        SERVER_LIST_WATCHLIST,
        SERVER_LIST_TRUSTED_USER_AGENT,
        SERVER_LIST_TIME_SERIES_GENERATION_POLICY,
    ]
}

#[cfg(all(test, any(feature = "client", feature = "server")))]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn display_format() {
        assert_eq!(NODE_POWER_REBOOT.to_string(), "node.power.reboot");
        assert_eq!(
            NODE_OBSERVATION_PROCESS_LIST.to_string(),
            "node.observation.process_list"
        );
        assert_eq!(
            COMMON_RENEW_CERTIFICATE.to_string(),
            "common.renew_certificate"
        );
        assert_eq!(COMMON_ECHO.to_string(), "common.echo");
        assert_eq!(SERVER_MODEL_GET.to_string(), "server.model.get");
    }

    #[test]
    fn display_format_family_level() {
        assert_eq!(NODE_POWER.to_string(), "node.power");
        assert_eq!(NODE_SERVICE.to_string(), "node.service");
        assert_eq!(NODE_OBSERVATION.to_string(), "node.observation");
        assert_eq!(NODE_PACKAGE.to_string(), "node.package");
        assert_eq!(NODE_ENROLL.to_string(), "node.enroll");
    }

    #[test]
    fn node_package_display_format() {
        assert_eq!(NODE_PACKAGE_INSTALL.to_string(), "node.package.install");
        assert_eq!(NODE_PACKAGE_REMOVE.to_string(), "node.package.remove");
        assert_eq!(NODE_PACKAGE_LIST.to_string(), "node.package.list");
        assert_eq!(NODE_PACKAGE_STATUS.to_string(), "node.package.status");
        assert_eq!(
            NODE_PACKAGE_LIST_HOST_PORTS.to_string(),
            "node.package.list_host_ports"
        );
        assert_eq!(
            NODE_PACKAGE_APPLY_CONFIG.to_string(),
            "node.package.apply_config"
        );
    }

    #[test]
    fn node_enroll_display_format() {
        assert_eq!(NODE_ENROLL_REGISTER.to_string(), "node.enroll.register");
        assert_eq!(NODE_ENROLL_DEREGISTER.to_string(), "node.enroll.deregister");
    }

    #[test]
    fn is_family() {
        assert!(NODE_POWER.is_family());
        assert!(NODE_SERVICE.is_family());
        assert!(!NODE_POWER_REBOOT.is_family());
        assert!(!COMMON_ECHO.is_family());
        assert!(!SERVER_MODEL_GET.is_family());
    }

    #[test]
    fn equality_and_hash() {
        let a = ServiceId::new("node.power", "reboot");
        assert_eq!(a, NODE_POWER_REBOOT);

        let mut set = HashSet::new();
        set.insert(NODE_POWER_REBOOT);
        assert!(set.contains(&a));
    }

    #[test]
    fn client_from_request_code_legacy() {
        assert_eq!(
            from_client_request_code(ClientRequestCode::DnsStart),
            Some(COMMON_DNS_START)
        );
        assert_eq!(
            from_client_request_code(ClientRequestCode::Reboot),
            Some(NODE_POWER_REBOOT)
        );
        assert_eq!(
            from_client_request_code(ClientRequestCode::Shutdown),
            Some(NODE_POWER_SHUTDOWN)
        );
        assert_eq!(
            from_client_request_code(ClientRequestCode::ResourceUsage),
            Some(NODE_OBSERVATION_RESOURCE_USAGE)
        );
        assert_eq!(
            from_client_request_code(ClientRequestCode::ProcessList),
            Some(NODE_OBSERVATION_PROCESS_LIST)
        );
        assert_eq!(
            from_client_request_code(ClientRequestCode::EchoRequest),
            Some(COMMON_ECHO)
        );
    }

    #[test]
    fn client_from_request_code_node_families() {
        // Node family codes should map to family-level identifiers.
        assert_eq!(
            from_client_request_code(ClientRequestCode::NodePower),
            Some(NODE_POWER)
        );
        assert!(
            from_client_request_code(ClientRequestCode::NodePower)
                .unwrap()
                .is_family()
        );
        assert_eq!(
            from_client_request_code(ClientRequestCode::NodeService),
            Some(NODE_SERVICE)
        );
        assert_eq!(
            from_client_request_code(ClientRequestCode::NodeNetworkInterface),
            Some(NODE_NETWORK_INTERFACE)
        );
        assert_eq!(
            from_client_request_code(ClientRequestCode::NodeHostname),
            Some(NODE_HOSTNAME)
        );
        assert_eq!(
            from_client_request_code(ClientRequestCode::NodeTimeSync),
            Some(NODE_TIME_SYNC)
        );
        assert_eq!(
            from_client_request_code(ClientRequestCode::NodeLogging),
            Some(NODE_LOGGING)
        );
        assert_eq!(
            from_client_request_code(ClientRequestCode::NodeRemoteAccess),
            Some(NODE_REMOTE_ACCESS)
        );
        assert_eq!(
            from_client_request_code(ClientRequestCode::NodeObservation),
            Some(NODE_OBSERVATION)
        );
        assert_eq!(
            from_client_request_code(ClientRequestCode::NodeVersion),
            Some(NODE_VERSION)
        );
        assert_eq!(
            from_client_request_code(ClientRequestCode::NodePackage),
            Some(NODE_PACKAGE)
        );
        assert_eq!(
            from_client_request_code(ClientRequestCode::NodeEnroll),
            Some(NODE_ENROLL)
        );
    }

    #[test]
    fn client_from_request_code_unknown() {
        assert_eq!(from_client_request_code(ClientRequestCode::Unknown), None);
    }

    /// Every non-`Unknown` client `RequestCode` variant should have
    /// a logical identifier mapping.
    #[test]
    fn all_known_client_request_codes_are_mapped() {
        let codes: &[ClientRequestCode] = &[
            ClientRequestCode::DnsStart,
            ClientRequestCode::DnsStop,
            ClientRequestCode::Reboot,
            ClientRequestCode::ReloadConfig,
            ClientRequestCode::ReloadTi,
            ClientRequestCode::ResourceUsage,
            ClientRequestCode::TorExitNodeList,
            ClientRequestCode::TimeSeriesGenerationPolicyList,
            ClientRequestCode::ReloadFilterRule,
            ClientRequestCode::UpdateConfig,
            ClientRequestCode::DeleteCustomerData,
            ClientRequestCode::DeleteTimeSeriesGenerationPolicy,
            ClientRequestCode::InternalNetworkList,
            ClientRequestCode::ExclusionList,
            ClientRequestCode::Watchlist,
            ClientRequestCode::EchoRequest,
            ClientRequestCode::TrustedUserAgentList,
            ClientRequestCode::TrustedDomainList,
            ClientRequestCode::ProcessList,
            ClientRequestCode::SemiSupervisedModels,
            ClientRequestCode::Shutdown,
            ClientRequestCode::NodeService,
            ClientRequestCode::NodeNetworkInterface,
            ClientRequestCode::NodeHostname,
            ClientRequestCode::NodeTimeSync,
            ClientRequestCode::NodeHosts,
            ClientRequestCode::NodeBackup,
            ClientRequestCode::NodeLogging,
            ClientRequestCode::NodeRemoteAccess,
            ClientRequestCode::NodePower,
            ClientRequestCode::NodeObservation,
            ClientRequestCode::NodeVersion,
            ClientRequestCode::NodePackage,
            ClientRequestCode::NodeEnroll,
            ClientRequestCode::TrainModel,
            ClientRequestCode::CloneModel,
            ClientRequestCode::CancelRun,
            ClientRequestCode::RunDetectorOnce,
            ClientRequestCode::SignatureRules,
            ClientRequestCode::IndicatorLists,
            ClientRequestCode::QuietEndpoints,
            ClientRequestCode::SiteMap,
            ClientRequestCode::SetPacketStorageRules,
            ClientRequestCode::SetPacketHolds,
            ClientRequestCode::HoldPackets,
            ClientRequestCode::ReleasePacketHold,
            ClientRequestCode::PacketStorageStatus,
            ClientRequestCode::StartPacketExtraction,
            ClientRequestCode::PacketExtractionStatus,
            ClientRequestCode::UploadPackets,
            ClientRequestCode::CancelPacketExtraction,
            ClientRequestCode::DetectionScenarios,
            ClientRequestCode::SetSensorChannels,
        ];
        for &code in codes {
            assert!(
                from_client_request_code(code).is_some(),
                "client::RequestCode::{code:?} should map to a ServiceId"
            );
        }
    }

    /// Every non-`Unknown` server `RequestCode` variant should have
    /// a logical identifier mapping.
    #[test]
    fn all_known_server_request_codes_are_mapped() {
        let codes: &[ServerRequestCode] = &[
            ServerRequestCode::GetDataSource,
            ServerRequestCode::GetIndicator,
            ServerRequestCode::GetMaxEventIdNum,
            ServerRequestCode::GetModel,
            ServerRequestCode::GetModelNames,
            ServerRequestCode::InsertColumnStatistics,
            ServerRequestCode::InsertModel,
            ServerRequestCode::InsertTimeSeries,
            ServerRequestCode::RemoveModel,
            ServerRequestCode::RemoveOutliers,
            ServerRequestCode::UpdateClusters,
            ServerRequestCode::UpdateModel,
            ServerRequestCode::UpdateOutliers,
            ServerRequestCode::InsertDetectionEvents,
            ServerRequestCode::GetDataSourceList,
            ServerRequestCode::GetLabelDbPatterns,
            ServerRequestCode::InsertDataSource,
            ServerRequestCode::RenewCertificate,
            ServerRequestCode::GetTrustedDomainList,
            ServerRequestCode::GetOutliers,
            ServerRequestCode::GetTorExitNodeList,
            ServerRequestCode::GetInternalNetworkList,
            ServerRequestCode::GetExclusionList,
            ServerRequestCode::GetWatchlist,
            ServerRequestCode::GetPretrainedModel,
            ServerRequestCode::GetTrustedUserAgentList,
            ServerRequestCode::GetConfig,
            ServerRequestCode::GetTimeSeriesGenerationPolicyList,
            ServerRequestCode::ReportCustomerDataDeletion,
            ServerRequestCode::UploadRunModel,
            ServerRequestCode::ReportRun,
            ServerRequestCode::ReportActiveRuns,
            ServerRequestCode::ReportDetectorStatus,
            ServerRequestCode::GetDaiExtractorConfig,
            ServerRequestCode::GetDaiCursors,
            ServerRequestCode::SendDaiObservations,
            ServerRequestCode::BeginDaiRangeDay,
            ServerRequestCode::RenewDaiRangeDay,
            ServerRequestCode::SendDaiRangeDay,
            ServerRequestCode::ReportDaiRangeLate,
            ServerRequestCode::GetDaiHostConfig,
            ServerRequestCode::SendDaiHostObservations,
            ServerRequestCode::SendDaiHostSnapshot,
            ServerRequestCode::ConfirmDaiHostSnapshots,
            ServerRequestCode::SendDaiHostStatus,
            ServerRequestCode::ReportExclusionCounts,
            ServerRequestCode::GetEndpointSources,
            ServerRequestCode::ReportTrainingFilter,
            ServerRequestCode::ReportRoundFilter,
            ServerRequestCode::GetSignatureRules,
            ServerRequestCode::GetRuleOutlines,
            ServerRequestCode::GetIndicatorLists,
            ServerRequestCode::GetEngineEndpoints,
            ServerRequestCode::GetQuietEndpoints,
            ServerRequestCode::GetSiteMap,
            ServerRequestCode::GetDeviceOccupancies,
            ServerRequestCode::GetDetectionScenarios,
            ServerRequestCode::ReportScenarioStatus,
            ServerRequestCode::ReportSensorMetrics,
            ServerRequestCode::ReportSignatureStatus,
        ];
        for &code in codes {
            assert!(
                from_server_request_code(code).is_some(),
                "server::RequestCode::{code:?} should map to a ServiceId"
            );
        }
    }

    #[test]
    fn server_from_request_code_unknown() {
        assert_eq!(from_server_request_code(ServerRequestCode::Unknown), None);
    }

    #[test]
    fn server_from_request_code_samples() {
        assert_eq!(
            from_server_request_code(ServerRequestCode::GetDataSource),
            Some(SERVER_DATA_SOURCE_GET)
        );
        assert_eq!(
            from_server_request_code(ServerRequestCode::InsertModel),
            Some(SERVER_MODEL_INSERT)
        );
        assert_eq!(
            from_server_request_code(ServerRequestCode::GetConfig),
            Some(SERVER_CONFIG_GET)
        );
        assert_eq!(
            from_server_request_code(ServerRequestCode::RenewCertificate),
            Some(SERVER_CERTIFICATE_RENEW)
        );
        assert_eq!(
            from_server_request_code(ServerRequestCode::ReportCustomerDataDeletion),
            Some(SERVER_CUSTOMER_DATA_DELETION_REPORT)
        );
    }

    /// Request 13 keeps its service ID through the rename to
    /// `InsertDetectionEvents`: service IDs are stable routing and
    /// authorization keys.
    #[test]
    fn insert_detection_events_keeps_its_service_id() {
        let code = ServerRequestCode::from(13_u32);
        assert_eq!(code, ServerRequestCode::InsertDetectionEvents);
        let service = from_server_request_code(code).expect("request 13 has a service ID");
        assert_eq!(service, SERVER_EVENT_INSERT_LABELS);
        assert_eq!(service.to_string(), "server.event.insert_labels");
    }

    /// The three time-series generation policy request codes map to their
    /// service IDs, whose strings are pinned.
    #[test]
    fn time_series_generation_policy_service_ids() {
        let client = from_client_request_code(ClientRequestCode::TimeSeriesGenerationPolicyList)
            .expect("the request code has a service ID");
        assert_eq!(client, COMMON_TIME_SERIES_GENERATION_POLICY_LIST);
        assert_eq!(
            client.to_string(),
            "common.time_series_generation_policy_list"
        );

        let delete = from_client_request_code(ClientRequestCode::DeleteTimeSeriesGenerationPolicy)
            .expect("the request code has a service ID");
        assert_eq!(delete, COMMON_DELETE_TIME_SERIES_GENERATION_POLICY);
        assert_eq!(
            delete.to_string(),
            "common.delete_time_series_generation_policy"
        );

        let server = from_server_request_code(ServerRequestCode::GetTimeSeriesGenerationPolicyList)
            .expect("the request code has a service ID");
        assert_eq!(server, SERVER_LIST_TIME_SERIES_GENERATION_POLICY);
        assert_eq!(
            server.to_string(),
            "server.list.time_series_generation_policy"
        );
    }

    /// All service identifiers returned by [`all()`] should have
    /// unique string representations.
    #[test]
    fn all_ids_are_unique() {
        let ids = all();
        let strings: HashSet<String> = ids.iter().map(ToString::to_string).collect();
        assert_eq!(
            ids.len(),
            strings.len(),
            "duplicate ServiceId string representations found"
        );
    }

    #[test]
    fn node_hosts_service_ids() {
        assert_eq!(NODE_HOSTS, ServiceId::new("node.hosts", ""));
        assert_eq!(NODE_HOSTS_REPLACE, ServiceId::new("node.hosts", "replace"));
        assert!(NODE_HOSTS.is_family());
        assert!(!NODE_HOSTS_REPLACE.is_family());
        assert!(all().contains(&NODE_HOSTS));
        assert!(all().contains(&NODE_HOSTS_REPLACE));
        assert_eq!(
            from_client_request_code(ClientRequestCode::NodeHosts),
            Some(NODE_HOSTS)
        );
        assert_eq!(
            NodeHostsRequest::Replace { entries: vec![] }.service_id(),
            NODE_HOSTS_REPLACE
        );
    }

    /// The `all()` list should not be empty and should include
    /// identifiers from node families, common operations, and
    /// server operations.
    #[test]
    fn all_covers_families() {
        let ids = all();
        assert_ne!(ids, []);
        // Family-level
        assert!(ids.contains(&NODE_POWER));
        // Node method-level
        assert!(ids.contains(&NODE_POWER_REBOOT));
        // Common
        assert!(ids.contains(&COMMON_RENEW_CERTIFICATE));
        assert!(ids.contains(&NODE_OBSERVATION_PROCESS_LIST));
        // Server
        assert!(ids.contains(&SERVER_MODEL_GET));
        assert!(ids.contains(&SERVER_DATA_SOURCE_LIST));
        assert!(ids.contains(&SERVER_CUSTOMER_DATA_DELETION_REPORT));
        // Unsupervised Engine
        assert!(ids.contains(&ENGINE_TRAIN_MODEL));
        assert!(ids.contains(&SERVER_RUN_UPLOAD_MODEL));
        assert!(ids.contains(&SERVER_DETECTOR_REPORT_STATUS));
    }

    /// The DAI request codes map to their own service IDs, whose strings
    /// are pinned, and `all()` lists them.
    #[test]
    fn dai_request_codes_map_to_their_ids() {
        let cases = [
            (
                ServerRequestCode::GetDaiExtractorConfig,
                SERVER_DAI_GET_EXTRACTOR_CONFIG,
                "server.dai.get_extractor_config",
            ),
            (
                ServerRequestCode::GetDaiCursors,
                SERVER_DAI_GET_CURSORS,
                "server.dai.get_cursors",
            ),
            (
                ServerRequestCode::SendDaiObservations,
                SERVER_DAI_SEND_OBSERVATIONS,
                "server.dai.send_observations",
            ),
            (
                ServerRequestCode::BeginDaiRangeDay,
                SERVER_DAI_BEGIN_RANGE_DAY,
                "server.dai.begin_range_day",
            ),
            (
                ServerRequestCode::RenewDaiRangeDay,
                SERVER_DAI_RENEW_RANGE_DAY,
                "server.dai.renew_range_day",
            ),
            (
                ServerRequestCode::SendDaiRangeDay,
                SERVER_DAI_SEND_RANGE_DAY,
                "server.dai.send_range_day",
            ),
            (
                ServerRequestCode::ReportDaiRangeLate,
                SERVER_DAI_REPORT_RANGE_LATE,
                "server.dai.report_range_late",
            ),
        ];
        let ids = all();
        for (code, id, string) in cases {
            assert_eq!(from_server_request_code(code), Some(id));
            assert!(ids.contains(&id));
            assert_eq!(id.to_string(), string);
        }
    }

    /// The DAI host evidence request codes map to their own service IDs in
    /// the `server.dai` family, whose strings are pinned, and `all()` lists
    /// them.
    #[test]
    fn dai_host_request_codes_map_to_their_ids() {
        let cases = [
            (
                ServerRequestCode::GetDaiHostConfig,
                SERVER_DAI_GET_HOST_CONFIG,
                "server.dai.get_host_config",
            ),
            (
                ServerRequestCode::SendDaiHostObservations,
                SERVER_DAI_SEND_HOST_OBSERVATIONS,
                "server.dai.send_host_observations",
            ),
            (
                ServerRequestCode::SendDaiHostSnapshot,
                SERVER_DAI_SEND_HOST_SNAPSHOT,
                "server.dai.send_host_snapshot",
            ),
            (
                ServerRequestCode::ConfirmDaiHostSnapshots,
                SERVER_DAI_CONFIRM_HOST_SNAPSHOTS,
                "server.dai.confirm_host_snapshots",
            ),
            (
                ServerRequestCode::SendDaiHostStatus,
                SERVER_DAI_SEND_HOST_STATUS,
                "server.dai.send_host_status",
            ),
        ];
        let ids = all();
        for (code, id, string) in cases {
            assert_eq!(from_server_request_code(code), Some(id));
            assert!(ids.contains(&id));
            assert_eq!(id.to_string(), string);
        }
    }

    /// The renamed list requests keep their categories and take the new
    /// names as their service ID strings, and `all()` lists them.
    #[test]
    fn network_list_request_codes_map_to_their_ids() {
        let client_cases = [
            (
                ClientRequestCode::ExclusionList,
                COMMON_EXCLUSION_LIST,
                "common.exclusion_list",
            ),
            (
                ClientRequestCode::Watchlist,
                COMMON_WATCHLIST,
                "common.watchlist",
            ),
        ];
        let ids = all();
        for (code, id, string) in client_cases {
            assert_eq!(from_client_request_code(code), Some(id));
            assert!(ids.contains(&id));
            assert_eq!(id.to_string(), string);
        }
        let server_cases = [
            (
                ServerRequestCode::GetExclusionList,
                SERVER_LIST_EXCLUSION_LIST,
                "server.list.exclusion_list",
            ),
            (
                ServerRequestCode::GetWatchlist,
                SERVER_LIST_WATCHLIST,
                "server.list.watchlist",
            ),
        ];
        for (code, id, string) in server_cases {
            assert_eq!(from_server_request_code(code), Some(id));
            assert!(ids.contains(&id));
            assert_eq!(id.to_string(), string);
        }
        assert_eq!(COMMON_EXCLUSION_LIST.family, "common");
        assert_eq!(COMMON_EXCLUSION_LIST.method, "exclusion_list");
        assert_eq!(SERVER_LIST_EXCLUSION_LIST.family, "server.list");
        assert_eq!(SERVER_LIST_EXCLUSION_LIST.method, "exclusion_list");
        assert_eq!(COMMON_WATCHLIST.method, "watchlist");
        assert_eq!(SERVER_LIST_WATCHLIST.method, "watchlist");
    }

    /// Request 52 maps to its own service ID, whose category and name are
    /// pinned, and `all()` lists it.
    #[test]
    fn exclusion_count_report_maps_to_its_id() {
        let code = ServerRequestCode::from(52_u32);
        assert_eq!(code, ServerRequestCode::ReportExclusionCounts);
        assert_eq!(
            from_server_request_code(code),
            Some(SERVER_EXCLUSION_LIST_REPORT_COUNTS)
        );
        assert!(all().contains(&SERVER_EXCLUSION_LIST_REPORT_COUNTS));
        assert_eq!(
            SERVER_EXCLUSION_LIST_REPORT_COUNTS.family,
            "server.exclusion_list"
        );
        assert_eq!(SERVER_EXCLUSION_LIST_REPORT_COUNTS.method, "report_counts");
        assert_eq!(
            SERVER_EXCLUSION_LIST_REPORT_COUNTS.to_string(),
            "server.exclusion_list.report_counts"
        );
    }

    #[test]
    fn indicator_requests_map_to_their_service_ids() {
        assert_eq!(
            ClientRequestCode::from(28),
            ClientRequestCode::IndicatorLists
        );
        assert_eq!(
            from_client_request_code(ClientRequestCode::IndicatorLists),
            Some(COMMON_INDICATOR_LISTS)
        );
        assert_eq!(COMMON_INDICATOR_LISTS.to_string(), "common.indicator_lists");
        assert_eq!(
            ServerRequestCode::from(58),
            ServerRequestCode::GetIndicatorLists
        );
        assert_eq!(
            from_server_request_code(ServerRequestCode::GetIndicatorLists),
            Some(SERVER_INDICATOR_LISTS_GET)
        );
        assert_eq!(
            SERVER_INDICATOR_LISTS_GET.to_string(),
            "server.indicator_lists.get"
        );
    }

    /// Requests 27, 56 and 57 map to their own service IDs, whose categories
    /// and names are pinned, and `all()` lists them.
    #[test]
    fn signature_request_codes_map_to_their_ids() {
        let client = ClientRequestCode::from(27_u32);
        assert_eq!(client, ClientRequestCode::SignatureRules);
        assert_eq!(
            from_client_request_code(client),
            Some(COMMON_SIGNATURE_RULES)
        );
        for (number, code, id, text) in [
            (
                71_u32,
                ServerRequestCode::GetRuleOutlines,
                SERVER_RULE_OUTLINES_GET,
                "server.rule_outlines.get",
            ),
            (
                56_u32,
                ServerRequestCode::GetSignatureRules,
                SERVER_SIGNATURE_RULES_GET,
                "server.signature_rules.get",
            ),
            (
                57,
                ServerRequestCode::ReportSignatureStatus,
                SERVER_SIGNATURE_RULES_REPORT_STATUS,
                "server.signature_rules.report_status",
            ),
        ] {
            assert_eq!(ServerRequestCode::from(number), code);
            assert_eq!(from_server_request_code(code), Some(id));
            assert_eq!(id.to_string(), text);
        }
        assert_eq!(COMMON_SIGNATURE_RULES.to_string(), "common.signature_rules");
        assert_eq!(SERVER_SIGNATURE_RULES_GET.family, "server.signature_rules");
        assert_eq!(SERVER_SIGNATURE_RULES_GET.method, "get");
        assert_eq!(
            SERVER_SIGNATURE_RULES_REPORT_STATUS.family,
            "server.signature_rules"
        );
        assert_eq!(SERVER_SIGNATURE_RULES_REPORT_STATUS.method, "report_status");
        for id in [
            COMMON_SIGNATURE_RULES,
            COMMON_INDICATOR_LISTS,
            SERVER_SIGNATURE_RULES_GET,
            SERVER_INDICATOR_LISTS_GET,
            SERVER_SIGNATURE_RULES_REPORT_STATUS,
        ] {
            assert!(all().contains(&id), "{id}");
        }
    }

    /// Requests 29, 59 and 60 map to their own service IDs, and `all()`
    /// lists them.
    #[test]
    fn engine_endpoint_requests_map_to_their_service_ids() {
        assert_eq!(
            ClientRequestCode::from(29),
            ClientRequestCode::QuietEndpoints
        );
        assert_eq!(
            from_client_request_code(ClientRequestCode::QuietEndpoints),
            Some(COMMON_QUIET_ENDPOINTS)
        );
        assert_eq!(COMMON_QUIET_ENDPOINTS.to_string(), "common.quiet_endpoints");
        for (number, code, id, text) in [
            (
                59_u32,
                ServerRequestCode::GetEngineEndpoints,
                SERVER_ENGINE_ENDPOINTS_GET,
                "server.engine_endpoints.get",
            ),
            (
                60,
                ServerRequestCode::GetQuietEndpoints,
                SERVER_QUIET_ENDPOINTS_GET,
                "server.quiet_endpoints.get",
            ),
        ] {
            assert_eq!(ServerRequestCode::from(number), code);
            assert_eq!(from_server_request_code(code), Some(id));
            assert_eq!(id.to_string(), text);
        }
        for id in [
            COMMON_QUIET_ENDPOINTS,
            SERVER_ENGINE_ENDPOINTS_GET,
            SERVER_QUIET_ENDPOINTS_GET,
        ] {
            assert!(all().contains(&id), "{id}");
        }
    }

    /// Requests 30 and 66 map to their own service IDs, and `all()` lists
    /// them.
    #[test]
    fn site_map_requests_map_to_their_service_ids() {
        assert_eq!(
            from_client_request_code(ClientRequestCode::from(30)),
            Some(COMMON_SITE_MAP)
        );
        assert_eq!(COMMON_SITE_MAP.to_string(), "common.site_map");
        assert_eq!(
            from_server_request_code(ServerRequestCode::from(66)),
            Some(SERVER_SITE_MAP_GET)
        );
        assert_eq!(SERVER_SITE_MAP_GET.to_string(), "server.site_map.get");
        for id in [COMMON_SITE_MAP, SERVER_SITE_MAP_GET] {
            assert!(all().contains(&id), "{id}");
        }
    }

    /// Request 67 maps to its own service ID, and `all()` lists it.
    #[test]
    fn device_occupancy_request_maps_to_its_service_id() {
        assert_eq!(
            from_server_request_code(ServerRequestCode::from(67)),
            Some(SERVER_DEVICE_OCCUPANCIES_GET)
        );
        assert_eq!(
            SERVER_DEVICE_OCCUPANCIES_GET.to_string(),
            "server.device_occupancies.get"
        );
        assert!(all().contains(&SERVER_DEVICE_OCCUPANCIES_GET));
    }

    /// Agent request 40 and requests 68 and 69 each map to their own service
    /// ID, and `all()` lists them.
    #[test]
    fn detection_scenario_requests_map_to_their_service_ids() {
        for (mapped, id, text) in [
            (
                from_client_request_code(ClientRequestCode::from(40)),
                COMMON_DETECTION_SCENARIOS,
                "common.detection_scenarios",
            ),
            (
                from_server_request_code(ServerRequestCode::from(68)),
                SERVER_DETECTION_SCENARIOS_GET,
                "server.detection_scenarios.get",
            ),
            (
                from_server_request_code(ServerRequestCode::from(69)),
                SERVER_DETECTION_SCENARIOS_REPORT_STATUS,
                "server.detection_scenarios.report_status",
            ),
        ] {
            assert_eq!(mapped, Some(id));
            assert_eq!(id.to_string(), text);
            assert!(all().contains(&id), "{id}");
        }
    }

    /// Agent request 41, request 70 and the file system observation each map to
    /// their own service ID, and `all()` lists them.
    #[test]
    fn sensor_and_filesystem_requests_map_to_their_service_ids() {
        for (mapped, id, text) in [
            (
                from_client_request_code(ClientRequestCode::from(41)),
                SENSOR_SET_CHANNELS,
                "sensor.set_channels",
            ),
            (
                from_server_request_code(ServerRequestCode::from(70)),
                SERVER_SENSOR_METRICS_REPORT,
                "server.sensor_metrics.report",
            ),
            (
                Some(crate::types::node::NodeObservationRequest::Filesystems.service_id()),
                NODE_OBSERVATION_FILESYSTEMS,
                "node.observation.filesystems",
            ),
        ] {
            assert_eq!(mapped, Some(id));
            assert_eq!(id.to_string(), text);
            assert!(!id.is_family());
            assert_eq!(all().iter().filter(|known| **known == id).count(), 1);
        }
    }

    /// Agent requests 31 through 39 map to their own service IDs, whose strings
    /// are pinned, and `all()` lists them.
    #[test]
    fn packet_request_codes_map_to_their_ids() {
        for (number, id, text) in [
            (31, PACKET_SET_STORAGE_RULES, "packet.set_storage_rules"),
            (32, PACKET_SET_HOLDS, "packet.set_holds"),
            (33, PACKET_HOLD, "packet.hold"),
            (34, PACKET_RELEASE_HOLD, "packet.release_hold"),
            (35, PACKET_STORAGE_STATUS, "packet.storage_status"),
            (36, PACKET_START_EXTRACTION, "packet.start_extraction"),
            (37, PACKET_EXTRACTION_STATUS, "packet.extraction_status"),
            (38, PACKET_UPLOAD, "packet.upload"),
            (39, PACKET_CANCEL_EXTRACTION, "packet.cancel_extraction"),
        ] {
            assert_eq!(
                from_client_request_code(ClientRequestCode::from(number)),
                Some(id)
            );
            assert_eq!(id.to_string(), text);
            assert!(all().contains(&id), "{id}");
        }
    }

    #[test]
    fn endpoint_request_codes_map_to_their_ids() {
        for (number, id, text) in [
            (
                53_u32,
                SERVER_ENDPOINT_SOURCES_GET,
                "server.endpoint_sources.get",
            ),
            (
                54,
                SERVER_RECORD_FILTER_REPORT_TRAINING,
                "server.record_filter.report_training",
            ),
            (
                55,
                SERVER_RECORD_FILTER_REPORT_ROUND,
                "server.record_filter.report_round",
            ),
        ] {
            assert_eq!(
                from_server_request_code(ServerRequestCode::from(number)),
                Some(id)
            );
            assert_eq!(id.to_string(), text);
            assert!(all().contains(&id));
        }
    }

    /// The retired host report requests decode as unknown codes, which map
    /// to no service ID, and `all()` lists no `server.host` ID.
    #[test]
    fn retired_host_report_codes_have_no_service_id() {
        for code in [37_u32, 38] {
            let code = ServerRequestCode::from(code);
            assert_eq!(code, ServerRequestCode::Unknown);
            assert_eq!(from_server_request_code(code), None);
        }
        assert!(all().iter().all(|id| id.family != "server.host"));
    }

    #[test]
    fn unsupervised_engine_request_codes_map_to_their_ids() {
        let client_cases = [
            (ClientRequestCode::TrainModel, ENGINE_TRAIN_MODEL),
            (ClientRequestCode::CloneModel, ENGINE_CLONE_MODEL),
            (ClientRequestCode::CancelRun, ENGINE_CANCEL_RUN),
            (ClientRequestCode::RunDetectorOnce, ENGINE_RUN_DETECTOR_ONCE),
        ];
        for (code, id) in client_cases {
            assert_eq!(from_client_request_code(code), Some(id));
            assert!(all().contains(&id));
        }
        let server_cases = [
            (ServerRequestCode::UploadRunModel, SERVER_RUN_UPLOAD_MODEL),
            (ServerRequestCode::ReportRun, SERVER_RUN_REPORT),
            (
                ServerRequestCode::ReportActiveRuns,
                SERVER_RUN_REPORT_ACTIVE,
            ),
            (
                ServerRequestCode::ReportDetectorStatus,
                SERVER_DETECTOR_REPORT_STATUS,
            ),
        ];
        for (code, id) in server_cases {
            assert_eq!(from_server_request_code(code), Some(id));
            assert!(all().contains(&id));
        }
        assert_eq!(ENGINE_TRAIN_MODEL.to_string(), "engine.train_model");
        assert_eq!(ENGINE_CLONE_MODEL.to_string(), "engine.clone_model");
        assert_eq!(ENGINE_CANCEL_RUN.to_string(), "engine.cancel_run");
        assert_eq!(
            ENGINE_RUN_DETECTOR_ONCE.to_string(),
            "engine.run_detector_once"
        );
        assert_eq!(
            SERVER_RUN_UPLOAD_MODEL.to_string(),
            "server.run.upload_model"
        );
        assert_eq!(SERVER_RUN_REPORT.to_string(), "server.run.report");
        assert_eq!(
            SERVER_RUN_REPORT_ACTIVE.to_string(),
            "server.run.report_active"
        );
        assert_eq!(
            SERVER_DETECTOR_REPORT_STATUS.to_string(),
            "server.detector.report_status"
        );
    }

    #[test]
    fn node_request_service_ids() {
        use crate::types::node::*;

        // node.power
        assert_eq!(NodePowerRequest::Reboot.service_id(), NODE_POWER_REBOOT);
        assert_eq!(NodePowerRequest::Shutdown.service_id(), NODE_POWER_SHUTDOWN);
        assert_eq!(
            NodePowerRequest::GracefulReboot.service_id(),
            NODE_POWER_GRACEFUL_REBOOT
        );
        assert_eq!(
            NodePowerRequest::GracefulShutdown.service_id(),
            NODE_POWER_GRACEFUL_SHUTDOWN
        );

        // node.observation
        assert_eq!(
            NodeObservationRequest::ProcessList.service_id(),
            NODE_OBSERVATION_PROCESS_LIST
        );
        assert_eq!(
            NodeObservationRequest::ResourceUsage.service_id(),
            NODE_OBSERVATION_RESOURCE_USAGE
        );
        assert_eq!(
            NodeObservationRequest::Uptime.service_id(),
            NODE_OBSERVATION_UPTIME
        );

        // node.service
        assert_eq!(
            NodeServiceRequest::Start {
                service: "x".into()
            }
            .service_id(),
            NODE_SERVICE_START
        );
        assert_eq!(
            NodeServiceRequest::Stop {
                service: "x".into()
            }
            .service_id(),
            NODE_SERVICE_STOP
        );

        // node.hostname
        assert_eq!(NodeHostnameRequest::Get.service_id(), NODE_HOSTNAME_GET);
        assert_eq!(
            NodeHostnameRequest::Set {
                hostname: "h".into()
            }
            .service_id(),
            NODE_HOSTNAME_SET
        );

        // node.version
        assert_eq!(NodeVersionRequest::Get.service_id(), NODE_VERSION_GET);
        assert_eq!(
            NodeVersionRequest::SetOsVersion {
                version: "v".into()
            }
            .service_id(),
            NODE_VERSION_SET_OS
        );
        assert_eq!(
            NodeVersionRequest::SetProductVersion {
                version: "v".into()
            }
            .service_id(),
            NODE_VERSION_SET_PRODUCT
        );
    }

    #[test]
    fn node_package_request_service_ids() {
        use crate::types::node::{FailurePolicy, ManagedConfig, NodePackageRequest};

        assert_eq!(
            NodePackageRequest::Install {
                target: "sensor".into(),
                instance: Some(1),
                version: "1.2.3".into(),
                commit: "0123456789abcdef".into(),
                size: 1024,
                idempotency_key: "k".into(),
                bootstrap_material: None,
                on_failure: FailurePolicy::Rollback,
                bind_addrs: None,
                config_template: None,
                privilege_profile: None,
                managed_config: None,
            }
            .service_id(),
            NODE_PACKAGE_INSTALL
        );
        assert_eq!(
            NodePackageRequest::Remove {
                target: "sensor".into(),
                instance: None,
                idempotency_key: "k".into(),
            }
            .service_id(),
            NODE_PACKAGE_REMOVE
        );
        assert_eq!(
            NodePackageRequest::ListInstalled.service_id(),
            NODE_PACKAGE_LIST
        );
        assert_eq!(
            NodePackageRequest::Status {
                target: "sensor".into(),
                instance: Some(2),
            }
            .service_id(),
            NODE_PACKAGE_STATUS
        );
        assert_eq!(
            NodePackageRequest::ListHostPorts.service_id(),
            NODE_PACKAGE_LIST_HOST_PORTS
        );
        assert_eq!(
            NodePackageRequest::ApplyConfig {
                target: "siro".into(),
                instance: None,
                config: ManagedConfig {
                    toml: Some("listen = 8443\n".into()),
                    secrets: Vec::new(),
                },
                idempotency_key: "k".into(),
            }
            .service_id(),
            NODE_PACKAGE_APPLY_CONFIG
        );

        for id in [
            NODE_PACKAGE_INSTALL,
            NODE_PACKAGE_REMOVE,
            NODE_PACKAGE_LIST,
            NODE_PACKAGE_STATUS,
            NODE_PACKAGE_LIST_HOST_PORTS,
            NODE_PACKAGE_APPLY_CONFIG,
        ] {
            assert!(!id.is_family());
            assert!(all().contains(&id));
        }
        assert!(NODE_PACKAGE.is_family());
        assert!(all().contains(&NODE_PACKAGE));
    }

    #[test]
    fn node_enroll_request_service_ids() {
        use std::time::Duration;

        use crate::types::node::{
            CertGroup, DeliveryMode, NodeEnrollRequest, ReloadHook, ServiceSpec,
        };

        assert_eq!(
            NodeEnrollRequest::Register {
                service_name: "sensor".into(),
                delivery_mode: DeliveryMode::RemoteBootstrap,
                host: "host01".into(),
                instance: Some(1),
                spec: ServiceSpec {
                    component: "sensor".into(),
                    service_name: "sensor".into(),
                    reload: ReloadHook("reload-sensor".into()),
                    cert_group: Some(CertGroup("internal".into())),
                },
                wrap_ttl: Duration::from_mins(10),
                idempotency_key: "k".into(),
            }
            .service_id(),
            NODE_ENROLL_REGISTER
        );
        assert_eq!(
            NodeEnrollRequest::Deregister {
                service_name: "sensor".into(),
                host: "host01".into(),
                instance: None,
                idempotency_key: "k".into(),
            }
            .service_id(),
            NODE_ENROLL_DEREGISTER
        );

        for id in [NODE_ENROLL_REGISTER, NODE_ENROLL_DEREGISTER] {
            assert!(!id.is_family());
            assert!(all().contains(&id));
        }
        assert!(NODE_ENROLL.is_family());
        assert!(all().contains(&NODE_ENROLL));
    }

    /// Every `service_id()` return value should be method-level
    /// (not family-level).
    #[test]
    fn node_request_service_ids_are_method_level() {
        use crate::types::node::*;

        assert!(!NodePowerRequest::Reboot.service_id().is_family());
        assert!(!NodeObservationRequest::ProcessList.service_id().is_family());
        assert!(
            !NodeServiceRequest::Start {
                service: "x".into()
            }
            .service_id()
            .is_family()
        );
        assert!(!NodeHostnameRequest::Get.service_id().is_family());
        assert!(!NodeTimeSyncRequest::Get.service_id().is_family());
        assert!(!NodeLoggingRequest::Get.service_id().is_family());
        assert!(!NodeRemoteAccessRequest::Get.service_id().is_family());
        assert!(!NodeVersionRequest::Get.service_id().is_family());
        assert!(!NodePackageRequest::ListInstalled.service_id().is_family());
    }
}
