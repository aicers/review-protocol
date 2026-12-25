//! Detection scenarios: the list of them a customer's engines run, and the
//! status an engine reports about them.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::EventCategory;

/// The detection scenarios of one customer, pushed to a Semi-supervised Engine
/// with agent request `DetectionScenarios` or pulled with server request
/// `GetDetectionScenarios`.
///
/// A **detection scenario** is a detection that a customer defines: a condition
/// on one kind of network record, a key to group by, a time window and a
/// threshold. The engine counts the matching records per key and emits a
/// [`ScenarioMatch`] or [`PolicyScenarioMatch`] detection when the threshold is
/// reached. The **key** is the value that a scenario counts for separately: the
/// source IP, the destination IP or the pair, together with the site.
///
/// # Contract
///
/// Neither serialization nor dispatch checks these rules.
///
/// - The list is always complete and replaces the previous one. It holds only
///   the scenarios that are on or in trial. A scenario that is absent is off or
///   deleted.
/// - [`revision`](Self::revision) is the manager's revision of this customer's
///   list. It also rises when only a state changes. A customer without a stored
///   list has revision 0 and no scenarios.
/// - Revisions are comparable only within one customer. An engine can be moved
///   to another customer, and a customer's list can be removed, so the list that
///   applies can have a lower revision than the one the engine holds. An engine
///   therefore applies the list it was given last and does not refuse one for
///   its revision. It drops an answer to a pull if a push arrived after it sent
///   the pull.
/// - [`default_site`](Self::default_site) ties the list to the
///   [`SiteMap`](super::SiteMap). The two arrive separately, so after an engine
///   has moved to another customer it can hold the list of one customer and the
///   map of the other for a while. An engine runs the scenarios only while the
///   map it holds has the same `default_site`, and not while either has none or
///   an empty one, even if both do.
/// - An engine that cannot compile one scenario reports that in its
///   [`ScenarioStatusReport`] and runs the others.
///
/// [`ScenarioMatch`]: super::DetectionModel::ScenarioMatch
/// [`PolicyScenarioMatch`]: super::DetectionModel::PolicyScenarioMatch
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct DetectionScenarios {
    /// The manager's revision of this customer's list, comparable only within
    /// the customer. 0 when the customer has no stored list.
    pub revision: u64,
    /// The customer's default site, the same value as
    /// [`SiteMap::default_site`](super::SiteMap::default_site) in the customer's
    /// site map.
    pub default_site: Option<String>,
    /// Every scenario of the customer that is on or in trial.
    pub scenarios: Vec<DetectionScenario>,
}

/// One detection scenario of a [`DetectionScenarios`] list.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DetectionScenario {
    /// The scenario's id.
    pub id: Uuid,
    /// The revision of the scenario's content. It rises when the content
    /// changes, but not when only the [`state`](Self::state) changes.
    pub revision: u64,
    /// The scenario's name.
    pub name: String,
    /// The MITRE tactic of a **threat scenario**. `None` for a **policy
    /// scenario**, which has none.
    pub category: Option<EventCategory>,
    /// Whether the engine sends the scenario's detections.
    pub state: ScenarioState,
    /// The scenario's YAML, opaque to this crate.
    pub rule: String,
}

/// The state of a scenario that an engine runs.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
pub enum ScenarioState {
    /// The engine counts as usual, but sends no detection.
    Trial,
    /// The engine counts and sends the detections.
    On,
}

/// The status of a Semi-supervised Engine's detection scenarios.
///
/// The engine sends it with server request `ReportScenarioStatus` when it has
/// applied a [`DetectionScenarios`] list and every 10 minutes. The manager keeps
/// the last report of each engine.
///
/// The limits documented on the fields of [`ScenarioStatus`] are producer
/// obligations; this crate does not check them.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ScenarioStatusReport {
    /// The [`revision`](DetectionScenarios::revision) of the list the engine has
    /// applied.
    pub list_revision: u64,
    /// One entry for each scenario of that list.
    pub scenarios: Vec<ScenarioStatus>,
}

/// The status of one scenario in a [`ScenarioStatusReport`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ScenarioStatus {
    /// The scenario's id, [`DetectionScenario::id`].
    pub id: Uuid,
    /// The revision of the scenario's content, [`DetectionScenario::revision`].
    pub revision: u64,
    /// The scenario's state, [`DetectionScenario::state`].
    pub state: ScenarioState,
    /// Why this engine cannot run the scenario; `None` when
    /// [`revision`](Self::revision) is running.
    pub error: Option<ScenarioError>,
    /// The scenario's counts per UTC date, for the last 8 UTC dates at most.
    pub days: Vec<ScenarioDayCount>,
    /// The at most 20 detections with the largest
    /// [`observed`](ScenarioSample::observed) that would have been emitted.
    /// Filled only in [`ScenarioState::Trial`].
    pub samples: Vec<ScenarioSample>,
}

/// Why an engine cannot run a scenario.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ScenarioError {
    /// The scenario uses a field the engine does not know. The text says which.
    UnknownField(String),
    /// The scenario does not compile for another reason, which the text gives.
    Compile(String),
}

/// What an engine counted for one scenario on one UTC date.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ScenarioDayCount {
    /// The UTC date.
    pub day: jiff::civil::Date,
    /// The number of records that met the condition.
    pub matched: u64,
    /// The number of detections emitted, or in [`ScenarioState::Trial`] of those
    /// that would have been.
    pub detections: u64,
    /// The number of detections cut by the hourly cap.
    pub truncated: u64,
    /// The number of keys removed because of the memory limit.
    pub evicted_keys: u64,
    /// The number of records not counted because they came too late or lay too
    /// far in the future.
    pub dropped_records: u64,
}

/// A detection that a scenario in [`ScenarioState::Trial`] would have emitted.
///
/// `source` and `destination` are the addresses of the key, so only a key of the
/// pair has both.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ScenarioSample {
    /// The source IP of the key; `None` when grouping by destination.
    pub source: Option<IpAddr>,
    /// The destination IP of the key; `None` when grouping by source.
    pub destination: Option<IpAddr>,
    /// The time the detection would have had. It is encoded as a number of
    /// nanoseconds since the UNIX epoch, like [`DetectionEvent::time`].
    ///
    /// [`DetectionEvent::time`]: super::DetectionEvent::time
    #[serde(with = "jiff::fmt::serde::timestamp::nanosecond::required")]
    pub time: jiff::Timestamp,
    /// What was counted for the key in the window, as in
    /// [`ScenarioMatchDetail::observed`](super::ScenarioMatchDetail::observed).
    pub observed: u64,
    /// Whether the number of distinct values reached the engine's limit, so that
    /// the real number can be higher than `observed`.
    pub observed_capped: bool,
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    const ID: Uuid = Uuid::from_u128(0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10);
    /// 2026-03-15T15:00:04.12Z.
    const NANOS: i128 = 1_773_586_804_120_000_000;

    fn list() -> DetectionScenarios {
        DetectionScenarios {
            revision: 7,
            default_site: Some("d".to_string()),
            scenarios: vec![
                DetectionScenario {
                    id: ID,
                    revision: 2,
                    name: "n".to_string(),
                    category: Some(EventCategory::Exfiltration),
                    state: ScenarioState::Trial,
                    rule: "r".to_string(),
                },
                DetectionScenario {
                    id: ID,
                    revision: 3,
                    name: "p".to_string(),
                    category: None,
                    state: ScenarioState::On,
                    rule: String::new(),
                },
            ],
        }
    }

    fn report() -> ScenarioStatusReport {
        let status = |state, error| ScenarioStatus {
            id: ID,
            revision: 2,
            state,
            error,
            days: Vec::new(),
            samples: Vec::new(),
        };
        ScenarioStatusReport {
            list_revision: 7,
            scenarios: vec![
                ScenarioStatus {
                    days: vec![ScenarioDayCount {
                        day: jiff::civil::date(2026, 3, 15),
                        matched: 1,
                        detections: 2,
                        truncated: 3,
                        evicted_keys: 4,
                        dropped_records: 5,
                    }],
                    samples: vec![ScenarioSample {
                        source: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
                        destination: None,
                        time: jiff::Timestamp::from_nanosecond(NANOS).unwrap(),
                        observed: 9,
                        observed_capped: true,
                    }],
                    ..status(ScenarioState::Trial, None)
                },
                status(
                    ScenarioState::On,
                    Some(ScenarioError::UnknownField("f".to_string())),
                ),
                status(
                    ScenarioState::On,
                    Some(ScenarioError::Compile("c".to_string())),
                ),
            ],
        }
    }

    #[test]
    fn list_and_report_round_trip_through_json() {
        for list in [list(), DetectionScenarios::default()] {
            let json = serde_json::to_string(&list).unwrap();
            assert_eq!(
                serde_json::from_str::<DetectionScenarios>(&json).unwrap(),
                list
            );
        }
        let json = serde_json::to_string(&report()).unwrap();
        assert!(json.contains(r#""day":"2026-03-15""#), "{json}");
        assert!(json.contains(&format!(r#""time":{NANOS},"#)), "{json}");
        assert_eq!(
            serde_json::from_str::<ScenarioStatusReport>(&json).unwrap(),
            report()
        );
    }

    #[test]
    fn default_list_is_that_of_a_customer_without_one() {
        assert_eq!(
            DetectionScenarios::default(),
            DetectionScenarios {
                revision: 0,
                default_site: None,
                scenarios: Vec::new(),
            }
        );
    }

    /// The fields are encoded in declaration order, and `time` as a number of
    /// nanoseconds.
    #[cfg(any(feature = "client", feature = "server"))]
    #[test]
    fn list_and_report_bytes_are_pinned() {
        fn assert_bytes<T>(value: &T, bytes: &[u8])
        where
            T: Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
        {
            let config = bincode::config::standard();
            assert_eq!(bincode::serde::encode_to_vec(value, config).unwrap(), bytes);
            let (decoded, len): (T, usize) =
                bincode::serde::decode_from_slice(bytes, config).unwrap();
            assert_eq!(len, bytes.len());
            assert_eq!(&decoded, value);
        }

        let id = [16, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];

        let mut expected = vec![7, 1, 1, b'd', 2];
        expected.extend(id);
        // The revision, the name, the category, the state and the rule.
        expected.extend([2, 1, b'n', 1, 7, 0, 1, b'r']);
        expected.extend(id);
        expected.extend([3, 1, b'p', 0, 1, 0]);
        assert_bytes(&list(), &expected);
        assert_bytes(&DetectionScenarios::default(), &[0, 0, 0]);

        let mut expected = vec![7, 3];
        expected.extend(id);
        // The revision, the state, no error and one day.
        expected.extend([2, 0, 0, 1, 10]);
        expected.extend(b"2026-03-15");
        expected.extend([1, 2, 3, 4, 5]);
        // One sample: the source, no destination, the time and the count.
        expected.extend([1, 1, 0, 192, 0, 2, 1, 0]);
        expected.extend([0xfd, 0x00, 0x2c, 0xc9, 0x5b, 0x9a, 0x17, 0x3a, 0x31]);
        expected.extend([9, 1]);
        expected.extend(id);
        expected.extend([2, 1, 1, 0, 1, b'f', 0, 0]);
        expected.extend(id);
        expected.extend([2, 1, 1, 1, 1, b'c', 0, 0]);
        assert_bytes(&report(), &expected);
    }
}
