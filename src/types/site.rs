//! The site map: which site each sensor, capture channel and time series
//! policy of a customer belongs to over time, and the lookup every consumer
//! uses.

use serde::{Deserialize, Serialize};

/// The site assignments of one customer over time.
///
/// A customer can have several networks that use the same private address
/// range. A **site**, named by an opaque string token, tells them apart. A
/// sensor belongs to a site, and a single capture channel of it, identified by
/// (sensor, `input_port`, `channel_vlan`), can be assigned to another one.
/// [`site_of`](Self::site_of) answers the site of a record, and
/// [`policy_site_of`](Self::policy_site_of) that of a time series policy.
///
/// Every time is an `i64` count of nanoseconds since the UNIX epoch.
///
/// # Sender contract
///
/// Neither serialization nor the lookups check these rules. The lookups rely
/// on the order of the lists.
///
/// - A row holds the whole assignment of the sensor, or the site of the
///   policy, from its `from` on, until the next row's `from`. A row may lie in
///   the future.
/// - The map covers a limited history, the last 30 days for now, plus all
///   scheduled rows. The history starts at one cutoff time, the same for every
///   sensor and policy in the map.
/// - The first row of every sensor and policy is a base row whose `from` is
///   [`i64::MIN`]. It holds the value that was in effect at the cutoff, not
///   the first value ever assigned; for a sensor with no assignment by then,
///   that is the default site. The rows that took effect after the cutoff
///   follow. No listed sensor or policy has empty `rows`.
/// - A record older than the cutoff therefore gets the site of the base row,
///   which may differ from its site at that time.
/// - Lists are sorted ascending: sensors by name, policies by `id`, rows by
///   `from`, and channels by (`input_port`, `channel_vlan`), as the `Ord` of
///   these types orders them: strings by their bytes, and an untagged channel
///   (`None`) before the tagged ones of its port. The same content is
///   therefore always the same value.
/// - An engine that belongs to no customer gets an empty map, the
///   [`Default`]: no default site, no sensors and no policies.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SiteMap {
    /// The customer's default site. Absent only when the customer has no
    /// stored site.
    pub default_site: Option<String>,
    /// The site assignments of the sensors, sorted by `sensor`.
    pub sensors: Vec<SensorSites>,
    /// The sites of the time series policies, sorted by `id`.
    pub policies: Vec<PolicySites>,
}

/// The site assignments of one sensor in a [`SiteMap`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SensorSites {
    /// The sensor name.
    pub sensor: String,
    /// The assignments over time, sorted by `from`. Never empty; the first is
    /// the base row (see [`SiteMap`]).
    pub rows: Vec<SensorSiteRow>,
}

/// The whole site assignment of a sensor from one time on.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SensorSiteRow {
    /// When the row takes effect; it holds until the next row's `from`.
    /// Nanoseconds since the UNIX epoch.
    pub from: i64,
    /// The site of the sensor, and so of each of its channels that is not
    /// listed in `channels`.
    pub site: String,
    /// The channels with an assignment of their own, sorted by
    /// (`input_port`, `channel_vlan`).
    pub channels: Vec<ChannelSite>,
}

/// The site of one capture channel in a [`SensorSiteRow`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ChannelSite {
    /// The device name of the sensor's input port, e.g. `0000:3b:00.0`.
    pub input_port: String,
    /// The ID of the channel's VLAN tag, or `None` for the untagged channel,
    /// which is a channel of its own.
    pub channel_vlan: Option<u16>,
    /// The site of the channel.
    pub site: String,
}

/// The sites of one time series policy in a [`SiteMap`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PolicySites {
    /// The id of the policy.
    pub id: u32,
    /// The sites over time, sorted by `from`. Never empty; the first is the
    /// base row (see [`SiteMap`]).
    pub rows: Vec<PolicySiteRow>,
}

/// The site of a time series policy from one time on.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PolicySiteRow {
    /// When the row takes effect; it holds until the next row's `from`.
    /// Nanoseconds since the UNIX epoch.
    pub from: i64,
    /// The site of the policy.
    pub site: String,
}

impl SiteMap {
    /// Returns the site of a record of `sensor` captured on the channel
    /// (`input_port`, `channel_vlan`), or `None` when the site is unknown.
    ///
    /// `time` is the record's key time, in nanoseconds since the UNIX epoch.
    /// The row in effect is the last one with `from <= time`. The site is the
    /// first of these that applies:
    ///
    /// 1. the site of the channel in that row that matches `input_port` and
    ///    `channel_vlan` exactly. An untagged channel (`None`) and a tagged
    ///    one are different channels. This step is skipped when `input_port` is
    ///    empty, as for imported data;
    /// 2. the `site` of that row;
    /// 3. `default_site`, for a sensor that is not in the map or has no row in
    ///    effect.
    ///
    /// It does not allocate, and it relies on the list order the sender
    /// contract of [`SiteMap`] gives.
    #[must_use]
    pub fn site_of(
        &self,
        sensor: &str,
        input_port: &str,
        channel_vlan: Option<u16>,
        time: i64,
    ) -> Option<&str> {
        let row = self
            .sensors
            .binary_search_by(|entry| entry.sensor.as_str().cmp(sensor))
            .ok()
            .and_then(|index| self.sensors.get(index))
            .and_then(|entry| row_in_effect(&entry.rows, |row| row.from, time));
        let Some(row) = row else {
            return self.default_site.as_deref();
        };
        if input_port.is_empty() {
            return Some(&row.site);
        }
        let channel = row
            .channels
            .binary_search_by(|channel| {
                (channel.input_port.as_str(), channel.channel_vlan).cmp(&(input_port, channel_vlan))
            })
            .ok()
            .and_then(|index| row.channels.get(index));
        Some(channel.map_or(&row.site, |channel| &channel.site))
    }

    /// Returns the site of the time series policy `id` at `time`, in
    /// nanoseconds since the UNIX epoch.
    ///
    /// It is the site of the policy's last row with `from <= time`, and `None`
    /// for a policy that is not in the map or has no row in effect. It never
    /// falls back to `default_site`.
    ///
    /// [`TimeSeriesGenerationPolicy::site_at`] applies the same rule to the
    /// rows a policy message carries. This lookup does not allocate, and it
    /// relies on the list order the sender contract of [`SiteMap`] gives.
    ///
    /// [`TimeSeriesGenerationPolicy::site_at`]: super::TimeSeriesGenerationPolicy::site_at
    #[must_use]
    pub fn policy_site_of(&self, id: u32, time: i64) -> Option<&str> {
        let index = self
            .policies
            .binary_search_by_key(&id, |policy| policy.id)
            .ok()?;
        policy_site_at(&self.policies.get(index)?.rows, time)
    }
}

/// Returns the site `rows` give a time series policy at `time`, or `None` when
/// no row is in effect.
pub(super) fn policy_site_at(rows: &[PolicySiteRow], time: i64) -> Option<&str> {
    row_in_effect(rows, |row| row.from, time).map(|row| row.site.as_str())
}

/// Returns the last of `rows`, sorted by `from`, with `from <= time`.
fn row_in_effect<T>(rows: &[T], from: impl Fn(&T) -> i64, time: i64) -> Option<&T> {
    let count = rows.partition_point(|row| from(row) <= time);
    rows.get(count.checked_sub(1)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// When the second row of `sensor-a` and of policy 7 takes effect.
    const CHANGE: i64 = 1_773_586_800_000_000_000;
    /// When the third, scheduled row of `sensor-a` takes effect.
    const SCHEDULED: i64 = CHANGE + 86_400_000_000_000;
    const PORT: &str = "0000:3b:00.0";

    fn channel(input_port: &str, channel_vlan: Option<u16>, site: &str) -> ChannelSite {
        ChannelSite {
            input_port: input_port.to_string(),
            channel_vlan,
            site: site.to_string(),
        }
    }

    fn sensor_row(from: i64, site: &str, channels: Vec<ChannelSite>) -> SensorSiteRow {
        SensorSiteRow {
            from,
            site: site.to_string(),
            channels,
        }
    }

    fn policy_row(from: i64, site: &str) -> PolicySiteRow {
        PolicySiteRow {
            from,
            site: site.to_string(),
        }
    }

    fn map() -> SiteMap {
        SiteMap {
            default_site: Some("default".to_string()),
            sensors: vec![
                SensorSites {
                    sensor: "sensor-a".to_string(),
                    rows: vec![
                        sensor_row(
                            i64::MIN,
                            "a-base",
                            vec![channel(PORT, Some(100), "tagged-base")],
                        ),
                        sensor_row(
                            CHANGE,
                            "a-changed",
                            vec![
                                channel(PORT, None, "untagged"),
                                channel(PORT, Some(100), "tagged"),
                                channel(PORT, Some(200), "tagged-200"),
                                channel("0000:3b:00.1", Some(100), "other-port"),
                            ],
                        ),
                        sensor_row(SCHEDULED, "a-scheduled", Vec::new()),
                    ],
                },
                SensorSites {
                    sensor: "sensor-b".to_string(),
                    rows: vec![sensor_row(i64::MIN, "b", Vec::new())],
                },
            ],
            policies: vec![
                PolicySites {
                    id: 7,
                    rows: vec![
                        policy_row(i64::MIN, "policy-base"),
                        policy_row(CHANGE, "policy-changed"),
                    ],
                },
                PolicySites {
                    id: 9,
                    rows: vec![policy_row(i64::MIN, "nine")],
                },
            ],
        }
    }

    #[test]
    fn channel_comes_before_sensor_before_default() {
        let map = map();
        let site = |sensor, port, vlan| map.site_of(sensor, port, vlan, CHANGE);
        assert_eq!(site("sensor-a", PORT, Some(100)), Some("tagged"));
        assert_eq!(
            site("sensor-a", "0000:3b:00.1", Some(100)),
            Some("other-port")
        );
        assert_eq!(site("sensor-a", "0000:3b:00.9", None), Some("a-changed"));
        assert_eq!(site("sensor-b", PORT, Some(100)), Some("b"));
        assert_eq!(site("sensor-c", PORT, Some(100)), Some("default"));
    }

    #[test]
    fn tagged_and_untagged_channels_differ() {
        let map = map();
        let site = |vlan| map.site_of("sensor-a", PORT, vlan, CHANGE);
        assert_eq!(site(None), Some("untagged"));
        assert_eq!(site(Some(100)), Some("tagged"));
        assert_eq!(site(Some(200)), Some("tagged-200"));
        // Neither a tag that is not listed nor tag 0 is the untagged channel.
        assert_eq!(site(Some(300)), Some("a-changed"));
        assert_eq!(site(Some(0)), Some("a-changed"));
        // The base row lists only the tagged channel.
        assert_eq!(map.site_of("sensor-a", PORT, None, 0), Some("a-base"));
        // A port with only a tagged channel has no untagged assignment.
        assert_eq!(
            map.site_of("sensor-a", "0000:3b:00.1", None, CHANGE),
            Some("a-changed")
        );
    }

    #[test]
    fn unlisted_sensor_without_default_site_is_unknown() {
        let map = SiteMap {
            default_site: None,
            ..map()
        };
        assert_eq!(map.site_of("sensor-c", PORT, None, CHANGE), None);
        assert_eq!(map.site_of("sensor-b", PORT, None, CHANGE), Some("b"));
    }

    #[test]
    fn empty_map_knows_no_site() {
        let map = SiteMap::default();
        for time in [i64::MIN, 0, i64::MAX] {
            assert_eq!(map.site_of("sensor-a", PORT, Some(100), time), None);
            assert_eq!(map.site_of("", "", None, time), None);
            assert_eq!(map.policy_site_of(7, time), None);
        }
    }

    #[test]
    fn empty_input_port_skips_the_channels() {
        let mut map = map();
        for vlan in [None, Some(100)] {
            assert_eq!(
                map.site_of("sensor-a", "", vlan, CHANGE),
                Some("a-changed"),
                "{vlan:?}"
            );
        }
        // Even an entry with an empty port is not matched.
        map.sensors[1].rows[0]
            .channels
            .push(channel("", None, "never"));
        assert_eq!(map.site_of("sensor-b", "", None, CHANGE), Some("b"));
    }

    #[test]
    fn row_takes_effect_exactly_at_from() {
        let map = map();
        for (time, sensor_site, channel_site) in [
            (i64::MIN, "a-base", "tagged-base"),
            (CHANGE - 1, "a-base", "tagged-base"),
            (CHANGE, "a-changed", "tagged"),
            (CHANGE + 1, "a-changed", "tagged"),
            (SCHEDULED - 1, "a-changed", "tagged"),
            // The scheduled row replaces the whole assignment, so the channel
            // follows the sensor again.
            (SCHEDULED, "a-scheduled", "a-scheduled"),
            (SCHEDULED + 1, "a-scheduled", "a-scheduled"),
            (i64::MAX, "a-scheduled", "a-scheduled"),
        ] {
            assert_eq!(
                map.site_of("sensor-a", "0000:3b:00.9", None, time),
                Some(sensor_site),
                "{time}"
            );
            assert_eq!(
                map.site_of("sensor-a", PORT, Some(100), time),
                Some(channel_site),
                "{time}"
            );
        }
    }

    #[test]
    fn sensor_without_a_row_in_effect_gets_the_default_site() {
        let mut map = map();
        map.sensors[0].rows.remove(0);
        assert_eq!(
            map.site_of("sensor-a", PORT, Some(100), CHANGE - 1),
            Some("default")
        );
        map.sensors[0].rows.clear();
        assert_eq!(
            map.site_of("sensor-a", PORT, Some(100), CHANGE),
            Some("default")
        );
        map.default_site = None;
        assert_eq!(map.site_of("sensor-a", PORT, Some(100), CHANGE), None);
    }

    /// The map and the bare rows, as a policy message carries them, give the
    /// same site.
    #[test]
    fn policy_site_follows_its_rows() {
        let map = map();
        for (time, site) in [
            (i64::MIN, "policy-base"),
            (CHANGE - 1, "policy-base"),
            (CHANGE, "policy-changed"),
            (CHANGE + 1, "policy-changed"),
            (i64::MAX, "policy-changed"),
        ] {
            assert_eq!(map.policy_site_of(7, time), Some(site), "{time}");
            assert_eq!(policy_site_at(&map.policies[0].rows, time), Some(site));
        }
        assert_eq!(map.policy_site_of(9, CHANGE), Some("nine"));
    }

    #[test]
    fn policy_site_never_falls_back_to_the_default_site() {
        let mut map = map();
        assert_eq!(map.policy_site_of(8, CHANGE), None);
        map.policies[0].rows.remove(0);
        assert_eq!(map.policy_site_of(7, CHANGE - 1), None);
        map.policies[0].rows.clear();
        assert_eq!(map.policy_site_of(7, CHANGE), None);
        assert_eq!(policy_site_at(&[], CHANGE), None);
    }

    #[test]
    fn json_field_names_and_order() {
        let map = SiteMap {
            default_site: None,
            sensors: vec![SensorSites {
                sensor: "s".to_string(),
                rows: vec![sensor_row(1, "x", vec![channel("p", None, "y")])],
            }],
            policies: vec![PolicySites {
                id: 7,
                rows: vec![policy_row(2, "z")],
            }],
        };
        let json = concat!(
            r#"{"default_site":null,"sensors":[{"sensor":"s","rows":[{"from":1,"site":"x","#,
            r#""channels":[{"input_port":"p","channel_vlan":null,"site":"y"}]}]}],"#,
            r#""policies":[{"id":7,"rows":[{"from":2,"site":"z"}]}]}"#
        );
        assert_eq!(serde_json::to_string(&map).unwrap(), json);
        assert_eq!(serde_json::from_str::<SiteMap>(json).unwrap(), map);
        for map in [self::map(), SiteMap::default()] {
            let json = serde_json::to_string(&map).unwrap();
            assert_eq!(serde_json::from_str::<SiteMap>(&json).unwrap(), map);
        }
    }

    #[cfg(any(feature = "client", feature = "server"))]
    #[test]
    fn wire_bytes_are_pinned() {
        let filled = SiteMap {
            default_site: Some("d".to_string()),
            sensors: vec![SensorSites {
                sensor: "s".to_string(),
                rows: vec![
                    sensor_row(i64::MIN, "x", Vec::new()),
                    sensor_row(
                        150,
                        "w",
                        vec![channel("p", None, "y"), channel("p", Some(300), "z")],
                    ),
                ],
            }],
            policies: vec![PolicySites {
                id: 7,
                rows: vec![policy_row(-1, "v")],
            }],
        };
        #[rustfmt::skip]
        let filled_bytes = vec![
            1, 1, b'd', // Some default site
            1, 1, b's', // one sensor
            2, // two rows
            0xfd, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // i64::MIN, zigzag u64::MAX
            1, b'x', 0, // site, no channels
            0xfb, 0x2c, 0x01, // 150, zigzag 300
            1, b'w', 2, // site, two channels
            1, b'p', 0, 1, b'y', // untagged
            1, b'p', 1, 0xfb, 0x2c, 0x01, 1, b'z', // tag 300
            1, 7, 1, 1, 1, b'v', // one policy, id 7, one row from -1
        ];
        let config = bincode::config::standard();
        for (map, bytes) in [(filled, filled_bytes), (SiteMap::default(), vec![0, 0, 0])] {
            assert_eq!(bincode::serde::encode_to_vec(&map, config).unwrap(), bytes);
            let (decoded, len): (SiteMap, usize) =
                bincode::serde::decode_from_slice(&bytes, config).unwrap();
            assert_eq!(len, bytes.len());
            assert_eq!(decoded, map);
        }
    }
}
