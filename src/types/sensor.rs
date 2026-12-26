//! The metrics that a sensor reports to the manager every minute.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::PacketChannel;

/// What one sensor counted and measured in one minute, sent with server
/// request `ReportSensorMetrics`.
///
/// # Contract
///
/// Neither serialization nor dispatch checks these rules.
///
/// - A sensor sends one message for each minute. **Every count is the increase
///   within that minute**, not a total since the start.
/// - **A value that could not be read is `None`, never 0.**
/// - Counters of the network card that could not be read are `None`, and their
///   increase is part of the next message in which they could be read. So only
///   [`rx_packets`](PortMetrics::rx_packets),
///   [`rx_bytes`](PortMetrics::rx_bytes), [`ierrors`](PortMetrics::ierrors),
///   [`imissed`](PortMetrics::imissed) and
///   [`rx_nombuf`](PortMetrics::rx_nombuf) of a port can cover more than
///   [`length`](Self::length).
/// - [`start`](Self::start), [`end`](Self::end),
///   [`process_start`](Self::process_start) and every other time are read from
///   the sensor's clock, in nanoseconds since the Unix epoch, UTC.
///   [`length`](Self::length) and [`age`](Self::age) come from a monotonic
///   clock.
/// - The sensor drops a message only after a successful answer and sends it
///   again after any error, the oldest first. The same message can therefore
///   arrive twice. Two messages of one sensor with the same `process_start` and
///   `end` are the same message, and the manager answers a repeated one with
///   success. While the manager cannot store, it answers with an error.
/// - Input ports that replay a file have no entry, and no count includes their
///   packets. Only [`packet_bytes`](StorageMetrics::packet_bytes),
///   [`held_bytes`](StorageMetrics::held_bytes) and
///   [`first_stored`](StorageMetrics::first_stored) cover what they stored,
///   because it is on the volume like everything else.
///
/// # Terms
///
/// - A **channel** is the pair of `input_port` and `channel_vlan` on a sensor,
///   as in [`PacketChannel`].
/// - A **ring drop** is a packet that the sensor received on one queue and lost
///   because the ring to the queue that owns it was full.
/// - A **traffic record** is a record that the sensor makes from packets and
///   sends to the Data Store. The periodic statistics of a sensor are not
///   traffic records.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct SensorMetrics {
    /// The time the sensor process started. Together with [`end`](Self::end),
    /// it identifies the message among those of one sensor.
    pub process_start: i64,
    /// The start of the minute.
    pub start: i64,
    /// The end of the minute.
    pub end: i64,
    /// The real length of the minute, from a monotonic clock. It can differ
    /// from the difference of `end` and `start`, whose clock can be set.
    pub length: Duration,
    /// The time from [`end`](Self::end) until this request is sent, from a
    /// monotonic clock. A message that is sent again carries a new `age`.
    pub age: Duration,
    /// What the sensor does with packets.
    pub role: SensorRole,
    /// The input ports, without those that replay a file.
    pub ports: Vec<PortMetrics>,
    /// The channels that the sensor counts; see [`ChannelMetrics`].
    pub channels: Vec<ChannelMetrics>,
    /// The traffic records.
    pub records: RecordMetrics,
    /// The packet store. `None` for a collector without stored packets. A
    /// sensor that became a collector sends it until its last stored packet is
    /// deleted.
    pub storage: Option<StorageMetrics>,
}

/// What a sensor does with the packets it receives.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum SensorRole {
    /// Makes traffic records and stores packets.
    Integrated,
    /// Only makes traffic records.
    Collector,
    /// Only stores packets.
    Storage,
}

/// The metrics of one input port in [`SensorMetrics`].
///
/// [`rx_packets`](Self::rx_packets), [`rx_bytes`](Self::rx_bytes),
/// [`ierrors`](Self::ierrors), [`imissed`](Self::imissed) and
/// [`rx_nombuf`](Self::rx_nombuf) are counters of the network card. Each is
/// `None` when it could not be read, and its increase is then part of the next
/// message in which it could be read.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PortMetrics {
    /// The device name of the input port, as in [`PacketChannel::input_port`].
    pub input_port: String,
    /// The state of the link at the end of the minute.
    pub link: LinkState,
    /// How long the link was known to be down within the minute. `None` only
    /// when the state was not known at any time in the minute.
    pub link_down: Option<Duration>,
    /// How often the state of the link was seen to change within the minute.
    /// `None` only when the state was not known at any time in the minute.
    pub link_changes: Option<u32>,
    /// The packets that the port received, ring drops included.
    pub rx_packets: Option<u64>,
    /// The bytes that the port received, ring drops included.
    pub rx_bytes: Option<u64>,
    /// The frames received with an error.
    pub ierrors: Option<u64>,
    /// The packets dropped because the receive queue was full.
    pub imissed: Option<u64>,
    /// The failed buffer allocations.
    pub rx_nombuf: Option<u64>,
    /// The ring drops, counted for the port that received the packet.
    pub ring_dropped: u64,
    /// The packets left out because they were copies of others.
    pub duplicates: u64,
    /// The packets that were neither analyzed nor stored because they have
    /// three or more VLAN tags.
    pub excess_vlan_tags: u64,
    /// The frames that the sensor gave up parsing because it does not know the
    /// `EtherType` or because IPv6 is turned off. Not a loss, and 0 for a
    /// storage sensor, which parses nothing.
    pub unparsed: u64,
    /// The frames whose Ethernet, ARP or outer IP header cannot be read,
    /// stored or not. 0 for a storage sensor.
    pub malformed: u64,
    /// The files extracted from traffic that could not be stored.
    pub files_not_stored: u64,
}

/// The state of the link of an input port.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum LinkState {
    /// The link is up.
    Up,
    /// The link is down.
    Down,
    /// The sensor cannot tell.
    Unknown,
}

/// The metrics of one channel in [`SensorMetrics`].
///
/// A sensor counts a limited number of channels for each input port, those of
/// the channel list that the manager sent (agent request `SetSensorChannels`)
/// before any other. The rest, and frames cut so short that their channel cannot
/// be read, are collected in one entry for each port with `channel_vlan` 4095.
///
/// A channel that has an entry is sent even when all its counts are 0.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ChannelMetrics {
    /// The channel. `channel_vlan` 4095 stands for all channels of the port
    /// that have no entry of their own.
    pub channel: PacketChannel,
    /// The packets received on the channel.
    pub rx_packets: u64,
    /// The bytes received on the channel.
    pub rx_bytes: u64,
    /// The ring drops, counted for the channel that received the packet.
    pub ring_dropped: u64,
    /// The packets of the channel written to the packet store.
    pub stored_packets: u64,
    /// The bytes of the packets of the channel written to the packet store.
    pub stored_bytes: u64,
    /// The packets that should have been written to the packet store but were
    /// not. Ring drops are not part of it.
    pub not_stored_packets: u64,
    /// Whether the sensor stores packets of the channel at the end of the
    /// minute, be it all of them or only those it parses. In the entry with
    /// `channel_vlan` 4095, whether it stores packets of any channel in it.
    pub storing: bool,
}

/// The metrics of the traffic records in [`SensorMetrics`].
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct RecordMetrics {
    /// The traffic records made.
    pub created: u64,
    /// The records made but dropped before they reached the Data Store,
    /// because of the memory limit or a failed transfer. Counted in the minute
    /// in which they are dropped.
    pub unsent: u64,
    /// The records not made because a fixed limit was reached.
    pub not_created: u64,
    /// How much of their memory limit the records that wait to be sent take at
    /// the end of the minute, in percent. `None` when it could not be read.
    pub pending_memory_percent: Option<f32>,
    /// The server name of the Giganto that the sensor sends to. `None` when it
    /// has none.
    pub giganto_name: Option<String>,
    /// Whether the sensor was without a connection to that Giganto at any time
    /// in the minute.
    pub disconnected: bool,
}

/// The metrics of the packet store in [`SensorMetrics`].
///
/// A `None` in a size, or in [`device`](Self::device), means that the value
/// could not be read.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct StorageMetrics {
    /// The mount point of the file system that holds the packets, or the packet
    /// directory if the mount point cannot be found.
    pub path: String,
    /// The device number (`st_dev`) of the file system that holds the packets.
    pub device: Option<u64>,
    /// The size of that file system, in bytes.
    pub total_bytes: Option<u64>,
    /// The used size of that file system, in bytes, as the sensor sees it when
    /// it decides whether to delete packets: the reserve for root counts as
    /// used.
    pub used_bytes: Option<u64>,
    /// What the stored packets take, with their index and information files, in
    /// bytes. It includes packets replayed from a file.
    pub packet_bytes: Option<u64>,
    /// What extracted files older than the retention period take, in bytes.
    pub expired_file_bytes: Option<u64>,
    /// The bytes held, as [`PacketHold`](super::PacketHold) defines them. They
    /// include packets replayed from a file.
    pub held_bytes: Option<u64>,
    /// What the packets written within the minute take, with the header that
    /// the packet file adds to each, in bytes.
    pub written_bytes: u64,
    /// The configured retention period, in hours.
    pub retention_hours: u32,
    /// The earliest time of all packets the sensor ever stored, deleted ones
    /// and those replayed from a file included.
    pub first_stored: Option<i64>,
    /// The time of the oldest packet still stored, without those in files that
    /// overlap a hold and those replayed from a file.
    pub oldest_packet: Option<i64>,
    /// The time of the latest packet that was deleted before its retention
    /// period ended because the disk was full.
    ///
    /// It survives a restart of the sensor and is cleared when the customer's
    /// data is deleted from the sensor. `None` when there was none, or none
    /// since that deletion.
    pub last_early_deletion: Option<i64>,
    /// What the stored packets of each channel take.
    pub channels: Vec<ChannelStorage>,
    /// What stored packets take whose channel is not recorded, in bytes.
    pub unknown_channel_bytes: Option<u64>,
}

/// What the stored packets of one channel take.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ChannelStorage {
    /// The channel.
    pub channel: PacketChannel,
    /// What its stored packets take, without index and information files, in
    /// bytes.
    pub bytes: u64,
}

#[cfg(all(test, any(feature = "client", feature = "server")))]
mod tests {
    #![allow(clippy::unwrap_used)] // Tests panic on failure.

    use std::{collections::HashSet, time::Duration};

    use serde::Serialize;

    use super::{
        ChannelMetrics, ChannelStorage, LinkState, PacketChannel, PortMetrics, RecordMetrics,
        SensorMetrics, SensorRole, StorageMetrics,
    };
    use crate::test;

    fn encode(value: &impl Serialize) -> Vec<u8> {
        bincode::serde::encode_to_vec(value, bincode::config::standard()).unwrap()
    }

    /// Checks that `metrics` survives a bincode and a JSON round trip.
    fn round_trip(metrics: &SensorMetrics) {
        let bytes = encode(metrics);
        let (decoded, used): (SensorMetrics, _) =
            bincode::serde::decode_from_slice(&bytes, bincode::config::standard()).unwrap();
        assert_eq!(used, bytes.len());
        assert_eq!(&decoded, metrics);
        let json = serde_json::to_vec(metrics).unwrap();
        assert_eq!(
            &serde_json::from_slice::<SensorMetrics>(&json).unwrap(),
            metrics
        );
    }

    #[test]
    fn sensor_metrics_round_trip() {
        test::sensor_metrics().iter().for_each(round_trip);
    }

    /// Each role survives a round trip with and without a packet store, be the
    /// other optional values present, absent or 0.
    #[test]
    fn every_role_round_trips_with_and_without_storage() {
        for metrics in test::sensor_metrics() {
            for role in [
                SensorRole::Integrated,
                SensorRole::Collector,
                SensorRole::Storage,
            ] {
                for storage in [metrics.storage.clone(), None] {
                    round_trip(&SensorMetrics {
                        role,
                        storage,
                        ..metrics.clone()
                    });
                }
            }
        }
    }

    /// Four ports of 129 channels each survive a round trip, each with its entry
    /// for the channels that are not counted one by one.
    #[test]
    fn large_sensor_metrics_round_trip() {
        let metrics = test::large_sensor_metrics();
        assert_eq!(metrics.ports.len(), 4);
        for port in &metrics.ports {
            let vlans: HashSet<_> = metrics
                .channels
                .iter()
                .filter(|entry| entry.channel.input_port == port.input_port)
                .map(|entry| entry.channel.channel_vlan)
                .collect();
            assert_eq!(vlans.len(), 129);
            assert!(vlans.contains(&Some(4095)));
        }
        round_trip(&metrics);
    }

    /// An absent value and 0 are different values with different encodings.
    #[test]
    fn absent_values_stay_distinct_from_zero() {
        let mut metrics = test::sensor_metrics();
        let mut zero = metrics.pop().unwrap();
        let absent = metrics.pop().unwrap();
        (zero.start, zero.end) = (absent.start, absent.end);
        assert_ne!(absent, zero);
        assert_ne!(encode(&absent), encode(&zero));

        let json = |metrics: &SensorMetrics| serde_json::to_value(metrics).unwrap();
        let (absent, zero) = (json(&absent), json(&zero));
        for name in [
            "link_down",
            "link_changes",
            "rx_packets",
            "rx_bytes",
            "ierrors",
            "imissed",
            "rx_nombuf",
        ] {
            assert!(absent["ports"][0][name].is_null(), "{name}");
            assert!(!zero["ports"][0][name].is_null(), "{name}");
        }
        assert!(absent["records"]["pending_memory_percent"].is_null());
        assert_eq!(zero["records"]["pending_memory_percent"], 0.0);
        for name in [
            "device",
            "total_bytes",
            "used_bytes",
            "packet_bytes",
            "expired_file_bytes",
            "held_bytes",
            "first_stored",
            "oldest_packet",
            "last_early_deletion",
            "unknown_channel_bytes",
        ] {
            assert!(absent["storage"][name].is_null(), "{name}");
            assert_eq!(zero["storage"][name], 0, "{name}");
        }
    }

    /// The fields are encoded in the order other components build on. Every
    /// value differs, so two swapped fields would show, and the expected bytes
    /// are literals: signed integers are zigzag-encoded.
    #[test]
    fn sensor_metrics_wire_layout() {
        let channel = |channel_vlan| PacketChannel {
            input_port: "p".to_string(),
            channel_vlan,
        };
        let metrics = SensorMetrics {
            process_start: 1,
            start: 2,
            end: 3,
            length: Duration::new(60, 4),
            age: Duration::new(5, 6),
            role: SensorRole::Storage,
            ports: vec![PortMetrics {
                input_port: "p".to_string(),
                link: LinkState::Down,
                link_down: Some(Duration::new(7, 8)),
                link_changes: Some(9),
                rx_packets: Some(10),
                rx_bytes: Some(11),
                ierrors: Some(12),
                imissed: Some(13),
                rx_nombuf: Some(14),
                ring_dropped: 15,
                duplicates: 16,
                excess_vlan_tags: 17,
                unparsed: 18,
                malformed: 19,
                files_not_stored: 20,
            }],
            channels: vec![ChannelMetrics {
                channel: channel(Some(4095)),
                rx_packets: 21,
                rx_bytes: 22,
                ring_dropped: 23,
                stored_packets: 24,
                stored_bytes: 25,
                not_stored_packets: 26,
                storing: true,
            }],
            records: RecordMetrics {
                created: 27,
                unsent: 28,
                not_created: 29,
                pending_memory_percent: Some(1.0),
                giganto_name: Some("g".to_string()),
                disconnected: true,
            },
            storage: Some(StorageMetrics {
                path: "/".to_string(),
                device: Some(30),
                total_bytes: Some(31),
                used_bytes: Some(32),
                packet_bytes: Some(33),
                expired_file_bytes: Some(34),
                held_bytes: Some(35),
                written_bytes: 36,
                retention_hours: 37,
                first_stored: Some(38),
                oldest_packet: Some(39),
                last_early_deletion: Some(40),
                channels: vec![ChannelStorage {
                    channel: channel(None),
                    bytes: 41,
                }],
                unknown_channel_bytes: Some(42),
            }),
        };
        #[rustfmt::skip]
        let expected: &[u8] = &[
            // process_start, start, end, length, age, role
            2, 4, 6, 60, 4, 5, 6, 2,
            // ports
            1, 1, b'p', 1, 1, 7, 8, 1, 9, 1, 10, 1, 11, 1, 12, 1, 13, 1, 14,
            15, 16, 17, 18, 19, 20,
            // channels, whose channel_vlan is 4095
            1, 1, b'p', 1, 0xfb, 0xff, 0x0f, 21, 22, 23, 24, 25, 26, 1,
            // records, whose pending_memory_percent is 1.0
            27, 28, 29, 1, 0, 0, 0x80, 0x3f, 1, 1, b'g', 1,
            // storage
            1, 1, b'/', 1, 30, 1, 31, 1, 32, 1, 33, 1, 34, 1, 35, 36, 37,
            1, 76, 1, 78, 1, 80, 1, 1, b'p', 0, 41, 1, 42,
        ];
        assert_eq!(encode(&metrics), expected);
    }

    #[test]
    fn role_and_link_state_wire_numbers() {
        for (role, number) in [
            (SensorRole::Integrated, 0_u8),
            (SensorRole::Collector, 1),
            (SensorRole::Storage, 2),
        ] {
            assert_eq!(encode(&role), [number]);
        }
        for (link, number) in [
            (LinkState::Up, 0_u8),
            (LinkState::Down, 1),
            (LinkState::Unknown, 2),
        ] {
            assert_eq!(encode(&link), [number]);
        }
    }

    #[test]
    fn channel_lists_round_trip_in_order() {
        for list in test::sensor_channel_lists() {
            let bytes = encode(&list);
            let (decoded, used): (Vec<PacketChannel>, _) =
                bincode::serde::decode_from_slice(&bytes, bincode::config::standard()).unwrap();
            assert_eq!(used, bytes.len());
            assert_eq!(decoded, list);
            let json = serde_json::to_vec(&list).unwrap();
            assert_eq!(
                serde_json::from_slice::<Vec<PacketChannel>>(&json).unwrap(),
                list
            );
        }
    }
}
