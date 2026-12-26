//! Fixtures of the sensor metrics, the channel list for sensors and the file
//! system list of a host.

use std::time::Duration;

use crate::types::{
    ChannelMetrics, ChannelStorage, LinkState, PacketChannel, PortMetrics, RecordMetrics,
    SensorMetrics, SensorRole, StorageMetrics, node::FilesystemUsage,
};

const PROCESS_START: i64 = 1_773_586_800_000_000_000;
const START: i64 = PROCESS_START + 3_600_000_000_000;
const END: i64 = START + 60_000_000_000;
const PORT: &str = "0000:3b:00.0";
/// The `channel_vlan` of the entry that collects the channels a sensor does not
/// count one by one.
const OTHER_CHANNELS: u16 = 4095;

fn channel(input_port: &str, channel_vlan: Option<u16>) -> PacketChannel {
    PacketChannel {
        input_port: input_port.to_string(),
        channel_vlan,
    }
}

/// Returns a port whose values are all present and all differ.
fn port(input_port: &str) -> PortMetrics {
    PortMetrics {
        input_port: input_port.to_string(),
        link: LinkState::Up,
        link_down: Some(Duration::from_millis(1_500)),
        link_changes: Some(2),
        rx_packets: Some(90_000_001),
        rx_bytes: Some(70_000_000_002),
        ierrors: Some(3),
        imissed: Some(4),
        rx_nombuf: Some(5),
        ring_dropped: 6,
        duplicates: 7,
        excess_vlan_tags: 8,
        unparsed: 9,
        malformed: 10,
        files_not_stored: 11,
    }
}

/// Returns a port whose link state was never known and whose network card
/// counters could not be read.
fn unread_port(input_port: &str) -> PortMetrics {
    PortMetrics {
        link: LinkState::Unknown,
        link_down: None,
        link_changes: None,
        rx_packets: None,
        rx_bytes: None,
        ierrors: None,
        imissed: None,
        rx_nombuf: None,
        ..port(input_port)
    }
}

fn channel_metrics(channel: PacketChannel) -> ChannelMetrics {
    ChannelMetrics {
        channel,
        rx_packets: 80_000_001,
        rx_bytes: 60_000_000_002,
        ring_dropped: 3,
        stored_packets: 79_000_004,
        stored_bytes: 59_000_000_005,
        not_stored_packets: 6,
        storing: true,
    }
}

/// Returns a channel that has an entry although all its counts are 0.
fn idle_channel(channel: PacketChannel) -> ChannelMetrics {
    ChannelMetrics {
        channel,
        rx_packets: 0,
        rx_bytes: 0,
        ring_dropped: 0,
        stored_packets: 0,
        stored_bytes: 0,
        not_stored_packets: 0,
        storing: false,
    }
}

fn storage() -> StorageMetrics {
    StorageMetrics {
        path: "/opt/clumit/var/packets".to_string(),
        device: Some(66_305),
        total_bytes: Some(8_000_000_000_001),
        used_bytes: Some(6_000_000_000_002),
        packet_bytes: Some(5_000_000_000_003),
        expired_file_bytes: Some(4),
        held_bytes: Some(1_000_000_000_005),
        written_bytes: 59_000_000_006,
        retention_hours: 168,
        first_stored: Some(PROCESS_START - 7),
        oldest_packet: Some(PROCESS_START + 8),
        last_early_deletion: Some(PROCESS_START + 9),
        channels: vec![
            ChannelStorage {
                channel: channel(PORT, None),
                bytes: 4_000_000_000_010,
            },
            ChannelStorage {
                channel: channel(PORT, Some(300)),
                bytes: 11,
            },
        ],
        unknown_channel_bytes: Some(12),
    }
}

/// Returns an integrated sensor whose optional values are all present, with a
/// port for each link state.
fn integrated() -> SensorMetrics {
    SensorMetrics {
        process_start: PROCESS_START,
        start: START,
        end: END,
        length: Duration::from_nanos(60_000_123_456),
        age: Duration::from_millis(250),
        role: SensorRole::Integrated,
        ports: vec![
            port(PORT),
            PortMetrics {
                link: LinkState::Down,
                link_down: Some(Duration::from_mins(1)),
                ..port("0000:3b:00.1")
            },
            unread_port("0000:3b:00.2"),
        ],
        channels: vec![
            channel_metrics(channel(PORT, None)),
            idle_channel(channel(PORT, Some(300))),
            channel_metrics(channel(PORT, Some(OTHER_CHANNELS))),
        ],
        records: RecordMetrics {
            created: 1_000_001,
            unsent: 2,
            not_created: 3,
            pending_memory_percent: Some(12.5),
            giganto_name: Some("giganto-1".to_string()),
            disconnected: true,
        },
        storage: Some(storage()),
    }
}

/// Returns sensor metrics, as a sensor sends them with server request
/// `ReportSensorMetrics`, each with an `end` of its own:
///
/// 1. an integrated sensor with every optional value present, a port for each
///    link state and an entry for `channel_vlan` 4095,
/// 2. a collector without stored packets, ports and channels,
/// 3. a sensor that became a collector and still has stored packets,
/// 4. a storage sensor in whose message every other optional value is absent
///    and every list of the storage is empty, and
/// 5. the same with 0 for every optional number, which is not the same as an
///    absent one.
#[must_use]
pub fn sensor_metrics() -> Vec<SensorMetrics> {
    let records = RecordMetrics {
        created: 0,
        unsent: 0,
        not_created: 0,
        pending_memory_percent: None,
        giganto_name: None,
        disconnected: false,
    };
    let collector = SensorMetrics {
        role: SensorRole::Collector,
        ports: Vec::new(),
        channels: Vec::new(),
        storage: None,
        ..integrated()
    };
    let unread = SensorMetrics {
        role: SensorRole::Storage,
        ports: vec![unread_port(PORT)],
        channels: vec![idle_channel(channel(PORT, None))],
        records: records.clone(),
        storage: Some(StorageMetrics {
            device: None,
            total_bytes: None,
            used_bytes: None,
            packet_bytes: None,
            expired_file_bytes: None,
            held_bytes: None,
            written_bytes: 0,
            first_stored: None,
            oldest_packet: None,
            last_early_deletion: None,
            channels: Vec::new(),
            unknown_channel_bytes: None,
            ..storage()
        }),
        ..integrated()
    };
    let zero = SensorMetrics {
        ports: vec![PortMetrics {
            link_down: Some(Duration::ZERO),
            link_changes: Some(0),
            rx_packets: Some(0),
            rx_bytes: Some(0),
            ierrors: Some(0),
            imissed: Some(0),
            rx_nombuf: Some(0),
            ..unread_port(PORT)
        }],
        records: RecordMetrics {
            pending_memory_percent: Some(0.0),
            ..records
        },
        storage: Some(StorageMetrics {
            device: Some(0),
            total_bytes: Some(0),
            used_bytes: Some(0),
            packet_bytes: Some(0),
            expired_file_bytes: Some(0),
            held_bytes: Some(0),
            written_bytes: 0,
            first_stored: Some(0),
            oldest_packet: Some(0),
            last_early_deletion: Some(0),
            channels: Vec::new(),
            unknown_channel_bytes: Some(0),
            ..storage()
        }),
        ..unread.clone()
    };
    let mut metrics = vec![
        integrated(),
        collector.clone(),
        SensorMetrics {
            storage: Some(storage()),
            ..collector
        },
        unread,
        zero,
    ];
    for (minute, message) in (0..).zip(&mut metrics) {
        message.start += minute * 60_000_000_000;
        message.end += minute * 60_000_000_000;
    }
    metrics
}

/// Returns the metrics of an integrated sensor with four ports of 129 channels
/// each: 128 VLANs and the entry with `channel_vlan` 4095.
#[must_use]
pub fn large_sensor_metrics() -> SensorMetrics {
    let ports = ["0000:3b:00.0", "0000:3b:00.1", "0000:5e:00.0", "enp4s0f1"];
    let channels = || {
        ports.into_iter().flat_map(|port| {
            (1..=128)
                .chain([OTHER_CHANNELS])
                .map(move |vlan| channel(port, Some(vlan)))
        })
    };
    SensorMetrics {
        ports: ports.map(port).into(),
        channels: channels().map(channel_metrics).collect(),
        storage: Some(StorageMetrics {
            channels: (0..)
                .zip(channels())
                .map(|(bytes, channel)| ChannelStorage { channel, bytes })
                .collect(),
            ..storage()
        }),
        ..integrated()
    }
}

/// Returns complete channel lists, as the manager sends them to a sensor with
/// agent request `SetSensorChannels`: one with channels with and without
/// `channel_vlan` whose order is not the sorted one, and an empty one.
#[must_use]
pub fn sensor_channel_lists() -> Vec<Vec<PacketChannel>> {
    vec![
        vec![
            channel("0000:3b:00.1", Some(300)),
            channel(PORT, None),
            channel("0000:3b:00.1", None),
            channel("0000:3b:00.1", Some(2)),
        ],
        Vec::new(),
    ]
}

/// Returns file system lists, as an agent answers node observation request
/// `Filesystems` with them: one with one file system, and one with several,
/// one of which could not be read.
#[must_use]
pub fn filesystem_lists() -> Vec<Vec<FilesystemUsage>> {
    let root = FilesystemUsage {
        path: "/".to_string(),
        device: Some(66_306),
        total_bytes: Some(500_000_000_001),
        used_bytes: Some(120_000_000_002),
    };
    vec![
        vec![root.clone()],
        vec![
            root,
            FilesystemUsage {
                path: "/opt/clumit/var/packets".to_string(),
                device: Some(66_305),
                total_bytes: Some(8_000_000_000_001),
                used_bytes: Some(0),
            },
            FilesystemUsage {
                path: "/var/lib/clumit-security".to_string(),
                device: None,
                total_bytes: None,
                used_bytes: None,
            },
        ],
    ]
}
