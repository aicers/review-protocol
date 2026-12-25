//! Fixtures of packet storage rules, holds and packet extraction.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::Duration,
};

use uuid::Uuid;

use crate::types::{
    PacketAddrRange, PacketAvailability, PacketChannel, PacketChannelCoverage, PacketConditions,
    PacketCoverage, PacketExtractionRequest, PacketExtractionResult, PacketFile, PacketFilePart,
    PacketHold, PacketHoldAnswer, PacketJob, PacketJobFailure, PacketJobStatus, PacketLosses,
    PacketPartUrl, PacketPortRange, PacketQueueReason, PacketRangeConditions, PacketSegment,
    PacketSegmentState, PacketSession, PacketSessionVlans, PacketStorageRule, PacketStorageStatus,
    PacketTimeRange, PacketUploadRequest, PacketUploadUrl, UnlistedPacketHold,
};

const START: i64 = 1_773_586_800_000_000_000;
const MINUTE: i64 = 60_000_000_000;
const PORT: &str = "0000:3b:00.0";
const JOB_ID: Uuid = Uuid::from_u128(0x0f3a_61d2_7c55_4e0b_8f19_5a2c_44d7_90be);
const HOLD_ID: Uuid = Uuid::from_u128(0xc2b4_9d10_33fe_4a86_b7e1_08a5_6f2d_7c93);

/// The text every signed URL of [`packet_upload_requests`] contains and no
/// other field does.
pub const PACKET_URL_SIGNATURE: &str = "X-Amz-Signature=5ec2e7";

fn channel(channel_vlan: Option<u16>) -> PacketChannel {
    PacketChannel {
        input_port: PORT.to_string(),
        channel_vlan,
    }
}

/// Returns the range from minute `start` to minute `end` after [`START`].
fn minutes(start: i64, end: i64) -> PacketTimeRange {
    PacketTimeRange {
        start: START + start * MINUTE,
        end: START + end * MINUTE,
    }
}

fn hold() -> PacketHold {
    PacketHold {
        id: HOLD_ID,
        range: minutes(0, 60),
    }
}

/// Returns a segment whose rules cover all frames of one channel and nothing
/// of another.
fn stored(range: PacketTimeRange) -> PacketSegment {
    PacketSegment {
        range,
        state: PacketSegmentState::Stored {
            other_channels: PacketCoverage::ParsedOnly,
            channels: vec![
                PacketChannelCoverage {
                    channel: channel(None),
                    coverage: PacketCoverage::AllFrames,
                },
                PacketChannelCoverage {
                    channel: channel(Some(300)),
                    coverage: PacketCoverage::Nothing,
                },
            ],
        },
    }
}

/// Returns an availability with a stopped sensor and with time that no segment
/// covers.
fn availability() -> PacketAvailability {
    PacketAvailability {
        segments: vec![
            stored(minutes(10, 20)),
            PacketSegment {
                range: minutes(20, 25),
                state: PacketSegmentState::Stopped,
            },
            PacketSegment {
                range: minutes(25, 60),
                state: PacketSegmentState::Stored {
                    other_channels: PacketCoverage::AllFrames,
                    channels: Vec::new(),
                },
            },
        ],
    }
}

fn result() -> PacketExtractionResult {
    PacketExtractionResult {
        packets: 4_096,
        first_packet_time: Some(START + 1),
        last_packet_time: Some(START + 30 * MINUTE),
        file: Some(PacketFile {
            size: 9_000_000,
            sha256: [0xa5; 32],
            parts: vec![
                PacketFilePart {
                    size: 8_388_608,
                    sha256: [0x01; 32],
                },
                PacketFilePart {
                    size: 611_392,
                    sha256: [0xff; 32],
                },
            ],
        }),
        availability: availability(),
        losses: PacketLosses {
            not_stored: 7,
            not_received: 11,
            stopped: 300_000_000_000,
        },
        truncated_at: Some(START + 30 * MINUTE + 1),
    }
}

fn empty_result() -> PacketExtractionResult {
    PacketExtractionResult {
        packets: 0,
        first_packet_time: None,
        last_packet_time: None,
        file: None,
        availability: PacketAvailability::default(),
        losses: PacketLosses::default(),
        truncated_at: None,
    }
}

/// Returns complete lists of packet storage rules: one with both values of a
/// rule, and the empty one.
#[must_use]
pub fn packet_storage_rules() -> Vec<Vec<PacketStorageRule>> {
    vec![
        vec![
            PacketStorageRule {
                channel: channel(None),
                store_all: true,
            },
            PacketStorageRule {
                channel: channel(Some(300)),
                store_all: false,
            },
        ],
        Vec::new(),
    ]
}

/// Returns complete lists of packet holds: one with two holds, and the empty
/// one.
#[must_use]
pub fn packet_holds() -> Vec<Vec<PacketHold>> {
    vec![
        vec![
            hold(),
            PacketHold {
                id: Uuid::max(),
                range: PacketTimeRange {
                    start: i64::MIN,
                    end: i64::MAX,
                },
            },
        ],
        Vec::new(),
    ]
}

/// Returns the answers to a packet hold: accepted in full, accepted with the
/// first ten minutes of the range already deleted, and refused with and without
/// unlisted bytes.
#[must_use]
pub fn packet_hold_answers() -> Vec<PacketHoldAnswer> {
    vec![
        PacketHoldAnswer::Accepted {
            held_bytes: 1_000_000,
            availability: PacketAvailability {
                segments: vec![stored(minutes(0, 60))],
            },
        },
        PacketHoldAnswer::Accepted {
            held_bytes: u64::MAX,
            availability: availability(),
        },
        PacketHoldAnswer::Refused {
            held_bytes: 900,
            required_bytes: 1_100,
            limit_bytes: 1_000,
            unlisted_bytes: 400,
        },
        PacketHoldAnswer::Refused {
            held_bytes: 900,
            required_bytes: 1_100,
            limit_bytes: 1_000,
            unlisted_bytes: 0,
        },
    ]
}

/// Returns packet storage statuses: one with an unlisted hold and a job in each
/// unfinished status, and one of a new sensor without either.
#[must_use]
pub fn packet_storage_statuses() -> Vec<PacketStorageStatus> {
    vec![
        PacketStorageStatus {
            availability: availability(),
            total_bytes: 2_000_000,
            used_bytes: 1_500_000,
            held_bytes: 700_000,
            held_limit_bytes: 1_000_000,
            unlisted_holds: vec![UnlistedPacketHold {
                hold: hold(),
                remaining_seconds: 86_400,
            }],
            unfinished_jobs: (1..)
                .zip(packet_job_statuses().into_iter().filter(|status| {
                    !matches!(
                        status,
                        PacketJobStatus::Unknown
                            | PacketJobStatus::Finished(_)
                            | PacketJobStatus::Failed(_)
                    )
                }))
                .map(|(id, status)| PacketJob {
                    id: Uuid::from_u128(id),
                    status,
                })
                .collect(),
        },
        PacketStorageStatus {
            availability: PacketAvailability::default(),
            total_bytes: 2_000_000,
            used_bytes: 0,
            held_bytes: 0,
            held_limit_bytes: 1_000_000,
            unlisted_holds: Vec::new(),
            unfinished_jobs: Vec::new(),
        },
    ]
}

/// Returns every status of a sensor job, with both waiting reasons, all three
/// failure reasons, and a finished job with and without a file.
#[must_use]
pub fn packet_job_statuses() -> Vec<PacketJobStatus> {
    vec![
        PacketJobStatus::Unknown,
        PacketJobStatus::Queued(PacketQueueReason::AnotherJob),
        PacketJobStatus::Queued(PacketQueueReason::DiskSpace),
        PacketJobStatus::Scanning {
            scanned_bytes: 1 << 40,
            packets: 12,
            packet_bytes: 3_456,
        },
        PacketJobStatus::FileReady(result()),
        PacketJobStatus::Uploading {
            result: result(),
            remaining_parts: vec![1, 2],
            needs_urls: true,
        },
        PacketJobStatus::Uploading {
            result: result(),
            remaining_parts: Vec::new(),
            needs_urls: false,
        },
        PacketJobStatus::Finished(result()),
        PacketJobStatus::Finished(empty_result()),
        PacketJobStatus::Failed(PacketJobFailure::DeadlinePassed),
        PacketJobStatus::Failed(PacketJobFailure::ExtractionFailed("disk error".to_string())),
        PacketJobStatus::Failed(PacketJobFailure::UploadFailed("store refused".to_string())),
    ]
}

/// Returns packet extraction requests: 1,000 selected sessions of both address
/// families that compare VLANs in every way, and all packets of a range with
/// every condition set and with none.
#[must_use]
pub fn packet_extraction_requests() -> Vec<PacketExtractionRequest> {
    let vlans = [
        None,
        Some((None, None)),
        Some((Some(300), None)),
        Some((None, Some(20))),
        Some((Some(300), Some(20))),
    ];
    let sessions = (0..1_000_u16)
        .zip(vlans.into_iter().cycle())
        .map(|(index, vlans)| {
            let ipv4 = index % 2 == 0;
            PacketSession {
                orig_addr: if ipv4 {
                    Ipv4Addr::new(192, 0, 2, 1).into()
                } else {
                    Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, index).into()
                },
                orig_port: 40_000 + index,
                resp_addr: if ipv4 {
                    Ipv4Addr::BROADCAST.into()
                } else {
                    IpAddr::V6(Ipv6Addr::LOCALHOST)
                },
                resp_port: 443,
                proto: if ipv4 { 6 } else { 17 },
                range: minutes(0, 1),
                margin: u64::from(index),
                channels: if ipv4 {
                    Vec::new()
                } else {
                    vec![channel(None), channel(Some(300))]
                },
                vlans: vlans.map(|(channel_vlan, vlan)| PacketSessionVlans { channel_vlan, vlan }),
            }
        })
        .collect();
    [
        PacketConditions::Sessions(sessions),
        PacketConditions::Range(PacketRangeConditions {
            range: minutes(0, 60),
            margin: 1_000_000_000,
            hosts: vec![
                PacketAddrRange {
                    first: Ipv4Addr::new(192, 0, 2, 0).into(),
                    last: Ipv4Addr::new(192, 0, 2, 255).into(),
                },
                PacketAddrRange {
                    first: Ipv6Addr::LOCALHOST.into(),
                    last: Ipv6Addr::LOCALHOST.into(),
                },
            ],
            ports: vec![PacketPortRange {
                first: 0,
                last: u16::MAX,
            }],
            protocols: vec![1, 6, 17],
            channels: vec![channel(None), channel(Some(300))],
            match_outer: true,
        }),
        PacketConditions::Range(PacketRangeConditions {
            range: minutes(0, 60),
            margin: 0,
            hosts: Vec::new(),
            ports: Vec::new(),
            protocols: Vec::new(),
            channels: Vec::new(),
            match_outer: false,
        }),
    ]
    .into_iter()
    .map(|conditions| PacketExtractionRequest {
        job_id: JOB_ID,
        conditions,
        max_file_bytes: 1 << 30,
        part_bytes: 8_388_608,
        time_left: Duration::new(3_600, 5),
    })
    .collect()
}

/// Returns packet upload requests: one with 200 part URLs, and one with empty
/// lists. Every URL contains [`PACKET_URL_SIGNATURE`].
#[must_use]
pub fn packet_upload_requests() -> Vec<PacketUploadRequest> {
    vec![
        PacketUploadRequest {
            job_id: JOB_ID,
            store: "store.example.com:9000".to_string(),
            addresses: vec![
                "192.0.2.10:9000".to_string(),
                "[2001:db8::10]:9000".to_string(),
                "store.example.com:9000".to_string(),
            ],
            parts: (1..=200)
                .map(|number| PacketPartUrl {
                    number,
                    url: PacketUploadUrl::new(format!(
                        "https://store.example.com:9000/packets/a.pcap?partNumber={number}\
                         &uploadId=7&{PACKET_URL_SIGNATURE}"
                    )),
                })
                .collect(),
        },
        PacketUploadRequest {
            job_id: Uuid::nil(),
            store: String::new(),
            addresses: Vec::new(),
            parts: Vec::new(),
        },
    ]
}

/// Returns every field of `request`, with the URLs exposed, so that tests can
/// compare two upload requests, which do not implement [`PartialEq`].
#[must_use]
pub fn packet_upload_fields(
    request: &PacketUploadRequest,
) -> (Uuid, &str, &[String], Vec<(u32, &str)>) {
    let PacketUploadRequest {
        job_id,
        store,
        addresses,
        parts,
    } = request;
    let parts = parts
        .iter()
        .map(|PacketPartUrl { number, url }| (*number, url.expose()))
        .collect();
    (*job_id, store, addresses, parts)
}
