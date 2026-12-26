//! Packet storage rules, holds, storage status, and the extraction of stored
//! packets into a file that is uploaded to an object store.

use std::{fmt, net::IpAddr, time::Duration};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A channel of a sensor, as a packet storage rule, an extraction, the channel
/// list for sensors or the metrics of a sensor name it.
///
/// What an absent [`channel_vlan`](Self::channel_vlan) matches depends on
/// whether the sensor reads channel tags on the port:
///
/// - On a port where the sensor does not read channel tags, a channel without
///   `channel_vlan` matches every frame. On a port where it does, such a
///   channel matches only untagged frames.
/// - A channel with `channel_vlan` matches the frames whose outermost VLAN is
///   that one. On a port where the sensor does not read channel tags, a
///   [`PacketStorageRule`] for such a channel matches nothing, while the
///   conditions of an extraction still match it (see [`PacketConditions`]).
///
/// Frames of other ports never match.
///
/// # The channel list for sensors
///
/// The manager sends a sensor a list of channels with agent request
/// `SetSensorChannels`. This crate does not check the list.
///
/// - The list is always complete and replaces the previous one. An empty list
///   is valid.
/// - It names the channels that the sensor counts one by one, in the
///   [`ChannelMetrics`](super::ChannelMetrics) of its
///   [`SensorMetrics`](super::SensorMetrics), before any other. If a port has
///   more channels in the list than the sensor counts, the earlier ones in the
///   list come first.
/// - It does not affect what is stored.
///
/// A channel of the list and one of the metrics cover the same frames as a
/// channel of a [`PacketStorageRule`].
///
/// # `channel_vlan` 4095 in the metrics
///
/// A sensor counts a limited number of channels for each input port. In its
/// metrics, a channel with `channel_vlan` 4095 is not the VLAN with that ID,
/// which is reserved, but one entry for each port that collects the rest: the
/// channels that the sensor does not count one by one, and frames cut so short
/// that their channel cannot be read. It names no single channel, so the
/// manager has no use for it in the channel list.
#[derive(Clone, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
pub struct PacketChannel {
    /// The device name of the sensor's input port, e.g. `0000:3b:00.0`, as in
    /// [`CaptureOrigin::input_port`](super::raw_event::CaptureOrigin::input_port).
    pub input_port: String,
    /// The outermost VLAN ID that the sensor reads as a channel tag, or `None`
    /// for a channel without one.
    pub channel_vlan: Option<u16>,
}

/// A time range that includes its start and excludes its end.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub struct PacketTimeRange {
    /// The first instant of the range, in nanoseconds since the Unix epoch,
    /// UTC.
    pub start: i64,
    /// The first instant after the range, in nanoseconds since the Unix epoch,
    /// UTC.
    pub end: i64,
}

/// Whether a sensor stores every frame of one channel.
///
/// The manager always sends the complete list, which replaces the previous one
/// as a whole. A frame that no rule matches follows the default of the
/// sensor's role, so an empty list is valid and means that every frame does.
///
/// What [`store_all`](Self::store_all) means depends on the role of the
/// sensor:
///
/// | Role | `true` | `false` | Default |
/// | --- | --- | --- | --- |
/// | Integrated: makes traffic records and stores packets | Every frame of the channel is stored | A frame is stored or not according to the result of parsing it | `false` |
/// | Storage: stores packets only | Every frame of the channel is stored | Nothing of the channel is stored | `true` |
/// | Collector: makes traffic records only | No effect | No effect | None |
///
/// On a port where the sensor does not read channel tags, a rule without
/// `channel_vlan` matches every frame. On a port where it does, such a rule
/// matches only untagged frames. A rule with `channel_vlan` matches the frames
/// whose outermost VLAN is that one, and matches nothing on a port where the
/// sensor does not read channel tags.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PacketStorageRule {
    /// The channel the rule is for.
    pub channel: PacketChannel,
    /// Whether every frame of the channel is stored. What `false` means
    /// depends on the role of the sensor; see the type's documentation.
    pub store_all: bool,
}

/// A time range whose stored packets the sensor must not delete.
///
/// # Ordinary and unlisted holds
///
/// The manager sends the complete list of holds, which replaces the sensor's
/// whole list, and the manager's list is authoritative. Still, a hold that the
/// sensor has and a new list lacks is not released at once, because the
/// manager may have lost it, as after a restored backup. It becomes an
/// **unlisted hold**: it goes on protecting its range for 24 hours, counted
/// only while the sensor is connected to the manager and ready, and is then
/// released. If a later list has its ID again, it is an ordinary hold and the
/// count is forgotten. 24 hours is a starting value that the sensor may
/// change.
///
/// Releasing a hold by its ID releases it at once, an unlisted one too. The
/// manager does that whenever a hold ends on purpose, and does not rely on the
/// list for it.
///
/// # Bytes held and their limit
///
/// These mean the same in every message:
///
/// - The **bytes held** are the summed sizes of the stored files that overlap
///   a hold, unlisted holds included. A file that is still being written
///   counts as the largest size a packet file may reach.
/// - The **limit** is 50% of the total size of the file system that holds the
///   packets.
/// - The **unlisted bytes** are how many of the bytes held now would not be
///   held without the unlisted holds.
///
/// This crate does not enforce the limit.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PacketHold {
    /// The ID of the hold, chosen by the manager's side.
    pub id: Uuid,
    /// The time range whose stored packets are not deleted.
    pub range: PacketTimeRange,
}

/// The answer to a request for one [`PacketHold`].
///
/// The sensor checks its limit, protects the range at once and answers.
/// Repeating a hold with the same ID does not add a second one.
/// [`PacketHold`] says how the bytes held, the limit and the unlisted bytes
/// are counted.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum PacketHoldAnswer {
    /// The range is protected.
    Accepted {
        /// The bytes now held, in bytes.
        held_bytes: u64,
        /// What the sensor stored and still has within the range of the hold.
        availability: PacketAvailability,
    },
    /// The hold would add to the bytes held and exceed the limit, so it was
    /// not made.
    Refused {
        /// The bytes held now, in bytes.
        held_bytes: u64,
        /// The bytes that would be held with the hold, in bytes.
        required_bytes: u64,
        /// The limit for the bytes held, in bytes.
        limit_bytes: u64,
        /// How many of the bytes held now would not be held without the
        /// unlisted holds, in bytes.
        unlisted_bytes: u64,
    },
}

/// What a sensor stored and still has over time.
///
/// Time that no segment covers is time whose packets were deleted or never
/// stored. Neither [`PacketCoverage::Nothing`] nor
/// [`PacketSegmentState::Stopped`] counts as time whose packets are still
/// there.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct PacketAvailability {
    /// The segments, in time order and without overlap. This crate does not
    /// check the order.
    pub segments: Vec<PacketSegment>,
}

/// One time segment of a [`PacketAvailability`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PacketSegment {
    /// The time the segment covers.
    pub range: PacketTimeRange,
    /// What the sensor did in that time.
    pub state: PacketSegmentState,
}

/// What a sensor did in the time of a [`PacketSegment`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum PacketSegmentState {
    /// The sensor ran, and what it stored in the segment is still there.
    ///
    /// The segment counts as time whose packets are still there only for the
    /// channels whose coverage is not [`PacketCoverage::Nothing`].
    Stored {
        /// The coverage of every channel that is not listed in `channels`.
        other_channels: PacketCoverage,
        /// The coverage of each channel that had a storage rule.
        channels: Vec<PacketChannelCoverage>,
    },
    /// The sensor counts as not running, so nothing was stored.
    ///
    /// That is time that its loss record, written about once a minute, leaves
    /// uncovered for more than two minutes in a row. A shorter gap, such as a
    /// restart to change settings, is not reported and belongs to a stored
    /// segment. Two minutes is a starting value that the sensor may change.
    ///
    /// It does not count as time whose packets are still there.
    Stopped,
}

/// The coverage of one channel in a [`PacketSegmentState::Stored`] segment.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PacketChannelCoverage {
    /// The channel, which had a storage rule.
    pub channel: PacketChannel,
    /// Which frames of the channel were stored.
    pub coverage: PacketCoverage,
}

/// Which frames of a channel a sensor stored.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum PacketCoverage {
    /// All frames.
    AllFrames,
    /// Only the packets the sensor parsed.
    ParsedOnly,
    /// Nothing. It does not count as time whose packets are still there.
    Nothing,
}

/// The state of a sensor's packet store.
///
/// [`PacketHold`] says how the bytes held and their limit are counted.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PacketStorageStatus {
    /// What the whole store has.
    pub availability: PacketAvailability,
    /// The total size of the file system that holds the packets, in bytes.
    pub total_bytes: u64,
    /// The used size of the file system that holds the packets, in bytes.
    pub used_bytes: u64,
    /// The bytes held, in bytes.
    pub held_bytes: u64,
    /// The limit for the bytes held, in bytes.
    pub held_limit_bytes: u64,
    /// The unlisted holds: those the sensor still keeps although the manager's
    /// last list lacks them.
    pub unlisted_holds: Vec<UnlistedPacketHold>,
    /// The sensor jobs that are neither finished nor failed.
    pub unfinished_jobs: Vec<PacketJob>,
}

/// A hold that the manager's last list lacks and that the sensor still keeps.
///
/// [`PacketHold`] says when a hold becomes unlisted and when it is released.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct UnlistedPacketHold {
    /// The ID and the time range of the hold.
    pub hold: PacketHold,
    /// The time left until the hold is released, in whole seconds, rounded
    /// up. It runs only while the sensor is connected to the manager and
    /// ready.
    pub remaining_seconds: u64,
}

/// A sensor job and its status.
///
/// A sensor job is one sensor's share of an extraction.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PacketJob {
    /// The ID of the sensor job.
    pub id: Uuid,
    /// The status of the sensor job.
    pub status: PacketJobStatus,
}

/// A request to extract stored packets into a file on the sensor.
///
/// The answer means that the job was accepted and runs in the background.
/// Sending an ID that the sensor already has succeeds and starts nothing new.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PacketExtractionRequest {
    /// The ID of the sensor job, chosen by the manager's side.
    pub job_id: Uuid,
    /// Which packets to extract.
    pub conditions: PacketConditions,
    /// The largest size of the output file, in bytes. An extraction that
    /// reaches it stops; see [`PacketExtractionResult::truncated_at`].
    pub max_file_bytes: u64,
    /// The size of one upload part, in bytes. The last part can be shorter.
    pub part_bytes: u64,
    /// The time left until the deadline of the job when the request is sent.
    ///
    /// It is a duration and not a point in time because the clocks of the two
    /// sides can differ. A job that passes its deadline fails with
    /// [`PacketJobFailure::DeadlinePassed`].
    pub time_left: Duration,
}

/// Which packets an extraction takes.
///
/// These rules apply to both forms:
///
/// - **Channels.** A channel without `channel_vlan` matches as a storage rule
///   without it does, by whether the sensor read channel tags on that port
///   when it stored the frame: every frame of the port if it did not, only
///   untagged frames if it did. If the sensor has no record of that, its
///   present setting counts. A channel with `channel_vlan` matches the frames
///   of its `input_port` whose outermost VLAN is that one, whether or not the
///   sensor reads channel tags on that port now. Frames of other ports never
///   match. An empty list does not narrow by channel.
/// - **Margin.** Matching packets within the margin are extracted, while the
///   availability and the losses in the result cover only the range without
///   the margin.
/// - **IP fragments.** Only the first fragment of a datagram carries the
///   ports. When ports are compared and a first fragment matches, the
///   fragments with the same two addresses, protocol and identification within
///   60 seconds before or after it are extracted too, even outside the range
///   widened by the margin.
///
/// The two forms compare packets in a tunnel differently; see
/// [`PacketSession`] and [`PacketRangeConditions::match_outer`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum PacketConditions {
    /// The packets of selected sessions: 1 to 1,000 of them. A packet matches
    /// when it matches one of the sessions. This crate does not enforce the
    /// number.
    Sessions(Vec<PacketSession>),
    /// All packets of a time range that meet the conditions.
    Range(PacketRangeConditions),
}

/// One session whose packets are extracted.
///
/// The two addresses, the two ports and the protocol are the 5-tuple. Packets
/// of both directions match it.
///
/// For a packet in a tunnel, the 5-tuple matches when either the outer headers
/// or the headers inside one tunnel layer match it, whatever the sensor's
/// current tunnel settings are.
///
/// [`PacketConditions`] says how channels, the margin and IP fragments are
/// treated.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PacketSession {
    /// The address of the session's originator.
    pub orig_addr: IpAddr,
    /// The port of the session's originator. Not compared for a protocol other
    /// than TCP and UDP.
    pub orig_port: u16,
    /// The address of the session's responder.
    pub resp_addr: IpAddr,
    /// The port of the session's responder. Not compared for a protocol other
    /// than TCP and UDP.
    pub resp_port: u16,
    /// The IP protocol number.
    pub proto: u8,
    /// The start and the end of the session. The end is excluded, so the
    /// requester passes one nanosecond after the last packet.
    pub range: PacketTimeRange,
    /// How far to widen `range` on both sides, in nanoseconds.
    pub margin: u64,
    /// The channels to search. Empty when the session is not narrowed by
    /// channel.
    pub channels: Vec<PacketChannel>,
    /// The VLANs to compare, or `None` when VLANs must not be compared.
    pub vlans: Option<PacketSessionVlans>,
}

/// The VLANs of a session's record, which its packets are compared with.
///
/// A packet matches as follows:
///
/// - With [`channel_vlan`](Self::channel_vlan), its outermost VLAN is that
///   one, whatever [`vlan`](Self::vlan) is.
/// - With neither, it is untagged.
/// - With only `vlan`, it is untagged or its outermost VLAN is that one.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PacketSessionVlans {
    /// The VLAN ID the sensor read as a channel tag, as in the session's
    /// record.
    pub channel_vlan: Option<u16>,
    /// The VLAN ID of the original network, as in the session's record.
    pub vlan: Option<u16>,
}

/// The conditions for all packets of a time range.
///
/// A packet must meet every condition. An empty list sets no condition. With
/// [`hosts`](Self::hosts), [`ports`](Self::ports) and
/// [`protocols`](Self::protocols) all empty, every frame of the range and
/// channels matches, ARP included.
///
/// [`PacketConditions`] says how channels, the margin and IP fragments are
/// treated.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PacketRangeConditions {
    /// The time range to search.
    pub range: PacketTimeRange,
    /// How far to widen `range` on both sides, in nanoseconds.
    pub margin: u64,
    /// The address ranges. A packet matches when its source or destination is
    /// in one of them.
    pub hosts: Vec<PacketAddrRange>,
    /// The port ranges. A packet matches when its source or destination port
    /// is in one of them.
    pub ports: Vec<PacketPortRange>,
    /// The IP protocol numbers. A packet matches when its protocol is one of
    /// them.
    pub protocols: Vec<u8>,
    /// The channels to search.
    pub channels: Vec<PacketChannel>,
    /// How packets in a tunnel are compared. With `false`, only the innermost
    /// headers are compared. With `true`, a packet matches when either the
    /// innermost or the outer headers match.
    pub match_outer: bool,
}

/// A range of IP addresses, both ends included.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PacketAddrRange {
    /// The first address of the range.
    pub first: IpAddr,
    /// The last address of the range.
    pub last: IpAddr,
}

/// A range of ports, both ends included.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PacketPortRange {
    /// The first port of the range.
    pub first: u16,
    /// The last port of the range.
    pub last: u16,
}

/// The status of a sensor job.
///
/// An extraction that finds no packet goes to [`Finished`](Self::Finished) and
/// is not uploaded.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum PacketJobStatus {
    /// The sensor has no such job.
    Unknown,
    /// The job has not started yet, for the given reason.
    Queued(PacketQueueReason),
    /// The sensor is searching its stored packets.
    Scanning {
        /// The stored data scanned so far, in bytes.
        scanned_bytes: u64,
        /// The number of matching packets found so far.
        packets: u64,
        /// The size of the matching packets found so far, in bytes.
        packet_bytes: u64,
    },
    /// The file is complete, and the sensor waits for an upload request.
    FileReady(PacketExtractionResult),
    /// The sensor is uploading the file.
    Uploading {
        /// The result of the extraction.
        result: PacketExtractionResult,
        /// The numbers of the parts not uploaded yet. Parts are numbered from
        /// 1.
        remaining_parts: Vec<u32>,
        /// Whether the sensor needs new part URLs for the remaining parts.
        needs_urls: bool,
    },
    /// The file is uploaded, or no packet was found.
    Finished(PacketExtractionResult),
    /// The job failed for the given reason.
    Failed(PacketJobFailure),
}

/// What a queued sensor job waits for.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum PacketQueueReason {
    /// Another job.
    AnotherJob,
    /// Free disk space.
    DiskSpace,
}

/// Why a sensor job failed.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum PacketJobFailure {
    /// The deadline of the job passed.
    DeadlinePassed,
    /// The extraction failed, as the text describes.
    ExtractionFailed(String),
    /// The upload failed, as the text describes. The text must not contain a
    /// part URL, whose signature lets anyone upload.
    UploadFailed(String),
}

/// The result of an extraction.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PacketExtractionResult {
    /// The number of packets in the file.
    pub packets: u64,
    /// The time of the first packet in the file, in nanoseconds since the Unix
    /// epoch, UTC. `None` when there is no packet.
    pub first_packet_time: Option<i64>,
    /// The time of the last packet in the file, in nanoseconds since the Unix
    /// epoch, UTC. `None` when there is no packet.
    pub last_packet_time: Option<i64>,
    /// The file. `None` when there is no packet.
    pub file: Option<PacketFile>,
    /// The part of the store's availability that falls within the requested
    /// time, without the margin, and the requested channels. It is taken after
    /// the scan ended.
    pub availability: PacketAvailability,
    /// The losses within the requested time, without the margin.
    pub losses: PacketLosses,
    /// Present when the size limit stopped the extraction, in nanoseconds
    /// since the Unix epoch, UTC. The file holds every matching packet before
    /// this time and none at or after it.
    pub truncated_at: Option<i64>,
}

/// The file an extraction made.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PacketFile {
    /// The size of the file, in bytes.
    pub size: u64,
    /// The SHA-256 of the file, as raw bytes.
    pub sha256: [u8; 32],
    /// The parts of the file in order. The first one has the part number 1.
    pub parts: Vec<PacketFilePart>,
}

/// One upload part of a [`PacketFile`].
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PacketFilePart {
    /// The length of the part, in bytes.
    pub size: u64,
    /// The SHA-256 of the part, as raw bytes.
    pub sha256: [u8; 32],
}

/// The packets a sensor lost within the requested time of an extraction.
///
/// The sensor records packet losses about once a minute, so the counts can
/// include losses just outside the requested time. Time whose packets were
/// deleted later is not a loss.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct PacketLosses {
    /// The number of packets received but not stored.
    pub not_stored: u64,
    /// The number of packets not received.
    pub not_received: u64,
    /// How long the sensor was stopped, in nanoseconds.
    /// [`PacketSegmentState::Stopped`] says when a sensor counts as stopped.
    pub stopped: u64,
}

/// A request to upload the file of a sensor job to an object store.
///
/// The answer means that the upload was accepted and runs in the background.
/// The request can be sent again for the parts that remain, and its URLs then
/// replace the earlier ones.
///
/// The sensor connects to one of [`addresses`](Self::addresses), checks the
/// server certificate against the store name, and sends each part with `PUT`,
/// using its URL unchanged.
///
/// The signature of a part URL covers these headers:
///
/// - `Host`: the store name with its port, exactly as in
///   [`store`](Self::store), also when the sensor connects to an IP address.
/// - `Content-Length`: the length of the part in the result,
///   [`PacketFilePart::size`].
/// - `x-amz-checksum-sha256`: the SHA-256 of the part in the result,
///   [`PacketFilePart::sha256`], in Base64.
///
/// The `Debug` output shows no part URL; see [`PacketUploadUrl`].
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PacketUploadRequest {
    /// The ID of the sensor job.
    pub job_id: Uuid,
    /// The name of the store, as `<DNS name>:<port>`.
    pub store: String,
    /// The addresses to connect to, in order of preference, each as
    /// `<IP address or DNS name>:<port>`.
    pub addresses: Vec<String>,
    /// The parts to upload, each with its URL.
    pub parts: Vec<PacketPartUrl>,
}

/// The URL that one part of a [`PacketFile`] is uploaded to.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PacketPartUrl {
    /// The part number, counted from 1 in the order of [`PacketFile::parts`].
    pub number: u32,
    /// The URL of the part.
    pub url: PacketUploadUrl,
}

/// A signed URL that one part is uploaded to.
///
/// It carries a signature that lets anyone who has it upload, so it must not
/// be logged. [`Debug`] is hand-written and prints `<redacted>`. It is
/// serialized as a plain string.
///
/// It does not implement [`PartialEq`], and neither do the types that contain
/// it, because the derived comparison of a secret is not constant-time.
#[derive(Clone, Deserialize, Serialize)]
#[serde(transparent)]
pub struct PacketUploadUrl(String);

impl PacketUploadUrl {
    /// Creates a `PacketUploadUrl` from the text of the signed URL.
    #[must_use]
    pub fn new(url: String) -> Self {
        Self(url)
    }

    /// Returns the signed URL, which must not be logged.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for PacketUploadUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

#[cfg(all(test, any(feature = "client", feature = "server")))]
mod tests {
    #![allow(clippy::unwrap_used)] // Tests panic on failure.

    use std::fmt::Debug;

    use serde::{Serialize, de::DeserializeOwned};
    use uuid::Uuid;

    use super::{
        PacketAvailability, PacketChannel, PacketConditions, PacketCoverage,
        PacketExtractionRequest, PacketFile, PacketHold, PacketHoldAnswer, PacketJobFailure,
        PacketJobStatus, PacketPartUrl, PacketQueueReason, PacketRangeConditions, PacketSegment,
        PacketSegmentState, PacketStorageRule, PacketTimeRange, PacketUploadRequest,
        PacketUploadUrl,
    };
    use crate::test;

    fn encode(value: &impl Serialize) -> Vec<u8> {
        bincode::serde::encode_to_vec(value, bincode::config::standard()).unwrap()
    }

    /// Returns `value` after a bincode and after a JSON round trip.
    fn decoded<T: DeserializeOwned + Serialize>(value: &T) -> [T; 2] {
        let bytes = encode(value);
        let (from_bincode, used) =
            bincode::serde::decode_from_slice(&bytes, bincode::config::standard()).unwrap();
        assert_eq!(used, bytes.len());
        let json = serde_json::to_vec(value).unwrap();
        [from_bincode, serde_json::from_slice(&json).unwrap()]
    }

    /// Checks that `value` survives a bincode and a JSON round trip.
    fn round_trip<T: Debug + DeserializeOwned + PartialEq + Serialize>(value: &T) {
        for decoded in decoded(value) {
            assert_eq!(&decoded, value);
        }
    }

    #[test]
    fn packet_messages_round_trip() {
        test::packet_storage_rules().iter().for_each(round_trip);
        test::packet_holds().iter().for_each(round_trip);
        test::packet_hold_answers().iter().for_each(round_trip);
        test::packet_storage_statuses().iter().for_each(round_trip);
        test::packet_job_statuses().iter().for_each(round_trip);
        test::packet_extraction_requests()
            .iter()
            .for_each(round_trip);
        for request in test::packet_upload_requests() {
            for decoded in decoded(&request) {
                assert_eq!(
                    test::packet_upload_fields(&decoded),
                    test::packet_upload_fields(&request)
                );
            }
        }
        // The one list that no fixture leaves empty.
        round_trip(&PacketFile {
            size: 0,
            sha256: [0; 32],
            parts: Vec::new(),
        });
    }

    /// The fixtures hold what the round trips are meant to cover.
    #[test]
    fn packet_fixtures_reach_the_documented_sizes() {
        assert!(test::packet_extraction_requests().iter().any(|request| {
            matches!(&request.conditions, PacketConditions::Sessions(sessions)
                if sessions.len() == 1_000)
        }));
        assert!(
            test::packet_upload_requests()
                .iter()
                .any(|request| request.parts.len() == 200)
        );
    }

    /// Pins the variant numbers and the field order on the wire.
    #[test]
    fn packet_wire_layout() {
        // -1 and 1 are the zigzag varints 1 and 2.
        let range = PacketTimeRange { start: -1, end: 1 };
        let channel = PacketChannel {
            input_port: "p".to_string(),
            channel_vlan: Some(7),
        };
        assert_eq!(
            encode(&PacketStorageRule {
                channel: channel.clone(),
                store_all: true,
            }),
            [1, b'p', 1, 7, 1]
        );
        let mut hold = vec![16];
        hold.extend([0; 16]);
        hold.extend([1, 2]);
        assert_eq!(
            encode(&PacketHold {
                id: Uuid::nil(),
                range,
            }),
            hold
        );
        assert_eq!(
            encode(&PacketHoldAnswer::Accepted {
                held_bytes: 9,
                availability: PacketAvailability {
                    segments: vec![
                        PacketSegment {
                            range,
                            state: PacketSegmentState::Stored {
                                other_channels: PacketCoverage::Nothing,
                                channels: Vec::new(),
                            },
                        },
                        PacketSegment {
                            range,
                            state: PacketSegmentState::Stopped,
                        },
                    ],
                },
            }),
            [0, 9, 2, 1, 2, 0, 2, 0, 1, 2, 1]
        );
        assert_eq!(
            encode(&PacketHoldAnswer::Refused {
                held_bytes: 1,
                required_bytes: 2,
                limit_bytes: 3,
                unlisted_bytes: 4,
            }),
            [1, 1, 2, 3, 4]
        );
        assert_eq!(
            encode(&PacketConditions::Range(PacketRangeConditions {
                range,
                margin: 3,
                hosts: Vec::new(),
                ports: Vec::new(),
                protocols: vec![6],
                channels: vec![channel],
                match_outer: true,
            })),
            [1, 1, 2, 3, 0, 0, 1, 6, 1, 1, b'p', 1, 7, 1]
        );
    }

    /// Pins the variant numbers of the status and the field order of the
    /// extraction request on the wire.
    #[test]
    fn packet_job_wire_layout() {
        for (status, bytes) in [
            (PacketJobStatus::Unknown, vec![0]),
            (
                PacketJobStatus::Queued(PacketQueueReason::AnotherJob),
                vec![1, 0],
            ),
            (
                PacketJobStatus::Queued(PacketQueueReason::DiskSpace),
                vec![1, 1],
            ),
            (
                PacketJobStatus::Scanning {
                    scanned_bytes: 4,
                    packets: 5,
                    packet_bytes: 6,
                },
                vec![2, 4, 5, 6],
            ),
            (
                PacketJobStatus::Failed(PacketJobFailure::DeadlinePassed),
                vec![6, 0],
            ),
            (
                PacketJobStatus::Failed(PacketJobFailure::ExtractionFailed("e".to_string())),
                vec![6, 1, 1, b'e'],
            ),
            (
                PacketJobStatus::Failed(PacketJobFailure::UploadFailed("u".to_string())),
                vec![6, 2, 1, b'u'],
            ),
        ] {
            assert_eq!(encode(&status), bytes, "{status:?}");
        }
        for status in test::packet_job_statuses() {
            let number = match &status {
                PacketJobStatus::Unknown => 0,
                PacketJobStatus::Queued(_) => 1,
                PacketJobStatus::Scanning { .. } => 2,
                PacketJobStatus::FileReady(_) => 3,
                PacketJobStatus::Uploading { .. } => 4,
                PacketJobStatus::Finished(_) => 5,
                PacketJobStatus::Failed(_) => 6,
            };
            assert_eq!(encode(&status).first(), Some(&number));
        }
        for request in test::packet_extraction_requests() {
            let PacketExtractionRequest {
                job_id,
                conditions,
                max_file_bytes,
                part_bytes,
                time_left,
            } = &request;
            assert_eq!(
                encode(&request),
                encode(&(job_id, conditions, max_file_bytes, part_bytes, time_left))
            );
        }
    }

    /// A signed URL is a plain string in both encodings.
    #[test]
    fn upload_url_is_encoded_as_a_string() {
        let part = PacketPartUrl {
            number: 1,
            url: PacketUploadUrl::new("u".to_string()),
        };
        assert_eq!(part.url.expose(), "u");
        assert_eq!(encode(&part), [1, 1, b'u']);
        assert_eq!(
            serde_json::to_string(&part).unwrap(),
            r#"{"number":1,"url":"u"}"#
        );
    }

    #[test]
    fn debug_shows_no_part_url() {
        for request in test::packet_upload_requests() {
            for text in [
                format!("{request:?}"),
                format!("{request:#?}"),
                format!("{:?}", request.parts),
                format!("{:?}", request.parts.first().map(|part| &part.url)),
            ] {
                assert!(!text.contains(test::PACKET_URL_SIGNATURE), "{text}");
                assert!(!text.contains("https://"), "{text}");
            }
        }
        assert_eq!(
            format!(
                "{:?}",
                PacketUploadRequest {
                    job_id: Uuid::nil(),
                    store: "s:1".to_string(),
                    addresses: vec!["a:1".to_string()],
                    parts: vec![PacketPartUrl {
                        number: 1,
                        url: PacketUploadUrl::new("https://s:1/x".to_string()),
                    }],
                }
            ),
            "PacketUploadRequest { job_id: 00000000-0000-0000-0000-000000000000, store: \"s:1\", \
             addresses: [\"a:1\"], parts: [PacketPartUrl { number: 1, url: <redacted> }] }"
        );
    }
}
