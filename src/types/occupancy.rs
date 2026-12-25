//! The device occupancy request: which device used which IP when, as an engine
//! that judges time series by device asks the manager.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// The maximum number of IPs a [`DeviceOccupancyRequest`] asks for.
///
/// This crate does not enforce it; the manager refuses a request that exceeds
/// it.
pub const MAX_OCCUPANCY_IPS: usize = 1_000;

/// The longest history a [`DeviceOccupancyRequest`] asks for before the start
/// of its window, in nanoseconds: 70 days.
///
/// This crate does not enforce it; the manager refuses a request that exceeds
/// it.
pub const MAX_OCCUPANCY_HISTORY_NANOS: i64 = 70 * 86_400 * 1_000_000_000;

/// The maximum number of occupancies the entry of one device carries in
/// [`DeviceOccupancies::occupancies`].
///
/// This crate does not enforce it; the manager cuts the list to it and marks
/// the entry [`truncated`](DeviceOccupancies::truncated).
pub const MAX_DEVICE_OCCUPANCIES: usize = 1_000;

/// A request for the devices that used some IPs in a window, and for what else
/// these devices used.
///
/// An engine keeps the history of a policy that splits its series by IP
/// ([`GroupByUnit::Ip`](super::GroupByUnit::Ip)) by IP. For a customer with DAI
/// (device and account identification) on, it judges source-side series of such
/// a policy by device, and asks with this request which device used which IP
/// when. The series of customer networks are never judged by device. An
/// **occupancy** is a time range in which one device used one IP, as the
/// manager derives it. A **window** and a **slot** are those of the time
/// series policy, as for
/// [`WindowOutlier`](super::DetectionModel::WindowOutlier): one day and 5
/// minutes. A **day** is 24 hours, cut at the window boundaries of the policy.
///
/// Every time in the request and its [`DeviceOccupancyAnswer`] is an `i64`
/// count of nanoseconds since the UNIX epoch, and every range excludes its
/// end.
///
/// # Caller contract
///
/// - Only the Semi-supervised Engine and the Unsupervised Engine may call it.
/// - A caller with more than [`MAX_OCCUPANCY_IPS`] IPs splits them over
///   several requests. If one of these gets no answer, the whole window counts
///   as unanswered.
/// - When a device appears in two answers to a split request, the occupancies
///   of the later answer count, plus those of IPs that only the earlier answer
///   has. [`DeviceOccupancies::device`] tells that it is the same device.
///
/// # Refusal
///
/// The manager takes the customer from the calling agent's node. It refuses
/// the request with an error if
///
/// - the policy belongs to another customer,
/// - the customer's data is being deleted, or
/// - the limit on [`ips`](Self::ips) or on
///   [`history_from`](Self::history_from) is exceeded.
///
/// This crate documents the limits and does not enforce them.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DeviceOccupancyRequest {
    /// The id of the time series policy.
    pub policy: u32,
    /// IPs with a row in the window, at most [`MAX_OCCUPANCY_IPS`].
    pub ips: Vec<IpAddr>,
    /// The window to judge.
    pub window: OccupancyWindow,
    /// The earliest time of the history, at most
    /// [`MAX_OCCUPANCY_HISTORY_NANOS`] before the window's start.
    pub history_from: i64,
}

/// The window to judge of a [`DeviceOccupancyRequest`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OccupancyWindow {
    /// The start of the window, in nanoseconds since the UNIX epoch.
    pub start: i64,
    /// The first time after the window, in nanoseconds since the UNIX epoch.
    pub end: i64,
}

/// The manager's answer to a [`DeviceOccupancyRequest`].
///
/// Occupancies cover only the policy's site: at each time from
/// [`history_from`](DeviceOccupancyRequest::history_from) on, the site in
/// effect for the policy at that time. What a device used in another site is
/// left out, also when the policy's site changed during the history. Only
/// [`Occupancy::bound`] uses the site at the end of the window for all times.
///
/// An asked IP without an occupancy inside the window in any entry of
/// [`devices`](Self::devices) is judged by IP.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DeviceOccupancyAnswer {
    /// Whether the customer has DAI on.
    ///
    /// When it is false, [`devices`](Self::devices) is empty,
    /// [`settled`](Self::settled) has no meaning, and the caller judges by IP.
    pub enabled: bool,
    /// Whether the evidence that identifies devices has arrived up to the end
    /// of the window.
    ///
    /// Neighbor discovery and endpoint reports are not considered. Evidence
    /// skipped for good while catching up counts as arrived. If the policy's
    /// site changed within the window, it holds for both sites.
    pub settled: bool,
    /// One entry per device that used one of the asked IPs within the window.
    pub devices: Vec<DeviceOccupancies>,
}

/// One device in a [`DeviceOccupancyAnswer`], and the IPs it used.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DeviceOccupancies {
    /// The device's current ID.
    ///
    /// It only serves to combine the answers to a split request, and is
    /// neither stored nor put into a detection.
    pub device: Uuid,
    /// The start of the device's earliest IPv6 binding that the manager still
    /// has, or `None` when it has none.
    pub ipv6_since: Option<i64>,
    /// The IPv6 addresses that an operator fixed to the device, in IP order,
    /// in the policy's site in effect at the end of the window.
    ///
    /// An engine that takes [`ipv6_since`](Self::ipv6_since) as the start of a
    /// device's IPv6 history does not apply it to these.
    pub fixed_ipv6: Vec<IpAddr>,
    /// All occupancies of the device from
    /// [`history_from`](DeviceOccupancyRequest::history_from) to the end of
    /// the window, on every IP it used in the policy's site and not only on
    /// the asked ones.
    ///
    /// At most [`MAX_DEVICE_OCCUPANCIES`]; beyond that, those with the latest
    /// ends are kept.
    pub occupancies: Vec<Occupancy>,
    /// Whether [`occupancies`](Self::occupancies) were cut.
    pub truncated: bool,
}

/// A time range in which one device used one IP.
///
/// An occupancy is split where [`bound`](Self::bound) or
/// [`shared_adapter`](Self::shared_adapter) changes.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Occupancy {
    /// The IP the device used.
    pub ip: IpAddr,
    /// The start of the time range, in nanoseconds since the UNIX epoch.
    pub start: i64,
    /// The first time after the time range, in nanoseconds since the UNIX
    /// epoch.
    pub end: i64,
    /// Whether the manager's device lookup for this IP and time, made in the
    /// policy's site in effect at the end of the window, answers this device.
    ///
    /// It is determined only inside the window to judge, and is false outside
    /// it.
    pub bound: bool,
    /// The starts of the days that overlap this occupancy and in which the
    /// same IP also has an occupancy of another device.
    ///
    /// A day is 24 hours, cut at the window boundaries of the policy.
    pub mixed: Vec<i64>,
    /// Whether the occupancy comes from a network adapter that several
    /// computers take turns using, and the computer that used it was not
    /// found.
    pub shared_adapter: bool,
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    const V4: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9));
    const V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10));

    fn request() -> DeviceOccupancyRequest {
        DeviceOccupancyRequest {
            policy: 7,
            ips: vec![V4, V6],
            window: OccupancyWindow {
                start: 100,
                end: 150,
            },
            history_from: -1,
        }
    }

    /// An answer with two devices: one with every optional field present and a
    /// cut list, and one with every optional field absent.
    fn answer() -> DeviceOccupancyAnswer {
        DeviceOccupancyAnswer {
            enabled: true,
            settled: true,
            devices: vec![
                DeviceOccupancies {
                    device: Uuid::from_u128(1),
                    ipv6_since: Some(-1),
                    fixed_ipv6: vec![V6],
                    occupancies: vec![
                        Occupancy {
                            ip: V4,
                            start: 1,
                            end: 150,
                            bound: true,
                            mixed: vec![2, 3],
                            shared_adapter: false,
                        },
                        Occupancy {
                            ip: V6,
                            start: 4,
                            end: 5,
                            bound: false,
                            mixed: Vec::new(),
                            shared_adapter: true,
                        },
                    ],
                    truncated: true,
                },
                DeviceOccupancies {
                    device: Uuid::max(),
                    ipv6_since: None,
                    fixed_ipv6: Vec::new(),
                    occupancies: Vec::new(),
                    truncated: false,
                },
            ],
        }
    }

    /// The answer for a customer with DAI off.
    fn disabled() -> DeviceOccupancyAnswer {
        DeviceOccupancyAnswer {
            enabled: false,
            settled: false,
            devices: Vec::new(),
        }
    }

    #[test]
    fn limits_are_the_documented_ones() {
        assert_eq!(MAX_OCCUPANCY_IPS, 1_000);
        assert_eq!(MAX_OCCUPANCY_HISTORY_NANOS, 6_048_000_000_000_000);
        assert_eq!(MAX_DEVICE_OCCUPANCIES, 1_000);
    }

    #[test]
    fn json_field_names_and_order() {
        let json = concat!(
            r#"{"policy":7,"ips":["192.0.2.9","2001:db8::10"],"#,
            r#""window":{"start":100,"end":150},"history_from":-1}"#
        );
        assert_eq!(serde_json::to_string(&request()).unwrap(), json);
        assert_eq!(
            serde_json::from_str::<DeviceOccupancyRequest>(json).unwrap(),
            request()
        );
        let json = concat!(
            r#"{"enabled":true,"settled":true,"devices":["#,
            r#"{"device":"00000000-0000-0000-0000-000000000001","ipv6_since":-1,"#,
            r#""fixed_ipv6":["2001:db8::10"],"occupancies":["#,
            r#"{"ip":"192.0.2.9","start":1,"end":150,"bound":true,"mixed":[2,3],"#,
            r#""shared_adapter":false},"#,
            r#"{"ip":"2001:db8::10","start":4,"end":5,"bound":false,"mixed":[],"#,
            r#""shared_adapter":true}],"truncated":true},"#,
            r#"{"device":"ffffffff-ffff-ffff-ffff-ffffffffffff","ipv6_since":null,"#,
            r#""fixed_ipv6":[],"occupancies":[],"truncated":false}]}"#
        );
        assert_eq!(serde_json::to_string(&answer()).unwrap(), json);
        for answer in [answer(), disabled()] {
            let json = serde_json::to_string(&answer).unwrap();
            assert_eq!(
                serde_json::from_str::<DeviceOccupancyAnswer>(&json).unwrap(),
                answer
            );
        }
    }

    #[cfg(any(feature = "client", feature = "server"))]
    #[test]
    fn wire_bytes_are_pinned() {
        fn check<T>(value: &T, bytes: &[u8])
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

        let v4 = [0, 192, 0, 2, 9];
        let v6 = [
            1, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
        ];
        let mut expected = vec![7, 2]; // policy, two IPs
        expected.extend(v4);
        expected.extend(v6);
        expected.extend([200, 0xfb, 0x2c, 0x01, 1]); // 100, 150 and -1, zigzag
        check(&request(), &expected);

        let mut expected = vec![1, 1, 2]; // enabled, settled, two devices
        expected.extend([16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]); // device 1
        expected.extend([1, 1, 1]); // Some(-1), one fixed address
        expected.extend(v6);
        expected.push(2); // two occupancies
        expected.extend(v4);
        expected.extend([2, 0xfb, 0x2c, 0x01, 1, 2, 4, 6, 0]); // 1 to 150, bound, mixed, not shared
        expected.extend(v6);
        expected.extend([8, 10, 0, 0, 1]); // 4 to 5, not bound, not mixed, shared
        expected.push(1); // truncated
        expected.push(16);
        expected.extend([0xff; 16]); // device max
        expected.extend([0, 0, 0, 0]); // None, no fixed, no occupancies, not truncated
        check(&answer(), &expected);
        check(&disabled(), &[0, 0, 0]);
    }
}
