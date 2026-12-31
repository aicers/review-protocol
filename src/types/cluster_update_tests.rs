//! Independent bincode-standard wire vectors for protocol 0.90.0.

// Wire assertions deliberately panic if encoding or decoding fails.
#![allow(clippy::unwrap_used)]

use super::{
    ClusterColumnValue, ClusterFirstSeen, ClusterValue, OutlierInfo, UpdateClusterRequest,
};

// Protocol 0.89.0 fields: id 7, detector -2, signature "s", score 0.5,
// size 3, one event (-4, "e"), status 5, one label "l", no likeness.
const CLUSTER_PREFIX: &[u8] = &[
    7, 3, 1, b's', 1, 0, 0, 0, 0, 0, 0, 224, 63, 6, 1, 7, 1, b'e', 10, 1, 1, 1, b'l', 0,
];
// Protocol 0.89.0 fields: id -1, rank 2, distance 0.5, sensor "s".
const OUTLIER_PREFIX: &[u8] = &[1, 4, 0, 0, 0, 0, 0, 0, 224, 63, 1, b's'];

fn check<T>(value: &T, expected: &[u8])
where
    T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
{
    assert_eq!(
        bincode::serde::encode_to_vec(value, bincode::config::standard()).unwrap(),
        expected
    );
    let (decoded, consumed): (T, usize) =
        bincode::serde::decode_from_slice(expected, bincode::config::standard()).unwrap();
    assert_eq!(consumed, expected.len());
    assert_eq!(&decoded, value);
}

#[test]
fn cluster_update_wire_vectors() {
    let columns = vec![
        ClusterColumnValue {
            column: 0,
            value: ClusterValue::Common {
                value: String::new(),
                uniform: true,
            },
        },
        ClusterColumnValue {
            column: 2,
            value: ClusterValue::Common {
                value: "tcp".into(),
                uniform: false,
            },
        },
        ClusterColumnValue {
            column: 4,
            value: ClusterValue::Median(-2.5),
        },
        ClusterColumnValue {
            column: 6,
            value: ClusterValue::Missing,
        },
    ];
    // count 4; each column, variant and payload in order. -2.5 is IEEE 754 LE.
    let column_bytes = [
        4, 0, 0, 0, 1, 2, 0, 3, b't', b'c', b'p', 0, 4, 1, 0, 0, 0, 0, 0, 0, 4, 192, 6, 2,
    ];
    for (first_seen, first_bytes) in [
        (ClusterFirstSeen::Training, vec![0]),
        (ClusterFirstSeen::At(-123), vec![1, 245]),
        (ClusterFirstSeen::Unknown, vec![2]),
    ] {
        for (column_values, tail) in [(vec![], vec![0]), (columns.clone(), column_bytes.to_vec())] {
            let request = UpdateClusterRequest {
                cluster_id: 7,
                detector_id: -2,
                signature: "s".into(),
                score: Some(0.5),
                size: 3,
                event_ids: vec![(-4, "e".into())],
                status_id: 5,
                labels: Some(vec!["l".into()]),
                rule_likeness: None,
                first_seen: first_seen.clone(),
                column_values,
            };
            let mut expected = CLUSTER_PREFIX.to_vec();
            expected.extend(&first_bytes);
            expected.extend(tail);
            check(&request, &expected);
        }
    }
    assert!(
        bincode::serde::decode_from_slice::<UpdateClusterRequest, _>(
            CLUSTER_PREFIX,
            bincode::config::standard()
        )
        .is_err()
    );
}

#[test]
fn outlier_wire_vectors() {
    let v4 = "192.0.2.1".parse().unwrap();
    let v6 = "2001:db8::2".parse().unwrap();
    // Some, IpAddr variant, then octets. None is one zero byte.
    let v4_bytes = vec![1, 0, 192, 0, 2, 1];
    let v6_bytes = vec![1, 1, 32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    for (orig_addr, resp_addr, orig_bytes, resp_bytes) in [
        (None, None, vec![0], vec![0]),
        (Some(v4), Some(v6), v4_bytes.clone(), v6_bytes.clone()),
        (Some(v6), Some(v4), v6_bytes.clone(), v4_bytes.clone()),
        (Some(v4), None, v4_bytes, vec![0]),
        (None, Some(v6), vec![0], v6_bytes),
    ] {
        let outlier = OutlierInfo {
            id: -1,
            rank: 2,
            distance: 0.5,
            sensor: "s".into(),
            orig_addr,
            resp_addr,
        };
        let mut expected = OUTLIER_PREFIX.to_vec();
        expected.extend(orig_bytes);
        expected.extend(resp_bytes);
        check(&outlier, &expected);
    }
    assert!(
        bincode::serde::decode_from_slice::<OutlierInfo, _>(
            OUTLIER_PREFIX,
            bincode::config::standard()
        )
        .is_err()
    );
}
