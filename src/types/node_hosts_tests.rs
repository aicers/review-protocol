//! Host-table validation is available even without transport features.

use super::node::{NodeHostsEntry, NodeHostsInvalid, NodeHostsRequest, is_host_name};

fn entry(host: &str, names: &[&str]) -> NodeHostsEntry {
    NodeHostsEntry {
        host: host.into(),
        address: None,
        names: names.iter().map(|name| (*name).into()).collect(),
    }
}

#[test]
fn host_name_limits_and_syntax() {
    let longest = [
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61),
    ]
    .join(".");
    assert_eq!(longest.len(), 253);
    for name in ["a", "1", "NODE-01.Example.COM", &"a".repeat(63), &longest] {
        assert!(is_host_name(name), "{name:?}");
    }
    for name in [
        "",
        &format!("{longest}a"),
        &"a".repeat(64),
        ".a",
        "a..b",
        "a.-b",
        "a.b-",
        "a.",
        "a b",
        "a\tb",
        "a\nb",
        "a\rb",
        "a#b",
        "a_b",
        "노드",
        "a.é",
    ] {
        assert!(!is_host_name(name), "{name:?}");
        for invalid in [entry(name, &[]), entry("valid", &[name])] {
            let error = NodeHostsRequest::Replace {
                entries: vec![invalid],
            }
            .validate()
            .unwrap_err();
            assert_eq!(
                error,
                NodeHostsInvalid::InvalidName {
                    entry: 0,
                    name: name.into()
                }
            );
            assert!(error.to_string().contains("entry 0"));
            assert!(error.to_string().contains(&format!("{name:?}")));
        }
    }
}

#[test]
fn table_size_limits() {
    assert_eq!(
        NodeHostsRequest::Replace { entries: vec![] }.validate(),
        Ok(())
    );
    let entries = (0..1024)
        .map(|i| NodeHostsEntry {
            host: format!("host-{i}"),
            address: None,
            names: (0..64).map(|j| format!("alias-{i}-{j}")).collect(),
        })
        .collect();
    let mut request = NodeHostsRequest::Replace { entries };
    assert_eq!(request.validate(), Ok(()));
    let NodeHostsRequest::Replace { entries } = &mut request;
    entries.push(entry("extra", &[]));
    let error = request.validate().unwrap_err();
    assert_eq!(error, NodeHostsInvalid::TooManyEntries { count: 1025 });
    assert!(error.to_string().contains("entry 1024"));
    let NodeHostsRequest::Replace { entries } = &mut request;
    entries.pop();
    entries.first_mut().unwrap().names.push("extra".into());
    let error = request.validate().unwrap_err();
    assert_eq!(
        error,
        NodeHostsInvalid::TooManyNames {
            entry: 0,
            count: 65
        }
    );
    assert!(error.to_string().contains("entry 0"));
    assert!(error.to_string().contains("64"));
}

#[test]
fn duplicate_names_ignore_ascii_case() {
    for (entries, index, name) in [
        (vec![entry("Host", &["host"])], 0, "host"),
        (vec![entry("host", &["Alias", "ALIAS"])], 0, "ALIAS"),
        (vec![entry("Host", &[]), entry("host", &[])], 1, "host"),
        (
            vec![entry("Host", &[]), entry("other", &["HOST"])],
            1,
            "HOST",
        ),
        (
            vec![entry("first", &["Alias"]), entry("ALIAS", &[])],
            1,
            "ALIAS",
        ),
        (
            vec![entry("first", &["Alias"]), entry("second", &["alias"])],
            1,
            "alias",
        ),
    ] {
        let error = NodeHostsRequest::Replace { entries }
            .validate()
            .unwrap_err();
        assert_eq!(
            error,
            NodeHostsInvalid::DuplicateName {
                entry: index,
                name: name.into()
            }
        );
        let message = error.to_string();
        assert!(message.contains(&format!("entry {index}")));
        assert!(message.contains(name));
        assert!(message.contains("duplicates"));
    }
}

#[test]
fn address_classes() {
    for address in [
        "0.0.0.0",
        "::",
        "127.0.0.1",
        "127.123.4.5",
        "::1",
        "224.0.0.1",
        "ff02::1",
        "::ffff:192.0.2.1",
    ] {
        let address = address.parse().unwrap();
        let mut invalid = entry("host", &[]);
        invalid.address = Some(address);
        let error = NodeHostsRequest::Replace {
            entries: vec![invalid],
        }
        .validate()
        .unwrap_err();
        assert_eq!(
            error,
            NodeHostsInvalid::InvalidAddress { entry: 0, address }
        );
        assert!(error.to_string().contains("entry 0"));
        assert!(error.to_string().contains(&address.to_string()));
    }
    for address in [None, Some("192.0.2.1"), Some("2001:db8::1")] {
        let mut valid = entry("host", &[]);
        valid.address = address.map(|address| address.parse().unwrap());
        assert_eq!(
            NodeHostsRequest::Replace {
                entries: vec![valid]
            }
            .validate(),
            Ok(())
        );
    }
}

#[test]
fn invalid_is_standard_error() {
    let error: &dyn std::error::Error = &NodeHostsInvalid::InvalidName {
        entry: 2,
        name: "#".into(),
    };
    assert!(error.source().is_none());
    assert!(error.to_string().contains("entry 2"));
}

#[cfg(any(feature = "client", feature = "server"))]
#[test]
fn serialization_roundtrips() {
    use super::node::{NodeHostsConflict, NodeHostsResponse};

    fn roundtrip<
        T: serde::Serialize + serde::de::DeserializeOwned + std::fmt::Debug + PartialEq,
    >(
        value: &T,
    ) {
        let bytes = bincode::serde::encode_to_vec(value, bincode::config::standard()).unwrap();
        let (decoded, consumed): (T, usize) =
            bincode::serde::decode_from_slice(&bytes, bincode::config::standard()).unwrap();
        assert_eq!(&decoded, value);
        assert_eq!(consumed, bytes.len());
    }
    let entries = [Some("192.0.2.1"), Some("2001:db8::1"), None]
        .into_iter()
        .enumerate()
        .map(|(index, address)| NodeHostsEntry {
            host: format!("host-{index}"),
            address: address.map(|address| address.parse().unwrap()),
            names: vec![
                format!("host-{index}.example.com"),
                format!("alias-{index}"),
            ],
        })
        .collect();
    roundtrip(&NodeHostsRequest::Replace { entries });
    roundtrip(&NodeHostsRequest::Replace { entries: vec![] });
    roundtrip(&NodeHostsResponse::Done {
        conflicts: vec![
            NodeHostsConflict {
                name: "host-0".into(),
                existing: "192.0.2.2".parse().unwrap(),
                requested: "192.0.2.1".parse().unwrap(),
            },
            NodeHostsConflict {
                name: "host-1".into(),
                existing: "2001:db8::2".parse().unwrap(),
                requested: "2001:db8::1".parse().unwrap(),
            },
        ],
    });
    roundtrip(&NodeHostsResponse::Done { conflicts: vec![] });
}
