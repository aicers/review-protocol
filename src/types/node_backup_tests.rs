// Test assertions deliberately panic on failure.
#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;

use uuid::Uuid;

use super::node::{
    BackupAnchorState, BackupCompletion, BackupCopiedStep, BackupData, BackupFailure,
    BackupHostAssignment, BackupHostResult, BackupInvalid, BackupKind, BackupListRef,
    BackupOutcome, BackupOutcomeResult, BackupRefusal, BackupRunningStep, BackupState, BackupStep,
    BackupStepRequest, BackupStepResult, BackupStepStatus, MissingBackupData, NodeBackupRequest,
    NodeBackupResponse,
};

pub(crate) fn assignment() -> BackupHostAssignment {
    BackupHostAssignment {
        generation: "gen-1".into(),
        installation: "install-2".into(),
        directory: "/backup/dir".into(),
        storage: "disk-3".into(),
        folder: "host-4".into(),
        key_number: 1000,
        public_key: (0..1216).map(|n| u8::try_from(n % 251).unwrap()).collect(),
    }
}

fn versions() -> BTreeMap<String, String> {
    BTreeMap::from([
        ("manager".into(), "1.2".into()),
        ("release".into(), "3.4".into()),
    ])
}

fn list() -> BackupListRef {
    BackupListRef {
        generation: "gen-1".into(),
        kind: BackupKind::Set,
        number: 300,
        sha256: [0x31; 32],
    }
}

fn missing() -> Vec<MissingBackupData> {
    vec![MissingBackupData {
        host: "host.example".into(),
        data: BackupData::InvestigationAgent,
    }]
}

fn outcomes() -> Vec<BackupOutcome> {
    vec![
        BackupOutcome {
            number: 299,
            kind: BackupKind::Delta,
            result: BackupOutcomeResult::Failed,
        },
        BackupOutcome {
            number: 300,
            kind: BackupKind::Set,
            result: BackupOutcomeResult::Completed {
                list_sha256: [0x32; 32],
                completed_at: -567,
                versions: versions(),
                missing: missing(),
            },
        },
    ]
}

fn completion() -> BackupCompletion {
    BackupCompletion {
        hosts: vec![BackupHostResult {
            host: "host.example".into(),
            list_sha256: [0x33; 32],
            steps: vec![BackupCopiedStep {
                step: BackupStep::LargeData,
                started_at: -123,
                versions: versions(),
            }],
        }],
        missing: missing(),
    }
}

fn start(step: BackupStep) -> BackupStepRequest {
    BackupStepRequest {
        run: Uuid::from_bytes([0x42; 16]),
        kind: if step == BackupStep::Delta {
            BackupKind::Delta
        } else {
            BackupKind::Set
        },
        generation: "gen-1".into(),
        number: if step == BackupStep::DataBeforeAuthDb {
            None
        } else {
            Some(300)
        },
        step,
        outcomes: outcomes(),
        completion: (step == BackupStep::Complete).then(completion),
    }
}

pub(crate) fn requests() -> Vec<NodeBackupRequest> {
    vec![
        NodeBackupRequest::State,
        NodeBackupRequest::AssignHost {
            host: "host.example".into(),
        },
        NodeBackupRequest::SetHost(assignment()),
        NodeBackupRequest::Begin {
            run: Uuid::from_bytes([0x42; 16]),
            kind: BackupKind::Delta,
            generation: "gen-1".into(),
            versions: versions(),
        },
        NodeBackupRequest::Start(start(BackupStep::Complete)),
        NodeBackupRequest::StepStatus {
            run: Uuid::from_bytes([0x42; 16]),
            step: BackupStep::HostList,
        },
        NodeBackupRequest::Fail {
            run: Uuid::from_bytes([0x42; 16]),
            reason: BackupFailure::TimedOut,
        },
        NodeBackupRequest::Outcomes {
            generation: "gen-1".into(),
            numbers: vec![299, 300],
        },
        NodeBackupRequest::Record(list()),
    ]
}

pub(crate) fn responses() -> Vec<NodeBackupResponse> {
    vec![
        NodeBackupResponse::State(BackupState {
            generation: Some("gen-1".into()),
            folder: Some("host-4".into()),
            storage: Some("disk-3".into()),
            refusal: Some(BackupRefusal::Busy),
            versions: versions(),
            running: vec![BackupRunningStep {
                run: Uuid::from_bytes([0x42; 16]),
                step: BackupStep::KeyStore,
            }],
            unsettled: vec![299, 300],
            free_bytes: Some(65536),
            latest: Some(list()),
            anchor: Some(BackupAnchorState {
                installation: "install-2".into(),
                directory: "/backup/dir".into(),
                generation_started_at: -789,
                recovery_confirmed: true,
                installed_hosts: vec!["host.example".into()],
            }),
        }),
        NodeBackupResponse::Assigned(assignment()),
        NodeBackupResponse::Begun {
            number: 300,
            large_data: true,
        },
        NodeBackupResponse::Accepted,
        NodeBackupResponse::StepStatus(BackupStepStatus::Unknown),
        NodeBackupResponse::StepStatus(BackupStepStatus::Running { since: -234 }),
        NodeBackupResponse::StepStatus(BackupStepStatus::Finished(BackupStepResult::Copied {
            started_at: -345,
            versions: versions(),
            missing: vec![BackupData::Evidence, BackupData::InvestigationAgent],
        })),
        NodeBackupResponse::StepStatus(BackupStepStatus::Finished(BackupStepResult::HostList {
            sha256: Some([0x34; 32]),
        })),
        NodeBackupResponse::StepStatus(BackupStepStatus::Finished(BackupStepResult::HostList {
            sha256: None,
        })),
        NodeBackupResponse::StepStatus(BackupStepStatus::Finished(BackupStepResult::Completed {
            list: list(),
            completed_at: -456,
            large_data: false,
        })),
        NodeBackupResponse::StepStatus(BackupStepStatus::Failed {
            reason: BackupFailure::Interrupted,
            detail: "process stopped".into(),
        }),
        NodeBackupResponse::Outcomes(outcomes()),
        NodeBackupResponse::Outcomes(vec![]),
        NodeBackupResponse::Done,
        NodeBackupResponse::Refused(BackupRefusal::NotSetUp),
    ]
}

/// Each successful response allowed for each request, then a refusal of each request.
pub(crate) fn exchanges() -> Vec<(NodeBackupRequest, NodeBackupResponse)> {
    let req = requests();
    let resp = responses();
    let mut pairs = vec![
        (req.first().unwrap().clone(), resp.first().unwrap().clone()),
        (req.get(1).unwrap().clone(), resp.get(1).unwrap().clone()),
        (req.get(2).unwrap().clone(), NodeBackupResponse::Done),
        (req.get(3).unwrap().clone(), resp.get(2).unwrap().clone()),
        (req.get(4).unwrap().clone(), NodeBackupResponse::Accepted),
        (req.get(8).unwrap().clone(), NodeBackupResponse::Done),
    ];
    for response in resp.get(4..11).unwrap() {
        pairs.push((req.get(5).unwrap().clone(), response.clone()));
    }
    for outcome in outcomes() {
        pairs.push((
            req.get(6).unwrap().clone(),
            NodeBackupResponse::Outcomes(vec![outcome]),
        ));
    }
    pairs.push((req.get(7).unwrap().clone(), resp.get(11).unwrap().clone()));
    pairs.push((req.get(7).unwrap().clone(), resp.get(12).unwrap().clone()));
    for request in req {
        pairs.push((request, NodeBackupResponse::Refused(BackupRefusal::Busy)));
    }
    pairs
}

fn invalid(request: &NodeBackupRequest, field: &str) {
    let error = request.validate().unwrap_err();
    assert!(
        error.to_string().contains(field),
        "{error} does not name {field}"
    );
}

#[test]
fn identifiers_and_assignment_boundaries() {
    for field in ["generation", "installation", "storage", "folder"] {
        for value in ["a".into(), "A0-".repeat(21) + "z"] {
            let mut a = assignment();
            match field {
                "generation" => a.generation = value,
                "installation" => a.installation = value,
                "storage" => a.storage = value,
                _ => a.folder = value,
            }
            a.validate().unwrap();
            NodeBackupRequest::SetHost(a).validate().unwrap();
        }
        for value in [
            String::new(),
            "a".repeat(65),
            "-a".into(),
            "a/b".into(),
            "a_".into(),
            "é".into(),
            "a\n".into(),
        ] {
            let mut a = assignment();
            match field {
                "generation" => a.generation = value,
                "installation" => a.installation = value,
                "storage" => a.storage = value,
                _ => a.folder = value,
            }
            assert_eq!(a.validate(), Err(BackupInvalid::Identifier { field }));
            invalid(&NodeBackupRequest::SetHost(a), field);
        }
    }
    let mut a = assignment();
    for directory in [
        "/".into(),
        "/".to_owned() + &"x".repeat(4095),
        "/backup//dir/".into(),
    ] {
        a.directory = directory;
        a.validate().unwrap();
    }
    for directory in [
        String::new(),
        "relative/path".into(),
        "/".to_owned() + &"x".repeat(4096),
        "/a/../b".into(),
        "/a/./b".into(),
        "/..".into(),
        "/.".into(),
        "/a\0b".into(),
        "/a\nb".into(),
        "/a\u{85}b".into(),
    ] {
        a.directory = directory;
        assert_eq!(a.validate(), Err(BackupInvalid::Directory));
    }
    a = assignment();
    for n in [1, 1000] {
        a.key_number = n;
        a.validate().unwrap();
    }
    for n in [0, 1001] {
        a.key_number = n;
        assert_eq!(a.validate(), Err(BackupInvalid::KeyNumber));
    }
    a = assignment();
    for n in [1215, 1216, 1217] {
        a.public_key = vec![0; n];
        if n == 1216 {
            a.validate().unwrap();
        } else {
            assert_eq!(a.validate(), Err(BackupInvalid::PublicKey));
        }
    }
}

#[test]
fn request_hosts_and_generation_are_validated_everywhere() {
    for name in [
        "a".into(),
        "a".repeat(63) + "." + &"b".repeat(63) + "." + &"c".repeat(63) + "." + &"d".repeat(61),
    ] {
        NodeBackupRequest::AssignHost { host: name }
            .validate()
            .unwrap();
    }
    for name in [
        String::new(),
        "a".repeat(64),
        "a".repeat(63) + "." + &"b".repeat(63) + "." + &"c".repeat(63) + "." + &"d".repeat(62),
        "-host".into(),
        "host/dir".into(),
        "host.".into(),
    ] {
        invalid(&NodeBackupRequest::AssignHost { host: name }, "host");
    }
    for request in requests() {
        request.validate().unwrap();
    }
    for generation in [String::new(), "x".repeat(65), "../x".into()] {
        let mut step = start(BackupStep::Data);
        step.generation = generation.clone();
        let mut reference = list();
        reference.generation = generation.clone();
        for request in [
            NodeBackupRequest::Start(step),
            NodeBackupRequest::Record(reference),
            NodeBackupRequest::Begin {
                run: Uuid::nil(),
                kind: BackupKind::Set,
                generation: generation.clone(),
                versions: BTreeMap::new(),
            },
            NodeBackupRequest::Outcomes {
                generation: generation.clone(),
                numbers: vec![],
            },
        ] {
            invalid(&request, "generation");
        }
    }
}

#[test]
fn steps_numbers_and_completion_match() {
    for step in [
        BackupStep::Data,
        BackupStep::DataBeforeAuthDb,
        BackupStep::DataFromAuthDb,
        BackupStep::KeyStore,
        BackupStep::ManagerData,
        BackupStep::LargeData,
        BackupStep::Delta,
        BackupStep::HostList,
        BackupStep::Complete,
    ] {
        for kind in [BackupKind::Set, BackupKind::Delta] {
            let mut request = start(step);
            request.kind = kind;
            let fits = match step {
                BackupStep::Delta => kind == BackupKind::Delta,
                BackupStep::HostList | BackupStep::Complete => true,
                _ => kind == BackupKind::Set,
            };
            if fits {
                NodeBackupRequest::Start(request.clone())
                    .validate()
                    .unwrap();
            } else {
                invalid(&NodeBackupRequest::Start(request.clone()), "step");
            }
            request.kind = if step == BackupStep::Delta {
                BackupKind::Delta
            } else {
                BackupKind::Set
            };
            request.number = None;
            if step == BackupStep::DataBeforeAuthDb {
                NodeBackupRequest::Start(request.clone())
                    .validate()
                    .unwrap();
            } else {
                invalid(&NodeBackupRequest::Start(request.clone()), "number");
            }
            request.number = Some(0);
            NodeBackupRequest::Start(request.clone())
                .validate()
                .unwrap();
            request.number = Some(u64::MAX);
            NodeBackupRequest::Start(request.clone())
                .validate()
                .unwrap();
            request.completion = if step == BackupStep::Complete {
                None
            } else {
                Some(completion())
            };
            invalid(&NodeBackupRequest::Start(request), "completion");
        }
    }
}

#[test]
fn nested_collection_boundaries() {
    for size in [1000, 1001] {
        let mut requests = vec![NodeBackupRequest::Outcomes {
            generation: "g".into(),
            numbers: vec![1; size],
        }];
        let mut step = start(BackupStep::Complete);
        step.outcomes = vec![outcomes().remove(0); size];
        requests.push(NodeBackupRequest::Start(step));
        let mut step = start(BackupStep::Complete);
        step.completion.as_mut().unwrap().hosts = vec![completion().hosts.remove(0); size];
        requests.push(NodeBackupRequest::Start(step));
        let mut step = start(BackupStep::Complete);
        step.completion.as_mut().unwrap().missing = vec![missing().remove(0); size];
        requests.push(NodeBackupRequest::Start(step));
        let mut step = start(BackupStep::Data);
        let BackupOutcomeResult::Completed {
            missing: values, ..
        } = &mut step.outcomes.get_mut(1).unwrap().result
        else {
            panic!()
        };
        *values = vec![missing().remove(0); size];
        requests.push(NodeBackupRequest::Start(step));
        for (request, field) in requests
            .iter()
            .zip(["numbers", "outcomes", "hosts", "missing", "missing"])
        {
            if size == 1000 {
                request.validate().unwrap();
            } else {
                invalid(request, field);
            }
        }
    }
    for size in [16, 17] {
        let mut step = start(BackupStep::Complete);
        let result = step.completion.as_mut().unwrap().hosts.first_mut().unwrap();
        result.steps = vec![completion().hosts.remove(0).steps.remove(0); size];
        if size == 16 {
            NodeBackupRequest::Start(step).validate().unwrap();
        } else {
            invalid(&NodeBackupRequest::Start(step), "steps");
        }
    }
    for field in ["hosts.host", "missing.host"] {
        let mut step = start(BackupStep::Complete);
        let complete = step.completion.as_mut().unwrap();
        if field == "hosts.host" {
            complete.hosts.first_mut().unwrap().host = "../host".into();
        } else {
            complete.missing.first_mut().unwrap().host = "../host".into();
        }
        invalid(&NodeBackupRequest::Start(step), field);
    }
    let mut step = start(BackupStep::Data);
    let BackupOutcomeResult::Completed {
        missing: values, ..
    } = &mut step.outcomes.get_mut(1).unwrap().result
    else {
        panic!()
    };
    values.first_mut().unwrap().host = "../host".into();
    invalid(&NodeBackupRequest::Start(step), "missing.host");
}

fn version_requests(values: BTreeMap<String, String>) -> Vec<NodeBackupRequest> {
    let mut nested = start(BackupStep::Data);
    let BackupOutcomeResult::Completed { versions, .. } =
        &mut nested.outcomes.get_mut(1).unwrap().result
    else {
        panic!()
    };
    *versions = values.clone();
    let mut copied = start(BackupStep::Complete);
    copied
        .completion
        .as_mut()
        .unwrap()
        .hosts
        .first_mut()
        .unwrap()
        .steps
        .first_mut()
        .unwrap()
        .versions = values.clone();
    vec![
        NodeBackupRequest::Begin {
            run: Uuid::nil(),
            kind: BackupKind::Set,
            generation: "g".into(),
            versions: values,
        },
        NodeBackupRequest::Start(nested),
        NodeBackupRequest::Start(copied),
    ]
}

#[test]
fn every_versions_map_checks_entries_and_byte_lengths() {
    for size in [0, 16, 17] {
        let values = (0..size)
            .map(|n| (format!("key-{n}"), String::new()))
            .collect();
        for request in version_requests(values) {
            if size <= 16 {
                request.validate().unwrap();
            } else {
                invalid(&request, "versions");
            }
        }
    }
    for size in [128, 129] {
        for key in [false, true] {
            let long = "é".repeat(size / 2) + if size % 2 == 0 { "" } else { "x" };
            let values = if key {
                BTreeMap::from([(long, "v".into())])
            } else {
                BTreeMap::from([("k".into(), long)])
            };
            for request in version_requests(values) {
                if size == 128 {
                    request.validate().unwrap();
                } else {
                    invalid(
                        &request,
                        if key {
                            "versions.key"
                        } else {
                            "versions.value"
                        },
                    );
                }
            }
        }
    }
}

#[cfg(any(feature = "client", feature = "server"))]
#[test]
fn service_ids_and_capability_are_pinned() {
    use crate::service_id::{self, ServiceId};
    assert_eq!(super::capability::NODE_BACKUP, "node.backup");
    assert_eq!(service_id::NODE_BACKUP, ServiceId::new("node.backup", ""));
    assert!(service_id::all().contains(&service_id::NODE_BACKUP));
    for (request, method) in requests().iter().zip([
        "state",
        "assign_host",
        "set_host",
        "begin",
        "start",
        "step_status",
        "fail",
        "outcomes",
        "record",
    ]) {
        assert_eq!(request.service_id(), ServiceId::new("node.backup", method));
        assert!(service_id::all().contains(&request.service_id()));
    }
}

#[cfg(any(feature = "client", feature = "server"))]
#[test]
fn pinned_wire_bytes() {
    use serde::{Serialize, de::DeserializeOwned};
    fn pin<T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug>(
        value: &T,
        expected: &str,
    ) {
        use std::fmt::Write;

        let bytes = bincode::serde::encode_to_vec(value, bincode::config::standard()).unwrap();
        let actual = bytes.iter().fold(String::new(), |mut output, byte| {
            write!(output, "{byte:02x}").unwrap();
            output
        });
        assert_eq!(actual, expected);
        let (decoded, used): (T, usize) =
            bincode::serde::decode_from_slice(&bytes, bincode::config::standard()).unwrap();
        assert_eq!(&decoded, value);
        assert_eq!(used, bytes.len());
    }
    let mut fixtures = include_str!("../../tests/fixtures/node-backup.hex").lines();
    for value in requests() {
        pin(&value, fixtures.next().unwrap());
    }
    for value in responses() {
        pin(&value, fixtures.next().unwrap());
    }
    for step in [
        BackupStep::Data,
        BackupStep::DataBeforeAuthDb,
        BackupStep::DataFromAuthDb,
        BackupStep::KeyStore,
        BackupStep::ManagerData,
        BackupStep::LargeData,
        BackupStep::Delta,
        BackupStep::HostList,
        BackupStep::Complete,
    ] {
        pin(
            &NodeBackupRequest::Start(start(step)),
            fixtures.next().unwrap(),
        );
    }
    for reason in [
        BackupFailure::StorageNotPrepared,
        BackupFailure::StorageUnavailable,
        BackupFailure::StorageFull,
        BackupFailure::TimedOut,
        BackupFailure::InstallationStarted,
        BackupFailure::Interrupted,
        BackupFailure::VersionChanged,
        BackupFailure::HostUnavailable,
        BackupFailure::Other,
    ] {
        pin(
            &NodeBackupRequest::Fail {
                run: Uuid::from_bytes([0x42; 16]),
                reason,
            },
            fixtures.next().unwrap(),
        );
    }
    for reason in [
        BackupRefusal::NotSetUp,
        BackupRefusal::OtherGeneration,
        BackupRefusal::ConfirmationMode,
        BackupRefusal::RestoreStateUnreadable,
        BackupRefusal::InstallationRunning,
        BackupRefusal::Busy,
        BackupRefusal::NotAnchor,
        BackupRefusal::UnknownRun,
        BackupRefusal::NoKeyLeft,
    ] {
        pin(
            &NodeBackupResponse::Refused(reason),
            fixtures.next().unwrap(),
        );
    }
    pin(
        &NodeBackupResponse::State(BackupState {
            generation: None,
            folder: None,
            storage: None,
            refusal: None,
            versions: BTreeMap::new(),
            running: vec![],
            unsettled: vec![],
            free_bytes: None,
            latest: None,
            anchor: None,
        }),
        fixtures.next().unwrap(),
    );
    assert!(fixtures.next().is_none());
}

#[test]
fn schema_roundtrips_without_transport_features() {
    assert_eq!(super::capability::NODE_BACKUP, "node.backup");
    for (request, response) in exchanges() {
        request.validate().unwrap();
        let decoded: NodeBackupRequest =
            serde_json::from_str(&serde_json::to_string(&request).unwrap()).unwrap();
        assert_eq!(request, decoded);
        let decoded: NodeBackupResponse =
            serde_json::from_str(&serde_json::to_string(&response).unwrap()).unwrap();
        assert_eq!(response, decoded);
    }
}
