use super::*;

const RESULTS: [(ReverseConnectionResult, u32); 4] = [
    (ReverseConnectionResult::Unanswered, 0),
    (ReverseConnectionResult::Refused, 1),
    (ReverseConnectionResult::Connected, 2),
    (ReverseConnectionResult::DataExchanged, 3),
];

fn leg(outbound: bool, service: &str) -> ReverseConnectionLeg {
    let offset = u16::from(outbound);
    ReverseConnectionLeg {
        orig_port: 300 + offset,
        resp_port: 400 + offset,
        proto: 17,
        service: service.into(),
        start_time: -900 + i64::from(offset),
        end_time: 1000 + i64::from(offset),
        orig_bytes: 70_000 + u64::from(offset),
        resp_bytes: u64::MAX - u64::from(offset),
        sensor: format!("sensor-{offset}"),
        origin: CaptureOrigin {
            input_port: format!("input-{offset}"),
            channel_vlan: Some(500 + offset),
            vlan: Some(600 + offset),
        },
    }
}

fn forms() -> Vec<ReverseConnectionDetail> {
    let mut forms = Vec::new();
    for (peer, inbound_peer) in [
        ("198.51.100.2", None),
        ("2001:db8::2", None),
        ("2001:db8::2", Some("2001:db8::3")),
    ] {
        for (result, _) in RESULTS {
            for service in ["", "recognized-service"] {
                let exchanged = result == ReverseConnectionResult::DataExchanged;
                forms.push(ReverseConnectionDetail {
                    peer: peer.parse().unwrap(),
                    inbound_peer: inbound_peer.map(|ip| ip.parse().unwrap()),
                    port: 8080,
                    proto: 17,
                    inbound: leg(false, service),
                    outbound: leg(true, service),
                    result,
                    delay_ns: 0,
                    inbound_connections: 100_001,
                    new_destinations: 100_002,
                    usual_reverse_connections: 100_003,
                    opened_destinations: 100_004,
                    host_accepting_since: i64::MIN,
                    limit_reached: true,
                    technique: if !exchanged {
                        ""
                    } else if service.is_empty() {
                        "T1095"
                    } else {
                        "T1071"
                    }
                    .into(),
                    repeated: false,
                    suppressed_detections: 100_005,
                    truncated_related_ips: u64::MAX,
                });
            }
        }
    }
    forms
}

fn event() -> DetectionEvent {
    let detail = forms().remove(0);
    DetectionEvent {
        time: tests::at(2000),
        sensor: Some(detail.outbound.sensor.clone()),
        detection_model: DetectionModel::ReverseConnection,
        raw_event_kind: RawEventKind::Conn,
        category: Some(EventCategory::CommandAndControl),
        target: Target::Subject {
            primary: PrimarySubject::Host {
                ip: "192.0.2.1".parse().unwrap(),
                role: ThreatRole::Actor,
            },
            related_ips: vec![RelatedIp {
                ip: detail.peer,
                role: EndpointRole::Destination,
            }],
            window: TimeWindow {
                start: tests::at(i128::from(detail.inbound.start_time)),
                end: tests::at(i128::from(detail.outbound.start_time)),
            },
        },
        score: 0.5,
        origin: Some(DetectionOrigin {
            input_port: detail.outbound.origin.input_port.clone(),
            channel_vlan: detail.outbound.origin.channel_vlan,
        }),
        site: Some("site-1".into()),
        detail: Detail::ReverseConnection(detail),
    }
}

#[test]
fn json_round_trips_and_model_number() {
    assert_eq!(
        serde_json::to_string(&DetectionModel::ReverseConnection).unwrap(),
        "67"
    );
    assert_eq!(
        serde_json::from_str::<DetectionModel>("67").unwrap(),
        DetectionModel::ReverseConnection
    );
    assert!(serde_json::from_str::<DetectionModel>("68").is_err());
    for d in forms() {
        let detail = Detail::ReverseConnection(d);
        assert_eq!(detail.detection_model(), DetectionModel::ReverseConnection);
        assert_eq!(detail.time_series_id(), None);
        let json = serde_json::to_string(&detail).unwrap();
        assert_eq!(serde_json::from_str::<Detail>(&json).unwrap(), detail);
    }
    for (result, _) in RESULTS {
        let json = serde_json::to_string(&result).unwrap();
        assert_eq!(json, format!("\"{result:?}\""));
        assert_eq!(
            serde_json::from_str::<ReverseConnectionResult>(&json).unwrap(),
            result
        );
    }
    assert!(serde_json::from_str::<ReverseConnectionResult>("\"Unknown\"").is_err());
}

#[cfg(any(feature = "client", feature = "server"))]
fn encode<T: Serialize + ?Sized>(value: &T) -> Vec<u8> {
    bincode::serde::encode_to_vec(value, bincode::config::standard()).unwrap()
}

#[cfg(any(feature = "client", feature = "server"))]
fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> T {
    let (value, used) =
        bincode::serde::decode_from_slice(bytes, bincode::config::standard()).unwrap();
    assert_eq!(used, bytes.len());
    value
}

#[cfg(any(feature = "client", feature = "server"))]
fn leg_bytes(leg: &ReverseConnectionLeg) -> Vec<u8> {
    // Serialize the primitive fields independently of the leg's derive.
    let bytes = encode(&(
        leg.orig_port,
        leg.resp_port,
        leg.proto,
        &leg.service,
        leg.start_time,
        leg.end_time,
        leg.orig_bytes,
        leg.resp_bytes,
        &leg.sensor,
        &leg.origin.input_port,
        leg.origin.channel_vlan,
        leg.origin.vlan,
    ));
    assert_eq!(encode(leg), bytes);
    assert_eq!(decode::<ReverseConnectionLeg>(&bytes), *leg);
    bytes
}

#[test]
#[cfg(any(feature = "client", feature = "server"))]
fn bincode_fields_and_tags_keep_wire_order() {
    assert_eq!(encode(&DetectionModel::ReverseConnection), [67]);
    assert_eq!(
        decode::<DetectionModel>(&[67]),
        DetectionModel::ReverseConnection
    );
    for (result, tag) in RESULTS {
        assert_eq!(encode(&result), encode(&tag));
        assert_eq!(decode::<ReverseConnectionResult>(&encode(&tag)), result);
    }
    for d in forms() {
        let mut expected = encode(&(d.peer, d.inbound_peer, d.port, d.proto));
        expected.extend(leg_bytes(&d.inbound));
        expected.extend(leg_bytes(&d.outbound));
        let tag = match d.result {
            ReverseConnectionResult::Unanswered => 0_u32,
            ReverseConnectionResult::Refused => 1,
            ReverseConnectionResult::Connected => 2,
            ReverseConnectionResult::DataExchanged => 3,
        };
        expected.extend(encode(&(
            tag,
            d.delay_ns,
            d.inbound_connections,
            d.new_destinations,
            d.usual_reverse_connections,
            d.opened_destinations,
            d.host_accepting_since,
            d.limit_reached,
            &d.technique,
            d.repeated,
            d.suppressed_detections,
            d.truncated_related_ips,
        )));
        assert_eq!(encode(&d), expected);
        assert_eq!(decode::<ReverseConnectionDetail>(&expected), d);
        // Detail tags are declaration indices, one behind model numbers.
        expected.insert(0, 66);
        let detail = Detail::ReverseConnection(d);
        assert_eq!(encode(&detail), expected);
        assert_eq!(decode::<Detail>(&expected), detail);
    }
    assert!(
        bincode::serde::decode_from_slice::<DetectionModel, _>(&[68], bincode::config::standard())
            .is_err()
    );
    assert!(
        bincode::serde::decode_from_slice::<Detail, _>(&[67], bincode::config::standard()).is_err()
    );
    assert!(
        bincode::serde::decode_from_slice::<ReverseConnectionResult, _>(
            &[4],
            bincode::config::standard()
        )
        .is_err()
    );
}

#[test]
fn rule_15_requires_a_host_subject() {
    let mut event = event();
    assert_eq!(event.validate(), Ok(()));
    let Target::Subject { window, .. } = &event.target else {
        unreachable!()
    };
    let subject = |primary| Target::Subject {
        primary,
        window: window.clone(),
        related_ips: vec![],
    };
    for target in [
        Target::RawEvent {
            time: event.time,
            body: tests::conn(),
        },
        subject(PrimarySubject::Cluster {
            clustering_model: 1,
            cluster_id: 2,
        }),
        subject(PrimarySubject::Sensor),
        subject(PrimarySubject::Network {
            customer: 1,
            name: "network".into(),
            role: ThreatRole::Actor,
        }),
        subject(PrimarySubject::Endpoint {
            endpoint_id: Uuid::nil(),
            ips: vec![],
            default_route_ip: None,
            net_state_source: NetStateSource::Observed,
            role: ThreatRole::Actor,
        }),
    ] {
        event.target = target;
        // An endpoint target must first satisfy rule 11 to reach rule 15.
        event.sensor = Some(
            if matches!(
                &event.target,
                Target::Subject {
                    primary: PrimarySubject::Endpoint { .. },
                    ..
                }
            ) {
                Uuid::nil().to_string()
            } else {
                "sensor-1".into()
            },
        );
        assert_eq!(
            event.validate(),
            Err(DetectionEventError::TargetMismatch {
                detection_model: DetectionModel::ReverseConnection
            })
        );
        assert_eq!(event.validate().unwrap_err().rule(), 15);
    }
}

#[test]
fn other_contracts_are_producer_obligations() {
    let mut event = event();
    let Detail::ReverseConnection(d) = &mut event.detail else {
        unreachable!()
    };
    d.technique = "producer-supplied".into();
    d.proto = 255;
    d.delay_ns = -1;
    d.new_destinations = 0;
    d.outbound.start_time = i64::MAX;
    d.inbound_peer = Some("203.0.113.1".parse().unwrap());
    event.category = None;
    event.origin = None;
    event.site = None;
    assert_eq!(event.validate(), Ok(()));
}

#[test]
#[cfg(any(feature = "client", feature = "server"))]
fn shared_sample_and_existing_payloads() {
    let mut events = crate::test::detection_events();
    let sample = events.pop().unwrap();
    assert_eq!(sample.detection_model, DetectionModel::ReverseConnection);
    assert_eq!(sample.validate(), Ok(()));
    assert_eq!(sample.site.as_deref(), Some("site-1"));
    let Detail::ReverseConnection(d) = &sample.detail else {
        unreachable!()
    };
    assert_eq!(sample.sensor.as_deref(), Some(d.outbound.sensor.as_str()));
    assert_eq!(
        sample.origin,
        Some(DetectionOrigin {
            input_port: d.outbound.origin.input_port.clone(),
            channel_vlan: d.outbound.origin.channel_vlan
        })
    );
    assert_ne!(d.inbound.sensor, d.outbound.sensor);
    let Target::Subject {
        primary,
        related_ips,
        window,
    } = &sample.target
    else {
        unreachable!()
    };
    assert!(matches!(
        primary,
        PrimarySubject::Host {
            role: ThreatRole::Actor,
            ..
        }
    ));
    assert_eq!(
        related_ips,
        &[RelatedIp {
            ip: d.peer,
            role: EndpointRole::Destination
        }]
    );
    assert_eq!(
        window.start.as_nanosecond(),
        i128::from(d.inbound.start_time)
    );
    assert_eq!(
        window.end.as_nanosecond(),
        i128::from(d.outbound.start_time)
    );
    assert_eq!(decode::<DetectionEvent>(&encode(&sample)), sample);
    assert_eq!(
        serde_json::from_str::<DetectionEvent>(&serde_json::to_string(&sample).unwrap()).unwrap(),
        sample
    );
    let bytes = include_bytes!(
        "../../../tests/fixtures/current/detection-events-before-reverse-connection.bin"
    );
    assert_eq!(encode(&events), bytes.as_slice());
    assert_eq!(decode::<Vec<DetectionEvent>>(bytes), events);
    let json = include_str!(
        "../../../tests/fixtures/current/detection-events-before-reverse-connection.json"
    );
    assert_eq!(serde_json::to_string(&events).unwrap(), json);
    assert_eq!(
        serde_json::from_str::<Vec<DetectionEvent>>(json).unwrap(),
        events
    );
}
