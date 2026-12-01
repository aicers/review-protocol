//! Handshake wire definitions remain in review-protocol.
use oinq::Connection;
#[cfg(feature = "server")]
use serde::de::DeserializeOwned;

#[cfg(feature = "server")]
use super::decode::decode;
use super::{
    HandshakeMetadata, OutcomeCertainty, SessionError, SessionOptions, Shared, exchange::Exchange,
};

#[cfg(feature = "server")]
pub(super) async fn server_handshake(
    connection: &Connection,
    options: &SessionOptions,
    window: &super::ProtocolWindow,
) -> Result<(crate::AgentInfo, Exchange), SessionError> {
    let (send, recv) = connection.accept_bi().await.map_err(|e| {
        SessionError::transport(e, OutcomeCertainty::NotSent).on_connection(connection)
    })?;
    let mut exchange = Exchange::new(send, recv, options.handshake, connection);
    let frame = exchange.frame().await?;
    let mut agent = decode_agent(frame.as_bytes(), options.handshake.get())?;
    exchange.recycle(frame)?;
    agent.addr = connection.remote_addr();
    if window.accepts(&agent.protocol_version) {
        exchange.start(Ok::<_, &str>(window.advertised_version()))?;
        exchange.flush().await?;
        Ok((agent, exchange))
    } else {
        let required = window.accepted_range();
        exchange.start(Err::<&str, _>(&required))?;
        exchange.flush().await?;
        // Retain endpoint resources until the rejection bytes/FIN are
        // acknowledged; this handshake returns no handle on failure.
        // A rejected agent may close the connection as soon as it reads
        // the rejection, so a failure here must not replace the version
        // error, as the legacy handshake ignores it too.
        let _ = exchange.finish_and_wait().await;
        Err(SessionError::IncompatibleProtocol {
            version: agent.protocol_version,
            required,
        })
    }
}

#[cfg(feature = "server")]
pub(super) fn server_shared(
    connection: Connection,
    options: SessionOptions,
    agent: crate::AgentInfo,
    listener: Option<super::listener::ListenerClose>,
    lifecycle: super::SessionLifecycle,
) -> std::sync::Arc<Shared> {
    let network_list_blocker =
        crate::network_list_blocker([agent.protocol_version.as_str()]).map(str::to_owned);
    let mut shared = Shared::new(
        connection,
        options,
        HandshakeMetadata::Agent(agent),
        network_list_blocker,
    );
    shared.listener = listener;
    shared.lifecycle = lifecycle;
    std::sync::Arc::new(shared)
}

#[cfg(feature = "client")]
impl super::AgentHandle {
    pub(crate) async fn from_transport(
        connection: Connection,
        options: SessionOptions,
        agent: &crate::AgentInfo,
        certainty: &mut OutcomeCertainty,
    ) -> Result<(Self, super::AgentIncoming), SessionError> {
        let (send, recv) = connection
            .open_bi()
            .await
            .map_err(|e| SessionError::transport(e, *certainty).on_connection(&connection))?;
        let mut exchange = Exchange::new(send, recv, options.handshake, &connection);
        exchange.start(agent)?;
        *certainty = OutcomeCertainty::Unknown;
        exchange.flush().await?;
        let response: Result<String, String> = exchange.receive().await?;
        exchange.complete();
        let protocol_version = response.map_err(|required| SessionError::IncompatibleProtocol {
            version: agent.protocol_version.clone(),
            required,
        })?;
        // The agent's own advertised version counts as well as the manager's
        // reply, which is only the manager's ceiling: a `0.50.0` manager
        // refuses the list pulls of an agent that advertised `0.49.0`.
        let network_list_blocker = crate::network_list_blocker([
            agent.protocol_version.as_str(),
            protocol_version.as_str(),
        ])
        .map(str::to_owned);
        let shared = std::sync::Arc::new(Shared::new(
            connection,
            options,
            HandshakeMetadata::Server { protocol_version },
            network_list_blocker,
        ));
        Ok((Self(shared.clone()), super::AgentIncoming::new(shared)))
    }
}

#[cfg(feature = "server")]
fn decode_agent(bytes: &[u8], limit: usize) -> Result<crate::AgentInfo, SessionError> {
    let budget = super::decode::Budget::new(limit);
    let (base, mut offset): (crate::AgentInfoBase, _) = decode(bytes, &budget)?;
    let capabilities = tail(bytes, &mut offset, &budget)?.unwrap_or_default();
    let active_trust_epoch = tail(bytes, &mut offset, &budget)?.flatten();
    let manifest_formats = tail(bytes, &mut offset, &budget)?.flatten();
    let provisioning_fingerprint = tail(bytes, &mut offset, &budget)?.flatten();
    let audit_health = tail(bytes, &mut offset, &budget)?.flatten();
    Ok(crate::AgentInfo {
        agent_name: base.agent_name,
        agent_version: base.agent_version,
        protocol_version: base.protocol_version,
        addr: base.addr,
        status: base.status,
        capabilities,
        active_trust_epoch,
        manifest_formats,
        provisioning_fingerprint,
        audit_health,
    })
}

#[cfg(feature = "server")]
fn tail<T: DeserializeOwned>(
    bytes: &[u8],
    offset: &mut usize,
    budget: &super::decode::Budget,
) -> Result<Option<T>, SessionError> {
    let Some(rest) = bytes.get(*offset..).filter(|rest| !rest.is_empty()) else {
        return Ok(None);
    };
    let (value, consumed) = decode(rest, budget)?;
    *offset += consumed;
    Ok(Some(value))
}

#[cfg(all(test, feature = "server"))]
mod tests {
    use super::*;

    #[test]
    fn independent_handshake_snapshots() {
        for (base, full) in [
            (
                include_bytes!("../../tests/fixtures/0.21.0/handshake-base.bin").as_slice(),
                include_bytes!("../../tests/fixtures/0.21.0/handshake-tail.bin").as_slice(),
            ),
            (
                include_bytes!("../../tests/fixtures/current/handshake-base.bin").as_slice(),
                include_bytes!("../../tests/fixtures/current/handshake-tail.bin").as_slice(),
            ),
        ] {
            let current = decode_agent(full, 4096).unwrap();
            assert_eq!(
                bincode::serde::encode_to_vec(&current, bincode::config::standard()).unwrap(),
                full
            );
            assert_eq!(current.protocol_version, "0.49.0");
            assert_eq!(current.capabilities.len(), 2);
            let old = decode_agent(base, 4096).unwrap();
            assert!(old.capabilities.is_empty());
            let mut bad = base.to_vec();
            bad.extend_from_slice(&[2, 1, b'a']);
            assert!(matches!(
                decode_agent(&bad, 4096),
                Err(SessionError::Malformed { .. })
            ));
            // Omitting a whole final None field is a valid tail boundary.
            assert!(decode_agent(&full[..full.len() - 1], 4096).is_ok());
            let mut malformed = full.to_vec();
            *malformed.last_mut().unwrap() = 1; // Present audit health, missing value.
            assert!(decode_agent(&malformed, 4096).is_err());
        }
    }

    #[test]
    fn independent_domain_response_snapshots() {
        use crate::types::node::{InstallPreflight, NodePowerResponse};
        let config = bincode::config::standard();
        for (power, preflight, remote) in [
            (
                include_bytes!("../../tests/fixtures/0.21.0/power-response.bin").as_slice(),
                include_bytes!("../../tests/fixtures/0.21.0/install-preflight.bin").as_slice(),
                include_bytes!("../../tests/fixtures/0.21.0/remote-rejection.bin").as_slice(),
            ),
            (
                include_bytes!("../../tests/fixtures/current/power-response.bin").as_slice(),
                include_bytes!("../../tests/fixtures/current/install-preflight.bin").as_slice(),
                include_bytes!("../../tests/fixtures/current/remote-rejection.bin").as_slice(),
            ),
        ] {
            assert_eq!(
                bincode::serde::encode_to_vec(
                    Ok::<_, String>(NodePowerResponse::Initiated),
                    config
                )
                .unwrap(),
                power
            );
            assert_eq!(
                bincode::serde::encode_to_vec(
                    Ok::<_, String>(InstallPreflight::UnknownConfigTemplate {
                        id: "custom".into()
                    }),
                    config
                )
                .unwrap(),
                preflight
            );
            assert_eq!(
                bincode::serde::encode_to_vec(Err::<(), _>("not supported"), config).unwrap(),
                remote
            );
        }
    }
}

#[cfg(all(test, feature = "server"))]
/// The conditional-tail encode and decode of [`AgentInfo`](crate::AgentInfo).
#[cfg(feature = "server")]
mod agent_info_tail {
    use std::{
        collections::{BTreeMap, BTreeSet},
        net::{IpAddr, Ipv4Addr, SocketAddr},
    };

    use serde::Serialize;

    use super::{decode_agent, tail};
    use crate::session::{SessionError, decode::Budget};
    use crate::{
        AgentInfo, AgentInfoBase,
        types::{AuditHealth, ManifestFormatRange, ProvisioningFingerprint, Status},
    };

    const AGENT_NAME: &str = "test-agent";
    const AGENT_VERSION: &str = "1.0.0";
    const PROTOCOL_VERSION: &str = "0.19.0";
    const TRUST_EPOCH: u64 = 42;

    fn config() -> bincode::config::Configuration {
        bincode::config::standard()
    }

    fn encode<T: Serialize>(value: T) -> Vec<u8> {
        bincode::serde::encode_to_vec(value, config()).expect("the test fixture serializes")
    }

    fn addr() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080)
    }

    /// An `AgentInfo` advertising nothing, i.e. every tail field at its
    /// unknown reading.
    fn without_tail() -> AgentInfo {
        AgentInfo {
            agent_name: AGENT_NAME.to_string(),
            agent_version: AGENT_VERSION.to_string(),
            protocol_version: PROTOCOL_VERSION.to_string(),
            addr: addr(),
            status: Status::Ready,
            capabilities: BTreeSet::new(),
            active_trust_epoch: None,
            manifest_formats: None,
            provisioning_fingerprint: None,
            audit_health: None,
        }
    }

    fn capabilities() -> BTreeSet<String> {
        [
            crate::types::capability::REGISTRAR,
            crate::types::capability::NODE_PACKAGE,
        ]
        .into_iter()
        .map(ToString::to_string)
        .collect()
    }

    fn manifest_formats() -> ManifestFormatRange {
        ManifestFormatRange { min: 1, max: 2 }
    }

    fn provisioning_fingerprint() -> ProvisioningFingerprint {
        ProvisioningFingerprint {
            components: BTreeMap::from([("roxyd".to_string(), "sha256:abc".to_string())]),
            domain: "example.test".to_string(),
        }
    }

    fn audit_health() -> AuditHealth {
        AuditHealth {
            below_low_water: true,
            intent_without_outcome: 3,
        }
    }

    /// An `AgentInfo` advertising every tail field.
    fn with_full_tail() -> AgentInfo {
        AgentInfo {
            capabilities: capabilities(),
            active_trust_epoch: Some(TRUST_EPOCH),
            manifest_formats: Some(manifest_formats()),
            provisioning_fingerprint: Some(provisioning_fingerprint()),
            audit_health: Some(audit_health()),
            ..without_tail()
        }
    }

    /// The bytes an agent that knows only the base fields would send.
    fn base_bytes() -> Vec<u8> {
        let info = without_tail();
        encode((
            &info.agent_name,
            &info.agent_version,
            &info.protocol_version,
            info.addr,
            info.status,
        ))
    }

    /// The bytes of each tail field, in wire order.
    fn tail_bytes() -> [Vec<u8>; 5] {
        [
            encode(capabilities()),
            encode(Some(TRUST_EPOCH)),
            encode(Some(manifest_formats())),
            encode(Some(provisioning_fingerprint())),
            encode(Some(audit_health())),
        ]
    }

    /// A payload carrying the base fields and the first `fields` tail
    /// fields.
    fn payload_with_tail_prefix(fields: usize) -> Vec<u8> {
        let mut buf = base_bytes();
        for field in tail_bytes().iter().take(fields) {
            buf.extend_from_slice(field);
        }
        buf
    }

    /// The wire layout is the base struct followed by the tail fields in
    /// declaration order, which is what lets a decoder stop at any field
    /// boundary. This also pins `AgentInfoBase` to the leading fields of
    /// `AgentInfo`.
    #[test]
    fn agent_info_encodes_base_then_tail() {
        assert_eq!(encode(with_full_tail()), payload_with_tail_prefix(5));
    }

    /// Old peer to new decoder: a payload with no tail decodes, with every
    /// tail field at its unknown reading.
    #[test]
    fn decodes_payload_without_tail() {
        let agent_info = decode_agent(&base_bytes(), 4096).unwrap();

        assert_eq!(agent_info.agent_name, AGENT_NAME);
        assert_eq!(agent_info.agent_version, AGENT_VERSION);
        assert_eq!(agent_info.protocol_version, PROTOCOL_VERSION);
        assert_eq!(agent_info.addr, addr());
        assert!(agent_info.capabilities.is_empty());
        assert_eq!(agent_info.active_trust_epoch, None);
        assert_eq!(agent_info.manifest_formats, None);
        assert_eq!(agent_info.provisioning_fingerprint, None);
        assert_eq!(agent_info.audit_health, None);
    }

    #[test]
    fn decodes_payload_with_full_tail() {
        let agent_info = decode_agent(&encode(with_full_tail()), 4096).unwrap();

        assert_eq!(agent_info, with_full_tail());
    }

    /// New peer to old decoder: a decoder that knows only the base fields
    /// reads them and ignores the trailing bytes.
    #[test]
    fn base_only_decoder_ignores_the_tail() {
        let payload = encode(with_full_tail());

        let (base, consumed) =
            bincode::serde::borrow_decode_from_slice::<AgentInfoBase, _>(&payload, config())
                .unwrap();

        assert_eq!(base.agent_name, AGENT_NAME);
        assert_eq!(base.agent_version, AGENT_VERSION);
        assert_eq!(base.protocol_version, PROTOCOL_VERSION);
        assert_eq!(base.addr, addr());
        assert_eq!(base.status, Status::Ready);
        assert_eq!(consumed, base_bytes().len());
        assert!(consumed < payload.len());
    }

    /// A decoder that knows only `capabilities` reads the correct set from
    /// a payload that also carries later fields, because each field
    /// consumes exactly its own bytes.
    #[test]
    fn capabilities_only_decoder_ignores_later_fields() {
        let payload = payload_with_tail_prefix(2);
        let mut offset = base_bytes().len();

        let decoded: Option<BTreeSet<String>> =
            tail(&payload, &mut offset, &Budget::new(4096)).unwrap();

        assert_eq!(decoded, Some(capabilities()));
        assert!(
            offset < payload.len(),
            "the later tail field must be left untouched"
        );
    }

    #[test]
    fn decodes_every_tail_prefix() {
        for fields in 0..=5 {
            let agent_info = decode_agent(&payload_with_tail_prefix(fields), 4096).unwrap();

            assert_eq!(
                agent_info.capabilities,
                if fields >= 1 {
                    capabilities()
                } else {
                    BTreeSet::new()
                },
                "tail prefix of {fields} field(s)"
            );
            assert_eq!(
                agent_info.active_trust_epoch,
                (fields >= 2).then_some(TRUST_EPOCH),
                "tail prefix of {fields} field(s)"
            );
            assert_eq!(
                agent_info.manifest_formats,
                (fields >= 3).then(manifest_formats),
                "tail prefix of {fields} field(s)"
            );
            assert_eq!(
                agent_info.provisioning_fingerprint,
                (fields >= 4).then(provisioning_fingerprint),
                "tail prefix of {fields} field(s)"
            );
            assert_eq!(
                agent_info.audit_health,
                (fields >= 5).then(audit_health),
                "tail prefix of {fields} field(s)"
            );
        }
    }

    /// A tail field the peer sent as absent is skipped, not read as the end
    /// of the tail: the fields after it still decode.
    ///
    /// Every other case pairs an absent field with absent successors, so a
    /// decoder that stopped at the first `None` would pass them all. This
    /// one interleaves the two readings and fails if the tail is ever
    /// terminated early rather than walked to the end.
    #[test]
    fn absent_tail_field_does_not_end_the_tail() {
        let agent_info = AgentInfo {
            capabilities: capabilities(),
            active_trust_epoch: None,
            manifest_formats: Some(manifest_formats()),
            provisioning_fingerprint: None,
            audit_health: Some(audit_health()),
            ..without_tail()
        };

        let mut payload = base_bytes();
        payload.extend_from_slice(&encode(&agent_info.capabilities));
        payload.extend_from_slice(&encode(Option::<u64>::None));
        payload.extend_from_slice(&encode(agent_info.manifest_formats));
        payload.extend_from_slice(&encode(Option::<ProvisioningFingerprint>::None));
        payload.extend_from_slice(&encode(agent_info.audit_health));

        assert_eq!(encode(&agent_info), payload);
        assert_eq!(decode_agent(&payload, 4096).unwrap(), agent_info);
    }

    /// The other half of the forward-compatibility story: a peer that
    /// appends a sixth field this decoder does not know about is decoded to
    /// the five it does, and the unknown bytes are left alone.
    #[test]
    fn ignores_a_future_tail_field() {
        let mut payload = payload_with_tail_prefix(5);
        payload.extend_from_slice(&encode(Some("a field from the future")));

        let agent_info = decode_agent(&payload, 4096).unwrap();

        assert_eq!(agent_info, with_full_tail());
    }

    /// A tail that is present but does not decode fails the decode; it is
    /// never read as an absent tail.
    #[test]
    fn truncated_tail_fails() {
        // A two-element set whose second element is missing.
        let mut payload = base_bytes();
        payload.extend_from_slice(&[0x02, 0x01, b'a']);

        let err = decode_agent(&payload, 4096).unwrap_err();
        assert!(
            matches!(err, SessionError::Malformed { .. }),
            "unexpected error: {err}"
        );

        // A `Some(u64)` whose value is missing, after a complete
        // `capabilities` field.
        let mut payload = payload_with_tail_prefix(1);
        payload.push(0x01);

        let err = decode_agent(&payload, 4096).unwrap_err();
        assert!(
            matches!(err, SessionError::Malformed { .. }),
            "unexpected error: {err}"
        );

        // The same payloads without the corrupt bytes decode, so the
        // failure is the corruption and not the absence of a tail.
        assert!(decode_agent(&base_bytes(), 4096).is_ok());
        assert!(decode_agent(&payload_with_tail_prefix(1), 4096).is_ok());
    }

    #[test]
    fn truncated_base_fails() {
        let payload = base_bytes();
        let err = decode_agent(&payload[..payload.len() - 1], 4096).unwrap_err();

        assert!(
            matches!(err, SessionError::Malformed { .. }),
            "unexpected error: {err}"
        );
    }

    /// An unknown tag survives a round trip untouched, and the set's
    /// ordering is stable.
    #[test]
    fn preserves_unknown_capability_tags() {
        let tags = [
            "future:thing",
            crate::types::capability::ROLLBACK_SUPERVISOR,
            crate::types::capability::COLOCATED_REVIEW,
        ];
        let agent_info = AgentInfo {
            capabilities: tags.iter().map(ToString::to_string).collect(),
            ..without_tail()
        };

        let decoded = decode_agent(&encode(&agent_info), 4096).unwrap();

        assert_eq!(decoded.capabilities, agent_info.capabilities);
        assert!(decoded.capabilities.contains("future:thing"));
        assert_eq!(
            decoded.capabilities.iter().collect::<Vec<_>>(),
            vec!["colocated:review", "future:thing", "rollback-supervisor"]
        );
    }
}
