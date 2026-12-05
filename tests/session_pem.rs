//! PEM client TLS profile checks using real rustls handshakes in memory.
#![cfg(feature = "client")]
// Test assertions and certificate setup deliberately panic on failure.
#![allow(clippy::unwrap_used)]

use std::{io::Cursor, sync::Arc};

use review_protocol::session::client_config_from_pem;
use rustls::{
    Connection, NamedGroup, ProtocolVersion, SupportedProtocolVersion,
    crypto::{CryptoProvider, aws_lc_rs},
};

fn configs(
    provider: CryptoProvider,
    versions: &[&'static SupportedProtocolVersion],
) -> (Arc<rustls::ClientConfig>, Arc<rustls::ServerConfig>) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let chain = cert.cert.pem();
    let key = cert.signing_key.serialize_pem();
    let client =
        client_config_from_pem(chain.as_bytes(), key.as_bytes(), &[chain.as_bytes()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let provider = Arc::new(provider);
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()
    .unwrap();
    let server = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        )
        .unwrap();
    (client, Arc::new(server))
}

fn connections(
    provider: CryptoProvider,
    versions: &[&'static SupportedProtocolVersion],
) -> (Connection, Connection) {
    let (client, server) = configs(provider, versions);
    (
        rustls::ClientConnection::new(client, "localhost".try_into().unwrap())
            .unwrap()
            .into(),
        rustls::ServerConnection::new(server).unwrap().into(),
    )
}

fn transfer(from: &mut Connection, to: &mut Connection) -> Result<usize, rustls::Error> {
    let mut bytes = Vec::new();
    from.write_tls(&mut bytes).unwrap();
    let count = bytes.len();
    let mut input = Cursor::new(bytes);
    while input.position() < u64::try_from(count).unwrap() {
        assert!(to.read_tls(&mut input).unwrap() > 0);
        to.process_new_packets()?;
    }
    Ok(count)
}

fn handshake(client: &mut Connection, server: &mut Connection) -> Result<(), rustls::Error> {
    while client.is_handshaking() || server.is_handshaking() {
        let sent = transfer(client, server)? + transfer(server, client)?;
        assert!(sent > 0, "handshake stalled without pending TLS records");
    }
    Ok(())
}

#[test]
fn pem_provider_has_only_the_default_profile() {
    let stock = aws_lc_rs::default_provider();
    let (client, _) = configs(stock.clone(), &[&rustls::version::TLS13]);
    let provider = client.crypto_provider();
    let groups: Vec<_> = provider
        .kx_groups
        .iter()
        .map(|group| group.name())
        .collect();
    assert_eq!(groups, [NamedGroup::X25519MLKEM768]);
    let suites: Vec<_> = provider
        .cipher_suites
        .iter()
        .map(|suite| {
            assert_eq!(suite.version(), &rustls::version::TLS13);
            suite.suite()
        })
        .collect();
    let expected: Vec<_> = stock
        .cipher_suites
        .iter()
        .filter(|suite| suite.tls13().is_some())
        .map(rustls::SupportedCipherSuite::suite)
        .collect();
    assert_eq!(suites, expected);
    assert!(suites.contains(&rustls::CipherSuite::TLS13_AES_128_GCM_SHA256));
    assert!(std::ptr::eq(provider.key_provider, stock.key_provider));
    assert!(std::ptr::eq(provider.secure_random, stock.secure_random));
    assert_eq!(
        provider
            .signature_verification_algorithms
            .supported_schemes(),
        stock.signature_verification_algorithms.supported_schemes()
    );
}

#[test]
fn pem_negotiates_hybrid_tls13_with_every_stock_tls13_suite() {
    for suite in aws_lc_rs::default_provider()
        .cipher_suites
        .into_iter()
        .filter(|suite| suite.tls13().is_some())
    {
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
        provider.cipher_suites = vec![suite];
        let (mut client, mut server) = connections(provider, &[&rustls::version::TLS13]);
        handshake(&mut client, &mut server).unwrap();
        for peer in [&client, &server] {
            assert_eq!(peer.protocol_version(), Some(ProtocolVersion::TLSv1_3));
            assert_eq!(
                peer.negotiated_key_exchange_group().unwrap().name(),
                NamedGroup::X25519MLKEM768
            );
            assert_eq!(peer.negotiated_cipher_suite(), Some(suite));
            assert!(peer.peer_certificates().is_some());
        }
    }
}

#[test]
fn pem_rejects_classical_only_server() {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519];
    let (mut client, mut server) = connections(provider, &[&rustls::version::TLS13]);
    assert_eq!(
        handshake(&mut client, &mut server),
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::NoKxGroupsInCommon
        ))
    );
    assert!(matches!(
        transfer(&mut server, &mut client),
        Err(rustls::Error::AlertReceived(
            rustls::AlertDescription::HandshakeFailure
        ))
    ));
    assert!(client.is_handshaking());
    assert!(client.negotiated_key_exchange_group().is_none());
}

#[test]
fn pem_rejects_tls12_only_server() {
    let (mut client, mut server) =
        connections(aws_lc_rs::default_provider(), &[&rustls::version::TLS12]);
    assert_eq!(
        handshake(&mut client, &mut server),
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOfferedOrEnabled
        ))
    );
    assert!(matches!(
        transfer(&mut server, &mut client),
        Err(rustls::Error::AlertReceived(
            rustls::AlertDescription::ProtocolVersion
        ))
    ));
    assert!(client.is_handshaking());
}
