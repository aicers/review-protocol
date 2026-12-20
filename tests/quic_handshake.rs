//! Large mTLS flights over a deterministic loopback path with 100 ms RTT.
#![cfg(all(feature = "client", feature = "server"))]
// Fixture construction and assertions deliberately panic on failure.
#![allow(clippy::unwrap_used)]

use std::{
    collections::{BTreeSet, VecDeque},
    error::Error,
    future::Future,
    net::{SocketAddr, UdpSocket},
    sync::{Arc, OnceLock},
    time::Duration,
};

use rcgen::{
    Certificate, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose, SignatureAlgorithm,
};
use review_protocol::{
    AgentMetadata,
    session::{
        AgentConnector, AgentTransportOptions, ProtocolWindow, ServerListener,
        ServerListenerOptions, ServerTransportOptions, SessionOptions, client_config_from_pem,
    },
    types::Status,
};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use tokio::{net::UdpSocket as AsyncUdpSocket, time::Instant};

const RTT: Duration = Duration::from_millis(100);
const ONE_WAY: Duration = RTT.checked_div(2).unwrap();
// Release after the anti-amplification-limited burst goes quiet; waiting for
// a fixed packet count can deadlock before the peer has address validation.
const BURST_IDLE: Duration = Duration::from_millis(20);
const DEADLINE: Duration = Duration::from_secs(5);
const CRYPTO_BUFFER_EXCEEDED: u64 = 0x0d;

#[derive(Clone, Copy, PartialEq, Eq)]
// Server datagram indices are one-based.
enum Impairment {
    None,
    Drop(usize),
    Reorder(usize),
}

struct Datagram {
    due: Instant,
    bytes: Vec<u8>,
    to_client: bool,
    held: bool,
    response_to: Option<usize>,
    server_index: usize,
}

/// Two sockets preserve peer addresses in both directions. A single pump queues
/// datagrams rather than sleeping in receive branches, so flights retain pacing.
struct Path {
    downstream: AsyncUdpSocket,
    upstream: AsyncUdpSocket,
    client: SocketAddr,
    server: SocketAddr,
    impairment: Impairment,
    server_datagrams: usize,
    dropped: usize,
    delivered_before_held: usize,
    held_delivered: bool,
    client_flights: usize,
    // Attribute each server reply to the latest client burst seen by the path.
    // Count a round trip only once its reply has been delivered to the client.
    completed_round_trips: BTreeSet<usize>,
    last_client_datagram: Option<Instant>,
}

fn socket() -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    socket
}

impl Path {
    fn new(client: SocketAddr, server: SocketAddr, impairment: Impairment) -> Self {
        Self {
            downstream: AsyncUdpSocket::from_std(socket()).unwrap(),
            upstream: AsyncUdpSocket::from_std(socket()).unwrap(),
            client,
            server,
            impairment,
            server_datagrams: 0,
            dropped: 0,
            delivered_before_held: 0,
            held_delivered: false,
            client_flights: 0,
            completed_round_trips: BTreeSet::new(),
            last_client_datagram: None,
        }
    }

    fn address(&self) -> SocketAddr {
        self.downstream.local_addr().unwrap()
    }

    async fn run<F: Future>(&mut self, operation: F) -> F::Output {
        tokio::select! {
            result = operation => result,
            () = self.pump() => unreachable!("path pump runs until operation finishes"),
        }
    }

    async fn pump(&mut self) {
        let mut client_buf = vec![0; 65535];
        let mut server_buf = vec![0; 65535];
        let mut queue: VecDeque<Datagram> = VecDeque::new();
        let mut held = None;
        let mut release = Instant::now() + DEADLINE;
        loop {
            let next = queue.front().map_or(Instant::now() + DEADLINE, |d| d.due);
            tokio::select! {
                packet = self.downstream.recv_from(&mut client_buf) => {
                    let (n, source) = packet.unwrap();
                    assert_eq!(source, self.client);
                    let now = Instant::now();
                    if self.last_client_datagram.is_none_or(|last| now - last >= BURST_IDLE) {
                        self.client_flights += 1;
                    }
                    self.last_client_datagram = Some(now);
                    queue.push_back(Datagram { due: Instant::now() + ONE_WAY,
                        bytes: client_buf[..n].to_vec(), to_client: false, held: false, response_to: None, server_index: 0 });
                }
                packet = self.upstream.recv_from(&mut server_buf) => {
                    let (n, source) = packet.unwrap();
                    assert_eq!(source, self.server);
                    self.server_datagrams += 1;
                    let packet = Datagram { due: Instant::now() + ONE_WAY,
                        bytes: server_buf[..n].to_vec(), to_client: true, held: false, response_to: Some(self.client_flights), server_index: self.server_datagrams };
                    if self.impairment == Impairment::Drop(self.server_datagrams) {
                        self.dropped += 1;
                    } else if self.impairment == Impairment::Reorder(self.server_datagrams) {
                        held = Some(packet);
                    } else {
                        queue.push_back(packet);
                    }
                    if held.is_some() { release = Instant::now() + BURST_IDLE; }
                }
                () = tokio::time::sleep_until(release), if held.is_some() => {
                    let mut packet = held.take().unwrap();
                    packet.due = Instant::now() + ONE_WAY;
                    packet.held = true;
                    queue.push_back(packet);
                }
                () = tokio::time::sleep_until(next), if !queue.is_empty() => {
                    let packet = queue.pop_front().unwrap();
                    if packet.to_client {
                        self.downstream.send_to(&packet.bytes, self.client).await.unwrap();
                        if let Some(flight) = packet.response_to {
                            self.completed_round_trips.insert(flight);
                        }
                        if packet.held {
                            self.held_delivered = true;
                        } else if !self.held_delivered && matches!(self.impairment,
                            Impairment::Reorder(index) if packet.server_index > index) {
                            self.delivered_before_held += 1;
                        }
                    } else {
                        self.upstream.send_to(&packet.bytes, self.server).await.unwrap();
                    }
                }
            }
        }
    }
}

/// Rustls stores TLS 1.3 tickets after verifying the client's Finished, before
/// enabling application traffic (`server/tls13.rs`, `ExpectFinished`). Observe the
/// first store without changing the default cache or retaining ticket material.
#[derive(Debug)]
struct HandshakeClock {
    cache: Arc<dyn rustls::server::StoresServerSessions>,
    completed: OnceLock<Instant>,
}

impl rustls::server::StoresServerSessions for HandshakeClock {
    fn put(&self, key: Vec<u8>, value: Vec<u8>) -> bool {
        self.completed.get_or_init(Instant::now);
        self.cache.put(key, value)
    }

    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.cache.get(key)
    }

    fn take(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.cache.take(key)
    }

    fn can_cache(&self) -> bool {
        self.cache.can_cache()
    }
}

struct Chain {
    root: Certificate,
    intermediate: Certificate,
    leaf: Certificate,
    key: KeyPair,
}

fn ca_params(name: &str) -> CertificateParams {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params
}

fn chain(algorithm: &'static SignatureAlgorithm, name: &str) -> Chain {
    let root_key = KeyPair::generate_for(algorithm).unwrap();
    let root_params = ca_params(&format!("{name} root"));
    let root = root_params.self_signed(&root_key).unwrap();
    let root_issuer = Issuer::new(root_params, root_key);
    let intermediate_key = KeyPair::generate_for(algorithm).unwrap();
    let intermediate_params = ca_params(&format!("{name} intermediate"));
    let intermediate = intermediate_params
        .signed_by(&intermediate_key, &root_issuer)
        .unwrap();
    let issuer = Issuer::new(intermediate_params, intermediate_key);
    let key = KeyPair::generate_for(algorithm).unwrap();
    let mut params = CertificateParams::new(vec!["localhost".into()]).unwrap();
    params.extended_key_usages = vec![
        rcgen::ExtendedKeyUsagePurpose::ServerAuth,
        rcgen::ExtendedKeyUsagePurpose::ClientAuth,
    ];
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let leaf = params.signed_by(&key, &issuer).unwrap();
    Chain {
        root,
        intermediate,
        leaf,
        key,
    }
}

fn tls(
    algorithm: &'static SignatureAlgorithm,
) -> (
    Arc<rustls::ServerConfig>,
    Arc<rustls::ClientConfig>,
    Arc<HandshakeClock>,
) {
    let server = chain(algorithm, "server");
    let client = chain(algorithm, "client");
    let mut roots = rustls::RootCertStore::empty();
    roots.add(client.root.der().clone()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()
    .unwrap();
    let mut server_tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![server.leaf.der().clone(), server.intermediate.der().clone()],
            PrivatePkcs8KeyDer::from(server.key.serialize_der()).into(),
        )
        .unwrap();
    let client_tls = client_config_from_pem(
        format!("{}{}", client.leaf.pem(), client.intermediate.pem()).as_bytes(),
        client.key.serialize_pem().as_bytes(),
        &[server.root.pem().as_bytes()],
    )
    .unwrap();
    let clock = Arc::new(HandshakeClock {
        cache: server_tls.session_storage.clone(),
        completed: OnceLock::new(),
    });
    server_tls.session_storage = clock.clone();
    (Arc::new(server_tls), client_tls, clock)
}

fn crypto_buffer_exceeded(mut error: &(dyn Error + 'static)) -> bool {
    loop {
        if let Some(error) = error.downcast_ref::<oinq::TransportError>() {
            return error.transport_close().is_some_and(|close| {
                close
                    .code()
                    .is_some_and(|code| code.get() == CRYPTO_BUFFER_EXCEEDED)
            });
        }
        let Some(source) = error.source() else {
            return false;
        };
        error = source;
    }
}

async fn session(impairment: Impairment) {
    let (server_tls, client_tls, clock) = tls(&rcgen::PKCS_ML_DSA_87);
    let server_socket = socket();
    let client_socket = socket();
    let mut path = Path::new(
        client_socket.local_addr().unwrap(),
        server_socket.local_addr().unwrap(),
        impairment,
    );
    let listener = ServerListener::from_socket(
        server_socket,
        server_tls,
        ServerListenerOptions {
            transport: ServerTransportOptions::default(),
            session: SessionOptions::legacy_compatible(),
            protocol: ProtocolWindow::new(">=0.48.0").unwrap(),
            handshake_timeout: DEADLINE,
        },
    )
    .unwrap();
    let connector = AgentConnector::from_socket(
        client_socket,
        client_tls,
        AgentTransportOptions::default(),
        SessionOptions::legacy_compatible(),
    )
    .unwrap();
    let metadata = AgentMetadata {
        agent_name: "handshake-test".into(),
        agent_version: "1.0.0".into(),
        addr: "127.0.0.1:0".parse().unwrap(),
        status: Status::Ready,
        capabilities: BTreeSet::new(),
        active_trust_epoch: None,
        manifest_formats: None,
        provisioning_fingerprint: None,
        audit_health: None,
    };
    let address = path.address();
    let start = Instant::now();
    let result = path
        .run(tokio::time::timeout(DEADLINE, async {
            tokio::try_join!(
                async { listener.accept().await?.unwrap().handshake().await },
                connector.connect(address, "localhost", &metadata)
            )
        }))
        .await;
    let elapsed = start.elapsed();
    if matches!(impairment, Impairment::Drop(_)) {
        assert_eq!(path.dropped, 1);
    }
    let sessions = result.expect("session handshake exceeded 5 s");
    if matches!(impairment, Impairment::Reorder(_)) {
        assert!(path.held_delivered);
        assert!(path.delivered_before_held > 0);
    }
    if let Err(error) = &sessions {
        assert!(
            !crypto_buffer_exceeded(error),
            "CRYPTO_BUFFER_EXCEEDED: {error:?}"
        );
    }
    let (server, (agent, _incoming)) = sessions.unwrap();
    assert_eq!(server.peer_certificates().unwrap().chain().len(), 2);
    assert_eq!(agent.peer_certificates().unwrap().chain().len(), 2);
    if impairment == Impairment::None {
        let tls_completed = *clock.completed.get().unwrap() - start;
        eprintln!(
            "lossless first ML-DSA-87 session: {elapsed:?}; {} observed round trips in {} client flights \
             (20 ms idle gap); server verified client Finished: {tls_completed:?}; \
             remaining session establishment: {:?}",
            path.completed_round_trips.len(),
            path.client_flights,
            elapsed.checked_sub(tls_completed).unwrap(),
        );
    }
}

/// Independent of oinq and this crate's transport options, even after upgrades.
fn quinn_defaults() -> Arc<quinn::TransportConfig> {
    // quinn-proto 0.11.19 defaults, deliberately frozen for the reproduction.
    let mut transport = quinn::TransportConfig::default();
    let mut cubic = quinn::congestion::CubicConfig::default();
    cubic.initial_window(12_000);
    transport
        .crypto_buffer_size(16 * 1024)
        .congestion_controller_factory(Arc::new(cubic));
    Arc::new(transport)
}

async fn direct_loss(algorithm: &'static SignatureAlgorithm) {
    let (server_tls, client_tls, _clock) = tls(algorithm);
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from((*server_tls).clone()).unwrap(),
    ));
    server_config.transport_config(quinn_defaults());
    let server = quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let mut client_config = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from((*client_tls).clone()).unwrap(),
    ));
    client_config.transport_config(quinn_defaults());
    client.set_default_client_config(client_config);
    let mut path = Path::new(
        client.local_addr().unwrap(),
        server.local_addr().unwrap(),
        Impairment::Drop(1),
    );
    let address = path.address();
    let result = path
        .run(tokio::time::timeout(DEADLINE, async {
            tokio::try_join!(
                async { server.accept().await.unwrap().await },
                client.connect(address, "localhost").unwrap()
            )
        }))
        .await;
    assert_eq!(path.dropped, 1);
    let (server_connection, client_connection) = result
        .expect("QUIC handshake exceeded 5 s")
        .expect("QUIC handshake failed");
    for connection in [&server_connection, &client_connection] {
        let identity = connection
            .peer_identity()
            .unwrap()
            .downcast::<Vec<CertificateDer<'static>>>()
            .unwrap();
        assert_eq!(identity.len(), 2);
    }
    server.close(0_u32.into(), b"test complete");
    client.close(0_u32.into(), b"test complete");
}

#[tokio::test]
async fn ml_dsa_lossless_session() {
    session(Impairment::None).await;
}

#[tokio::test]
async fn ml_dsa_reordered_session() {
    session(Impairment::Reorder(1)).await;
}

#[tokio::test]
async fn ml_dsa_first_server_datagram_loss_session() {
    session(Impairment::Drop(1)).await;
}

/// Reproduces `https://github.com/quinn-rs/quinn/issues/3091`; fixed by quinn PR 3092.
#[tokio::test]
#[ignore = "quinn first-server-datagram loss deadlock; remove when taking a quinn-proto release with the fix (quinn PR 3092)"]
async fn ml_dsa_first_server_datagram_loss() {
    direct_loss(&rcgen::PKCS_ML_DSA_87).await;
}

#[tokio::test]
async fn small_chain_first_server_datagram_loss() {
    direct_loss(&rcgen::PKCS_ECDSA_P256_SHA256).await;
}
