//! Community ID v1 flow hashing.
//!
//! See the [specification](https://github.com/corelight/community-id-spec).

use std::net::IpAddr;

use base64::{Engine, prelude::BASE64_STANDARD};
use sha1::{Digest, Sha1};

use super::RawEventBody;

const VERSION_PREFIX: &str = "1:";

const PROTO_ICMP: u8 = 1;
const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;
const PROTO_ICMPV6: u8 = 58;
const PROTO_SCTP: u8 = 132;

/// `ICMPv4` message types that are each other's counterpart.
const ICMP_COUNTERPARTS: [(u16, u16); 5] = [(0, 8), (9, 10), (13, 14), (15, 16), (17, 18)];

/// `ICMPv6` message types that are each other's counterpart.
const ICMPV6_COUNTERPARTS: [(u16, u16); 6] = [
    (128, 129),
    (130, 131),
    (133, 134),
    (135, 136),
    (139, 140),
    (144, 145),
];

/// Returns the [Community ID v1] of a flow for the given seed.
///
/// The result equals that of giganto-client's `ingest::network::community_id`.
/// Swapping the two endpoints gives the same ID, except for the ICMP types
/// without a counterpart described below.
///
/// When `proto` is 1 (`ICMPv4`) or 58 (`ICMPv6`), `orig_port` is the ICMP type
/// and `resp_port` the ICMP code. A type that has a counterpart, such as echo
/// request and echo reply, is hashed with that counterpart in place of the
/// code, so a pair that is already mapped to (type, counterpart) gives the
/// same ID. Any other type is hashed with its code, and its endpoints are not
/// reordered.
///
/// The ports enter the hash only when `proto` is TCP (6), UDP (17), SCTP
/// (132), `ICMPv4` or `ICMPv6`. For any other protocol they are ignored.
///
/// [Community ID v1]: https://github.com/corelight/community-id-spec
#[must_use]
pub fn community_id(
    orig_addr: IpAddr,
    orig_port: u16,
    resp_addr: IpAddr,
    resp_port: u16,
    proto: u8,
    seed: u16,
) -> String {
    let (ports, one_way) = match proto {
        PROTO_ICMP | PROTO_ICMPV6 => match icmp_counterpart(proto, orig_port) {
            Some(counterpart) => (Some((orig_port, counterpart)), false),
            None => (Some((orig_port, resp_port)), true),
        },
        PROTO_TCP | PROTO_UDP | PROTO_SCTP => (Some((orig_port, resp_port)), false),
        _ => (None, false),
    };
    let orig = (orig_addr, ports.map(|(port, _)| port));
    let resp = (resp_addr, ports.map(|(_, port)| port));
    // Addresses of one family compare as their network-order bytes do.
    let (first, second) = if one_way || orig <= resp {
        (orig, resp)
    } else {
        (resp, orig)
    };

    let mut hasher = Sha1::new();
    hasher.update(seed.to_be_bytes());
    for (addr, _) in [first, second] {
        match addr {
            IpAddr::V4(addr) => hasher.update(addr.octets()),
            IpAddr::V6(addr) => hasher.update(addr.octets()),
        }
    }
    // The protocol is followed by one byte of padding.
    hasher.update([proto, 0]);
    for port in [first.1, second.1].into_iter().flatten() {
        hasher.update(port.to_be_bytes());
    }

    let mut id = VERSION_PREFIX.to_string();
    BASE64_STANDARD.encode_string(hasher.finalize(), &mut id);
    id
}

/// Returns the ICMP type that answers, or is answered by, the given type.
fn icmp_counterpart(proto: u8, icmp_type: u16) -> Option<u16> {
    let pairs: &[(u16, u16)] = if proto == PROTO_ICMP {
        &ICMP_COUNTERPARTS
    } else {
        &ICMPV6_COUNTERPARTS
    };
    pairs.iter().find_map(|&(a, b)| {
        if icmp_type == a {
            Some(b)
        } else if icmp_type == b {
            Some(a)
        } else {
            None
        }
    })
}

impl RawEventBody {
    /// Returns the body's [Community ID v1] for the given seed, or `None` for
    /// a body that has no ID: `Arp`, which is not carried over IP, and every
    /// body that is not one of the network bodies.
    ///
    /// The ID is computed on each call by [`community_id`]; no message carries
    /// it.
    ///
    /// [Community ID v1]: https://github.com/corelight/community-id-spec
    #[must_use]
    pub fn community_id(&self, seed: u16) -> Option<String> {
        /// Computes the ID of a body with addresses, ports and a protocol.
        macro_rules! flow {
            ($body:ident) => {
                community_id(
                    $body.orig_addr,
                    $body.orig_port,
                    $body.resp_addr,
                    $body.resp_port,
                    $body.proto,
                    seed,
                )
            };
        }

        // No wildcard, so that a variant added later must be placed here.
        let id = match self {
            Self::Conn(body) => flow!(body),
            Self::Dns(body) => flow!(body),
            Self::Http(body) => flow!(body),
            Self::Rdp(body) => flow!(body),
            Self::Smtp(body) => flow!(body),
            Self::Ntlm(body) => flow!(body),
            Self::Kerberos(body) => flow!(body),
            Self::Ssh(body) => flow!(body),
            Self::DceRpc(body) => flow!(body),
            Self::Ftp(body) => flow!(body),
            Self::Mqtt(body) => flow!(body),
            Self::Ldap(body) => flow!(body),
            Self::Tls(body) => flow!(body),
            Self::Smb(body) => flow!(body),
            Self::Nfs(body) => flow!(body),
            Self::Bootp(body) => flow!(body),
            Self::Dhcp(body) => flow!(body),
            Self::Radius(body) => flow!(body),
            Self::MalformedDns(body) => flow!(body),
            Self::Icmp(body) => community_id(
                body.orig_addr,
                u16::from(body.icmp_type),
                body.resp_addr,
                u16::from(body.icmp_code),
                body.proto,
                seed,
            ),
            Self::Arp(_)
            | Self::ProcessCreate(_)
            | Self::FileCreateTime(_)
            | Self::NetworkConnect(_)
            | Self::ProcessTerminate(_)
            | Self::ImageLoad(_)
            | Self::FileCreate(_)
            | Self::RegistryValueSet(_)
            | Self::RegistryKeyRename(_)
            | Self::FileCreateStreamHash(_)
            | Self::PipeEvent(_)
            | Self::DnsQuery(_)
            | Self::FileDelete(_)
            | Self::ProcessTamper(_)
            | Self::FileDeleteDetected(_)
            | Self::Netflow5(_)
            | Self::Netflow9(_)
            | Self::DriverLoad(_)
            | Self::CreateRemoteThread(_)
            | Self::RawAccessRead(_)
            | Self::ProcessAccess(_)
            | Self::RegistryObjectAddDel(_)
            | Self::WindowsEventLog(_)
            | Self::Journald(_)
            | Self::Auditd(_)
            | Self::SysmonServiceStateChange(_)
            | Self::SysmonConfigChange(_)
            | Self::SysmonError(_)
            | Self::Amsi(_)
            | Self::Etw(_)
            | Self::EndpointVerdict(_)
            | Self::MacosProcessExec(_)
            | Self::MacosProcessExit(_)
            | Self::MacosFile(_)
            | Self::MacosNetwork(_)
            | Self::MacosEvent(_) => return None,
        };
        Some(id)
    }
}

#[cfg(test)]
mod tests {
    use giganto_client::ingest::network as g_network;
    use serde::{Serialize, de::DeserializeOwned};

    use super::super::raw_event::{
        self, Conn, Icmp,
        giganto_field_mapping::{
            DHCP_LEAVES_OUT, FTP_LEAVES_OUT, KERBEROS_LEAVES_OUT, RADIUS_LEAVES_OUT,
        },
        tests::{bodies, is_network, network_bodies},
    };
    use super::*;

    type Endpoint = (&'static str, u16);

    /// Every entry of the specification's `baseline_deflt.json` and
    /// `baseline_seed1.json`, in their order: protocol, source, destination,
    /// and the IDs for seeds 0 and 1.
    ///
    /// ICMP entries hold the (type, counterpart) pair in place of the ports.
    /// The RSVP entries (protocol 46) have no ports; they are 0 here.
    const BASELINES: [(u8, Endpoint, Endpoint, [&str; 2]); 23] = [
        (
            58,
            ("fe80::200:86ff:fe05:80da", 135),
            ("fe80::260:97ff:fe07:69ea", 136),
            [
                "1:dGHyGvjMfljg6Bppwm3bg0LO8TY=",
                "1:kHa1FhMYIT6Ym2Vm2AOtoOARDzY=",
            ],
        ),
        (
            58,
            ("fe80::260:97ff:fe07:69ea", 136),
            ("fe80::200:86ff:fe05:80da", 135),
            [
                "1:dGHyGvjMfljg6Bppwm3bg0LO8TY=",
                "1:kHa1FhMYIT6Ym2Vm2AOtoOARDzY=",
            ],
        ),
        (
            58,
            ("fe80::260:97ff:fe07:69ea", 135),
            ("fe80::200:86ff:fe05:80da", 136),
            [
                "1:zavyT/cezQr1fmImYCwYnMXbgck=",
                "1:2hSqmsDZ2kdcY9kbiUzOEBic0iM=",
            ],
        ),
        (
            58,
            ("fe80::200:86ff:fe05:80da", 136),
            ("fe80::260:97ff:fe07:69ea", 135),
            [
                "1:zavyT/cezQr1fmImYCwYnMXbgck=",
                "1:2hSqmsDZ2kdcY9kbiUzOEBic0iM=",
            ],
        ),
        (
            58,
            ("3ffe:501:1800:2345::2", 3),
            ("3ffe:507:0:1:200:86ff:fe05:80da", 0),
            [
                "1:2ObVBgIn28oZvibYZhZMBgh7WdQ=",
                "1:lVEtCZpYu84Xqaa++3lXFyuu2n4=",
            ],
        ),
        (
            58,
            ("3ffe:501:410:0:2c0:dfff:fe47:33e", 1),
            ("3ffe:507:0:1:200:86ff:fe05:80da", 4),
            [
                "1:hLZd0XGWojozrvxqE0dWB1iM6R0=",
                "1:W8MHwXpWzpoSTD+cGcaJr4u0ys8=",
            ],
        ),
        (
            58,
            ("3ffe:507:0:1:200:86ff:fe05:80da", 128),
            ("3ffe:501:0:1001::2", 129),
            [
                "1:+TW+HtLHvV1xnGhV1lv7XoJrqQg=",
                "1:GfZxjAkDk2MkegpBYHV6tadtFXQ=",
            ],
        ),
        (
            58,
            ("3ffe:501:0:1001::2", 129),
            ("3ffe:507:0:1:200:86ff:fe05:80da", 128),
            [
                "1:+TW+HtLHvV1xnGhV1lv7XoJrqQg=",
                "1:GfZxjAkDk2MkegpBYHV6tadtFXQ=",
            ],
        ),
        (
            58,
            ("fe80::200:86ff:fe05:80da", 133),
            ("ff02::2", 134),
            [
                "1:hO+sN4H+MG5MY/8hIrXPqc4ZQz0=",
                "1:L7Ka0ZMYu+J3bL4ulW2PrqyXNo8=",
            ],
        ),
        (
            58,
            ("fe80::260:97ff:fe07:69ea", 134),
            ("ff02::1", 133),
            [
                "1:pkvHqCL88/tg1k4cPigmZXUtL00=",
                "1:K/ee5UCqAMAQXDorP5nSa2CGLjc=",
            ],
        ),
        (
            1,
            ("192.168.0.89", 8),
            ("192.168.0.1", 0),
            [
                "1:X0snYXpgwiv9TZtqg64sgzUn6Dk=",
                "1:03g6IloqVBdcZlPyX8r0hgoE7kA=",
            ],
        ),
        (
            1,
            ("192.168.0.1", 0),
            ("192.168.0.89", 8),
            [
                "1:X0snYXpgwiv9TZtqg64sgzUn6Dk=",
                "1:03g6IloqVBdcZlPyX8r0hgoE7kA=",
            ],
        ),
        (
            1,
            ("10.0.0.1", 11),
            ("10.0.0.2", 0),
            [
                "1:YHxtAirCG//0OzkcVAukqKQN9xM=",
                "1:XjUibYHaafLQ3pxQeiMI8g25q20=",
            ],
        ),
        (
            6,
            ("2001:470:e5bf:dead:4957:2174:e82c:4887", 63_943),
            ("2607:f8b0:400c:c03::1a", 25),
            [
                "1:/qFaeAR+gFe1KYjMzVDsMv+wgU4=",
                "1:eJYTW6AOzFLlSUoESovMjnu7rMw=",
            ],
        ),
        (
            6,
            ("2607:f8b0:400c:c03::1a", 25),
            ("2001:470:e5bf:dead:4957:2174:e82c:4887", 63_943),
            [
                "1:/qFaeAR+gFe1KYjMzVDsMv+wgU4=",
                "1:eJYTW6AOzFLlSUoESovMjnu7rMw=",
            ],
        ),
        (
            132,
            ("192.168.170.8", 7),
            ("192.168.170.56", 7),
            [
                "1:MP2EtRCAUIZvTw6MxJHLV7N7JDs=",
                "1:5w3ZRjeKBzqT3zsaEECDGjUbYeg=",
            ],
        ),
        (
            132,
            ("192.168.170.56", 7),
            ("192.168.170.8", 7),
            [
                "1:MP2EtRCAUIZvTw6MxJHLV7N7JDs=",
                "1:5w3ZRjeKBzqT3zsaEECDGjUbYeg=",
            ],
        ),
        (
            6,
            ("128.232.110.120", 34_855),
            ("66.35.250.204", 80),
            [
                "1:LQU9qZlK+B5F3KDmev6m5PMibrg=",
                "1:3V71V58M3Ksw/yuFALMcW0LAHvc=",
            ],
        ),
        (
            6,
            ("66.35.250.204", 80),
            ("128.232.110.120", 34_855),
            [
                "1:LQU9qZlK+B5F3KDmev6m5PMibrg=",
                "1:3V71V58M3Ksw/yuFALMcW0LAHvc=",
            ],
        ),
        (
            17,
            ("192.168.1.52", 54_585),
            ("8.8.8.8", 53),
            [
                "1:d/FP5EW3wiY1vCndhwleRRKHowQ=",
                "1:Q9We8WO3piVF8yEQBNJF4uiSVrI=",
            ],
        ),
        (
            17,
            ("8.8.8.8", 53),
            ("192.168.1.52", 54_585),
            [
                "1:d/FP5EW3wiY1vCndhwleRRKHowQ=",
                "1:Q9We8WO3piVF8yEQBNJF4uiSVrI=",
            ],
        ),
        (
            46,
            ("10.1.12.1", 0),
            ("10.1.12.2", 0),
            [
                "1:KHlLkgoJW7ifUTyTSgyVfkFHzKw=",
                "1:rYir8gphR31noO9iDRQmF/BteEI=",
            ],
        ),
        (
            46,
            ("10.1.12.2", 0),
            ("10.1.12.1", 0),
            [
                "1:KHlLkgoJW7ifUTyTSgyVfkFHzKw=",
                "1:rYir8gphR31noO9iDRQmF/BteEI=",
            ],
        ),
    ];

    fn id(orig: Endpoint, resp: Endpoint, proto: u8, seed: u16) -> String {
        community_id(
            orig.0.parse().expect("test IP"),
            orig.1,
            resp.0.parse().expect("test IP"),
            resp.1,
            proto,
            seed,
        )
    }

    #[test]
    fn matches_every_reference_value() {
        for (proto, orig, resp, expected) in BASELINES {
            for (seed, expected) in (0..).zip(expected) {
                assert_eq!(id(orig, resp, proto, seed), expected, "{orig:?} {resp:?}");
            }
        }
        for proto in [
            PROTO_TCP,
            PROTO_UDP,
            PROTO_SCTP,
            46,
            PROTO_ICMP,
            PROTO_ICMPV6,
        ] {
            assert!(BASELINES.iter().any(|entry| entry.0 == proto), "{proto}");
        }
    }

    #[test]
    fn swapping_the_endpoints_keeps_the_id_unless_an_icmp_type_is_one_way() {
        for (proto, orig, resp, expected) in BASELINES {
            let one_way = matches!(proto, PROTO_ICMP | PROTO_ICMPV6)
                && icmp_counterpart(proto, orig.1) != Some(resp.1);
            for (seed, expected) in (0..).zip(expected) {
                assert_eq!(id(resp, orig, proto, seed) == expected, !one_way);
            }
        }
        // The ports decide when the addresses are equal.
        let (a, b) = (("192.0.2.1", 1000), ("192.0.2.1", 2000));
        assert_eq!(id(a, b, PROTO_TCP, 0), id(b, a, PROTO_TCP, 0));
    }

    #[test]
    fn icmp_types_with_a_counterpart_ignore_the_code() {
        let (orig, resp) = ("2001:db8::1", "2001:db8::2");
        for (proto, pairs) in [
            (PROTO_ICMP, &ICMP_COUNTERPARTS[..]),
            (PROTO_ICMPV6, &ICMPV6_COUNTERPARTS[..]),
        ] {
            for &(a, b) in pairs {
                let mapped = id((orig, a), (resp, b), proto, 0);
                // The type alone decides the mapping.
                for code in [0, 1] {
                    assert_eq!(id((orig, a), (resp, code), proto, 0), mapped);
                }
                // The answer travels in the opposite direction.
                assert_eq!(id((resp, b), (orig, 0), proto, 0), mapped);
            }
        }
    }

    #[test]
    fn icmp_types_without_a_counterpart_keep_code_and_direction() {
        let (orig, resp) = ("192.0.2.2", "192.0.2.1");
        // ICMPv6 types have no counterpart in ICMPv4 and vice versa.
        for (proto, icmp_type) in [(1, 3), (1, 128), (58, 1), (58, 8)] {
            let unmapped = id((orig, icmp_type), (resp, 0), proto, 0);
            assert_ne!(id((orig, icmp_type), (resp, 1), proto, 0), unmapped);
            assert_ne!(id((resp, icmp_type), (orig, 0), proto, 0), unmapped);
        }
    }

    #[test]
    fn protocols_without_ports_ignore_them() {
        let (orig, resp) = ("10.1.12.1", "10.1.12.2");
        let expected = id((orig, 0), (resp, 0), 46, 1);
        assert_eq!(id((orig, 7), (resp, 9), 46, 1), expected);
        assert_eq!(id((resp, 9), (orig, 7), 46, 1), expected);
        assert_ne!(id((orig, 0), (resp, 0), 47, 1), expected);
    }

    /// Returns the ID giganto-client gives for the same record, read from the
    /// JSON of `copy` with the fields it leaves out in front.
    fn upstream_id<G>(copy: &impl Serialize, left_out: &str, seed: u16) -> Option<String>
    where
        G: DeserializeOwned + g_network::CommunityId,
    {
        let json = serde_json::to_string(copy).expect("serializes");
        let separator = if left_out.is_empty() { "" } else { "," };
        let json = json.replacen('{', &format!("{{{left_out}{separator}"), 1);
        serde_json::from_str::<G>(&json)
            .expect("giganto-client reads the copy")
            .community_id(seed)
    }

    /// Returns the ID giganto-client gives for the record a network body
    /// copies.
    fn upstream_body_id(body: &RawEventBody, seed: u16) -> Option<String> {
        match body {
            RawEventBody::Conn(body) => upstream_id::<g_network::Conn>(body, "", seed),
            RawEventBody::Dns(body) => upstream_id::<g_network::Dns>(body, "", seed),
            RawEventBody::MalformedDns(body) => {
                upstream_id::<g_network::MalformedDns>(body, "", seed)
            }
            RawEventBody::Http(body) => upstream_id::<g_network::Http>(body, "", seed),
            RawEventBody::Rdp(body) => upstream_id::<g_network::Rdp>(body, "", seed),
            RawEventBody::Smtp(body) => upstream_id::<g_network::Smtp>(body, "", seed),
            RawEventBody::Ntlm(body) => upstream_id::<g_network::Ntlm>(body, "", seed),
            RawEventBody::Kerberos(body) => {
                upstream_id::<g_network::Kerberos>(body, KERBEROS_LEAVES_OUT, seed)
            }
            RawEventBody::Ssh(body) => upstream_id::<g_network::Ssh>(body, "", seed),
            RawEventBody::DceRpc(body) => upstream_id::<g_network::DceRpc>(body, "", seed),
            RawEventBody::Ftp(body) => upstream_id::<g_network::Ftp>(body, FTP_LEAVES_OUT, seed),
            RawEventBody::Mqtt(body) => upstream_id::<g_network::Mqtt>(body, "", seed),
            RawEventBody::Ldap(body) => upstream_id::<g_network::Ldap>(body, "", seed),
            RawEventBody::Tls(body) => upstream_id::<g_network::Tls>(body, "", seed),
            RawEventBody::Smb(body) => upstream_id::<g_network::Smb>(body, "", seed),
            RawEventBody::Nfs(body) => upstream_id::<g_network::Nfs>(body, "", seed),
            RawEventBody::Bootp(body) => upstream_id::<g_network::Bootp>(body, "", seed),
            RawEventBody::Dhcp(body) => upstream_id::<g_network::Dhcp>(body, DHCP_LEAVES_OUT, seed),
            RawEventBody::Radius(body) => {
                upstream_id::<g_network::Radius>(body, RADIUS_LEAVES_OUT, seed)
            }
            RawEventBody::Icmp(body) => upstream_id::<g_network::Icmp>(body, "", seed),
            RawEventBody::Arp(body) => upstream_id::<g_network::Arp>(body, "", seed),
            _ => unreachable!("only network bodies have a record in giganto-client's network"),
        }
    }

    /// Returns `body` with its endpoints exchanged, or `None` when it has no
    /// ports: `Icmp` and `Arp`, and every body that is not a network body.
    fn reversed(mut body: RawEventBody) -> Option<RawEventBody> {
        macro_rules! swap {
            ($($kind:ident)*) => {
                match &mut body {
                    $(RawEventBody::$kind(body) => {
                        std::mem::swap(&mut body.orig_addr, &mut body.resp_addr);
                        std::mem::swap(&mut body.orig_port, &mut body.resp_port);
                    })*
                    _ => return None,
                }
            };
        }
        swap!(Conn Dns MalformedDns Http Rdp Smtp Ntlm Kerberos Ssh DceRpc Ftp Mqtt Ldap Tls Smb
            Nfs Bootp Dhcp Radius);
        Some(body)
    }

    #[test]
    fn network_bodies_give_the_id_of_giganto_client_in_both_directions() {
        let mut with_id = 0;
        let mut both_directions = 0;
        for body in network_bodies() {
            for seed in [0, 1, u16::MAX] {
                let id = body.community_id(seed);
                assert_eq!(id, upstream_body_id(&body, seed), "{body:?}");
                assert_eq!(
                    id.is_none(),
                    matches!(body, RawEventBody::Arp(_)),
                    "{body:?}"
                );
                if let Some(reversed) = reversed(body.clone()) {
                    assert_ne!(reversed, body);
                    assert_eq!(reversed.community_id(seed), id, "{body:?}");
                    assert_eq!(upstream_body_id(&reversed, seed), id, "{body:?}");
                }
            }
            with_id += usize::from(body.community_id(0).is_some());
            both_directions += usize::from(reversed(body).is_some());
        }
        assert_eq!(with_id, 20);
        assert_eq!(both_directions, 19);
    }

    #[test]
    fn bodies_that_are_not_network_bodies_have_no_id() {
        let mut checked = 0;
        for body in bodies() {
            if !is_network(&body) {
                assert_eq!(body.community_id(0), None, "{body:?}");
                checked += 1;
            }
        }
        assert_eq!(checked, 35);
    }

    fn icmp(orig: &str, resp: &str, proto: u8, icmp_type: u8, icmp_code: u8) -> RawEventBody {
        RawEventBody::Icmp(Icmp {
            orig_addr: orig.parse().expect("test IP"),
            resp_addr: resp.parse().expect("test IP"),
            proto,
            start_time: 0,
            duration: 0,
            orig_pkts: 1,
            resp_pkts: 0,
            orig_l2_bytes: 64,
            resp_l2_bytes: 0,
            icmp_type,
            icmp_code,
            id: 0,
            seq_num: 0,
            data_len: 0,
            payload: Vec::new(),
            origin: raw_event::CaptureOrigin::default(),
        })
    }

    fn conn(orig: Endpoint, resp: Endpoint, proto: u8) -> RawEventBody {
        let body = bodies()
            .into_iter()
            .find_map(|body| match body {
                RawEventBody::Conn(conn) => Some(conn),
                _ => None,
            })
            .expect("bodies() has a Conn body");
        RawEventBody::Conn(Conn {
            orig_addr: orig.0.parse().expect("test IP"),
            orig_port: orig.1,
            resp_addr: resp.0.parse().expect("test IP"),
            resp_port: resp.1,
            proto,
            ..body
        })
    }

    #[test]
    fn icmp_bodies_map_the_type_and_equal_a_conn_with_the_same_type_and_code() {
        for (proto, a, b, request, reply, one_way) in [
            (1, "192.168.0.89", "192.168.0.1", 8, 0, (3, 1)),
            (58, "2001:db8::1", "2001:db8::2", 128, 129, (1, 4)),
        ] {
            let id = |body: &RawEventBody| {
                let id = body.community_id(1);
                assert!(id.is_some());
                assert_eq!(id, upstream_body_id(body, 1), "{body:?}");
                id
            };
            // A type with a counterpart, and its answer.
            let echo = icmp(a, b, proto, request, 0);
            assert_eq!(id(&echo), id(&icmp(b, a, proto, reply, 0)));
            // A type without one keeps its direction and code.
            let (icmp_type, code) = one_way;
            let unreachable = icmp(a, b, proto, icmp_type, code);
            assert_ne!(id(&unreachable), id(&icmp(b, a, proto, icmp_type, code)));
            assert_ne!(
                id(&unreachable),
                id(&icmp(a, b, proto, icmp_type, code + 1))
            );

            for (icmp_type, code) in [(request, 0), one_way] {
                let ports = (u16::from(icmp_type), u16::from(code));
                assert_eq!(
                    id(&conn((a, ports.0), (b, ports.1), proto)),
                    id(&icmp(a, b, proto, icmp_type, code))
                );
            }
        }
        // The specification's entry for this echo request.
        assert_eq!(
            icmp("192.168.0.89", "192.168.0.1", 1, 8, 0)
                .community_id(0)
                .as_deref(),
            Some("1:X0snYXpgwiv9TZtqg64sgzUn6Dk=")
        );
    }

    #[test]
    fn conn_of_a_protocol_without_ports_ignores_them() {
        let expected = Some("1:KHlLkgoJW7ifUTyTSgyVfkFHzKw=".to_string());
        for (orig_port, resp_port) in [(0, 0), (7, 9), (u16::MAX, 1)] {
            let body = conn(("10.1.12.1", orig_port), ("10.1.12.2", resp_port), 46);
            assert_eq!(body.community_id(0), expected);
            assert_eq!(upstream_body_id(&body, 0), expected);
        }
    }
}
