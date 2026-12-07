//! The IKEv2 server's sessions, driven by a client built from `ryke`'s
//! initiator: the handshake, the packets, retransmissions, and what ends a
//! session.

mod common;

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use common::ikev2::{CERT, HUB, IPV4, KEY, Phone, SERVER, peer_spi};
use ryke::ikev2::auth::{initiator_signed_octets, psk_auth};
use ryke::ikev2::exchange::{CompletedSaInit, default_offer};
use ryke::ikev2::fragment::{build_fragments, reassemble};
use ryke::ikev2::ike_auth::{AuthConfig, initiator_auth_request};
use ryke::ikev2::informational::build_informational;
use ryke::ikev2::message::{
    ExchangeType, Flags, IkeHeader, PayloadType, encode_payload_chain, first_payload_type, payloads,
};
use ryke::ikev2::mschapv2::derive_msk;
use ryke::ikev2::payload::{
    Authentication, Delete, KeyExchange, Notify, SecurityAssociation, auth_method, notify_type,
    protocol_id,
};
use ryke::ikev2::rekey::{build_rekey_request, initiator_complete_rekey};
use ryke::ikev2::sign::SigningKey;
use ryke::ikev2::sk::{IV_LEN, build_encrypted, open_encrypted};
use ryke::{EapEvent, Identification, Role, SeedEntropy, ServerVerify, crypto::DhGroup};
use svpn::ikev2::server::Config;
use svpn::ikev2::{Addresses, Datagram, Event, Server};
use svpn::packet::internet_checksum;

/// The network the clients get their addresses from.
const CLIENTS: &str = "10.78.0.0/24";
const DNS: Ipv4Addr = Ipv4Addr::new(192, 168, 0, 1);
const INTERNET: Ipv4Addr = Ipv4Addr::new(8, 8, 8, 8);
/// The port the first client flow shows on the hub's address.
const FIRST_PORT: u16 = 20_000;
const SECOND: Duration = Duration::from_secs(1);

fn addr(bytes: [u8; 4]) -> Ipv4Addr {
    Ipv4Addr::from(bytes)
}

fn addresses() -> Addresses {
    Addresses::new(svpn::sticky::IpNet::parse(CLIENTS).unwrap()).unwrap()
}

fn config(users: &[(&str, &str)], chain: usize) -> Config {
    Config {
        identity: Identification::fqdn(SERVER),
        chain: vec![CERT.to_vec(); chain],
        key: SigningKey::ecdsa_p256_from_pkcs8_der(KEY).unwrap(),
        users: users
            .iter()
            .map(|(name, password)| (name.as_bytes().to_vec(), password.to_string()))
            .collect::<HashMap<_, _>>(),
        addresses: addresses(),
        dns: vec![DNS],
        hub: HUB,
    }
}

fn server(users: &[(&str, &str)], chain: usize) -> Server {
    Server::new(config(users, chain))
}

fn trust() -> ServerVerify {
    ServerVerify::TrustedCas {
        cas: vec![CERT.to_vec()],
        expected_dns: SERVER.to_owned(),
        now_unix: 1_800_000_000,
    }
}

fn wrapped(message: &[u8]) -> Vec<u8> {
    ryke::ikev2::natt::wrap_ike_4500(message)
}

/// The IKE message of a datagram, the marker of UDP 4500 off.
fn message_of(datagram: &Datagram) -> Vec<u8> {
    if datagram.port == 4500 {
        datagram.bytes[4..].to_vec()
    } else {
        datagram.bytes.clone()
    }
}

/// One message of the phone's, behind the marker, from the phone's address.
fn ask(server: &mut Server, phone: &Phone, message: &[u8], now: Instant) -> Vec<Datagram> {
    server.handle(phone.address, 4500, &wrapped(message), now)
}

/// Run `IKE_SA_INIT`.
fn sa_init(server: &mut Server, phone: &mut Phone, now: Instant) -> Vec<u8> {
    let request = phone.sa_init();
    let datagrams = server.handle(phone.port_500(), 500, &request, now);
    assert_eq!(datagrams.len(), 1);
    assert_eq!(
        (datagrams[0].to, datagrams[0].port),
        (phone.port_500(), 500)
    );
    phone.sa_init_done(&request, &datagrams[0].bytes);
    datagrams[0].bytes.clone()
}

/// Run the whole exchange up to the ESP SA: the events the server raised on
/// the way, and the server's last `IKE_AUTH` datagrams.
fn connect(
    server: &mut Server,
    phone: &mut Phone,
    user: &str,
    password: &str,
    verify: ServerVerify,
    now: Instant,
) -> (Vec<Event>, Vec<Datagram>) {
    sa_init(server, phone, now);
    let message = phone.auth_start(user, password, verify);
    let answer = finish(server, phone, message, now);
    (server.events(), answer)
}

/// Take the phone through its EAP exchange from its first `IKE_AUTH`
/// message on: the server's last datagrams.
fn finish(
    server: &mut Server,
    phone: &mut Phone,
    mut message: Vec<u8>,
    now: Instant,
) -> Vec<Datagram> {
    let mut answer = Vec::new();
    loop {
        let datagrams = ask(server, phone, &message, now);
        if datagrams.is_empty() {
            break;
        }
        answer = datagrams;
        let response = message_of(&answer[0]);
        // The next request of the phone's is numbered after this answer.
        phone.next_id = IkeHeader::parse(&response).unwrap().message_id + 1;
        match phone.auth_reply(&response) {
            EapEvent::Reply(next) => message = next,
            EapEvent::Established(_) => {
                phone.child_from(&response);
                break;
            }
            EapEvent::Failed(_) => break,
        }
    }
    answer
}

/// An echo reply the way the hub's router writes it to the hub's address.
fn echo_reply(id: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
    let mut reply = svpn::packet::icmp_echo_request(INTERNET, HUB, id, seq, payload);
    reply[20] = 0;
    reply[22..24].fill(0);
    let checksum = internet_checksum(&reply[20..]);
    reply[22..24].copy_from_slice(&checksum.to_be_bytes());
    reply
}

/// The payloads of an encrypted message of the server's, decrypted.
fn opened(response: &[u8], sa: &CompletedSaInit) -> Vec<(PayloadType, Vec<u8>)> {
    let (first, inner) = open_encrypted(response, &sa.peer_cipher().unwrap()).unwrap();
    payloads(first, &inner)
        .map(|payload| {
            let payload = payload.unwrap();
            (payload.payload_type, payload.data.to_vec())
        })
        .collect()
}

fn connected(events: &[Event]) -> (usize, Ipv4Addr, String) {
    let found: Vec<_> = events
        .iter()
        .filter_map(|event| match event {
            Event::Connected {
                session,
                address,
                user,
            } => Some((*session, *address, user.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(found.len(), 1, "one Connected event in {events:?}");
    found[0].clone()
}

fn sa(phone: &Phone) -> CompletedSaInit {
    phone.sa.clone().unwrap()
}

fn informational(phone: &Phone, message_id: u32, inner: Vec<(PayloadType, Vec<u8>)>) -> Vec<u8> {
    build_informational(&sa(phone), message_id, false, &inner, &[7u8; IV_LEN]).unwrap()
}

fn auth_message(phone: &Phone, message_id: u32, inner: Vec<(PayloadType, Vec<u8>)>) -> Vec<u8> {
    let sa = sa(phone);
    let header = IkeHeader {
        initiator_spi: sa.spi_i,
        responder_spi: sa.spi_r,
        next_payload: PayloadType::NoNext,
        major_version: 2,
        minor_version: 0,
        exchange_type: ExchangeType::IkeAuth,
        flags: Flags {
            initiator: true,
            version: false,
            response: false,
        },
        message_id,
        length: 0,
    };
    build_encrypted(
        header,
        first_payload_type(&inner),
        &encode_payload_chain(&inner),
        &sa.our_cipher().unwrap(),
        &[7u8; IV_LEN],
    )
    .unwrap()
}

// ── the handshake ──

#[test]
fn a_phone_connects_against_the_certificate_and_carries_packets() {
    let now = Instant::now();
    let mut server = server(&[("dmitry", "secret")], 1);
    let mut phone = Phone::new([203, 0, 113, 7], 1);

    let (events, answer) = connect(&mut server, &mut phone, "dmitry", "secret", trust(), now);
    let (session, address, user) = connected(&events);
    assert_eq!(
        (session, address, user.as_str()),
        (0, addr([10, 78, 0, 1]), "dmitry")
    );
    assert_eq!(server.clients(), vec![(0, address, "dmitry")]);
    assert_eq!(server.addresses_taken(), 1);
    // Every answer came to the phone through UDP 4500.
    assert!(
        answer
            .iter()
            .all(|datagram| datagram.to == phone.address && datagram.port == 4500)
    );
    // The last answer carries the address and the resolver the phone was given.
    let last = message_of(&answer[0]);
    let inner = opened(&last, &sa(&phone));
    let configuration = inner
        .iter()
        .find(|(kind, _)| *kind == PayloadType::Configuration)
        .map(|(_, data)| ryke::ikev2::payload::Configuration::parse(data).unwrap())
        .unwrap();
    assert_eq!(configuration.assigned_ipv4(), Some(address));
    // The server's SPI is the one the phone sends to.
    assert_eq!(
        peer_spi(&last, &sa(&phone)),
        Some(phone.child.as_ref().unwrap().outbound.spi())
    );

    // The phone's ping, in ESP as the phone sends it: no marker.
    let ping = svpn::packet::icmp_echo_request(address, INTERNET, 7, 1, b"ping");
    let esp = phone.esp(&ping, IPV4);
    assert_ne!(&esp[..4], &[0, 0, 0, 0]);
    assert!(server.handle(phone.address, 4500, &esp, now).is_empty());
    let events = server.events();
    let [Event::Packet(packet)] = &events[..] else {
        panic!("one packet for the hub, got {events:?}");
    };
    let parsed = svpn::packet::parse(packet, true).unwrap();
    assert!(parsed.flow.valid_for(HUB));
    assert_eq!(
        (
            parsed.flow.protocol,
            parsed.flow.source,
            parsed.flow.source_port
        ),
        (1, HUB, FIRST_PORT)
    );
    assert_eq!(parsed.flow.destination, INTERNET);
    assert_eq!(
        &packet[24..26],
        &FIRST_PORT.to_be_bytes(),
        "the echo id is our port"
    );
    assert_eq!(&packet[28..], b"ping");

    // The hub's answer to the hub's address goes back into the tunnel.
    let datagram = server
        .returns(&echo_reply(FIRST_PORT, 1, b"ping"), now)
        .unwrap();
    assert_eq!((datagram.to, datagram.port), (phone.address, 4500));
    let (inner, next_header) = phone.open(&datagram.bytes);
    assert_eq!(next_header, 4);
    assert_eq!(&inner[16..20], &address.octets());
    assert_eq!(inner[20], 0, "an echo reply");
    assert_eq!(&inner[24..26], &7u16.to_be_bytes(), "the phone's id again");
    assert_eq!(&inner[28..], b"ping");
    // An answer to a port that is nobody's is left alone.
    assert!(
        server
            .returns(&echo_reply(FIRST_PORT + 1, 1, b"ping"), now)
            .is_none()
    );
    let stats = &server.stats;
    assert_eq!(
        (
            stats.connected.load(Ordering::Relaxed),
            stats.refused.load(Ordering::Relaxed),
            stats.packets_in.load(Ordering::Relaxed),
            stats.packets_out.load(Ordering::Relaxed),
        ),
        (1, 0, 1, 1)
    );
}

#[test]
fn every_dns_server_reaches_the_phone() {
    let now = Instant::now();
    let dns = vec![
        addr([192, 168, 0, 1]),
        addr([1, 1, 1, 1]),
        addr([8, 8, 8, 8]),
    ];
    let mut server = Server::new(Config {
        dns: dns.clone(),
        ..config(&[("dmitry", "secret")], 1)
    });
    let mut phone = Phone::new([203, 0, 113, 7], 1);
    let (_, answer) = connect(&mut server, &mut phone, "dmitry", "secret", trust(), now);
    // One DNS attribute for each server, in the order of the configuration.
    let inner = opened(&message_of(&answer[0]), &sa(&phone));
    let configuration = inner
        .iter()
        .find(|(kind, _)| *kind == PayloadType::Configuration)
        .map(|(_, data)| ryke::ikev2::payload::Configuration::parse(data).unwrap())
        .unwrap();
    assert_eq!(configuration.dns_servers(), dns);
}

#[test]
fn a_wrong_password_or_an_unknown_name_is_refused_and_the_address_goes_free() {
    let now = Instant::now();
    for (name, password) in [("dmitry", "wrong"), ("nobody", "secret")] {
        let mut server = server(&[("dmitry", "secret")], 1);
        let mut phone = Phone::new([203, 0, 113, 7], 2);
        let (events, answer) = connect(&mut server, &mut phone, name, password, trust(), now);
        assert!(events.is_empty(), "nobody connected");
        assert!(server.clients().is_empty());
        assert!(phone.child.is_none());
        // The phone is told: the last answer says EAP-Failure.
        let inner = opened(&message_of(&answer[0]), &sa(&phone));
        assert!(inner.iter().any(|(kind, _)| *kind == PayloadType::Eap));
        assert_eq!(server.stats.refused.load(Ordering::Relaxed), 1);
        // A failed EAP exchange never took an address; refusal state is
        // kept for retransmissions and then forgotten.
        assert_eq!(server.addresses_taken(), 0);
        assert!(server.tick(now + Duration::from_secs(31)).is_empty());
        assert_eq!(server.addresses_taken(), 0);
        // The next phone gets the first address.
        let mut next = Phone::new([203, 0, 113, 8], 3);
        let (events, _) = connect(&mut server, &mut next, "dmitry", "secret", trust(), now);
        assert_eq!(connected(&events).1, addr([10, 78, 0, 1]));
    }
}

#[test]
fn addresses_are_leased_only_after_eap_success() {
    let now = Instant::now();
    let mut cfg = config(&[("dmitry", "secret")], 1);
    cfg.addresses = Addresses::new(svpn::sticky::IpNet::parse("10.78.0.0/29").unwrap()).unwrap();
    let mut server = Server::new(cfg);

    // Six unauthenticated IKE_AUTH starts reserve nothing, even in a /29.
    for index in 0..6 {
        let mut phone = Phone::new([203, 0, 113, index + 1], u64::from(index + 1));
        sa_init(&mut server, &mut phone, now);
        let first = phone.auth_start("nobody", "wrong", trust());
        assert!(!ask(&mut server, &phone, &first, now).is_empty());
        assert_eq!(server.addresses_taken(), 0);
        assert!(server.clients().is_empty());
    }

    // Successful EAP exchanges get distinct addresses, now all six are taken.
    let mut leased = Vec::new();
    for index in 0..6 {
        let mut phone = Phone::new([203, 0, 113, 10 + index], u64::from(10 + index));
        let (events, _) = connect(&mut server, &mut phone, "dmitry", "secret", trust(), now);
        leased.push(connected(&events).1);
        assert_eq!(server.addresses_taken(), usize::from(index) + 1);
    }
    let expected: Vec<Ipv4Addr> = (1..=6).map(|last| addr([10, 78, 0, last])).collect();
    assert_eq!(leased, expected);

    // A seventh authenticated client gets a refusal, not somebody's address.
    let mut extra = Phone::new([203, 0, 113, 16], 16);
    let (events, answer) = connect(&mut server, &mut extra, "dmitry", "secret", trust(), now);
    assert!(events.is_empty());
    assert_eq!(answer.len(), 1);
    assert_eq!(server.clients().len(), 6);
    assert_eq!(server.addresses_taken(), 6);
    assert_eq!(server.stats.refused.load(Ordering::Relaxed), 1);
}

#[test]
fn a_certificate_that_is_not_trusted_stops_the_phone() {
    let now = Instant::now();
    let mut server = server(&[("dmitry", "secret")], 1);
    let mut phone = Phone::new([203, 0, 113, 7], 4);
    // The phone expects another name than the certificate carries.
    let verify = ServerVerify::TrustedCas {
        cas: vec![CERT.to_vec()],
        expected_dns: "elsewhere.example".to_owned(),
        now_unix: 1_800_000_000,
    };
    let (events, _) = connect(&mut server, &mut phone, "dmitry", "secret", verify, now);
    assert!(events.is_empty());
    assert!(phone.child.is_none());
}

// ── retransmissions and stale requests ──

#[test]
fn a_retransmitted_request_gets_the_same_answer_and_an_older_one_nothing() {
    let now = Instant::now();
    let mut server = server(&[("dmitry", "secret")], 1);
    let mut phone = Phone::new([203, 0, 113, 7], 5);

    // IKE_SA_INIT twice: one answer, byte for byte, and one half-open SA.
    let request = phone.sa_init();
    let first = server.handle(phone.port_500(), 500, &request, now);
    let again = server.handle(phone.port_500(), 500, &request, now + SECOND);
    assert_eq!(first, again);
    phone.sa_init_done(&request, &first[0].bytes);

    // The first IKE_AUTH message twice: the same answer, and the exchange
    // then goes on from where it was.
    let message = phone.auth_start("dmitry", "secret", trust());
    let first = ask(&mut server, &phone, &message, now);
    let again = ask(&mut server, &phone, &message, now + SECOND);
    assert_eq!(first, again);
    assert!(!first.is_empty());
    let next = match phone.auth_reply(&message_of(&first[0])) {
        EapEvent::Reply(next) => next,
        other => panic!("the exchange goes on: {other:?}"),
    };
    // The next message is answered, and then the first one is older than
    // the last answered: nothing, whatever its bytes.
    let second = ask(&mut server, &phone, &next, now + 2 * SECOND);
    assert_eq!(second.len(), 1);
    assert!(ask(&mut server, &phone, &message, now + 3 * SECOND).is_empty());
    let mut forged = message.clone();
    let last = forged.len() - 1;
    forged[last] ^= 1;
    assert!(ask(&mut server, &phone, &forged, now + 3 * SECOND).is_empty());
    // And the exchange still ends well.
    let last = phone.auth_reply(&message_of(&second[0]));
    if let EapEvent::Reply(next) = last {
        assert_eq!(finish(&mut server, &mut phone, next, now).len(), 1);
    }
    assert_eq!(connected(&server.events()).2, "dmitry");
}

// ── liveness ──

#[test]
fn a_silent_client_is_asked_three_times_and_then_dropped() {
    let now = Instant::now();
    let mut server = server(&[("dmitry", "secret")], 1);
    let mut phone = Phone::new([203, 0, 113, 7], 6);
    connect(&mut server, &mut phone, "dmitry", "secret", trust(), now);
    server.events();

    // A client that talked a moment ago is left alone.
    assert!(server.tick(now + Duration::from_secs(59)).is_empty());
    // Silent for a minute: an empty INFORMATIONAL request.
    let probes = server.tick(now + Duration::from_secs(61));
    assert_eq!(probes.len(), 1);
    let probe = &probes[0];
    assert_eq!((probe.to, probe.port), (phone.address, 4500));
    let header = IkeHeader::parse(&probe.bytes[4..]).unwrap();
    assert_eq!(header.exchange_type, ExchangeType::Informational);
    assert!(!header.flags.response);
    let asked = header.message_id;
    assert_eq!(asked, 0, "the responder's first request starts at zero");
    // Not again before twenty seconds, then twice more.
    assert!(server.tick(now + Duration::from_secs(70)).is_empty());
    assert_eq!(server.tick(now + Duration::from_secs(81)).len(), 1);
    assert_eq!(server.tick(now + Duration::from_secs(101)).len(), 1);
    assert_eq!(server.clients().len(), 1);
    // The fourth silence ends the session.
    assert!(server.tick(now + Duration::from_secs(121)).is_empty());
    assert!(server.clients().is_empty());
    assert_eq!(server.addresses_taken(), 0);
    let events = server.events();
    let [
        Event::Disconnected {
            session,
            address,
            user,
            reason,
        },
    ] = &events[..]
    else {
        panic!("one Disconnected event, got {events:?}");
    };
    assert_eq!(
        (*session, *address, user.as_str(), *reason),
        (
            0,
            addr([10, 78, 0, 1]),
            "dmitry",
            "no answer to liveness probes"
        )
    );
    // Its ESP is no longer ours.
    let ping = svpn::packet::icmp_echo_request(addr([10, 78, 0, 1]), INTERNET, 7, 1, b"ping");
    let esp = phone.esp(&ping, IPV4);
    assert!(server.handle(phone.address, 4500, &esp, now).is_empty());
    assert!(server.events().is_empty());
    assert!(
        server
            .returns(&echo_reply(FIRST_PORT, 1, b"ping"), now)
            .is_none()
    );

    // The probe carried the ask again after the session is gone.
    assert!(
        ask(
            &mut server,
            &phone,
            &informational(&phone, asked, Vec::new()),
            now
        )
        .is_empty()
    );
}

#[test]
fn an_answer_to_the_probe_and_a_keepalive_keep_the_client() {
    let now = Instant::now();
    let mut server = server(&[("dmitry", "secret")], 1);
    let mut phone = Phone::new([203, 0, 113, 7], 7);
    connect(&mut server, &mut phone, "dmitry", "secret", trust(), now);

    // The NAT keepalive: the marker and one byte.
    server.handle(
        phone.address,
        4500,
        &[0, 0, 0, 0, 0xff],
        now + Duration::from_secs(59),
    );
    assert!(server.tick(now + Duration::from_secs(61)).is_empty());

    // Silent after all: the probe, and the phone answers it.
    let probes = server.tick(now + Duration::from_secs(130));
    assert_eq!(probes.len(), 1);
    let asked = IkeHeader::parse(&probes[0].bytes[4..]).unwrap().message_id;
    let answer = build_informational(&sa(&phone), asked, true, &[], &[9u8; IV_LEN]).unwrap();
    let later = now + Duration::from_secs(131);
    assert!(ask(&mut server, &phone, &answer, later).is_empty());
    // Answered: no new probe before another silent minute.
    assert!(server.tick(now + Duration::from_secs(151)).is_empty());
    assert_eq!(server.tick(now + Duration::from_secs(192)).len(), 1);
    assert_eq!(server.clients().len(), 1);
}

#[test]
fn a_broken_ike_request_is_not_activity() {
    let now = Instant::now();
    let mut server = server(&[("dmitry", "secret")], 1);
    let mut phone = Phone::new([203, 0, 113, 101], 101);
    connect(&mut server, &mut phone, "dmitry", "secret", trust(), now);

    let mut broken = informational(&phone, phone.next_id, Vec::new());
    let last = broken.len() - 1;
    broken[last] ^= 1;
    assert!(ask(&mut server, &phone, &broken, now + Duration::from_secs(59)).is_empty());
    // The unauthenticated datagram did not postpone the probe.
    assert_eq!(server.tick(now + Duration::from_secs(61)).len(), 1);
}

#[test]
fn a_broken_probe_answer_is_not_an_answer() {
    let now = Instant::now();
    let mut server = server(&[("dmitry", "secret")], 1);
    let mut phone = Phone::new([203, 0, 113, 102], 102);
    connect(&mut server, &mut phone, "dmitry", "secret", trust(), now);

    let probes = server.tick(now + Duration::from_secs(61));
    let asked = IkeHeader::parse(&probes[0].bytes[4..]).unwrap().message_id;
    let mut broken = build_informational(&sa(&phone), asked, true, &[], &[9u8; IV_LEN]).unwrap();
    let last = broken.len() - 1;
    broken[last] ^= 1;
    assert!(ask(&mut server, &phone, &broken, now + Duration::from_secs(62)).is_empty());
    // The forged answer did not clear the probe: it is retransmitted.
    assert_eq!(server.tick(now + Duration::from_secs(82)).len(), 1);

    let answer = build_informational(&sa(&phone), asked, true, &[], &[9u8; IV_LEN]).unwrap();
    assert!(ask(&mut server, &phone, &answer, now + Duration::from_secs(83)).is_empty());
    assert!(server.tick(now + Duration::from_secs(103)).is_empty());
    assert_eq!(server.tick(now + Duration::from_secs(144)).len(), 1);
}

// ── what ends a session ──

#[test]
fn a_delete_from_the_client_ends_the_session() {
    let now = Instant::now();
    let mut server = server(&[("dmitry", "secret")], 1);
    let mut phone = Phone::new([203, 0, 113, 7], 8);
    connect(&mut server, &mut phone, "dmitry", "secret", trust(), now);
    server.events();
    let delete = informational(
        &phone,
        phone.next_id,
        vec![(PayloadType::Delete, Delete::ike_sa().to_bytes())],
    );
    let answer = ask(&mut server, &phone, &delete, now);
    assert_eq!(answer.len(), 1);
    let header = IkeHeader::parse(&answer[0].bytes[4..]).unwrap();
    assert!(header.flags.response);
    assert_eq!(header.message_id, phone.next_id);
    assert!(opened(&message_of(&answer[0]), &sa(&phone)).is_empty());
    assert!(server.clients().is_empty());
    assert_eq!(server.addresses_taken(), 0);
    assert!(matches!(
        server.events()[..],
        [Event::Disconnected {
            reason: "deleted by the client",
            ..
        }]
    ));
    // Its ESP is no longer ours.
    let ping = svpn::packet::icmp_echo_request(addr([10, 78, 0, 1]), INTERNET, 7, 1, b"ping");
    assert!(
        server
            .handle(phone.address, 4500, &phone.esp(&ping, IPV4), now)
            .is_empty()
    );
    assert!(server.events().is_empty());
}

// ── rekeys ──

#[test]
fn the_esp_sa_is_rekeyed_and_packets_follow_the_new_one() {
    let now = Instant::now();
    let mut server = server(&[("dmitry", "secret")], 1);
    let mut phone = Phone::new([203, 0, 113, 7], 9);
    connect(&mut server, &mut phone, "dmitry", "secret", trust(), now);
    let address = addr([10, 78, 0, 1]);
    // The SPI the phone sends to is the one the rekey names.
    let rekeyed = phone.child.as_ref().unwrap().outbound.spi();
    let new_spi = 0xc0ff_ee01u32;
    let ni = vec![0x55u8; 32];
    let request = build_rekey_request(
        &sa(&phone),
        phone.next_id,
        rekeyed,
        new_spi,
        &ni,
        &[1u8; IV_LEN],
    )
    .unwrap();
    let answer = ask(&mut server, &phone, &request, now);
    assert_eq!(answer.len(), 1);
    let fresh =
        initiator_complete_rekey(&sa(&phone), &ni, new_spi, &message_of(&answer[0])).unwrap();
    assert_eq!(fresh.inbound.spi(), new_spi);
    let mut old = phone.child.replace(fresh).unwrap();

    // The ping goes out under the new SA, and its answer comes back the same way.
    let ping = svpn::packet::icmp_echo_request(address, INTERNET, 7, 1, b"ping");
    let esp = phone.esp(&ping, IPV4);
    assert_eq!(
        &esp[..4],
        &phone.child.as_ref().unwrap().outbound.spi().to_be_bytes()
    );
    assert!(server.handle(phone.address, 4500, &esp, now).is_empty());
    let events = server.events();
    let [Event::Packet(packet)] = &events[..] else {
        panic!("one packet for the hub, got {events:?}");
    };
    // The mapping of the flow survived the rekey.
    let parsed = svpn::packet::parse(packet, true).unwrap();
    assert_eq!(parsed.flow.source_port, FIRST_PORT);
    let datagram = server
        .returns(&echo_reply(FIRST_PORT, 1, b"ping"), now)
        .unwrap();
    let (inner, _) = phone.open(&datagram.bytes);
    assert_eq!(&inner[28..], b"ping");

    // A packet still in flight under the old SA is taken for ten seconds.
    let mut entropy = SeedEntropy::new(1);
    let late = old.outbound.seal(&ping, IPV4, &mut entropy).unwrap();
    assert!(
        server
            .handle(phone.address, 4500, &late, now + Duration::from_secs(5))
            .is_empty()
    );
    assert!(matches!(server.events()[..], [Event::Packet(_)]));
    let late = old.outbound.seal(&ping, IPV4, &mut entropy).unwrap();
    server.handle(phone.address, 4500, &late, now + Duration::from_secs(11));
    assert!(server.events().is_empty());
}

#[test]
fn the_ike_sa_is_rekeyed_and_the_old_one_stays_until_deleted() {
    let now = Instant::now();
    let mut server = server(&[("dmitry", "secret")], 1);
    let mut phone = Phone::new([203, 0, 113, 7], 10);
    connect(&mut server, &mut phone, "dmitry", "secret", trust(), now);
    let old = sa(&phone);

    // Our request numbers advance independently of the phone's.
    let probes = server.tick(now + Duration::from_secs(61));
    let first_id = IkeHeader::parse(&probes[0].bytes[4..]).unwrap().message_id;
    assert_eq!(first_id, 0);
    let response = build_informational(&old, first_id, true, &[], &[8u8; IV_LEN]).unwrap();
    assert!(
        ask(
            &mut server,
            &phone,
            &response,
            now + Duration::from_secs(62)
        )
        .is_empty()
    );
    let probes = server.tick(now + Duration::from_secs(123));
    let second_id = IkeHeader::parse(&probes[0].bytes[4..]).unwrap().message_id;
    assert_eq!(second_id, 1);
    let rekey_at = now + Duration::from_secs(124);

    // The request: SA with the phone's new SPI, a nonce, and the phone's
    // Diffie-Hellman value.
    let suite = ryke::ikev2::negotiate::select(&default_offer(), None).unwrap();
    let group = DhGroup::from_transform_id(suite.dh_id).unwrap();
    let dh = [3u8; 32];
    let ni = vec![0x55u8; 32];
    let new_spi_i = 0xaabb_ccdd_1122_3344u64;
    let mut proposal = suite.to_proposal();
    proposal.protocol_id = protocol_id::IKE;
    proposal.spi = new_spi_i.to_be_bytes().to_vec();
    let inner = vec![
        (
            PayloadType::SecurityAssociation,
            SecurityAssociation {
                proposals: vec![proposal],
            }
            .to_bytes(),
        ),
        (PayloadType::Nonce, ni.clone()),
        (
            PayloadType::KeyExchange,
            KeyExchange {
                dh_group: suite.dh_id,
                data: group.public(&dh).unwrap(),
            }
            .to_bytes(),
        ),
    ];
    let header = IkeHeader {
        initiator_spi: old.spi_i,
        responder_spi: old.spi_r,
        next_payload: PayloadType::NoNext,
        major_version: 2,
        minor_version: 0,
        exchange_type: ExchangeType::CreateChildSa,
        flags: Flags {
            initiator: true,
            version: false,
            response: false,
        },
        message_id: phone.next_id,
        length: 0,
    };
    let request = build_encrypted(
        header,
        first_payload_type(&inner),
        &encode_payload_chain(&inner),
        &old.our_cipher().unwrap(),
        &[1u8; IV_LEN],
    )
    .unwrap();
    let answer = ask(&mut server, &phone, &request, rekey_at);
    assert_eq!(answer.len(), 1);
    assert_eq!(
        ask(&mut server, &phone, &request, rekey_at),
        answer,
        "a lost rekey response is answered again on the old SA"
    );
    // The answer came under the old SA, and names the server's new SPI.
    let response = message_of(&answer[0]);
    let response_header = IkeHeader::parse(&response).unwrap();
    assert_eq!(
        (response_header.initiator_spi, response_header.responder_spi),
        (old.spi_i, old.spi_r)
    );
    // The answer travels under the old SA; the new one's SPIs are in its SA
    // payload: the phone's, repeated, and the server's.
    let payloads = opened(&response, &old);
    let new_spi_r = {
        let offer = SecurityAssociation::parse(
            payloads
                .iter()
                .find(|(kind, _)| *kind == PayloadType::SecurityAssociation)
                .map(|(_, data)| data)
                .unwrap(),
        )
        .unwrap();
        let spi: [u8; 8] = offer.proposals[0].spi[..8].try_into().unwrap();
        u64::from_be_bytes(spi)
    };
    let nonce = payloads
        .iter()
        .find(|(kind, _)| *kind == PayloadType::Nonce)
        .map(|(_, data)| data.clone())
        .unwrap();
    let key_exchange = payloads
        .iter()
        .find(|(kind, _)| *kind == PayloadType::KeyExchange)
        .map(|(_, data)| KeyExchange::parse(data).unwrap())
        .unwrap();
    let shared = group.shared(&dh, &key_exchange.data).unwrap();
    let keys = ryke::crypto::derive_rekey_session_keys(
        &old.keys.sk_d,
        &shared,
        &ni,
        &nonce,
        new_spi_i,
        new_spi_r,
        suite.key_lengths(),
    );
    let fresh = CompletedSaInit {
        role: Role::Initiator,
        spi_i: new_spi_i,
        spi_r: new_spi_r,
        suite,
        keys,
        ni: ni.clone(),
        nr: nonce,
        init_message: Vec::new(),
        resp_message: Vec::new(),
        peer_signature_hashes: old.peer_signature_hashes.clone(),
        peer_supports_fragmentation: old.peer_supports_fragmentation,
    };
    // Our request numbers also start over on the new SA.
    let after_rekey = rekey_at + Duration::from_secs(61);
    let probes = server.tick(after_rekey);
    let probe_id = IkeHeader::parse(&probes[0].bytes[4..]).unwrap().message_id;
    assert_eq!(probe_id, 0);
    // The server speaks the new SA, with its numbers starting over.
    let question = build_informational(&fresh, 0, false, &[], &[3u8; IV_LEN]).unwrap();
    let answer = ask(&mut server, &phone, &question, after_rekey);
    assert_eq!(answer.len(), 1);
    let answered = message_of(&answer[0]);
    assert_eq!(
        IkeHeader::parse(&answered).unwrap().responder_spi,
        fresh.spi_r
    );
    assert!(opened(&answered, &fresh).is_empty());

    // Deleting the old SA leaves the session; deleting the new one ends it.
    let delete_old = build_informational(
        &old,
        phone.next_id,
        false,
        &[(PayloadType::Delete, Delete::ike_sa().to_bytes())],
        &[4u8; IV_LEN],
    )
    .unwrap();
    assert_eq!(ask(&mut server, &phone, &delete_old, after_rekey).len(), 1);
    assert_eq!(server.clients().len(), 1);
    assert!(server.events().is_empty());
    let delete_new = build_informational(
        &fresh,
        1,
        false,
        &[(PayloadType::Delete, Delete::ike_sa().to_bytes())],
        &[5u8; IV_LEN],
    )
    .unwrap();
    assert_eq!(ask(&mut server, &phone, &delete_new, after_rekey).len(), 1);
    assert!(server.clients().is_empty());
    assert!(matches!(
        server.events()[..],
        [Event::Disconnected {
            reason: "deleted by the client",
            ..
        }]
    ));
}

// ── a client that moved ──

#[test]
fn a_client_that_moved_is_answered_at_its_new_address() {
    let now = Instant::now();
    let mut server = server(&[("dmitry", "secret")], 1);
    let mut phone = Phone::new([203, 0, 113, 7], 11);
    connect(&mut server, &mut phone, "dmitry", "secret", trust(), now);
    let ping = svpn::packet::icmp_echo_request(addr([10, 78, 0, 1]), INTERNET, 7, 1, b"ping");
    server.handle(phone.address, 4500, &phone.esp(&ping, IPV4), now);
    server.events();

    // RFC 4555: the phone says from its new address that it moved.
    let moved = SocketAddr::new(addr([198, 51, 100, 9]).into(), 4500);
    let update = informational(
        &phone,
        phone.next_id,
        vec![(
            PayloadType::Notify,
            Notify::status(notify_type::UPDATE_SA_ADDRESSES, Vec::new()).to_bytes(),
        )],
    );
    let answer = server.handle(moved, 4500, &wrapped(&update), now);
    assert_eq!(answer.len(), 1);
    assert_eq!(answer[0].to, moved);
    let datagram = server
        .returns(&echo_reply(FIRST_PORT, 1, b"ping"), now)
        .unwrap();
    assert_eq!(datagram.to, moved);

    // ESP is authenticated, so it shows where the phone is as well.
    let elsewhere = SocketAddr::new(addr([198, 51, 100, 10]).into(), 4500);
    let ping = svpn::packet::icmp_echo_request(addr([10, 78, 0, 1]), INTERNET, 7, 2, b"ping");
    server.handle(elsewhere, 4500, &phone.esp(&ping, IPV4), now);
    assert!(matches!(server.events()[..], [Event::Packet(_)]));
    let datagram = server
        .returns(&echo_reply(FIRST_PORT, 2, b"ping"), now)
        .unwrap();
    assert_eq!(datagram.to, elsewhere);
}

// ── fragments ──

#[test]
fn a_request_in_fragments_is_joined_and_a_large_answer_comes_in_fragments() {
    let now = Instant::now();
    // A chain of five certificates makes the first answer large.
    let mut server = server(&[("dmitry", "secret")], 5);
    let mut phone = Phone::new([203, 0, 113, 7], 12);

    // The phone offers fragmentation in IKE_SA_INIT: a notify appended to
    // the request, which the last payload now points at.
    let mut request = phone.sa_init();
    let mut last = IkeHeader::LEN;
    loop {
        let next = request[last];
        let length = usize::from(u16::from_be_bytes([request[last + 2], request[last + 3]]));
        if next == PayloadType::NoNext.to_u8() {
            break;
        }
        last += length;
    }
    request[last] = PayloadType::Notify.to_u8();
    request.extend_from_slice(&[
        PayloadType::NoNext.to_u8(),
        0,
        0,
        8,
        0,
        0,
        (notify_type::IKEV2_FRAGMENTATION_SUPPORTED >> 8) as u8,
        notify_type::IKEV2_FRAGMENTATION_SUPPORTED as u8,
    ]);
    let total = request.len() as u32;
    request[24..28].copy_from_slice(&total.to_be_bytes());
    let datagrams = server.handle(phone.port_500(), 500, &request, now);
    assert_eq!(datagrams.len(), 1);
    phone.sa_init_done(&request, &datagrams[0].bytes);
    assert!(
        phone.sa.as_ref().unwrap().peer_supports_fragmentation,
        "the server takes fragments"
    );

    // The phone's first message in fragments of 30 bytes.
    let message = phone.auth_start("dmitry", "secret", trust());
    let own = phone.sa.as_ref().unwrap().our_cipher().unwrap();
    let header = IkeHeader::parse(&message).unwrap();
    let (first, inner) = open_encrypted(&message, &own).unwrap();
    let parts = build_fragments(&header, first, &inner, &own, &mut phone.entropy, 30).unwrap();
    assert!(parts.len() > 2);
    for part in &parts[..parts.len() - 1] {
        assert!(
            ask(&mut server, &phone, part, now).is_empty(),
            "no answer before the last fragment"
        );
    }
    let answer = ask(&mut server, &phone, parts.last().unwrap(), now);
    // The answer is large: it comes as fragments of one message.
    assert!(answer.len() > 1);
    let messages: Vec<IkeHeader> = answer
        .iter()
        .map(|datagram| {
            assert_eq!((datagram.to, datagram.port), (phone.address, 4500));
            assert_eq!(datagram.bytes[4 + 16], 53, "an SKF payload");
            IkeHeader::parse(&datagram.bytes[4..]).unwrap()
        })
        .collect();
    assert!(
        messages
            .iter()
            .all(|header| header.message_id == messages[0].message_id
                && header.exchange_type == ExchangeType::IkeAuth
                && header.flags.response)
    );
    let parts: Vec<Vec<u8>> = answer
        .iter()
        .map(|datagram| datagram.bytes[4..].to_vec())
        .collect();
    let peer = phone.sa.as_ref().unwrap().peer_cipher().unwrap();
    let (first, inner) = reassemble(&parts, &peer).unwrap();
    // Back into one message for the phone's state machine.
    let joined = build_encrypted(messages[0], first, &inner, &peer, &[0u8; IV_LEN]).unwrap();
    let next = match phone.auth_reply(&joined) {
        EapEvent::Reply(next) => next,
        other => panic!("the exchange goes on: {other:?}"),
    };
    phone.next_id = messages[0].message_id + 1;
    // The rest fits in one datagram each.
    let answer = finish(&mut server, &mut phone, next, now);
    assert_eq!(answer.len(), 1);
    assert_eq!(connected(&server.events()).2, "dmitry");
}

// ── what is refused or ignored ──

#[test]
fn an_ike_auth_with_a_preshared_key_is_refused() {
    let now = Instant::now();
    let mut server = server(&[("dmitry", "secret")], 1);
    let mut phone = Phone::new([203, 0, 113, 7], 13);
    sa_init(&mut server, &mut phone, now);
    // An AUTH payload in the first message: the phone does not use EAP.
    let config = AuthConfig::psk(Identification::fqdn("dmitry"), b"secret".to_vec());
    let request =
        initiator_auth_request(&sa(&phone), &config, phone.child_spi, &[1u8; IV_LEN]).unwrap();
    let answer = ask(&mut server, &phone, &request, now);
    assert_eq!(answer.len(), 1);
    let notices: Vec<u16> = opened(&message_of(&answer[0]), &sa(&phone))
        .iter()
        .filter(|(kind, _)| *kind == PayloadType::Notify)
        .filter_map(|(_, data)| Notify::parse(data).ok())
        .map(|notice| notice.notify_type)
        .collect();
    assert_eq!(notices, vec![notify_type::AUTHENTICATION_FAILED]);
    assert!(server.clients().is_empty());
    assert_eq!(server.stats.refused.load(Ordering::Relaxed), 1);
    // A retransmission gets the refusal again.
    assert_eq!(ask(&mut server, &phone, &request, now), answer);
    assert!(server.events().is_empty());
}

#[test]
fn skipping_eap_does_not_authenticate_the_client() {
    let now = Instant::now();
    let mut server = server(&[("dmitry", "secret")], 1);
    let mut phone = Phone::new([203, 0, 113, 99], 99);
    sa_init(&mut server, &mut phone, now);
    let first = phone.auth_start("nobody", "wrong", trust());
    assert!(!ask(&mut server, &phone, &first, now).is_empty());

    // Forge the final AUTH from the responder's public initial fields:
    // no Identity, Challenge, Response or EAP-Success was exchanged.
    let sa = sa(&phone);
    let msk = derive_msk("", &[0u8; 24]);
    let octets = initiator_signed_octets(
        &sa.init_message,
        &sa.nr,
        &sa.keys.sk_pi,
        &Identification::fqdn("nobody").to_bytes(),
    );
    let forged = auth_message(
        &phone,
        2,
        vec![(
            PayloadType::Authentication,
            Authentication {
                method: auth_method::SHARED_KEY,
                data: psk_auth(&msk, &octets),
            }
            .to_bytes(),
        )],
    );
    assert!(ask(&mut server, &phone, &forged, now).is_empty());
    assert!(server.clients().is_empty());
    assert!(server.events().is_empty());
    assert_eq!(server.stats.refused.load(Ordering::Relaxed), 1);
    server.tick(now + Duration::from_secs(31));
    assert_eq!(server.addresses_taken(), 0);
}

#[test]
fn an_early_mschap_success_is_not_an_eap_success() {
    let now = Instant::now();
    let mut server = server(&[("dmitry", "secret")], 1);
    let mut phone = Phone::new([203, 0, 113, 100], 100);
    sa_init(&mut server, &mut phone, now);
    let first = phone.auth_start("dmitry", "secret", trust());
    assert!(!ask(&mut server, &phone, &first, now).is_empty());

    let premature = ryke::ikev2::eap::EapPacket {
        code: ryke::ikev2::eap::code::RESPONSE,
        identifier: 1,
        data: vec![
            ryke::ikev2::eap::eap_type::MSCHAPV2,
            ryke::ikev2::eap::op::SUCCESS,
        ],
    };
    let request = auth_message(&phone, 2, vec![(PayloadType::Eap, premature.to_bytes())]);
    let answer = ask(&mut server, &phone, &request, now);
    assert_eq!(answer.len(), 1);
    let inner = opened(&message_of(&answer[0]), &sa(&phone));
    let eap = inner
        .iter()
        .find(|(kind, _)| *kind == PayloadType::Eap)
        .map(|(_, data)| ryke::ikev2::eap::EapPacket::parse(data).unwrap())
        .unwrap();
    assert_eq!(eap.code, ryke::ikev2::eap::code::FAILURE);
    assert!(server.clients().is_empty());
    assert!(server.events().is_empty());
}

#[test]
fn what_is_not_ours_is_ignored_and_nobody_waits_forever() {
    let now = Instant::now();
    let mut server = server(&[("dmitry", "secret")], 1);
    let mut phone = Phone::new([203, 0, 113, 7], 14);
    let from = phone.port_500();
    let request = phone.sa_init();

    // Noise, a stub, a response we never asked for, a length that lies.
    assert!(server.handle(from, 500, &[0xff; 40], now).is_empty());
    assert!(server.handle(from, 500, &[0; 4], now).is_empty());
    let mut response = request.clone();
    response[19] |= 0x20;
    assert!(server.handle(from, 500, &response, now).is_empty());
    let mut lying = request.clone();
    lying[27] -= 1;
    assert!(server.handle(from, 500, &lying, now).is_empty());
    // An IKE_SA_INIT on 4500 is answered there too.
    let on_4500 = server.handle(phone.address, 4500, &wrapped(&request), now);
    assert_eq!(on_4500.len(), 1);
    assert_eq!((on_4500[0].to, on_4500[0].port), (phone.address, 4500));
    assert_eq!(&on_4500[0].bytes[..4], &[0, 0, 0, 0], "behind the marker");
    // IKE on 4500 for an SA nobody opened: nothing.
    let esp = [
        0x01, 0x02, 0x03, 0x04, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    assert!(server.handle(phone.address, 4500, &esp, now).is_empty());
    // A request that is not whole IPv4 with a sound IKE_SA_INIT either.
    let mut foreign = request.clone();
    foreign[17] = 0x10;
    assert!(server.handle(from, 500, &foreign, now).is_empty());
    assert!(server.events().is_empty());
    assert!(server.tick(now + Duration::from_secs(3600)).is_empty());

    // An IKE_SA_INIT nobody follows up on is forgotten with its keys.
    let datagrams = server.handle(from, 500, &request, now);
    assert_eq!(datagrams.len(), 1);
    phone.sa_init_done(&request, &datagrams[0].bytes);
    assert!(server.tick(now + Duration::from_secs(59)).is_empty());
    // A retransmission within the minute still gets its answer.
    assert_eq!(
        server.handle(from, 500, &request, now + Duration::from_secs(59)),
        datagrams
    );
    // A minute after the last retransmission it is forgotten: the same
    // request gets a new answer, with other keys.
    let later = now + Duration::from_secs(120);
    assert!(server.tick(later).is_empty());
    let anew = server.handle(from, 500, &request, later);
    assert_eq!(anew.len(), 1);
    assert_ne!(anew[0].bytes, datagrams[0].bytes);
    // And the IKE_AUTH the first answer led to finds nothing.
    let message = phone.auth_start("dmitry", "secret", trust());
    assert!(ask(&mut server, &phone, &message, later).is_empty());
    assert!(server.events().is_empty());
    assert_eq!(server.addresses_taken(), 0);
}
