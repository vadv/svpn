//! Address translation of the VPN clients: a client's packets leave from the
//! hub's address, answers come back, and every checksum still holds.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};

use svpn::ikev2::nat::{IDLE, MSS, Nat};
use svpn::packet::internet_checksum;

const fn addr([a, b, c, d]: [u8; 4]) -> Ipv4Addr {
    Ipv4Addr::new(a, b, c, d)
}

const CLIENT: Ipv4Addr = addr([10, 78, 0, 2]);
const OTHER: Ipv4Addr = addr([10, 78, 0, 3]);
const HUB: Ipv4Addr = addr([10, 77, 0, 2]);
const SERVER: Ipv4Addr = addr([1, 1, 1, 1]);

fn port(address: Ipv4Addr, port: u16) -> SocketAddrV4 {
    SocketAddrV4::new(address, port)
}

// ── fixtures ──

fn set_ip_checksum(packet: &mut [u8]) {
    let header = usize::from(packet[0] & 15) * 4;
    packet[10..12].fill(0);
    let checksum = internet_checksum(&packet[..header]);
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
}

/// UDP datagram; `checksum` of `None` leaves the checksum out.
fn udp(source: SocketAddrV4, destination: SocketAddrV4, payload: &[u8], checksum: bool) -> Vec<u8> {
    let mut packet = svpn::packet::udp_datagram(source, destination, payload).unwrap();
    if !checksum {
        packet[26..28].fill(0);
    }
    packet
}

fn tcp(
    source: SocketAddrV4,
    destination: SocketAddrV4,
    seq: u32,
    ack: u32,
    flags: u8,
    options: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    let data_offset = (20 + options.len()).div_ceil(4);
    let total = 20 + data_offset * 4 + payload.len();
    let mut packet = vec![0u8; total];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    packet[8] = 64;
    packet[9] = 6;
    packet[12..16].copy_from_slice(&source.ip().octets());
    packet[16..20].copy_from_slice(&destination.ip().octets());
    let segment = &mut packet[20..];
    segment[0..2].copy_from_slice(&source.port().to_be_bytes());
    segment[2..4].copy_from_slice(&destination.port().to_be_bytes());
    segment[4..8].copy_from_slice(&seq.to_be_bytes());
    segment[8..12].copy_from_slice(&ack.to_be_bytes());
    segment[12] = (data_offset as u8) << 4;
    segment[13] = flags;
    segment[14..16].copy_from_slice(&0x2000u16.to_be_bytes());
    segment[20..20 + options.len()].copy_from_slice(options);
    segment[data_offset * 4..].copy_from_slice(payload);
    segment[16..18].fill(0);
    let mut sum = Vec::new();
    sum.extend_from_slice(&source.ip().octets());
    sum.extend_from_slice(&destination.ip().octets());
    sum.extend_from_slice(&[0, 6]);
    sum.extend_from_slice(&((segment.len()) as u16).to_be_bytes());
    sum.extend_from_slice(segment);
    let checksum = internet_checksum(&sum);
    segment[16..18].copy_from_slice(&checksum.to_be_bytes());
    set_ip_checksum(&mut packet);
    packet
}

fn icmp_echo(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    id: u16,
    seq: u16,
    payload: &[u8],
) -> Vec<u8> {
    svpn::packet::icmp_echo_request(source, destination, id, seq, payload)
}

/// An ICMP error `kind` from `source` about `quoted`, of which the first
/// `carry` bytes travel with it (RFC 792 asks for at least the header and
/// eight bytes of the segment).
fn icmp_error(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    kind: u8,
    quoted: &[u8],
    carry: usize,
) -> Vec<u8> {
    let quoted = &quoted[..carry.min(quoted.len())];
    let total = 20 + 8 + quoted.len();
    let mut packet = vec![0u8; total];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    packet[8] = 64;
    packet[9] = 1;
    packet[12..16].copy_from_slice(&source.octets());
    packet[16..20].copy_from_slice(&destination.octets());
    packet[20] = kind;
    packet[21] = 1;
    packet[28..].copy_from_slice(quoted);
    packet[22..24].fill(0);
    let checksum = internet_checksum(&packet[20..]);
    packet[22..24].copy_from_slice(&checksum.to_be_bytes());
    set_ip_checksum(&mut packet);
    packet
}

// ── independent verification ──

fn header_of(packet: &[u8]) -> usize {
    usize::from(packet[0] & 15) * 4
}

/// A valid checksum is its own complement.
fn checksum_holds(bytes: &[u8]) -> bool {
    internet_checksum(bytes) == 0
}

fn verify(packet: &[u8]) {
    let header = header_of(packet);
    assert!(
        checksum_holds(&packet[..header]),
        "IP header checksum {packet:02x?}"
    );
    match packet[9] {
        6 | 17 => {
            let at = if packet[9] == 6 {
                header + 16
            } else {
                header + 6
            };
            if packet[9] == 17 && packet[at..at + 2] == [0, 0] {
                return;
            }
            let mut sum = Vec::new();
            sum.extend_from_slice(&packet[12..20]);
            sum.extend_from_slice(&[0, packet[9]]);
            sum.extend_from_slice(&((packet.len() - header) as u16).to_be_bytes());
            sum.extend_from_slice(&packet[header..]);
            assert!(checksum_holds(&sum), "segment checksum {packet:02x?}");
        }
        1 => assert!(
            checksum_holds(&packet[header..]),
            "ICMP checksum {packet:02x?}"
        ),
        other => panic!("protocol {other}"),
    }
}

/// RFC 1624 once more, apart from the code under test.
fn readjust(checksum: u16, changes: &[(u16, u16)]) -> u16 {
    let mut sum = u32::from(!checksum);
    for (before, after) in changes {
        sum = sum
            .wrapping_add(u32::from(!before))
            .wrapping_add(u32::from(*after));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn word(packet: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([packet[at], packet[at + 1]])
}

// ── UDP ──

#[test]
fn a_udp_packet_leaves_from_the_hub_and_its_answer_returns() {
    let mut nat = Nat::new(HUB);
    let now = Instant::now();
    let query = udp(port(CLIENT, 5000), port(SERVER, 53), b"query", true);

    let out = nat.out(0, CLIENT, &query, now).unwrap();
    verify(&out);
    let parsed = svpn::packet::parse(&out, true).unwrap();
    assert!(parsed.flow.valid_for(HUB));
    assert_eq!((parsed.flow.source, parsed.flow.source_port), (HUB, 20_000));
    assert_eq!(
        (parsed.flow.destination, parsed.flow.destination_port),
        (SERVER, 53)
    );
    assert_eq!(svpn::packet::udp_payload(&out).unwrap(), b"query");

    let reply = udp(port(SERVER, 53), port(HUB, 20_000), b"answer", true);
    let (owner, back) = nat.returns(&reply, now).unwrap();
    assert_eq!(owner, 0);
    verify(&back);
    // The hub's parser names the ends of a packet from the server's point of
    // view, so the addresses are read from the packet itself.
    assert_eq!(&back[12..16], &SERVER.octets());
    assert_eq!(&back[16..20], &CLIENT.octets());
    assert_eq!(word(&back, 20), 53);
    assert_eq!(word(&back, 22), 5000);
    assert_eq!(svpn::packet::udp_payload(&back).unwrap(), b"answer");
}

#[test]
fn one_client_port_is_one_mapping_whatever_it_talks_to() {
    let mut nat = Nat::new(HUB);
    let now = Instant::now();
    let first = nat
        .out(
            0,
            CLIENT,
            &udp(port(CLIENT, 5000), port(SERVER, 53), b"a", true),
            now,
        )
        .unwrap();
    let second = nat
        .out(
            0,
            CLIENT,
            &udp(
                port(CLIENT, 5000),
                port(addr([8, 8, 8, 8]), 123),
                b"b",
                true,
            ),
            now,
        )
        .unwrap();
    assert_eq!(word(&first, 20), word(&second, 20));
    // Another port of the same client is another flow.
    let third = nat
        .out(
            0,
            CLIENT,
            &udp(port(CLIENT, 5001), port(SERVER, 53), b"c", true),
            now,
        )
        .unwrap();
    assert_eq!(word(&third, 20), 20_001);
    assert_eq!(nat.len(), 2);
}

#[test]
fn two_clients_on_one_port_get_their_own_ports() {
    let mut nat = Nat::new(HUB);
    let now = Instant::now();
    let a = nat
        .out(
            0,
            CLIENT,
            &udp(port(CLIENT, 5000), port(SERVER, 53), b"a", true),
            now,
        )
        .unwrap();
    // Another session, and another address, on the same client port.
    let b = nat
        .out(
            1,
            OTHER,
            &udp(port(OTHER, 5000), port(SERVER, 53), b"b", true),
            now,
        )
        .unwrap();
    assert_eq!((word(&a, 20), word(&b, 20)), (20_000, 20_001));
    // And the same address in another session too.
    let c = nat
        .out(
            2,
            CLIENT,
            &udp(port(CLIENT, 5000), port(SERVER, 53), b"c", true),
            now,
        )
        .unwrap();
    assert_eq!(word(&c, 20), 20_002);

    let (owner, back) = nat
        .returns(&udp(port(SERVER, 53), port(HUB, 20_001), b"b", true), now)
        .unwrap();
    assert_eq!(owner, 1);
    assert_eq!(&back[16..20], &OTHER.octets());
    let (owner, _) = nat
        .returns(&udp(port(SERVER, 53), port(HUB, 20_002), b"c", true), now)
        .unwrap();
    assert_eq!(owner, 2);
}

#[test]
fn a_udp_checksum_left_out_stays_out() {
    let mut nat = Nat::new(HUB);
    let now = Instant::now();
    let out = nat
        .out(
            0,
            CLIENT,
            &udp(port(CLIENT, 5000), port(SERVER, 53), b"a", false),
            now,
        )
        .unwrap();
    assert_eq!(out[26..28], [0, 0]);
    let (_, back) = nat
        .returns(&udp(port(SERVER, 53), port(HUB, 20_000), b"b", false), now)
        .unwrap();
    assert_eq!(back[26..28], [0, 0]);
}

/// A checksum that would adjust to zero is sent as all ones.
#[test]
fn an_adjusted_udp_checksum_of_zero_becomes_ffff() {
    // The rewrite moves the source address onto the hub's and the port onto
    // ours: these are the words it changes, all inside the pseudo header.
    let changes = [
        (u16::from_be_bytes([10, 78]), u16::from_be_bytes([10, 77])),
        (5000, 20_000),
    ];
    // Find the two bytes of payload whose honest checksum lands on zero
    // after that move.
    let (payload, query) = (0..=u16::MAX)
        .map(|value| {
            let bytes = value.to_be_bytes();
            (
                value,
                udp(port(CLIENT, 5000), port(SERVER, 53), &bytes, true),
            )
        })
        .find(|(_, query)| readjust(word(query, 26), &changes) == 0)
        .expect("some payload lands on zero");
    let mut nat = Nat::new(HUB);
    let out = nat.out(0, CLIENT, &query, Instant::now()).unwrap();
    assert_eq!(out[26..28], [0xff, 0xff], "payload {payload:#06x}");
    verify(&out);
    // And the way back lands on zero again: all ones once more.
    let (_, back) = nat
        .returns(
            &udp(
                port(SERVER, 53),
                port(HUB, 20_000),
                &payload.to_be_bytes(),
                true,
            ),
            Instant::now(),
        )
        .unwrap();
    assert_eq!(back[26..28], word(&query, 26).to_be_bytes());
    verify(&back);
}

// ── TCP ──

#[test]
fn a_tcp_segment_is_rewritten_and_its_segment_size_lowered() {
    let mut nat = Nat::new(HUB);
    let now = Instant::now();
    // SYN with NOP, NOP, MSS 1460, window scale 7.
    let options = [1, 1, 2, 4, 0x05, 0xb4, 3, 3, 7, 0];
    let syn = tcp(
        port(CLIENT, 40_000),
        port(SERVER, 443),
        1000,
        0,
        0x02,
        &options,
        b"",
    );
    let out = nat.out(0, CLIENT, &syn, now).unwrap();
    verify(&out);
    let parsed = svpn::packet::parse(&out, true).unwrap();
    assert!(parsed.can_open);
    assert_eq!((parsed.flow.source, parsed.flow.source_port), (HUB, 20_000));
    let segment = &out[20..];
    assert_eq!(&segment[24..26], &MSS.to_be_bytes(), "MSS lowered");
    assert_eq!(
        &segment[20..24],
        &[1, 1, 2, 4],
        "the other options in place"
    );
    assert_eq!(&segment[26..29], &[3, 3, 7], "window scale kept");
    assert_eq!(&segment[4..8], &1000u32.to_be_bytes(), "sequence kept");

    // A segment without an MSS option is only addressed and checked.
    let data = tcp(
        port(CLIENT, 40_000),
        port(SERVER, 443),
        1001,
        5,
        0x18,
        &[],
        b"hello",
    );
    let out = nat.out(0, CLIENT, &data, now).unwrap();
    verify(&out);
    assert_eq!(&out[40..], b"hello");
    assert_eq!(word(&out, 20), 20_000, "the flow keeps its port");

    // The server's answer: the SYN-ACK with an MSS of its own.
    let syn_ack = tcp(
        port(SERVER, 443),
        port(HUB, 20_000),
        9000,
        1001,
        0x12,
        &[2, 4, 0x05, 0xb4],
        b"",
    );
    let (owner, back) = nat.returns(&syn_ack, now).unwrap();
    assert_eq!(owner, 0);
    verify(&back);
    assert_eq!(&back[16..20], &CLIENT.octets());
    assert_eq!(word(&back, 22), 40_000);
    assert_eq!(
        &back[20 + 22..20 + 24],
        &MSS.to_be_bytes(),
        "the answer's MSS lowered too"
    );
    let ack = tcp(
        port(CLIENT, 40_000),
        port(SERVER, 443),
        1001,
        9001,
        0x10,
        &[],
        b"",
    );
    assert!(svpn::packet::parse(&nat.out(0, CLIENT, &ack, now).unwrap(), true).is_some());
}

#[test]
fn a_reset_from_the_hub_reaches_the_client() {
    let mut nat = Nat::new(HUB);
    let now = Instant::now();
    let syn = tcp(
        port(CLIENT, 40_000),
        port(SERVER, 443),
        1000,
        0,
        0x02,
        &[],
        b"",
    );
    let out = nat.out(0, CLIENT, &syn, now).unwrap();
    let parsed = svpn::packet::parse(&out, true).unwrap();
    let reset = svpn::packet::tcp_reset_for(&parsed).unwrap();
    let (owner, back) = nat.returns(&reset, now).unwrap();
    assert_eq!(owner, 0);
    verify(&back);
    assert!(svpn::packet::parse(&back, false).unwrap().is_rst);
    assert_eq!(&back[16..20], &CLIENT.octets());
    assert_eq!(word(&back, 22), 40_000);
}

// ── ICMP ──

#[test]
fn an_echo_and_its_reply_follow_the_same_mapping() {
    let mut nat = Nat::new(HUB);
    let now = Instant::now();
    let request = icmp_echo(CLIENT, SERVER, 7, 1, b"ping-payload");
    let out = nat.out(0, CLIENT, &request, now).unwrap();
    verify(&out);
    let parsed = svpn::packet::parse(&out, true).unwrap();
    assert_eq!((parsed.flow.source, parsed.flow.source_port), (HUB, 20_000));
    assert_eq!(out[20], 8, "still an echo request");
    assert_eq!(
        &out[24..26],
        &20_000u16.to_be_bytes(),
        "the id became the port"
    );

    let reply = icmp_echo(SERVER, HUB, 20_000, 1, b"ping-payload");
    let mut reply = reply;
    reply[20] = 0;
    reply[22..24].fill(0);
    let checksum = internet_checksum(&reply[20..]);
    reply[22..24].copy_from_slice(&checksum.to_be_bytes());
    let (owner, back) = nat.returns(&reply, now).unwrap();
    assert_eq!(owner, 0);
    verify(&back);
    assert_eq!(&back[16..20], &CLIENT.octets());
    assert_eq!(&back[24..26], &7u16.to_be_bytes(), "the client's id again");
    assert_eq!(&back[28..], b"ping-payload");
}

/// The hub's router answers a flow of a client that no longer exists with an
/// ICMP error about the packet the client sent.
#[test]
fn an_icmp_error_about_a_client_packet_is_rewritten_with_its_quote() {
    let mut nat = Nat::new(HUB);
    let now = Instant::now();
    let syn = tcp(
        port(CLIENT, 40_000),
        port(SERVER, 443),
        1000,
        0,
        0x02,
        &[],
        b"",
    );
    let out = nat.out(0, CLIENT, &syn, now).unwrap();
    for carry in [28, 40] {
        // The error quotes the packet as the hub's router saw it, with or
        // without the quoted segment's checksum.
        let error = icmp_error(SERVER, HUB, 3, &out, carry);
        let (owner, back) = nat.returns(&error, now).unwrap();
        assert_eq!(owner, 0);
        verify(&back);
        assert_eq!(&back[16..20], &CLIENT.octets(), "to the client");
        // The quote is the client's own packet again: from the client and its
        // port, still towards the server.
        let quote = 28;
        assert_eq!(&back[quote + 12..quote + 16], &CLIENT.octets());
        assert_eq!(&back[quote + 16..quote + 20], &SERVER.octets());
        assert_eq!(word(&back, quote + 20), 40_000);
        assert_eq!(word(&back, quote + 22), 443);
        assert_eq!(
            word(&back, quote + 2),
            word(&out, 2),
            "the quoted total length"
        );
        assert_eq!(back.len(), quote + carry);
        // Quoted IP header checksum: computed whole once more.
        let quoted_header = header_of(&back[quote..]);
        assert!(checksum_holds(&back[quote..quote + quoted_header]));
        if carry == 40 {
            // The quoted segment checksum moved by what changed in it: the
            // source address and port, and nothing else.
            let moved = readjust(
                word(&out, 20 + 16),
                &[
                    (word(&out, 12), word(&back, quote + 12)),
                    (word(&out, 14), word(&back, quote + 14)),
                    (word(&out, 20), word(&back, quote + 20)),
                ],
            );
            assert_eq!(word(&back, quote + quoted_header + 16), moved);
        }
    }
}

#[test]
fn an_icmp_error_about_an_echo_names_the_clients_id() {
    let mut nat = Nat::new(HUB);
    let now = Instant::now();
    let out = nat
        .out(0, CLIENT, &icmp_echo(CLIENT, SERVER, 7, 1, b"x"), now)
        .unwrap();
    let (owner, back) = nat
        .returns(&icmp_error(SERVER, HUB, 11, &out, 28), now)
        .unwrap();
    assert_eq!(owner, 0);
    verify(&back);
    assert_eq!(&back[28 + 12..28 + 16], &CLIENT.octets());
    assert_eq!(&back[28 + 24..28 + 26], &7u16.to_be_bytes());
}

// ── what is refused ──

#[test]
fn packets_this_cannot_carry_are_refused() {
    let mut nat = Nat::new(HUB);
    let now = Instant::now();
    // From another address than the client's.
    assert!(
        nat.out(
            0,
            CLIENT,
            &udp(port(OTHER, 5000), port(SERVER, 53), b"a", true),
            now
        )
        .is_none()
    );
    // A fragment, IPv6, a truncated packet.
    let mut fragment = udp(port(CLIENT, 5000), port(SERVER, 53), b"a", true);
    fragment[6] = 0x20;
    assert!(nat.out(0, CLIENT, &fragment, now).is_none());
    let v6 = vec![0x60; 48];
    assert!(nat.out(0, CLIENT, &v6, now).is_none());
    let whole = udp(port(CLIENT, 5000), port(SERVER, 53), b"a", true);
    assert!(nat.out(0, CLIENT, &whole[..27], now).is_none());
    // An echo reply of the client's, and an ICMP error of its own.
    let mut reply = icmp_echo(CLIENT, SERVER, 7, 1, b"x");
    reply[20] = 0;
    reply[22..24].fill(0);
    let checksum = internet_checksum(&reply[20..]);
    reply[22..24].copy_from_slice(&checksum.to_be_bytes());
    assert!(nat.out(0, CLIENT, &reply, now).is_none());
    // Broadcast and loopback destinations.
    assert!(
        nat.out(
            0,
            CLIENT,
            &udp(
                port(CLIENT, 5000),
                port(addr([255, 255, 255, 255]), 53),
                b"a",
                true
            ),
            now
        )
        .is_none()
    );
    assert!(
        nat.out(
            0,
            CLIENT,
            &udp(
                port(CLIENT, 5000),
                port(addr([127, 0, 0, 1]), 53),
                b"a",
                true
            ),
            now
        )
        .is_none()
    );
    assert!(nat.is_empty(), "nothing refused leaves a mapping behind");
}

#[test]
fn answers_to_other_addresses_or_unknown_ports_are_not_ours() {
    let mut nat = Nat::new(HUB);
    let now = Instant::now();
    nat.out(
        0,
        CLIENT,
        &udp(port(CLIENT, 5000), port(SERVER, 53), b"a", true),
        now,
    )
    .unwrap();
    assert!(
        nat.returns(&udp(port(SERVER, 53), port(OTHER, 20_000), b"a", true), now)
            .is_none()
    );
    assert!(
        nat.returns(&udp(port(SERVER, 53), port(HUB, 20_001), b"a", true), now)
            .is_none()
    );
    assert!(
        nat.returns(&udp(port(SERVER, 53), port(HUB, 5000), b"a", true), now)
            .is_none()
    );
    // A malformed packet to the right port.
    let mut broken = udp(port(SERVER, 53), port(HUB, 20_000), b"a", true);
    broken[2..4].copy_from_slice(&60u16.to_be_bytes());
    assert!(nat.returns(&broken, now).is_none());
}

// ── lifetime ──

#[test]
fn mappings_of_a_gone_session_and_idle_ones_are_dropped() {
    let start = Instant::now();
    let mut nat = Nat::new(HUB);
    nat.out(
        0,
        CLIENT,
        &udp(port(CLIENT, 5000), port(SERVER, 53), b"a", true),
        start,
    )
    .unwrap();
    nat.out(
        1,
        CLIENT,
        &udp(port(CLIENT, 5001), port(SERVER, 53), b"a", true),
        start,
    )
    .unwrap();
    assert_eq!(nat.len(), 2);

    // Used right before the limit: kept; unused for the limit: dropped.
    let late = start + IDLE - Duration::from_secs(1);
    nat.out(
        0,
        CLIENT,
        &udp(port(CLIENT, 5000), port(SERVER, 53), b"a", true),
        late,
    )
    .unwrap();
    nat.expire(start + IDLE);
    assert_eq!(nat.len(), 1);
    assert!(
        nat.returns(&udp(port(SERVER, 53), port(HUB, 20_001), b"a", true), late)
            .is_none()
    );

    nat.forget(0);
    assert!(nat.is_empty());
    // The freed port is handed out again.
    let out = nat
        .out(
            2,
            CLIENT,
            &udp(port(CLIENT, 5000), port(SERVER, 53), b"a", true),
            late,
        )
        .unwrap();
    assert_eq!(word(&out, 20), 20_002);
}

#[test]
fn a_full_range_gives_way_to_the_mapping_idle_longest() {
    let now = Instant::now();
    let mut nat = Nat::new(HUB);
    let range = svpn::ikev2::nat::PORT_RANGE;
    let capacity = usize::from(*range.end() - *range.start()) + 1;
    // Every session has a port 5000 flow of its own: the range is used up.
    // The first of them has been quiet for 40 seconds longer than the others.
    let flow = |owner: usize| {
        let address = Ipv4Addr::from((0x0a4e_0002u32 + owner as u32).to_be_bytes());
        udp(port(address, 5000), port(SERVER, 53), b"a", true)
    };
    assert!(
        nat.out(
            0,
            addr([10, 78, 0, 2]),
            &flow(0),
            now - Duration::from_secs(40)
        )
        .is_some()
    );
    for owner in 1..capacity {
        let address = Ipv4Addr::from((0x0a4e_0002u32 + owner as u32).to_be_bytes());
        assert!(
            nat.out(owner, address, &flow(owner), now).is_some(),
            "{owner}"
        );
    }
    assert_eq!(nat.len(), capacity);

    // Nothing has been quiet for a minute: a new flow cannot be carried.
    let newcomer = addr([10, 78, 255, 254]);
    let new_flow = udp(port(newcomer, 5000), port(SERVER, 53), b"a", true);
    assert!(
        nat.out(9999, newcomer, &new_flow, now + Duration::from_secs(10))
            .is_none()
    );
    assert_eq!(nat.len(), capacity);

    // Once the first flow has, it gives way, and only it.
    let out = nat
        .out(9999, newcomer, &new_flow, now + Duration::from_secs(61))
        .unwrap();
    assert_eq!(word(&out, 20), *range.start());
    assert_eq!(nat.len(), capacity);
    let (owner, _) = nat
        .returns(
            &udp(port(SERVER, 53), port(HUB, *range.start()), b"a", true),
            now,
        )
        .unwrap();
    assert_eq!(owner, 9999);
    // The second port still belongs to its first owner.
    let (owner, _) = nat
        .returns(
            &udp(port(SERVER, 53), port(HUB, *range.start() + 1), b"a", true),
            now,
        )
        .unwrap();
    assert_eq!(owner, 1);
}
