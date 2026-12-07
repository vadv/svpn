//! The IKEv2 server inside the hub, over real UDP sockets: a VPN client's
//! packets reach the flow router like the host's own, and the answers come
//! back into the tunnel, with or without the client TUN.

mod common;

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use common::ikev2::{CERT, HUB, IPV4, KEY, Phone, SERVER};
use ryke::ikev2::message::{ExchangeType, IkeHeader};
use ryke::ikev2::sign::SigningKey;
use ryke::{Identification, ServerVerify};
use svpn::hooks::Hooks;
use svpn::hub::Hub;
use svpn::ikev2::{Addresses, Endpoint, Server, server::Config};
use svpn::link_io::{Epoch, Event as LinkEvent, Packet};
use svpn::{hub::QUEUE, packet};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::timeout;

const EXIT: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
const CLIENT: Ipv4Addr = Ipv4Addr::new(10, 78, 0, 1);
const EPOCH: Epoch = Epoch {
    link: 0,
    generation: 1,
};

/// The hub with the IKEv2 server on loopback sockets, the phone with its
/// two sockets, and the link's channel of forwarded packets.
struct Stand {
    hub: Hub,
    phone: Phone,
    /// The phone's sockets, for `IKE_SA_INIT` and for everything else.
    phone_500: UdpSocket,
    phone_4500: UdpSocket,
    server_500: SocketAddr,
    server_4500: SocketAddr,
    forwarded: mpsc::Receiver<Packet>,
}

async fn stand() -> Stand {
    let mut hub = common::hub::dashboard_hub();
    let server = Server::new(Config {
        identity: Identification::fqdn(SERVER),
        chain: vec![CERT.to_vec()],
        key: SigningKey::ecdsa_p256_from_pkcs8_der(KEY).unwrap(),
        users: [("dmitry".as_bytes().to_vec(), "secret".to_owned())].into(),
        addresses: Addresses::new(svpn::sticky::IpNet::parse("10.78.0.0/24").unwrap()).unwrap(),
        dns: vec![Ipv4Addr::new(192, 168, 0, 1)],
        hub: HUB,
    });
    let server_500_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_4500_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_500 = server_500_socket.local_addr().unwrap();
    let server_4500 = server_4500_socket.local_addr().unwrap();
    hub.ikev2 = Some(Endpoint::new(server, server_500_socket, server_4500_socket));
    let (outgoing, forwarded) = mpsc::channel(QUEUE);
    hub.links[0].outgoing = Some(outgoing);

    let phone_500 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let phone_4500 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut phone = Phone::new([127, 0, 0, 1], 1);
    phone.address = phone_4500.local_addr().unwrap();
    phone.sa_init_from = phone_500.local_addr().unwrap();
    Stand {
        hub,
        phone,
        phone_500,
        phone_4500,
        server_500,
        server_4500,
        forwarded,
    }
}

/// A datagram of the phone's through the hub, and the one answer that
/// comes back on the same socket.
async fn round_trip(
    hub: &mut Hub,
    socket: &UdpSocket,
    server: SocketAddr,
    port: u16,
    datagram: &[u8],
) -> Vec<u8> {
    socket.send_to(datagram, server).await.unwrap();
    let from = socket.local_addr().unwrap();
    hub.ikev2_datagram(from, port, datagram, &mut None, HUB, from)
        .await
        .unwrap();
    let mut buffer = vec![0u8; 65535];
    let (length, peer) = timeout(Duration::from_secs(5), socket.recv_from(&mut buffer))
        .await
        .expect("an answer")
        .unwrap();
    assert_eq!(
        peer, server,
        "answered from the socket the datagram came to"
    );
    buffer[..length].to_vec()
}

/// Bring the phone through the whole exchange.
async fn connect(stand: &mut Stand) {
    let request = stand.phone.sa_init();
    let answer = round_trip(
        &mut stand.hub,
        &stand.phone_500,
        stand.server_500,
        500,
        &request,
    )
    .await;
    stand.phone.sa_init_done(&request, &answer);
    let mut message = stand
        .phone
        .auth_start("dmitry", "secret", ServerVerify::Insecure);
    loop {
        let wrapped = ryke::ikev2::natt::wrap_ike_4500(&message);
        let answer = round_trip(
            &mut stand.hub,
            &stand.phone_4500,
            stand.server_4500,
            4500,
            &wrapped,
        )
        .await;
        assert_eq!(&answer[..4], &[0, 0, 0, 0], "IKE behind the marker");
        let response = answer[4..].to_vec();
        match stand.phone.auth_reply(&response) {
            ryke::EapEvent::Reply(next) => message = next,
            ryke::EapEvent::Established(_) => {
                stand.phone.child_from(&response);
                break;
            }
            other => panic!("the exchange ends well, not with {other:?}"),
        }
    }
    let clients = stand.hub.ikev2.as_ref().unwrap().server.clients();
    assert_eq!(clients, vec![(0, CLIENT, "dmitry")]);
}

/// What the phone sends in ESP goes through the hub; what comes back for
/// the phone arrives on its socket.
async fn into_the_tunnel(stand: &mut Stand, packet: &[u8]) -> Packet {
    let esp = stand.phone.esp(packet, IPV4);
    stand
        .phone_4500
        .send_to(&esp, stand.server_4500)
        .await
        .unwrap();
    let from = stand.phone_4500.local_addr().unwrap();
    stand
        .hub
        .ikev2_datagram(from, 4500, &esp, &mut None, HUB, from)
        .await
        .unwrap();
    timeout(Duration::from_secs(5), stand.forwarded.recv())
        .await
        .expect("the packet reaches the link")
        .expect("the link is open")
}

async fn from_the_link(stand: &mut Stand, id: u64, packet: &[u8]) -> Vec<u8> {
    let params = stand.hub.links[0].params.clone();
    let (mut started, mut hooks) = (None, Hooks::default());
    stand
        .hub
        .handle_event(
            EPOCH,
            LinkEvent::Packet(Packet {
                id,
                bytes: packet.to_vec(),
            }),
            &mut None,
            &params,
            &mut started,
            &mut hooks,
        )
        .await
        .unwrap();
    let mut buffer = vec![0u8; 65535];
    let (length, peer) = timeout(
        Duration::from_secs(5),
        stand.phone_4500.recv_from(&mut buffer),
    )
    .await
    .expect("the answer reaches the phone")
    .unwrap();
    assert_eq!(peer, stand.server_4500);
    let (inner, next_header) = stand.phone.open(&buffer[..length]);
    assert_eq!(next_header, IPV4);
    inner
}

// ── packets ──

#[tokio::test]
async fn a_clients_udp_flow_crosses_the_hub_and_its_answer_returns() {
    let mut stand = stand().await;
    connect(&mut stand).await;

    // The phone's query, as the flow router gets it: from the hub's address.
    let query = packet::udp_datagram(
        "10.78.0.1:5000".parse().unwrap(),
        "1.1.1.1:53".parse().unwrap(),
        b"query",
    )
    .unwrap();
    let forwarded = into_the_tunnel(&mut stand, &query).await;
    assert_eq!(
        forwarded.bytes,
        packet::udp_datagram(
            "10.77.0.2:20000".parse().unwrap(),
            "1.1.1.1:53".parse().unwrap(),
            b"query",
        )
        .unwrap()
    );
    let parsed = packet::parse(&forwarded.bytes, true).unwrap();
    assert!(parsed.flow.valid_for(HUB));

    // The exit's answer goes back into the tunnel without a client TUN.
    let reply = packet::udp_datagram(
        "1.1.1.1:53".parse().unwrap(),
        "10.77.0.2:20000".parse().unwrap(),
        b"answer",
    )
    .unwrap();
    let inner = from_the_link(&mut stand, forwarded.id, &reply).await;
    assert_eq!(
        inner,
        packet::udp_datagram(
            "1.1.1.1:53".parse().unwrap(),
            "10.78.0.1:5000".parse().unwrap(),
            b"answer",
        )
        .unwrap()
    );
    // An answer to a flow nobody opened is nobody's: nothing reaches the
    // phone.
    let other = packet::udp_datagram(
        "1.1.1.1:53".parse().unwrap(),
        "10.77.0.2:20001".parse().unwrap(),
        b"answer",
    )
    .unwrap();
    let params = stand.hub.links[0].params.clone();
    let (mut started, mut hooks) = (None, Hooks::default());
    stand
        .hub
        .handle_event(
            EPOCH,
            LinkEvent::Packet(Packet {
                id: forwarded.id,
                bytes: other,
            }),
            &mut None,
            &params,
            &mut started,
            &mut hooks,
        )
        .await
        .unwrap();
    assert!(
        timeout(
            Duration::from_millis(200),
            stand.phone_4500.recv_from(&mut [0u8; 1])
        )
        .await
        .is_err()
    );
    // The report says what happened.
    let report = stand.hub.stats_report(Duration::from_secs(1));
    assert!(
        report.contains("ikev2: clients 1 | addresses 1 | connected 1 | refused 0 | in 1 pkt /"),
        "{report}"
    );
}

#[tokio::test]
async fn a_clients_closed_tcp_flow_gets_its_reset_in_the_tunnel() {
    let mut stand = stand().await;
    connect(&mut stand).await;
    // A TCP segment of a connection the hub knows nothing about: an ACK.
    let segment = tcp_ack(CLIENT, EXIT, 4000, 7);
    let esp = stand.phone.esp(&segment, IPV4);
    stand
        .phone_4500
        .send_to(&esp, stand.server_4500)
        .await
        .unwrap();
    let from = stand.phone_4500.local_addr().unwrap();
    stand
        .hub
        .ikev2_datagram(from, 4500, &esp, &mut None, HUB, from)
        .await
        .unwrap();
    let mut buffer = vec![0u8; 65535];
    let (length, _) = timeout(
        Duration::from_secs(5),
        stand.phone_4500.recv_from(&mut buffer),
    )
    .await
    .expect("the reset reaches the phone")
    .unwrap();
    let (inner, _) = stand.phone.open(&buffer[..length]);
    let reset = packet::parse(&inner, false).unwrap();
    assert!(reset.is_rst, "{inner:02x?}");
    assert_eq!(&inner[12..16], &EXIT.octets());
    assert_eq!(&inner[16..20], &CLIENT.octets());
}

/// An ACK of an established connection, as the phone sends it.
fn tcp_ack(source: Ipv4Addr, destination: Ipv4Addr, seq: u32, ack: u32) -> Vec<u8> {
    let mut segment = vec![0u8; 40];
    segment[0] = 0x45;
    segment[2..4].copy_from_slice(&40u16.to_be_bytes());
    segment[9] = 6;
    segment[12..16].copy_from_slice(&source.octets());
    segment[16..20].copy_from_slice(&destination.octets());
    segment[20..22].copy_from_slice(&40_000u16.to_be_bytes());
    segment[22..24].copy_from_slice(&443u16.to_be_bytes());
    segment[24..28].copy_from_slice(&seq.to_be_bytes());
    segment[28..32].copy_from_slice(&ack.to_be_bytes());
    segment[32] = 0x50;
    segment[33] = 0x10;
    segment[34..36].copy_from_slice(&0x2000u16.to_be_bytes());
    let checksum = packet::internet_checksum(&segment[..20]);
    segment[10..12].copy_from_slice(&checksum.to_be_bytes());
    segment
}

// ── sessions ──

#[tokio::test]
async fn a_disconnected_client_releases_its_address_and_flows() {
    let mut stand = stand().await;
    connect(&mut stand).await;
    let query = packet::udp_datagram(
        "10.78.0.1:5000".parse().unwrap(),
        "1.1.1.1:53".parse().unwrap(),
        b"query",
    )
    .unwrap();
    let forwarded = into_the_tunnel(&mut stand, &query).await;
    // The phone goes away without a word: the probes go unanswered.
    let start = std::time::Instant::now();
    let mut probes = Vec::new();
    // Every probe is an empty INFORMATIONAL request to the phone's socket.
    for second in [61, 81, 101] {
        let mut buffer = vec![0u8; 65535];
        stand
            .hub
            .ikev2
            .as_mut()
            .unwrap()
            .tick(start + Duration::from_secs(second));
        let (length, peer) = timeout(
            Duration::from_secs(5),
            stand.phone_4500.recv_from(&mut buffer),
        )
        .await
        .expect("a probe reaches the phone")
        .unwrap();
        assert_eq!(peer, stand.server_4500);
        probes.push(buffer[..length].to_vec());
    }
    assert_eq!(probes.len(), 3);
    let ids: Vec<u32> = probes
        .iter()
        .map(|probe| {
            let header = IkeHeader::parse(&probe[4..]).unwrap();
            assert_eq!(header.exchange_type, ExchangeType::Informational);
            assert!(!header.flags.response);
            header.message_id
        })
        .collect();
    assert_eq!(ids, [0, 0, 0], "the same first request, sent again");
    // The fourth silence ends the session: address and flows are gone.
    assert!(
        stand
            .hub
            .ikev2
            .as_mut()
            .unwrap()
            .server
            .tick(start + Duration::from_secs(121))
            .is_empty()
    );
    assert!(
        stand
            .hub
            .ikev2
            .as_ref()
            .unwrap()
            .server
            .clients()
            .is_empty()
    );
    assert_eq!(
        stand.hub.ikev2.as_ref().unwrap().server.addresses_taken(),
        0
    );
    let reply = packet::udp_datagram(
        "1.1.1.1:53".parse().unwrap(),
        "10.77.0.2:20000".parse().unwrap(),
        b"answer",
    )
    .unwrap();
    let params = stand.hub.links[0].params.clone();
    let (mut started, mut hooks) = (None, Hooks::default());
    stand
        .hub
        .handle_event(
            EPOCH,
            LinkEvent::Packet(Packet {
                id: forwarded.id,
                bytes: reply,
            }),
            &mut None,
            &params,
            &mut started,
            &mut hooks,
        )
        .await
        .unwrap();
    assert!(
        timeout(
            Duration::from_millis(200),
            stand.phone_4500.recv_from(&mut [0u8; 1])
        )
        .await
        .is_err()
    );
}
