//! A VPN client built from `ryke`'s initiator, to drive the IKEv2 server the
//! way a phone does: `IKE_SA_INIT` from port 500, everything else from 4500
//! behind the non-ESP marker.

// Some of the including test targets use part of the fixture.
#![allow(dead_code)]

use std::net::{Ipv4Addr, SocketAddr};

use ryke::ikev2::exchange::{CompletedSaInit, LocalSecret, initiator_complete, initiator_request};
use ryke::ikev2::ike_auth::child_suite_from_response;
use ryke::ikev2::message::{PayloadType, payloads};
use ryke::ikev2::payload::SecurityAssociation;
use ryke::ikev2::sk::open_encrypted;
use ryke::{ChildSa, EapEvent, EapInitiator, Identification, Role, SeedEntropy, ServerVerify};

/// The hub's own address in the tests.
pub const HUB: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 2);
/// The server's name.
pub const SERVER: &str = "vpn.test";
/// The server's certificate.
pub const CERT: &[u8] = include_bytes!("vpn-test-cert.der");
/// The server's private key, PKCS#8.
pub const KEY: &[u8] = include_bytes!("vpn-test-key.der");
/// Next Header of an IPv4 packet inside ESP.
pub const IPV4: u8 = 4;

pub struct Phone {
    /// Where the phone talks from, on UDP 4500.
    pub address: SocketAddr,
    /// Where its `IKE_SA_INIT` comes from.
    pub sa_init_from: SocketAddr,
    pub local: LocalSecret,
    pub sa: Option<CompletedSaInit>,
    pub eap: Option<EapInitiator>,
    pub child_spi: u32,
    pub child: Option<ChildSa>,
    pub entropy: SeedEntropy,
    /// The Message ID of the phone's next request.
    pub next_id: u32,
}

impl Phone {
    pub fn new(ip: [u8; 4], seed: u64) -> Self {
        Phone {
            address: SocketAddr::new(Ipv4Addr::from(ip).into(), 4500),
            sa_init_from: SocketAddr::new(Ipv4Addr::from(ip).into(), 500),
            local: LocalSecret::generate(&mut SeedEntropy::new(seed), 32),
            sa: None,
            eap: None,
            child_spi: 0x1234_0000 | u32::from(seed as u16),
            child: None,
            entropy: SeedEntropy::new(seed ^ 0x5555),
            next_id: 2,
        }
    }

    /// The port the `IKE_SA_INIT` request comes from.
    pub fn port_500(&self) -> SocketAddr {
        self.sa_init_from
    }

    /// The `IKE_SA_INIT` request.
    pub fn sa_init(&mut self) -> Vec<u8> {
        self.next_id = 2;
        initiator_request(&self.local, &ryke::ikev2::exchange::default_offer()).unwrap()
    }

    /// Take the server's answer to `request`.
    pub fn sa_init_done(&mut self, request: &[u8], response: &[u8]) {
        self.sa = Some(initiator_complete(&self.local, request, response).unwrap());
    }

    /// The first `IKE_AUTH` message: the identity and the CHILD SA offer,
    /// no AUTH, which says the phone authenticates with EAP.
    pub fn auth_start(&mut self, user: &str, password: &str, verify: ServerVerify) -> Vec<u8> {
        let eap = EapInitiator::new(
            self.sa.clone().unwrap(),
            Identification::fqdn(user),
            user.as_bytes().to_vec(),
            password.to_owned(),
            self.child_spi,
            verify,
        );
        let message = eap.start(&mut self.entropy).unwrap();
        self.eap = Some(eap);
        message
    }

    pub fn auth_reply(&mut self, response: &[u8]) -> EapEvent {
        self.eap
            .as_mut()
            .unwrap()
            .handle(response, &mut self.entropy)
            .unwrap()
    }

    /// The ESP SA once the server answered the last `IKE_AUTH` message.
    pub fn child_from(&mut self, final_response: &[u8]) {
        let sa = self.sa.as_ref().unwrap();
        let algorithm = child_suite_from_response(sa, final_response)
            .unwrap()
            .algorithm;
        let peer_spi = peer_spi(final_response, sa).unwrap();
        self.child = Some(
            ChildSa::derive(
                &sa.keys.sk_d,
                &sa.ni,
                &sa.nr,
                Role::Initiator,
                self.child_spi,
                peer_spi,
                algorithm,
            )
            .unwrap(),
        );
    }

    /// An IP packet of the phone's, in ESP.
    pub fn esp(&mut self, packet: &[u8], next_header: u8) -> Vec<u8> {
        self.child
            .as_mut()
            .unwrap()
            .outbound
            .seal(packet, next_header, &mut self.entropy)
            .unwrap()
    }

    /// Open what the server sent back in ESP.
    pub fn open(&mut self, datagram: &[u8]) -> (Vec<u8>, u8) {
        self.child.as_mut().unwrap().inbound.open(datagram).unwrap()
    }
}

/// The SPI the server chose for its end of the CHILD SA, from the `SAr2`
/// of its last `IKE_AUTH` answer.
pub fn peer_spi(response: &[u8], sa: &CompletedSaInit) -> Option<u32> {
    let (first, inner) = open_encrypted(response, &sa.peer_cipher().ok()?).ok()?;
    for payload in payloads(first, &inner) {
        let payload = payload.ok()?;
        if payload.payload_type == PayloadType::SecurityAssociation {
            let offer = SecurityAssociation::parse(payload.data).ok()?;
            let spi = offer.proposals.first()?.spi.get(..4)?;
            return Some(u32::from_be_bytes(spi.try_into().ok()?));
        }
    }
    None
}
