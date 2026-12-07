//! A minimal blocking IKEv2 **initiator** (client) over UDP.

use std::io;
use std::net::{Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::time::Duration;

use crate::entropy::Entropy;
use crate::esp::ChildSa;
use crate::ikev2::exchange::{
    CompletedSaInit, LocalSecret, default_offer, initiator_complete, initiator_request,
};
use crate::ikev2::ike_auth::{self, AuthConfig};
use crate::ikev2::payload::Identification;
use crate::ikev2::sk::IV_LEN;
use crate::role::Role;
use crate::transport::{DriverError, UdpTransport};

const NONCE_LEN: usize = 32;

/// A UDP IKEv2 initiator driven by an [`Entropy`] source.
pub struct Client<E> {
    transport: UdpTransport,
    entropy: E,
}

impl<E: Entropy> Client<E> {
    /// Bind a local socket (use `"0.0.0.0:0"` for an ephemeral source port).
    pub fn bind(addr: impl ToSocketAddrs, entropy: E) -> io::Result<Self> {
        Ok(Self {
            transport: UdpTransport::bind(addr)?,
            entropy,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.transport.local_addr()
    }

    pub fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        self.transport.set_read_timeout(dur)
    }

    /// Run `IKE_SA_INIT` against `server` and return our completed state. Sends
    /// our default offer, waits for the response, and derives the keys.
    pub fn sa_init(&mut self, server: SocketAddr) -> Result<CompletedSaInit, DriverError> {
        let local = LocalSecret::generate(&mut self.entropy, NONCE_LEN);
        let request = initiator_request(&local, &default_offer())?;
        self.transport.send_to(&request, server)?;
        let (response, _from) = self.transport.recv_from()?;
        Ok(initiator_complete(&local, &request, &response)?)
    }
}

/// What the initiator has after `IKE_AUTH`.
pub struct Authenticated {
    /// The responder's verified identity.
    pub peer: Identification,
    /// The SPI the responder chose for its end of the CHILD SA.
    pub peer_child_spi: u32,
    /// The inner IPv4 the responder assigned via its Configuration Payload.
    pub assigned_ip: Option<Ipv4Addr>,
    /// The responder's answer, for reading what it chose for the CHILD SA
    /// with [`ike_auth::child_suite_from_response`].
    pub response: Vec<u8>,
}

impl<E: Entropy> Client<E> {
    /// After a completed SA_INIT, run `IKE_AUTH` (PSK or certificate) against
    /// `server` and verify its answer.
    pub fn authenticate(
        &mut self,
        server: SocketAddr,
        sa: &CompletedSaInit,
        cfg: &AuthConfig,
        child_spi: u32,
    ) -> Result<Authenticated, DriverError> {
        let mut iv = [0u8; IV_LEN];
        self.entropy.fill(&mut iv);
        let request = ike_auth::initiator_auth_request(sa, cfg, child_spi, &iv)?;
        self.transport.send_to(&request, server)?;
        let (response, _from) = self.transport.recv_from()?;
        let (peer, peer_child_spi, assigned_ip) =
            ike_auth::initiator_verify_auth(sa, &response, cfg)?;
        Ok(Authenticated {
            peer,
            peer_child_spi,
            assigned_ip,
            response,
        })
    }

    /// Full handshake: `IKE_SA_INIT` then `IKE_AUTH`. Returns the established IKE
    /// SA, the outcome of the authentication, and the ESP CHILD SA (data-plane
    /// keys) derived for the given `child_spi`.
    pub fn connect(
        &mut self,
        server: SocketAddr,
        cfg: &AuthConfig,
        child_spi: u32,
    ) -> Result<(CompletedSaInit, Authenticated, ChildSa), DriverError> {
        let sa = self.sa_init(server)?;
        let auth = self.authenticate(server, &sa, cfg, child_spi)?;
        let algorithm = ike_auth::child_suite_from_response(&sa, &auth.response)?.algorithm;
        let child = ChildSa::derive(
            &sa.keys.sk_d,
            &sa.ni,
            &sa.nr,
            Role::Initiator,
            child_spi,
            auth.peer_child_spi,
            algorithm,
        )?;
        Ok((sa, auth, child))
    }
}
