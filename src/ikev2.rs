//! IKEv2 (RFC 7296) server: phones and computers connect with the VPN client
//! built into their system, and the hub carries their traffic to an exit like
//! its own. The protocol itself is spoken by `ryke`, our fork in `vendor/ryke`.
//!
//! Layout: `server` is the session state machine behind the two UDP sockets,
//! `nat` maps every client flow onto a port of the hub's own address so that
//! the hub's flow router sees a packet it can accept.

pub mod endpoint;
pub mod nat;
pub mod server;

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, ensure};
use base64::Engine as _;
use ryke::Identification;
use ryke::ikev2::sign::{SigningKey, VerifyingKey, cert_has_dns_name};

pub use endpoint::Endpoint;
pub use server::{Datagram, Event, Server};

/// What the config file says about the IKEv2 server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    /// The name the clients know the server by. It is what the server signs
    /// as, and it must be in the certificate.
    pub identity: String,
    /// The server's certificate chain in PEM, the server's own first.
    pub cert_file: PathBuf,
    /// The server's private key in PEM.
    pub key_file: PathBuf,
    /// The name and the password of every client allowed in.
    pub users: Vec<(String, String)>,
    /// The network the clients get one address of each.
    pub clients: crate::sticky::IpNet,
    /// The resolvers the clients are told to use.
    pub dns: Vec<Ipv4Addr>,
}

impl Settings {
    /// Read the certificate and the key and build the server around the hub's
    /// own address `hub`. The key must be the one of the first certificate,
    /// and the name must be in it: a client refuses the server on either
    /// count, so both are checked here.
    pub fn load(&self, hub: Ipv4Addr) -> Result<Server> {
        let key_pem = std::fs::read_to_string(&self.key_file)
            .with_context(|| format!("read ikev2 key {}", self.key_file.display()))?;
        let key = SigningKey::from_pem(&key_pem).context("ikev2 key is not a PEM private key")?;
        let cert_pem = std::fs::read_to_string(&self.cert_file)
            .with_context(|| format!("read ikev2 certificate {}", self.cert_file.display()))?;
        let chain = certificates(&cert_pem).context("ikev2 certificate file")?;
        let leaf = chain
            .first()
            .context("ikev2 certificate file holds no certificate")?;
        ensure!(
            cert_has_dns_name(leaf, &self.identity).unwrap_or(false),
            "ikev2 identity {} is not a name of the certificate",
            self.identity
        );
        let probe = b"the key of this certificate";
        let signature = key
            .sign_auth_data(probe)
            .context("sign with the ikev2 key")?;
        VerifyingKey::from_cert_der(leaf)
            .context("ikev2 certificate cannot be read")?
            .verify_auth_data(&signature, probe)
            .context("ikev2 key does not belong to the ikev2 certificate")?;
        let users = self
            .users
            .iter()
            .map(|(name, password)| (name.clone().into_bytes(), password.clone()))
            .collect();
        Ok(Server::new(server::Config {
            identity: Identification::fqdn(&self.identity),
            chain,
            key,
            users,
            addresses: Addresses::new(self.clients)?,
            dns: self.dns.clone(),
            hub,
        }))
    }
}

/// Every `CERTIFICATE` block of a PEM file, as DER and in file order.
pub fn certificates(pem: &str) -> Result<Vec<Vec<u8>>> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut out = Vec::new();
    let mut rest = pem;
    while let Some((before, body)) = rest.split_once(BEGIN) {
        ensure!(before.trim().is_empty(), "text outside a PEM block");
        let (block, tail) = body
            .split_once(END)
            .context("a CERTIFICATE block does not end")?;
        let text: String = block.chars().filter(|c| !c.is_whitespace()).collect();
        let der = base64::engine::general_purpose::STANDARD
            .decode(text.as_bytes())
            .context("a CERTIFICATE block is not base64")?;
        ensure!(!der.is_empty(), "an empty CERTIFICATE block");
        out.push(der);
        rest = tail;
    }
    ensure!(rest.trim().is_empty(), "text outside a PEM block");
    Ok(out)
}

/// The addresses the clients are given, one each.
#[derive(Debug)]
pub struct Addresses {
    first: u32,
    taken: Vec<bool>,
}

impl Addresses {
    /// The usable addresses of a network: every one but the network's own
    /// and the broadcast. A network of less than eight addresses has too
    /// few to be useful, and one of more than 65536 is a mistake.
    pub fn new(network: crate::sticky::IpNet) -> Result<Self> {
        let size = 1u64 << (32 - u32::from(network.prefix));
        ensure!(size >= 8, "ikev2 clients network {network} is too small");
        ensure!(
            size <= 65_536,
            "ikev2 clients network {network} is too large"
        );
        Ok(Addresses {
            first: u32::from(network.addr) + 1,
            taken: vec![false; (size - 2) as usize],
        })
    }

    /// An address nobody holds, or `None` when every one is taken.
    pub fn lease(&mut self) -> Option<Ipv4Addr> {
        let index = self.taken.iter().position(|taken| !taken)?;
        self.taken[index] = true;
        Some(Ipv4Addr::from(self.first + index as u32))
    }

    /// Give an address back.
    pub fn release(&mut self, address: Ipv4Addr) {
        let Some(index) = u32::from(address).checked_sub(self.first) else {
            return;
        };
        if let Ok(index) = usize::try_from(index)
            && let Some(taken) = self.taken.get_mut(index)
        {
            *taken = false;
        }
    }

    /// How many addresses are taken.
    pub fn len(&self) -> usize {
        self.taken.iter().filter(|taken| **taken).count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Counters for the stats report.
#[derive(Debug, Default)]
pub struct Stats {
    /// Clients that finished `IKE_AUTH` since the start.
    pub connected: AtomicU64,
    /// `IKE_AUTH` exchanges that ended in a refusal since the start.
    pub refused: AtomicU64,
    /// Packets and bytes carried in and out of the tunnels since the start.
    pub packets_in: AtomicU64,
    pub packets_out: AtomicU64,
    pub bytes_in: AtomicU64,
    pub bytes_out: AtomicU64,
}

/// The line for the periodic stats report.
pub fn report(stats: &Stats, active: usize, addresses_taken: usize) -> String {
    let load = |field: &AtomicU64| field.load(Ordering::Relaxed);
    format!(
        "ikev2: clients {active} | addresses {addresses_taken} | connected {} | refused {} | in {} pkt / {} B | out {} pkt / {} B",
        load(&stats.connected),
        load(&stats.refused),
        load(&stats.packets_in),
        load(&stats.bytes_in),
        load(&stats.packets_out),
        load(&stats.bytes_out)
    )
}
