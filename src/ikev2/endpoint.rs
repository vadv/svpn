//! The two UDP sockets behind the server: what came in, and where the
//! answers go.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Instant;

use anyhow::{Context, Result};
use tokio::net::UdpSocket;

use super::server::{Datagram, Event, Server};

/// The server with its sockets, UDP 500 and 4500.
pub struct Endpoint {
    pub server: Server,
    port_500: UdpSocket,
    port_4500: UdpSocket,
}

impl Endpoint {
    /// Bind UDP 500 and 4500 on every address. Fails when another process
    /// holds either.
    pub async fn bind(server: Server) -> Result<Self> {
        let port_500 = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 500))
            .await
            .context("bind ikev2 udp 500")?;
        let port_4500 = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 4500))
            .await
            .context("bind ikev2 udp 4500")?;
        Ok(Endpoint {
            server,
            port_500,
            port_4500,
        })
    }

    /// The server around sockets that are bound already.
    pub fn new(server: Server, port_500: UdpSocket, port_4500: UdpSocket) -> Self {
        Endpoint {
            server,
            port_500,
            port_4500,
        }
    }

    pub fn port_500(&self) -> &UdpSocket {
        &self.port_500
    }

    pub fn port_4500(&self) -> &UdpSocket {
        &self.port_4500
    }

    /// One datagram in from `from`, arrived on UDP `port`. What answers it
    /// is sent right away; the events the server raised come back.
    pub fn handle(
        &mut self,
        from: SocketAddr,
        port: u16,
        datagram: &[u8],
        now: Instant,
    ) -> Vec<Event> {
        for out in self.server.handle(from, port, datagram, now) {
            self.send(&out);
        }
        self.server.events()
    }

    /// A packet of the hub's that answers a client's flow: sent into the
    /// tunnel. `false` when no client flow is waiting for it.
    pub fn returns(&mut self, packet: &[u8], now: Instant) -> bool {
        let Some(out) = self.server.returns(packet, now) else {
            return false;
        };
        self.send(&out);
        true
    }

    /// The server's timers; what they bring is sent.
    pub fn tick(&mut self, now: Instant) {
        for out in self.server.tick(now) {
            self.send(&out);
        }
    }

    /// The events since the last call.
    pub fn events(&mut self) -> Vec<Event> {
        self.server.events()
    }

    /// Send without waiting: a datagram lost to a full socket buffer is
    /// lost like any other on UDP.
    fn send(&self, datagram: &Datagram) {
        let socket = if datagram.port == 4500 {
            &self.port_4500
        } else {
            &self.port_500
        };
        let _ = socket.try_send_to(&datagram.bytes, datagram.to);
    }
}
