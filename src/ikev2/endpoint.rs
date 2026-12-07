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
    #[cfg(target_os = "linux")]
    routes: Option<crate::local_proxy::egress::RouteTable>,
}

impl Endpoint {
    /// Bind UDP 500 and 4500 on every address. Fails when another process
    /// holds either.
    pub async fn bind(server: Server, _tun: &str) -> Result<Self> {
        #[cfg(target_os = "linux")]
        let routes = crate::local_proxy::egress::RouteTable::load(_tun).ok();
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
            #[cfg(target_os = "linux")]
            routes,
        })
    }

    /// The server around sockets that are bound already.
    pub fn new(server: Server, port_500: UdpSocket, port_4500: UdpSocket) -> Self {
        Endpoint {
            server,
            port_500,
            port_4500,
            #[cfg(target_os = "linux")]
            routes: None,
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
        #[cfg(target_os = "linux")]
        if let Some(routes) = &self.routes
            && let SocketAddr::V4(to) = datagram.to
            && let Some(device) = routes.device_for(*to.ip())
        {
            if let Err(error) = send_on(socket, &datagram.bytes, datagram.to, device) {
                crate::debug!(
                    "ikev2: send to {} via {device} failed: {error}",
                    datagram.to
                );
            }
            return;
        }
        let _ = socket.try_send_to(&datagram.bytes, datagram.to);
    }
}

/// Send one IPv4 datagram through the interface of its destination, without
/// letting the full-tunnel /1 routes send it back into our own TUN.
#[cfg(target_os = "linux")]
fn send_on(socket: &UdpSocket, bytes: &[u8], to: SocketAddr, device: &str) -> std::io::Result<()> {
    use nix::libc;
    use nix::net::if_::if_nametoindex;
    use nix::sys::socket::{ControlMessage, MsgFlags, SockaddrIn, sendmsg};
    use std::io::IoSlice;
    use std::os::fd::AsRawFd;

    let index =
        if_nametoindex(device).map_err(|errno| std::io::Error::from_raw_os_error(errno as i32))?;
    let info = libc::in_pktinfo {
        ipi_ifindex: index as i32,
        ipi_spec_dst: libc::in_addr { s_addr: 0 },
        ipi_addr: libc::in_addr { s_addr: 0 },
    };
    let SocketAddr::V4(to) = to else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "IP_PKTINFO needs IPv4",
        ));
    };
    let address = SockaddrIn::new(
        to.ip().octets()[0],
        to.ip().octets()[1],
        to.ip().octets()[2],
        to.ip().octets()[3],
        to.port(),
    );
    let iov = [IoSlice::new(bytes)];
    let control = [ControlMessage::Ipv4PacketInfo(&info)];
    let sent = sendmsg(
        socket.as_raw_fd(),
        &iov,
        &control,
        MsgFlags::MSG_DONTWAIT,
        Some(&address),
    )
    .map_err(|errno| std::io::Error::from_raw_os_error(errno as i32))?;
    if sent != bytes.len() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::WriteZero,
            "short UDP sendmsg",
        ));
    }
    Ok(())
}
