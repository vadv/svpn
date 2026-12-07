//! Address translation for the VPN clients: every client flow leaves towards
//! the hub's flow router from the hub's own address and a port of ours, so the
//! router sees a packet it already understands. Replies to that address and
//! port come back here and are turned towards the client again.
//!
//! Only whole IPv4 packets of TCP, UDP and ICMP echo pass, and the ICMP errors
//! the hub's router quotes for them. TCP connections get their maximum segment
//! size held down: the tunnel adds about 70 bytes to every packet, and a
//! phone has no way to learn that.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::ops::RangeInclusive;
use std::time::{Duration, Instant};

use crate::packet;

/// The ports the hub's address shows for client flows. Below the range the
/// kernel hands out to sockets, and away from the pool's lock ports.
pub const PORT_RANGE: RangeInclusive<u16> = 20000..=24999;
/// Segment size the clients' TCP connections are held to, so that a full
/// segment fits IKEv2/ESP/UDP even inside a 1280-byte mobile path.
pub const MSS: u16 = 1200;
/// A mapping nobody uses for this long is dropped.
pub const IDLE: Duration = Duration::from_secs(1800);
/// When the range is exhausted, a mapping idle at least this long gives way.
const CROWDED_IDLE: Duration = Duration::from_secs(60);

const TCP: u8 = 6;
const UDP: u8 = 17;
const ICMP: u8 = 1;

/// One client flow as the hub sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mapping {
    /// The session the flow belongs to.
    pub owner: usize,
    /// The client's own address.
    pub client: Ipv4Addr,
    /// The client's own port; for ICMP, the echo id.
    pub port: u16,
    last_used: Instant,
}

/// The client flows mapped onto the hub's address.
#[derive(Debug)]
pub struct Nat {
    hub: Ipv4Addr,
    /// By the port the hub's address shows.
    by_port: HashMap<u16, Mapping>,
    /// By the client flow: session, address and port, to that same port.
    flows: HashMap<(usize, Ipv4Addr, u16), u16>,
    next: u16,
}

impl Nat {
    pub fn new(hub: Ipv4Addr) -> Self {
        Nat {
            hub,
            by_port: HashMap::new(),
            flows: HashMap::new(),
            next: *PORT_RANGE.start(),
        }
    }

    /// The address the client flows leave from.
    pub fn hub(&self) -> Ipv4Addr {
        self.hub
    }

    pub fn len(&self) -> usize {
        self.by_port.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_port.is_empty()
    }

    /// The packet the hub's router gets for one that client `client` of
    /// session `owner` sent. `None` for anything this cannot carry: a packet
    /// that is not whole IPv4 of TCP, UDP or an ICMP echo, or one from another
    /// address than the client's.
    pub fn out(
        &mut self,
        owner: usize,
        client: Ipv4Addr,
        packet: &[u8],
        now: Instant,
    ) -> Option<Vec<u8>> {
        let parsed = packet::parse(packet, true)?;
        if !parsed.flow.valid_for(client) || parsed.flow.protocol == ICMP && !parsed.can_open {
            return None;
        }
        let flow = (owner, client, parsed.flow.source_port);
        let port = match self.flows.get(&flow) {
            Some(port) => {
                self.by_port.get_mut(port)?.last_used = now;
                *port
            }
            None => {
                let port = self.claim(now)?;
                self.by_port.insert(
                    port,
                    Mapping {
                        owner,
                        client,
                        port: parsed.flow.source_port,
                        last_used: now,
                    },
                );
                self.flows.insert(flow, port);
                port
            }
        };
        to_hub(packet, self.hub, port)
    }

    /// The session and the packet for one the hub's router wrote to the hub's
    /// address, when it is an answer to a client flow; `None` otherwise.
    pub fn returns(&mut self, packet: &[u8], now: Instant) -> Option<(usize, Vec<u8>)> {
        if ihl(packet).is_none() || packet[16..20] != self.hub.octets() {
            return None;
        }
        // An ICMP error is about the quoted datagram, so only the others get
        // the hub's own parsing; the hub's parser also names the ends of a
        // packet from the server's point of view, which is why the address
        // above is read directly.
        if !matches!(packet[9], ICMP) {
            packet::parse(packet, false)?;
        }
        let port = answered_port(packet)?;
        let mapping = *self.by_port.get(&port)?;
        self.by_port.get_mut(&port)?.last_used = now;
        let back = to_client(packet, mapping.client, mapping.port)?;
        Some((mapping.owner, back))
    }

    /// Drop every flow of a session that is gone.
    pub fn forget(&mut self, owner: usize) {
        self.flows.retain(|(session, _, _), _| *session != owner);
        self.by_port.retain(|_, mapping| mapping.owner != owner);
    }

    /// Drop the flows nobody used for [`IDLE`].
    pub fn expire(&mut self, now: Instant) {
        self.drop_where(|mapping| now.saturating_duration_since(mapping.last_used) >= IDLE);
    }

    /// A port no flow holds; `None` when every one is in use, and none of
    /// them has been quiet for [`CROWDED_IDLE`].
    fn claim(&mut self, now: Instant) -> Option<u16> {
        let mut port = self.next;
        loop {
            if !self.by_port.contains_key(&port) {
                break;
            }
            port = next_port(port);
            if port == self.next {
                // Every port is in use: the flow quiet longest gives way.
                let (port, mapping) = self
                    .by_port
                    .iter()
                    .min_by_key(|(_, mapping)| mapping.last_used)
                    .map(|(port, mapping)| (*port, *mapping))?;
                if now.saturating_duration_since(mapping.last_used) < CROWDED_IDLE {
                    return None;
                }
                self.by_port.remove(&port);
                self.flows
                    .remove(&(mapping.owner, mapping.client, mapping.port));
                return Some(port);
            }
        }
        self.next = next_port(port);
        Some(port)
    }

    fn drop_where(&mut self, stale: impl Fn(&Mapping) -> bool) {
        let stale: Vec<u16> = self
            .by_port
            .iter()
            .filter(|(_, mapping)| stale(mapping))
            .map(|(port, _)| *port)
            .collect();
        for port in &stale {
            if let Some(mapping) = self.by_port.remove(port) {
                self.flows
                    .remove(&(mapping.owner, mapping.client, mapping.port));
            }
        }
    }
}

fn next_port(port: u16) -> u16 {
    if port == *PORT_RANGE.end() {
        *PORT_RANGE.start()
    } else {
        port + 1
    }
}

/// The port of ours a packet to the hub's address answers: the destination
/// port, or the echo id.
fn answered_port(packet: &[u8]) -> Option<u16> {
    let header = ihl(packet)?;
    let protocol = *packet.get(9)?;
    let segment = packet.get(header..)?;
    match protocol {
        TCP | UDP => word(segment, 2),
        ICMP => match segment.first()? {
            0 => word(segment, 4),
            3 | 11 | 12 => quoted_port(packet),
            _ => None,
        },
        _ => None,
    }
}

/// The port of ours the datagram an ICMP error quotes came from: its source
/// port, or for an echo, the id.
fn quoted_port(packet: &[u8]) -> Option<u16> {
    let quote = ihl(packet)? + 8;
    let quoted = packet.get(quote..)?;
    let header = ihl(quoted)?;
    match *quoted.get(9)? {
        TCP | UDP => word(quoted.get(header..)?, 0),
        ICMP => word(quoted.get(header..)?, 4),
        _ => None,
    }
}

fn ihl(packet: &[u8]) -> Option<usize> {
    let header = usize::from(packet.first()? & 15) * 4;
    (header >= 20 && packet.len() >= header).then_some(header)
}

fn word(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes(
        bytes.get(offset..offset + 2)?.try_into().ok()?,
    ))
}

/// The packet from the client, now from the hub's address and `port`.
fn to_hub(packet: &[u8], hub: Ipv4Addr, port: u16) -> Option<Vec<u8>> {
    let header = ihl(packet)?;
    let protocol = packet[9];
    let mut rewriter = Rewriter::new(packet);
    rewriter.address(12, hub);
    match protocol {
        TCP => {
            rewriter.word(header, port);
            rewriter.clamp_mss(header)?;
        }
        UDP => rewriter.word(header, port),
        // Only an echo request carries the id at this offset; `out` checked
        // the packet is one.
        ICMP => rewriter.word(header + 4, port),
        _ => return None,
    }
    rewriter.transport_checksum(0, header, protocol, packet.len());
    rewriter.checksum(10, 0..header);
    Some(rewriter.out)
}

/// The packet from the hub, now to `client` and its `port`.
fn to_client(packet: &[u8], client: Ipv4Addr, port: u16) -> Option<Vec<u8>> {
    let header = ihl(packet)?;
    let protocol = packet[9];
    let mut rewriter = Rewriter::new(packet);
    rewriter.address(16, client);
    match protocol {
        TCP => {
            rewriter.word(header + 2, port);
            rewriter.clamp_mss(header)?;
        }
        UDP => rewriter.word(header + 2, port),
        ICMP => match packet.get(header)? {
            // An echo reply.
            0 => rewriter.word(header + 4, port),
            // An error about a packet of the client's: the quoted header
            // says where that packet came from, which was the hub's port.
            3 | 11 | 12 => {
                let quote = header + 8;
                let quoted_header = quote + ihl(packet.get(quote..)?)?;
                rewriter.address(quote + 12, client);
                match *packet.get(quote + 9)? {
                    TCP | UDP => rewriter.word(quoted_header, port),
                    ICMP => rewriter.word(quoted_header + 4, port),
                    _ => return None,
                }
                rewriter.transport_checksum(quote, quoted_header, packet[quote + 9], packet.len());
                rewriter.checksum(quote + 10, quote..quoted_header);
            }
            _ => return None,
        },
        _ => return None,
    }
    rewriter.transport_checksum(0, header, protocol, packet.len());
    rewriter.checksum(10, 0..header);
    Some(rewriter.out)
}

/// A packet being edited, remembering every word that changed so that the
/// checksums covering them can be corrected without computing them whole.
struct Rewriter {
    out: Vec<u8>,
    /// Offset, the word that was there and the word there now.
    changed: Vec<(usize, u16, u16)>,
}

impl Rewriter {
    fn new(packet: &[u8]) -> Self {
        Rewriter {
            out: packet.to_vec(),
            changed: Vec::new(),
        }
    }

    fn word(&mut self, offset: usize, after: u16) {
        let Some(before) = word(&self.out, offset) else {
            return;
        };
        if before != after {
            self.out[offset..offset + 2].copy_from_slice(&after.to_be_bytes());
            self.changed.push((offset, before, after));
        }
    }

    fn address(&mut self, offset: usize, address: Ipv4Addr) {
        let octets = address.octets();
        self.word(offset, u16::from_be_bytes([octets[0], octets[1]]));
        self.word(offset + 2, u16::from_be_bytes([octets[2], octets[3]]));
    }

    /// Lower the maximum segment size option of a TCP segment that has one.
    fn clamp_mss(&mut self, header: usize) -> Option<()> {
        let options: Vec<(usize, Option<u16>)> = {
            let segment = self.out.get(header..)?;
            let data = usize::from(segment.get(12)? >> 4) * 4;
            if data < 20 || segment.len() < data {
                return None;
            }
            let mut found = Vec::new();
            let mut at = 20;
            while at < data {
                match segment[at] {
                    0 => break,
                    1 => at += 1,
                    // Maximum segment size: four bytes, the value in the last two.
                    2 if at + 4 <= data => {
                        found.push((header + at + 2, word(segment, at + 2)));
                        at += 4;
                    }
                    _ => {
                        let length = usize::from(*segment.get(at + 1)?);
                        if length < 2 {
                            return None;
                        }
                        at += length;
                    }
                }
            }
            found
        };
        for (offset, mss) in options {
            self.word(offset, mss?.min(MSS));
        }
        Some(())
    }

    /// Correct the checksum of the segment behind `header`. A TCP or UDP
    /// checksum covers the pseudo header too, so the addresses of the packet
    /// that starts at `packet` count; an ICMP checksum covers its message only.
    fn transport_checksum(&mut self, packet: usize, header: usize, protocol: u8, end: usize) {
        let at = match protocol {
            TCP => header + 16,
            UDP => header + 6,
            ICMP => header + 2,
            _ => return,
        };
        let Some(before) = word(&self.out, at) else {
            return;
        };
        if protocol == UDP && before == 0 {
            return; // the sender left the checksum out
        }
        let start = if protocol == ICMP {
            header
        } else {
            packet + 12
        };
        let mut after = adjust(before, &self.changed, start..end);
        if protocol == UDP && after == 0 {
            after = u16::MAX;
        }
        self.out[at..at + 2].copy_from_slice(&after.to_be_bytes());
        self.note(at, before, after);
    }

    /// Correct the checksum at `offset` by the changes inside `covered`.
    fn checksum(&mut self, offset: usize, covered: Range) {
        let Some(before) = word(&self.out, offset) else {
            return;
        };
        let after = adjust(before, &self.changed, covered);
        self.out[offset..offset + 2].copy_from_slice(&after.to_be_bytes());
        self.note(offset, before, after);
    }

    /// A checksum that moved is itself covered by the checksum around it,
    /// as the quoted header's is by the ICMP error carrying it.
    fn note(&mut self, offset: usize, before: u16, after: u16) {
        if before != after {
            self.changed.push((offset, before, after));
        }
    }
}

type Range = std::ops::Range<usize>;

/// RFC 1624: the checksum moves with the words it covers.
fn adjust(checksum: u16, changed: &[(usize, u16, u16)], covered: Range) -> u16 {
    let mut sum = u32::from(!checksum);
    for (offset, before, after) in changed {
        if covered.contains(offset) {
            sum = sum
                .wrapping_add(u32::from(!before))
                .wrapping_add(u32::from(*after));
        }
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
