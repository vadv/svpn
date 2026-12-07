//! The sessions behind the two UDP sockets: who is connecting, who is
//! connected, and what becomes of every datagram.
//!
//! A session goes through `IKE_SA_INIT`, the `IKE_AUTH` exchange with EAP, and
//! then carries ESP until either side deletes it. ESP always travels inside
//! UDP to port 4500, NAT or not: the hub has no raw socket, so the first
//! answer makes every client switch to it.
//!
//! The caller owns the sockets and the clock. [`Server::handle`] takes one
//! datagram and returns what to send back; [`Server::tick`] runs the timers.
//! Every request answered is remembered: a retransmission gets the same
//! answer, and a request older than the last one answered is dropped
//! (RFC 7296 §2.3).

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use ryke::ikev2::exchange::{
    CompletedSaInit, FORCE_UDP, LocalSecret, SaInitResult, responder_respond_natt,
};
use ryke::ikev2::fragment::{build_fragments, reassemble};
use ryke::ikev2::ike_rekey::{is_ike_sa_rekey, responder_process_ike_rekey};
use ryke::ikev2::informational::build_informational;
use ryke::ikev2::message::{
    ExchangeType, Flags, IkeHeader, PayloadType, encode_payload_chain, first_payload_type, payloads,
};
use ryke::ikev2::natt::{is_ike_on_4500, wrap_ike_4500};
use ryke::ikev2::payload::{Delete, Notify, notify_type, protocol_id};
use ryke::ikev2::rekey::responder_process_rekey;
use ryke::ikev2::sign::SigningKey;
use ryke::ikev2::sk::{IV_LEN, build_encrypted, open_encrypted};
use ryke::{
    AssignedConfig, ChildSa, EapEvent, EapResponder, Entropy, EspSa, Identification, Role,
    ServerAuth,
};

use super::{Addresses, Stats, nat::Nat};

/// An `IKE_SA_INIT` nobody follows up on is forgotten after this.
const OPENING_IDLE: Duration = Duration::from_secs(60);
/// Half-open SAs kept at once: a spoofed flood gets no more than this.
const OPENING_MAX: usize = 64;
/// An `IKE_AUTH` that does not finish in this is given up.
const AUTH_IDLE: Duration = Duration::from_secs(120);
/// A refused session keeps answering retransmissions for this long.
const REFUSED_IDLE: Duration = Duration::from_secs(30);
/// A connected client silent for this long is asked whether it is alive.
const PROBE_AFTER: Duration = Duration::from_secs(60);
const PROBE_EVERY: Duration = Duration::from_secs(20);
const PROBES: u8 = 3;
/// A rekeyed ESP SA keeps accepting packets already in flight this long.
const RETIRED_ESP: Duration = Duration::from_secs(10);
/// A rekeyed IKE SA nobody deletes is forgotten after this.
const RETIRED_IKE: Duration = Duration::from_secs(300);
/// IKE messages past this size go out as fragments (RFC 7383) when the
/// peer takes them.
const FRAGMENT_AT: usize = 1200;
const FRAGMENT_CONTENT: usize = 1000;
const FRAGMENTS_MAX: usize = 16;
const UDP_4500: u16 = 4500;
/// Next Header of an IPv4 packet inside ESP.
const IPV4: u8 = 4;

type Payloads = Vec<(PayloadType, Vec<u8>)>;

/// The fragments of one request that arrived so far.
struct Fragments {
    since: Instant,
    parts: Vec<Vec<u8>>,
}

/// What the server is set up with.
pub struct Config {
    pub identity: Identification,
    /// The certificate chain in DER, the server's own first.
    pub chain: Vec<Vec<u8>>,
    pub key: SigningKey,
    /// The clients allowed in, by name.
    pub users: HashMap<Vec<u8>, String>,
    pub addresses: Addresses,
    /// The resolvers handed to the clients.
    pub dns: Vec<Ipv4Addr>,
    /// The hub's own address, which the client flows leave from.
    pub hub: Ipv4Addr,
}

/// A datagram ready for the wire, and the socket that sends it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Datagram {
    pub to: SocketAddr,
    /// UDP 500 or 4500.
    pub port: u16,
    pub bytes: Vec<u8>,
}

/// What the server tells its owner besides datagrams.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A packet from a client, already from the hub's address: the hub's
    /// flow router takes it like one from its TUN.
    Packet(Vec<u8>),
    /// A client finished `IKE_AUTH` and holds `address` until it leaves.
    Connected {
        session: usize,
        address: Ipv4Addr,
        user: String,
    },
    /// A connected client is gone, and its address is free again.
    Disconnected {
        session: usize,
        address: Ipv4Addr,
        user: String,
        reason: &'static str,
    },
}

/// The last request answered and the answer, for retransmissions.
struct Answered {
    id: u32,
    request: Vec<u8>,
    response: Vec<Datagram>,
}

/// A liveness probe of ours that has not been answered.
struct Probe {
    id: u32,
    datagram: Datagram,
    sent: Instant,
    attempts: u8,
}

enum Stage {
    /// `IKE_SA_INIT` done; the first `IKE_AUTH` message not yet arrived.
    Fresh,
    Authenticating {
        eap: Box<EapResponder>,
        /// The SPI of our end of the CHILD SA.
        child_spi: u32,
    },
    Connected {
        child: Box<ChildSa>,
        /// The inbound SA a rekey replaced, until the packets in flight ran out.
        retired: Option<(EspSa, Instant)>,
    },
    /// Refused: the last answer went out, and retransmissions get it again.
    Refused { since: Instant },
}

struct Session {
    sa: CompletedSaInit,
    stage: Stage,
    /// Where the peer's IKE comes from, and through which socket.
    peer: SocketAddr,
    on_4500: bool,
    /// The address leased for the client; held once `leased`.
    address: Ipv4Addr,
    leased: bool,
    user: String,
    since: Instant,
    last_seen: Instant,
    answered: Option<Answered>,
    /// The Message ID of our next request; the peer numbers its own.
    next_id: u32,
    probe: Option<Probe>,
    /// The SPI pair of the IKE SA a rekey replaced, until the peer deletes it.
    retired_ike: Option<RetiredIke>,
}

/// The IKE SA a rekey replaced. It lives on until the peer deletes it
/// (RFC 7296 §2.8.3), so the delete can arrive.
struct RetiredIke {
    sa: CompletedSaInit,
    since: Instant,
    /// The rekey exchange is still retransmitted on the old SA.
    answered: Option<Answered>,
}

/// An `IKE_SA_INIT` we answered.
struct Opening {
    sa: CompletedSaInit,
    request: Vec<u8>,
    answer: Vec<u8>,
    since: Instant,
}

/// Random bytes of the operating system. The trait has no way to return an
/// error, so one is remembered: a key made of garbage is never used.
struct Random {
    failed: bool,
}

impl Entropy for Random {
    fn fill(&mut self, out: &mut [u8]) {
        if getrandom::fill(out).is_err() {
            self.failed = true;
        }
    }
}

/// The sessions behind the sockets.
pub struct Server {
    identity: Identification,
    chain: Vec<Vec<u8>>,
    key: SigningKey,
    users: HashMap<Vec<u8>, String>,
    dns: Vec<Ipv4Addr>,
    addresses: Addresses,
    opening: HashMap<u64, Opening>,
    sessions: Vec<Option<Session>>,
    by_spi: HashMap<(u64, u64), usize>,
    /// By the SPI a client's ESP is decrypted with.
    by_esp: HashMap<u32, usize>,
    fragments: HashMap<(u64, u64, u32), Fragments>,
    nat: Nat,
    entropy: Random,
    events: Vec<Event>,
    /// Counters for the stats report.
    pub stats: Stats,
}

impl Server {
    pub fn new(config: Config) -> Self {
        Server {
            identity: config.identity,
            chain: config.chain,
            key: config.key,
            users: config.users,
            dns: config.dns,
            addresses: config.addresses,
            opening: HashMap::new(),
            sessions: Vec::new(),
            by_spi: HashMap::new(),
            by_esp: HashMap::new(),
            fragments: HashMap::new(),
            nat: Nat::new(config.hub),
            entropy: Random { failed: false },
            events: Vec::new(),
            stats: Stats::default(),
        }
    }

    /// The address the client flows leave from.
    pub fn hub(&self) -> Ipv4Addr {
        self.nat.hub()
    }

    /// The hub's address changed: the flows mapped onto the old one are
    /// dropped, and the clients reconnect.
    pub fn set_hub(&mut self, hub: Ipv4Addr) {
        if self.nat.hub() != hub {
            self.nat = Nat::new(hub);
        }
    }

    /// The connected clients: their session, address and name.
    pub fn clients(&self) -> Vec<(usize, Ipv4Addr, &str)> {
        self.sessions
            .iter()
            .enumerate()
            .filter_map(|(id, session)| {
                let session = session.as_ref()?;
                matches!(session.stage, Stage::Connected { .. }).then_some((
                    id,
                    session.address,
                    session.user.as_str(),
                ))
            })
            .collect()
    }

    /// How many client addresses are taken.
    pub fn addresses_taken(&self) -> usize {
        self.addresses.len()
    }

    /// The events since the last call.
    pub fn events(&mut self) -> Vec<Event> {
        std::mem::take(&mut self.events)
    }

    /// One datagram from `from`, arrived on the socket of UDP `port`.
    pub fn handle(
        &mut self,
        from: SocketAddr,
        port: u16,
        datagram: &[u8],
        now: Instant,
    ) -> Vec<Datagram> {
        // ESP in UDP carries no marker; IKE on UDP 4500 does, and so does
        // the one-byte keepalive of NAT traversal.
        if port == UDP_4500 && is_ike_on_4500(datagram) {
            if datagram.len() == 5 && datagram[4] == 0xff {
                self.keepalive(from, now);
                return Vec::new();
            }
            let message = &datagram[4..];
            let Ok(header) = IkeHeader::parse(message) else {
                return Vec::new();
            };
            if header.major_version != 2 || usize::try_from(header.length) != Ok(message.len()) {
                return Vec::new();
            }
            return self.ike(from, port, message, header, now);
        }
        if port == UDP_4500 {
            self.esp(from, datagram, now);
            return Vec::new();
        }
        let Ok(header) = IkeHeader::parse(datagram) else {
            return Vec::new();
        };
        if header.major_version != 2 || usize::try_from(header.length) != Ok(datagram.len()) {
            return Vec::new();
        }
        self.ike(from, port, datagram, header, now)
    }

    /// An IKE message that reached the right socket.
    fn ike(
        &mut self,
        from: SocketAddr,
        port: u16,
        message: &[u8],
        header: IkeHeader,
        now: Instant,
    ) -> Vec<Datagram> {
        if header.exchange_type == ExchangeType::IkeSaInit {
            return self.init(from, port, message, header, now);
        }
        self.exchange(from, port, message, header, now)
    }

    /// A packet the hub's router wrote to the hub's address. `Some` when it
    /// answers a client flow: the datagram that carries it to the client.
    pub fn returns(&mut self, packet: &[u8], now: Instant) -> Option<Datagram> {
        let (id, translated) = self.nat.returns(packet, now)?;
        let session = self.sessions.get_mut(id)?.as_mut()?;
        let Stage::Connected { child, .. } = &mut session.stage else {
            return None;
        };
        let sealed = child.outbound.seal(&translated, IPV4, &mut self.entropy);
        if self.entropy.failed {
            return None;
        }
        let bytes = sealed.ok()?;
        self.stats.packets_out.fetch_add(1, Ordering::Relaxed);
        self.stats
            .bytes_out
            .fetch_add(bytes.len() as u64, Ordering::Relaxed);
        Some(Datagram {
            to: session.peer,
            port: UDP_4500,
            bytes,
        })
    }

    /// The timers: forget what nobody followed up on, ask silent clients
    /// whether they live, and drop those that never answer.
    pub fn tick(&mut self, now: Instant) -> Vec<Datagram> {
        let mut out = Vec::new();
        let mut gone = Vec::new();
        self.opening
            .retain(|_, opening| now.saturating_duration_since(opening.since) < OPENING_IDLE);
        self.fragments
            .retain(|_, fragments| now.saturating_duration_since(fragments.since) < OPENING_IDLE);

        for id in 0..self.sessions.len() {
            let Some(session) = self
                .sessions
                .get_mut(id)
                .and_then(|session| session.as_mut())
            else {
                continue;
            };
            match &mut session.stage {
                Stage::Refused { since } => {
                    if now.saturating_duration_since(*since) >= REFUSED_IDLE {
                        gone.push((id, "refused"));
                    }
                }
                Stage::Fresh | Stage::Authenticating { .. } => {
                    if now.saturating_duration_since(session.since) >= AUTH_IDLE {
                        gone.push((id, "IKE_AUTH did not finish"));
                    }
                }
                Stage::Connected { retired, .. } => {
                    if let Some((old, since)) = retired
                        && now.saturating_duration_since(*since) >= RETIRED_ESP
                    {
                        self.by_esp.remove(&old.spi());
                        *retired = None;
                    }
                    if let Some(retired) = &session.retired_ike
                        && now.saturating_duration_since(retired.since) >= RETIRED_IKE
                    {
                        let key = (retired.sa.spi_i, retired.sa.spi_r);
                        self.by_spi.remove(&key);
                        session.retired_ike = None;
                    }
                    if now.saturating_duration_since(session.last_seen) < PROBE_AFTER {
                        session.probe = None;
                        continue;
                    }
                    let Some(probe) = &mut session.probe else {
                        let (message_id, sa, peer, port) = session_probe_of(session);
                        let Some(datagram) = probe(&sa, message_id, peer, port, &mut self.entropy)
                        else {
                            continue;
                        };
                        session.next_id = message_id.wrapping_add(1).max(1);
                        session.probe = Some(Probe {
                            id: message_id,
                            datagram: datagram.clone(),
                            sent: now,
                            attempts: 1,
                        });
                        out.push(datagram);
                        continue;
                    };
                    if now.saturating_duration_since(probe.sent) < PROBE_EVERY {
                        continue;
                    }
                    if probe.attempts >= PROBES {
                        gone.push((id, "no answer to liveness probes"));
                        continue;
                    }
                    probe.sent = now;
                    probe.attempts += 1;
                    out.push(probe.datagram.clone());
                }
            }
        }
        for (id, reason) in gone {
            self.remove(id, reason);
        }
        self.nat.expire(now);
        out
    }

    // ── IKE ──

    fn init(
        &mut self,
        from: SocketAddr,
        port: u16,
        message: &[u8],
        header: IkeHeader,
        now: Instant,
    ) -> Vec<Datagram> {
        if header.flags.response {
            return Vec::new();
        }
        // The same request again gets the answer it got before: the keys
        // come from it, and the peer holds them already.
        if let Some(opening) = self.opening.get_mut(&header.initiator_spi)
            && opening.request == message
        {
            opening.since = now;
            return vec![Datagram {
                to: from,
                port,
                bytes: answer_bytes(&opening.answer, port),
            }];
        }
        let local = LocalSecret::generate(&mut self.entropy, 32);
        let result = responder_respond_natt(message, &local, FORCE_UDP, from, None);
        if self.entropy.failed {
            return Vec::new();
        }
        let (answer, sa) = match result {
            Ok(SaInitResult::Established { response, sa }) => (response, Some(sa)),
            Ok(
                SaInitResult::InvalidKe { response, .. } | SaInitResult::NoProposal { response },
            ) => (response, None),
            // Malformed: silence, as the peer could not read an answer either.
            Ok(SaInitResult::CookieRequired { .. }) | Err(_) => return Vec::new(),
        };
        if let Some(sa) = sa {
            if self.opening.len() >= OPENING_MAX
                && let Some(oldest) = self
                    .opening
                    .iter()
                    .min_by_key(|(_, opening)| opening.since)
                    .map(|(spi, _)| *spi)
            {
                self.opening.remove(&oldest);
            }
            self.opening.insert(
                header.initiator_spi,
                Opening {
                    sa,
                    request: message.to_vec(),
                    answer: answer.clone(),
                    since: now,
                },
            );
        }
        vec![Datagram {
            to: from,
            port,
            bytes: answer_bytes(&answer, port),
        }]
    }

    /// A message on an IKE SA: one of a session, or the first `IKE_AUTH`
    /// message that turns an answered `IKE_SA_INIT` into a session.
    fn exchange(
        &mut self,
        from: SocketAddr,
        port: u16,
        message: &[u8],
        header: IkeHeader,
        now: Instant,
    ) -> Vec<Datagram> {
        let key = (header.initiator_spi, header.responder_spi);
        let Some(id) = self
            .by_spi
            .get(&key)
            .copied()
            .or_else(|| self.open_session(key, header.exchange_type))
        else {
            return Vec::new();
        };
        self.established(id, from, port, message, header, now)
    }

    /// The session of an answered `IKE_SA_INIT`, made for its first
    /// `IKE_AUTH` message.
    fn open_session(&mut self, key: (u64, u64), exchange: ExchangeType) -> Option<usize> {
        if exchange != ExchangeType::IkeAuth {
            return None;
        }
        let opening = self.opening.remove(&key.0)?;
        if (opening.sa.spi_i, opening.sa.spi_r) != key {
            self.opening.insert(key.0, opening);
            return None;
        }
        Some(self.insert(opening))
    }

    /// Turn an answered `IKE_SA_INIT` into a session.
    fn insert(&mut self, opening: Opening) -> usize {
        let id = self
            .sessions
            .iter()
            .position(|session| session.is_none())
            .unwrap_or(self.sessions.len());
        let key = (opening.sa.spi_i, opening.sa.spi_r);
        let since = opening.since;
        let session = Session {
            sa: opening.sa,
            stage: Stage::Fresh,
            peer: SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0),
            on_4500: false,
            address: Ipv4Addr::UNSPECIFIED,
            leased: false,
            user: String::new(),
            since,
            last_seen: since,
            answered: None,
            next_id: 0,
            probe: None,
            retired_ike: None,
        };
        if id == self.sessions.len() {
            self.sessions.push(Some(session));
        } else {
            self.sessions[id] = Some(session);
        }
        self.by_spi.insert(key, id);
        id
    }

    /// A request on an IKE SA that is a session.
    fn established(
        &mut self,
        id: usize,
        from: SocketAddr,
        port: u16,
        message: &[u8],
        header: IkeHeader,
        now: Instant,
    ) -> Vec<Datagram> {
        let Some(session) = self
            .sessions
            .get_mut(id)
            .and_then(|session| session.as_mut())
        else {
            return Vec::new();
        };
        if header.flags.response {
            let key = (header.initiator_spi, header.responder_spi);
            let on_retired = session
                .retired_ike
                .as_ref()
                .is_some_and(|retired| (retired.sa.spi_i, retired.sa.spi_r) == key);
            if header.exchange_type != ExchangeType::Informational
                || on_retired
                || !session
                    .probe
                    .as_ref()
                    .is_some_and(|probe| probe.id == header.message_id)
            {
                return Vec::new();
            }
            // Only an authenticated, empty answer to our probe is liveness.
            let Some(plaintext) = decrypted(&session.sa, message) else {
                return Vec::new();
            };
            if !plaintext.is_empty() {
                return Vec::new();
            }
            session.last_seen = now;
            session.probe = None;
            return Vec::new();
        }
        if !matches!(
            header.exchange_type,
            ExchangeType::IkeAuth | ExchangeType::Informational | ExchangeType::CreateChildSa
        ) {
            return Vec::new();
        }
        // A message under the SA a rekey replaced only ever deletes it.
        let key = (header.initiator_spi, header.responder_spi);
        let on_retired = session
            .retired_ike
            .as_ref()
            .is_some_and(|retired| (retired.sa.spi_i, retired.sa.spi_r) == key);
        if on_retired {
            if header.exchange_type == ExchangeType::CreateChildSa
                && let Some(answered) = session
                    .retired_ike
                    .as_ref()
                    .and_then(|retired| retired.answered.as_ref())
                && answered.id == header.message_id
            {
                return if answered.request == message {
                    answered.response.clone()
                } else {
                    Vec::new()
                };
            }
            if header.exchange_type != ExchangeType::Informational {
                return Vec::new();
            }
        } else {
            // A retransmission gets its answer again; an older request is
            // stale; the same number is never a different request.
            if let Some(answered) = &session.answered {
                if answered.id == header.message_id {
                    return if answered.request == message {
                        answered.response.clone()
                    } else {
                        Vec::new()
                    };
                }
                if header.message_id < answered.id {
                    return Vec::new();
                }
            }
            // A refused session has said all it has to say.
            if matches!(session.stage, Stage::Refused { .. }) {
                return Vec::new();
            }
        }
        let sa = match session.retired_ike.as_ref() {
            Some(retired) if on_retired => retired.sa.clone(),
            _ => session.sa.clone(),
        };
        let plaintext = if header.next_payload == PayloadType::EncryptedFragment {
            self.defragmented(&sa, message, header.message_id, now)
        } else {
            decrypted(&sa, message)
        };
        let Some(plaintext) = plaintext else {
            return Vec::new();
        };
        let Some(session) = self
            .sessions
            .get_mut(id)
            .and_then(|session| session.as_mut())
        else {
            return Vec::new();
        };
        session.last_seen = now;
        // A rekey of the IKE SA replaces the keys: the answer goes out under
        // the old ones, and the peer's message numbers start over.
        let (response, rekeyed) = match header.exchange_type {
            ExchangeType::IkeAuth => (self.auth(id, header.message_id, plaintext, now), false),
            ExchangeType::Informational => (
                self.informational(id, header.message_id, &plaintext, &sa),
                false,
            ),
            ExchangeType::CreateChildSa => {
                self.child_sa(id, message, header.message_id, &plaintext, now)
            }
            _ => unreachable!("checked above"),
        };
        let Some(response) = response else {
            return Vec::new();
        };
        let datagrams = sendable(&sa, from, port, response, &mut self.entropy);
        // A request shows where the peer is now, NAT or move (RFC 4555).
        if let Some(session) = self
            .sessions
            .get_mut(id)
            .and_then(|session| session.as_mut())
        {
            session.peer = from;
            session.on_4500 = port == UDP_4500;
            if rekeyed && !datagrams.is_empty() {
                if let Some(retired) = &mut session.retired_ike {
                    retired.answered = Some(Answered {
                        id: header.message_id,
                        request: message.to_vec(),
                        response: datagrams.clone(),
                    });
                }
            } else if !on_retired && !datagrams.is_empty() {
                session.answered = Some(Answered {
                    id: header.message_id,
                    request: message.to_vec(),
                    response: datagrams.clone(),
                });
            }
        }
        datagrams
    }

    /// The payloads of a request that came as fragments (RFC 7383).
    fn defragmented(
        &mut self,
        sa: &CompletedSaInit,
        fragment: &[u8],
        message_id: u32,
        now: Instant,
    ) -> Option<Payloads> {
        // FragNum and Total follow the generic payload header.
        let total = usize::from(u16::from_be_bytes([
            *fragment.get(IkeHeader::LEN + 6)?,
            *fragment.get(IkeHeader::LEN + 7)?,
        ]));
        if total == 0 || total > FRAGMENTS_MAX {
            return None;
        }
        let key = (sa.spi_i, sa.spi_r, message_id);
        let Fragments { since, parts } = self.fragments.entry(key).or_insert_with(|| Fragments {
            since: now,
            parts: Vec::new(),
        });
        *since = now;
        if parts.len() < FRAGMENTS_MAX && !parts.iter().any(|part| part == fragment) {
            parts.push(fragment.to_vec());
        }
        if parts.len() < total {
            return None;
        }
        let Fragments { parts, .. } = self.fragments.remove(&key)?;
        let (first, inner) = reassemble(&parts, &sa.peer_cipher().ok()?).ok()?;
        plaintext_of(first, &inner)
    }

    /// The `IKE_AUTH` exchange, with EAP. `None` when nothing is to be sent.
    fn auth(
        &mut self,
        id: usize,
        message_id: u32,
        plaintext: Payloads,
        now: Instant,
    ) -> Option<Vec<u8>> {
        let session = self.sessions.get_mut(id)?.as_mut()?;
        let has_auth = plaintext
            .iter()
            .any(|(kind, _)| *kind == PayloadType::Authentication);
        if matches!(session.stage, Stage::Fresh) && !has_auth {
            let child_spi = spi(&mut self.entropy)?;
            let eap = EapResponder::new_multi(
                session.sa.clone(),
                self.identity.clone(),
                ServerAuth::Cert {
                    key: self.key.clone(),
                    chain: self.chain.clone(),
                },
                self.users.clone(),
                child_spi,
            );
            session.stage = Stage::Authenticating {
                eap: Box::new(eap),
                child_spi,
            };
        }
        let session = self.sessions.get_mut(id)?.as_mut()?;
        let authenticated = matches!(
            &session.stage,
            Stage::Authenticating { eap, .. } if eap.authenticated()
        );
        if authenticated && !session.leased {
            let Some(address) = self.addresses.lease() else {
                session.stage = Stage::Refused { since: now };
                self.stats.refused.fetch_add(1, Ordering::Relaxed);
                return refused(
                    &session.sa,
                    ExchangeType::IkeAuth,
                    message_id,
                    &mut self.entropy,
                );
            };
            session.address = address;
            session.leased = true;
            if let Stage::Authenticating { eap, .. } = &mut session.stage {
                eap.set_assigned(Some(AssignedConfig {
                    ip: address,
                    dns: self.dns.clone(),
                }));
            }
        }
        let Stage::Authenticating { eap, child_spi } = &mut session.stage else {
            // AUTH without EAP: an exchange this server does not run.
            session.stage = Stage::Refused { since: now };
            self.stats.refused.fetch_add(1, Ordering::Relaxed);
            return refused(
                &session.sa,
                ExchangeType::IkeAuth,
                message_id,
                &mut self.entropy,
            );
        };
        let event = eap
            .handle_decrypted(message_id, plaintext, &mut self.entropy)
            .ok();
        if self.entropy.failed {
            session.stage = Stage::Refused { since: now };
            return None;
        }
        let sa = session.sa.clone();
        let address = session.address;
        match event {
            Some(EapEvent::Reply(message)) => Some(message),
            Some(EapEvent::Established(last)) => {
                let child = eap.child().and_then(|(suite, peer_spi)| {
                    ChildSa::derive(
                        &sa.keys.sk_d,
                        &sa.ni,
                        &sa.nr,
                        Role::Responder,
                        *child_spi,
                        peer_spi,
                        suite.algorithm,
                    )
                    .ok()
                });
                match child {
                    Some(child) => {
                        self.by_esp.insert(child.inbound.spi(), id);
                        session.user = String::from_utf8_lossy(eap.user()).into_owned();
                        session.stage = Stage::Connected {
                            child: Box::new(child),
                            retired: None,
                        };
                        self.stats.connected.fetch_add(1, Ordering::Relaxed);
                        self.events.push(Event::Connected {
                            session: id,
                            address,
                            user: session.user.clone(),
                        });
                        last
                    }
                    None => {
                        session.stage = Stage::Refused { since: now };
                        None
                    }
                }
            }
            Some(EapEvent::Failed(last)) => {
                session.stage = Stage::Refused { since: now };
                self.stats.refused.fetch_add(1, Ordering::Relaxed);
                last
            }
            None => {
                session.stage = Stage::Refused { since: now };
                self.stats.refused.fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }

    /// A `CREATE_CHILD_SA` exchange: a rekey of the IKE SA or of the ESP SA.
    /// The second element tells whether the IKE SA was replaced: the answer
    /// then goes out under the old keys, and the peer's numbers start over.
    fn child_sa(
        &mut self,
        id: usize,
        request: &[u8],
        message_id: u32,
        plaintext: &Payloads,
        now: Instant,
    ) -> (Option<Vec<u8>>, bool) {
        let exchange = ExchangeType::CreateChildSa;
        let Some(session) = self
            .sessions
            .get_mut(id)
            .and_then(|session| session.as_mut())
        else {
            return (None, false);
        };
        let sa = session.sa.clone();
        if is_ike_sa_rekey(plaintext) {
            let local = LocalSecret::generate(&mut self.entropy, 32);
            let mut iv = [0u8; IV_LEN];
            self.entropy.fill(&mut iv);
            if self.entropy.failed {
                return (None, false);
            }
            return match responder_process_ike_rekey(
                &sa,
                request,
                local.spi,
                &local.dh_private,
                &local.nonce,
                &iv,
            ) {
                Ok((response, fresh)) => {
                    session.retired_ike = Some(RetiredIke {
                        sa: sa.clone(),
                        since: now,
                        answered: None,
                    });
                    self.by_spi.insert((fresh.spi_i, fresh.spi_r), id);
                    session.sa = fresh;
                    // Request numbers start over in both directions.
                    session.answered = None;
                    session.next_id = 0;
                    session.probe = None;
                    (Some(response), true)
                }
                Err(_) => (
                    notice(
                        &sa,
                        exchange,
                        message_id,
                        notify_type::NO_PROPOSAL_CHOSEN,
                        &mut self.entropy,
                    ),
                    false,
                ),
            };
        }
        // Perfect forward secrecy for the ESP SA asks for a Diffie-Hellman
        // exchange this server does not run.
        if plaintext
            .iter()
            .any(|(kind, _)| *kind == PayloadType::KeyExchange)
        {
            return (
                notice(
                    &sa,
                    exchange,
                    message_id,
                    notify_type::NO_PROPOSAL_CHOSEN,
                    &mut self.entropy,
                ),
                false,
            );
        }
        let Stage::Connected { child, retired } = &mut session.stage else {
            return (None, false);
        };
        let Some(spi) = spi(&mut self.entropy) else {
            return (None, false);
        };
        let mut nr = [0u8; 32];
        let mut iv = [0u8; IV_LEN];
        self.entropy.fill(&mut nr);
        self.entropy.fill(&mut iv);
        if self.entropy.failed {
            return (None, false);
        }
        let address = session.address;
        match responder_process_rekey(&sa, request, spi, &nr, &iv, Some(address)) {
            Ok((response, fresh)) => {
                self.by_esp.insert(fresh.inbound.spi(), id);
                let old = std::mem::replace(&mut **child, fresh);
                *retired = Some((old.inbound, now));
                (Some(response), false)
            }
            Err(_) => (
                notice(
                    &sa,
                    exchange,
                    message_id,
                    notify_type::NO_PROPOSAL_CHOSEN,
                    &mut self.entropy,
                ),
                false,
            ),
        }
    }

    /// An `INFORMATIONAL` exchange: a liveness probe, a move (RFC 4555), or
    /// a delete. `sa` is the SA the message came under: the session's, or the
    /// one a rekey replaced, which only a delete can still concern.
    fn informational(
        &mut self,
        id: usize,
        message_id: u32,
        plaintext: &Payloads,
        sa: &CompletedSaInit,
    ) -> Option<Vec<u8>> {
        let session = self.sessions.get_mut(id)?.as_mut()?;
        let esp = match &session.stage {
            Stage::Connected { child, .. } => Some(child.inbound.spi()),
            _ => None,
        };
        let key = (sa.spi_i, sa.spi_r);
        let on_retired = session
            .retired_ike
            .as_ref()
            .is_some_and(|retired| (retired.sa.spi_i, retired.sa.spi_r) == key);
        let mut close = false;
        for (kind, data) in plaintext {
            if *kind == PayloadType::Delete
                && let Ok(delete) = Delete::parse(data)
            {
                if delete.protocol_id == protocol_id::IKE {
                    if on_retired {
                        // Only the IKE SA a rekey replaced goes.
                        self.by_spi.remove(&key);
                        session.retired_ike = None;
                    } else {
                        close = true;
                    }
                } else if esp.is_some_and(|spi| delete.spis.contains(&spi)) {
                    close = true;
                }
            }
        }
        let mut iv = [0u8; IV_LEN];
        self.entropy.fill(&mut iv);
        let response = build_informational(sa, message_id, true, &[], &iv).ok();
        if self.entropy.failed {
            return None;
        }
        if close {
            self.remove(id, "deleted by the client");
        }
        response
    }

    // ── ESP ──

    /// The keepalive of NAT traversal: a client still there behind its NAT.
    fn keepalive(&mut self, from: SocketAddr, now: Instant) {
        for session in self.sessions.iter_mut().flatten() {
            if session.peer == from {
                session.last_seen = now;
            }
        }
    }

    fn esp(&mut self, from: SocketAddr, datagram: &[u8], now: Instant) {
        let Some(spi) = datagram.get(..4) else {
            return;
        };
        let spi = u32::from_be_bytes([spi[0], spi[1], spi[2], spi[3]]);
        let Some(&id) = self.by_esp.get(&spi) else {
            return;
        };
        let Some(session) = self
            .sessions
            .get_mut(id)
            .and_then(|session| session.as_mut())
        else {
            return;
        };
        let Stage::Connected { child, retired } = &mut session.stage else {
            return;
        };
        let opened = if child.inbound.spi() == spi {
            child.inbound.open(datagram)
        } else if let Some((old, since)) = retired.as_mut()
            && old.spi() == spi
        {
            if now.saturating_duration_since(*since) >= RETIRED_ESP {
                return;
            }
            old.open(datagram)
        } else {
            return;
        };
        let Ok((inner, next_header)) = opened else {
            return;
        };
        if next_header != IPV4 {
            return;
        }
        session.last_seen = now;
        // ESP is authenticated, so it shows where the client is now, whatever
        // the NAT in between did to its address: the answers go there.
        session.peer = from;
        let address = session.address;
        self.stats.packets_in.fetch_add(1, Ordering::Relaxed);
        self.stats
            .bytes_in
            .fetch_add(datagram.len() as u64, Ordering::Relaxed);
        if let Some(packet) = self.nat.out(id, address, &inner, now) {
            self.events.push(Event::Packet(packet));
        }
    }

    /// End a session: forget its SAs, its flows and its address.
    fn remove(&mut self, id: usize, reason: &'static str) {
        let Some(session) = self.sessions.get_mut(id).and_then(|session| session.take()) else {
            return;
        };
        self.by_spi.retain(|_, owner| *owner != id);
        self.by_esp.retain(|_, owner| *owner != id);
        self.nat.forget(id);
        if session.leased {
            self.addresses.release(session.address);
        }
        if matches!(session.stage, Stage::Connected { .. }) {
            self.events.push(Event::Disconnected {
                session: id,
                address: session.address,
                user: session.user,
                reason,
            });
        }
    }
}

/// A random SPI for an SA of ours; never zero.
fn spi(entropy: &mut Random) -> Option<u32> {
    let mut bytes = [0u8; 4];
    entropy.fill(&mut bytes);
    let spi = u32::from_be_bytes(bytes);
    (spi != 0 && !entropy.failed).then_some(spi)
}

/// A message on the wire: behind the non-ESP marker when it goes through
/// UDP 4500.
fn answer_bytes(message: &[u8], port: u16) -> Vec<u8> {
    if port == UDP_4500 {
        wrap_ike_4500(message)
    } else {
        message.to_vec()
    }
}

/// The payloads of a decrypted message.
fn plaintext_of(first: PayloadType, inner: &[u8]) -> Option<Payloads> {
    payloads(first, inner)
        .map(|payload| payload.map(|payload| (payload.payload_type, payload.data.to_vec())))
        .collect::<Result<Vec<_>, _>>()
        .ok()
}

/// The payloads of a message, decrypted with the peer's keys.
fn decrypted(sa: &CompletedSaInit, message: &[u8]) -> Option<Payloads> {
    let (first, inner) = open_encrypted(message, &sa.peer_cipher().ok()?).ok()?;
    plaintext_of(first, &inner)
}

/// An answer that says why the exchange stops here.
fn refused(
    sa: &CompletedSaInit,
    exchange: ExchangeType,
    message_id: u32,
    entropy: &mut Random,
) -> Option<Vec<u8>> {
    notice(
        sa,
        exchange,
        message_id,
        notify_type::AUTHENTICATION_FAILED,
        entropy,
    )
}

/// An answer carrying one notify and nothing else.
fn notice(
    sa: &CompletedSaInit,
    exchange: ExchangeType,
    message_id: u32,
    kind: u16,
    entropy: &mut Random,
) -> Option<Vec<u8>> {
    let inner = vec![(
        PayloadType::Notify,
        Notify::status(kind, Vec::new()).to_bytes(),
    )];
    let header = IkeHeader {
        initiator_spi: sa.spi_i,
        responder_spi: sa.spi_r,
        next_payload: PayloadType::NoNext,
        major_version: 2,
        minor_version: 0,
        exchange_type: exchange,
        flags: Flags {
            initiator: false,
            version: false,
            response: true,
        },
        message_id,
        length: 0,
    };
    let mut iv = [0u8; IV_LEN];
    entropy.fill(&mut iv);
    let message = build_encrypted(
        header,
        first_payload_type(&inner),
        &encode_payload_chain(&inner),
        &sa.our_cipher().ok()?,
        &iv,
    )
    .ok();
    (message.is_some() && !entropy.failed).then_some(())?;
    message
}

/// An answer for the peer, as fragments when it takes them and the answer
/// is large (RFC 7383).
fn sendable(
    sa: &CompletedSaInit,
    to: SocketAddr,
    port: u16,
    message: Vec<u8>,
    entropy: &mut Random,
) -> Vec<Datagram> {
    let parts = if sa.peer_supports_fragmentation && message.len() > FRAGMENT_AT {
        let Ok(header) = IkeHeader::parse(&message) else {
            return Vec::new();
        };
        let Ok(cipher) = sa.our_cipher() else {
            return Vec::new();
        };
        let Ok((first, inner)) = open_encrypted(&message, &cipher) else {
            return Vec::new();
        };
        match build_fragments(&header, first, &inner, &cipher, entropy, FRAGMENT_CONTENT) {
            Ok(parts) if !parts.is_empty() => parts,
            _ => Vec::new(),
        }
    } else {
        vec![message]
    };
    parts
        .into_iter()
        .map(|part| Datagram {
            to,
            port,
            bytes: answer_bytes(&part, port),
        })
        .collect()
}

/// What a liveness probe of a session goes by.
fn session_probe_of(session: &Session) -> (u32, CompletedSaInit, SocketAddr, u16) {
    (
        session.next_id,
        session.sa.clone(),
        session.peer,
        if session.on_4500 { UDP_4500 } else { 500 },
    )
}

/// An empty `INFORMATIONAL` request: the liveness probe.
fn probe(
    sa: &CompletedSaInit,
    message_id: u32,
    to: SocketAddr,
    port: u16,
    entropy: &mut Random,
) -> Option<Datagram> {
    let mut iv = [0u8; IV_LEN];
    entropy.fill(&mut iv);
    let message = build_informational(sa, message_id, false, &[], &iv).ok()?;
    (!entropy.failed).then(|| Datagram {
        to,
        port,
        bytes: answer_bytes(&message, port),
    })
}
