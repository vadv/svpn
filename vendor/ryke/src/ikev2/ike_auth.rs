//! The `IKE_AUTH` exchange (RFC 7296 §1.2), implemented for both roles with
//! pre-shared-key authentication.
//!
//! ```text
//! Initiator → HDR, SK { IDi, AUTH, SAi2, TSi, TSr }
//! Responder → HDR, SK { IDr, AUTH, SAr2, TSi, TSr }
//! ```
//!
//! Everything rides inside the encrypted [`crate::ikev2::sk`] payload, keyed by the
//! `IKE_SA_INIT`-derived keys. Each side proves it sent its SA_INIT message via
//! the AUTH payload (see [`crate::ikev2::auth`]). Because the responder can only
//! decrypt the initiator's `SK{}` (and vice versa) if both derived the same
//! keys, a successful `IKE_AUTH` *proves* the SA_INIT key agreement.
//!
//! CHILD SA negotiation is minimal here (a fixed AES-GCM-256 ESP offer and
//! full-tunnel selectors); matching/narrowing and handing the derived keys to
//! the userspace ESP data plane ([`crate::esp`] / [`crate::tunnel`]) follow.

use crate::error::IkeError;
use crate::ikev2::auth::{initiator_signed_octets, psk_auth, responder_signed_octets};
use crate::ikev2::exchange::CompletedSaInit;
use crate::ikev2::message::{
    ExchangeType, Flags, IkeHeader, PayloadType, encode_payload_chain, first_payload_type, payloads,
};
use crate::ikev2::negotiate::{ChildSuite, select_child};
use crate::ikev2::payload::{
    Authentication, CertRequest, Certificate, Configuration, Identification, Notify, Proposal,
    SecurityAssociation, TrafficSelector, TrafficSelectors, Transform, auth_method, notify_type,
    protocol_id, sighash, transform_id, transform_type,
};
use crate::ikev2::sign::SigningKey;
use crate::ikev2::sk::{IV_LEN, build_encrypted, open_encrypted};
use std::net::Ipv4Addr;

/// How this side proves its own identity in `IKE_AUTH`.
pub enum LocalAuth {
    /// Pre-shared key (Auth Method 2).
    Psk(Vec<u8>),
    /// RFC 7427 Digital Signature with an X.509 chain (`chain[0]` = leaf, whose
    /// key signs; the rest are intermediates).
    Cert {
        key: SigningKey,
        chain: Vec<Vec<u8>>,
    },
}

/// How this side authenticates the peer in `IKE_AUTH`.
pub enum PeerAuth {
    /// Pre-shared key — the peer's AUTH must match this secret.
    Psk(Vec<u8>),
    /// The peer's leaf must build a valid path to one of `cas`, carry
    /// `expected_dns` in its SAN (if set), be within validity at `now_unix`, and
    /// sign the AUTH.
    Cert {
        cas: Vec<Vec<u8>>,
        expected_dns: Option<String>,
        now_unix: u64,
    },
}

/// One side's `IKE_AUTH` configuration: our identity, how we prove it, and how
/// we authenticate the peer.
pub struct AuthConfig {
    pub id: Identification,
    pub local: LocalAuth,
    pub peer: PeerAuth,
}

impl AuthConfig {
    /// Mutual pre-shared-key auth with a single shared secret.
    pub fn psk(id: Identification, psk: Vec<u8>) -> Self {
        AuthConfig {
            id,
            local: LocalAuth::Psk(psk.clone()),
            peer: PeerAuth::Psk(psk),
        }
    }
}

/// An ordered list of `(payload type, encoded body)` to place in a message.
type PayloadChain = Vec<(PayloadType, Vec<u8>)>;

/// The inner-network config a responder hands the initiator in the `IKE_AUTH`
/// Configuration Payload (CFG_REPLY). A native IKEv2 client (iOS/Android) needs
/// at least the address to bring up its tunnel interface; the DNS servers make
/// name resolution work once all traffic is captured (full tunnel).
pub struct AssignedConfig {
    /// The inner/virtual IPv4 assigned to the client (used as a host /32).
    pub ip: Ipv4Addr,
    /// DNS resolvers to push (reachable through the tunnel). May be empty.
    pub dns: Vec<Ipv4Addr>,
}

/// A default ESP CHILD SA offer: AES-GCM-16-256 + ESN none, with the given SPI.
pub fn esp_offer(spi: u32) -> SecurityAssociation {
    SecurityAssociation {
        proposals: vec![Proposal {
            num: 1,
            protocol_id: protocol_id::ESP,
            spi: spi.to_be_bytes().to_vec(),
            transforms: vec![
                Transform {
                    transform_type: transform_type::ENCR,
                    transform_id: transform_id::AES_GCM_16,
                    key_length: Some(256),
                },
                Transform {
                    transform_type: transform_type::ESN,
                    transform_id: transform_id::ESN_NONE,
                    key_length: None,
                },
            ],
        }],
    }
}

fn full_tunnel_ts() -> Vec<u8> {
    TrafficSelectors {
        selectors: vec![TrafficSelector::ipv4_any()],
    }
    .to_bytes()
}

fn ike_auth_header(sa: &CompletedSaInit, is_response: bool) -> IkeHeader {
    IkeHeader {
        initiator_spi: sa.spi_i,
        responder_spi: sa.spi_r,
        next_payload: PayloadType::NoNext, // set by build_encrypted
        major_version: 2,
        minor_version: 0,
        exchange_type: ExchangeType::IkeAuth,
        // The Initiator (I) flag marks messages from the original initiator.
        flags: Flags {
            initiator: !is_response,
            version: false,
            response: is_response,
        },
        message_id: 1, // SA_INIT was message 0
        length: 0,
    }
}

/// The payloads of an `IKE_AUTH` message the auth logic acts on.
struct AuthPayloads {
    /// The raw ID payload body (ID Type + RESERVED + data) — this *is* the
    /// RestOf*IDPayload the AUTH signs over.
    id_body: Vec<u8>,
    /// Absent in the first message of an EAP exchange.
    auth: Option<Authentication>,
    /// Any CERT payloads, in order: `[0]` is the leaf, the rest intermediates.
    certs: Vec<Vec<u8>>,
    /// The CHILD SA offered (`SAi2`) or chosen (`SAr2`).
    child_offer: Option<SecurityAssociation>,
    /// The inner IPv4 the peer assigned us via a Configuration Payload
    /// (CFG_REPLY, INTERNAL_IP4_ADDRESS) — set only on the initiator's parse of
    /// the responder's response.
    assigned_ip4: Option<Ipv4Addr>,
}

impl AuthPayloads {
    fn parse(first: PayloadType, inner: &[u8]) -> Result<Self, IkeError> {
        let mut parsed = Self {
            id_body: Vec::new(),
            auth: None,
            certs: Vec::new(),
            child_offer: None,
            assigned_ip4: None,
        };
        for payload in payloads(first, inner) {
            let payload = payload?;
            match payload.payload_type {
                PayloadType::IdInitiator | PayloadType::IdResponder => {
                    parsed.id_body = payload.data.to_vec();
                }
                PayloadType::Authentication => {
                    parsed.auth = Some(Authentication::parse(payload.data)?);
                }
                PayloadType::Certificate => {
                    if let Ok(c) = Certificate::parse(payload.data) {
                        parsed.certs.push(c.data);
                    }
                }
                PayloadType::SecurityAssociation => {
                    parsed.child_offer = Some(SecurityAssociation::parse(payload.data)?);
                }
                PayloadType::Configuration => {
                    if let Ok(cp) = Configuration::parse(payload.data) {
                        parsed.assigned_ip4 = cp.assigned_ipv4();
                    }
                }
                _ => {} // TS / N / CERTREQ are read elsewhere
            }
        }
        if parsed.id_body.is_empty() {
            return Err(IkeError::MissingPayload("ID"));
        }
        Ok(parsed)
    }
}

/// The SPI of the CHILD SA a proposal set describes: the SPI of the proposal
/// `select_child` chose. RFC 7296 lets every proposal carry its own SPI —
/// Android sends two proposals with different SPIs, and demanding equality
/// rejected the whole offer. Four bytes for ESP.
pub(crate) fn child_spi(sa: &SecurityAssociation, suite: &ChildSuite) -> Option<u32> {
    let proposal = sa.proposals.iter().find(|p| p.num == suite.proposal_num)?;
    let bytes: [u8; 4] = proposal.spi.as_slice().try_into().ok()?;
    Some(u32::from_be_bytes(bytes))
}

fn psk_auth_payload(psk: &[u8], signed_octets: &[u8]) -> Authentication {
    Authentication {
        method: auth_method::SHARED_KEY,
        data: psk_auth(psk, signed_octets),
    }
}

/// Constant-time byte-slice equality — avoids a timing side channel on the
/// AUTH MAC. Length is not secret (the MAC length is fixed by the PRF).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn verify_psk(auth: &Authentication, psk: &[u8], expected_octets: &[u8]) -> Result<(), IkeError> {
    let expected = psk_auth(psk, expected_octets);
    if auth.method == auth_method::SHARED_KEY && ct_eq(&auth.data, &expected) {
        Ok(())
    } else {
        Err(IkeError::AuthFailed)
    }
}

/// Build a server (responder) certificate AUTH, choosing the signature method by
/// what the peer negotiated: RFC 7427 Digital Signature (method 14) when it
/// advertised SHA-256 in `SIGNATURE_HASH_ALGORITHMS`, otherwise the classic
/// ECDSA-P256-SHA256 (method 9, RFC 4754). A native EAP client (iOS) sends no
/// `SIGNATURE_HASH_ALGORITHMS`, so it needs the classic method. Method 9 has
/// no RSA form — its raw `r || s` data is ECDSA-only — so an RSA key always
/// goes out as method 14, advertisement or not.
pub(crate) fn cert_auth_payload(
    key: &SigningKey,
    peer_signature_hashes: &[u16],
    octets: &[u8],
) -> Result<Authentication, IkeError> {
    let rsa = matches!(key, SigningKey::RsaSha256(_));
    if peer_signature_hashes.contains(&sighash::SHA2_256) || rsa {
        Ok(Authentication {
            method: auth_method::DIGITAL_SIGNATURE,
            data: key.sign_auth_data(octets)?,
        })
    } else {
        Ok(Authentication {
            method: auth_method::ECDSA_SHA256_P256,
            data: key.sign_ecdsa_p256_raw(octets)?,
        })
    }
}

/// Build our AUTH payload (and any CERT payloads to precede it) over
/// `signed_octets`, per our [`LocalAuth`] config.
fn build_local_auth(
    cfg: &AuthConfig,
    sa: &CompletedSaInit,
    signed_octets: &[u8],
) -> Result<(Authentication, PayloadChain), IkeError> {
    match &cfg.local {
        LocalAuth::Psk(psk) => Ok((psk_auth_payload(psk, signed_octets), Vec::new())),
        LocalAuth::Cert { key, chain } => {
            // Method 14 (RFC 7427) when the peer advertised SHA-256, else the
            // classic ECDSA method 9 — so native EAP clients still interoperate.
            let auth = cert_auth_payload(key, &sa.peer_signature_hashes, signed_octets)?;
            let certs = chain
                .iter()
                .map(|c| {
                    (
                        PayloadType::Certificate,
                        Certificate::x509(c.clone()).to_bytes(),
                    )
                })
                .collect();
            Ok((auth, certs))
        }
    }
}

/// Verify the peer's AUTH over `expected_octets`, per our [`PeerAuth`] config.
fn verify_peer_auth(
    cfg: &AuthConfig,
    got: &AuthPayloads,
    expected_octets: &[u8],
) -> Result<(), IkeError> {
    let auth = got.auth.as_ref().ok_or(IkeError::MissingPayload("AUTH"))?;
    match &cfg.peer {
        PeerAuth::Psk(psk) => verify_psk(auth, psk, expected_octets),
        PeerAuth::Cert {
            cas,
            expected_dns,
            now_unix,
        } => {
            if auth.method != auth_method::DIGITAL_SIGNATURE {
                return Err(IkeError::AuthFailed);
            }
            let leaf = got.certs.first().ok_or(IkeError::MissingPayload("CERT"))?;
            crate::ikev2::sign::verify_cert_auth(
                leaf,
                &got.certs[1..],
                cas,
                expected_dns.as_deref(),
                *now_unix,
                &auth.data,
                expected_octets,
            )
        }
    }
}

/// Initiator: build the encrypted `IKE_AUTH` request
/// `SK { IDi, AUTH, SAi2, TSi, TSr }`.
pub fn initiator_auth_request(
    sa: &CompletedSaInit,
    cfg: &AuthConfig,
    child_spi: u32,
    iv: &[u8; IV_LEN],
) -> Result<Vec<u8>, IkeError> {
    let idi_body = cfg.id.to_bytes();
    let octets = initiator_signed_octets(&sa.init_message, &sa.nr, &sa.keys.sk_pi, &idi_body);
    let (auth, cert_payloads) = build_local_auth(cfg, sa, &octets)?;

    let mut inner = vec![(PayloadType::IdInitiator, idi_body)];
    inner.extend(cert_payloads);
    // Ask the responder for its certificate when we authenticate it by cert.
    if let PeerAuth::Cert { cas, .. } = &cfg.peer {
        let hashes = cas
            .iter()
            .filter_map(|ca| crate::ikev2::sign::ca_key_hash(ca).ok())
            .collect();
        inner.push((
            PayloadType::CertRequest,
            CertRequest::x509(hashes).to_bytes(),
        ));
    }
    inner.push((PayloadType::Authentication, auth.to_bytes()));
    inner.push((
        PayloadType::SecurityAssociation,
        esp_offer(child_spi).to_bytes(),
    ));
    inner.push((PayloadType::TrafficSelectorInitiator, full_tunnel_ts()));
    inner.push((PayloadType::TrafficSelectorResponder, full_tunnel_ts()));
    let first = first_payload_type(&inner);
    build_encrypted(
        ike_auth_header(sa, false),
        first,
        &encode_payload_chain(&inner),
        &sa.our_cipher()?,
        iv,
    )
}

/// Initiator: build the **EAP-mode** `IKE_AUTH` request `SK { IDi, SAi2, TSi, TSr }`
/// — no AUTH payload, which tells the responder the initiator will authenticate
/// via EAP (RFC 7296 §2.16). The multi-message EAP exchange then follows.
pub fn initiator_eap_request(
    sa: &CompletedSaInit,
    id: &Identification,
    child_spi: u32,
    iv: &[u8; IV_LEN],
) -> Result<Vec<u8>, IkeError> {
    let inner = vec![
        (PayloadType::IdInitiator, id.to_bytes()),
        (
            PayloadType::SecurityAssociation,
            esp_offer(child_spi).to_bytes(),
        ),
        (PayloadType::TrafficSelectorInitiator, full_tunnel_ts()),
        (PayloadType::TrafficSelectorResponder, full_tunnel_ts()),
    ];
    let first = first_payload_type(&inner);
    build_encrypted(
        ike_auth_header(sa, false),
        first,
        &encode_payload_chain(&inner),
        &sa.our_cipher()?,
        iv,
    )
}

/// Like [`initiator_eap_request`] but also carries a `CERTREQ` payload listing
/// `ca_hashes` — mirrors a strongSwan client that advertises the CAs it trusts.
/// Lets a responder that selects its cert by CERTREQ presence be exercised.
pub fn initiator_eap_request_with_certreq(
    sa: &CompletedSaInit,
    id: &Identification,
    child_spi: u32,
    ca_hashes: Vec<[u8; 20]>,
    iv: &[u8; IV_LEN],
) -> Result<Vec<u8>, IkeError> {
    let inner = vec![
        (PayloadType::IdInitiator, id.to_bytes()),
        (
            PayloadType::SecurityAssociation,
            esp_offer(child_spi).to_bytes(),
        ),
        (PayloadType::TrafficSelectorInitiator, full_tunnel_ts()),
        (PayloadType::TrafficSelectorResponder, full_tunnel_ts()),
        (
            PayloadType::CertRequest,
            CertRequest::x509(ca_hashes).to_bytes(),
        ),
    ];
    let first = first_payload_type(&inner);
    build_encrypted(
        ike_auth_header(sa, false),
        first,
        &encode_payload_chain(&inner),
        &sa.our_cipher()?,
        iv,
    )
}

/// The CHILD SA the responder chose from our `SAi2`, read from the `SAr2`
/// in its `IKE_AUTH` answer.
pub fn child_suite_from_response(
    sa: &CompletedSaInit,
    response: &[u8],
) -> Result<ChildSuite, IkeError> {
    let (first, inner) = open_encrypted(response, &sa.peer_cipher()?)?;
    let AuthPayloads {
        child_offer: Some(offer),
        ..
    } = AuthPayloads::parse(first, &inner)?
    else {
        return Err(IkeError::NoProposalChosen);
    };
    select_child(&offer).ok_or(IkeError::NoProposalChosen)
}

/// What the responder has once it verified an `IKE_AUTH` request.
#[derive(Debug)]
pub struct AuthAnswer {
    /// The `IKE_AUTH` response to send: `SK { IDr, [CERT], AUTH, [CP], SAr2, TSi, TSr, N }`,
    /// or the same without the CHILD SA and with NO_PROPOSAL_CHOSEN.
    pub response: Vec<u8>,
    /// The initiator's verified identity.
    pub peer_id: Identification,
    /// The CHILD SA chosen from the initiator's `SAi2`, with the initiator's
    /// SPI; `None` when nothing in it suits us and the answer says
    /// NO_PROPOSAL_CHOSEN.
    pub child: Option<(ChildSuite, u32)>,
}

/// Responder: decrypt and verify the initiator's `IKE_AUTH` request, then
/// build the response `SK { IDr, AUTH, SAr2, TSi, TSr }`.
pub fn responder_process_auth(
    sa: &CompletedSaInit,
    request: &[u8],
    cfg: &AuthConfig,
    our_spi: u32,
    iv: &[u8; IV_LEN],
    assigned: Option<&AssignedConfig>,
) -> Result<AuthAnswer, IkeError> {
    let (first, inner) = open_encrypted(request, &sa.peer_cipher()?)?;
    let got = AuthPayloads::parse(first, &inner)?;

    let octets = initiator_signed_octets(&sa.init_message, &sa.nr, &sa.keys.sk_pi, &got.id_body);
    verify_peer_auth(cfg, &got, &octets)?;
    let peer_id = Identification::parse(&got.id_body)?;

    // Our AUTH signs resp_message | Ni | prf(SK_pr, IDr) — it does NOT cover the
    // CP/SA/TS payloads, so adding a CFG_REPLY below needs no AUTH recomputation.
    let idr_body = cfg.id.to_bytes();
    let our_octets = responder_signed_octets(&sa.resp_message, &sa.ni, &sa.keys.sk_pr, &idr_body);
    let (auth, cert_payloads) = build_local_auth(cfg, sa, &our_octets)?;
    let child = got.child_offer.as_ref().and_then(|offer| {
        select_child(offer).and_then(|suite| child_spi(offer, &suite).map(|spi| (suite, spi)))
    });

    let mut inner_out = vec![(PayloadType::IdResponder, idr_body.clone())];
    inner_out.extend(cert_payloads);
    inner_out.push((PayloadType::Authentication, auth.to_bytes()));
    match child {
        Some((chosen, _)) => {
            // CP(CFG_REPLY) with the assigned inner IP (+ DNS) — a native client needs
            // this to configure its tunnel interface. RFC 7296 §2.19: after AUTH, before
            // SA/TS. When we assign an address we also narrow TSi to that /32.
            let tsi = match assigned {
                Some(a) => {
                    let cp = Configuration::reply_ipv4(a.ip, None, &a.dns);
                    inner_out.push((PayloadType::Configuration, cp.to_bytes()));
                    TrafficSelectors {
                        selectors: vec![TrafficSelector::ipv4_host(a.ip)],
                    }
                    .to_bytes()
                }
                None => full_tunnel_ts(),
            };
            inner_out.extend(child_sa_payloads(chosen, our_spi, tsi));
        }
        _ => inner_out.push(notify_payload(notify_type::NO_PROPOSAL_CHOSEN, Vec::new())),
    }
    // Advertise MOBIKE so the client migrates the SA across network changes instead
    // of reconnecting (RFC 4555).
    inner_out.push((
        PayloadType::Notify,
        crate::ikev2::mobike::mobike_supported().to_bytes(),
    ));
    let first_out = first_payload_type(&inner_out);
    let response = build_encrypted(
        ike_auth_header(sa, true),
        first_out,
        &encode_payload_chain(&inner_out),
        &sa.our_cipher()?,
        iv,
    )?;
    Ok(AuthAnswer {
        response,
        peer_id,
        child,
    })
}

/// `SAr2` with our SPI, then the traffic selectors: the initiator's narrowed
/// to `tsi`, ours the whole address space.
pub(crate) fn child_sa_payloads(chosen: ChildSuite, child_spi: u32, tsi: Vec<u8>) -> PayloadChain {
    vec![
        (
            PayloadType::SecurityAssociation,
            SecurityAssociation {
                proposals: vec![chosen.to_proposal(child_spi)],
            }
            .to_bytes(),
        ),
        (PayloadType::TrafficSelectorInitiator, tsi),
        (PayloadType::TrafficSelectorResponder, full_tunnel_ts()),
    ]
}

pub(crate) fn notify_payload(kind: u16, data: Vec<u8>) -> (PayloadType, Vec<u8>) {
    (PayloadType::Notify, Notify::status(kind, data).to_bytes())
}

/// Decrypt an `IKE_AUTH` request and return the peer's claimed identity (`IDi`)
/// **without** verifying its AUTH — so a responder can select a per-user PSK by
/// identity before it can build the [`AuthConfig`] to verify with. The IDi lives
/// inside the protected `SK{}`, so it still requires the `IKE_SA_INIT` keys:
/// an attacker cannot present an arbitrary identity without the DH secrets.
pub fn peer_id_from_auth(sa: &CompletedSaInit, request: &[u8]) -> Result<Identification, IkeError> {
    let (first, inner) = open_encrypted(request, &sa.peer_cipher()?)?;
    let got = AuthPayloads::parse(first, &inner)?;
    Identification::parse(&got.id_body)
}

/// The initiator's identity (`IDi`) from an `IKE_AUTH` request, whether or not it
/// carries an AUTH payload. An EAP first message has an ID but no AUTH, so
/// [`peer_id_from_auth`] (which requires AUTH) can't read it — this extracts the
/// `IDi` directly. Returns `None` if the message can't be opened or has no ID.
pub fn peer_id_from_request(sa: &CompletedSaInit, request: &[u8]) -> Option<Identification> {
    let (first, inner) = open_encrypted(request, &sa.peer_cipher().ok()?).ok()?;
    let got = AuthPayloads::parse(first, &inner).ok()?;
    Identification::parse(&got.id_body).ok()
}

/// Whether an `IKE_AUTH` request is the first message of an **EAP** exchange —
/// i.e. it carries no `AUTH` payload (the initiator is saying "I'll authenticate
/// with EAP", RFC 7296 §2.16). A PSK/cert client always includes `AUTH`.
pub fn is_eap_request(sa: &CompletedSaInit, request: &[u8]) -> bool {
    let Ok(cipher) = sa.peer_cipher() else {
        return false;
    };
    let Ok((first, inner)) = open_encrypted(request, &cipher) else {
        return false;
    };
    let has_auth = payloads(first, &inner)
        .flatten()
        .any(|p| p.payload_type == PayloadType::Authentication);
    !has_auth
}

/// Whether the client's `IKE_AUTH` carries a `CERTREQ` payload. strongSwan sends
/// one (listing the CAs it trusts); native iOS/Android clients typically send
/// none. A responder can use this to keep a CERTREQ client on its existing cert
/// while serving native (no-CERTREQ) clients an alternate one.
pub fn client_sent_certreq(sa: &CompletedSaInit, request: &[u8]) -> bool {
    let Ok(cipher) = sa.peer_cipher() else {
        return false;
    };
    let Ok((first, inner)) = open_encrypted(request, &cipher) else {
        return false;
    };
    payloads(first, &inner)
        .flatten()
        .any(|p| p.payload_type == PayloadType::CertRequest)
}

/// Initiator: decrypt + verify the responder's `IKE_AUTH` response. Returns the
/// responder's verified identity, the SPI it chose for its end of the CHILD SA,
/// and the inner IPv4 it assigned us, if any.
pub fn initiator_verify_auth(
    sa: &CompletedSaInit,
    response: &[u8],
    cfg: &AuthConfig,
) -> Result<(Identification, u32, Option<Ipv4Addr>), IkeError> {
    // The responder encrypts with its own keys.
    let (first, inner) = open_encrypted(response, &sa.peer_cipher()?)?;
    let got = AuthPayloads::parse(first, &inner)?;

    let octets = responder_signed_octets(&sa.resp_message, &sa.ni, &sa.keys.sk_pr, &got.id_body);
    verify_peer_auth(cfg, &got, &octets)?;
    let offer = got.child_offer.as_ref().ok_or(IkeError::NoProposalChosen)?;
    let suite = select_child(offer).ok_or(IkeError::NoProposalChosen)?;
    let peer_child_spi = child_spi(offer, &suite).ok_or(IkeError::NoProposalChosen)?;
    Ok((
        Identification::parse(&got.id_body)?,
        peer_child_spi,
        got.assigned_ip4,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cipher::Algorithm;
    use crate::ikev2::exchange::{
        LocalSecret, default_offer, initiator_complete, initiator_request, responder_respond,
    };
    use crate::ikev2::message::IkeHeader;

    fn run_sa_init() -> (CompletedSaInit, CompletedSaInit) {
        let init = LocalSecret {
            dh_private: [7u8; 32],
            nonce: vec![0x11; 32],
            spi: 0xA1,
        };
        let resp = LocalSecret {
            dh_private: [9u8; 32],
            nonce: vec![0x22; 32],
            spi: 0xB2,
        };
        let request = initiator_request(&init, &default_offer()).unwrap();
        let (response, resp_done) = responder_respond(&request, &resp).unwrap();
        let init_done = initiator_complete(&init, &request, &response).unwrap();
        (init_done, resp_done)
    }

    fn psk_pair() -> (AuthConfig, AuthConfig) {
        let psk = b"correct horse battery staple".to_vec();
        (
            AuthConfig::psk(Identification::fqdn("client.example"), psk.clone()),
            AuthConfig::psk(Identification::fqdn("gw.example"), psk),
        )
    }

    /// An `IKE_AUTH` request with PSK auth and the given `SAi2`.
    fn bespoke_request(
        sa: &CompletedSaInit,
        cfg: &AuthConfig,
        offer: SecurityAssociation,
    ) -> Vec<u8> {
        let idi_body = cfg.id.to_bytes();
        let octets = initiator_signed_octets(&sa.init_message, &sa.nr, &sa.keys.sk_pi, &idi_body);
        let auth = match &cfg.local {
            LocalAuth::Psk(psk) => psk_auth_payload(psk, &octets),
            _ => unreachable!("the test uses PSK"),
        };
        let inner = vec![
            (PayloadType::IdInitiator, idi_body),
            (PayloadType::Authentication, auth.to_bytes()),
            (PayloadType::SecurityAssociation, offer.to_bytes()),
            (PayloadType::TrafficSelectorInitiator, full_tunnel_ts()),
            (PayloadType::TrafficSelectorResponder, full_tunnel_ts()),
        ];
        build_encrypted(
            ike_auth_header(sa, false),
            first_payload_type(&inner),
            &encode_payload_chain(&inner),
            &sa.our_cipher().unwrap(),
            &[1u8; IV_LEN],
        )
        .unwrap()
    }

    #[test]
    fn ike_auth_mutual_psk_succeeds_and_exchanges_ids() {
        let (init_sa, resp_sa) = run_sa_init();
        let (icfg, rcfg) = psk_pair();

        let req = initiator_auth_request(&init_sa, &icfg, 0xDEADBEEF, &[1u8; IV_LEN]).unwrap();
        let answer =
            responder_process_auth(&resp_sa, &req, &rcfg, 0xCAFEBABE, &[2u8; IV_LEN], None)
                .unwrap();
        // The responder decrypted the initiator's SK{} — proves the keys agree.
        assert_eq!(answer.peer_id, Identification::fqdn("client.example"));
        let (suite, peer_spi) = answer.child.unwrap();
        assert_eq!(peer_spi, 0xDEADBEEF); // and it learned the CHILD SA SPI
        assert_eq!(suite.algorithm, Algorithm::Aes256Gcm);

        let (learned_responder, resp_spi, _assigned) =
            initiator_verify_auth(&init_sa, &answer.response, &icfg).unwrap();
        assert_eq!(learned_responder, Identification::fqdn("gw.example"));
        assert_eq!(resp_spi, 0xCAFEBABE); // initiator learned the responder's CHILD SA SPI
        assert_eq!(
            child_suite_from_response(&init_sa, &answer.response).unwrap(),
            suite
        );
    }

    #[test]
    fn ike_auth_assigns_inner_ip_via_config_payload() {
        // The responder hands the initiator an inner IP + DNS in a CFG_REPLY;
        // the initiator parses it out of the IKE_AUTH response. This is what a
        // native phone client relies on to configure its tunnel interface.
        let (init_sa, resp_sa) = run_sa_init();
        let (icfg, rcfg) = psk_pair();

        let req = initiator_auth_request(&init_sa, &icfg, 0xDEADBEEF, &[1u8; IV_LEN]).unwrap();
        let assigned = AssignedConfig {
            ip: Ipv4Addr::new(10, 8, 0, 4),
            dns: vec![Ipv4Addr::new(1, 1, 1, 1)],
        };
        let answer = responder_process_auth(
            &resp_sa,
            &req,
            &rcfg,
            0xCAFEBABE,
            &[2u8; IV_LEN],
            Some(&assigned),
        )
        .unwrap();
        assert_eq!(answer.peer_id, Identification::fqdn("client.example"));
        let (_learned_r, _rspi, got_ip) =
            initiator_verify_auth(&init_sa, &answer.response, &icfg).unwrap();
        assert_eq!(got_ip, Some(Ipv4Addr::new(10, 8, 0, 4)));
    }

    #[test]
    fn ike_auth_without_config_payload_assigns_no_ip() {
        let (init_sa, resp_sa) = run_sa_init();
        let (icfg, rcfg) = psk_pair();
        let req = initiator_auth_request(&init_sa, &icfg, 1, &[1u8; IV_LEN]).unwrap();
        let answer =
            responder_process_auth(&resp_sa, &req, &rcfg, 2, &[2u8; IV_LEN], None).unwrap();
        let (_, _, got_ip) = initiator_verify_auth(&init_sa, &answer.response, &icfg).unwrap();
        assert_eq!(got_ip, None);
    }

    #[test]
    fn wrong_psk_is_rejected() {
        let (init_sa, resp_sa) = run_sa_init();
        let icfg = AuthConfig::psk(Identification::fqdn("client"), b"right".to_vec());
        let rcfg = AuthConfig::psk(Identification::fqdn("server"), b"wrong".to_vec());
        let req = initiator_auth_request(&init_sa, &icfg, 1, &[1u8; IV_LEN]).unwrap();
        assert_eq!(
            responder_process_auth(&resp_sa, &req, &rcfg, 2, &[2u8; IV_LEN], None).unwrap_err(),
            IkeError::AuthFailed
        );
    }

    #[test]
    fn tampered_ciphertext_is_rejected() {
        let (init_sa, resp_sa) = run_sa_init();
        let cfg = AuthConfig::psk(Identification::fqdn("x"), b"psk".to_vec());
        let mut req = initiator_auth_request(&init_sa, &cfg, 1, &[1u8; IV_LEN]).unwrap();
        let last = req.len() - 1;
        req[last] ^= 1; // corrupt the ICV
        assert_eq!(
            responder_process_auth(&resp_sa, &req, &cfg, 2, &[2u8; IV_LEN], None).unwrap_err(),
            IkeError::BadIntegrity
        );
    }

    /// The default suite of the native Apple and Android clients, end to end:
    /// AES-256-CBC with HMAC-SHA2-256-128 for the IKE SA and for the CHILD SA.
    #[test]
    fn ike_auth_works_with_aes_cbc_for_ike_and_child_sa() {
        let init = LocalSecret {
            dh_private: [7u8; 32],
            nonce: vec![0x11; 32],
            spi: 0xA1,
        };
        let resp = LocalSecret {
            dh_private: [9u8; 32],
            nonce: vec![0x22; 32],
            spi: 0xB2,
        };
        let cbc = |spi: Vec<u8>, extra: Vec<Transform>| Proposal {
            num: 1,
            protocol_id: if spi.is_empty() {
                protocol_id::IKE
            } else {
                protocol_id::ESP
            },
            spi,
            transforms: {
                let mut t = Algorithm::Aes256Cbc.transforms();
                t.extend(extra);
                t
            },
        };
        let offer = SecurityAssociation {
            proposals: vec![cbc(
                Vec::new(),
                vec![
                    Transform {
                        transform_type: transform_type::PRF,
                        transform_id: transform_id::PRF_HMAC_SHA2_256,
                        key_length: None,
                    },
                    Transform {
                        transform_type: transform_type::DH,
                        transform_id: transform_id::MODP_2048,
                        key_length: None,
                    },
                ],
            )],
        };
        let request = initiator_request(&init, &offer).unwrap();
        let (response, resp_sa) = responder_respond(&request, &resp).unwrap();
        let init_sa = initiator_complete(&init, &request, &response).unwrap();
        assert_eq!(init_sa.suite.algorithm, Algorithm::Aes256Cbc);
        assert_eq!(init_sa.keys.sk_ai.len(), 32, "CBC has an integrity key");

        let (icfg, rcfg) = psk_pair();
        let inner_offer = SecurityAssociation {
            proposals: vec![cbc(0xDEADBEEFu32.to_be_bytes().to_vec(), Vec::new())],
        };
        let req = bespoke_request(&init_sa, &icfg, inner_offer);
        let answer =
            responder_process_auth(&resp_sa, &req, &rcfg, 0xCAFEBABE, &[2u8; IV_LEN], None)
                .unwrap();
        let (suite, peer_spi) = answer.child.unwrap();
        assert_eq!(
            (suite.algorithm, peer_spi),
            (Algorithm::Aes256Cbc, 0xDEADBEEF)
        );
        let (_, resp_spi, _) = initiator_verify_auth(&init_sa, &answer.response, &icfg).unwrap();
        assert_eq!(resp_spi, 0xCAFEBABE);
        assert_eq!(
            child_suite_from_response(&init_sa, &answer.response)
                .unwrap()
                .algorithm,
            Algorithm::Aes256Cbc
        );
    }

    /// A CHILD SA proposal we cannot honour is answered with NO_PROPOSAL_CHOSEN
    /// rather than with a cipher the client never offered.
    #[test]
    fn unsupported_child_sa_gets_no_proposal_chosen() {
        let (init_sa, resp_sa) = run_sa_init();
        let (icfg, rcfg) = psk_pair();
        let chacha = Proposal {
            num: 1,
            protocol_id: protocol_id::ESP,
            spi: 1u32.to_be_bytes().to_vec(),
            transforms: vec![Transform {
                transform_type: transform_type::ENCR,
                transform_id: 28,
                key_length: None,
            }],
        };
        let req = bespoke_request(
            &init_sa,
            &icfg,
            SecurityAssociation {
                proposals: vec![chacha],
            },
        );
        let answer =
            responder_process_auth(&resp_sa, &req, &rcfg, 2, &[2u8; IV_LEN], None).unwrap();
        assert!(answer.child.is_none());
        // The answer still authenticates us, and says why there is no CHILD SA.
        assert!(initiator_verify_auth(&init_sa, &answer.response, &icfg).is_err());
        let (first, inner) =
            open_encrypted(&answer.response, &init_sa.peer_cipher().unwrap()).unwrap();
        let kinds: Vec<PayloadType> = payloads(first, &inner)
            .map(|p| p.unwrap().payload_type)
            .collect();
        assert!(kinds.contains(&PayloadType::Notify));
        assert!(!kinds.contains(&PayloadType::SecurityAssociation));
    }

    // Mutual RFC 7427 certificate auth over plain (non-EAP) IKE_AUTH. Both sides
    // present the leaf fixture and verify the other against the CA + SAN + dates.
    fn cert_config() -> AuthConfig {
        use crate::ikev2::sign::{SigningKey, cert_validity};
        use crate::test_certs::{CA_CERT_DER, LEAF_CERT_DER, LEAF_SCALAR};
        let now = cert_validity(LEAF_CERT_DER).unwrap().0 + 1;
        AuthConfig {
            id: Identification::fqdn("vpn.example.com"),
            local: LocalAuth::Cert {
                key: SigningKey::EcdsaP256(
                    p256::ecdsa::SigningKey::from_slice(LEAF_SCALAR).unwrap(),
                ),
                chain: vec![LEAF_CERT_DER.to_vec()],
            },
            peer: PeerAuth::Cert {
                cas: vec![CA_CERT_DER.to_vec()],
                expected_dns: Some("vpn.example.com".into()),
                now_unix: now,
            },
        }
    }

    #[test]
    fn ike_auth_mutual_certificate_succeeds() {
        let (init_sa, resp_sa) = run_sa_init();
        let req =
            initiator_auth_request(&init_sa, &cert_config(), 0xDEADBEEF, &[1u8; IV_LEN]).unwrap();
        let answer = responder_process_auth(
            &resp_sa,
            &req,
            &cert_config(),
            0xCAFEBABE,
            &[2u8; IV_LEN],
            None,
        )
        .unwrap();
        assert_eq!(answer.peer_id, Identification::fqdn("vpn.example.com"));
        let (learned_r, _resp_spi, _assigned) =
            initiator_verify_auth(&init_sa, &answer.response, &cert_config()).unwrap();
        assert_eq!(learned_r, Identification::fqdn("vpn.example.com"));
    }

    #[test]
    fn ike_auth_cert_wrong_name_is_rejected() {
        use crate::ikev2::sign::cert_validity;
        use crate::test_certs::{CA_CERT_DER, LEAF_CERT_DER};
        let (init_sa, resp_sa) = run_sa_init();
        let icfg = cert_config();
        // The responder expects a different host than the initiator's cert vouches for.
        let mut rcfg = cert_config();
        rcfg.peer = PeerAuth::Cert {
            cas: vec![CA_CERT_DER.to_vec()],
            expected_dns: Some("wrong.example.com".into()),
            now_unix: cert_validity(LEAF_CERT_DER).unwrap().0 + 1,
        };
        let req = initiator_auth_request(&init_sa, &icfg, 1, &[1u8; IV_LEN]).unwrap();
        assert_eq!(
            responder_process_auth(&resp_sa, &req, &rcfg, 2, &[2u8; IV_LEN], None).unwrap_err(),
            IkeError::AuthFailed
        );
    }

    #[test]
    fn rsa_key_goes_out_as_method_14_when_peer_is_silent_about_hashes() {
        // Regression: method 9 is ECDSA-only, so an RSA server key facing a
        // peer that advertises no SIGNATURE_HASH_ALGORITHMS must still produce
        // a verifiable method-14 AUTH instead of failing to sign.
        use crate::ikev2::sign::VerifyingKey;
        use crate::test_certs::RSA_KEY_PK8;
        use rsa::pkcs8::DecodePrivateKey;
        let key = rsa::RsaPrivateKey::from_pkcs8_der(RSA_KEY_PK8).unwrap();
        let public = key.to_public_key();
        let signing = SigningKey::RsaSha256(Box::new(key));
        let octets = b"RSA AUTH over a peer silent about signature hashes";
        let auth = cert_auth_payload(&signing, &[], octets).unwrap();
        assert_eq!(auth.method, auth_method::DIGITAL_SIGNATURE);
        VerifyingKey::Rsa(public)
            .verify_auth_data(&auth.data, octets)
            .unwrap();
    }

    #[test]
    fn ecdsa_key_keeps_method_9_and_uses_14_when_advertised() {
        // The classic method belongs to ECDSA alone: no advertisement → raw
        // r||s method 9; with SHA-256 advertised → method 14.
        use crate::test_certs::LEAF_SCALAR;
        let signing =
            SigningKey::EcdsaP256(p256::ecdsa::SigningKey::from_slice(LEAF_SCALAR).unwrap());
        let octets = b"ECDSA AUTH";
        let classic = cert_auth_payload(&signing, &[], octets).unwrap();
        assert_eq!(classic.method, auth_method::ECDSA_SHA256_P256);
        assert_eq!(classic.data.len(), 64); // raw r || s for P-256
        let modern = cert_auth_payload(&signing, &[sighash::SHA2_256], octets).unwrap();
        assert_eq!(modern.method, auth_method::DIGITAL_SIGNATURE);

        // RSA must go out as method 14 with the advertisement too — not just
        // when the peer is silent.
        use crate::test_certs::RSA_KEY_PK8;
        use rsa::pkcs8::DecodePrivateKey;
        let rsa_key = rsa::RsaPrivateKey::from_pkcs8_der(RSA_KEY_PK8).unwrap();
        let rsa_signing = SigningKey::RsaSha256(Box::new(rsa_key));
        let rsa_modern = cert_auth_payload(&rsa_signing, &[sighash::SHA2_256], octets).unwrap();
        assert_eq!(rsa_modern.method, auth_method::DIGITAL_SIGNATURE);
    }

    #[test]
    fn child_spi_takes_the_spi_of_the_selected_proposal() {
        // RFC 7296 does not require proposal SPIs to be equal; the old rule
        // rejected any multi-proposal offer whose SPIs differed — Android's.
        let proposal = |num: u8, spi: u32| Proposal {
            num,
            protocol_id: protocol_id::ESP,
            spi: spi.to_be_bytes().to_vec(),
            transforms: Algorithm::Aes256Gcm.transforms(),
        };
        let same = SecurityAssociation {
            proposals: vec![proposal(1, 7), proposal(1, 7)],
        };
        let suite = select_child(&same).unwrap();
        assert_eq!(child_spi(&same, &suite), Some(7));

        let different = SecurityAssociation {
            proposals: vec![proposal(1, 7), proposal(2, 8)],
        };
        let suite = select_child(&different).unwrap();
        assert_eq!(suite.proposal_num, 1);
        assert_eq!(child_spi(&different, &suite), Some(7));

        // A suite that matches no proposal, and a short SPI, stay None.
        let stray = ChildSuite {
            proposal_num: 9,
            algorithm: Algorithm::Aes256Gcm,
            lists_esn: false,
        };
        assert_eq!(child_spi(&same, &stray), None);
        let short = SecurityAssociation {
            proposals: vec![Proposal {
                num: 1,
                protocol_id: protocol_id::ESP,
                spi: vec![1, 2],
                transforms: Algorithm::Aes256Gcm.transforms(),
            }],
        };
        let suite = select_child(&short).unwrap();
        assert_eq!(child_spi(&short, &suite), None);
    }

    #[test]
    fn android_two_proposal_offer_keeps_its_own_spi_per_proposal() {
        // The exact SAi2 Android sent the live router (diag, 2026-12-13):
        // two proposals with different SPIs. P1 must win with AES-CBC-256
        // and P1's own SPI — the equality rule used to reject the whole offer.
        let encr = |id: u16, bits: Option<u16>| Transform {
            transform_type: transform_type::ENCR,
            transform_id: id,
            key_length: bits,
        };
        let integ = |id: u16| Transform {
            transform_type: transform_type::INTEG,
            transform_id: id,
            key_length: None,
        };
        let esn_off = || Transform {
            transform_type: transform_type::ESN,
            transform_id: transform_id::ESN_NONE,
            key_length: None,
        };
        let p1 = Proposal {
            num: 1,
            protocol_id: protocol_id::ESP,
            spi: vec![98, 168, 103, 206],
            transforms: vec![
                encr(13, Some(256)),
                encr(13, Some(192)),
                encr(13, Some(128)),
                encr(12, Some(256)),
                encr(12, Some(192)),
                encr(12, Some(128)),
                integ(14),
                integ(13),
                integ(12),
                integ(5),
                integ(8),
                esn_off(),
            ],
        };
        let p2 = Proposal {
            num: 2,
            protocol_id: protocol_id::ESP,
            spi: vec![28, 211, 159, 180],
            transforms: vec![
                encr(28, None),
                encr(20, Some(256)),
                encr(20, Some(192)),
                encr(20, Some(128)),
                encr(19, Some(256)),
                encr(19, Some(192)),
                encr(19, Some(128)),
                encr(18, Some(256)),
                encr(18, Some(192)),
                encr(18, Some(128)),
                esn_off(),
            ],
        };
        let offer = SecurityAssociation {
            proposals: vec![p1, p2],
        };
        let suite = select_child(&offer).unwrap();
        assert_eq!(suite.proposal_num, 1);
        assert_eq!(suite.algorithm, Algorithm::Aes256Cbc);
        assert_eq!(
            child_spi(&offer, &suite),
            Some(u32::from_be_bytes([98, 168, 103, 206]))
        );
    }

    #[test]
    fn a_message_shorter_than_a_header_is_refused_before_decryption() {
        let (_init_sa, resp_sa) = run_sa_init();
        assert!(!is_eap_request(&resp_sa, &[0u8; 10]));
        assert!(!client_sent_certreq(&resp_sa, &[0u8; 10]));
        assert!(peer_id_from_request(&resp_sa, &[0u8; 10]).is_none());
        let _: IkeHeader = IkeHeader::parse(&[0u8; 28]).unwrap();
    }
}
