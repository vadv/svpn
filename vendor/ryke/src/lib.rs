//! # ryke
//!
//! An IKEv2 implementation in Rust — `ryke` = **R**ust + **IKE**. Fork of
//! <https://github.com/excitoon/ryke> 0.3.0; see `FORK.md` for the changes.
//!
//! It implements **both sides independently**: a client ([`Role::Initiator`])
//! that starts exchanges and a server ([`Role::Responder`]) that answers them.
//! The protocol is built from the RFCs; it does not wrap OpenSSL or any existing
//! IKE/IPsec daemon, and copies no third-party code.
//!
//! ## Scope & architecture
//!
//! - **Control plane (this crate):** UDP 500/4500, message framing, exchange
//!   state machines, crypto + key schedule, and authentication (certificate and
//!   EAP-MSCHAPv2 for native iOS/Android clients on the server side).
//! - **Initiator code** (`client`, `EapInitiator`) stays as the test peer for the
//!   responder; svpn only runs the responder.
//! - **Data plane:** a **userspace ESP** implementation in Rust (AES-GCM).
//!   `ryke` encrypts/decrypts the tunneled packets itself — it does not use the
//!   OS kernel's IPsec stack, and no external software is involved. The library
//!   moves packets you hand it (via [`Tunnel`], or the lower-level [`EspSa`] /
//!   [`ChildSa`]); capturing a machine's real traffic (e.g. a TUN device) is the
//!   consumer's job, deliberately out of scope.
//!
//! ## What works today
//!
//! - Message framing: header + generic payload chain (RFC 7296 §3.1–3.2).
//! - Payloads: Security Association (proposals/transforms), Key Exchange, Nonce.
//! - Crypto core for `IKE_SA_INIT`: X25519 (RFC 7748), HMAC-SHA256 PRF
//!   (RFC 4231), `prf+`, and the SKEYSEED / SK_* key schedule (§2.13–2.14).
//!
//! See `docs/implementation-plan.md` for the milestone roadmap.

// The crypto core, shared by the exchange and the data plane.
pub mod cipher;
pub mod crypto;
pub mod entropy;
pub mod error;
pub mod esp;
pub mod role;
pub mod transport;
pub mod tunnel;

// The protocol.
pub mod ikev2;

#[cfg(test)]
pub(crate) mod test_certs;

pub use cipher::{Algorithm, Cipher};
pub use crypto::{
    ChildKeys, DhGroup, KeyLengths, SessionKeys, derive_child_keys, derive_session_keys, prf,
    prf_plus,
};
pub use entropy::{Entropy, SeedEntropy};
pub use error::IkeError;
pub use esp::{ChildSa, EspSa};
pub use ikev2::auth::{initiator_signed_octets, psk_auth, responder_signed_octets};
pub use ikev2::client::Client;
pub use ikev2::eap_auth::{EapEvent, EapInitiator, EapResponder, ServerAuth, ServerVerify};
pub use ikev2::exchange::{
    CompletedSaInit, CookiePolicy, LocalSecret, SaInitResult, default_offer, ike_cookie,
    initiator_complete, initiator_request, responder_respond, responder_respond_natt,
};
pub use ikev2::ike_auth::{
    AssignedConfig, AuthConfig, LocalAuth, PeerAuth, client_sent_certreq, esp_offer,
    initiator_auth_request, initiator_eap_request, initiator_verify_auth, is_eap_request,
    peer_id_from_auth, peer_id_from_request, responder_process_auth,
};
pub use ikev2::ike_rekey::{is_ike_sa_rekey, responder_process_ike_rekey};
pub use ikev2::informational::{build_informational, dpd_request, open_informational};
pub use ikev2::message::{
    ExchangeType, Flags, IkeHeader, MessageBuilder, PayloadIter, PayloadType, RawPayload, payloads,
};
pub use ikev2::natt::{NON_ESP_MARKER, is_ike_on_4500, unwrap_ike_4500, wrap_ike_4500};
pub use ikev2::negotiate::ChosenSuite;
pub use ikev2::negotiate::{ChildSuite, select_child};
pub use ikev2::payload::{
    Authentication, CertRequest, Certificate, ConfigAttr, Configuration, Delete, Identification,
    KeyExchange, Nonce, Notify, Proposal, SecurityAssociation, TrafficSelector, TrafficSelectors,
    Transform, cfg_type, config_attr, notify_type,
};
pub use ikev2::rekey::responder_process_rekey;
pub use ikev2::server::{Server, ServerEvent};
pub use ikev2::sign::{SigningKey, VerifyingKey};
pub use ikev2::sk::{IV_LEN, build_encrypted, open_encrypted};
pub use role::Role;
pub use transport::{DriverError, UdpTransport};
pub use tunnel::Tunnel;

#[cfg(unix)]
pub use entropy::OsEntropy;
