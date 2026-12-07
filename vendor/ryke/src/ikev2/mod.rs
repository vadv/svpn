//! IKEv2 (RFC 7296) — the full initiator/responder implementation: framing,
//! PSK + certificate (RFC 7427) + EAP-MSCHAPv2 auth, NAT-T, fragmentation,
//! rekey, DELETE/DPD, and MOBIKE. Built on the shared crypto core at the crate
//! root (crypto, esp, tunnel, transport, error, entropy, role).

pub mod auth;
pub mod client;
pub mod eap;
pub mod eap_auth;
pub mod exchange;
pub mod fragment;
pub mod ike_auth;
pub mod ike_rekey;
pub mod informational;
pub mod message;
pub mod mobike;
pub mod mschapv2;
pub mod natt;
pub mod negotiate;
pub mod payload;
pub mod rekey;
pub mod server;
pub mod sign;
pub mod sk;
