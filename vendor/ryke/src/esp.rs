//! Userspace ESP (RFC 4303) in tunnel mode, under the cipher the CHILD SA
//! negotiated: AES-GCM (RFC 4106) or AES-CBC with HMAC-SHA2-256-128.
//!
//! A packet on the wire: `SPI(4) | SeqNum(4) | IV | ciphertext | ICV`. The
//! ciphertext covers `{ inner IP packet | padding | pad length | next header }`.
//! The ICV is computed over everything before it; with GCM only `SPI | SeqNum`
//! is associated data, the nonce is `salt ‖ IV`, and the IV is 8 bytes.
//!
//! Inbound packets pass an anti-replay window (RFC 4303 §3.4.3): a sequence
//! number is accepted when it is new and not further behind the highest one
//! seen than the window is wide. The window is only advanced after the packet
//! authenticated.

use crate::cipher::{Algorithm, BLOCK, Cipher, ICV_LEN};
use crate::crypto::derive_child_keys;
use crate::entropy::Entropy;
use crate::error::IkeError;
use crate::role::Role;

/// Next Header values for tunnel-mode inner packets.
pub mod next_header {
    pub const IPV4: u8 = 4;
    pub const IPV6: u8 = 41;
}

const ESP_HEADER_LEN: usize = 8; // SPI + SeqNum
/// How many past sequence numbers are remembered, in packets.
const REPLAY_WINDOW: u64 = 64;

/// Which sequence numbers around the highest one seen were already accepted.
#[derive(Debug, Default)]
struct ReplayWindow {
    highest: u64,
    /// Bit `i` is set once `highest - i` has been accepted.
    seen: u64,
}

/// What the receiver learns from a sequence number before decrypting.
enum Sequence {
    New,
    Inside,
    /// Already accepted, or too far behind, or zero.
    Replayed,
}

impl ReplayWindow {
    fn classify(&self, seq: u64) -> Sequence {
        if seq == 0 {
            return Sequence::Replayed;
        }
        if seq > self.highest {
            return Sequence::New;
        }
        let behind = self.highest - seq;
        if behind >= REPLAY_WINDOW || self.seen & (1 << behind) != 0 {
            return Sequence::Replayed;
        }
        Sequence::Inside
    }

    /// Record a sequence number that `classify` let through.
    fn accept(&mut self, seq: u64) {
        if seq > self.highest {
            let shift = (seq - self.highest).min(REPLAY_WINDOW);
            self.seen = self.seen.checked_shl(shift as u32).unwrap_or(0) | 1;
            self.highest = seq;
        } else {
            self.seen |= 1 << (self.highest - seq);
        }
    }
}

/// One direction of an ESP security association, tunnel mode, non-ESN. Holds
/// the SPI to stamp on outbound packets, the cipher, the outbound sequence
/// counter and the inbound anti-replay window.
pub struct EspSa {
    spi: u32,
    cipher: Cipher,
    seq: u32,
    window: ReplayWindow,
}

impl EspSa {
    pub fn new(spi: u32, cipher: Cipher) -> Self {
        EspSa {
            spi,
            cipher,
            seq: 0,
            window: ReplayWindow::default(),
        }
    }

    pub fn spi(&self) -> u32 {
        self.spi
    }

    pub fn algorithm(&self) -> Algorithm {
        self.cipher.algorithm()
    }

    /// Encrypt an inner IP packet into an ESP packet. Advances the sequence
    /// number, which must never repeat under one key.
    pub fn seal(
        &mut self,
        inner: &[u8],
        next_header: u8,
        entropy: &mut impl Entropy,
    ) -> Result<Vec<u8>, IkeError> {
        self.seq = self.seq.checked_add(1).ok_or(IkeError::Crypto(
            "ESP sequence number exhausted; rekey required",
        ))?;
        let seq = self.seq;

        // plaintext = inner | padding | pad_len | next_header. GCM keeps the
        // 4-byte alignment of RFC 4303 §2.4; CBC pads to the block size.
        let alignment = if self.cipher.iv_len() == BLOCK {
            BLOCK
        } else {
            4
        };
        let pad = (alignment - (inner.len() + 2) % alignment) % alignment;
        let mut plaintext = Vec::with_capacity(inner.len() + pad + 2);
        plaintext.extend_from_slice(inner);
        for i in 0..pad {
            plaintext.push((i + 1) as u8); // ESP padding is 1, 2, 3, …
        }
        plaintext.push(pad as u8);
        plaintext.push(next_header);

        let mut header = [0u8; ESP_HEADER_LEN];
        header[..4].copy_from_slice(&self.spi.to_be_bytes());
        header[4..].copy_from_slice(&seq.to_be_bytes());

        // The GCM nonce is the sequence number, so the IV never repeats. A CBC
        // IV must be unpredictable: fresh bytes from the entropy source.
        let iv_len = self.cipher.iv_len();
        let mut iv = [0u8; BLOCK];
        if iv_len == BLOCK {
            entropy.fill(&mut iv);
        } else {
            iv[iv_len - 4..iv_len].copy_from_slice(&seq.to_be_bytes());
        }
        let iv = &iv[..iv_len];

        let mut packet = Vec::with_capacity(ESP_HEADER_LEN + iv_len + plaintext.len() + ICV_LEN);
        packet.extend_from_slice(&header);
        packet.extend_from_slice(iv);
        let sealed = self.cipher.seal(&header, iv, &plaintext)?;
        packet.extend_from_slice(&sealed);
        Ok(packet)
    }

    /// Decrypt an ESP packet, returning the inner IP packet and its Next
    /// Header. The packet's SPI must match this SA, the packet must
    /// authenticate, and its sequence number must not have been seen before.
    pub fn open(&mut self, packet: &[u8]) -> Result<(Vec<u8>, u8), IkeError> {
        let iv_len = self.cipher.iv_len();
        let min = ESP_HEADER_LEN + iv_len + ICV_LEN;
        if packet.len() < min {
            return Err(IkeError::Truncated {
                need: min,
                have: packet.len(),
            });
        }
        let spi = u32::from_be_bytes([packet[0], packet[1], packet[2], packet[3]]);
        if spi != self.spi {
            return Err(IkeError::Crypto("ESP SPI does not match this SA"));
        }
        let seq = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
        match self.window.classify(u64::from(seq)) {
            Sequence::New | Sequence::Inside => {}
            Sequence::Replayed => return Err(IkeError::Crypto("ESP packet is a replay")),
        }

        let (iv, sealed) = packet[ESP_HEADER_LEN..].split_at(iv_len);
        let plaintext = self.cipher.open(&packet[..ESP_HEADER_LEN], iv, sealed)?;
        self.window.accept(u64::from(seq));

        // Trailer: [ … | padding(pad_len) | pad_len | next_header ].
        if plaintext.len() < 2 {
            return Err(IkeError::Crypto("ESP plaintext shorter than its trailer"));
        }
        let next_header = plaintext[plaintext.len() - 1];
        let pad_len = plaintext[plaintext.len() - 2] as usize;
        if pad_len + 2 > plaintext.len() {
            return Err(IkeError::Crypto("ESP pad length exceeds plaintext"));
        }
        let inner = plaintext[..plaintext.len() - 2 - pad_len].to_vec();
        Ok((inner, next_header))
    }
}

/// Both ESP directions of one endpoint of a CHILD SA.
pub struct ChildSa {
    /// SA we encrypt outbound traffic on (stamped with the peer's SPI).
    pub outbound: EspSa,
    /// SA we decrypt inbound traffic on (our own SPI).
    pub inbound: EspSa,
}

impl ChildSa {
    /// Derive both ESP SAs from the IKE SA's `SK_d`, the two nonces, our role,
    /// the cipher the CHILD SA negotiated, and the two ESP SPIs (`local_spi`
    /// is the SPI we chose in our SA payload; `peer_spi` is the SPI the peer
    /// chose). RFC 7296 §2.17: `encr_i` is the initiator's outbound key,
    /// `encr_r` the responder's; a packet carries the SPI of the SA that
    /// *receives* it.
    pub fn derive(
        sk_d: &[u8],
        ni: &[u8],
        nr: &[u8],
        role: Role,
        local_spi: u32,
        peer_spi: u32,
        algorithm: Algorithm,
    ) -> Result<ChildSa, IkeError> {
        let (encr_len, integ_len) = algorithm.key_lengths();
        let keys = derive_child_keys(sk_d, ni, nr, encr_len, integ_len);
        let sa = |spi: u32, encr: &[u8], integ: &[u8]| {
            Ok(EspSa::new(spi, Cipher::new(algorithm, encr, integ)?))
        };
        match role {
            Role::Initiator => Ok(ChildSa {
                outbound: sa(peer_spi, &keys.encr_i, &keys.integ_i)?,
                inbound: sa(local_spi, &keys.encr_r, &keys.integ_r)?,
            }),
            Role::Responder => Ok(ChildSa {
                outbound: sa(peer_spi, &keys.encr_r, &keys.integ_r)?,
                inbound: sa(local_spi, &keys.encr_i, &keys.integ_i)?,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entropy::SeedEntropy;

    fn cipher(algorithm: Algorithm) -> Cipher {
        let (encr, integ) = algorithm.key_lengths();
        Cipher::new(algorithm, &vec![0x42; encr], &vec![0x42; integ]).unwrap()
    }

    /// A pair with the same keys, as the two ends of an SA have.
    fn pair(algorithm: Algorithm, spi: u32) -> (EspSa, EspSa) {
        (
            EspSa::new(spi, cipher(algorithm)),
            EspSa::new(spi, cipher(algorithm)),
        )
    }

    fn seal(tx: &mut EspSa, inner: &[u8], next_header: u8) -> Vec<u8> {
        tx.seal(inner, next_header, &mut SeedEntropy::new(1))
            .unwrap()
    }

    #[test]
    fn seal_open_roundtrip_for_every_cipher() {
        for algorithm in [
            Algorithm::Aes128Gcm,
            Algorithm::Aes256Gcm,
            Algorithm::Aes128Cbc,
            Algorithm::Aes256Cbc,
        ] {
            let (mut tx, mut rx) = pair(algorithm, 0xCAFE_BABE);
            let inner = b"a pretend inner IP packet with some length".to_vec();
            let packet = seal(&mut tx, &inner, next_header::IPV4);
            assert_eq!(&packet[0..4], &0xCAFE_BABEu32.to_be_bytes()); // SPI on the wire
            assert_eq!(
                packet[ESP_HEADER_LEN + cipher(algorithm).iv_len()..].len() % 4,
                0,
                "{algorithm:?}"
            );
            let (out, nh) = rx.open(&packet).unwrap();
            assert_eq!((out, nh), (inner, next_header::IPV4));
        }
    }

    #[test]
    fn various_lengths_roundtrip_with_correct_padding() {
        for algorithm in [Algorithm::Aes256Gcm, Algorithm::Aes256Cbc] {
            for len in 0..40 {
                let (mut tx, mut rx) = pair(algorithm, 1);
                let inner: Vec<u8> = (0..len as u8).collect();
                let packet = seal(&mut tx, &inner, next_header::IPV6);
                let ct_len = packet.len() - ESP_HEADER_LEN - cipher(algorithm).iv_len() - ICV_LEN;
                // The ciphertext is 4-aligned for GCM and a whole number of blocks for CBC.
                let want = if algorithm == Algorithm::Aes256Gcm {
                    4
                } else {
                    BLOCK
                };
                assert_eq!(ct_len % want, 0, "{algorithm:?} len {len}");
                let (out, nh) = rx.open(&packet).unwrap();
                assert_eq!((out, nh), (inner, next_header::IPV6));
            }
        }
    }

    #[test]
    fn sequence_increments_and_packets_differ() {
        for algorithm in [Algorithm::Aes256Gcm, Algorithm::Aes256Cbc] {
            let (mut tx, _rx) = pair(algorithm, 1);
            let mut entropy = SeedEntropy::new(1);
            let p1 = tx.seal(b"x", 4, &mut entropy).unwrap();
            let p2 = tx.seal(b"x", 4, &mut entropy).unwrap();
            assert_ne!(&p1[4..8], &p2[4..8]); // sequence number advanced
            assert_ne!(p1, p2); // distinct ciphertext
            if algorithm == Algorithm::Aes256Cbc {
                // CBC takes a fresh IV for every packet.
                let at = ESP_HEADER_LEN..ESP_HEADER_LEN + BLOCK;
                assert_ne!(&p1[at.clone()], &p2[at]);
            }
        }
    }

    #[test]
    fn wrong_spi_short_packet_and_tampering_are_rejected() {
        let (mut tx, _rx) = pair(Algorithm::Aes256Gcm, 10);
        let mut rx = EspSa::new(11, cipher(Algorithm::Aes256Gcm));
        let packet = seal(&mut tx, b"hello", 4);
        assert!(matches!(rx.open(&packet), Err(IkeError::Crypto(_))));

        let (mut tx, mut rx) = pair(Algorithm::Aes256Cbc, 5);
        let mut packet = seal(&mut tx, b"hello world", 4);
        let last = packet.len() - 1;
        packet[last] ^= 1;
        assert_eq!(rx.open(&packet).unwrap_err(), IkeError::BadIntegrity);
        assert_eq!(
            rx.open(&packet[..20]).unwrap_err(),
            IkeError::Truncated {
                need: 8 + BLOCK + ICV_LEN,
                have: 20
            }
        );
    }

    #[test]
    fn a_packet_sealed_with_other_keys_is_rejected() {
        let (mut tx, _rx) = pair(Algorithm::Aes256Cbc, 5);
        let mut rx = EspSa::new(
            5,
            Cipher::new(Algorithm::Aes256Cbc, &[7; 32], &[8; 32]).unwrap(),
        );
        let good = seal(&mut tx, b"y", 4);
        assert_eq!(rx.open(&good).unwrap_err(), IkeError::BadIntegrity);
    }

    #[test]
    fn replayed_packets_are_rejected() {
        for algorithm in [Algorithm::Aes256Gcm, Algorithm::Aes256Cbc] {
            let (mut tx, mut rx) = pair(algorithm, 1);
            let packets: Vec<Vec<u8>> = (0..10).map(|_| seal(&mut tx, b"p", 4)).collect();
            assert!(rx.open(&packets[4]).is_ok());
            // The same packet again is a replay, and the window is unchanged.
            assert_eq!(
                rx.open(&packets[4]).unwrap_err(),
                IkeError::Crypto("ESP packet is a replay")
            );
            // An older packet that was never seen is still accepted.
            assert!(rx.open(&packets[1]).is_ok());
            assert!(rx.open(&packets[1]).is_err());
            // Newer ones are accepted too.
            assert!(rx.open(&packets[9]).is_ok());
            assert!(rx.open(&packets[6]).is_ok());
        }
    }

    #[test]
    fn packets_further_behind_than_the_window_are_rejected() {
        let (mut tx, mut rx) = pair(Algorithm::Aes256Gcm, 1);
        // Sequence numbers 1 to 70.
        let packets: Vec<Vec<u8>> = (0..70)
            .map(|i| seal(&mut tx, format!("p{i}").as_bytes(), 4))
            .collect();
        // Jump straight to 70: the window covers 7 to 70.
        assert!(rx.open(&packets[69]).is_ok());
        assert!(rx.open(&packets[6]).is_ok()); // 63 behind, never seen
        assert!(rx.open(&packets[5]).is_err()); // 64 behind: too old
        assert!(rx.open(&packets[6]).is_err()); // seen a moment ago
    }

    /// A packet that does not authenticate must not mark its number as seen.
    #[test]
    fn a_packet_that_fails_authentication_does_not_advance_the_window() {
        let (mut tx_a, mut rx) = pair(Algorithm::Aes256Gcm, 1);
        let (mut tx_b, _rx_b) = pair(Algorithm::Aes256Gcm, 1);
        let first = seal(&mut tx_a, b"one", 4); // sequence 1
        let mut forged = seal(&mut tx_a, b"two", 4); // sequence 2
        let last = forged.len() - 1;
        forged[last] ^= 1;
        assert_eq!(rx.open(&forged).unwrap_err(), IkeError::BadIntegrity);
        assert!(rx.open(&first).is_ok());
        // The genuine packet 2 is still accepted: the forged one left no trace.
        let _ = seal(&mut tx_b, b"one", 4);
        let second = seal(&mut tx_b, b"two", 4);
        assert_eq!(rx.open(&second).unwrap(), (b"two".to_vec(), 4));
    }

    #[test]
    fn the_sequence_number_cannot_run_out() {
        let (mut tx, _rx) = pair(Algorithm::Aes256Gcm, 1);
        tx.seq = u32::MAX - 1;
        let last = seal(&mut tx, b"x", 4);
        assert_eq!(&last[4..8], &u32::MAX.to_be_bytes());
        assert!(matches!(
            tx.seal(b"x", 4, &mut SeedEntropy::new(1)),
            Err(IkeError::Crypto(_))
        ));
    }

    #[test]
    fn child_sa_derives_matching_keys_for_both_roles() {
        for algorithm in [Algorithm::Aes256Gcm, Algorithm::Aes128Cbc] {
            let ChildSa {
                outbound: mut init_out,
                inbound: mut init_in,
            } = ChildSa::derive(
                b"sk_d",
                b"ni",
                b"nr",
                Role::Initiator,
                0xA1,
                0xB2,
                algorithm,
            )
            .unwrap();
            let ChildSa {
                outbound: mut resp_out,
                inbound: mut resp_in,
            } = ChildSa::derive(
                b"sk_d",
                b"ni",
                b"nr",
                Role::Responder,
                0xB2,
                0xA1,
                algorithm,
            )
            .unwrap();
            // A packet carries the SPI of the SA that receives it.
            assert_eq!((init_out.spi(), resp_in.spi()), (0xB2, 0xB2));
            assert_eq!((resp_out.spi(), init_in.spi()), (0xA1, 0xA1));
            let (inner, nh) = resp_in.open(&seal(&mut init_out, b"payload", 4)).unwrap();
            assert_eq!((inner, nh), (b"payload".to_vec(), 4));
            let (inner, nh) = init_in.open(&seal(&mut resp_out, b"answer", 4)).unwrap();
            assert_eq!((inner, nh), (b"answer".to_vec(), 4));
        }
    }
}
