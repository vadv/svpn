//! The Encrypted (`SK{}`) payload (RFC 7296 §3.14) under whatever cipher the
//! IKE SA negotiated: AES-GCM (RFC 5282) or AES-CBC with HMAC-SHA2-256-128.
//!
//! Body on the wire: `IV ‖ ciphertext ‖ padding ‖ pad length ‖ ICV`. The IV is
//! 8 bytes for GCM (the nonce is `salt ‖ IV`) and 16 for CBC. Everything before
//! the IV (the IKE header and the SK generic header) is authenticated. GCM
//! needs no padding beyond the one-byte Pad Length; CBC pads to the block size.

use crate::cipher::{BLOCK, Cipher, ICV_LEN};
use crate::error::IkeError;
use crate::ikev2::message::{IkeHeader, PayloadType};

/// The longest explicit IV of the supported ciphers. Callers always pass this
/// many fresh bytes; a cipher with a shorter IV takes the front.
pub const IV_LEN: usize = BLOCK;

/// Build a complete encrypted IKEv2 message: the IKE header and an `SK`
/// payload wrapping `inner`, an already serialized payload chain whose first
/// payload is of type `first_inner`. `iv` must be fresh for this key.
pub fn build_encrypted(
    mut header: IkeHeader,
    first_inner: PayloadType,
    inner: &[u8],
    cipher: &Cipher,
    iv: &[u8; IV_LEN],
) -> Result<Vec<u8>, IkeError> {
    let mut plaintext = inner.to_vec();
    if cipher.iv_len() == BLOCK {
        // CBC: the padding, then its length.
        let pad = (BLOCK - (inner.len() + 1) % BLOCK) % BLOCK;
        plaintext.extend(std::iter::repeat_n(0, pad));
        plaintext.push(pad as u8);
    } else {
        plaintext.push(0);
    }

    let iv = &iv[..cipher.iv_len()];
    let sk_payload_len = 4 + iv.len() + plaintext.len() + ICV_LEN;
    if sk_payload_len > usize::from(u16::MAX) {
        return Err(IkeError::BadLength {
            declared: sk_payload_len,
            available: usize::from(u16::MAX),
        });
    }
    header.next_payload = PayloadType::Encrypted;
    header.length = (IkeHeader::LEN + sk_payload_len) as u32;

    let mut authenticated = Vec::with_capacity(IkeHeader::LEN + 4);
    authenticated.extend_from_slice(&header.to_bytes());
    authenticated.push(first_inner.to_u8());
    authenticated.push(0); // critical bit clear + RESERVED
    authenticated.extend_from_slice(&(sk_payload_len as u16).to_be_bytes());

    let sealed = cipher.seal(&authenticated, iv, &plaintext)?;
    authenticated.extend_from_slice(iv);
    authenticated.extend_from_slice(&sealed);
    Ok(authenticated)
}

/// Open the `SK` payload of a whole message: the type of the first inner
/// payload and the decrypted chain, padding stripped.
pub fn open_encrypted(message: &[u8], cipher: &Cipher) -> Result<(PayloadType, Vec<u8>), IkeError> {
    let header = IkeHeader::parse(message)?;
    if header.next_payload != PayloadType::Encrypted {
        return Err(IkeError::MissingPayload("SK"));
    }
    let body = &message[IkeHeader::LEN..];
    let declared = body.get(2..4).ok_or(IkeError::Truncated {
        need: 4,
        have: body.len(),
    })?;
    let sk_payload_len = u16::from_be_bytes([declared[0], declared[1]]) as usize;
    // An SK payload is always the last one: nothing may follow it.
    if sk_payload_len < 4 + cipher.iv_len() + ICV_LEN || sk_payload_len != body.len() {
        return Err(IkeError::BadLength {
            declared: sk_payload_len,
            available: body.len(),
        });
    }
    let (iv, sealed) = body[4..].split_at(cipher.iv_len());

    let plaintext = cipher.open(&message[..IkeHeader::LEN + 4], iv, sealed)?;

    // The last byte is the Pad Length: drop it and that many bytes.
    let pad_len = *plaintext
        .last()
        .ok_or(IkeError::Crypto("empty plaintext"))? as usize;
    if pad_len + 1 > plaintext.len() {
        return Err(IkeError::Crypto("pad length exceeds plaintext"));
    }
    let inner = plaintext[..plaintext.len() - 1 - pad_len].to_vec();
    Ok((PayloadType::from_u8(body[0]), inner))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cipher::Algorithm;
    use crate::ikev2::message::{ExchangeType, Flags};

    fn header() -> IkeHeader {
        IkeHeader {
            initiator_spi: 0x1111_2222_3333_4444,
            responder_spi: 0x5555_6666_7777_8888,
            next_payload: PayloadType::NoNext,
            major_version: 2,
            minor_version: 0,
            exchange_type: ExchangeType::IkeAuth,
            flags: Flags {
                initiator: true,
                version: false,
                response: false,
            },
            message_id: 1,
            length: 0,
        }
    }

    fn cipher(algorithm: Algorithm) -> Cipher {
        let (encr, integ) = algorithm.key_lengths();
        Cipher::new(algorithm, &vec![0x42; encr], &vec![0x42; integ]).unwrap()
    }

    fn seal(algorithm: Algorithm, first: PayloadType, inner: &[u8], iv: &[u8; IV_LEN]) -> Vec<u8> {
        build_encrypted(header(), first, inner, &cipher(algorithm), iv).unwrap()
    }

    fn open(algorithm: Algorithm, message: &[u8]) -> Result<(PayloadType, Vec<u8>), IkeError> {
        open_encrypted(message, &cipher(algorithm))
    }

    #[test]
    fn seal_open_roundtrip_for_every_cipher() {
        for algorithm in [
            Algorithm::Aes128Gcm,
            Algorithm::Aes256Gcm,
            Algorithm::Aes128Cbc,
            Algorithm::Aes256Cbc,
        ] {
            for inner in [vec![0xABu8; 40], b"not a multiple of a block".to_vec()] {
                let msg = seal(
                    algorithm,
                    PayloadType::IdInitiator,
                    &inner,
                    &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
                );

                let h = IkeHeader::parse(&msg).unwrap();
                assert_eq!(h.next_payload, PayloadType::Encrypted);
                assert_eq!(h.length as usize, msg.len());
                assert_eq!(
                    open(algorithm, &msg).unwrap(),
                    (PayloadType::IdInitiator, inner.clone()),
                    "{algorithm:?}"
                );
            }
        }
    }

    #[test]
    fn the_body_layout_follows_the_cipher() {
        // header 28 + generic 4 + IV + plaintext + pad byte + ICV 16.
        let gcm = seal(
            Algorithm::Aes256Gcm,
            PayloadType::Nonce,
            &[1, 2, 3],
            &[0; IV_LEN],
        );
        assert_eq!(gcm.len(), 28 + 4 + 8 + 3 + 1 + 16);
        // CBC pads to 16 bytes: 3 bytes of data, 11 of padding, the pad length.
        let cbc = seal(
            Algorithm::Aes256Cbc,
            PayloadType::Nonce,
            &[1, 2, 3],
            &[0; IV_LEN],
        );
        assert_eq!(cbc.len(), 28 + 4 + 16 + 16 + 16);
        // CBC with data that fills a block with the pad byte: no padding bytes.
        let full = seal(
            Algorithm::Aes256Cbc,
            PayloadType::Nonce,
            &[7; 15],
            &[0; IV_LEN],
        );
        assert_eq!(full.len(), 28 + 4 + 16 + 16 + 16);
    }

    #[test]
    fn empty_inner_roundtrips() {
        for algorithm in [Algorithm::Aes256Gcm, Algorithm::Aes256Cbc] {
            let msg = seal(algorithm, PayloadType::NoNext, &[], &[0u8; IV_LEN]);
            assert_eq!(
                open(algorithm, &msg).unwrap(),
                (PayloadType::NoNext, Vec::new())
            );
        }
    }

    #[test]
    fn wrong_key_fails_authentication() {
        for algorithm in [Algorithm::Aes256Gcm, Algorithm::Aes256Cbc] {
            let (encr, integ) = algorithm.key_lengths();
            let msg = seal(algorithm, PayloadType::Nonce, &[1, 2, 3, 4], &[9u8; IV_LEN]);
            let other = Cipher::new(algorithm, &vec![0x43; encr], &vec![0x43; integ]).unwrap();
            assert_eq!(
                open_encrypted(&msg, &other).unwrap_err(),
                IkeError::BadIntegrity,
                "{algorithm:?}"
            );
        }
    }

    #[test]
    fn a_cipher_other_than_the_sending_one_cannot_open() {
        let msg = seal(
            Algorithm::Aes256Gcm,
            PayloadType::Nonce,
            &[9; 8],
            &[3u8; IV_LEN],
        );
        assert_eq!(
            open(Algorithm::Aes256Cbc, &msg).unwrap_err(),
            IkeError::BadIntegrity
        );
        let msg = seal(
            Algorithm::Aes256Cbc,
            PayloadType::Nonce,
            &[9; 8],
            &[3u8; IV_LEN],
        );
        assert_eq!(
            open(Algorithm::Aes256Gcm, &msg).unwrap_err(),
            IkeError::BadIntegrity
        );
    }

    #[test]
    fn tampering_fails_authentication() {
        for algorithm in [Algorithm::Aes256Gcm, Algorithm::Aes256Cbc] {
            let mut msg = seal(algorithm, PayloadType::Nonce, &[9, 9, 9, 9], &[3u8; IV_LEN]);
            let last = msg.len() - 1;
            msg[last] ^= 0x01; // flip an ICV byte
            assert_eq!(
                open(algorithm, &msg).unwrap_err(),
                IkeError::BadIntegrity,
                "{algorithm:?}"
            );
            // The IKE header is authenticated too.
            let mut msg = seal(algorithm, PayloadType::Nonce, &[9, 9, 9, 9], &[3u8; IV_LEN]);
            msg[24] ^= 0x01; // the first byte of the Length field
            assert_eq!(
                open(algorithm, &msg).unwrap_err(),
                IkeError::BadIntegrity,
                "{algorithm:?}"
            );
        }
    }

    #[test]
    fn bytes_after_the_sk_payload_are_refused() {
        // IV 8 + plaintext 3 + ICV 16, behind the 4-byte generic header.
        const SK_PAYLOAD_LEN: usize = 4 + 8 + 3 + 16;
        let mut msg = seal(
            Algorithm::Aes256Gcm,
            PayloadType::Nonce,
            &[1, 2],
            &[0u8; IV_LEN],
        );
        assert_eq!(msg.len(), IkeHeader::LEN + SK_PAYLOAD_LEN);
        msg.extend_from_slice(&[0, 0, 0, 0]);
        assert_eq!(
            open(Algorithm::Aes256Gcm, &msg).unwrap_err(),
            IkeError::BadLength {
                declared: SK_PAYLOAD_LEN,
                available: SK_PAYLOAD_LEN + 4
            }
        );
    }

    #[test]
    fn a_message_that_ends_early_is_refused() {
        let msg = seal(
            Algorithm::Aes256Cbc,
            PayloadType::Nonce,
            &[1, 2],
            &[0u8; IV_LEN],
        );
        // Shorter than the header, then shorter than the generic header.
        assert_eq!(
            open(Algorithm::Aes256Cbc, &msg[..27]),
            Err(IkeError::Truncated { need: 28, have: 27 })
        );
        assert_eq!(
            open(Algorithm::Aes256Cbc, &msg[..28]),
            Err(IkeError::Truncated { need: 4, have: 0 })
        );
        // The declared length runs past the end of the message.
        assert_eq!(
            open(Algorithm::Aes256Cbc, &msg[..40]).unwrap_err(),
            IkeError::BadLength {
                declared: msg.len() - IkeHeader::LEN,
                available: 40 - IkeHeader::LEN
            }
        );
    }
}
