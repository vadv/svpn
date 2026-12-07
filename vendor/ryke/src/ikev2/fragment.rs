//! IKE message fragmentation (RFC 7383).
//!
//! A too-large encrypted message is sent as several IKE messages, each carrying
//! one **SKF** (Encrypted and Authenticated Fragment) payload instead of `SK`.
//! Every fragment is protected on its own, with the IKE header, the SKF
//! generic header and `FragNum | Total` as the authenticated data before the
//! IV. The first fragment's Next Payload names the first inner payload; the
//! rest carry 0.
//!
//! An SKF payload body: `FragNum(2) | Total(2) | IV | ciphertext | pad length
//! | ICV`, padded as an `SK` payload of the same cipher.

use crate::cipher::{BLOCK, Cipher, ICV_LEN};
use crate::entropy::Entropy;
use crate::error::IkeError;
use crate::ikev2::message::{IkeHeader, PayloadType};
use crate::ikev2::sk::IV_LEN;

const SKF_EXTRA: usize = 4; // Fragment Number (2) + Total Fragments (2)

/// Split a payload chain into SKF messages of at most `content_per_fragment`
/// plaintext bytes each.
///
/// `header` supplies the SPIs, the exchange type and the message ID; its
/// `next_payload` and `length` are set per fragment.
pub fn build_fragments(
    header: &IkeHeader,
    first_inner: PayloadType,
    inner: &[u8],
    cipher: &Cipher,
    entropy: &mut impl Entropy,
    content_per_fragment: usize,
) -> Result<Vec<Vec<u8>>, IkeError> {
    if content_per_fragment == 0 {
        return Err(IkeError::Crypto("fragment content size must be > 0"));
    }
    let chunks: Vec<&[u8]> = if inner.is_empty() {
        vec![&[][..]]
    } else {
        inner.chunks(content_per_fragment).collect()
    };
    let total = chunks.len() as u16;
    let iv_len = cipher.iv_len();

    let mut out = Vec::with_capacity(chunks.len());
    for (i, chunk) in chunks.iter().enumerate() {
        let frag_num = (i + 1) as u16;

        let mut plaintext = chunk.to_vec();
        if iv_len == BLOCK {
            let pad = (BLOCK - (chunk.len() + 1) % BLOCK) % BLOCK;
            plaintext.extend(std::iter::repeat_n(0, pad));
            plaintext.push(pad as u8);
        } else {
            plaintext.push(0);
        }

        let skf_payload_len = 4 + SKF_EXTRA + iv_len + plaintext.len() + ICV_LEN;
        if skf_payload_len > usize::from(u16::MAX) {
            return Err(IkeError::BadLength {
                declared: skf_payload_len,
                available: usize::from(u16::MAX),
            });
        }

        let mut hdr = *header;
        hdr.next_payload = PayloadType::EncryptedFragment;
        hdr.length = (IkeHeader::LEN + skf_payload_len) as u32;

        let mut authenticated = Vec::with_capacity(IkeHeader::LEN + 4 + SKF_EXTRA);
        authenticated.extend_from_slice(&hdr.to_bytes());
        authenticated.push(if frag_num == 1 {
            first_inner.to_u8()
        } else {
            0
        });
        authenticated.push(0); // critical bit clear + RESERVED
        authenticated.extend_from_slice(&(skf_payload_len as u16).to_be_bytes());
        authenticated.extend_from_slice(&frag_num.to_be_bytes());
        authenticated.extend_from_slice(&total.to_be_bytes());

        let mut iv = [0u8; IV_LEN];
        entropy.fill(&mut iv);
        let sealed = cipher.seal(&authenticated, &iv[..iv_len], &plaintext)?;
        authenticated.extend_from_slice(&iv[..iv_len]);
        authenticated.extend_from_slice(&sealed);
        out.push(authenticated);
    }
    Ok(out)
}

/// One opened fragment.
struct Fragment {
    /// The message the fragment belongs to, without the two fields that differ
    /// between fragments.
    origin: (u64, u64, u8, u8, u32),
    frag_num: u16,
    total: u16,
    next_payload: u8,
    content: Vec<u8>,
}

fn open_fragment(message: &[u8], cipher: &Cipher) -> Result<Fragment, IkeError> {
    let header = IkeHeader::parse(message)?;
    if header.next_payload != PayloadType::EncryptedFragment {
        return Err(IkeError::MissingPayload("SKF"));
    }
    let body = &message[IkeHeader::LEN..];
    let declared = body.get(2..4).ok_or(IkeError::Truncated {
        need: 4,
        have: body.len(),
    })?;
    let skf_payload_len = u16::from_be_bytes([declared[0], declared[1]]) as usize;
    let iv_len = cipher.iv_len();
    if skf_payload_len < 4 + SKF_EXTRA + iv_len + ICV_LEN || skf_payload_len != body.len() {
        return Err(IkeError::BadLength {
            declared: skf_payload_len,
            available: body.len(),
        });
    }
    let numbers = body.get(4..8).ok_or(IkeError::Truncated {
        need: 8,
        have: body.len(),
    })?;
    let frag_num = u16::from_be_bytes([numbers[0], numbers[1]]);
    let total = u16::from_be_bytes([numbers[2], numbers[3]]);
    let (iv, sealed) = body[8..].split_at(iv_len);

    let plaintext = cipher.open(&message[..IkeHeader::LEN + 4 + SKF_EXTRA], iv, sealed)?;

    let pad_len = *plaintext.last().ok_or(IkeError::Crypto("empty fragment"))? as usize;
    if pad_len + 1 > plaintext.len() {
        return Err(IkeError::Crypto("pad length exceeds fragment"));
    }
    Ok(Fragment {
        origin: (
            header.initiator_spi,
            header.responder_spi,
            header.exchange_type.to_u8(),
            header.flags.to_u8(),
            header.message_id,
        ),
        frag_num,
        total,
        next_payload: body[0],
        content: plaintext[..plaintext.len() - 1 - pad_len].to_vec(),
    })
}

/// Reassemble SKF messages into `(first inner payload type, inner bytes)`.
///
/// The fragments may arrive in any order. Every fragment must verify, all of
/// `1..=total` must be present exactly once, and they must belong to one
/// message: same SPIs, exchange type, flags and message ID.
pub fn reassemble(
    messages: &[Vec<u8>],
    cipher: &Cipher,
) -> Result<(PayloadType, Vec<u8>), IkeError> {
    let mut frags: Vec<Fragment> = messages
        .iter()
        .map(|m| open_fragment(m, cipher))
        .collect::<Result<_, _>>()?;
    let first = frags.first().ok_or(IkeError::Crypto("no fragments"))?;
    let total = first.total;
    let origin = first.origin;
    if frags.iter().any(|f| f.total != total) {
        return Err(IkeError::Crypto("inconsistent Total Fragments"));
    }
    if frags.iter().any(|f| f.origin != origin) {
        return Err(IkeError::Crypto("fragments belong to different messages"));
    }
    if total == 0 || frags.len() != usize::from(total) {
        return Err(IkeError::Crypto("wrong number of fragments"));
    }
    frags.sort_by_key(|f| f.frag_num);
    for (i, f) in frags.iter().enumerate() {
        if f.frag_num != (i + 1) as u16 {
            return Err(IkeError::Crypto("duplicate or missing fragment number"));
        }
    }
    let mut inner = Vec::new();
    for f in &frags {
        inner.extend_from_slice(&f.content);
    }
    Ok((PayloadType::from_u8(frags[0].next_payload), inner))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cipher::Algorithm;
    use crate::entropy::SeedEntropy;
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
        Cipher::new(algorithm, &vec![0x33; encr], &vec![0x33; integ]).unwrap()
    }

    fn fragments(c: &Cipher, inner: &[u8], per: usize) -> Vec<Vec<u8>> {
        build_fragments(
            &header(),
            PayloadType::IdInitiator,
            inner,
            c,
            &mut SeedEntropy::new(7),
            per,
        )
        .unwrap()
    }

    #[test]
    fn fragment_and_reassemble_roundtrip_in_any_order() {
        let inner: Vec<u8> = (0..=200u8).collect(); // 201 bytes
        for algorithm in [Algorithm::Aes256Gcm, Algorithm::Aes256Cbc] {
            let c = cipher(algorithm);
            let frags = fragments(&c, &inner, 30);
            assert_eq!(frags.len(), 7); // ceil(201/30)

            for f in &frags {
                let h = IkeHeader::parse(f).unwrap();
                assert_eq!(h.next_payload, PayloadType::EncryptedFragment);
                assert_eq!(h.length as usize, f.len());
            }

            let mut shuffled = frags.clone();
            shuffled.reverse();
            let (first, out) = reassemble(&shuffled, &c).unwrap();
            assert_eq!(first, PayloadType::IdInitiator);
            assert_eq!(out, inner);
        }
    }

    #[test]
    fn single_fragment_when_it_fits() {
        let c = cipher(Algorithm::Aes256Gcm);
        let inner = vec![9u8; 10];
        let frags = fragments(&c, &inner, 1000);
        assert_eq!(frags.len(), 1);
        let (first, out) = reassemble(&frags, &c).unwrap();
        assert_eq!(first, PayloadType::IdInitiator);
        assert_eq!(out, inner);
        // An empty chain is one fragment.
        let frags = fragments(&c, &[], 1000);
        assert_eq!(frags.len(), 1);
        assert_eq!(
            reassemble(&frags, &c).unwrap(),
            (PayloadType::IdInitiator, Vec::new())
        );
    }

    #[test]
    fn every_iv_is_fresh() {
        let c = cipher(Algorithm::Aes256Gcm);
        let frags = fragments(&c, &[0u8; 200], 40);
        let ivs: Vec<&[u8]> = frags
            .iter()
            .map(|f| {
                &f[IkeHeader::LEN + 4 + SKF_EXTRA..IkeHeader::LEN + 4 + SKF_EXTRA + c.iv_len()]
            })
            .collect();
        for (i, a) in ivs.iter().enumerate() {
            assert!(
                ivs[i + 1..].iter().all(|b| a != b),
                "fragment {i} repeats an IV"
            );
        }
    }

    #[test]
    fn missing_or_duplicated_fragment_is_rejected() {
        let c = cipher(Algorithm::Aes256Gcm);
        let mut frags = fragments(&c, &[7u8; 100], 30);
        frags.pop(); // drop the last fragment
        assert!(reassemble(&frags, &c).is_err());
        let mut dup = fragments(&c, &[7u8; 100], 30);
        let last = dup.len() - 1;
        dup[last] = dup[0].clone();
        assert!(reassemble(&dup, &c).is_err());
        assert!(reassemble(&[], &c).is_err());
    }

    #[test]
    fn fragments_of_different_messages_are_not_mixed() {
        let c = cipher(Algorithm::Aes256Gcm);
        let mut frags = fragments(&c, &[7u8; 100], 30);
        let other = IkeHeader {
            message_id: 9,
            ..header()
        };
        let foreign = build_fragments(
            &other,
            PayloadType::IdInitiator,
            &[7u8; 100],
            &c,
            &mut SeedEntropy::new(1),
            30,
        )
        .unwrap();
        frags[1] = foreign[1].clone();
        assert_eq!(
            reassemble(&frags, &c).unwrap_err(),
            IkeError::Crypto("fragments belong to different messages")
        );
    }

    #[test]
    fn tampered_fragment_fails_authentication() {
        for algorithm in [Algorithm::Aes256Gcm, Algorithm::Aes256Cbc] {
            let c = cipher(algorithm);
            let mut frags = fragments(&c, &[3u8; 80], 30);
            let first = &mut frags[0];
            let last = first.len() - 1;
            first[last] ^= 1; // corrupt an ICV byte
            assert_eq!(
                reassemble(&frags, &c).unwrap_err(),
                IkeError::BadIntegrity,
                "{algorithm:?}"
            );
        }
    }

    #[test]
    fn a_fragment_number_out_of_range_is_rejected() {
        let c = cipher(Algorithm::Aes256Gcm);
        let mut frags = fragments(&c, &[7u8; 100], 30);
        // The fragment numbers are authenticated: changing one breaks the ICV.
        let at = IkeHeader::LEN + 4;
        frags[0][at] = 5;
        assert_eq!(reassemble(&frags, &c).unwrap_err(), IkeError::BadIntegrity);
    }

    #[test]
    fn a_zero_content_size_is_refused() {
        let c = cipher(Algorithm::Aes256Gcm);
        assert!(
            build_fragments(
                &header(),
                PayloadType::Nonce,
                &[1],
                &c,
                &mut SeedEntropy::new(1),
                0
            )
            .is_err()
        );
    }
}
