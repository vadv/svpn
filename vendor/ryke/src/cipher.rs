//! The keys of one direction of a negotiated suite: what protects an `SK`
//! payload, an `SKF` fragment or an ESP packet.
//!
//! Two families, as the VPN clients built into Apple and Android devices offer
//! them:
//!
//! - **AES-GCM with a 16-byte tag** (RFC 5282, RFC 4106): `SK_e`/`KEYMAT`
//!   carries the AES key followed by a 4-byte salt. The nonce is `salt ‖ IV`,
//!   and the ICV is the GCM tag. There is no separate integrity key.
//! - **AES-CBC with HMAC-SHA2-256-128** (RFC 7296 §3.14, RFC 4303 §3.2): a
//!   plain AES key and a 32-byte HMAC key. The ICV is the first 16 bytes of
//!   `HMAC-SHA-256(key, associated data ‖ IV ‖ ciphertext)`.

use aes::cipher::array::{Array, ArraySize};
use aes::cipher::block_padding::NoPadding;
use aes::cipher::consts::{U16, U32};
use aes::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use aes_gcm::aead::Payload;
use aes_gcm::aead::generic_array::GenericArray;
use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::error::IkeError;
use crate::ikev2::payload::{Proposal, Transform, transform_id, transform_type};

/// Size of the ICV both families produce.
pub const ICV_LEN: usize = 16;

/// AES block size: the unit CBC pads to and the size of a CBC IV.
pub const BLOCK: usize = 16;

/// An encryption transform together with the integrity it goes with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    Aes128Gcm,
    Aes256Gcm,
    Aes128Cbc,
    Aes256Cbc,
}

/// The order a proposal's transforms are preferred: AEAD first, then the
/// longer key.
const PREFERENCE: [Algorithm; 4] = [
    Algorithm::Aes256Gcm,
    Algorithm::Aes128Gcm,
    Algorithm::Aes256Cbc,
    Algorithm::Aes128Cbc,
];

impl Algorithm {
    fn parts(self) -> (u16, u16) {
        match self {
            Self::Aes128Gcm => (transform_id::AES_GCM_16, 128),
            Self::Aes256Gcm => (transform_id::AES_GCM_16, 256),
            Self::Aes128Cbc => (transform_id::AES_CBC, 128),
            Self::Aes256Cbc => (transform_id::AES_CBC, 256),
        }
    }

    /// The algorithm a proposal carries, if any: its ENCR transform (and, for
    /// CBC, its INTEG transform) must be one we implement.
    pub fn from_proposal(proposal: &Proposal) -> Option<Self> {
        PREFERENCE.into_iter().find(|a| a.in_proposal(proposal))
    }

    fn in_proposal(&self, proposal: &Proposal) -> bool {
        let (encr_id, bits) = self.parts();
        let carries = |kind: u8, id: u16, key_length: Option<u16>| {
            proposal.transforms.iter().any(|t| {
                t.transform_type == kind
                    && t.transform_id == id
                    && (key_length.is_none() || t.key_length == key_length)
            })
        };
        let encryption = carries(transform_type::ENCR, encr_id, Some(bits));
        let any_integrity = proposal
            .transforms
            .iter()
            .any(|t| t.transform_type == transform_type::INTEG);
        match self {
            // An AEAD proposal either leaves INTEG out or names NONE.
            Self::Aes128Gcm | Self::Aes256Gcm => {
                encryption
                    && (!any_integrity
                        || carries(transform_type::INTEG, transform_id::INTEGRITY_NONE, None))
            }
            Self::Aes128Cbc | Self::Aes256Cbc => {
                encryption
                    && carries(
                        transform_type::INTEG,
                        transform_id::AUTH_HMAC_SHA2_256_128,
                        None,
                    )
            }
        }
    }

    /// The transforms of a proposal that names this algorithm alone: ENCR,
    /// then INTEG unless the cipher authenticates by itself.
    pub fn transforms(&self) -> Vec<Transform> {
        let (encr_id, key_length) = self.parts();
        let mut transforms = vec![Transform {
            transform_type: transform_type::ENCR,
            transform_id: encr_id,
            key_length: Some(key_length),
        }];
        if matches!(self, Self::Aes128Cbc | Self::Aes256Cbc) {
            transforms.push(Transform {
                transform_type: transform_type::INTEG,
                transform_id: transform_id::AUTH_HMAC_SHA2_256_128,
                key_length: None,
            });
        }
        transforms
    }

    /// `(encryption key material, integrity key)` lengths that key derivation
    /// must produce for this algorithm.
    pub fn key_lengths(&self) -> (usize, usize) {
        match self {
            Self::Aes128Gcm => (16 + 4, 0),
            Self::Aes256Gcm => (32 + 4, 0),
            Self::Aes128Cbc => (16, 32),
            Self::Aes256Cbc => (32, 32),
        }
    }

    /// Size of the explicit IV each protected packet carries.
    pub fn iv_len(&self) -> usize {
        if matches!(self, Self::Aes128Gcm | Self::Aes256Gcm) {
            8
        } else {
            BLOCK
        }
    }
}

fn bad_key() -> IkeError {
    IkeError::Crypto("key length does not match the algorithm")
}

fn bad_iv() -> IkeError {
    IkeError::Crypto("IV length does not match the algorithm")
}

/// One direction's keys of a negotiated algorithm.
#[derive(Clone)]
pub struct Cipher {
    algorithm: Algorithm,
    /// The AES key; for GCM the 4-byte salt follows it.
    encr: Vec<u8>,
    /// The HMAC-SHA2-256 key; empty for GCM.
    integ: Vec<u8>,
}

impl Cipher {
    /// Build from key material as key derivation produces it (see
    /// [`Algorithm::key_lengths`]). Wrong lengths are a caller bug and are
    /// refused rather than panic.
    pub fn new(algorithm: Algorithm, encr: &[u8], integ: &[u8]) -> Result<Self, IkeError> {
        let (encr_len, integ_len) = algorithm.key_lengths();
        if encr.len() != encr_len || integ.len() != integ_len {
            return Err(bad_key());
        }
        Ok(Self {
            algorithm,
            encr: encr.to_vec(),
            integ: integ.to_vec(),
        })
    }

    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// Size of the explicit IV each protected packet carries.
    pub fn iv_len(&self) -> usize {
        self.algorithm.iv_len()
    }

    /// Protect `plaintext` under `iv`, binding `aad`: ciphertext ‖ ICV.
    /// A CBC `plaintext` must be a whole number of blocks.
    pub fn seal(&self, aad: &[u8], iv: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, IkeError> {
        self.check_iv(iv)?;
        match self.algorithm {
            Algorithm::Aes128Gcm => {
                let (key, salt) = self.encr.split_at(16);
                gcm_seal::<aes_gcm::Aes128Gcm>(key, salt, iv, aad, plaintext)
            }
            Algorithm::Aes256Gcm => {
                let (key, salt) = self.encr.split_at(32);
                gcm_seal::<aes_gcm::Aes256Gcm>(key, salt, iv, aad, plaintext)
            }
            Algorithm::Aes128Cbc | Algorithm::Aes256Cbc => {
                let ct = cbc_seal(&self.encr, iv, plaintext)?;
                self.with_icv(aad, iv, ct)
            }
        }
    }

    /// Open `sealed` (ciphertext ‖ ICV): verify first, then decrypt.
    pub fn open(&self, aad: &[u8], iv: &[u8], sealed: &[u8]) -> Result<Vec<u8>, IkeError> {
        self.check_iv(iv)?;
        match self.algorithm {
            Algorithm::Aes128Gcm => {
                let (key, salt) = self.encr.split_at(16);
                gcm_open::<aes_gcm::Aes128Gcm>(key, salt, iv, aad, sealed)
            }
            Algorithm::Aes256Gcm => {
                let (key, salt) = self.encr.split_at(32);
                gcm_open::<aes_gcm::Aes256Gcm>(key, salt, iv, aad, sealed)
            }
            Algorithm::Aes128Cbc | Algorithm::Aes256Cbc => {
                let ct = self.check_icv(aad, iv, sealed)?;
                cbc_open(&self.encr, iv, ct)
            }
        }
    }

    fn check_iv(&self, iv: &[u8]) -> Result<(), IkeError> {
        if iv.len() != self.iv_len() {
            return Err(bad_iv());
        }
        Ok(())
    }

    /// Append the truncated HMAC over `aad ‖ iv ‖ ciphertext`.
    fn with_icv(
        &self,
        aad: &[u8],
        iv: &[u8],
        mut ciphertext: Vec<u8>,
    ) -> Result<Vec<u8>, IkeError> {
        let mut mac = self.mac()?;
        mac.update(aad);
        mac.update(iv);
        mac.update(&ciphertext);
        let tag = mac.finalize().into_bytes();
        ciphertext.extend_from_slice(&tag[..ICV_LEN]);
        Ok(ciphertext)
    }

    /// Split off and check the ICV; what remains is the ciphertext.
    fn check_icv<'a>(&self, aad: &[u8], iv: &[u8], sealed: &'a [u8]) -> Result<&'a [u8], IkeError> {
        if sealed.len() < BLOCK + ICV_LEN || (sealed.len() - ICV_LEN) % BLOCK != 0 {
            return Err(IkeError::BadIntegrity);
        }
        let (ciphertext, icv) = sealed.split_at(sealed.len() - ICV_LEN);
        let mut mac = self.mac()?;
        mac.update(aad);
        mac.update(iv);
        mac.update(ciphertext);
        let expected = mac.finalize().into_bytes();
        if !constant_time_eq(&expected[..ICV_LEN], icv) {
            return Err(IkeError::BadIntegrity);
        }
        Ok(ciphertext)
    }

    fn mac(&self) -> Result<Hmac<Sha256>, IkeError> {
        Mac::new_from_slice(&self.integ).map_err(|_| bad_key())
    }
}

/// `salt ‖ iv` is the 12-byte GCM nonce.
fn gcm_nonce(salt: &[u8], iv: &[u8]) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..4].copy_from_slice(salt);
    nonce[4..].copy_from_slice(iv);
    nonce
}

fn gcm_seal<A: aes_gcm::aead::Aead + aes_gcm::aead::KeyInit>(
    key: &[u8],
    salt: &[u8],
    iv: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, IkeError> {
    let cipher = A::new_from_slice(key).map_err(|_| bad_key())?;
    let nonce = GenericArray::clone_from_slice(&gcm_nonce(salt, iv));
    cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| IkeError::Crypto("encryption failed"))
}

fn gcm_open<A: aes_gcm::aead::Aead + aes_gcm::aead::KeyInit>(
    key: &[u8],
    salt: &[u8],
    iv: &[u8],
    aad: &[u8],
    sealed: &[u8],
) -> Result<Vec<u8>, IkeError> {
    let cipher = A::new_from_slice(key).map_err(|_| bad_key())?;
    let nonce = GenericArray::clone_from_slice(&gcm_nonce(salt, iv));
    cipher
        .decrypt(&nonce, Payload { msg: sealed, aad })
        .map_err(|_| IkeError::BadIntegrity)
}

/// Equal length and bytes, without leaking where the first difference is.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |diff, (x, y)| diff | (x ^ y)) == 0
}

/// `&Array` from a slice of exactly the right length.
fn array<U: ArraySize>(bytes: &[u8]) -> Result<&Array<u8, U>, IkeError> {
    bytes.try_into().map_err(|_| bad_key())
}

fn cbc_seal(key: &[u8], iv: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, IkeError> {
    if plaintext.len() % BLOCK != 0 {
        return Err(IkeError::Crypto("CBC plaintext is not block aligned"));
    }
    let mut buffer = plaintext.to_vec();
    let len = buffer.len();
    let sealed = match key.len() {
        16 => cbc::Encryptor::<aes::Aes128>::new(array::<U16>(key)?, array::<U16>(iv)?)
            .encrypt_padded::<NoPadding>(&mut buffer, len),
        32 => cbc::Encryptor::<aes::Aes256>::new(array::<U32>(key)?, array::<U16>(iv)?)
            .encrypt_padded::<NoPadding>(&mut buffer, len),
        _ => return Err(bad_key()),
    }
    .map_err(|_| IkeError::Crypto("CBC encryption failed"))?;
    Ok(sealed.to_vec())
}

fn cbc_open(key: &[u8], iv: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, IkeError> {
    let mut buffer = ciphertext.to_vec();
    let plain = match key.len() {
        16 => cbc::Decryptor::<aes::Aes128>::new(array::<U16>(key)?, array::<U16>(iv)?)
            .decrypt_padded::<NoPadding>(&mut buffer),
        32 => cbc::Decryptor::<aes::Aes256>::new(array::<U32>(key)?, array::<U16>(iv)?)
            .decrypt_padded::<NoPadding>(&mut buffer),
        _ => return Err(bad_key()),
    }
    .map_err(|_| IkeError::BadIntegrity)?;
    Ok(plain.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cipher(algorithm: Algorithm) -> Cipher {
        let (encr, integ) = algorithm.key_lengths();
        Cipher::new(algorithm, &vec![0x42; encr], &vec![7; integ]).unwrap()
    }

    /// Pad to the block size the way SK and ESP do: padding, then its length.
    fn pad(inner: &[u8]) -> Vec<u8> {
        let pad = (BLOCK - (inner.len() + 1) % BLOCK) % BLOCK;
        let mut out = inner.to_vec();
        out.extend(std::iter::repeat_n(0, pad));
        out.push(pad as u8);
        out
    }

    #[test]
    fn every_algorithm_roundtrips_with_its_own_iv() {
        let iv16 = [3u8; 16];
        let padded = pad(b"inner payloads");
        for algorithm in PREFERENCE {
            let c = cipher(algorithm);
            let iv = &iv16[..c.iv_len()];
            let sealed = c.seal(b"aad", iv, &padded).unwrap();
            assert_eq!(
                c.open(b"aad", iv, &sealed).unwrap(),
                padded,
                "{algorithm:?}"
            );
        }
    }

    #[test]
    fn key_and_iv_sizes_follow_the_algorithm() {
        assert_eq!(Algorithm::Aes256Gcm.key_lengths(), (36, 0));
        assert_eq!(Algorithm::Aes128Gcm.key_lengths(), (20, 0));
        assert_eq!(Algorithm::Aes256Cbc.key_lengths(), (32, 32));
        assert_eq!(Algorithm::Aes128Cbc.key_lengths(), (16, 32));
        assert_eq!(Algorithm::Aes256Gcm.iv_len(), 8);
        assert_eq!(Algorithm::Aes256Cbc.iv_len(), 16);
        assert!(Cipher::new(Algorithm::Aes256Cbc, &[0; 36], &[0; 0]).is_err());
        assert!(Cipher::new(Algorithm::Aes256Gcm, &[0; 32], &[0; 0]).is_err());
    }

    #[test]
    fn cbc_rejects_any_change_to_data_iv_or_icv() {
        let c = cipher(Algorithm::Aes256Cbc);
        let padded = pad(b"traffic");
        let sealed = c.seal(b"header", &[5; 16], &padded).unwrap();

        let mut data = sealed.clone();
        data[0] ^= 1;
        assert_eq!(
            c.open(b"header", &[5; 16], &data).unwrap_err(),
            IkeError::BadIntegrity
        );

        let mut icv = sealed.clone();
        let last = icv.len() - 1;
        icv[last] ^= 0x80;
        assert_eq!(
            c.open(b"header", &[5; 16], &icv).unwrap_err(),
            IkeError::BadIntegrity
        );

        assert_eq!(
            c.open(b"HEAD", &[5; 16], &sealed).unwrap_err(),
            IkeError::BadIntegrity
        );

        let mut iv = [5u8; 16];
        iv[0] ^= 1;
        assert_eq!(
            c.open(b"header", &iv, &sealed).unwrap_err(),
            IkeError::BadIntegrity
        );

        assert_eq!(
            c.open(b"header", &[5; 16], &sealed[..BLOCK]).unwrap_err(),
            IkeError::BadIntegrity
        );
    }

    #[test]
    fn wrong_key_or_iv_length_is_refused() {
        let c = cipher(Algorithm::Aes128Cbc);
        assert!(matches!(
            c.seal(b"", &[0; 8], &[0; 16]),
            Err(IkeError::Crypto(_))
        ));
        assert!(matches!(
            c.seal(b"", &[0; 16], b"short"),
            Err(IkeError::Crypto(_))
        ));
        assert!(matches!(
            c.open(b"", &[0; 16], &[0; BLOCK + ICV_LEN - 1]),
            Err(IkeError::BadIntegrity)
        ));
    }

    #[test]
    fn a_proposal_names_one_algorithm_or_none() {
        let t = |kind: u8, id: u16, key_length: Option<u16>| Transform {
            transform_type: kind,
            transform_id: id,
            key_length,
        };
        let gcm = Proposal {
            num: 1,
            protocol_id: 3,
            spi: vec![0; 4],
            transforms: vec![t(1, 20, Some(256)), t(5, 0, None)],
        };
        assert_eq!(Algorithm::from_proposal(&gcm), Some(Algorithm::Aes256Gcm));

        // The default of the Apple and Android clients.
        let cbc = Proposal {
            transforms: vec![t(1, 12, Some(256)), t(3, 12, None)],
            ..gcm.clone()
        };
        assert_eq!(Algorithm::from_proposal(&cbc), Some(Algorithm::Aes256Cbc));

        // CBC without the integrity it needs, and an unknown cipher.
        let no_integrity = Proposal {
            transforms: vec![t(1, 12, Some(256))],
            ..gcm.clone()
        };
        assert_eq!(Algorithm::from_proposal(&no_integrity), None);
        let chacha = Proposal {
            transforms: vec![t(1, 28, None)],
            ..gcm.clone()
        };
        assert_eq!(Algorithm::from_proposal(&chacha), None);

        // A GCM proposal that also names an integrity transform is not AEAD.
        let mixed = Proposal {
            transforms: vec![t(1, 20, Some(256)), t(3, 12, None)],
            ..gcm.clone()
        };
        assert_eq!(Algorithm::from_proposal(&mixed), None);

        // The longer key wins; AES-128 alone still matches.
        let both = Proposal {
            transforms: vec![t(1, 20, Some(128)), t(1, 20, Some(256))],
            ..gcm.clone()
        };
        assert_eq!(Algorithm::from_proposal(&both), Some(Algorithm::Aes256Gcm));
        let short = Proposal {
            transforms: vec![t(1, 20, Some(128))],
            ..gcm.clone()
        };
        assert_eq!(Algorithm::from_proposal(&short), Some(Algorithm::Aes128Gcm));
    }

    #[test]
    fn transforms_roundtrip_through_a_proposal() {
        for algorithm in PREFERENCE {
            let proposal = Proposal {
                num: 1,
                protocol_id: 3,
                spi: vec![0; 4],
                transforms: algorithm.transforms(),
            };
            assert_eq!(
                Algorithm::from_proposal(&proposal),
                Some(algorithm),
                "{algorithm:?}"
            );
        }
    }
}
