//! Loading the server's private key from the PEM forms certificate tools
//! produce, with the same key coming out of each.

use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use ryke::ikev2::sign::SigningKey;

const OCTETS: &[u8] = b"the octets an AUTH payload signs";

/// PEM with 64-column base64, the way `openssl` writes it.
fn pem(label: &str, der: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = format!("-----BEGIN {label}-----\n");
    let mut columns = 0;
    for chunk in der.chunks(3) {
        let [a, b, c] = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let triple = (u32::from(a) << 16) | (u32::from(b) << 8) | u32::from(c);
        let piece: String = (0..4)
            .map(|shift| {
                ALPHABET[usize::try_from(triple >> (18 - 6 * shift) & 63).unwrap()] as char
            })
            .collect();
        let padded = match chunk.len() {
            1 => format!("{}==", &piece[..2]),
            2 => format!("{}=", &piece[..3]),
            _ => piece,
        };
        if columns == 64 {
            out.push('\n');
            columns = 0;
        }
        out.push_str(&padded);
        columns += 4;
    }
    out.push_str("\n-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

fn same_key(pem: &str, expected: &SigningKey) {
    let loaded = SigningKey::from_pem(pem).unwrap();
    assert_eq!(
        loaded.sign_auth_data(OCTETS).unwrap(),
        expected.sign_auth_data(OCTETS).unwrap(),
        "{pem}"
    );
}

#[test]
fn every_pem_form_of_a_key_loads_the_same_key() {
    let ec_pkcs8 = include_bytes!("keys/ec-pkcs8.der");
    let ec = SigningKey::ecdsa_p256_from_pkcs8_der(ec_pkcs8).unwrap();
    same_key(
        &pem("EC PRIVATE KEY", include_bytes!("keys/ec-sec1.der")),
        &ec,
    );
    same_key(&pem("PRIVATE KEY", ec_pkcs8), &ec);

    let rsa_pkcs8 = include_bytes!("keys/rsa-pkcs8.der");
    let rsa = SigningKey::RsaSha256(Box::new(
        rsa::RsaPrivateKey::from_pkcs8_der(rsa_pkcs8).unwrap(),
    ));
    same_key(
        &pem("RSA PRIVATE KEY", include_bytes!("keys/rsa-pkcs1.der")),
        &rsa,
    );
    same_key(&pem("PRIVATE KEY", rsa_pkcs8), &rsa);
    // The PKCS#1 form reads the same as the PKCS#8 one.
    let pkcs1 = rsa::RsaPrivateKey::from_pkcs1_der(include_bytes!("keys/rsa-pkcs1.der")).unwrap();
    assert_eq!(pkcs1.to_pkcs8_der().unwrap().as_bytes(), rsa_pkcs8);
}

#[test]
fn what_is_not_a_private_key_is_refused() {
    assert!(SigningKey::from_pem("").is_err());
    assert!(
        SigningKey::from_pem("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
            .is_err()
    );
    assert!(
        SigningKey::from_pem(
            "-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n"
        )
        .is_err()
    );
    assert!(
        SigningKey::from_pem("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")
            .is_err()
    );
    assert_eq!(
        ryke::ikev2::sign::pem_label("noise\n-----BEGIN RSA PRIVATE KEY-----"),
        Some("RSA PRIVATE KEY")
    );
    assert_eq!(
        ryke::ikev2::sign::pem_label("-----BEGIN CERTIFICATE -----"),
        Some("CERTIFICATE ")
    );
    assert_eq!(ryke::ikev2::sign::pem_label("no block"), None);
}
