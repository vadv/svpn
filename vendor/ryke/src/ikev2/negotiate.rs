//! Suite negotiation: from the peer's proposals pick the first one we support,
//! for the IKE SA and for an ESP CHILD SA.
//!
//! What we support is one PRF (HMAC-SHA2-256), the ciphers of [`Algorithm`],
//! and the Diffie-Hellman groups of [`DhGroup`]. An IKE proposal carries ENCR,
//! PRF, (INTEG for a non-AEAD cipher) and D-H; an ESP proposal carries ENCR,
//! (INTEG) and ESN (RFC 7296 §3.3).

use crate::cipher::Algorithm;
use crate::crypto::{DhGroup, KeyLengths};
use crate::ikev2::payload::{
    Proposal, SecurityAssociation, Transform, protocol_id, transform_id, transform_type,
};

/// The IKE SA suite chosen from the peer's proposals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChosenSuite {
    pub proposal_num: u8,
    pub algorithm: Algorithm,
    pub prf_id: u16,
    pub dh_id: u16,
}

impl ChosenSuite {
    /// Key lengths this suite implies, for [`crate::derive_session_keys`].
    pub fn key_lengths(&self) -> KeyLengths {
        let (encr, integ) = self.algorithm.key_lengths();
        KeyLengths {
            prf: 32, // HMAC-SHA256 output
            integ,
            encr,
        }
    }

    /// As a single-transform-per-type proposal to echo in the `IKE_SA_INIT`
    /// response.
    pub fn to_proposal(&self) -> Proposal {
        let mut transforms = self.algorithm.transforms();
        transforms.push(Transform {
            transform_type: transform_type::PRF,
            transform_id: self.prf_id,
            key_length: None,
        });
        transforms.push(Transform {
            transform_type: transform_type::DH,
            transform_id: self.dh_id,
            key_length: None,
        });
        Proposal {
            num: self.proposal_num,
            protocol_id: protocol_id::IKE,
            spi: Vec::new(),
            transforms,
        }
    }
}

fn carries(proposal: &Proposal, kind: u8, id: u16) -> bool {
    proposal
        .transforms
        .iter()
        .any(|t| t.transform_type == kind && t.transform_id == id)
}

/// Pick the first IKE proposal we fully support, or `None`.
///
/// `ke_group` is the Diffie-Hellman group the peer already used for its Key
/// Exchange payload. When the chosen proposal offers it too, we take it: the
/// peer's guess was right, and no `INVALID_KE_PAYLOAD` round trip is needed.
pub fn select(sa: &SecurityAssociation, ke_group: Option<u16>) -> Option<ChosenSuite> {
    sa.proposals
        .iter()
        .find_map(|p| select_from_proposal(p, ke_group))
}

fn select_from_proposal(proposal: &Proposal, ke_group: Option<u16>) -> Option<ChosenSuite> {
    if proposal.protocol_id != protocol_id::IKE {
        return None;
    }
    if !carries(
        proposal,
        transform_type::PRF,
        transform_id::PRF_HMAC_SHA2_256,
    ) {
        return None;
    }
    let algorithm = Algorithm::from_proposal(proposal)?;
    let offered = |group: DhGroup| carries(proposal, transform_type::DH, group.transform_id());
    let dh_id = ke_group
        .and_then(DhGroup::from_transform_id)
        .filter(|&group| offered(group))
        .or_else(|| {
            DhGroup::PREFERENCE
                .into_iter()
                .find(|&group| offered(group))
        })?
        .transform_id();
    Some(ChosenSuite {
        proposal_num: proposal.num,
        algorithm,
        prf_id: transform_id::PRF_HMAC_SHA2_256,
        dh_id,
    })
}

/// The ESP CHILD SA suite chosen from the peer's proposals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChildSuite {
    pub proposal_num: u8,
    pub algorithm: Algorithm,
    /// Whether the peer's proposal listed extended sequence numbers as a
    /// transform: the answer then lists them too, turned off.
    pub lists_esn: bool,
}

impl ChildSuite {
    /// As a proposal to echo in the answer, with our SPI.
    pub fn to_proposal(&self, spi: u32) -> Proposal {
        let mut transforms = self.algorithm.transforms();
        if self.lists_esn {
            transforms.push(Transform {
                transform_type: transform_type::ESN,
                transform_id: transform_id::ESN_NONE,
                key_length: None,
            });
        }
        Proposal {
            num: self.proposal_num,
            protocol_id: protocol_id::ESP,
            spi: spi.to_be_bytes().to_vec(),
            transforms,
        }
    }
}

/// Pick the first ESP proposal we fully support, or `None`. Extended sequence
/// numbers are not supported: a proposal that insists on them is skipped.
pub fn select_child(sa: &SecurityAssociation) -> Option<ChildSuite> {
    sa.proposals.iter().find_map(|p| {
        if p.protocol_id != protocol_id::ESP {
            return None;
        }
        let esn: Vec<&Transform> = p
            .transforms
            .iter()
            .filter(|t| t.transform_type == transform_type::ESN)
            .collect();
        if esn.iter().any(|t| t.transform_id != transform_id::ESN_NONE) {
            return None;
        }
        Some(ChildSuite {
            proposal_num: p.num,
            algorithm: Algorithm::from_proposal(p)?,
            lists_esn: !esn.is_empty(),
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tf(ttype: u8, id: u16, key_length: Option<u16>) -> Transform {
        Transform {
            transform_type: ttype,
            transform_id: id,
            key_length,
        }
    }

    fn proposal(num: u8, protocol: u8, transforms: Vec<Transform>) -> Proposal {
        Proposal {
            num,
            protocol_id: protocol,
            spi: Vec::new(),
            transforms,
        }
    }

    fn with(proposals: Vec<Proposal>) -> SecurityAssociation {
        SecurityAssociation { proposals }
    }

    fn ike(num: u8, transforms: Vec<Transform>) -> Proposal {
        proposal(num, protocol_id::IKE, transforms)
    }

    const PRF: Transform = Transform {
        transform_type: transform_type::PRF,
        transform_id: transform_id::PRF_HMAC_SHA2_256,
        key_length: None,
    };

    #[test]
    fn selects_aead_suite() {
        let sa = with(vec![ike(
            1,
            vec![
                tf(transform_type::ENCR, transform_id::AES_GCM_16, Some(256)),
                PRF,
                tf(transform_type::DH, transform_id::X25519, None),
            ],
        )]);
        let chosen = select(&sa, None).unwrap();
        assert_eq!(chosen.algorithm, Algorithm::Aes256Gcm);
        assert_eq!(chosen.key_lengths().encr, 36); // AES-256 key (32) + GCM salt (4)
        assert_eq!(chosen.key_lengths().integ, 0);
        // Echoed IKE proposal has neither INTEG (AEAD) nor ESN.
        let echo = chosen.to_proposal();
        assert!(
            !echo
                .transforms
                .iter()
                .any(|t| t.transform_type == transform_type::INTEG)
        );
        assert!(
            !echo
                .transforms
                .iter()
                .any(|t| t.transform_type == transform_type::ESN)
        );
    }

    #[test]
    fn selects_the_default_suite_of_apple_and_android() {
        let sa = with(vec![ike(
            1,
            vec![
                tf(transform_type::ENCR, transform_id::AES_CBC, Some(256)),
                tf(
                    transform_type::INTEG,
                    transform_id::AUTH_HMAC_SHA2_256_128,
                    None,
                ),
                PRF,
                tf(transform_type::DH, transform_id::MODP_2048, None),
            ],
        )]);
        let chosen = select(&sa, None).unwrap();
        assert_eq!(chosen.algorithm, Algorithm::Aes256Cbc);
        assert_eq!(chosen.key_lengths().integ, 32);
        assert_eq!(chosen.key_lengths().encr, 32);
    }

    /// A proposal may offer AES-GCM and name integrity NONE; it is still AEAD.
    #[test]
    fn aead_with_integrity_none_is_selected() {
        let sa = with(vec![ike(
            1,
            vec![
                tf(transform_type::ENCR, transform_id::AES_GCM_16, Some(256)),
                tf(transform_type::INTEG, transform_id::INTEGRITY_NONE, None),
                PRF,
                tf(transform_type::DH, transform_id::MODP_2048, None),
            ],
        )]);
        assert_eq!(select(&sa, None).unwrap().algorithm, Algorithm::Aes256Gcm);
    }

    #[test]
    fn the_group_the_peer_used_wins_when_the_proposal_offers_it() {
        // Both 19 and 14 are offered, in that order; our own preference is 19.
        let both = with(vec![ike(
            1,
            vec![
                tf(transform_type::ENCR, transform_id::AES_GCM_16, Some(256)),
                PRF,
                tf(transform_type::DH, transform_id::ECP_256, None),
                tf(transform_type::DH, transform_id::MODP_2048, None),
            ],
        )]);
        assert_eq!(select(&both, None).unwrap().dh_id, 19);
        // The peer guessed 14 first: answer 14, and it need not send again.
        assert_eq!(select(&both, Some(14)).unwrap().dh_id, 14);
        // A guess we cannot honour falls back to our preference.
        assert_eq!(select(&both, Some(20)).unwrap().dh_id, 19);
        // A group we do not have is not picked even when the peer used it.
        let only_modp = with(vec![ike(
            1,
            vec![
                tf(transform_type::ENCR, transform_id::AES_GCM_16, Some(256)),
                PRF,
                tf(transform_type::DH, transform_id::MODP_2048, None),
            ],
        )]);
        assert_eq!(select(&only_modp, Some(19)).unwrap().dh_id, 14);
    }

    #[test]
    fn rejects_unsupported_dh() {
        let sa = with(vec![ike(
            1,
            vec![
                tf(transform_type::ENCR, transform_id::AES_GCM_16, Some(256)),
                PRF,
                tf(transform_type::DH, 5, None), // MODP-1536 (group 5) — not implemented
            ],
        )]);
        assert!(select(&sa, None).is_none());
    }

    #[test]
    fn rejects_unsupported_prf_and_cipher() {
        let sha1 = tf(transform_type::PRF, 2, None);
        let sa = with(vec![ike(
            1,
            vec![
                tf(transform_type::ENCR, transform_id::AES_GCM_16, Some(256)),
                sha1,
                tf(transform_type::DH, transform_id::MODP_2048, None),
            ],
        )]);
        assert!(select(&sa, None).is_none());
        // AES-CBC needs its integrity transform.
        let no_integrity = with(vec![ike(
            1,
            vec![
                tf(transform_type::ENCR, transform_id::AES_CBC, Some(256)),
                PRF,
                tf(transform_type::DH, transform_id::MODP_2048, None),
            ],
        )]);
        assert!(select(&no_integrity, None).is_none());
        // A cipher we do not have, and an ESP proposal in the wrong place.
        let chacha = with(vec![ike(
            1,
            vec![
                tf(transform_type::ENCR, 28, None),
                PRF,
                tf(transform_type::DH, transform_id::MODP_2048, None),
            ],
        )]);
        assert!(select(&chacha, None).is_none());
        let esp = with(vec![proposal(
            1,
            protocol_id::ESP,
            vec![
                tf(transform_type::ENCR, transform_id::AES_GCM_16, Some(256)),
                PRF,
                tf(transform_type::DH, transform_id::MODP_2048, None),
            ],
        )]);
        assert!(select(&esp, None).is_none());
    }

    /// The first proposal we support wins, even if a later one would be better.
    #[test]
    fn the_first_supported_proposal_wins() {
        let sa = with(vec![
            ike(
                1,
                vec![
                    tf(transform_type::ENCR, transform_id::AES_CBC, Some(128)),
                    tf(
                        transform_type::INTEG,
                        transform_id::AUTH_HMAC_SHA2_256_128,
                        None,
                    ),
                    PRF,
                    tf(transform_type::DH, transform_id::MODP_2048, None),
                ],
            ),
            ike(
                2,
                vec![
                    tf(transform_type::ENCR, transform_id::AES_GCM_16, Some(256)),
                    PRF,
                    tf(transform_type::DH, transform_id::MODP_2048, None),
                ],
            ),
        ]);
        let chosen = select(&sa, None).unwrap();
        assert_eq!(chosen.proposal_num, 1);
        assert_eq!(chosen.algorithm, Algorithm::Aes128Cbc);
    }

    #[test]
    fn ignores_esn_if_present() {
        // Some initiators erroneously add ESN to the IKE proposal; we ignore it.
        let sa = with(vec![ike(
            1,
            vec![
                tf(transform_type::ENCR, transform_id::AES_GCM_16, Some(256)),
                PRF,
                tf(transform_type::DH, transform_id::X25519, None),
                tf(transform_type::ESN, transform_id::ESN_NONE, None),
            ],
        )]);
        assert!(select(&sa, None).is_some());
    }

    #[test]
    fn echoed_proposal_reparses() {
        let sa = with(vec![ike(
            2,
            vec![
                tf(transform_type::ENCR, transform_id::AES_GCM_16, Some(256)),
                PRF,
                tf(transform_type::DH, transform_id::X25519, None),
            ],
        )]);
        let chosen = select(&sa, None).unwrap();
        let echo = with(vec![chosen.to_proposal()]);
        assert_eq!(SecurityAssociation::parse(&echo.to_bytes()).unwrap(), echo);
        assert_eq!(echo.proposals[0].num, 2);
    }

    // ── ESP ──

    fn esp(num: u8, spi: u32, transforms: Vec<Transform>) -> Proposal {
        Proposal {
            spi: spi.to_be_bytes().to_vec(),
            ..proposal(num, protocol_id::ESP, transforms)
        }
    }

    const ESN_OFF: Transform = Transform {
        transform_type: transform_type::ESN,
        transform_id: transform_id::ESN_NONE,
        key_length: None,
    };

    #[test]
    fn child_suite_follows_the_peers_proposal() {
        let offered = with(vec![esp(
            1,
            0xAAAA_AAAA,
            vec![
                tf(transform_type::ENCR, transform_id::AES_CBC, Some(256)),
                tf(
                    transform_type::INTEG,
                    transform_id::AUTH_HMAC_SHA2_256_128,
                    None,
                ),
                ESN_OFF,
            ],
        )]);
        let chosen = select_child(&offered).unwrap();
        assert_eq!(chosen.algorithm, Algorithm::Aes256Cbc);
        assert!(chosen.lists_esn);
        let echo = chosen.to_proposal(0x1234);
        assert_eq!(echo.spi, 0x1234u32.to_be_bytes());
        assert!(echo.transforms.contains(&ESN_OFF));
        let wire = with(vec![echo.clone()]);
        assert_eq!(
            SecurityAssociation::parse(&wire.to_bytes())
                .unwrap()
                .proposals,
            vec![echo]
        );

        // Without an ESN transform the answer leaves it out too.
        let plain = with(vec![esp(
            3,
            1,
            vec![tf(
                transform_type::ENCR,
                transform_id::AES_GCM_16,
                Some(128),
            )],
        )]);
        let chosen = select_child(&plain).unwrap();
        assert_eq!(
            (chosen.proposal_num, chosen.algorithm, chosen.lists_esn),
            (3, Algorithm::Aes128Gcm, false)
        );
        assert!(!chosen.to_proposal(1).transforms.contains(&ESN_OFF));
    }

    #[test]
    fn child_suite_skips_what_we_cannot_do() {
        // Extended sequence numbers asked for and not offered anywhere else.
        let esn_on = with(vec![esp(
            1,
            1,
            vec![
                tf(transform_type::ENCR, transform_id::AES_GCM_16, Some(256)),
                tf(transform_type::ESN, transform_id::ESN_ENABLED, None),
            ],
        )]);
        assert!(select_child(&esn_on).is_none());
        // Extended on in one proposal, off in the next: the next one is taken.
        let mixed = with(vec![
            esp(
                1,
                1,
                vec![
                    tf(transform_type::ENCR, transform_id::AES_GCM_16, Some(256)),
                    tf(transform_type::ESN, transform_id::ESN_ENABLED, None),
                ],
            ),
            esp(
                2,
                1,
                vec![
                    tf(transform_type::ENCR, transform_id::AES_GCM_16, Some(256)),
                    tf(transform_type::ESN, transform_id::ESN_NONE, None),
                ],
            ),
        ]);
        assert_eq!(select_child(&mixed).unwrap().proposal_num, 2);
        // CBC without integrity, and a proposal for the wrong protocol.
        let no_integrity = with(vec![esp(
            1,
            1,
            vec![tf(transform_type::ENCR, transform_id::AES_CBC, Some(256))],
        )]);
        assert!(select_child(&no_integrity).is_none());
        let ah = with(vec![proposal(
            1,
            protocol_id::AH,
            vec![tf(
                transform_type::INTEG,
                transform_id::AUTH_HMAC_SHA2_256_128,
                None,
            )],
        )]);
        assert!(select_child(&ah).is_none());
    }
}
