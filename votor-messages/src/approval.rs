//! Proof of concept: approval messages, after the Alpenglow white
//! paper v1.2, section 5.4, definitions 59 to 63.
//!
//! Without aggregate signatures a certificate cannot be handed from node to
//! node. Instead, a node that has recorded a *weak cert* (it saw enough votes
//! itself, or approvals from 20% of stake) broadcasts a single-signer
//! approval. Approvals from 60% of stake make a *strong cert*, which every
//! correct node eventually records.

use {
    crate::{certificate::CertificateType, consensus_message::Block},
    solana_clock::Slot,
    std::num::NonZero,
    wincode::{SchemaRead, SchemaWrite},
};

/// Which certificate a node vouches for. Finalization certificates have no
/// approval (table 18 of the paper).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, SchemaRead, SchemaWrite)]
pub enum Approval {
    /// The node recorded a notarization cert for the block. Also counts as a
    /// notarization-fallback approval.
    Notarize(Block),
    /// The node recorded a notarization-fallback cert for the block.
    NotarizeFallback(Block),
    /// The node recorded a skip cert for the slot.
    Skip(Slot),
}

impl Approval {
    /// The slot the approval is about.
    pub fn slot(&self) -> Slot {
        match self {
            Self::Notarize(block) | Self::NotarizeFallback(block) => block.slot,
            Self::Skip(slot) => *slot,
        }
    }

    /// The approval a node broadcasts when it records a weak cert of
    /// `cert_type`, if that kind of certificate has one.
    pub fn for_certificate(cert_type: &CertificateType) -> Option<Self> {
        match cert_type {
            CertificateType::Notarize(block) => Some(Self::Notarize(*block)),
            CertificateType::NotarizeFallback(block) => Some(Self::NotarizeFallback(*block)),
            CertificateType::Skip(slot) => Some(Self::Skip(*slot)),
            CertificateType::Finalize(_)
            | CertificateType::FinalizeFast(_)
            | CertificateType::Genesis(_) => None,
        }
    }

    /// The certificates this approval counts towards.
    pub fn certificates(&self) -> Vec<CertificateType> {
        match self {
            Self::Notarize(block) => vec![
                CertificateType::Notarize(*block),
                CertificateType::NotarizeFallback(*block),
            ],
            Self::NotarizeFallback(block) => vec![CertificateType::NotarizeFallback(*block)],
            Self::Skip(slot) => vec![CertificateType::Skip(*slot)],
        }
    }

    /// The bytes an approval's Ax signature covers.
    pub fn payload_to_sign(&self, shred_version: u16) -> Vec<u8> {
        let mut payload = b"alpenglow-approval-v1".to_vec();
        payload.extend_from_slice(&wincode::serialize(&(*self, shred_version)).unwrap());
        payload
    }
}

/// An approval as received, before its signature is checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnverifiedApproval {
    /// What is approved.
    pub approval: Approval,
    /// The sender's Ax proof.
    pub ax: Vec<u8>,
    /// The shred version it was sent under.
    pub shred_version: u16,
}

/// An approval whose Ax signature was verified.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedApproval {
    /// What is approved.
    pub approval: Approval,
    /// Rank of the approving validator.
    pub rank: u16,
    /// Its stake.
    pub stake: NonZero<u64>,
}
