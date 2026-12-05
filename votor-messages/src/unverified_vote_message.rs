//! Defines unverified vote message and related types

use {
    crate::{
        certificate::CertificateType,
        vote::Vote,
        wire::{VersionedWireConsensusMessage, WireConsensusMessageKind, get_vote_payload_to_sign},
    },
    solana_bls_signatures::Signature as BLSSignature,
};

/// Placeholder for the BLS signature votes no longer carry.
const NO_BLS_SIGNATURE: BLSSignature =
    BLSSignature([0u8; solana_bls_signatures::BLS_SIGNATURE_AFFINE_SIZE]);

/// An unverified vote message.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct UnverifiedVoteMessage {
    /// The vote payload that is signed.
    pub vote: Vote,
    /// The signature
    pub signature: BLSSignature,
    /// PoC: the Ax proof that came with the vote; see [`crate::ax`].
    pub ax: Vec<u8>,
    /// the shred version
    pub shred_version: u16,
}

/// an unverified certificate
#[derive(Clone, Debug)]
pub struct UnverifiedCertificate {
    /// The certificate type.
    pub cert_type: CertificateType,
    /// The aggregate signature.
    pub signature: BLSSignature,
    /// A rank bitmap for validators' signatures included in the aggregate.
    /// See solana-signer-store for encoding format.
    pub bitmap: Vec<u8>,
    /// the shred version
    pub shred_version: u16,
}

impl UnverifiedCertificate {
    /// Returns the serialized vote payloads needed to verify signature on the cert
    pub fn get_vote_payload(&self) -> (Vec<u8>, Option<Vec<u8>>) {
        match &self.cert_type {
            CertificateType::Notarize(block) | CertificateType::FinalizeFast(block) => {
                let vote = Vote::new_notarization_vote(*block);
                (get_vote_payload_to_sign(vote, self.shred_version), None)
            }
            CertificateType::Genesis(block) => {
                let vote = Vote::new_genesis_vote(*block);
                (get_vote_payload_to_sign(vote, self.shred_version), None)
            }
            CertificateType::Finalize(slot) => {
                let vote = Vote::new_finalization_vote(*slot);
                (get_vote_payload_to_sign(vote, self.shred_version), None)
            }
            CertificateType::Skip(slot) => {
                let skip_vote = Vote::new_skip_vote(*slot);
                let skip_fallback_vote = Vote::new_skip_fallback_vote(*slot);
                (
                    get_vote_payload_to_sign(skip_vote, self.shred_version),
                    Some(get_vote_payload_to_sign(
                        skip_fallback_vote,
                        self.shred_version,
                    )),
                )
            }
            CertificateType::NotarizeFallback(block) => {
                let notar_vote = Vote::new_notarization_vote(*block);
                let notar_fallback_vote = Vote::new_notarization_fallback_vote(*block);
                (
                    get_vote_payload_to_sign(notar_vote, self.shred_version),
                    Some(get_vote_payload_to_sign(
                        notar_fallback_vote,
                        self.shred_version,
                    )),
                )
            }
        }
    }
}

/// Output of decoding a wire consensus message into unverified vote or certificate.
pub enum DecodedWireConsensusMessage {
    /// Decoded to a vote
    Vote(UnverifiedVoteMessage),
    /// Decoded to a certificate
    Certificate(UnverifiedCertificate),
    /// PoC: one chunk of the sender's next Ax key table
    AxKeyChunk(crate::ax::Chunk),
    /// PoC: an approval from the sender
    Approval(crate::approval::UnverifiedApproval),
    /// PoC: the slot leader's block commitment (its notarization vote),
    /// forwarded by the sender acting as a relay
    BlockCommitment(UnverifiedVoteMessage),
}

impl DecodedWireConsensusMessage {
    /// Decodes a wire consensus message.
    pub fn new(msg: VersionedWireConsensusMessage) -> Self {
        let VersionedWireConsensusMessage::V1(msg) = msg;
        match msg.kind {
            WireConsensusMessageKind::Approval(a) => Self::Approval(crate::approval::UnverifiedApproval {
                approval: a.approval,
                ax: a.ax,
                shred_version: msg.shred_version,
            }),
            WireConsensusMessageKind::BlockCommitment(c) => {
                Self::BlockCommitment(UnverifiedVoteMessage {
                    ax: c.ax,
                    vote: Vote::new_notarization_vote(c.block),
                    signature: NO_BLS_SIGNATURE,
                    shred_version: msg.shred_version,
                })
            }
            WireConsensusMessageKind::AxKeyChunk(c) => Self::AxKeyChunk(crate::ax::Chunk {
                period: c.period,
                index: c.index,
                data: c.data,
                // A path that is not a whole number of nodes fails verification later.
                path: c
                    .path
                    .chunks_exact(24)
                    .map(|node| node.try_into().unwrap())
                    .collect(),
            }),
            WireConsensusMessageKind::NotarVote(v) => Self::Vote(UnverifiedVoteMessage {
                ax: v.signature.ax,
                vote: Vote::new_notarization_vote(v.block),
                signature: NO_BLS_SIGNATURE,
                shred_version: msg.shred_version,
            }),
            WireConsensusMessageKind::NotarFallbackVote(v) => Self::Vote(UnverifiedVoteMessage {
                ax: v.signature.ax,
                vote: Vote::new_notarization_fallback_vote(v.block),
                signature: NO_BLS_SIGNATURE,
                shred_version: msg.shred_version,
            }),
            WireConsensusMessageKind::FinalizeVote(v) => Self::Vote(UnverifiedVoteMessage {
                ax: v.signature.ax,
                vote: Vote::new_finalization_vote(v.slot),
                signature: NO_BLS_SIGNATURE,
                shred_version: msg.shred_version,
            }),
            WireConsensusMessageKind::SkipVote(v) => Self::Vote(UnverifiedVoteMessage {
                ax: v.signature.ax,
                vote: Vote::new_skip_vote(v.slot),
                signature: NO_BLS_SIGNATURE,
                shred_version: msg.shred_version,
            }),
            WireConsensusMessageKind::SkipFallbackVote(v) => Self::Vote(UnverifiedVoteMessage {
                ax: v.signature.ax,
                vote: Vote::new_skip_fallback_vote(v.slot),
                signature: NO_BLS_SIGNATURE,
                shred_version: msg.shred_version,
            }),
            WireConsensusMessageKind::GenesisVote(v) => Self::Vote(UnverifiedVoteMessage {
                ax: v.signature.ax,
                vote: Vote::new_genesis_vote(v.block),
                signature: NO_BLS_SIGNATURE,
                shred_version: msg.shred_version,
            }),

            WireConsensusMessageKind::NotarCert(c) => {
                let cert_type = CertificateType::Notarize(c.block);
                Self::Certificate(UnverifiedCertificate {
                    cert_type,
                    signature: c.signature.signature,
                    bitmap: c.signature.bitmap,
                    shred_version: msg.shred_version,
                })
            }
            WireConsensusMessageKind::FinalizeCert(c) => {
                let cert_type = CertificateType::Finalize(c.slot);
                Self::Certificate(UnverifiedCertificate {
                    cert_type,
                    signature: c.signature.signature,
                    bitmap: c.signature.bitmap,
                    shred_version: msg.shred_version,
                })
            }
            WireConsensusMessageKind::FastFinalizeCert(c) => {
                let cert_type = CertificateType::FinalizeFast(c.block);
                Self::Certificate(UnverifiedCertificate {
                    cert_type,
                    signature: c.signature.signature,
                    bitmap: c.signature.bitmap,
                    shred_version: msg.shred_version,
                })
            }
            WireConsensusMessageKind::NotarFallbackCert(c) => {
                let cert_type = CertificateType::NotarizeFallback(c.block);
                Self::Certificate(UnverifiedCertificate {
                    cert_type,
                    signature: c.signature.signature,
                    bitmap: c.signature.bitmap,
                    shred_version: msg.shred_version,
                })
            }
            WireConsensusMessageKind::SkipCert(c) => {
                let cert_type = CertificateType::Skip(c.slot);
                Self::Certificate(UnverifiedCertificate {
                    cert_type,
                    signature: c.signature.signature,
                    bitmap: c.signature.bitmap,
                    shred_version: msg.shred_version,
                })
            }
            WireConsensusMessageKind::GenesisCert(c) => {
                let cert_type = CertificateType::Genesis(c.block);
                Self::Certificate(UnverifiedCertificate {
                    cert_type,
                    signature: c.signature.signature,
                    bitmap: c.signature.bitmap,
                    shred_version: msg.shred_version,
                })
            }
        }
    }

    /// returns the shred version carried by votes and certificates. Key
    /// messages do not keep it once decoding has checked it.
    pub fn shred_version(&self) -> Option<u16> {
        match self {
            Self::Vote(v) => Some(v.shred_version),
            Self::Certificate(c) => Some(c.shred_version),
            Self::AxKeyChunk(_) => None,
            Self::Approval(a) => Some(a.shred_version),
            Self::BlockCommitment(c) => Some(c.shred_version),
        }
    }
}
