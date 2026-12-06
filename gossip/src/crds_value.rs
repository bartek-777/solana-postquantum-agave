#[cfg(feature = "dev-context-only-utils")]
use qualifier_attr::qualifiers;
use {
    crate::{
        contact_info::ContactInfo,
        crds_data::{CrdsData, EpochSlotsIndex, VoteIndex},
        duplicate_shred::DuplicateShredIndex,
        epoch_slots::EpochSlots,
        identity::{self, NodeSignature},
        sigverify_cache::SigVerifyCache,
    },
    rand::Rng,
    solana_hash::Hash,
    solana_keypair::Keypair,
    solana_packet::PACKET_DATA_SIZE,
    solana_pubkey::Pubkey,
    solana_sanitize::{Sanitize, SanitizeError},
    solana_signer::Signer,
    std::mem::MaybeUninit,
    wincode::{ReadError, ReadResult, SchemaRead, SchemaWrite, config::Config, io::Reader},
};

/// CrdsValue that is replicated across the cluster
#[cfg_attr(
    feature = "frozen-abi",
    derive(StableAbi, StableAbiSample),
    frozen_abi(
        abi_digest = "4ABukH5bS69APB3bu1hbMiGyeKPw21nzXAVzCRMtKPih",
        abi_serializer = ["wincode"],
        // `hash` is recomputed from [signature, data] on deserialize, so it can't
        // match an independently-sampled value; verify the wire round-trip only.
        test_roundtrip = "wire_only",
    )
)]
#[derive(Clone, Debug, PartialEq, Eq, SchemaWrite)]
pub struct CrdsValue {
    // PoC: the origin's Falcon-512 signature; empty for an IdentityKey
    // record, which proves itself (see crate::identity).
    signature: NodeSignature,
    data: CrdsData,
    #[wincode(skip)]
    // Not on the wire (recomputed on deserialize); keep it out of the sample.
    #[cfg_attr(feature = "frozen-abi", stable_abi_sample(with = "Hash::default()"))]
    hash: Hash, // Sha256 hash of [signature, data].
}

impl Sanitize for CrdsValue {
    fn sanitize(&self) -> Result<(), SanitizeError> {
        self.signature.sanitize()?;
        // An IdentityKey record carries no signature: it proves itself.
        // (Anything else without one simply does not verify.)
        if matches!(self.data, CrdsData::IdentityKey(_)) && !self.signature.is_empty() {
            return Err(SanitizeError::InvalidValue);
        }
        self.data.sanitize()
    }
}

impl CrdsValue {
    fn signable_data(&self) -> Vec<u8> {
        wincode::serialize(&self.data).expect("failed to serialize CrdsData")
    }

    pub fn get_signature(&self) -> NodeSignature {
        self.signature.clone()
    }

    /// PoC: true if the value cannot be verified yet because its origin's
    /// key has not been learned.
    pub(crate) fn awaits_key(&self, keys: &identity::IdentityKeys) -> bool {
        self.signature.needs_key() && keys.get(&self.pubkey()).is_none()
    }

    /// Signs the value with the origin's key.
    pub fn sign(&mut self, keypair: &Keypair) {
        let signature =
            NodeSignature::new(keypair, identity::domain::CRDS, &self.signable_data());
        self.set_signature(signature);
    }

    pub fn set_signature(&mut self, signature: NodeSignature) {
        // Keep self.hash consistent with the new signature: callers (CRDS
        // shards, pull filters, the verified-CRDS cache) treat hash as the
        // value's identity.
        self.hash =
            compute_crds_value_hash(&signature, &self.data).expect("failed to serialize CrdsData");
        self.signature = signature;
    }
}

/// Type of the replicated value
/// These are labels for values in a record that is associated with `Pubkey`
#[derive(PartialEq, Hash, Eq, Clone, Debug)]
pub enum CrdsValueLabel {
    Vote(VoteIndex, Pubkey),
    LowestSlot(Pubkey),
    EpochSlots(EpochSlotsIndex, Pubkey),
    DuplicateShred(DuplicateShredIndex, Pubkey),
    SnapshotHashes(Pubkey),
    ContactInfo(Pubkey),
    RestartLastVotedForkSlots(Pubkey),
    RestartHeaviestFork(Pubkey),
    IdentityKey(Pubkey),
}

impl CrdsValueLabel {
    pub fn pubkey(&self) -> Pubkey {
        match self {
            CrdsValueLabel::Vote(_, p) => *p,
            CrdsValueLabel::LowestSlot(p) => *p,
            CrdsValueLabel::EpochSlots(_, p) => *p,
            CrdsValueLabel::DuplicateShred(_, p) => *p,
            CrdsValueLabel::SnapshotHashes(p) => *p,
            CrdsValueLabel::ContactInfo(pubkey) => *pubkey,
            CrdsValueLabel::RestartLastVotedForkSlots(p) => *p,
            CrdsValueLabel::RestartHeaviestFork(p) => *p,
            CrdsValueLabel::IdentityKey(p) => *p,
        }
    }
}

impl CrdsValue {
    /// Verify the value, short-circuiting on a previously-verified value
    /// hash.
    ///
    /// PoC: an IdentityKey record is valid if its key hashes to its origin,
    /// and is remembered. Any other value is checked against the Falcon-512
    /// key remembered for its origin; if that key is not known yet the
    /// value does not verify.
    pub(crate) fn verify_with_cache(&self, cache: &SigVerifyCache) -> bool {
        if let CrdsData::IdentityKey(key) = &self.data {
            let valid = self.signature.is_empty() && key.sanitize().is_ok();
            if valid {
                cache.keys.learn_checked(key);
            }
            return valid;
        }
        if cache.verified_values.contains(&self.hash) {
            return true;
        }
        let verified = cache.keys.verify(
            &self.pubkey(),
            identity::domain::CRDS,
            &self.signable_data(),
            &self.signature,
        );
        if verified {
            cache.verified_values.insert(self.hash);
        }
        verified
    }

    pub fn new(data: CrdsData, keypair: &Keypair) -> Self {
        let serialized_data = wincode::serialize(&data).unwrap();
        let signature = if matches!(data, CrdsData::IdentityKey(_)) {
            NodeSignature::none()
        } else {
            NodeSignature::new(keypair, identity::domain::CRDS, &serialized_data)
        };
        let hash = hash_signed_data(&signature, &serialized_data);
        Self {
            signature,
            data,
            hash,
        }
    }

    #[cfg(test)]
    pub(crate) fn new_unsigned(data: CrdsData) -> Self {
        let signature = NodeSignature::none();
        let hash = compute_crds_value_hash(&signature, &data).unwrap();
        Self {
            signature,
            data,
            hash,
        }
    }

    /// New random CrdsValue for tests and benchmarks.
    pub fn new_rand<R: Rng>(rng: &mut R, keypair: Option<&Keypair>) -> CrdsValue {
        match keypair {
            None => {
                let keypair = Keypair::new();
                let data = CrdsData::new_rand(rng, Some(keypair.pubkey()));
                Self::new(data, &keypair)
            }
            Some(keypair) => {
                let data = CrdsData::new_rand(rng, Some(keypair.pubkey()));
                Self::new(data, keypair)
            }
        }
    }

    #[inline]
    pub(crate) fn signature(&self) -> &NodeSignature {
        &self.signature
    }

    #[inline]
    #[cfg_attr(feature = "dev-context-only-utils", qualifiers(pub))]
    pub(crate) fn data(&self) -> &CrdsData {
        &self.data
    }

    #[inline]
    pub(crate) fn hash(&self) -> &Hash {
        &self.hash
    }

    /// Totally unsecure unverifiable wallclock of the node that generated this message
    /// Latest wallclock is always picked.
    /// This is used to time out push messages.
    pub(crate) fn wallclock(&self) -> u64 {
        self.data.wallclock()
    }

    pub(crate) fn pubkey(&self) -> Pubkey {
        self.data.pubkey()
    }

    pub fn label(&self) -> CrdsValueLabel {
        let pubkey = self.data.pubkey();
        match self.data {
            CrdsData::Vote(ix, _) => CrdsValueLabel::Vote(ix, pubkey),
            CrdsData::LowestSlot(_, _) => CrdsValueLabel::LowestSlot(pubkey),
            CrdsData::EpochSlots(ix, _) => CrdsValueLabel::EpochSlots(ix, pubkey),
            CrdsData::DuplicateShred(ix, _) => CrdsValueLabel::DuplicateShred(ix, pubkey),
            CrdsData::SnapshotHashes(_) => CrdsValueLabel::SnapshotHashes(pubkey),
            CrdsData::ContactInfo(_) => CrdsValueLabel::ContactInfo(pubkey),
            CrdsData::RestartLastVotedForkSlots(_) => {
                CrdsValueLabel::RestartLastVotedForkSlots(pubkey)
            }
            CrdsData::RestartHeaviestFork(_) => CrdsValueLabel::RestartHeaviestFork(pubkey),
            CrdsData::IdentityKey(_) => CrdsValueLabel::IdentityKey(pubkey),
            // Deprecated: sanitize() rejects these before any caller reaches here.
            CrdsData::LegacyContactInfo(_)
            | CrdsData::LegacySnapshotHashes(_)
            | CrdsData::AccountsHashes(_)
            | CrdsData::LegacyVersion(_)
            | CrdsData::Version(_)
            | CrdsData::NodeInstance(_) => unreachable!("deprecated CrdsData variant"),
        }
    }

    pub(crate) fn contact_info(&self) -> Option<&ContactInfo> {
        let CrdsData::ContactInfo(node) = &self.data else {
            return None;
        };
        Some(node)
    }

    pub(crate) fn epoch_slots(&self) -> Option<&EpochSlots> {
        let CrdsData::EpochSlots(_, epoch_slots) = &self.data else {
            return None;
        };
        Some(epoch_slots)
    }

    /// Returns the serialized size (in bytes) of the CrdsValue.
    pub fn serialized_size(&self) -> usize {
        wincode::serialized_size(&self)
            .map(usize::try_from)
            .unwrap()
            .unwrap()
    }
}

// sha256(signature || serialized_data), for callers that already serialized.
fn hash_signed_data(signature: &NodeSignature, serialized_data: &[u8]) -> Hash {
    solana_sha256_hasher::hashv(&[signature.as_bytes(), serialized_data])
}

// Computes sha256(signature || serialize(data)) using a stack buffer.
// PACKET_DATA_SIZE is always enough since the value originated in a packet.
fn compute_crds_value_hash(
    signature: &NodeSignature,
    data: &CrdsData,
) -> wincode::WriteResult<Hash> {
    let mut buffer = [MaybeUninit::<u8>::uninit(); PACKET_DATA_SIZE];
    let mut writer: &mut [MaybeUninit<u8>] = &mut buffer;
    wincode::serialize_into(&mut writer, data)?;
    let written = PACKET_DATA_SIZE - writer.len();
    // SAFETY: wincode's "Writer for &mut [MaybeUninit<u8>]" initializes every
    // consumed slot before advancing the cursor, so the first "written" bytes are init.
    let bytes = unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), written) };
    Ok(hash_signed_data(signature, bytes))
}

// Manual implementation of SchemaRead for CrdsValue in order to populate
// CrdsValue.hash which is skipped in serialization.
unsafe impl<'de, C: Config> SchemaRead<'de, C> for CrdsValue {
    type Dst = Self;
    fn read(reader: impl Reader<'de>, dst: &mut MaybeUninit<Self>) -> ReadResult<()> {
        #[derive(SchemaRead)]
        struct CrdsValueLite {
            signature: NodeSignature,
            data: CrdsData,
        }
        let CrdsValueLite { signature, data } = <CrdsValueLite as SchemaRead<'de, C>>::get(reader)?;
        let hash = compute_crds_value_hash(&signature, &data)
            .map_err(|_| ReadError::Custom("failed to serialize CrdsData"))?;
        dst.write(Self {
            signature,
            data,
            hash,
        });
        Ok(())
    }
}

#[cfg(test)]
mod test {
    use {
        super::*,
        crate::{
            crds_data::{LowestSlot, Vote},
            identity::IdentityKey,
        },
        rand::SeedableRng as _,
        rand_chacha::ChaChaRng,
        solana_keypair::Keypair,
        solana_perf::test_tx::new_test_vote_tx,
        solana_signer::Signer,
        solana_time_utils::timestamp,
        solana_vote::vote_transaction::new_tower_sync_transaction,
        solana_vote_interface::state::TowerSync,
        solana_vote_program::vote_state::Lockout,
        std::str::FromStr,
    };

    #[test]
    fn test_verify_with_cache() {
        let keypair = Keypair::new_falcon();
        let wrong_keypair = Keypair::new_falcon();
        let mut value = CrdsValue::new_unsigned(CrdsData::from(ContactInfo::new_localhost(
            &keypair.pubkey(),
            0,
        )));
        let cache = SigVerifyCache::new();
        assert!(
            !value.verify_with_cache(&cache),
            "unsigned value must not verify"
        );

        // A valid signature is worth nothing while the origin's key is unknown.
        value.sign(&keypair);
        assert!(
            !value.verify_with_cache(&cache),
            "value from an origin whose key is unknown must not verify"
        );
        assert!(!cache.verified_values.contains(&value.hash));

        // The key arrives as a record that proves itself: no signature, the
        // key hashes to the origin.
        let key = CrdsValue::new(
            CrdsData::IdentityKey(IdentityKey::new(&keypair, 1).unwrap()),
            &keypair,
        );
        assert!(key.signature().is_empty());
        assert_eq!(key.sanitize(), Ok(()));
        assert_eq!(key.label(), CrdsValueLabel::IdentityKey(keypair.pubkey()));
        assert!(cache.keys.get(&keypair.pubkey()).is_none());
        assert!(key.verify_with_cache(&cache));
        assert!(cache.keys.get(&keypair.pubkey()).is_some());
        // The record fits one packet; signed it would not.
        assert!(key.serialized_size() < PACKET_DATA_SIZE);
        assert!(key.serialized_size() + identity::SIGNATURE_LEN > PACKET_DATA_SIZE);
        // A key record with a signature attached is malformed.
        let mut signed_key = key.clone();
        signed_key.set_signature(value.get_signature());
        assert_eq!(signed_key.sanitize(), Err(SanitizeError::InvalidValue));

        // Wrong signature: rejected, and not remembered as verified.
        value.sign(&wrong_keypair);
        assert!(
            !value.verify_with_cache(&cache),
            "value signed by the wrong key must not verify"
        );
        assert!(
            !cache.verified_values.contains(&value.hash),
            "failed verification must not populate the verified-value cache"
        );

        // Cold miss: a valid signature verifies and is remembered.
        value.sign(&keypair);
        assert_eq!(value.signature().as_bytes().len(), identity::SIGNATURE_LEN);
        assert!(
            value.verify_with_cache(&cache),
            "validly signed value must verify"
        );
        assert!(
            cache.verified_values.contains(&value.hash),
            "successful verification must populate the verified-value cache"
        );

        // Warm hit: verifies again, now short-circuited by the verified-value cache.
        assert!(
            value.verify_with_cache(&cache),
            "validly signed value must verify on a cache hit"
        );

        // An Ed25519 key pair is not a node identity: it has no key to
        // announce, and what it signs is 64 bytes that only this crate's
        // own test build accepts.
        let legacy = Keypair::new();
        assert!(IdentityKey::new(&legacy, 1).is_none());
        let value = CrdsValue::new(
            CrdsData::from(ContactInfo::new_localhost(&legacy.pubkey(), 0)),
            &legacy,
        );
        assert_eq!(value.signature().as_bytes().len(), 64);
        assert_eq!(
            value.verify_with_cache(&cache),
            identity::LEGACY_ED25519_ALLOWED
        );
    }

    #[test]
    fn test_keys_and_values() {
        let mut rng = rand::rng();
        let v = CrdsValue::new_unsigned(CrdsData::from(ContactInfo::default()));
        assert_eq!(v.wallclock(), 0);
        let key = *v.contact_info().unwrap().pubkey();
        assert_eq!(v.label(), CrdsValueLabel::ContactInfo(key));

        let v = Vote::new(Pubkey::default(), new_test_vote_tx(&mut rng), 0).unwrap();
        let v = CrdsValue::new_unsigned(CrdsData::Vote(0, v));
        assert_eq!(v.wallclock(), 0);
        let key = match &v.data {
            CrdsData::Vote(_, vote) => vote.from,
            _ => panic!(),
        };
        assert_eq!(v.label(), CrdsValueLabel::Vote(0, key));

        let v = CrdsValue::new_unsigned(CrdsData::LowestSlot(
            0,
            LowestSlot::new(Pubkey::default(), 0, 0),
        ));
        assert_eq!(v.wallclock(), 0);
        let key = match &v.data {
            CrdsData::LowestSlot(_, data) => data.from,
            _ => panic!(),
        };
        assert_eq!(v.label(), CrdsValueLabel::LowestSlot(key));
    }

    #[test]
    fn test_signature() {
        let mut rng = rand::rng();
        let keypair = Keypair::new_falcon();
        let wrong_keypair = Keypair::new_falcon();
        let mut v = CrdsValue::new_unsigned(CrdsData::from(ContactInfo::new_localhost(
            &keypair.pubkey(),
            timestamp(),
        )));
        verify_signatures(&mut v, &keypair, &wrong_keypair);
        let v = Vote::new(keypair.pubkey(), new_test_vote_tx(&mut rng), timestamp()).unwrap();
        let mut v = CrdsValue::new_unsigned(CrdsData::Vote(0, v));
        verify_signatures(&mut v, &keypair, &wrong_keypair);
        v = CrdsValue::new_unsigned(CrdsData::LowestSlot(
            0,
            LowestSlot::new(keypair.pubkey(), 0, timestamp()),
        ));
        verify_signatures(&mut v, &keypair, &wrong_keypair);
    }

    fn serialize_deserialize_value(
        value: &mut CrdsValue,
        keypair: &Keypair,
        cache: &SigVerifyCache,
    ) {
        let num_tries = 10;
        value.sign(keypair);
        let original_signature = value.get_signature();
        for _ in 0..num_tries {
            let serialized_value = wincode::serialize(value).unwrap();
            let deserialized_value: CrdsValue = wincode::deserialize(&serialized_value).unwrap();

            // Signatures shouldn't change
            let deserialized_signature = deserialized_value.get_signature();
            assert_eq!(original_signature, deserialized_signature);

            // After deserializing, check that the signature is still the same
            assert!(deserialized_value.verify_with_cache(cache));
        }
    }

    fn verify_signatures(
        value: &mut CrdsValue,
        correct_keypair: &Keypair,
        wrong_keypair: &Keypair,
    ) {
        let cache = SigVerifyCache::new();
        cache.keys.learn_keypair(correct_keypair);
        assert!(!value.verify_with_cache(&cache));
        value.sign(correct_keypair);
        assert!(value.verify_with_cache(&cache));
        value.sign(wrong_keypair);
        assert!(!value.verify_with_cache(&cache));
        serialize_deserialize_value(value, correct_keypair, &cache);
    }

    #[test]
    fn test_serialize_round_trip() {
        let mut rng = ChaChaRng::from_seed(
            bs58::decode("4nHgVgCvVaHnsrg4dYggtvWYYgV3JbeyiRBWupPMt3EG")
                .into_vec()
                .map(<[u8; 32]>::try_from)
                .unwrap()
                .unwrap(),
        );
        let values: Vec<CrdsValue> = vec![
            {
                let keypair = Keypair::new_from_array(rng.random());
                let lockouts: [Lockout; 4] = [
                    Lockout::new_with_confirmation_count(302_388_991, 11),
                    Lockout::new_with_confirmation_count(302_388_995, 7),
                    Lockout::new_with_confirmation_count(302_389_001, 3),
                    Lockout::new_with_confirmation_count(302_389_005, 1),
                ];
                let tower_sync = TowerSync {
                    lockouts: lockouts.into_iter().collect(),
                    root: Some(302_388_989),
                    hash: Hash::new_from_array(rng.random()),
                    timestamp: Some(1_732_044_716_167),
                    block_id: Hash::new_from_array(rng.random()),
                };
                let vote = new_tower_sync_transaction(
                    tower_sync,
                    Hash::new_from_array(rng.random()), // blockhash
                    &keypair,                           // node_keypair
                    &Keypair::new_from_array(rng.random()), // vote_keypair
                    &Keypair::new_from_array(rng.random()), // authorized_voter_keypair
                    None,                               // switch_proof_hash
                );
                let vote = Vote::new(
                    keypair.pubkey(),
                    vote,
                    1_732_045_236_371, // wallclock
                )
                .unwrap();
                CrdsValue::new(CrdsData::Vote(5, vote), &keypair)
            },
            {
                let keypair = Keypair::new_from_array(rng.random());
                let lockouts: [Lockout; 3] = [
                    Lockout::new_with_confirmation_count(302_410_500, 9),
                    Lockout::new_with_confirmation_count(302_410_505, 5),
                    Lockout::new_with_confirmation_count(302_410_517, 1),
                ];
                let tower_sync = TowerSync {
                    lockouts: lockouts.into_iter().collect(),
                    root: Some(302_410_499),
                    hash: Hash::new_from_array(rng.random()),
                    timestamp: Some(1_732_053_615_237),
                    block_id: Hash::new_from_array(rng.random()),
                };
                let vote = new_tower_sync_transaction(
                    tower_sync,
                    Hash::new_from_array(rng.random()), // blockhash
                    &keypair,                           // node_keypair
                    &Keypair::new_from_array(rng.random()), // vote_keypair
                    &Keypair::new_from_array(rng.random()), // authorized_voter_keypair
                    None,                               // switch_proof_hash
                );
                let vote = Vote::new(
                    keypair.pubkey(),
                    vote,
                    1_732_053_639_350, // wallclock
                )
                .unwrap();
                CrdsValue::new(CrdsData::Vote(5, vote), &keypair)
            },
        ];
        let bytes = wincode::serialize(&values).unwrap();
        // PoC: upstream pins the hash of these bytes here. The encoding
        // changed with the signature type (a length-prefixed Falcon-512
        // signature in place of 64 fixed bytes), so that hash no longer
        // applies; the round trip below still does.
        // serialize -> deserialize should round trip.
        let wincode_values = wincode::deserialize::<Vec<CrdsValue>>(&bytes).unwrap();
        assert_eq!(wincode_values, values);
    }
}
