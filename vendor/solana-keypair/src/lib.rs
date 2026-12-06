//! Concrete implementation of a Solana `Signer` from raw bytes
#![cfg_attr(docsrs, feature(doc_cfg))]
pub use {
    solana_address::Address,
    solana_signature::{error::Error as SignatureError, Signature},
    solana_signer::{EncodableKey, EncodableKeypair, Signer},
};
use {
    falcon::FalconIdentity,
    sha2::{Digest, Sha256},
    solana_ed25519::ed_sigs::SigningKey,
    solana_seed_phrase::generate_seed_from_seed_phrase_and_passphrase,
    solana_signer::SignerError,
    std::{
        error, fmt,
        io::{Read, Write},
        path::Path,
        sync::Arc,
    },
    zeroize::Zeroizing,
};

pub mod falcon;

#[cfg(feature = "seed-derivable")]
pub mod seed_derivable;
pub mod signable;

/// A key pair of one of two kinds.
///
/// PoC: upstream this is "a vanilla Ed25519 key pair". The fork adds the
/// kind every node identity is: a Falcon-512 key pair whose `pubkey()` is
/// the hash of the Falcon public key (see [`falcon`]). `Keypair::new()`
/// still makes an Ed25519 pair, which the fork's network code does not
/// accept as a node identity and its chain does not accept as a transaction
/// signer; it remains for the test code inherited from upstream.
pub struct Keypair(Kind);

enum Kind {
    Ed25519(SigningKey),
    Falcon(Arc<FalconIdentity>),
}

impl fmt::Debug for Keypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match &self.0 {
            Kind::Ed25519(_) => "Ed25519",
            Kind::Falcon(_) => "Falcon512",
        };
        write!(f, "Keypair({kind}, {})", self.pubkey())
    }
}

pub const KEYPAIR_LENGTH: usize = 64;

impl Keypair {
    /// Can be used for generating a Keypair without a dependency on `rand` types
    pub const SECRET_KEY_LENGTH: usize = 32;

    /// Constructs a new, random `Keypair` using `OsRng`
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        let secret_bytes = rand::random::<[u8; Self::SECRET_KEY_LENGTH]>();
        Self(Kind::Ed25519(SigningKey::from_bytes(&secret_bytes)))
    }

    /// Constructs a new `Keypair` using secret key bytes
    pub fn new_from_array(secret_key: [u8; 32]) -> Self {
        Self(Kind::Ed25519(SigningKey::from(secret_key)))
    }

    /// PoC: a new, random Falcon-512 key pair: a node identity, or any
    /// other key this fork can verify. Takes a few milliseconds.
    pub fn new_falcon() -> Self {
        Self::falcon_from_seed(rand::random::<[u8; Self::SECRET_KEY_LENGTH]>())
    }

    /// PoC: the Falcon-512 key pair generated from `seed`.
    pub fn falcon_from_seed(seed: [u8; 32]) -> Self {
        Self(Kind::Falcon(Arc::new(FalconIdentity::from_seed(seed))))
    }

    /// PoC: the Falcon-512 key pair with the same secret bytes as this key
    /// pair. Turns a key pair made by upstream code (from random bytes, a
    /// seed phrase or a derivation path) into one this fork accepts.
    pub fn to_falcon(&self) -> Self {
        match &self.0 {
            Kind::Ed25519(key) => Self::falcon_from_seed(*key.as_bytes()),
            Kind::Falcon(key) => Self(Kind::Falcon(key.clone())),
        }
    }

    /// PoC: the Falcon half of this key pair, if it is of that kind.
    pub fn falcon(&self) -> Option<&FalconIdentity> {
        match &self.0 {
            Kind::Ed25519(_) => None,
            Kind::Falcon(key) => Some(key),
        }
    }

    pub fn is_falcon(&self) -> bool {
        self.falcon().is_some()
    }

    /// PoC: 32 secret bytes derived from this key pair's secret bytes and
    /// `label`, for keys a validator derives from its key pair (one-time
    /// vote keys). Upstream derives such keys from an Ed25519 signature
    /// over a fixed message, which works because those signatures are
    /// deterministic; Falcon signatures are not.
    pub fn derive_secret(&self, label: &[u8]) -> Zeroizing<[u8; 32]> {
        let mut hasher = Sha256::new();
        hasher.update(b"solana-pq-derived-secret-v1");
        hasher.update((label.len() as u64).to_le_bytes());
        hasher.update(label);
        hasher.update(self.secret_bytes());
        Zeroizing::new(hasher.finalize().into())
    }

    /// Returns this `Keypair` as a byte array
    pub fn to_bytes(&self) -> [u8; KEYPAIR_LENGTH] {
        let mut bytes = [0u8; KEYPAIR_LENGTH];
        let (secret_key, pubkey) = bytes.split_at_mut(Self::SECRET_KEY_LENGTH);
        secret_key.copy_from_slice(self.secret_bytes());
        pubkey.copy_from_slice(self.pubkey().as_ref());
        bytes
    }

    /// Recovers a `Keypair` from a base58-encoded string
    pub fn try_from_base58_string(s: &str) -> Result<Self, SignatureError> {
        let mut buf = [0u8; KEYPAIR_LENGTH];
        five8::decode_64(s, &mut buf).map_err(SignatureError::from_source)?;
        Self::try_from(&buf[..])
    }

    /// Recovers a `Keypair` from a base58-encoded string
    ///
    /// # Panics
    ///
    /// Panics if given a malformed base58 string, or if the contents of the
    /// encoded string is invalid Keypair data.
    pub fn from_base58_string(s: &str) -> Self {
        Self::try_from_base58_string(s).unwrap()
    }

    /// Returns this `Keypair` as a base58-encoded string
    pub fn to_base58_string(&self) -> String {
        let mut out = [0u8; five8::BASE58_ENCODED_64_MAX_LEN];
        let len = five8::encode_64(&self.to_bytes(), &mut out);
        unsafe { String::from_utf8_unchecked(out[..len as usize].to_vec()) }
    }

    /// Gets this `Keypair`'s secret key bytes
    pub fn secret_bytes(&self) -> &[u8; Self::SECRET_KEY_LENGTH] {
        match &self.0 {
            Kind::Ed25519(key) => key.as_bytes(),
            Kind::Falcon(key) => key.seed(),
        }
    }

    /// Allows Keypair cloning
    ///
    /// Note that the `Clone` trait is intentionally unimplemented because making a
    /// second copy of sensitive secret keys in memory is usually a bad idea.
    ///
    /// Only use this in tests or when strictly required. Consider using [`std::sync::Arc<Keypair>`]
    /// instead.
    pub fn insecure_clone(&self) -> Self {
        match &self.0 {
            Kind::Ed25519(key) => Self(Kind::Ed25519(key.clone())),
            Kind::Falcon(key) => Self(Kind::Falcon(key.clone())),
        }
    }
}

/// Compares two byte slices without short-circuiting on the first difference.
///
/// This is what `subtle::ConstantTimeEq` would give us, written out by hand to
/// keep the direct dependencies of this crate to a minimum. The differences are
/// folded into an accumulator and passed through `black_box` so the optimizer
/// cannot turn the loop back into an early-exit comparison.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    core::hint::black_box(diff) == 0
}

impl TryFrom<&[u8]> for Keypair {
    type Error = SignatureError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        let keypair_bytes: &[u8; KEYPAIR_LENGTH] = bytes.try_into().map_err(|_| {
            SignatureError::from_source(String::from(
                "candidate keypair byte array is the wrong length",
            ))
        })?;
        // The first half is the secret key seed; the second half is the
        // expected public key. Reconstruct the signing key from the seed and
        // verify that its derived public key matches the provided one.
        //
        // The seed is copied into a `Zeroizing` buffer so that this transient
        // copy of the secret key material is wiped from the stack once the
        // signing key has been constructed.
        let secret_key: Zeroizing<[u8; Keypair::SECRET_KEY_LENGTH]> = Zeroizing::new(
            keypair_bytes[..Keypair::SECRET_KEY_LENGTH]
                .try_into()
                .expect("secret key length is checked above"),
        );
        let signing_key = SigningKey::from(*secret_key);
        // The public keys are not secret, but compare them in constant time as
        // good hygiene so the comparison timing does not depend on how many
        // leading bytes match.
        let pubkeys_match = constant_time_eq(
            signing_key.verification_key().as_ref(),
            &keypair_bytes[Keypair::SECRET_KEY_LENGTH..],
        );
        if pubkeys_match {
            return Ok(Self(Kind::Ed25519(signing_key)));
        }
        // PoC: not an Ed25519 pair. A Falcon pair stores the address of the
        // Falcon key generated from the same 32 secret bytes.
        let falcon = FalconIdentity::from_seed(*secret_key);
        if !constant_time_eq(falcon.address(), &keypair_bytes[Keypair::SECRET_KEY_LENGTH..]) {
            return Err(SignatureError::from_source(String::from(
                "keypair bytes do not specify same pubkey as derived from their secret key",
            )));
        }
        Ok(Self(Kind::Falcon(Arc::new(falcon))))
    }
}

#[cfg(test)]
static_assertions::const_assert_eq!(Keypair::SECRET_KEY_LENGTH * 2, KEYPAIR_LENGTH);
// Fails to compile if the underlying library's secret key length ever diverges
// from `Keypair::SECRET_KEY_LENGTH`.
#[cfg(test)]
const _: fn(&[u8; Keypair::SECRET_KEY_LENGTH]) -> SigningKey = SigningKey::from_bytes;

impl Signer for Keypair {
    #[inline]
    fn pubkey(&self) -> Address {
        match &self.0 {
            Kind::Ed25519(key) => Address::from(<[u8; 32]>::from(key.verification_key())),
            Kind::Falcon(key) => Address::from(*key.address()),
        }
    }

    fn try_pubkey(&self) -> Result<Address, SignerError> {
        Ok(self.pubkey())
    }

    /// PoC: a Falcon key pair has no 64-byte signature; code that
    /// authenticates a node signs with [`Keypair::falcon`] instead. What
    /// this returns for such a pair is not a signature and verifies against
    /// nothing: it is 64 bytes derived from the pair's secret bytes and the
    /// message. It is deterministic and different for every key pair, which
    /// is what the code inherited from upstream that derives further keys
    /// "from the signature over a fixed message" relies on (the BLS key in
    /// a vote account, for one); an all-zero value would give every
    /// validator the same derived key.
    fn sign_message(&self, message: &[u8]) -> Signature {
        match &self.0 {
            Kind::Ed25519(key) => Signature::from(key.sign(message).to_bytes()),
            Kind::Falcon(key) => {
                let half = |tag: &[u8]| -> [u8; 32] {
                    let mut hasher = Sha256::new();
                    hasher.update(tag);
                    hasher.update(key.seed());
                    hasher.update(message);
                    hasher.finalize().into()
                };
                let mut bytes = [0u8; 64];
                bytes[..32].copy_from_slice(&half(b"solana-pq-pseudo-signature-v1/0"));
                bytes[32..].copy_from_slice(&half(b"solana-pq-pseudo-signature-v1/1"));
                Signature::from(bytes)
            }
        }
    }

    fn try_sign_message(&self, message: &[u8]) -> Result<Signature, SignerError> {
        Ok(self.sign_message(message))
    }

    fn is_interactive(&self) -> bool {
        false
    }
}

impl<T> PartialEq<T> for Keypair
where
    T: Signer,
{
    fn eq(&self, other: &T) -> bool {
        self.pubkey() == other.pubkey()
    }
}

impl EncodableKey for Keypair {
    fn read<R: Read>(reader: &mut R) -> Result<Self, Box<dyn error::Error>> {
        read_keypair(reader)
    }

    fn write<W: Write>(&self, writer: &mut W) -> Result<String, Box<dyn error::Error>> {
        write_keypair(self, writer)
    }
}

impl EncodableKeypair for Keypair {
    type Pubkey = Address;

    /// Returns the associated pubkey. Use this function specifically for settings that involve
    /// reading or writing pubkeys. For other settings, use `Signer::pubkey()` instead.
    fn encodable_pubkey(&self) -> Self::Pubkey {
        self.pubkey()
    }
}

/// Reads a JSON-encoded `Keypair` from a `Reader` implementor
pub fn read_keypair<R: Read>(reader: &mut R) -> Result<Keypair, Box<dyn error::Error>> {
    let mut buffer = String::new();
    reader.read_to_string(&mut buffer)?;
    let trimmed = buffer.trim();
    if !trimmed.starts_with('[') || !trimmed.ends_with(']') {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Input must be a JSON array",
        )
        .into());
    }
    // we already checked that the string has at least two chars,
    // so 1..trimmed.len() - 1 won't be out of bounds
    #[allow(clippy::arithmetic_side_effects)]
    let contents = &trimmed[1..trimmed.len() - 1];
    let elements_vec: Vec<&str> = contents.split(',').map(|s| s.trim()).collect();
    let len = elements_vec.len();
    let elements: [&str; KEYPAIR_LENGTH] = elements_vec.try_into().map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("Expected {} elements, found {}", KEYPAIR_LENGTH, len),
        )
    })?;
    let mut out = [0u8; KEYPAIR_LENGTH];
    for (idx, element) in elements.into_iter().enumerate() {
        let parsed: u8 = element.parse()?;
        out[idx] = parsed;
    }
    Keypair::try_from(&out[..]).map_err(|e| std::io::Error::other(e.to_string()).into())
}

/// Reads a `Keypair` from a file
pub fn read_keypair_file<F: AsRef<Path>>(path: F) -> Result<Keypair, Box<dyn error::Error>> {
    Keypair::read_from_file(path)
}

/// Writes a `Keypair` to a `Write` implementor with JSON-encoding
pub fn write_keypair<W: Write>(
    keypair: &Keypair,
    writer: &mut W,
) -> Result<String, Box<dyn error::Error>> {
    let keypair_bytes = keypair.to_bytes();
    let mut result = Vec::with_capacity(64 * 4 + 2); // Estimate capacity: 64 numbers * (up to 3 digits + 1 comma) + 2 brackets

    result.push(b'['); // Opening bracket

    for (i, &num) in keypair_bytes.iter().enumerate() {
        if i > 0 {
            result.push(b','); // Comma separator for all elements except the first
        }

        // Convert number to string and then to bytes
        let num_str = num.to_string();
        result.extend_from_slice(num_str.as_bytes());
    }

    result.push(b']'); // Closing bracket
    writer.write_all(&result)?;
    let as_string = String::from_utf8(result)?;
    Ok(as_string)
}

/// Writes a `Keypair` to a file with JSON-encoding
pub fn write_keypair_file<F: AsRef<Path>>(
    keypair: &Keypair,
    outfile: F,
) -> Result<String, Box<dyn error::Error>> {
    keypair.write_to_file(outfile)
}

/// Constructs a `Keypair` from caller-provided seed entropy
pub fn keypair_from_seed(seed: &[u8]) -> Result<Keypair, Box<dyn error::Error>> {
    if seed.len() < Keypair::SECRET_KEY_LENGTH {
        return Err("Seed is too short".into());
    }
    // this won't fail as we've already checked the length
    let secret_key =
        <[u8; Keypair::SECRET_KEY_LENGTH]>::try_from(&seed[..Keypair::SECRET_KEY_LENGTH])?;
    Ok(Keypair(Kind::Ed25519(SigningKey::from(secret_key))))
}

pub fn keypair_from_seed_phrase_and_passphrase(
    seed_phrase: &str,
    passphrase: &str,
) -> Result<Keypair, Box<dyn core::error::Error>> {
    keypair_from_seed(&generate_seed_from_seed_phrase_and_passphrase(
        seed_phrase,
        passphrase,
    ))
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        solana_signer::unique_signers,
        std::{
            fs::{self, File},
            mem,
        },
    };

    fn tmp_file_path(name: &str) -> String {
        use std::env;
        let out_dir = env::var("FARF_DIR").unwrap_or_else(|_| "farf".to_string());
        let keypair = Keypair::new();

        format!("{}/tmp/{}-{}", out_dir, name, keypair.pubkey())
    }

    #[test]
    fn test_falcon_keypair() {
        use fn_dsa_vrfy::{VerifyingKey, VerifyingKeyStandard};
        let keypair = Keypair::new_falcon();
        let falcon = keypair.falcon().unwrap();
        // The pubkey is the address of the Falcon key, not a curve point.
        assert_eq!(falcon.public_key().len(), 897);
        assert_eq!(keypair.pubkey().as_ref(), falcon::falcon_address(falcon.public_key()));
        // The 64 stored bytes rebuild the same pair; a file round-trips.
        let bytes = keypair.to_bytes();
        let restored = Keypair::try_from(&bytes[..]).unwrap();
        assert!(restored.is_falcon());
        assert_eq!(restored.pubkey(), keypair.pubkey());
        assert_eq!(restored.falcon().unwrap().public_key(), falcon.public_key());
        let outfile = tmp_file_path("test_falcon_keypair.json");
        write_keypair_file(&keypair, &outfile).unwrap();
        assert_eq!(read_keypair_file(&outfile).unwrap().pubkey(), keypair.pubkey());
        fs::remove_file(&outfile).unwrap();
        assert_eq!(keypair.insecure_clone().pubkey(), keypair.pubkey());
        // A wrong address half is refused.
        let mut wrong = bytes;
        wrong[40] ^= 1;
        assert!(Keypair::try_from(&wrong[..]).is_err());
        // Signatures verify with the Falcon key under the same domain only,
        // and are 666 bytes.
        let signature = falcon.sign(b"test-domain", b"message");
        assert_eq!(signature.len(), falcon::FALCON_SIGNATURE_LEN);
        let verifying_key = VerifyingKeyStandard::decode(falcon.public_key()).unwrap();
        let verify = |domain: &[u8], message: &[u8]| {
            verifying_key.verify(
                &signature,
                &fn_dsa_comm::DomainContext(domain),
                &fn_dsa_comm::HASH_ID_RAW,
                message,
            )
        };
        assert!(verify(b"test-domain", b"message"));
        assert!(!verify(b"other-domain", b"message"));
        assert!(!verify(b"test-domain", b"massage"));
        // There is no 64-byte signature: what sign_message returns verifies
        // against nothing, but is fixed per key pair and message, so keys
        // derived from it differ between key pairs.
        let pseudo = keypair.sign_message(b"message");
        assert!(!pseudo.verify(keypair.pubkey().as_ref(), b"message"));
        assert_eq!(pseudo, restored.sign_message(b"message"));
        assert_ne!(pseudo, keypair.sign_message(b"massage"));
        assert_ne!(pseudo, Keypair::new_falcon().sign_message(b"message"));
        assert_ne!(pseudo, Signature::default());
        // The same secret bytes give the same Falcon pair, and a different
        // pubkey than the Ed25519 pair of those bytes.
        let legacy = Keypair::new();
        assert!(!legacy.is_falcon());
        let converted = legacy.to_falcon();
        assert_ne!(converted.pubkey(), legacy.pubkey());
        assert_eq!(
            converted.pubkey(),
            Keypair::falcon_from_seed(*legacy.secret_bytes()).pubkey()
        );
        // Derived secrets depend on the label and the key.
        assert_eq!(*keypair.derive_secret(b"a"), *restored.derive_secret(b"a"));
        assert_ne!(*keypair.derive_secret(b"a"), *keypair.derive_secret(b"b"));
        assert_ne!(*keypair.derive_secret(b"a"), *converted.derive_secret(b"a"));
    }

    // PoC: prints what a Falcon-512 signature costs next to an Ed25519 one
    // (about 0.6 ms against 0.01 ms in a development build on an Apple M4
    // Max). Code that signs in bulk has to spread the work over cores.
    #[test]
    fn test_falcon_sign_speed() {
        let keypair = Keypair::new_falcon();
        let falcon = keypair.falcon().unwrap();
        let message = [7u8; 160];
        let start = std::time::Instant::now();
        for _ in 0..200 {
            let _ = falcon.sign(b"speed", &message);
        }
        let per_signature = start.elapsed() / 200;
        let legacy = Keypair::new();
        let start = std::time::Instant::now();
        for _ in 0..200 {
            let _ = legacy.sign_message(&message);
        }
        println!(
            "falcon sign: {per_signature:?} each; ed25519 sign: {:?} each",
            start.elapsed() / 200
        );
    }

    #[test]
    fn test_write_keypair_file() {
        let outfile = tmp_file_path("test_write_keypair_file.json");
        let serialized_keypair = write_keypair_file(&Keypair::new(), &outfile).unwrap();
        let keypair_vec: Vec<u8> = serde_json::from_str(&serialized_keypair).unwrap();
        assert!(Path::new(&outfile).exists());
        assert_eq!(
            keypair_vec,
            read_keypair_file(&outfile).unwrap().to_bytes().to_vec()
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                File::open(&outfile)
                    .expect("open")
                    .metadata()
                    .expect("metadata")
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }

        assert_eq!(
            read_keypair_file(&outfile).unwrap().pubkey().as_ref().len(),
            mem::size_of::<Address>()
        );
        fs::remove_file(&outfile).unwrap();
        assert!(!Path::new(&outfile).exists());
    }

    #[test]
    fn test_write_keypair_file_overwrite_ok() {
        let outfile = tmp_file_path("test_write_keypair_file_overwrite_ok.json");

        write_keypair_file(&Keypair::new(), &outfile).unwrap();
        write_keypair_file(&Keypair::new(), &outfile).unwrap();
    }

    #[test]
    fn test_write_keypair_file_truncate() {
        let outfile = tmp_file_path("test_write_keypair_file_truncate.json");

        write_keypair_file(&Keypair::new(), &outfile).unwrap();
        read_keypair_file(&outfile).unwrap();

        // Ensure outfile is truncated
        {
            let mut f = File::create(&outfile).unwrap();
            f.write_all(String::from_utf8([b'a'; 2048].to_vec()).unwrap().as_bytes())
                .unwrap();
        }
        write_keypair_file(&Keypair::new(), &outfile).unwrap();
        read_keypair_file(&outfile).unwrap();
    }

    #[test]
    fn test_keypair_from_seed() {
        let good_seed = vec![0; 32];
        assert!(keypair_from_seed(&good_seed).is_ok());

        let too_short_seed = vec![0; 31];
        assert!(keypair_from_seed(&too_short_seed).is_err());
    }

    #[test]
    fn test_keypair() {
        let keypair = keypair_from_seed(&[0u8; 32]).unwrap();
        let pubkey = keypair.pubkey();
        let data = [1u8];
        let sig = keypair.sign_message(&data);

        // Signer
        assert_eq!(keypair.try_pubkey().unwrap(), pubkey);
        assert_eq!(keypair.pubkey(), pubkey);
        assert_eq!(keypair.try_sign_message(&data).unwrap(), sig);
        assert_eq!(keypair.sign_message(&data), sig);

        // PartialEq
        let keypair2 = keypair_from_seed(&[0u8; 32]).unwrap();
        assert_eq!(keypair, keypair2);
    }

    fn pubkeys(signers: &[&dyn Signer]) -> Vec<Address> {
        signers.iter().map(|x| x.pubkey()).collect()
    }

    #[test]
    fn test_unique_signers() {
        let alice = Keypair::new();
        let bob = Keypair::new();
        assert_eq!(
            pubkeys(&unique_signers(vec![&alice, &bob, &alice])),
            pubkeys(&[&alice, &bob])
        );
    }

    #[test]
    fn test_containers() {
        use std::{rc::Rc, sync::Arc};

        struct Foo<S: Signer> {
            #[allow(unused)]
            signer: S,
        }

        fn foo(_s: impl Signer) {}

        let _arc_signer = Foo {
            signer: Arc::new(Keypair::new()),
        };
        foo(Arc::new(Keypair::new()));

        let _rc_signer = Foo {
            signer: Rc::new(Keypair::new()),
        };
        foo(Rc::new(Keypair::new()));

        let _ref_signer = Foo {
            signer: &Keypair::new(),
        };
        foo(Keypair::new());

        let _box_signer = Foo {
            signer: Box::new(Keypair::new()),
        };
        foo(Box::new(Keypair::new()));

        let _signer = Foo {
            signer: Keypair::new(),
        };
        foo(Keypair::new());
    }

    // PoC: upstream's seed phrase test needs the tiny-bip39 crate, which is not
    // among the crates this fork already uses; it was left out.

    #[test]
    fn test_try_from_bytes() {
        let keypair = Keypair::new();
        let bytes = keypair.to_bytes();
        assert_eq!(Keypair::try_from(&bytes[..]).unwrap(), keypair);

        // wrong length
        assert!(Keypair::try_from(&bytes[..KEYPAIR_LENGTH - 1]).is_err());

        // pubkey half does not match the secret key half
        let mut mismatched = bytes;
        mismatched[KEYPAIR_LENGTH - 1] ^= 1;
        assert!(Keypair::try_from(&mismatched[..]).is_err());

        // first byte of the pubkey half differs, to cover the non-short-circuiting
        // comparison from the other end
        let mut mismatched = bytes;
        mismatched[Keypair::SECRET_KEY_LENGTH] ^= 1;
        assert!(Keypair::try_from(&mismatched[..]).is_err());
    }

    #[test]
    fn test_constant_time_eq() {
        assert!(constant_time_eq(&[], &[]));
        assert!(constant_time_eq(&[1, 2, 3], &[1, 2, 3]));
        assert!(!constant_time_eq(&[1, 2, 3], &[1, 2, 4]));
        assert!(!constant_time_eq(&[1, 2, 3], &[9, 2, 3]));
        assert!(!constant_time_eq(&[1, 2, 3], &[1, 2]));
    }

    #[test]
    fn test_base58() {
        let keypair = keypair_from_seed(&[0u8; 32]).unwrap();
        let as_base58 = keypair.to_base58_string();
        let parsed = Keypair::from_base58_string(&as_base58);
        assert_eq!(keypair, parsed);
    }
}
