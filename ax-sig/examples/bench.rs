//! Measures Ax against the figures in Alpenglow white paper v1.2 (table 13,
//! row w = 32, T = 781: sign 202 us, verify 7.5 us on an Apple M4 Max).
use {
    agave_ax_sig::*,
    std::{hint::black_box, time::Instant},
};

fn main() {
    let seed = [42u8; 32];
    let validator = [1u8; 32];
    let samples = 2_000usize;

    let tweaks: Vec<KeyTweak> = (0..samples)
        .map(|i| KeyTweak::new(&validator, 1, i as u32, 0))
        .collect();
    let messages: Vec<[u8; 40]> = (0..samples)
        .map(|i| {
            let mut m = [0u8; 40];
            m[..8].copy_from_slice(&(i as u64).to_le_bytes());
            m
        })
        .collect();

    let start = Instant::now();
    let public_keys: Vec<Hash24> = tweaks.iter().map(|t| public_key(&seed, t)).collect();
    let keygen = start.elapsed() / samples as u32;

    let start = Instant::now();
    let mut attempts = 0u64;
    let signatures: Vec<Signature> = tweaks
        .iter()
        .zip(&messages)
        .map(|(t, m)| {
            let (signature, tries) = sign(&seed, t, m);
            attempts += tries;
            signature
        })
        .collect();
    let sign_time = start.elapsed() / samples as u32;

    let rounds = 20u32;
    let start = Instant::now();
    for _ in 0..rounds {
        for i in 0..samples {
            assert!(black_box(verify(&public_keys[i], &tweaks[i], &messages[i], &signatures[i])));
        }
    }
    let verify_time = start.elapsed() / (rounds * samples as u32);

    let start = Instant::now();
    for i in 0..1_000 {
        assert!(verify(&public_keys[i], &tweaks[i], &messages[i], &signatures[i]));
    }
    let verify_1000 = start.elapsed();

    println!("Ax (WOTS-TS, w = 32, T = {TARGET_SUM}, {}-bit hashes)", HASH_LEN * 8);
    println!("  signature            {SIGNATURE_LEN} B   (paper: 952 B)");
    println!("  public key           {PUBLIC_KEY_LEN} B    (paper: 24 B)");
    println!("  zero-bit signature   {ZERO_BIT_SIGNATURE_LEN} B    (paper: 24 B)");
    println!("  one-time keygen      {keygen:?}");
    println!(
        "  sign                 {sign_time:?}   (paper: 202 us; mean grinding attempts here: {}, paper: ~2^14)",
        attempts / samples as u64
    );
    println!("  verify               {verify_time:?}   (paper: 7.5 us)");
    println!("  verify 1,000 votes   {verify_1000:?} on one core   (paper: 7.5 ms)");

    let start = Instant::now();
    let epoch = EpochPublicKeys::generate(&seed, &validator, 1, PAPER_EPOCH_SLOTS);
    let epoch_time = start.elapsed();
    let path = epoch.path(123, 0);
    println!("Epoch of {PAPER_EPOCH_SLOTS} slots, {KEYS_PER_SLOT} one-time values per slot");
    println!("  key generation       {epoch_time:?} on all cores");
    println!(
        "  broadcast per epoch  {:.2} MiB per validator   (paper: 5.36 MB)",
        epoch.broadcast_len() as f64 / (1024.0 * 1024.0)
    );
    println!(
        "  Merkle path          {} levels, {} B   (paper: 19 levels)",
        path.len(),
        path.len() * HASH_LEN
    );
    println!(
        "  signature for an outside verifier: {} B (signature + one-time key + path)",
        SIGNATURE_LEN + PUBLIC_KEY_LEN + path.len() * HASH_LEN
    );
    assert!(verify_path(&epoch.root(), 123, 0, epoch.key(123, 0), &path));
}
