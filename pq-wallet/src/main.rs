//! PoC wallet for the post-quantum fork: Falcon-512 keys, hashed addresses,
//! v1 transactions carrying the signature in a witness instruction.
#![allow(clippy::arithmetic_side_effects)]

use {
    agave_pq_auth::{signer::FalconKeypair, SCHEME_FALCON_512},
    base64::{prelude::BASE64_STANDARD, Engine},
    rand_core::OsRng,
    serde_json::{json, Value},
    solana_hash::Hash,
    solana_instruction::Instruction,
    solana_pubkey::Pubkey,
    std::{fs, process::Command, str::FromStr, thread::sleep, time::Duration},
};

const DEFAULT_URL: &str = "http://127.0.0.1:8899";

fn load_keypair(path: &str) -> FalconKeypair {
    let text = fs::read_to_string(path).unwrap_or_else(|e| die(&format!("cannot read {path}: {e}")));
    let value: Value = serde_json::from_str(&text).unwrap_or_else(|e| die(&format!("bad key file: {e}")));
    let field = |name: &str| {
        hex::decode(value[name].as_str().unwrap_or_else(|| die("bad key file")))
            .unwrap_or_else(|_| die("bad key file"))
    };
    FalconKeypair {
        signing_key: field("signing_key"),
        public_key: field("public_key"),
    }
}

fn die(message: &str) -> ! {
    eprintln!("error: {message}");
    std::process::exit(1)
}

/// Builds and signs a v1 transaction with a single Falcon-512 signer.
/// `instructions` must not include the witness instruction.
fn build_signed_transaction(
    keypair: &FalconKeypair,
    instructions: &[Instruction],
    recent_blockhash: Hash,
    tamper: bool,
) -> Vec<u8> {
    let build = if tamper {
        agave_pq_wallet::build_tampered_transaction
    } else {
        agave_pq_wallet::build_transaction
    };
    build(&[keypair], instructions, recent_blockhash, 10_000).unwrap_or_else(|e| die(&e))
}

fn rpc(url: &str, method: &str, params: Value) -> Value {
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string();
    let output = Command::new("curl")
        .args(["-sS", "-m", "20", "-X", "POST", "-H", "content-type: application/json", "-d", &body, url])
        .output()
        .unwrap_or_else(|e| die(&format!("cannot run curl: {e}")));
    if !output.status.success() {
        die(&format!("rpc call failed: {}", String::from_utf8_lossy(&output.stderr)));
    }
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| die(&format!("bad rpc reply: {e}")))
}

fn balance(url: &str, address: &str) -> u64 {
    let reply = rpc(url, "getBalance", json!([address, {"commitment": "processed"}]));
    reply["result"]["value"].as_u64().unwrap_or_else(|| die(&format!("getBalance: {reply}")))
}

fn account_data_at(url: &str, address: &[u8; 32], commitment: &str) -> Option<Vec<u8>> {
    let address = Pubkey::new_from_array(*address).to_string();
    let reply = rpc(
        url,
        "getAccountInfo",
        json!([address, {"encoding": "base64", "commitment": commitment}]),
    );
    BASE64_STANDARD.decode(reply["result"]["value"]["data"][0].as_str()?).ok()
}

fn account_data(url: &str, address: &[u8; 32], slice: Option<(usize, usize)>) -> Option<Vec<u8>> {
    let mut config = json!({"encoding": "base64", "commitment": "finalized"});
    if let Some((offset, length)) = slice {
        config["dataSlice"] = json!({"offset": offset, "length": length});
    }
    let address = Pubkey::new_from_array(*address).to_string();
    let reply = rpc(url, "getAccountInfo", json!([address, config]));
    BASE64_STANDARD.decode(reply["result"]["value"]["data"][0].as_str()?).ok()
}

/// Fetches a finalization proof from a node and checks it the way a party
/// outside the cluster would (white paper v1.2, section 5.7): every vote's
/// one-time signature, every one-time key's Merkle path to the signer's
/// on-chain key root, and the stake behind the votes.
///
/// The stakes and key roots are read from the same node here. A real light
/// client must take them from state it already trusts (for example a
/// checkpoint it verified earlier); a lying node could otherwise invent
/// both the proof and the validator set.
fn verify_finality(url: &str, tamper: bool) {
    use agave_ax_sig::finality;

    let reply = rpc(url, "getFinalizationProof", json!([]));
    let Some(encoded) = reply["result"]["proof"].as_str() else {
        die(&format!("the node has no finalization proof yet: {reply}"))
    };
    let bytes = BASE64_STANDARD.decode(encoded).unwrap_or_else(|_| die("bad proof encoding"));
    let mut proof = finality::FinalizationProof::from_bytes(&bytes)
        .unwrap_or_else(|| die("the proof does not decode"));
    println!(
        "proof for slot {} block {}: {} bytes, {} notarization votes, {} notarization approvals, \
         {} finalization votes",
        proof.slot,
        Pubkey::new_from_array(proof.block_id),
        bytes.len(),
        proof.notarize.len(),
        proof.approvals.len(),
        proof.finalize.len()
    );
    if tamper {
        // Claim the votes were for a different block.
        proof.block_id[0] ^= 1;
        println!("tampered: block id changed to {}", Pubkey::new_from_array(proof.block_id));
    }

    // Who the validators are and what stake each has.
    let reply = rpc(url, "getVoteAccounts", json!([{"commitment": "finalized"}]));
    let mut stakes = std::collections::HashMap::new();
    for list in ["current", "delinquent"] {
        for account in reply["result"][list].as_array().unwrap_or_else(|| die("getVoteAccounts failed")) {
            let vote = Pubkey::from_str(account["votePubkey"].as_str().unwrap_or_default())
                .unwrap_or_else(|_| die("bad vote account in getVoteAccounts"));
            stakes.insert(vote.to_bytes(), account["activatedStake"].as_u64().unwrap_or(0));
        }
    }
    let total_stake: u64 = stakes.values().sum();

    // The key period length, from any signer's first key table; then each
    // signer's key root for the period the proof's slot is in.
    let _ = proof
        .notarize
        .first()
        .or(proof.approvals.first())
        .unwrap_or_else(|| die("the proof has no notarization votes or approvals"));
    let period_slots = account_data(url, &agave_ax_sig::votes::config_address(), Some((16, 4)))
        .and_then(|data| Some(u32::from_le_bytes(data.try_into().ok()?)))
        .filter(|slots| *slots > 0)
        .unwrap_or_else(|| die("cannot read the key period length from chain"));
    let period = proof.slot / u64::from(period_slots);
    let mut roots = std::collections::HashMap::new();
    for signer in proof.notarize.iter().chain(&proof.approvals).chain(&proof.finalize) {
        if roots.contains_key(&signer.validator) {
            continue;
        }
        let root = account_data(url, &finality::key_roots_address(&signer.validator), None)
            .and_then(|data| {
                finality::parse_key_roots(&data)
                    .into_iter()
                    .find(|(entry_period, _)| *entry_period == period)
            })
            .map(|(_, root)| root);
        if let Some(root) = root {
            roots.insert(signer.validator, root);
        }
    }
    println!(
        "{} validators, total stake {total_stake}; key period {period} ({period_slots} slots); \
         {} key roots read from chain",
        stakes.len(),
        roots.len()
    );

    let result = finality::verify(&proof, period_slots, total_stake, |validator| {
        Some((*stakes.get(validator)?, *roots.get(validator)?))
    });
    let percent = |stake: u64| stake as f64 * 100.0 / total_stake.max(1) as f64;
    match result {
        Ok(finality::Finality::Fast { notarize_stake }) => println!(
            "FINAL (fast): notarization votes from {:.1}% of stake, every signature and key path verified",
            percent(notarize_stake)
        ),
        Ok(finality::Finality::Slow { notarize_stake, finalize_stake }) => println!(
            "FINAL: notarization votes from {:.1}% and finalization votes from {:.1}% of stake, \
             every signature and key path verified",
            percent(notarize_stake),
            percent(finalize_stake)
        ),
        Ok(finality::Finality::Compact { approval_stake, finalize_stake }) => println!(
            "FINAL (compact): notarization approvals from {:.1}% and finalization votes from \
             {:.1}% of stake, every signature and key path verified",
            percent(approval_stake),
            percent(finalize_stake)
        ),
        Err(err) => {
            println!("NOT PROVEN: {err:?}");
            std::process::exit(3);
        }
    }
}

/// Sends a signed transaction and waits for it to land. Exits the process
/// with 2 if the RPC node refuses it, 3 if it fails on chain, 4 if it never
/// appears in a block.
fn send_and_confirm(url: &str, wire: &[u8], skip_preflight: bool) {
    match try_send(url, wire, skip_preflight) {
        Ok(slot) => println!("CONFIRMED in slot {slot}"),
        Err((code, message)) => {
            println!("{message}");
            std::process::exit(code);
        }
    }
}

/// Sends a transaction and waits for it. On failure: the exit code the
/// wallet uses for that kind of failure, and what to print.
fn try_send(url: &str, wire: &[u8], skip_preflight: bool) -> Result<u64, (i32, String)> {
    let reply = rpc(
        url,
        "sendTransaction",
        json!([BASE64_STANDARD.encode(wire), {
            "encoding": "base64",
            "skipPreflight": skip_preflight,
            "preflightCommitment": "processed",
        }]),
    );
    let Some(signature) = reply["result"].as_str() else {
        return Err((
            2,
            format!(
                "REJECTED by RPC: {}",
                reply["error"]["message"].as_str().unwrap_or("unknown error")
            ),
        ));
    };
    println!("sent: {signature}");
    for _ in 0..40 {
        sleep(Duration::from_millis(500));
        let status = rpc(url, "getSignatureStatuses", json!([[signature]]));
        let entry = &status["result"]["value"][0];
        if entry.is_null() {
            continue;
        }
        if entry["err"].is_null() {
            return Ok(entry["slot"].as_u64().unwrap_or(0));
        }
        return Err((3, format!("FAILED on chain: {}", entry["err"])));
    }
    Err((4, "NOT LANDED: the transaction never appeared in a block".to_string()))
}

/// Commits the root of a validator's Ax key table for a coming key period
/// with a transaction to the key registry program, signed by the node
/// itself with its Falcon-512 identity key (white paper v1.2, section 5.2: the root "is
/// committed on chain before epoch e starts"). A leader does this itself in
/// the blocks it produces; this is for a validator that leads too rarely.
///
/// `identity_path` and `vote_path` are the validator's identity and
/// authorized voter key pairs; both keys' derived secrets are computed
/// locally and never leave this machine.
fn commit_key_root(
    url: &str,
    identity_path: &str,
    vote_path: &str,
    period: Option<u64>,
    voter_path: Option<String>,
) {
    use {
        agave_ax_sig::{
            finality::{self, registry},
            rotation::{table_root, ROOTS_AHEAD},
            votes::{seed_from_secret, KeyTable, SEED_DERIVE_MESSAGE},
        },
        solana_instruction::AccountMeta,
        solana_signer::Signer,
    };
    let read = |path: &str| {
        solana_keypair::read_keypair_file(path)
            .unwrap_or_else(|e| die(&format!("cannot read key pair {path}: {e}")))
    };
    let (identity, vote) = (read(identity_path), read(vote_path));
    // The one-time keys derive from the authorized voter's secret. That is
    // the vote key pair for a validator made by the test validator or by
    // `register-validator`, and the identity for one made by `solana-genesis`
    // (name it with --voter).
    let voter = voter_path.as_deref().map(read).unwrap_or_else(|| read(vote_path));
    let vote_account = vote.pubkey().to_bytes();
    // A node's identity is the address of its Falcon-512 key, so the node
    // signs this transaction itself, like any account holder.
    let Some(falcon) = identity.falcon() else {
        die("the identity key pair is not a Falcon-512 node identity of this fork")
    };
    let signer = FalconKeypair {
        signing_key: falcon.signing_key_bytes().to_vec(),
        public_key: falcon.public_key().to_vec(),
    };
    assert_eq!(signer.address(), identity.pubkey());
    println!("node {} signs for itself", identity.pubkey());

    let period_slots = account_data(url, &agave_ax_sig::votes::config_address(), Some((16, 4)))
        .and_then(|data| Some(u32::from_le_bytes(data.try_into().ok()?)))
        .filter(|slots| *slots > 0)
        .unwrap_or_else(|| die("this vote account has no key table on chain"));
    let slot = rpc(url, "getSlot", json!([{"commitment": "processed"}]))["result"]
        .as_u64()
        .unwrap_or_else(|| die("getSlot failed"));
    let current = slot / u64::from(period_slots);
    let roots_address = finality::key_roots_address(&vote_account);
    let committed = |period: u64| {
        account_data_at(url, &roots_address, "processed")
            .map(|data| finality::parse_key_roots(&data))
            .unwrap_or_default()
            .into_iter()
            .find(|(entry_period, _)| *entry_period == period)
            .map(|(_, root)| root)
    };
    let Some(period) = period.or_else(|| {
        (current + 1..=current + ROOTS_AHEAD).find(|period| committed(*period).is_none())
    }) else {
        println!(
            "slot {slot} is in key period {current}; roots for the next {ROOTS_AHEAD} periods \
             are already on chain"
        );
        return;
    };
    println!(
        "slot {slot} is in key period {current} ({period_slots} slots each); generating the key \
         table for period {period}"
    );
    let seed = seed_from_secret(&*voter.derive_secret(SEED_DERIVE_MESSAGE));
    let root = table_root(&KeyTable::generate(&seed, &vote_account, period, period_slots));

    let program = Pubkey::from_str("AxKeys1111111111111111111111111111111111111").unwrap();
    let instruction = Instruction::new_with_bytes(
        program,
        &registry::encode(&registry::Instruction::CommitKeyRoot { period, root }),
        vec![
            AccountMeta::new_readonly(signer.address(), true),
            AccountMeta::new(Pubkey::new_from_array(roots_address), false),
            AccountMeta::new_readonly(vote.pubkey(), false),
            AccountMeta::new_readonly(
                Pubkey::new_from_array(agave_ax_sig::votes::config_address()),
                false,
            ),
        ],
    );
    let reply = rpc(url, "getLatestBlockhash", json!([{"commitment": "processed"}]));
    let blockhash = reply["result"]["value"]["blockhash"]
        .as_str()
        .and_then(|s| Hash::from_str(s).ok())
        .unwrap_or_else(|| die(&format!("getLatestBlockhash: {reply}")));
    let wire = build_signed_transaction(&signer, &[instruction], blockhash, false);
    send_and_confirm(url, &wire, false);
    if committed(period) == Some(root) {
        println!("key root for period {period} is on chain");
    } else {
        println!("the transaction landed but the root for period {period} is not on chain");
        std::process::exit(3);
    }
}

fn latest_blockhash(url: &str) -> Hash {
    let reply = rpc(url, "getLatestBlockhash", json!([{"commitment": "processed"}]));
    reply["result"]["value"]["blockhash"]
        .as_str()
        .and_then(|s| Hash::from_str(s).ok())
        .unwrap_or_else(|| die(&format!("getLatestBlockhash: {reply}")))
}

fn account_exists(url: &str, address: &Pubkey) -> bool {
    let reply = rpc(
        url,
        "getAccountInfo",
        json!([address.to_string(), {"encoding": "base64", "commitment": "processed", "dataSlice": {"offset": 0, "length": 0}}]),
    );
    !reply["result"]["value"].is_null()
}

fn rent_exempt_minimum(url: &str, bytes: usize) -> u64 {
    rpc(url, "getMinimumBalanceForRentExemption", json!([bytes]))["result"]
        .as_u64()
        .unwrap_or_else(|| die("getMinimumBalanceForRentExemption failed"))
}

/// Puts a validator that was not in genesis on the chain: its vote account
/// (with the tag where upstream has a BLS key), its key roots account with
/// the roots of the next key periods, and a stake account delegated to it.
/// The node pays and signs everything, with the vote or stake key as second
/// signer where an account is created. Steps already done are skipped, so
/// the command can be run again.
///
/// After this the validator is started with the same three key files. It
/// counts in consensus once its stake is active (an epoch boundary later,
/// two for the leader schedule), and other validators can check its votes
/// from the first key period it committed a root for. Until it leads blocks
/// itself, `commit-key-root` must be run again before those roots run out.
fn register_validator(
    url: &str,
    identity_path: &str,
    vote_path: &str,
    stake_path: &str,
    stake_lamports: u64,
    vote_lamports: u64,
) {
    use {
        agave_ax_sig::{
            finality,
            rotation::{table_root, ROOTS_AHEAD},
            votes::{seed_from_secret, KeyTable, SEED_DERIVE_MESSAGE},
        },
        agave_pq_wallet::{falcon_signer, registration},
        solana_signer::Signer,
    };
    let read = |path: &str| {
        let keypair = solana_keypair::read_keypair_file(path)
            .unwrap_or_else(|e| die(&format!("cannot read key pair {path}: {e}")));
        let signer = falcon_signer(&keypair)
            .unwrap_or_else(|| die(&format!("{path} is not a Falcon-512 key pair of this fork")));
        (keypair, signer)
    };
    let (identity, node_signer) = read(identity_path);
    let (vote, vote_signer) = read(vote_path);
    let (stake, stake_signer) = read(stake_path);
    let (node, vote_address, stake_address) = (identity.pubkey(), vote.pubkey(), stake.pubkey());
    println!("node {node}, vote account {vote_address}, stake account {stake_address}");
    let send = |what: &str, wire: Result<Vec<u8>, String>| {
        let wire = wire.unwrap_or_else(|e| die(&e));
        println!("{what}: transaction of {} bytes", wire.len());
        send_and_confirm(url, &wire, false);
    };

    if account_exists(url, &vote_address) {
        println!("vote account: already on chain");
    } else {
        send(
            "vote account",
            agave_pq_wallet::build_transaction(
                &[&node_signer, &vote_signer],
                &registration::create_vote_account(&node, &vote_address, vote_lamports),
                latest_blockhash(url),
                registration::VOTE_ACCOUNT_COMPUTE_UNITS,
            ),
        );
    }

    let roots_address = registration::key_roots_address(&vote_address);
    if account_exists(url, &roots_address) {
        println!("key roots account: already on chain");
    } else {
        send(
            "key roots account",
            agave_pq_wallet::build_transaction(
                &[&node_signer, &vote_signer],
                &registration::create_key_roots_account(
                    &node,
                    &vote_address,
                    rent_exempt_minimum(url, finality::KEY_ROOTS_ACCOUNT_LEN),
                ),
                latest_blockhash(url),
                10_000,
            ),
        );
    }

    // Roots of the coming key periods. The tables are generated from the
    // voter's secret, here and again by the validator itself.
    let vote_bytes = vote_address.to_bytes();
    let period_slots = key_period_slots(url, &vote_bytes);
    let slot = rpc(url, "getSlot", json!([{"commitment": "processed"}]))["result"]
        .as_u64()
        .unwrap_or_else(|| die("getSlot failed"));
    let current = slot / u64::from(period_slots);
    let on_chain: Vec<u64> = account_data_at(url, &roots_address.to_bytes(), "processed")
        .map(|data| finality::parse_key_roots(&data))
        .unwrap_or_default()
        .into_iter()
        .map(|(period, _)| period)
        .collect();
    let seed = seed_from_secret(&*vote.derive_secret(SEED_DERIVE_MESSAGE));
    let missing: Vec<u64> = (current + 1..=current + ROOTS_AHEAD)
        .filter(|period| !on_chain.contains(period))
        .collect();
    if missing.is_empty() {
        println!("key roots: periods {} to {} already on chain", current + 1, current + ROOTS_AHEAD);
    } else {
        println!(
            "key roots: slot {slot} is in key period {current} ({period_slots} slots each); \
             generating the tables of periods {missing:?}"
        );
        let instructions: Vec<_> = missing
            .iter()
            .map(|period| {
                let root =
                    table_root(&KeyTable::generate(&seed, &vote_bytes, *period, period_slots));
                registration::commit_key_root(&node, &vote_address, *period, root)
            })
            .collect();
        send(
            "key roots",
            agave_pq_wallet::build_transaction(
                &[&node_signer],
                &instructions,
                latest_blockhash(url),
                20_000,
            ),
        );
    }

    if account_exists(url, &stake_address) {
        println!("stake account: already on chain");
    } else {
        send(
            "stake account",
            agave_pq_wallet::build_transaction_with_limits(
                &[&node_signer, &stake_signer],
                &registration::create_stake(&node, &stake_address, &vote_address, stake_lamports),
                latest_blockhash(url),
                registration::STAKE_COMPUTE_UNITS,
                registration::STAKE_LOADED_BYTES,
            ),
        );
    }
    println!("registered; start the validator with these key files");
}

/// Load generator: signs `count` Falcon transfers and sends them over
/// `threads` connections, then reports how many landed and how fast.
///
/// The transfers go from the given key to a fresh account (funded first so
/// that it exists) and differ in their amount, 1 to `count` lamports, so
/// each is a distinct transaction. They are sent through the node's RPC
/// without preflight, which forwards them to the leader; with `tps` above
/// zero the sends are paced at that rate (a node drops what it is sent
/// faster than it can pass on). The landed count
/// is the chain's transaction counter; nothing else may send transactions
/// during the run.
fn bench_transfers(url: &str, keyfile: &str, count: usize, threads: usize, tps: usize) {
    use {
        solana_rpc_client::rpc_client::RpcClient,
        solana_rpc_client_api::request::RpcRequest,
        std::{
            sync::{
                atomic::{AtomicUsize, Ordering},
                Arc,
            },
            time::Instant,
        },
    };
    let keypair = Arc::new(load_keypair(keyfile));
    let destination = FalconKeypair::generate(&mut OsRng).address();
    let threads = threads.clamp(1, 64);
    // The destination must exist with a rent-exempt balance.
    let fund = solana_system_interface::instruction::transfer(
        &keypair.address(),
        &destination,
        rent_exempt_minimum(url, 0).max(1_000_000),
    );
    send_and_confirm(
        url,
        &build_signed_transaction(&keypair, &[fund], latest_blockhash(url), false),
        false,
    );
    let funded = balance(url, &destination.to_string());
    let transaction_count = |commitment: &str| {
        rpc(url, "getTransactionCount", json!([{"commitment": commitment}]))["result"]
            .as_u64()
            .unwrap_or_else(|| die("getTransactionCount failed"))
    };

    // Sign everything first: signing is the client's cost, not the chain's.
    let blockhash = latest_blockhash(url);
    let started = Instant::now();
    let next = Arc::new(AtomicUsize::new(0));
    let signed: Vec<Vec<u8>> = {
        let workers: Vec<_> = (0..threads)
            .map(|_| {
                let (keypair, next, blockhash) = (keypair.clone(), next.clone(), blockhash.clone());
                std::thread::spawn(move || {
                    let mut out = Vec::new();
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        if i >= count {
                            return out;
                        }
                        let transfer = solana_system_interface::instruction::transfer(
                            &keypair.address(),
                            &destination,
                            i as u64 + 1,
                        );
                        out.push(build_signed_transaction(
                            &keypair,
                            &[transfer],
                            blockhash.clone(),
                            false,
                        ));
                    }
                })
            })
            .collect();
        workers.into_iter().flat_map(|worker| worker.join().unwrap()).collect()
    };
    let signing = started.elapsed().as_secs_f64();
    println!(
        "signed {count} transfers of {} bytes in {signing:.2} s ({:.0} per second on {threads} \
         threads)",
        signed[0].len(),
        count as f64 / signing
    );

    let before = transaction_count("processed");
    let signed = Arc::new(signed);
    let next = Arc::new(AtomicUsize::new(0));
    let refused = Arc::new(AtomicUsize::new(0));
    let started = Instant::now();
    let workers: Vec<_> = (0..threads)
        .map(|_| {
            let (signed, next, refused, url) =
                (signed.clone(), next.clone(), refused.clone(), url.to_string());
            std::thread::spawn(move || {
                let client = RpcClient::new(url);
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(wire) = signed.get(i) else {
                        return;
                    };
                    // Pace the sends when a rate was asked for.
                    if tps > 0 {
                        let due = Duration::from_secs_f64(i as f64 / tps as f64);
                        if let Some(wait) = due.checked_sub(started.elapsed()) {
                            sleep(wait);
                        }
                    }
                    let sent: Result<String, _> = client.send(
                        RpcRequest::SendTransaction,
                        json!([BASE64_STANDARD.encode(wire), {
                            "encoding": "base64",
                            "skipPreflight": true,
                            "maxRetries": 0,
                        }]),
                    );
                    if sent.is_err() {
                        refused.fetch_add(1, Ordering::Relaxed);
                    }
                }
            })
        })
        .collect();
    for worker in workers {
        worker.join().unwrap();
    }
    let sending = started.elapsed().as_secs_f64();
    println!(
        "sent in {sending:.2} s ({:.0} per second), {} refused by the RPC",
        count as f64 / sending,
        refused.load(Ordering::Relaxed)
    );

    // Wait until the counter stops moving.
    let (mut landed, mut last_change, mut landed_at) = (0u64, Instant::now(), sending);
    while landed < count as u64 && last_change.elapsed() < Duration::from_secs(8) {
        sleep(Duration::from_millis(100));
        let now = transaction_count("processed").saturating_sub(before);
        if now != landed {
            landed = now;
            last_change = Instant::now();
            landed_at = started.elapsed().as_secs_f64();
        }
    }
    println!(
        "landed {landed} of {count} in {landed_at:.2} s from the first send: {:.0} transactions \
         per second",
        landed as f64 / landed_at
    );
    let finalized_deadline = Instant::now() + Duration::from_secs(20);
    while transaction_count("finalized") < before + landed && Instant::now() < finalized_deadline {
        sleep(Duration::from_millis(50));
    }
    let finalized = transaction_count("finalized").saturating_sub(before).min(landed);
    if landed == count as u64 {
        // (When some never land, the wait for stragglers above hides this.)
        println!(
            "finalized: {finalized} of them, {:.2} s after the last one landed",
            (started.elapsed().as_secs_f64() - landed_at).max(0.0)
        );
    } else {
        println!("finalized: {finalized} of them");
    }
    // The counter also counts transactions that failed. The transfers were
    // of 1 to `count` lamports, so what arrived says whether all succeeded.
    let expected = (count as u64) * (count as u64 + 1) / 2;
    let arrived = balance(url, &destination.to_string()).saturating_sub(funded);
    if landed == count as u64 {
        println!(
            "the destination received {arrived} of {expected} lamports{}",
            if arrived == expected { ": every transfer succeeded" } else { ": SOME TRANSFERS FAILED" }
        );
    } else {
        println!(
            "{} transfers never reached a block (dropped on the way in); the destination \
             received {arrived} lamports",
            count as u64 - landed
        );
    }
}

const KEY_REGISTRY: &str = "AxKeys1111111111111111111111111111111111111";

/// One entry of a `solana-genesis --primordial-accounts-file`.
fn genesis_yaml_entry(address: &[u8; 32], owner: &str, data: &[u8]) -> String {
    // Rent exemption at the default rate, as the genesis tool assumes.
    let balance = (128 + data.len() as u64) * 6_960;
    let data = if data.is_empty() {
        "~".to_string()
    } else {
        BASE64_STANDARD.encode(data)
    };
    format!(
        "{}:\n  balance: {balance}\n  owner: {owner}\n  data: \"{data}\"\n  executable: false\n",
        Pubkey::new_from_array(*address)
    )
}

/// Writes the accounts a validator contributes to a genesis made with
/// `solana-genesis`: its first key table and its key roots. They are public;
/// the validator's secrets stay on its machine. `voter` is the key pair the
/// validator will vote with (its identity, for `solana-genesis`).
fn genesis_keys(voter_path: &str, vote_account: &str, period_slots: u32, out: &str) {
    use {
        agave_ax_sig::{
            finality,
            rotation::{table_root, ROOTS_AHEAD},
            votes::{
                key_table_address, seed_from_secret, VoteSigner, DEFAULT_KEY_TABLE_SLOTS,
                SEED_DERIVE_MESSAGE,
            },
        },
        solana_signer::Signer,
    };
    let voter = solana_keypair::read_keypair_file(voter_path)
        .unwrap_or_else(|e| die(&format!("cannot read key pair {voter_path}: {e}")));
    if !voter.is_falcon() {
        die("the voter key pair is not a Falcon-512 key pair of this fork");
    }
    let vote_account = Pubkey::from_str(vote_account)
        .or_else(|_| solana_keypair::read_keypair_file(vote_account).map(|k| k.pubkey()))
        .unwrap_or_else(|_| die("the vote account is neither an address nor a key pair file"))
        .to_bytes();
    let seed = seed_from_secret(&*voter.derive_secret(SEED_DERIVE_MESSAGE));
    let signer = VoteSigner::new(seed, vote_account, period_slots);
    // As the test genesis does: the whole first table, its root, and the
    // roots of the next periods (one for the paper's period length, up to
    // four for short test periods). Later roots are committed in blocks.
    let later = u64::from(DEFAULT_KEY_TABLE_SLOTS / period_slots).clamp(1, ROOTS_AHEAD);
    let first_table = signer.key_table(0);
    let mut roots = vec![(0u64, table_root(&first_table))];
    roots.extend((1..=later).map(|period| (period, table_root(&signer.key_table(period)))));
    let yaml = [
        genesis_yaml_entry(&key_table_address(&vote_account), KEY_REGISTRY, &first_table.to_bytes()),
        genesis_yaml_entry(
            &finality::key_roots_address(&vote_account),
            KEY_REGISTRY,
            &finality::key_roots_data(&roots),
        ),
    ]
    .concat();
    fs::write(out, yaml).unwrap_or_else(|e| die(&format!("cannot write {out}: {e}")));
    println!(
        "key accounts of vote account {} for {period_slots}-slot key periods (periods 0 to {later}) \
         written to {out}",
        Pubkey::new_from_array(vote_account)
    );
}

/// Writes the accounts every chain of this fork needs once: the key config
/// (key period length) and the slashing ledger; and one funded account per
/// `ADDRESS=LAMPORTS` given.
fn genesis_common(period_slots: u32, funded: &[String], out: &str) {
    use agave_ax_sig::{finality::slashing, votes};
    let mut yaml = [
        genesis_yaml_entry(&votes::config_address(), KEY_REGISTRY, &votes::table_header(period_slots)),
        genesis_yaml_entry(
            &slashing::ledger_address(),
            KEY_REGISTRY,
            &slashing::Ledger::default().to_bytes(),
        ),
    ]
    .concat();
    for entry in funded {
        let (address, lamports) = entry
            .split_once('=')
            .and_then(|(address, lamports)| {
                Some((Pubkey::from_str(address).ok()?, lamports.parse::<u64>().ok()?))
            })
            .unwrap_or_else(|| die("--fund takes ADDRESS=LAMPORTS"));
        yaml.push_str(&format!(
            "{address}:\n  balance: {lamports}\n  owner: 11111111111111111111111111111111\n  \
             data: \"~\"\n  executable: false\n"
        ));
    }
    fs::write(out, yaml).unwrap_or_else(|e| die(&format!("cannot write {out}: {e}")));
    println!("key config ({period_slots}-slot key periods), slashing ledger and {} funded account(s) written to {out}", funded.len());
}

/// Fetches the equivocation proofs a node holds and checks each one against
/// the accused validator's on-chain key root (white paper v1.2, definition
/// 53). As with `verify-finality`, the key roots are read from the same
/// node; a real verifier must take them from state it trusts.
fn verify_equivocation(url: &str) {
    use agave_ax_sig::finality;

    let reply = rpc(url, "getEquivocationProofs", json!([]));
    let Some(entries) = reply["result"].as_array() else {
        die(&format!("getEquivocationProofs failed: {reply}"))
    };
    if entries.is_empty() {
        println!("the node holds no equivocation proofs");
        return;
    }
    let mut all_valid = true;
    for entry in entries {
        let bytes = entry["proof"]
            .as_str()
            .and_then(|encoded| BASE64_STANDARD.decode(encoded).ok())
            .unwrap_or_else(|| die("bad proof encoding"));
        let proof = finality::EquivocationProof::from_bytes(&bytes)
            .unwrap_or_else(|| die("a proof does not decode"));
        let validator = proof.validator();
        let period_slots = account_data(url, &agave_ax_sig::votes::config_address(), Some((16, 4)))
            .and_then(|data| Some(u32::from_le_bytes(data.try_into().ok()?)))
            .filter(|slots| *slots > 0)
            .unwrap_or_else(|| die("cannot read the key period length from chain"));
        let period = proof.slot / u64::from(period_slots);
        let root = account_data(url, &finality::key_roots_address(&validator), None).and_then(
            |data| {
                finality::parse_key_roots(&data)
                    .into_iter()
                    .find(|(entry_period, _)| *entry_period == period)
            },
        );
        let verdict = match root {
            Some((_, root)) => match finality::verify_equivocation(&proof, period_slots, &root) {
                Ok(()) => "PROVEN: both votes carry this validator's one-time signature".to_string(),
                Err(err) => {
                    all_valid = false;
                    format!("NOT PROVEN: {err:?}")
                }
            },
            None => {
                all_valid = false;
                "NOT PROVEN: no key root on chain for that key period any more".to_string()
            }
        };
        println!(
            "slot {} validator {} blocks {} and {}: {verdict}",
            proof.slot,
            Pubkey::new_from_array(validator),
            Pubkey::new_from_array(proof.first.0),
            Pubkey::new_from_array(proof.second.0),
        );
    }
    if !all_valid {
        std::process::exit(3);
    }
}

fn key_period_slots(url: &str, _vote_account: &[u8; 32]) -> u32 {
    account_data(url, &agave_ax_sig::votes::config_address(), Some((16, 4)))
        .and_then(|data| Some(u32::from_le_bytes(data.try_into().ok()?)))
        .filter(|slots| *slots > 0)
        .unwrap_or_else(|| die("cannot read the key period length from chain"))
}

fn slashing_ledger(url: &str) -> agave_ax_sig::finality::slashing::Ledger {
    use agave_ax_sig::finality::slashing;
    account_data_at(url, &slashing::ledger_address(), "processed")
        .and_then(|data| slashing::Ledger::from_bytes(&data))
        .unwrap_or_else(|| die("this chain has no slashing ledger account"))
}

fn print_slashing_ledger(url: &str) {
    let ledger = slashing_ledger(url);
    println!(
        "slashing ledger: {} offense(s) awaiting the epoch boundary, {} single vote(s) held",
        ledger.offenses.len(),
        ledger.pending.len()
    );
    for offense in &ledger.offenses {
        println!(
            "  offense: validator {} committed to two blocks in slot {} (reported in epoch {})",
            Pubkey::new_from_array(offense.validator),
            offense.slot,
            offense.reported_epoch
        );
    }
}

/// Prints the stake accounts delegated to a vote account and the total
/// supply, so that a slashing can be seen from outside.
fn print_stake(url: &str, vote_path: &str) {
    use solana_signer::Signer;
    let vote = solana_keypair::read_keypair_file(vote_path)
        .unwrap_or_else(|e| die(&format!("cannot read key pair {vote_path}: {e}")))
        .pubkey();
    // Stake account layout: 4-byte tag, 120 bytes of authorities and
    // lockup, then the delegation: voter (32 bytes), stake (8 bytes).
    let reply = rpc(
        url,
        "getProgramAccounts",
        json!(["Stake11111111111111111111111111111111111111", {
            "encoding": "base64",
            "commitment": "processed",
            "filters": [{"memcmp": {"offset": 124, "bytes": vote.to_string()}}],
        }]),
    );
    let Some(accounts) = reply["result"].as_array() else {
        die(&format!("getProgramAccounts failed: {reply}"))
    };
    let epoch = rpc(url, "getEpochInfo", json!([{"commitment": "processed"}]));
    println!(
        "epoch {}, slot {}: stake delegated to validator {vote}",
        epoch["result"]["epoch"], epoch["result"]["absoluteSlot"]
    );
    for entry in accounts {
        let data = entry["account"]["data"][0]
            .as_str()
            .and_then(|encoded| BASE64_STANDARD.decode(encoded).ok())
            .unwrap_or_default();
        let delegated = data
            .get(156..164)
            .map(|bytes| u64::from_le_bytes(bytes.try_into().unwrap()))
            .unwrap_or(0);
        println!(
            "  stake account {}: {} lamports, {} delegated",
            entry["pubkey"].as_str().unwrap_or("?"),
            entry["account"]["lamports"],
            delegated
        );
    }
    let supply = rpc(url, "getSupply", json!([{"commitment": "processed"}]));
    println!("  total supply: {} lamports", supply["result"]["value"]["total"]);
}

/// Test tool: makes a validator commit to two blocks in one slot, with its
/// own keys, the way a cheating operator's software would, and writes the
/// equivocation proof to a file. The votes are not sent anywhere.
fn make_equivocation(url: &str, vote_path: &str, slot: Option<u64>, out: &str) {
    use {
        agave_ax_sig::{
            finality::{self, SignerProof},
            rotation::KeyTree,
            votes::{seed_from_secret, VoteKind, VoteSigner, SEED_DERIVE_MESSAGE},
        },
        solana_signer::Signer,
    };
    let vote = solana_keypair::read_keypair_file(vote_path)
        .unwrap_or_else(|e| die(&format!("cannot read key pair {vote_path}: {e}")));
    let vote_account = vote.pubkey().to_bytes();
    let period_slots = key_period_slots(url, &vote_account);
    let slot = slot.unwrap_or_else(|| {
        rpc(url, "getSlot", json!([{"commitment": "finalized"}]))["result"]
            .as_u64()
            .unwrap_or_else(|| die("getSlot failed"))
    });
    let shred_version = rpc(url, "getClusterNodes", json!([]))["result"][0]["shredVersion"]
        .as_u64()
        .unwrap_or_else(|| die("cannot read the shred version")) as u16;
    let seed = seed_from_secret(&*vote.derive_secret(SEED_DERIVE_MESSAGE));
    let sign = |block_id: [u8; 32]| {
        // A fresh signer per vote: an honest one refuses to use a slot's
        // one-time key twice.
        let signer = VoteSigner::new(seed, vote_account, period_slots);
        let message = finality::notarize_message(slot, &block_id, shred_version);
        let proof = signer
            .sign_vote(VoteKind::Notarize, slot, &message)
            .unwrap_or_else(|e| die(&format!("cannot sign: {e:?}")));
        let table = signer.key_table(slot / u64::from(period_slots));
        let (key, path) = KeyTree::build(&table)
            .key_proof(&table, (slot % u64::from(period_slots)) as u32, proof[0])
            .unwrap_or_else(|| die("cannot build the key proof"));
        (block_id, SignerProof { validator: vote_account, proof, key, path })
    };
    let proof = finality::EquivocationProof {
        slot,
        shred_version,
        first: sign([0xa1; 32]),
        second: sign([0xb2; 32]),
    };
    fs::write(out, BASE64_STANDARD.encode(proof.to_bytes()))
        .unwrap_or_else(|e| die(&format!("cannot write {out}: {e}")));
    println!(
        "validator {} signed two different blocks for slot {slot}; proof written to {out}",
        vote.pubkey()
    );
}

/// Puts equivocation proofs on chain: each proof's two votes, one per
/// transaction, to the key registry program. Anyone may do this. The
/// proofs come from a file or from the node (`getEquivocationProofs`).
/// The stake is taken at the next epoch boundary.
fn report_equivocation(url: &str, reporter_path: &str, proof_file: Option<String>, tamper: bool) {
    use {
        agave_ax_sig::finality::{self, registry, slashing},
        solana_instruction::AccountMeta,
    };
    let reporter = load_keypair(reporter_path);
    let proofs: Vec<Vec<u8>> = match proof_file {
        Some(path) => {
            let text = fs::read_to_string(&path)
                .unwrap_or_else(|e| die(&format!("cannot read {path}: {e}")));
            vec![BASE64_STANDARD.decode(text.trim()).unwrap_or_else(|_| die("bad proof file"))]
        }
        None => {
            let reply = rpc(url, "getEquivocationProofs", json!([]));
            let Some(entries) = reply["result"].as_array() else {
                die(&format!("getEquivocationProofs failed: {reply}"))
            };
            entries
                .iter()
                .map(|entry| {
                    entry["proof"]
                        .as_str()
                        .and_then(|encoded| BASE64_STANDARD.decode(encoded).ok())
                        .unwrap_or_else(|| die("bad proof encoding"))
                })
                .collect()
        }
    };
    if proofs.is_empty() {
        println!("the node holds no equivocation proofs; nothing to report");
        return;
    }
    let program = Pubkey::from_str("AxKeys1111111111111111111111111111111111111").unwrap();
    let mut failed = false;
    for bytes in proofs {
        let proof = finality::EquivocationProof::from_bytes(&bytes)
            .unwrap_or_else(|| die("a proof does not decode"));
        let validator = proof.validator();
        println!(
            "slot {} validator {}: reporting its two votes",
            proof.slot,
            Pubkey::new_from_array(validator)
        );
        for (block_id, signer) in [&proof.first, &proof.second] {
            let mut signer = signer.clone();
            if tamper {
                // A vote the validator never cast.
                let last = signer.proof.len() - 1;
                signer.proof[last] ^= 1;
            }
            let instruction = Instruction::new_with_bytes(
                program,
                &registry::encode(&registry::Instruction::ReportNotarization {
                    slot: proof.slot,
                    shred_version: proof.shred_version,
                    block_id: *block_id,
                    signer: slashing::encode_signer(&signer),
                }),
                vec![
                    AccountMeta::new_readonly(reporter.address(), true),
                    AccountMeta::new(Pubkey::new_from_array(slashing::ledger_address()), false),
                    AccountMeta::new_readonly(Pubkey::new_from_array(validator), false),
                    AccountMeta::new_readonly(
                        Pubkey::new_from_array(finality::key_roots_address(&validator)),
                        false,
                    ),
                    AccountMeta::new_readonly(
                        Pubkey::new_from_array(agave_ax_sig::votes::config_address()),
                        false,
                    ),
                ],
            );
            let reply = rpc(url, "getLatestBlockhash", json!([{"commitment": "processed"}]));
            let blockhash = reply["result"]["value"]["blockhash"]
                .as_str()
                .and_then(|s| Hash::from_str(s).ok())
                .unwrap_or_else(|| die(&format!("getLatestBlockhash: {reply}")));
            let wire = build_signed_transaction(&reporter, &[instruction], blockhash, false);
            let block = Pubkey::new_from_array(*block_id);
            match try_send(url, &wire, false) {
                Ok(slot) => println!(
                    "  vote for block {block}: on record (transaction of {} bytes, slot {slot})",
                    wire.len()
                ),
                // The program's "nothing new" error.
                Err((_, message)) if message.contains("custom program error: 0x2") => {
                    println!("  vote for block {block}: already on record")
                }
                Err((_, message)) => {
                    failed = true;
                    println!("  vote for block {block}: {message}")
                }
            }
        }
    }
    print_slashing_ledger(url);
    if failed {
        std::process::exit(3);
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let flag = |name: &str| args.iter().any(|a| a == name);
    let option = |name: &str| {
        args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
    };
    let url = option("--url").unwrap_or_else(|| DEFAULT_URL.to_string());
    let positional: Vec<&String> = {
        let mut out = vec![];
        let mut skip = false;
        for a in &args {
            if skip { skip = false; continue; }
            if [
                "--url", "--period", "--slot", "--out", "--proof-file", "--stake", "--vote-lamports",
                "--count", "--threads", "--voter", "--key-period-slots", "--fund", "--tps",
            ]
                .contains(&a.as_str())
            {
                skip = true;
                continue;
            }
            if a.starts_with("--") { continue; }
            out.push(a);
        }
        out
    };

    match positional.first().map(|s| s.as_str()) {
        Some("keygen") => {
            let path = positional.get(1).unwrap_or_else(|| die("usage: keygen <keyfile>"));
            let keypair = FalconKeypair::generate(&mut OsRng);
            let value = json!({
                "scheme": "falcon-512",
                "address": keypair.address().to_string(),
                "public_key": hex::encode(&keypair.public_key),
                "signing_key": hex::encode(&keypair.signing_key),
            });
            fs::write(path, serde_json::to_string_pretty(&value).unwrap()).unwrap();
            println!("{}", keypair.address());
        }
        // A node identity: a Falcon-512 key pair in the 64-byte key file
        // format validators read (secret bytes, then the address).
        Some("node-keygen") => {
            use solana_signer::Signer;
            let path = positional.get(1).unwrap_or_else(|| die("usage: node-keygen <keyfile>"));
            let keypair = solana_keypair::Keypair::new_falcon();
            solana_keypair::write_keypair_file(&keypair, path)
                .unwrap_or_else(|e| die(&format!("cannot write {path}: {e}")));
            println!("{}", keypair.pubkey());
        }
        Some("address") => {
            let path = positional.get(1).unwrap_or_else(|| die("usage: address <keyfile>"));
            println!("{}", load_keypair(path).address());
        }
        Some("genesis-account") => {
            // Account file for `solana-test-validator --account <address> <file>`.
            let (Some(path), Some(lamports), Some(out)) =
                (positional.get(1), positional.get(2), positional.get(3))
            else {
                die("usage: genesis-account <keyfile> <lamports> <out.json>")
            };
            let address = load_keypair(path).address();
            let lamports: u64 = lamports.parse().unwrap_or_else(|_| die("bad lamports"));
            let value = json!({
                "pubkey": address.to_string(),
                "account": {
                    "lamports": lamports,
                    "data": ["", "base64"],
                    "owner": "11111111111111111111111111111111",
                    "executable": false,
                    "rentEpoch": 0,
                    "space": 0
                }
            });
            fs::write(out, value.to_string()).unwrap();
            println!("{address}");
        }
        Some("balance") => {
            let address = positional.get(1).unwrap_or_else(|| die("usage: balance <address>"));
            println!("{}", balance(&url, address));
        }
        Some("transfer") => {
            let (Some(path), Some(to), Some(lamports)) =
                (positional.get(1), positional.get(2), positional.get(3))
            else {
                die("usage: transfer <keyfile> <to-address> <lamports> [--url URL] [--tamper] [--skip-preflight]")
            };
            let keypair = load_keypair(path);
            let to = Pubkey::from_str(to).unwrap_or_else(|_| die("bad destination address"));
            let lamports: u64 = lamports.parse().unwrap_or_else(|_| die("bad lamports"));

            let reply = rpc(&url, "getLatestBlockhash", json!([{"commitment": "processed"}]));
            let blockhash = reply["result"]["value"]["blockhash"]
                .as_str()
                .and_then(|s| Hash::from_str(s).ok())
                .unwrap_or_else(|| die(&format!("getLatestBlockhash: {reply}")));

            let transfer = solana_system_interface::instruction::transfer(&keypair.address(), &to, lamports);
            let wire = build_signed_transaction(&keypair, &[transfer], blockhash, flag("--tamper"));
            println!("transaction size: {} bytes (Falcon-512 signature: 666, public key: 897)", wire.len());

            send_and_confirm(&url, &wire, flag("--skip-preflight"));
        }
        Some("verify-finality") => verify_finality(&url, flag("--tamper")),
        Some("verify-equivocation") => verify_equivocation(&url),
        Some("commit-key-root") => {
            let (Some(identity), Some(vote)) = (positional.get(1), positional.get(2)) else {
                die("usage: commit-key-root <identity-keypair.json> <vote-keypair.json> [--period N] [--url URL]")
            };
            let period = option("--period").map(|p| p.parse().unwrap_or_else(|_| die("bad period")));
            commit_key_root(&url, identity, vote, period, option("--voter"));
        }
        Some("make-equivocation") => {
            let (Some(vote), Some(out)) = (positional.get(1), option("--out")) else {
                die("usage: make-equivocation <vote-keypair.json> --out <file> [--slot N] [--url URL]")
            };
            let slot = option("--slot").map(|s| s.parse().unwrap_or_else(|_| die("bad slot")));
            make_equivocation(&url, vote, slot, &out);
        }
        Some("report-equivocation") => {
            let Some(reporter) = positional.get(1) else {
                die("usage: report-equivocation <keyfile> [--proof-file FILE] [--url URL] [--tamper]")
            };
            report_equivocation(&url, reporter, option("--proof-file"), flag("--tamper"));
        }
        Some("register-validator") => {
            let (Some(identity), Some(vote), Some(stake)) =
                (positional.get(1), positional.get(2), positional.get(3))
            else {
                die("usage: register-validator <identity-keypair.json> <vote-keypair.json> \
                     <stake-keypair.json> --stake LAMPORTS [--vote-lamports LAMPORTS] [--url URL]")
            };
            let lamports = |name: &str| {
                option(name).map(|v| v.parse::<u64>().unwrap_or_else(|_| die("bad lamports")))
            };
            let stake_lamports = lamports("--stake").unwrap_or_else(|| die("--stake is required"));
            let vote_lamports = lamports("--vote-lamports").unwrap_or(50_000_000_000);
            register_validator(&url, identity, vote, stake, stake_lamports, vote_lamports);
        }
        Some("bench-transfers") => {
            let Some(keyfile) = positional.get(1) else {
                die("usage: bench-transfers <keyfile> [--count N] [--threads T] [--tps RATE] [--url URL]")
            };
            let number = |name: &str, default: usize| {
                option(name)
                    .map(|v| v.parse::<usize>().unwrap_or_else(|_| die("bad number")))
                    .unwrap_or(default)
            };
            bench_transfers(
                &url,
                keyfile,
                number("--count", 1_000),
                number("--threads", 8),
                number("--tps", 0),
            );
        }
        Some("genesis-keys") => {
            let (Some(voter), Some(vote), Some(out)) =
                (positional.get(1), positional.get(2), option("--out"))
            else {
                die("usage: genesis-keys <voter-keypair.json> <vote account address or keypair> \
                     --out FILE.yml [--key-period-slots N]")
            };
            let period_slots = option("--key-period-slots")
                .map(|v| v.parse::<u32>().unwrap_or_else(|_| die("bad key period")))
                .unwrap_or(agave_ax_sig::votes::DEFAULT_KEY_TABLE_SLOTS);
            genesis_keys(voter, vote, period_slots, &out);
        }
        Some("genesis-common") => {
            let Some(out) = option("--out") else {
                die("usage: genesis-common --out FILE.yml [--key-period-slots N] [--fund ADDRESS=LAMPORTS]...")
            };
            let period_slots = option("--key-period-slots")
                .map(|v| v.parse::<u32>().unwrap_or_else(|_| die("bad key period")))
                .unwrap_or(agave_ax_sig::votes::DEFAULT_KEY_TABLE_SLOTS);
            let funded: Vec<String> = args
                .iter()
                .zip(args.iter().skip(1))
                .filter(|(flag, _)| *flag == "--fund")
                .map(|(_, value)| value.clone())
                .collect();
            genesis_common(period_slots, &funded, &out);
        }
        Some("slashing-ledger") => print_slashing_ledger(&url),
        Some("stake-of") => {
            let vote = positional.get(1).unwrap_or_else(|| die("usage: stake-of <vote-keypair.json>"));
            print_stake(&url, vote);
        }
        _ => die(
            "commands: keygen, node-keygen, address, genesis-account, balance, transfer, \
             verify-finality, verify-equivocation, commit-key-root, make-equivocation, \
             report-equivocation, slashing-ledger, stake-of, register-validator, \
             bench-transfers, genesis-keys, genesis-common",
        ),
    }
    let _ = SCHEME_FALCON_512;
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        agave_pq_auth::{verify_view, verify_wire_transaction, PqAuthError},
        agave_transaction_view::{
            sanitize::SanitizeConfig, transaction_view::SanitizedTransactionView,
        },
        solana_message::{
            v1::{Message, TransactionConfig},
            VersionedMessage,
        },
        solana_transaction::versioned::VersionedTransaction,
    };

    /// The transactions that register a validator carry two Falcon signers
    /// (the node, which pays, and the key of the account being created).
    /// They verify and fit the size limit; a third signer does not fit.
    #[test]
    fn two_signer_registration_transactions_verify_and_fit() {
        use agave_pq_wallet::{build_transaction, registration};
        let node = FalconKeypair::generate(&mut OsRng);
        let vote = FalconKeypair::generate(&mut OsRng);
        let stake = FalconKeypair::generate(&mut OsRng);
        let blockhash = || Hash::new_from_array([9; 32]);
        let (node_address, vote_address) = (node.address(), vote.address());
        let transactions = [
            (
                registration::create_vote_account(&node_address, &vote_address, 1_000_000),
                [&node, &vote],
            ),
            (
                registration::create_key_roots_account(&node_address, &vote_address, 1_000_000),
                [&node, &vote],
            ),
            (
                registration::create_stake(&node_address, &stake.address(), &vote_address, 5),
                [&node, &stake],
            ),
        ];
        for (instructions, signers) in transactions {
            let wire = build_transaction(&signers, &instructions, blockhash(), 60_000).unwrap();
            assert!(wire.len() < 4096, "{} bytes", wire.len());
            assert!(verify_wire_transaction(&wire, &config()));
            // The first key pair given pays.
            let view = SanitizedTransactionView::try_new_sanitized(&wire[..], &config()).unwrap();
            assert_eq!(view.static_account_keys()[0], node_address);
            assert_eq!(view.num_required_signatures(), 2);
        }
        // A signer the instructions do not ask for, or a missing one, is
        // refused before anything is signed.
        let ix = registration::create_vote_account(&node_address, &vote_address, 1);
        assert!(build_transaction(&[&node], &ix, blockhash(), 60_000).is_err());
        assert!(build_transaction(&[&node, &stake], &ix, blockhash(), 60_000).is_err());
        assert!(build_transaction(&[&node, &vote, &stake], &ix, blockhash(), 60_000).is_err());
    }

    fn config() -> SanitizeConfig {
        SanitizeConfig {
            min_requested_heap_size: 32 * 1024,
            max_requested_heap_size: 256 * 1024,
            max_instructions: 64,
            max_accounts_per_instruction: 255,
        }
    }

    fn transfer_tx(keypair: &FalconKeypair, tamper: bool) -> Vec<u8> {
        let to = Pubkey::new_from_array([7; 32]);
        let ix = solana_system_interface::instruction::transfer(&keypair.address(), &to, 42);
        build_signed_transaction(keypair, &[ix], Hash::new_from_array([9; 32]), tamper)
    }

    #[test]
    fn valid_falcon_transaction_verifies() {
        let keypair = FalconKeypair::generate(&mut OsRng);
        let wire = transfer_tx(&keypair, false);
        assert!(wire.len() < 4096);
        assert!(verify_wire_transaction(&wire, &config()));
    }

    #[test]
    fn tampered_signature_is_rejected() {
        let keypair = FalconKeypair::generate(&mut OsRng);
        let wire = transfer_tx(&keypair, true);
        let view = SanitizedTransactionView::try_new_sanitized(&wire[..], &config()).unwrap();
        assert_eq!(verify_view(&view), Err(PqAuthError::BadSignature));
    }

    #[test]
    fn changed_message_is_rejected() {
        let keypair = FalconKeypair::generate(&mut OsRng);
        let mut wire = transfer_tx(&keypair, false);
        // The transfer amount (42) sits in the last instruction's data.
        // The eight bytes of the amount. (The last single byte 42 in the
        // transaction may be in the signature slot at its end, which is
        // random.)
        let amount = 42u64.to_le_bytes();
        let position = wire.windows(8).rposition(|window| window == amount).unwrap();
        wire[position] = 43;
        let view = SanitizedTransactionView::try_new_sanitized(&wire[..], &config()).unwrap();
        assert_eq!(verify_view(&view), Err(PqAuthError::BadSignature));
    }

    #[test]
    fn wrong_key_for_address_is_rejected() {
        let owner = FalconKeypair::generate(&mut OsRng);
        let thief = FalconKeypair::generate(&mut OsRng);
        // The thief signs a transfer with their own key, then swaps their
        // address for the owner's so the transfer would drain the owner.
        let to = Pubkey::new_from_array([7; 32]);
        let ix = solana_system_interface::instruction::transfer(&thief.address(), &to, 42);
        let mut wire = build_signed_transaction(&thief, &[ix], Hash::new_from_array([9; 32]), false);
        let thief_address = thief.address().to_bytes();
        let position = wire.windows(32).position(|w| w == thief_address).unwrap();
        wire[position..position + 32].copy_from_slice(&owner.address().to_bytes());
        let view = SanitizedTransactionView::try_new_sanitized(&wire[..], &config()).unwrap();
        assert_eq!(verify_view(&view), Err(PqAuthError::AddressMismatch));
    }

    #[test]
    fn transaction_without_witness_is_rejected() {
        // A plain v1 transfer with a zeroed "Ed25519" signature slot.
        let payer = Pubkey::new_from_array([1; 32]);
        let to = Pubkey::new_from_array([7; 32]);
        let ix = solana_system_interface::instruction::transfer(&payer, &to, 42);
        let message = Message::try_compile_with_config(
            &payer,
            &[ix],
            Hash::new_from_array([9; 32]),
            TransactionConfig::default(),
        )
        .unwrap();
        let transaction = VersionedTransaction {
            signatures: vec![solana_signature::Signature::default()],
            message: VersionedMessage::V1(message),
        };
        let wire = wincode::serialize(&transaction).unwrap();
        let view = SanitizedTransactionView::try_new_sanitized(&wire[..], &config()).unwrap();
        assert_eq!(verify_view(&view), Err(PqAuthError::MissingWitness));
    }

    /// An old-format transaction with a single vote program instruction is
    /// what upstream calls a "simple vote" and verifies with Ed25519. Here
    /// it gets no exemption: a correct Ed25519 signature by the key that is
    /// the account's address must not authorize a vote account withdrawal.
    #[test]
    fn ed25519_signed_vote_program_transaction_is_rejected() {
        use ed25519_dalek::{Signer as _, SigningKey};

        let key = SigningKey::from_bytes(&[5; 32]);
        let withdrawer = Pubkey::new_from_array(key.verifying_key().to_bytes());
        let vote_account = Pubkey::new_from_array([8; 32]);
        let to = Pubkey::new_from_array([7; 32]);
        let ix = solana_vote_interface::instruction::withdraw(&vote_account, &withdrawer, 42, &to);
        let mut message = solana_message::legacy::Message::new(&[ix], Some(&withdrawer));
        message.recent_blockhash = Hash::new_from_array([9; 32]);
        let signature =
            solana_signature::Signature::from(key.sign(&message.serialize()).to_bytes());
        // The Ed25519 signature itself is good ...
        assert!(signature.verify(withdrawer.as_ref(), &message.serialize()));
        let transaction = VersionedTransaction {
            signatures: vec![signature],
            message: VersionedMessage::Legacy(message),
        };
        let wire = wincode::serialize(&transaction).unwrap();
        let view = SanitizedTransactionView::try_new_sanitized(&wire[..], &config()).unwrap();
        // ... the transaction has the shape upstream exempts ...
        assert!(agave_pq_auth::is_simple_vote_view(&view));
        // ... and the fork refuses it everywhere it checks signatures.
        assert!(!agave_pq_auth::LEGACY_ED25519_ALLOWED);
        assert!(!agave_pq_auth::verify_transaction_view(&view));
        assert!(!verify_wire_transaction(&wire, &config()));
    }
}
