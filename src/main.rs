use std::error::Error;

use nuls_core::NulsHash;
use nuls_crypto::{CryptoEngine, CryptoRegistry, KeyPair, PqHighEngine};
use pbft_core::{
    PbftPhase, PbftProtocolEvent, PbftProtocolLog, PbftProtocolMessage, PbftValidator,
    PbftValidatorSet,
};

fn main() -> Result<(), Box<dyn Error>> {
    let signer = PqHighEngine;
    let registry = CryptoRegistry::new();
    let keys: Vec<KeyPair> = (0..4).map(|_| signer.generate_keypair()).collect();
    let validators = keys
        .iter()
        .enumerate()
        .map(|(index, key)| PbftValidator {
            index: index as u16,
            public_key: encode_hex(&key.public_key()),
            name: format!("validator-{index}"),
            organization: "local-demo".to_owned(),
            voting_power: 1,
        })
        .collect();
    let validator_set = PbftValidatorSet::new(1, validators)?;
    let genesis = NulsHash::digest(b"public PBFT demo genesis");
    let block_hash = NulsHash::digest(b"public PBFT demo block at height 1");
    let height = 1;
    let view = 0;
    let leader = ((height + view) % u64::from(validator_set.validator_count())) as u16;
    let mut log = PbftProtocolLog::new_for_genesis(validator_set.clone(), genesis)?;

    let pre_prepare = signed_message(
        &keys,
        &registry,
        genesis,
        height,
        view,
        block_hash,
        PbftPhase::PrePrepare,
        leader,
    )?;
    match log.observe(pre_prepare, &registry)? {
        PbftProtocolEvent::PrepareRequired { .. } => {}
        _ => return Err(std::io::Error::other("PBFT did not request Prepare votes").into()),
    }

    let mut commit_requested = false;
    for sender in 0..validator_set.validator_count() {
        let prepare = signed_message(
            &keys,
            &registry,
            genesis,
            height,
            view,
            block_hash,
            PbftPhase::Prepare,
            sender,
        )?;
        if matches!(
            log.observe(prepare, &registry)?,
            PbftProtocolEvent::CommitRequired { .. }
        ) {
            commit_requested = true;
        }
    }
    if !commit_requested {
        return Err(std::io::Error::other("PBFT Prepare quorum was not reached").into());
    }

    let mut finality = None;
    for sender in 0..validator_set.validator_count() {
        let commit = signed_message(
            &keys,
            &registry,
            genesis,
            height,
            view,
            block_hash,
            PbftPhase::Commit,
            sender,
        )?;
        if let PbftProtocolEvent::FinalityCertificate(certificate) =
            log.observe(commit, &registry)?
        {
            finality = Some(certificate);
            break;
        }
    }
    let certificate =
        finality.ok_or_else(|| std::io::Error::other("PBFT Commit quorum was not reached"))?;
    certificate.verify_for_genesis(genesis, &validator_set, &registry)?;

    println!("PBFT demo finalized height {height} in view {view}.");
    println!(
        "Verified {} signed commits for a quorum of {} validators.",
        certificate.commits.len(),
        validator_set.quorum_size()
    );
    println!("Validator signing keys were generated in memory and were not written to disk.");
    Ok(())
}

fn signed_message(
    keys: &[KeyPair],
    registry: &CryptoRegistry,
    genesis: NulsHash,
    height: u64,
    view: u64,
    block_hash: NulsHash,
    phase: PbftPhase,
    sender: u16,
) -> Result<PbftProtocolMessage, Box<dyn Error>> {
    Ok(PbftProtocolMessage::new_signed_for_genesis(
        1,
        genesis,
        1,
        height,
        view,
        phase,
        block_hash,
        sender,
        &keys[usize::from(sender)],
        registry,
    )?)
}

fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
