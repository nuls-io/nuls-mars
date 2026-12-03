use super::*;
use nuls_core::NA_PER_NULS;
use nuls_crypto::PqHighEngine;

fn memory_store() -> NodeChainStore {
    let mut config = NodeConfig::default();
    config.storage.engine = "memory".to_owned();
    NodeChainStore::from_config(&config).unwrap()
}

fn signed_block(height: u64, parent: NulsHash, transactions: Vec<Transaction>) -> Block {
    let mut block = Block::new(
        parent,
        height,
        height,
        transactions,
        NulsHash::default(),
        BlockExtension::default(),
    );
    let chain = ChainId::new(1).unwrap();
    block
        .header
        .sign_proposer(
            &BlockSigningContext::new(chain, NulsHash::default()),
            &PqHighEngine,
            &KeyPair::from_pq_high_seed([21; 32]),
        )
        .unwrap();
    block
}

#[test]
fn startup_filters_signed_non_ai_history_and_preserves_ai_order_and_heights() {
    let store = memory_store();
    let chain = ChainId::new(1).unwrap();
    let owner = KeyPair::from_pq_high_seed([22; 32]).address(chain);
    let recipient = KeyPair::from_pq_high_seed([23; 32]).address(chain);
    let mut parent = NulsHash::default();
    let mut expected = Vec::new();
    for height in 1..=256 {
        let mut transactions = vec![Transaction::transfer(
            chain,
            owner,
            recipient,
            NA_PER_NULS,
            height,
            height,
        )];
        if height % 64 == 0 {
            let ai =
                Transaction::burn_for_energy_v1(chain, owner, NA_PER_NULS, height + 1000, height);
            expected.push((ai.clone(), height));
            transactions.push(ai);
        }
        let block = signed_block(height, parent, transactions);
        parent = block.hash();
        store.persist_block(&block).unwrap();
    }
    assert_eq!(store.canonical_ai_transactions().unwrap(), expected);
    // All canonical history remains available; reconciliation only filters
    // what it retains, not the indexed blocks or the validation path.
    assert!(store
        .block_by_height(1)
        .unwrap()
        .unwrap()
        .header
        .signature
        .is_some());
    assert_eq!(store.load_tip().unwrap(), Some((256, parent)));
}

#[test]
fn late_malformed_history_fails_before_ai_processor_reconciliation() {
    let store = memory_store();
    let block = signed_block(1, NulsHash::default(), Vec::new());
    store.persist_block(&block).unwrap();
    store
        .engine
        .put(NODE_BLOCK_BY_HEIGHT_CF, &block_height_key(2), &[0xff])
        .unwrap();
    store
        .engine
        .put(
            NODE_CHAIN_META_CF,
            NODE_CHAIN_META_BEST_HEIGHT_KEY,
            &2u64.to_be_bytes(),
        )
        .unwrap();
    assert!(store.canonical_ai_transactions().is_err());
    assert!(store.ai_service_processor.lock().unwrap().is_none());
}

#[test]
fn pruned_and_missing_heights_keep_existing_selection_rules() {
    let store = memory_store();
    let chain = ChainId::new(1).unwrap();
    let owner = KeyPair::from_pq_high_seed([24; 32]).address(chain);
    let first = Transaction::burn_for_energy_v1(chain, owner, NA_PER_NULS, 1, 1);
    let second = Transaction::burn_for_energy_v1(chain, owner, NA_PER_NULS, 3, 3);
    let block1 = signed_block(1, NulsHash::default(), vec![first]);
    store.persist_block(&block1).unwrap();
    let block3 = signed_block(3, block1.hash(), vec![second.clone()]);
    store.persist_block(&block3).unwrap();
    store
        .engine
        .put(
            NODE_EXECUTION_LIGHT_CF,
            NODE_EXECUTION_LIGHT_PRUNE_BOUNDARY_KEY,
            &2u64.to_be_bytes(),
        )
        .unwrap();
    assert_eq!(
        store.canonical_ai_transactions().unwrap(),
        vec![(second, 3)]
    );
}
