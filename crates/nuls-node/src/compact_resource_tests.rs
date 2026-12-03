use super::*;
use nuls_core::NA_PER_NULS;

#[test]
fn repeated_legacy_hashes_are_rejected_and_unique_hashes_remain_usable() {
    let first = NulsHash::digest(b"first");
    let second = NulsHash::digest(b"second");
    validate_legacy_compact_hashes(&[first, second]).unwrap();
    let error =
        validate_legacy_compact_hashes(&vec![first; MAX_COMPACT_BLOCK_TRANSACTIONS]).unwrap_err();
    assert!(
        matches!(error, NetworkError::InvalidCommand(message) if message.contains("duplicate"))
    );
}

#[test]
fn repeated_short_ids_choose_full_block_fallback_and_invalid_bits_are_rejected() {
    assert!(compact_short_ids_are_unique(&[0, 1, COMPACT_BLOCK_SHORT_ID_MASK]).unwrap());
    assert!(!compact_short_ids_are_unique(&vec![42; MAX_COMPACT_BLOCK_TRANSACTIONS]).unwrap());
    assert!(
        matches!(compact_short_ids_are_unique(&[COMPACT_BLOCK_SHORT_ID_MASK + 1]),
        Err(NetworkError::InvalidCommand(message)) if message.contains("48 bits"))
    );
}

#[test]
fn large_pool_reconstructs_small_compact_block_without_copying_unrelated_payloads() {
    let chain_id = ChainId::new(1).unwrap();
    let sender = KeyPair::from_pq_high_seed([1; 32]).address(chain_id);
    let receiver = KeyPair::from_pq_high_seed([2; 32]).address(chain_id);
    let selected = Transaction::transfer(chain_id, sender, receiver, NA_PER_NULS, 0, 7);
    let mut pool = TransactionPool::with_limits(100, 16 * 1024 * 1024).unwrap();
    pool.add(selected.clone()).unwrap();
    for nonce in 1..=80 {
        let mut unrelated =
            Transaction::transfer(chain_id, sender, receiver, NA_PER_NULS, nonce, 7);
        unrelated.tx_data = vec![1; 64 * 1024];
        pool.add(unrelated).unwrap();
    }
    let status = pool.status();
    assert!(status.memory_usage > nuls_network::MAX_PAYLOAD_SIZE as u64);
    assert_eq!(
        pool.pending_transaction_hashes().count(),
        status.pending_count
    );
    let block = Block::new(
        NulsHash::default(),
        7,
        1,
        vec![selected.clone()],
        NulsHash::default(),
        BlockExtension::default(),
    );
    let header = compact_block_header_data(&block);
    let nonce = compact_block_nonce(block.hash());
    let short_id = compact_block_short_id(block.hash(), nonce, selected.hash());
    let mut payloads = vec![None];
    let mut budget = CompactBlockReconstructionBudget::new(&header, 1).unwrap();
    let mut payload_lookups = 0;
    let missing = fill_local_compact_transactions(
        pool.pending_transaction_hashes(),
        |hash| {
            payload_lookups += 1;
            pool.get(hash)
        },
        (block.hash(), nonce),
        &[short_id],
        &[0],
        &mut payloads,
        &mut budget,
    )
    .unwrap();
    assert!(missing.is_empty());
    assert_eq!(payload_lookups, 1);
    assert_eq!(pool.status(), status);
    let payloads = payloads.into_iter().map(Option::unwrap).collect::<Vec<_>>();
    assert_eq!(
        reconstruct_compact_block_data(&header, &payloads).unwrap(),
        block.to_bytes()
    );
}

#[test]
fn reconstruction_budget_rejects_before_retaining_a_second_large_transaction() {
    let transaction = vec![1; nuls_network::MAX_PAYLOAD_SIZE / 2];
    let mut budget = CompactBlockReconstructionBudget::new(&[2; 256], 2).unwrap();
    budget.charge_transaction(&transaction).unwrap();
    let retained_size = budget.encoded_len;
    assert!(matches!(
        budget.charge_transaction(&transaction),
        Err(NetworkError::PayloadTooLarge {
            max: nuls_network::MAX_PAYLOAD_SIZE,
            ..
        })
    ));
    assert_eq!(budget.encoded_len, retained_size);
}

#[test]
fn reconstruction_budget_includes_header_and_both_varint_prefixes_at_exact_limit() {
    // A signed header's entire encoding counts, including its signature bytes.
    let header = vec![2; 8_000];
    let transaction_count = 253;
    let mut budget = CompactBlockReconstructionBudget::new(&header, transaction_count).unwrap();
    let transaction = vec![1; nuls_network::MAX_PAYLOAD_SIZE - header.len() - 3 - 5];
    budget.charge_transaction(&transaction).unwrap();
    assert_eq!(budget.encoded_len, nuls_network::MAX_PAYLOAD_SIZE);
    assert!(matches!(budget.charge_transaction(&[]),
        Err(NetworkError::PayloadTooLarge { actual, .. }) if actual == nuls_network::MAX_PAYLOAD_SIZE + 1));
}

#[test]
fn missing_index_batches_share_one_cumulative_response_budget() {
    let transaction = vec![1; nuls_network::MAX_PAYLOAD_SIZE / 3];
    let mut budget = CompactBlockReconstructionBudget::new(&[2; 256], 8_193).unwrap();
    budget.charge_transaction(&transaction).unwrap();
    budget.charge_transaction(&transaction).unwrap();
    assert!(matches!(
        budget.charge_transaction(&transaction),
        Err(NetworkError::PayloadTooLarge { .. })
    ));
}

#[test]
fn final_reconstruction_rejects_oversized_output_before_aggregate_copy() {
    let transactions = vec![vec![1; nuls_network::MAX_PAYLOAD_SIZE]];
    assert!(
        matches!(reconstruct_compact_block_data(&[2], &transactions),
        Err(NetworkError::PayloadTooLarge { actual, max })
        if actual == nuls_network::MAX_PAYLOAD_SIZE + 7 && max == nuls_network::MAX_PAYLOAD_SIZE)
    );
    assert!(matches!(
        CompactBlockReconstructionBudget::new(&vec![2; nuls_network::MAX_PAYLOAD_SIZE], 0),
        Err(NetworkError::PayloadTooLarge { .. })
    ));
}

#[test]
fn reconstruction_preserves_wire_bytes_at_transaction_and_count_varint_transitions() {
    for transaction_size in [0, 252, 253, 65_535, 65_536] {
        let transactions = vec![vec![1; transaction_size]];
        let mut expected = vec![2; 256];
        write_var_u64(&mut expected, 1);
        write_var_bytes(&mut expected, &transactions[0]);
        assert_eq!(
            reconstruct_compact_block_data(&[2; 256], &transactions).unwrap(),
            expected
        );
    }
    for count in [0, 252, 253] {
        let transactions = vec![Vec::new(); count];
        let mut expected = vec![2; 256];
        write_var_u64(&mut expected, count as u64);
        for transaction in &transactions {
            write_var_bytes(&mut expected, transaction);
        }
        assert_eq!(
            reconstruct_compact_block_data(&[2; 256], &transactions).unwrap(),
            expected
        );
    }
}

#[test]
fn legitimate_compact_block_reconstructs_original_block_bytes() {
    let chain_id = ChainId::new(1).unwrap();
    let sender = KeyPair::from_pq_high_seed([1; 32]).address(chain_id);
    let receiver = KeyPair::from_pq_high_seed([2; 32]).address(chain_id);
    let transaction = Transaction::transfer(chain_id, sender, receiver, NA_PER_NULS, 0, 7);
    let block = Block::new(
        NulsHash::default(),
        7,
        1,
        vec![transaction],
        NulsHash::default(),
        BlockExtension::default(),
    );
    let transaction_payloads = block
        .transactions
        .iter()
        .map(Transaction::to_bytes)
        .collect::<Vec<_>>();
    let reconstructed =
        reconstruct_compact_block_data(&compact_block_header_data(&block), &transaction_payloads)
            .unwrap();
    assert_eq!(reconstructed, block.to_bytes());
    assert_eq!(Block::from_bytes(&reconstructed).unwrap(), block);
}
