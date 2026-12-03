use super::*;

struct CountingTransactions {
    calls: AtomicUsize,
    transaction_bytes: usize,
    missing: Option<NulsHash>,
}

impl CountingTransactions {
    fn new(transaction_bytes: usize) -> Self {
        Self {
            calls: AtomicUsize::new(0),
            transaction_bytes,
            missing: None,
        }
    }
}

impl TransactionMessageHandler for CountingTransactions {
    fn receive_transaction(&self, _: &[u8]) -> Result<()> {
        Ok(())
    }

    fn transaction_data(&self, hash: &NulsHash) -> Result<Option<Vec<u8>>> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        Ok((self.missing != Some(*hash)).then(|| vec![1; self.transaction_bytes]))
    }
}

fn hash(seed: u8) -> NulsHash {
    NulsHash::digest([seed])
}

#[test]
fn legacy_duplicate_hash_request_rejected_before_transaction_callback() {
    let codec = MessageCodec::new(DEFAULT_MAGIC_NUMBER);
    let payload = MessagePayload::GetBlockTxs(GetBlockTxsMessage {
        block_hash: hash(1),
        tx_hashes: vec![hash(2); MAX_TRANSACTION_INVENTORY_HASHES],
        transaction_indices: Vec::new(),
    });
    // Exercise the accepted legacy wire representation before the service boundary.
    let decoded = codec
        .decode(&codec.encode(&payload).unwrap())
        .unwrap()
        .payload;
    let MessagePayload::GetBlockTxs(request) = decoded else {
        panic!("wrong request type")
    };
    let handler = CountingTransactions::new(256 * 1024);
    let error = collect_legacy_block_transactions(
        &request.tx_hashes,
        &handler,
        &codec,
        &InboundBlockServiceBudget::default(),
    )
    .unwrap_err();
    assert!(
        matches!(error, NetworkError::InvalidCommand(message) if message.contains("duplicate"))
    );
    assert_eq!(handler.calls.load(Ordering::Relaxed), 0);
}

#[test]
fn legacy_unique_hash_collection_stops_when_aggregate_payload_exceeds_limit() {
    let handler = CountingTransactions::new(MAX_PAYLOAD_SIZE / 2);
    let codec = MessageCodec::new(DEFAULT_MAGIC_NUMBER);
    let error = collect_legacy_block_transactions(
        &[hash(1), hash(2), hash(3)],
        &handler,
        &codec,
        &InboundBlockServiceBudget::default(),
    )
    .unwrap_err();
    assert!(matches!(
        error,
        NetworkError::PayloadTooLarge {
            max: MAX_PAYLOAD_SIZE,
            ..
        }
    ));
    assert_eq!(handler.calls.load(Ordering::Relaxed), 2);
}

#[test]
fn legacy_collection_respects_remaining_frame_budget_and_exact_boundary() {
    let handler = CountingTransactions::new(253);
    let codec = MessageCodec::new(DEFAULT_MAGIC_NUMBER);
    let payload_len = NulsHash::LENGTH + 4 + NulsHash::LENGTH + 4 + 3 + 253;
    let mut budget = InboundBlockServiceBudget::new(32, MESSAGE_HEADER_SIZE + payload_len);
    let (hashes, transactions) =
        collect_legacy_block_transactions(&[hash(1)], &handler, &codec, &budget).unwrap();
    let payload = MessagePayload::BlockTxs(BlockTxsMessage {
        block_hash: hash(2),
        tx_hashes: hashes,
        transaction_indices: Vec::new(),
        transactions,
    });
    let mut wire = Vec::new();
    write_budgeted_block_response(&mut wire, &codec, &mut budget, &payload).unwrap();
    assert_eq!(wire.len(), budget.max_response_bytes);
    assert_eq!(codec.decode(&wire).unwrap().payload, payload);

    let error =
        collect_legacy_block_transactions(&[hash(3)], &handler, &codec, &budget).unwrap_err();
    assert!(matches!(
        error,
        NetworkError::BlockResponseByteBudgetExceeded { .. }
    ));
    // Exhausted allowance cannot create an aggregate response; only one callback result exists.
    assert_eq!(handler.calls.load(Ordering::Relaxed), 2);
}

#[test]
fn legacy_missing_and_empty_requests_preserve_no_transaction_response() {
    let mut handler = CountingTransactions::new(128);
    handler.missing = Some(hash(1));
    let codec = MessageCodec::new(DEFAULT_MAGIC_NUMBER);
    let budget = InboundBlockServiceBudget::new(32, 0);
    for hashes in [Vec::new(), vec![hash(1)]] {
        let (returned_hashes, transactions) =
            collect_legacy_block_transactions(&hashes, &handler, &codec, &budget).unwrap();
        assert!(returned_hashes.is_empty());
        assert!(transactions.is_empty());
    }
}

#[test]
fn response_budget_rejects_before_writing_or_charging() {
    let payload = MessagePayload::Block(BlockMessage {
        block_data: vec![1; 65_536],
    });
    let codec = MessageCodec::new(DEFAULT_MAGIC_NUMBER);
    let mut budget = InboundBlockServiceBudget::new(32, 128);
    let mut wire = Vec::new();
    assert!(matches!(
        write_budgeted_block_response(&mut wire, &codec, &mut budget, &payload),
        Err(NetworkError::BlockResponseByteBudgetExceeded { .. })
    ));
    assert!(wire.is_empty());
    assert_eq!(budget.response_bytes, 0);
}

fn variable_payloads(bytes: Vec<u8>) -> Vec<MessagePayload> {
    vec![
        MessagePayload::Block(BlockMessage {
            block_data: bytes.clone(),
        }),
        MessagePayload::Transaction(TransactionMessage {
            transaction_data: bytes.clone(),
        }),
        MessagePayload::Evidence(EvidenceMessage {
            evidence_data: bytes.clone(),
        }),
        MessagePayload::Pbft(PbftMessage {
            message_data: bytes.clone(),
        }),
        MessagePayload::CrossChain(CrossChainMessage {
            message_data: bytes.clone(),
        }),
        MessagePayload::BlockHeaders(BlockHeadersMessage {
            headers: vec![bytes.clone(), bytes.clone()],
        }),
        MessagePayload::BlockTxs(BlockTxsMessage {
            block_hash: hash(1),
            tx_hashes: vec![hash(2), hash(3)],
            transaction_indices: Vec::new(),
            transactions: vec![bytes.clone(), bytes.clone()],
        }),
        MessagePayload::BlockTxs(BlockTxsMessage {
            block_hash: hash(1),
            tx_hashes: Vec::new(),
            transaction_indices: vec![0, 1],
            transactions: vec![bytes.clone(), bytes.clone()],
        }),
        MessagePayload::CompactBlock(CompactBlockMessage {
            block_hash: hash(1),
            height: 1,
            block_header: bytes.clone(),
            tx_hashes: vec![hash(2)],
            nonce: None,
            short_ids: Vec::new(),
            prefilled_transactions: Vec::new(),
        }),
        MessagePayload::CompactBlock(CompactBlockMessage {
            block_hash: hash(1),
            height: 1,
            block_header: bytes.clone(),
            tx_hashes: Vec::new(),
            nonce: Some(42),
            short_ids: vec![123],
            prefilled_transactions: vec![CompactBlockPrefilledTransaction {
                transaction_index: 0,
                transaction_data: bytes.clone(),
            }],
        }),
        MessagePayload::GetStateChunk(GetStateChunkMessage {
            manifest_version: 1,
            snapshot_height: 2,
            snapshot_block_hash: hash(3),
            snapshot_state_root: hash(4),
            manifest_chunk_count: 5,
            manifest_max_chunk_bytes: 65_536,
            start_key: bytes.clone(),
            limit: 1,
        }),
        MessagePayload::StateChunk(StateChunkMessage {
            manifest_version: 1,
            snapshot_height: 2,
            snapshot_block_hash: hash(3),
            snapshot_state_root: hash(4),
            manifest_chunk_count: 5,
            manifest_max_chunk_bytes: 65_536,
            keys: vec![bytes.clone()],
            values: vec![bytes.clone()],
            proof_entries: vec![(bytes.clone(), bytes.clone())],
            next_key: Some(bytes.clone()),
        }),
        MessagePayload::AiModels(AiModelsMessage {
            models: vec![bytes.clone(), bytes],
        }),
    ]
}

#[test]
fn variable_payload_preflight_matches_wire_and_custom_caps_at_varint_boundaries() {
    for size in [0, 252, 253, 65_535, 65_536] {
        for payload in variable_payloads(vec![1; size]) {
            let expected = encode_payload(&payload).unwrap().len();
            assert_eq!(
                encoded_payload_len(&payload).unwrap(),
                expected,
                "{:?}",
                payload.message_type()
            );
            let codec = MessageCodec::with_max_payload_size(DEFAULT_MAGIC_NUMBER, expected);
            assert_eq!(
                codec.encode(&payload).unwrap().len(),
                MESSAGE_HEADER_SIZE + expected
            );
            if expected > 0 {
                let codec = MessageCodec::with_max_payload_size(DEFAULT_MAGIC_NUMBER, expected - 1);
                assert_eq!(
                    codec.encode(&payload),
                    Err(NetworkError::PayloadTooLarge {
                        actual: expected,
                        max: expected - 1,
                    })
                );
            }
        }
    }
}

#[test]
fn malformed_payload_preflight_preserves_existing_structural_errors() {
    let malformed = vec![
        MessagePayload::TransactionInventory(TransactionInventoryMessage {
            tx_hashes: Vec::new(),
        }),
        MessagePayload::GetBlockHeaders(GetBlockHeadersMessage {
            start_height: 0,
            count: MAX_BLOCK_HEADERS as u32 + 1,
        }),
        MessagePayload::BlockTxs(BlockTxsMessage {
            block_hash: hash(1),
            tx_hashes: vec![hash(2)],
            transaction_indices: vec![0],
            transactions: vec![vec![1]],
        }),
        MessagePayload::BlockTxs(BlockTxsMessage {
            block_hash: hash(1),
            tx_hashes: Vec::new(),
            transaction_indices: vec![0, 1],
            transactions: vec![vec![1]],
        }),
        MessagePayload::StateChunk(StateChunkMessage {
            manifest_version: 1,
            snapshot_height: 2,
            snapshot_block_hash: hash(3),
            snapshot_state_root: hash(4),
            manifest_chunk_count: 5,
            manifest_max_chunk_bytes: 1,
            keys: vec![vec![1]],
            values: Vec::new(),
            proof_entries: Vec::new(),
            next_key: None,
        }),
    ];
    let codec = MessageCodec::with_max_payload_size(DEFAULT_MAGIC_NUMBER, 0);
    for payload in malformed {
        assert_eq!(
            encoded_payload_len(&payload).unwrap_err(),
            encode_payload(&payload).unwrap_err()
        );
        assert_eq!(
            codec.encode(&payload).unwrap_err(),
            encode_payload(&payload).unwrap_err()
        );
    }
}

#[test]
fn fixed_fields_addresses_and_identifier_forms_have_exact_preflight_sizes() {
    let address = PeerAddr::new(TransportType::Tcp, "8.8.8.8", 8016).unwrap();
    let fixtures = vec![
        MessagePayload::Version(VersionMessage {
            protocol_version: DEFAULT_PROTOCOL_VERSION,
            chain_id: 1,
            node_id: PeerId::from_public_key([1]),
            best_height: 2,
            best_hash: hash(2),
            genesis_hash: hash(3),
            addr_me: address.clone(),
            timestamp_ms: 4,
            supports_consensus: true,
        }),
        MessagePayload::Verack(VerackMessage { ack_code: 1 }),
        MessagePayload::Ping(PingMessage { random_code: 1 }),
        MessagePayload::Pong(PongMessage { random_code: 1 }),
        MessagePayload::GetAddr(GetAddrMessage {
            chain_id: 1,
            is_cross: false,
        }),
        MessagePayload::Addr(AddrMessage {
            chain_id: 1,
            addresses: vec![address],
        }),
        MessagePayload::Bye(ByeMessage { bye_code: 1 }),
        MessagePayload::GetTime(GetTimeMessage { message_id: 1 }),
        MessagePayload::RespTime(RespTimeMessage {
            message_id: 1,
            time_ms: 2,
        }),
        MessagePayload::GetBlockHeaders(GetBlockHeadersMessage {
            start_height: 1,
            count: 2,
        }),
        MessagePayload::GetBlock(GetBlockMessage {
            block_hash: hash(1),
        }),
        MessagePayload::TransactionInventory(TransactionInventoryMessage {
            tx_hashes: vec![hash(1)],
        }),
        MessagePayload::GetTransaction(GetTransactionMessage {
            tx_hashes: vec![hash(1)],
        }),
        MessagePayload::GetBlockTxs(GetBlockTxsMessage {
            block_hash: hash(1),
            tx_hashes: vec![hash(2)],
            transaction_indices: Vec::new(),
        }),
        MessagePayload::GetBlockTxs(GetBlockTxsMessage {
            block_hash: hash(1),
            tx_hashes: Vec::new(),
            transaction_indices: vec![0, 1],
        }),
        MessagePayload::EvidenceInventory(EvidenceInventoryMessage {
            evidence_hashes: vec![hash(1)],
        }),
        MessagePayload::GetEvidence(GetEvidenceMessage {
            evidence_hashes: vec![hash(1)],
        }),
        MessagePayload::NewBlockHash(NewBlockHashMessage {
            block_hash: hash(1),
            height: 2,
        }),
        MessagePayload::GetBlocks(GetBlocksMessage {
            start_height: 1,
            end_height: 2,
        }),
        MessagePayload::GetStateRoot(GetStateRootMessage { block_height: 1 }),
        MessagePayload::StateRoot(StateRootMessage {
            block_height: 1,
            root: hash(2),
        }),
        MessagePayload::GetStateMetadata(GetStateMetadataMessage),
        MessagePayload::StateMetadata(StateMetadataMessage {
            latest_height: 1,
            state_size: 2,
            chunk_count: 3,
        }),
        MessagePayload::AiModelInventory(AiModelInventoryMessage {
            model_ids: vec![[1; 32]],
        }),
        MessagePayload::GetAiModels(GetAiModelsMessage {
            model_ids: vec![[1; 32]],
        }),
    ];
    for payload in fixtures {
        let expected = encode_payload(&payload).unwrap().len();
        assert_eq!(
            encoded_payload_len(&payload).unwrap(),
            expected,
            "{:?}",
            payload.message_type()
        );
        let codec = MessageCodec::with_max_payload_size(DEFAULT_MAGIC_NUMBER, expected);
        assert_eq!(
            codec.encode(&payload).unwrap().len(),
            MESSAGE_HEADER_SIZE + expected
        );
    }
}
