//! Real-PG tests of the actual streaming importer and actual asset hooks.
//! Opt in against a disposable local database with migration/admin credentials:
//! NULS_SERVICE_API_TEST_DATABASE_URL=... cargo test --locked -p nuls-service-api
//!   --test snapshot_import -- --ignored --test-threads=1
//! No node/RPC/network source is used. Expected-invalid regressions deliberately
//! fail if the importer accepts unsafe snapshots; they are not "known-pass" mocks.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use nuls_api_bridge::{
    AccountView, BlockHeaderView, BlockView, CoinbaseOutputView, CoinbaseRewardView, ReceiptView,
    TransactionCoinView, TransactionView,
};
use nuls_core::{Address, AddressType, ChainId, CryptoSuite};
use nuls_service_api::{
    migrate_query_store, snapshot_import::import_snapshot, CanonicalIndex, ChainManifest,
    FileStateStore, IndexFinality, PgQueryStore,
};
use postgres::{Client, NoTls};
use serde_json::Value;

const CHAIN: &str = "snapshot-chain";
static TEST_LOCK: Mutex<()> = Mutex::new(());

struct Fixture {
    url: String,
    namespace: String,
    directory: PathBuf,
    store: Option<Arc<PgQueryStore>>,
}

impl Fixture {
    fn new() -> Self {
        let url=std::env::var("NULS_SERVICE_API_TEST_DATABASE_URL").expect(
            "ignored snapshot tests require NULS_SERVICE_API_TEST_DATABASE_URL for a disposable local PostgreSQL database with migration/admin credentials");
        migrate_query_store(&url).expect(
            "real database migrations must succeed; checksum drift needs a fresh fixture database",
        );
        let namespace = format!(
            "snapshot-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let directory = std::env::temp_dir().join(&namespace);
        fs::create_dir(&directory).expect("create only this test's unique temporary directory");
        let store = Arc::new(PgQueryStore::connect(&url, &namespace).unwrap());
        store.register_chain(&manifest()).unwrap();
        let query = CanonicalIndex::with_query_store(Arc::clone(&store));
        query.upsert_native_asset(CHAIN, 2, "MARS", 8).unwrap();
        Self {
            url,
            namespace,
            directory,
            store: Some(store),
        }
    }

    fn store(&self) -> Arc<PgQueryStore> {
        Arc::clone(self.store.as_ref().unwrap())
    }
    fn client(&self) -> Client {
        Client::connect(&self.url, NoTls).unwrap()
    }
    fn registered(&self) -> BTreeSet<String> {
        BTreeSet::from([CHAIN.into()])
    }

    fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.directory.join(name);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        file.write_all(bytes).unwrap();
        file.sync_all().unwrap();
        path
    }

    fn count(&self, table: &str) -> i64 {
        assert!(matches!(
            table,
            "blocks"
                | "transaction_inclusions"
                | "receipts"
                | "asset_effects"
                | "accounts"
                | "contract_code"
                | "asset_reconciliations"
        ));
        self.client().query_one(&format!("SELECT count(*) FROM explorer.nuls_service_api_{table} WHERE deployment_namespace=$1"),
            &[&self.namespace]).unwrap().get(0)
    }

    fn assert_recovering(&self) {
        assert!(!self.store().publication_ready(CHAIN).unwrap());
        let state: String = self
            .client()
            .query_one(
                "SELECT publication_state FROM explorer.nuls_service_api_chain_sync_state \
            WHERE deployment_namespace=$1 AND chain_key=$2",
                &[&self.namespace, &CHAIN],
            )
            .unwrap()
            .get(0);
        assert_eq!(state, "recovering");
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.store.take();
        if let Ok(mut client) = Client::connect(&self.url, NoTls) {
            // Exact test-owned namespace only; never DROP/TRUNCATE a shared schema.
            for table in [
                "asset_verifications",
                "asset_implementations",
                "asset_reconciliations",
                "asset_balances",
                "asset_effects",
                "assets",
                "address_activity",
                "receipt_logs",
                "receipts",
                "transaction_inclusions",
                "transactions",
                "blocks",
                "reorg_events",
                "accounts",
                "contract_code",
                "contract_storage",
                "ingest_leases",
                "chain_sync_state",
                "chains",
            ] {
                let _=client.execute(&format!("DELETE FROM explorer.nuls_service_api_{table} WHERE deployment_namespace=$1"),&[&self.namespace]);
            }
        }
        // This directory was created by this fixture, never selected from user input.
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn manifest() -> ChainManifest {
    serde_json::from_value(
        serde_json::json!({"schemaVersion":1,"key":CHAIN,"adapter":"nuls-mars",
        "identity":{"expectedChainId":2,"displayName":"Snapshot fixture","shortName":"SNAP",
            "nativeAsset":{"symbol":"MARS","decimals":8}},
        "endpoints":{"apiBaseUrlEnv":"NULS_SNAPSHOT_FIXTURE_SOURCE"},
        "finality":{"mode":"confirmations","confirmations":12},
        "capabilities":{"blocks":true,"transactions":true,"accounts":true,"assets":true}}),
    )
    .unwrap()
}

fn hash(id: u64) -> String {
    format!("0x{id:0128x}")
}
fn address(seed: &[u8]) -> String {
    Address::from_public_key(
        ChainId::new(2).unwrap(),
        AddressType::External,
        CryptoSuite::Ed25519,
        seed,
    )
    .as_bytes()
    .iter()
    .map(|b| format!("{b:02x}"))
    .collect()
}
fn coin(address: &str, amount: u64) -> TransactionCoinView {
    TransactionCoinView {
        address: address.into(),
        amount: amount.to_string(),
    }
}
fn transaction(
    id: u64,
    inputs: Vec<TransactionCoinView>,
    outputs: Vec<TransactionCoinView>,
) -> TransactionView {
    TransactionView {
        hash: hash(id),
        transaction_type: 2,
        timestamp: id,
        size_bytes: 64,
        block_hash: None,
        block_height: None,
        coinbase: None,
        inputs,
        outputs,
        contract_address: None,
        vm_type: None,
        contract_input: None,
    }
}
fn coinbase(id: u64, height: u64, owner: &str, amount: u64) -> TransactionView {
    let mut tx = transaction(id, vec![], vec![]);
    tx.transaction_type = 1;
    tx.coinbase = Some(CoinbaseRewardView {
        height,
        unlock_height: height + 10,
        total_amount: amount.to_string(),
        outputs: vec![CoinbaseOutputView {
            address: owner.into(),
            amount: amount.to_string(),
        }],
    });
    tx
}
fn block(height: u64, id: u64, parent: u64, transactions: Vec<TransactionView>) -> BlockView {
    BlockView {
        header: BlockHeaderView {
            hash: hash(id),
            parent_hash: hash(parent),
            state_root: hash(700),
            merkle_root: hash(701),
            height,
            time: height,
            transaction_count: transactions.len() as u32,
        },
        body_available: true,
        transaction_hashes: transactions.iter().map(|t| t.hash.clone()).collect(),
        transactions: Some(transactions),
    }
}

/// Source hashes intentionally sort in the reverse of height and transaction
/// execution order. The snapshot map order cannot serve as chronological order.
fn source_fixture() -> CanonicalIndex {
    let source = CanonicalIndex::default();
    source.upsert_native_asset(CHAIN, 2, "MARS", 8).unwrap();
    let a = address(b"snapshot-a");
    let b = address(b"snapshot-b");
    let c = address(b"snapshot-c");
    let blocks = [
        (
            block(1, 900, 0, vec![coinbase(9000, 1, &a, 100)]),
            IndexFinality::Finalized,
        ),
        (
            block(
                2,
                500,
                900,
                vec![
                    transaction(91, vec![coin(&a, 60)], vec![coin(&b, 60)]),
                    transaction(17, vec![coin(&b, 20)], vec![coin(&c, 20)]),
                ],
            ),
            IndexFinality::Observed,
        ),
        (
            block(3, 100, 500, vec![coinbase(1000, 3, &a, 7)]),
            IndexFinality::Observed,
        ),
    ];
    for (block, finality) in blocks {
        let hashes = block.transaction_hashes.clone();
        source.insert_block(CHAIN, block, finality).unwrap();
        for hash in hashes {
            let tx = source.get_transaction(CHAIN, &hash).unwrap();
            source.observe_native_transaction(CHAIN, &tx).unwrap();
        }
    }
    source
        .insert_receipt(
            CHAIN,
            ReceiptView {
                transaction_hash: hash(91),
                block_hash: hash(500),
                block_height: 2,
                transaction_index: 0,
                success: true,
                gas_used: 0,
                effective_gas_price: "0".into(),
                contract_address: None,
                log_count: 0,
                logs: vec![],
            },
        )
        .unwrap();
    // An unanchored observation is not imported as a native ledger opening balance.
    source
        .upsert_account(
            CHAIN,
            AccountView {
                address: a,
                available: "999".into(),
                frozen: "0".into(),
                locked_coinbase: "0".into(),
                total: "999".into(),
                nonce: u64::MAX,
            },
        )
        .unwrap();
    source
}

fn reference_fixture() -> CanonicalIndex {
    let source = CanonicalIndex::default();
    source.upsert_native_asset(CHAIN, 2, "MARS", 8).unwrap();
    source
        .insert_block(CHAIN, block(1, 1, 0, vec![]), IndexFinality::Finalized)
        .unwrap();
    source
}

fn small_value(source: &CanonicalIndex) -> Value {
    let mut bytes = Vec::new();
    source.write_snapshot_json(&mut bytes).unwrap();
    serde_json::from_slice(&bytes).unwrap()
}
fn ordered_json(value: &Value) -> Vec<u8> {
    format!(
        "{{\"schema_version\":{},\"chains\":{}}}",
        value["schema_version"], value["chains"]
    )
    .into_bytes()
}

/// Derive the fixture's exact ledger from authoritative transaction facts, not
/// optional/unanchored AssetRecord.supply or derived snapshot caches.
fn source_native_ledger(source: &CanonicalIndex) -> (BTreeMap<String, String>, String, u64) {
    let mut balances = BTreeMap::<String, i128>::new();
    let mut supply = 0i128;
    let mut effects = 0u64;
    let mut apply = |address: &str, amount: &str, debit: bool| {
        let amount = amount.parse::<i128>().unwrap();
        assert!(amount >= 0);
        let delta = if debit { -amount } else { amount };
        *balances.entry(address.into()).or_default() += delta;
        supply += delta;
        effects += 1;
    };
    for height in 1..=3 {
        for transaction in source
            .get_block_at_height(CHAIN, height)
            .unwrap()
            .block
            .transactions
            .unwrap()
        {
            for coin in &transaction.inputs {
                apply(&coin.address, &coin.amount, true);
            }
            if transaction.outputs.is_empty() {
                if let Some(reward) = &transaction.coinbase {
                    for coin in &reward.outputs {
                        apply(&coin.address, &coin.amount, false);
                    }
                }
            } else {
                for coin in &transaction.outputs {
                    apply(&coin.address, &coin.amount, false);
                }
            }
        }
    }
    (
        balances
            .into_iter()
            .map(|(address, amount)| (address, amount.to_string()))
            .collect(),
        supply.to_string(),
        effects,
    )
}

fn duplicate_canonical(record: &Value) -> (String, String) {
    assert_eq!(record["canonical"], Value::Bool(true));
    let original = serde_json::to_string(record).unwrap();
    assert_eq!(
        original.matches("\"canonical\":true").count(),
        1,
        "the selected record, not the entire snapshot, must have exactly one canonical field"
    );
    let duplicate = original.replacen(
        "\"canonical\":true",
        "\"canonical\":true,\"canonical\":true",
        1,
    );
    (original, duplicate)
}

fn replace_exact_record(value: &Value, original: &str, replacement: &str) -> Vec<u8> {
    let whole = String::from_utf8(ordered_json(value)).unwrap();
    assert_eq!(
        whole.matches(original).count(),
        1,
        "replace exactly the selected serialized record"
    );
    whole.replacen(original, replacement, 1).into_bytes()
}

fn assert_oracle(fixture: &Fixture, source: &CanonicalIndex) {
    let store = fixture.store();
    assert_eq!(
        store.summary(CHAIN).unwrap(),
        source.summary(CHAIN).unwrap()
    );
    for height in 1..=3 {
        let expected = source.get_block_at_height(CHAIN, height).unwrap();
        assert_eq!(store.get_block_at_height(CHAIN, height).unwrap(), expected);
        for tx in expected.block.transactions.unwrap() {
            assert_eq!(
                store.get_transaction(CHAIN, &tx.hash).unwrap(),
                source.get_transaction(CHAIN, &tx.hash).unwrap()
            );
        }
    }
    let expected = source
        .get_transaction(CHAIN, &hash(91))
        .unwrap()
        .receipt
        .unwrap();
    assert_eq!(store.get_receipt(CHAIN, &hash(91)).unwrap(), expected);
    assert_eq!(
        (
            fixture.count("blocks"),
            fixture.count("transaction_inclusions"),
            fixture.count("receipts")
        ),
        (3, 4, 1)
    );
    let mut client = fixture.client();
    let rows=client.query("SELECT b.height::text,b.hash,i.transaction_hash,i.transaction_index \
        FROM explorer.nuls_service_api_blocks b JOIN explorer.nuls_service_api_transaction_inclusions i \
        ON i.deployment_namespace=b.deployment_namespace AND i.chain_key=b.chain_key AND i.block_hash=b.hash \
        WHERE b.deployment_namespace=$1 AND b.chain_key=$2 AND b.canonical AND i.canonical \
        ORDER BY b.height,i.transaction_index",&[&fixture.namespace,&CHAIN]).unwrap();
    for row in rows {
        let height = row.get::<_, String>(0).parse::<u64>().unwrap();
        let source_block = source.get_block_at_height(CHAIN, height).unwrap().block;
        assert_eq!(row.get::<_, String>(1), source_block.header.hash);
        assert_eq!(
            row.get::<_, String>(2),
            source_block.transaction_hashes[row.get::<_, i32>(3) as usize]
        );
    }
    let payloads=client.query("SELECT block_payload FROM explorer.nuls_service_api_blocks WHERE deployment_namespace=$1",&[&fixture.namespace]).unwrap();
    for row in payloads {
        let stored: BlockView = serde_json::from_str(&row.get::<_, String>(0)).unwrap();
        assert!(
            stored.transactions.is_none(),
            "SQL header payload must not duplicate transaction bodies"
        );
    }
    assert_eq!(
        fixture.count("accounts"),
        0,
        "unanchored caches are not canonical import facts"
    );
    let query = CanonicalIndex::with_query_store(Arc::clone(&store));
    assert!(
        query.write_snapshot_json(std::io::sink()).is_err(),
        "SQL history is never hydrated/exported as a memory snapshot"
    );
    fixture.assert_recovering();
}

#[test]
#[ignore = "requires disposable local PostgreSQL with migration/admin credentials"]
fn compressed_stream_snapshot_import_matches_source_facts_effects_and_balances() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let fixture = Fixture::new();
    let source = source_fixture();
    let path = fixture.directory.join("canonical.zst");
    FileStateStore::new(&path).unwrap().save(&source).unwrap();
    assert_eq!(&fs::read(&path).unwrap()[..4], &[0x28, 0xb5, 0x2f, 0xfd]);
    let report = import_snapshot(&path, &fixture.store(), &fixture.registered()).unwrap();
    assert_eq!((report.blocks, report.transactions), (3, 4));
    assert_eq!(report.chains, vec![CHAIN]);
    assert_oracle(&fixture, &source);
    assert_eq!(
        fixture.count("asset_effects"),
        6,
        "all native legs are staged from the authoritative transaction map"
    );
    fixture.store().finalize_assets(CHAIN).unwrap();
    fixture.assert_recovering();
    let asset = source.get_asset(CHAIN, "native:2:0").unwrap();
    let balances = fixture
        .client()
        .query(
            "SELECT address,amount::text FROM explorer.nuls_service_api_asset_balances \
        WHERE deployment_namespace=$1 AND chain_key=$2 AND asset_id='native:2:0' ORDER BY address",
            &[&fixture.namespace, &CHAIN],
        )
        .unwrap()
        .into_iter()
        .map(|r| (r.get::<_, String>(0), r.get::<_, String>(1)))
        .collect::<BTreeMap<_, _>>();
    assert_eq!(balances, asset.holder_balances);
    let (expected_balances, expected_supply, expected_effects) = source_native_ledger(&source);
    assert_eq!(balances, expected_balances);
    assert_eq!(expected_effects, 6);
    assert_eq!(expected_supply, "107");
    assert_eq!(balances[&address(b"snapshot-a")], "47");
    assert_eq!(balances[&address(b"snapshot-b")], "40");
    assert_eq!(balances[&address(b"snapshot-c")], "20");
    let totals=fixture.client().query_one("SELECT count(*)::text, \
        SUM(amount) FILTER(WHERE kind='native_debit')::text,SUM(amount) FILTER(WHERE kind='native_credit')::text \
        FROM explorer.nuls_service_api_asset_effects WHERE deployment_namespace=$1 AND chain_key=$2 AND canonical AND applied",
        &[&fixture.namespace,&CHAIN]).unwrap();
    assert_eq!(
        (
            totals.get::<_, String>(0),
            totals.get::<_, String>(1),
            totals.get::<_, String>(2)
        ),
        ("6".into(), "80".into(), "187".into())
    );
    let summary=fixture.client().query_one("SELECT supply::text,effect_count::text,holder_count::text,coverage_partial FROM explorer.nuls_service_api_assets \
        WHERE deployment_namespace=$1 AND chain_key=$2 AND asset_id='native:2:0'",&[&fixture.namespace,&CHAIN]).unwrap();
    assert_eq!(summary.get::<_, String>(0), expected_supply);
    assert!(
        summary.get::<_, bool>(3),
        "107 is an observed issuance delta, not a verified global native supply"
    );
    assert_eq!(summary.get::<_, String>(1), "6");
    assert_eq!(summary.get::<_, String>(2), "3");
    assert_eq!(
        fixture.count("asset_reconciliations"),
        5,
        "only the nonfinalized window retains per-effect undo"
    );
    // Replay remains resumable and idempotent without trusting derived snapshot assets.
    import_snapshot(&path, &fixture.store(), &fixture.registered()).unwrap();
    fixture.store().finalize_assets(CHAIN).unwrap();
    assert_oracle(&fixture, &source);
    fixture.store().reconcile_tip(CHAIN, 3, &hash(100)).unwrap();
    assert!(fixture.store().publication_ready(CHAIN).unwrap());
}

#[test]
#[ignore = "requires disposable local PostgreSQL with migration/admin credentials"]
fn plain_stream_snapshot_import_matches_header_membership_and_positions() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let fixture = Fixture::new();
    let source = source_fixture();
    let path = fixture.directory.join("canonical.json");
    let mut output = BufWriter::new(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap(),
    );
    source.write_snapshot_json(&mut output).unwrap();
    drop(output);
    import_snapshot(&path, &fixture.store(), &fixture.registered()).unwrap();
    assert_oracle(&fixture, &source);
}

#[test]
#[ignore = "requires disposable local PostgreSQL with migration/admin credentials"]
fn malformed_scope_named_hash_and_duplicate_child_fields_are_rejected() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let baseline = small_value(&source_fixture());
    for case in [
        "scope",
        "block-name",
        "transaction-name",
        "duplicate-child",
        "unknown-chain",
    ] {
        let fixture = Fixture::new();
        let mut value = baseline.clone();
        let bytes = match case {
            "scope" => {
                value["chains"][CHAIN]["blocks"][hash(900)]["chain_key"] =
                    Value::String("other-chain".into());
                ordered_json(&value)
            }
            "block-name" => {
                let map = value["chains"][CHAIN]["blocks"].as_object_mut().unwrap();
                let item = map.remove(&hash(900)).unwrap();
                map.insert(hash(404), item);
                ordered_json(&value)
            }
            "transaction-name" => {
                let map = value["chains"][CHAIN]["transactions"]
                    .as_object_mut()
                    .unwrap();
                let item = map.remove(&hash(91)).unwrap();
                map.insert(hash(405), item);
                ordered_json(&value)
            }
            "unknown-chain" => {
                let map = value["chains"].as_object_mut().unwrap();
                let item = map.remove(CHAIN).unwrap();
                map.insert("unknown-chain".into(), item);
                ordered_json(&value)
            }
            _ => {
                let record = &value["chains"][CHAIN]["blocks"][hash(900)];
                assert_eq!(record["chain_key"], CHAIN);
                assert_eq!(record["block"]["header"]["hash"], hash(900));
                let (original, duplicate) = duplicate_canonical(record);
                replace_exact_record(&value, &original, &duplicate)
            }
        };
        let path = fixture.write("malformed.json", &bytes);
        assert!(
            import_snapshot(&path, &fixture.store(), &fixture.registered()).is_err(),
            "must reject {case}"
        );
        fixture.assert_recovering();
        assert_eq!(fixture.count("transaction_inclusions"), 0);
    }
    // This same duplicate in a DERIVED transfer is intentionally irrelevant:
    // IgnoreMap/IgnoredAny must not promote it into authoritative ledger facts.
    let fixture = Fixture::new();
    let transfers = baseline["chains"][CHAIN]["asset_transfers"]
        .as_object()
        .unwrap();
    let (name, record) = transfers
        .iter()
        .next()
        .expect("fixture contains observed native transfers");
    assert!(name.starts_with("native:"));
    let (original, duplicate) = duplicate_canonical(record);
    let path = fixture.write(
        "ignored-derived-duplicate.json",
        &replace_exact_record(&baseline, &original, &duplicate),
    );
    import_snapshot(&path, &fixture.store(), &fixture.registered())
        .expect("duplicate in an ignored derived field is not authority");
    let source = source_fixture();
    assert_oracle(&fixture, &source);
    fixture.store().finalize_assets(CHAIN).unwrap();
    fixture.assert_recovering();
    let balances = fixture
        .client()
        .query(
            "SELECT address,amount::text FROM explorer.nuls_service_api_asset_balances \
        WHERE deployment_namespace=$1 AND chain_key=$2 AND asset_id='native:2:0'",
            &[&fixture.namespace, &CHAIN],
        )
        .unwrap()
        .into_iter()
        .map(|row| (row.get::<_, String>(0), row.get::<_, String>(1)))
        .collect::<BTreeMap<_, _>>();
    assert_eq!(balances, source_native_ledger(&source).0);
    assert_eq!(fixture.count("asset_effects"), 6);
}

#[test]
#[ignore = "requires disposable local PostgreSQL with migration/admin credentials"]
fn truncated_zstd_is_rejected_and_does_not_publish_retained_rows() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let fixture = Fixture::new();
    let source = reference_fixture();
    let original = fixture.directory.join("original.zst");
    FileStateStore::new(&original)
        .unwrap()
        .save(&source)
        .unwrap();
    import_snapshot(&original, &fixture.store(), &fixture.registered())
        .expect("valid compressed control must import before the truncation regression");
    let mut bytes = fs::read(original).unwrap();
    bytes.truncate(bytes.len() - 1);
    let path = fixture.write("truncated.zst", &bytes);
    assert!(import_snapshot(&path, &fixture.store(), &fixture.registered()).is_err());
    fixture.assert_recovering();
}

#[test]
#[ignore = "requires disposable local PostgreSQL; regression must reject late/unsupported schema before writing rows"]
fn root_schema_must_be_validated_before_any_row_import() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let value = small_value(&reference_fixture());
    for (name, bytes) in [
        (
            "early-invalid",
            format!("{{\"schema_version\":2,\"chains\":{}}}", value["chains"]),
        ),
        (
            "late-invalid",
            format!("{{\"chains\":{},\"schema_version\":2}}", value["chains"]),
        ),
        (
            "missing-version",
            format!("{{\"chains\":{}}}", value["chains"]),
        ),
    ] {
        let fixture = Fixture::new();
        let path = fixture.write("version.json", bytes.as_bytes());
        assert!(import_snapshot(&path, &fixture.store(), &fixture.registered()).is_err());
        fixture.assert_recovering();
        assert_eq!(
            fixture.count("blocks"),
            0,
            "{name}: unsupported schemas must never write block facts"
        );
    }
}

#[test]
#[ignore = "requires disposable local PostgreSQL; regression must validate snapshot canonical references"]
fn canonical_height_reference_disagreement_cannot_be_accepted() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let fixture = Fixture::new();
    let mut value = small_value(&reference_fixture());
    let control = fixture.write("valid-reference.json", &ordered_json(&value));
    import_snapshot(&control, &fixture.store(), &fixture.registered())
        .expect("control snapshot must succeed before testing reference corruption");
    value["chains"][CHAIN]["canonical_heights"]["1"] = Value::String(hash(999));
    let path = fixture.write("wrong-reference.json", &ordered_json(&value));
    assert!(
        import_snapshot(&path, &fixture.store(), &fixture.registered()).is_err(),
        "canonical flags and canonical_heights must identify the same source branch"
    );
    fixture.assert_recovering();
}

#[test]
#[ignore = "requires disposable local PostgreSQL; regression must reject duplicate fact keys across flushes"]
fn duplicate_record_key_across_batch_boundary_cannot_inflate_import_report() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let fixture = Fixture::new();
    let mut entries = Vec::new();
    for height in 1..=128 {
        let item = nuls_service_api::IndexedBlock {
            chain_key: CHAIN.into(),
            block: block(height, height, height - 1, vec![]),
            canonical: true,
            finality: IndexFinality::Finalized,
        };
        entries.push(format!(
            "{}:{}",
            serde_json::to_string(&hash(height)).unwrap(),
            serde_json::to_string(&item).unwrap()
        ));
    }
    entries.push(entries[0].clone());
    let references = (1..=128)
        .map(|height| {
            format!(
                "\"{height}\":{}",
                serde_json::to_string(&hash(height)).unwrap()
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let bytes=format!("{{\"schema_version\":1,\"chains\":{{\"{CHAIN}\":{{\"blocks\":{{{}}},\"canonical_heights\":{{{references}}},\"transactions\":{{}}}}}}}}",entries.join(","));
    let path = fixture.write("duplicate-fact.json", bytes.as_bytes());
    let result = import_snapshot(&path, &fixture.store(), &fixture.registered());
    let stored = fixture.count("blocks");
    assert!(
        result.is_err(),
        "a duplicate JSON map key is malformed even when SQL upserts are idempotent: result={result:?}, stored_blocks={stored}"
    );
    fixture.assert_recovering();
}

#[test]
#[ignore = "requires disposable local PostgreSQL; regression exercises a bounded 16MiB+ discarded record"]
fn oversized_discarded_block_body_must_not_bypass_record_size_limit() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let fixture = Fixture::new();
    let mut value = small_value(&reference_fixture());
    let control = fixture.write("valid-size-control.json", &ordered_json(&value));
    import_snapshot(&control, &fixture.store(), &fixture.registered())
        .expect("control snapshot must succeed before testing record size");
    let mut orphan = value["chains"][CHAIN]["blocks"][hash(1)].clone();
    orphan["canonical"] = Value::Bool(false);
    orphan["block"]["header"]["hash"] = Value::String(hash(555));
    orphan["block"]["transactions"] = serde_json::json!([transaction(123, vec![], vec![])]);
    orphan["block"]["transactions"][0]["contract_input"] =
        Value::String(format!("0x{}", "ab".repeat(8 * 1024 * 1024 + 1)));
    value["chains"][CHAIN]["blocks"][hash(555)] = orphan;
    let path = fixture.write("oversized-record.json", &ordered_json(&value));
    assert!(
        import_snapshot(&path, &fixture.store(), &fixture.registered()).is_err(),
        "per-record limits must be applied before allocating or discarding complete block bodies"
    );
    fixture.assert_recovering();
}
