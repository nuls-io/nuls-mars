//! Bounded, read-only inspection of legacy canonical snapshots.
//!
//! This never hydrates `CanonicalIndex` or connects to a database. SHA-256
//! multiset summaries are discrepancy screens, not proofs of membership or
//! chain continuity; deterministic full-history verification belongs in SQL.
use std::cell::Cell;
use std::collections::BTreeSet;
use std::fmt;
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::rc::Rc;

use serde::de::{DeserializeSeed, Error, IgnoredAny, MapAccess, Visitor};
use sha2::{Digest, Sha256};

// Match the existing streaming SQL import's decoded/record/window budgets.
const MAX_RECORD_BYTES: usize = 16 * 1024 * 1024;
const MAX_DECODED_BYTES: u64 = 64 * 1024 * 1024 * 1024;
const MAX_CHAINS: usize = 64;

// Identity projections deliberately skip inline transaction bodies, coin data,
// logs and caches. Even one bounded record need not be fully materialized.
// This is a coverage screen, not validation of the complete public DTO.
#[derive(serde::Deserialize)]
struct InspectedBlock {
    chain_key: String,
    canonical: bool,
    block: BlockIdentity,
}
#[derive(serde::Deserialize)]
struct BlockIdentity {
    header: HeaderIdentity,
    transaction_hashes: Vec<String>,
}
#[derive(serde::Deserialize)]
struct HeaderIdentity {
    hash: String,
    height: u64,
}
#[derive(serde::Deserialize)]
struct InspectedTransaction {
    chain_key: String,
    canonical: bool,
    transaction: TransactionIdentity,
    receipt: Option<ReceiptIdentity>,
}
#[derive(serde::Deserialize)]
struct TransactionIdentity {
    hash: String,
    block_hash: Option<String>,
    block_height: Option<u64>,
}
#[derive(serde::Deserialize)]
struct ReceiptIdentity {
    transaction_hash: String,
    block_hash: String,
    block_height: u64,
}

#[derive(Debug, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotInspection {
    pub structural_audit_verified: bool,
    pub chains: Vec<ChainInspection>,
}

#[derive(Debug, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChainInspection {
    pub chain_key: String,
    pub block_records: u64,
    pub transaction_records: u64,
    pub canonical_blocks: u64,
    pub canonical_transactions: u64,
    pub canonical_references: u64,
    pub first_height: Option<u64>,
    pub last_height: Option<u64>,
    pub tip_hash: Option<String>,
    pub reference_first_height: Option<u64>,
    pub reference_last_height: Option<u64>,
    pub reference_range_contiguous: bool,
    pub block_reference_summaries_match: bool,
    /// Legacy header-only replays can omit traversal hashes while retaining
    /// canonical transaction records. A mismatch requires investigation, not
    /// deletion of those records or an automatic claim of lost history.
    pub block_transaction_summaries_match: bool,
    pub block_identity_summary: String,
    pub reference_identity_summary: String,
    pub block_transaction_summary: String,
    pub transaction_identity_summary: String,
    #[serde(skip)]
    block_digest: [u8; 32],
    #[serde(skip)]
    reference_digest: [u8; 32],
    #[serde(skip)]
    block_transaction_digest: [u8; 32],
    #[serde(skip)]
    transaction_digest: [u8; 32],
    #[serde(skip)]
    block_transactions: u64,
}

#[derive(Default)]
struct Budget {
    used: Cell<usize>,
    limit: Cell<usize>,
}
impl Budget {
    fn begin(&self, limit: usize) {
        self.used.set(0);
        self.limit.set(limit);
    }
    fn end(&self) {
        self.limit.set(0);
    }
}
struct BudgetReader<R> {
    inner: R,
    budget: Rc<Budget>,
    remaining: u64,
}
impl<R: Read> Read for BudgetReader<R> {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        if self.budget.limit.get() > 0 && self.budget.used.get() >= self.budget.limit.get() {
            return Err(std::io::Error::other(
                "snapshot inspection record exceeds budget",
            ));
        }
        if self.remaining == 0 {
            let mut probe = [0];
            return match self.inner.read(&mut probe)? {
                0 => Ok(0),
                _ => Err(std::io::Error::other("snapshot decoded limit exceeded")),
            };
        }
        let mut limit = bytes
            .len()
            .min(self.remaining.min(usize::MAX as u64) as usize);
        if self.budget.limit.get() > 0 {
            limit = limit.min(self.budget.limit.get() - self.budget.used.get());
        }
        let n = self.inner.read(&mut bytes[..limit])?;
        self.remaining -= n as u64;
        self.budget
            .used
            .set(self.budget.used.get().saturating_add(n));
        Ok(n)
    }
}

pub fn inspect_snapshot(
    path: &Path,
    registered: &BTreeSet<String>,
) -> Result<SnapshotInspection, String> {
    if registered.is_empty() || registered.len() > MAX_CHAINS {
        return Err("snapshot inspection requires 1..64 registered chains".into());
    }
    // Check before open so accidental FIFO/device paths do not block or consume
    // a stream. Check the opened descriptor again before reading its contents.
    if !std::fs::metadata(path)
        .map_err(|_| "inspection metadata unavailable")?
        .is_file()
    {
        return Err("inspection snapshot must be a regular file".into());
    }
    let file = File::open(path).map_err(|_| "inspection snapshot could not be opened")?;
    if !file
        .metadata()
        .map_err(|_| "inspection metadata unavailable")?
        .is_file()
    {
        return Err("inspection snapshot must be a regular file".into());
    }
    inspect_snapshot_reader(file, registered)
}

/// Explicit streaming input, including compressed stdin. Path-based callers
/// still require a regular file; special files are never opened implicitly.
pub fn inspect_snapshot_reader<R: Read>(
    input: R,
    registered: &BTreeSet<String>,
) -> Result<SnapshotInspection, String> {
    if registered.is_empty() || registered.len() > MAX_CHAINS {
        return Err("snapshot inspection requires 1..64 registered chains".into());
    }
    let mut input = BufReader::with_capacity(128 * 1024, input);
    let compressed = input
        .fill_buf()
        .map_err(|_| "inspection input unreadable")?
        .starts_with(&[0x28, 0xb5, 0x2f, 0xfd]);
    if compressed {
        let mut decoder = zstd::stream::read::Decoder::with_buffer(input)
            .map_err(|_| "inspection decompressor failed")?;
        decoder
            .window_log_max(27)
            .map_err(|_| "inspection decompressor window rejected")?;
        inspect_reader(decoder, registered, MAX_DECODED_BYTES)
    } else {
        inspect_reader(input, registered, MAX_DECODED_BYTES)
    }
}

fn inspect_reader<R: Read>(
    reader: R,
    registered: &BTreeSet<String>,
    max_decoded: u64,
) -> Result<SnapshotInspection, String> {
    let budget = Rc::new(Budget::default());
    let reader = BudgetReader {
        inner: BufReader::with_capacity(128 * 1024, reader),
        budget: Rc::clone(&budget),
        remaining: max_decoded,
    };
    let mut de = serde_json::Deserializer::from_reader(reader);
    let mut report = SnapshotInspection::default();
    Root {
        registered,
        report: &mut report,
        budget: &budget,
    }
    .deserialize(&mut de)
    .map_err(|error| {
        format!(
            "snapshot inspection rejected input: category={:?} line={} column={}",
            error.classify(),
            error.line(),
            error.column()
        )
    })?;
    de.end()
        .map_err(|_| "inspection snapshot has invalid trailing data")?;
    if report.chains.is_empty() {
        return Err("inspection snapshot has no registered chains".into());
    }
    for chain in &mut report.chains {
        chain.reference_range_contiguous =
            match (chain.reference_first_height, chain.reference_last_height) {
                (Some(first), Some(last)) => {
                    last.checked_sub(first).and_then(|n| n.checked_add(1))
                        == Some(chain.canonical_references)
                }
                _ => false,
            };
        chain.block_reference_summaries_match = chain.canonical_blocks
            == chain.canonical_references
            && chain.block_digest == chain.reference_digest;
        chain.block_transaction_summaries_match = chain.block_transactions
            == chain.canonical_transactions
            && chain.block_transaction_digest == chain.transaction_digest;
        chain.block_identity_summary = hex(&chain.block_digest);
        chain.reference_identity_summary = hex(&chain.reference_digest);
        chain.block_transaction_summary = hex(&chain.block_transaction_digest);
        chain.transaction_identity_summary = hex(&chain.transaction_digest);
    }
    Ok(report)
}

fn hash(value: &str) -> Result<String, &'static str> {
    let raw = value.strip_prefix("0x").unwrap_or(value);
    if raw.len() != 128 || !raw.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("invalid canonical hash");
    }
    Ok(raw.to_ascii_lowercase())
}
fn accumulate(summary: &mut [u8; 32], fields: &[&[u8]]) {
    let mut digest = Sha256::new();
    digest.update(b"nuls-snapshot-inspection-v1\0");
    for field in fields {
        digest.update((field.len() as u64).to_be_bytes());
        digest.update(field);
    }
    let digest = digest.finalize();
    let mut carry = 0u16;
    for (sum, byte) in summary.iter_mut().zip(digest.iter()).rev() {
        let value = u16::from(*sum) + u16::from(*byte) + carry;
        *sum = value as u8;
        carry = value >> 8;
    }
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
fn next_key<'de, M: MapAccess<'de>>(
    map: &mut M,
    budget: &Budget,
) -> Result<Option<String>, M::Error> {
    budget.begin(4096);
    let key = map.next_key::<String>();
    budget.end();
    let key = key?;
    if key.as_ref().is_some_and(|key| key.len() > 1024) {
        return Err(M::Error::custom("snapshot key exceeds bound"));
    }
    Ok(key)
}

struct Root<'a> {
    registered: &'a BTreeSet<String>,
    report: &'a mut SnapshotInspection,
    budget: &'a Budget,
}
impl<'de> DeserializeSeed<'de> for Root<'_> {
    type Value = ();
    fn deserialize<D: serde::Deserializer<'de>>(self, de: D) -> Result<(), D::Error> {
        de.deserialize_map(self)
    }
}
impl<'de> Visitor<'de> for Root<'_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("canonical snapshot envelope")
    }
    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<(), M::Error> {
        let mut seen = BTreeSet::new();
        let mut version = false;
        let mut chains = false;
        while let Some(key) = next_key(&mut map, self.budget)? {
            if !seen.insert(key.clone()) {
                return Err(M::Error::custom("duplicate root field"));
            }
            match key.as_str() {
                "schema_version" => {
                    if map.next_value::<u16>()? != 1 {
                        return Err(M::Error::custom("unsupported snapshot version"));
                    }
                    version = true;
                }
                "chains" if version => {
                    map.next_value_seed(Chains {
                        registered: self.registered,
                        report: self.report,
                        budget: self.budget,
                    })?;
                    chains = true;
                }
                _ => return Err(M::Error::custom("unknown or out-of-order snapshot field")),
            }
        }
        if !version || !chains {
            return Err(M::Error::custom("incomplete snapshot envelope"));
        }
        Ok(())
    }
}
struct Chains<'a> {
    registered: &'a BTreeSet<String>,
    report: &'a mut SnapshotInspection,
    budget: &'a Budget,
}
impl<'de> DeserializeSeed<'de> for Chains<'_> {
    type Value = ();
    fn deserialize<D: serde::Deserializer<'de>>(self, de: D) -> Result<(), D::Error> {
        de.deserialize_map(self)
    }
}
impl<'de> Visitor<'de> for Chains<'_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("registered chain map")
    }
    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<(), M::Error> {
        let mut seen = BTreeSet::new();
        while let Some(key) = next_key(&mut map, self.budget)? {
            if !self.registered.contains(&key)
                || !seen.insert(key.clone())
                || seen.len() > MAX_CHAINS
            {
                return Err(M::Error::custom("unknown or duplicate chain"));
            }
            let mut report = ChainInspection {
                chain_key: key.clone(),
                ..Default::default()
            };
            map.next_value_seed(Chain {
                chain: &key,
                report: &mut report,
                budget: self.budget,
            })?;
            self.report.chains.push(report);
        }
        Ok(())
    }
}
struct Chain<'a> {
    chain: &'a str,
    report: &'a mut ChainInspection,
    budget: &'a Budget,
}
impl<'de> DeserializeSeed<'de> for Chain<'_> {
    type Value = ();
    fn deserialize<D: serde::Deserializer<'de>>(self, de: D) -> Result<(), D::Error> {
        de.deserialize_map(self)
    }
}
impl<'de> Visitor<'de> for Chain<'_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("chain facts")
    }
    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<(), M::Error> {
        let mut seen = BTreeSet::new();
        let mut blocks = false;
        let mut transactions = false;
        let mut refs = false;
        while let Some(key) = next_key(&mut map, self.budget)? {
            if !seen.insert(key.clone()) {
                return Err(M::Error::custom("duplicate chain field"));
            }
            match key.as_str() {
                "blocks" => {
                    map.next_value_seed(Records {
                        chain: self.chain,
                        report: self.report,
                        budget: self.budget,
                        blocks: true,
                    })?;
                    blocks = true;
                }
                "transactions" if blocks => {
                    map.next_value_seed(Records {
                        chain: self.chain,
                        report: self.report,
                        budget: self.budget,
                        blocks: false,
                    })?;
                    transactions = true;
                }
                "canonical_heights" if blocks => {
                    map.next_value_seed(References {
                        report: self.report,
                        budget: self.budget,
                    })?;
                    refs = true;
                }
                "accounts" | "contracts" | "assets" | "asset_transfers" => {
                    map.next_value_seed(IgnoreMap {
                        budget: self.budget,
                    })?;
                }
                _ => return Err(M::Error::custom("unknown or out-of-order chain field")),
            }
        }
        if !blocks || !transactions || !refs {
            return Err(M::Error::custom("missing canonical facts or references"));
        }
        Ok(())
    }
}
struct Records<'a> {
    chain: &'a str,
    report: &'a mut ChainInspection,
    budget: &'a Budget,
    blocks: bool,
}
impl<'de> DeserializeSeed<'de> for Records<'_> {
    type Value = ();
    fn deserialize<D: serde::Deserializer<'de>>(self, de: D) -> Result<(), D::Error> {
        de.deserialize_map(self)
    }
}
impl<'de> Visitor<'de> for Records<'_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("bounded ordered fact records")
    }
    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<(), M::Error> {
        let mut previous = None;
        while let Some(key) = next_key(&mut map, self.budget)? {
            let normalized = hash(&key).map_err(M::Error::custom)?;
            if previous.as_ref().is_some_and(|prior| prior >= &key) {
                return Err(M::Error::custom("duplicate or unordered fact key"));
            }
            previous = Some(key);
            self.budget.begin(MAX_RECORD_BYTES);
            if self.blocks {
                let item = map.next_value::<InspectedBlock>();
                self.budget.end();
                let item = item?;
                if item.chain_key != self.chain
                    || hash(&item.block.header.hash).map_err(M::Error::custom)? != normalized
                {
                    return Err(M::Error::custom("block scope or identity mismatch"));
                }
                self.report.block_records += 1;
                if !item.canonical {
                    continue;
                }
                self.report.canonical_blocks += 1;
                let height = item.block.header.height;
                self.report.first_height =
                    Some(self.report.first_height.map_or(height, |n| n.min(height)));
                if self.report.last_height.is_none_or(|n| height > n) {
                    self.report.last_height = Some(height);
                    self.report.tip_hash = Some(normalized.clone());
                }
                accumulate(
                    &mut self.report.block_digest,
                    &[&height.to_be_bytes(), normalized.as_bytes()],
                );
                for tx in item.block.transaction_hashes {
                    let tx = hash(&tx).map_err(M::Error::custom)?;
                    accumulate(
                        &mut self.report.block_transaction_digest,
                        &[&height.to_be_bytes(), normalized.as_bytes(), tx.as_bytes()],
                    );
                    self.report.block_transactions += 1;
                }
            } else {
                let item = map.next_value::<InspectedTransaction>();
                self.budget.end();
                let item = item?;
                if item.chain_key != self.chain
                    || hash(&item.transaction.hash).map_err(M::Error::custom)? != normalized
                {
                    return Err(M::Error::custom("transaction scope or identity mismatch"));
                }
                self.report.transaction_records += 1;
                if !item.canonical {
                    continue;
                }
                let height = item
                    .transaction
                    .block_height
                    .ok_or_else(|| M::Error::custom("canonical transaction has no height"))?;
                let block = hash(
                    item.transaction
                        .block_hash
                        .as_deref()
                        .ok_or_else(|| M::Error::custom("canonical transaction has no block"))?,
                )
                .map_err(M::Error::custom)?;
                if let Some(receipt) = item.receipt {
                    if hash(&receipt.transaction_hash).map_err(M::Error::custom)? != normalized
                        || hash(&receipt.block_hash).map_err(M::Error::custom)? != block
                        || receipt.block_height != height
                    {
                        return Err(M::Error::custom("receipt association mismatch"));
                    }
                }
                accumulate(
                    &mut self.report.transaction_digest,
                    &[
                        &height.to_be_bytes(),
                        block.as_bytes(),
                        normalized.as_bytes(),
                    ],
                );
                self.report.canonical_transactions += 1;
            }
        }
        Ok(())
    }
}
struct References<'a> {
    report: &'a mut ChainInspection,
    budget: &'a Budget,
}
impl<'de> DeserializeSeed<'de> for References<'_> {
    type Value = ();
    fn deserialize<D: serde::Deserializer<'de>>(self, de: D) -> Result<(), D::Error> {
        de.deserialize_map(self)
    }
}
impl<'de> Visitor<'de> for References<'_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("canonical height references")
    }
    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<(), M::Error> {
        let mut previous: Option<(String, u64)> = None;
        let mut order = 0u8;
        while let Some(key) = next_key(&mut map, self.budget)? {
            let height = key
                .parse::<u64>()
                .map_err(|_| M::Error::custom("invalid reference height"))?;
            if height.to_string() != key {
                return Err(M::Error::custom("noncanonical reference height"));
            }
            if let Some((prior, n)) = &previous {
                let lexical = key > *prior;
                let numeric = height > *n;
                if (order == 1 && !numeric) || (order == 2 && !lexical) || (!numeric && !lexical) {
                    return Err(M::Error::custom("duplicate or unordered reference height"));
                }
                if order == 0 && numeric != lexical {
                    order = if numeric { 1 } else { 2 };
                }
            }
            previous = Some((key, height));
            self.budget.begin(4096);
            let value = map.next_value::<String>();
            self.budget.end();
            let value = hash(&value?).map_err(M::Error::custom)?;
            accumulate(
                &mut self.report.reference_digest,
                &[&height.to_be_bytes(), value.as_bytes()],
            );
            self.report.canonical_references += 1;
            self.report.reference_first_height = Some(
                self.report
                    .reference_first_height
                    .map_or(height, |n| n.min(height)),
            );
            self.report.reference_last_height = Some(
                self.report
                    .reference_last_height
                    .map_or(height, |n| n.max(height)),
            );
        }
        Ok(())
    }
}
struct IgnoreMap<'a> {
    budget: &'a Budget,
}
impl<'de> DeserializeSeed<'de> for IgnoreMap<'_> {
    type Value = ();
    fn deserialize<D: serde::Deserializer<'de>>(self, de: D) -> Result<(), D::Error> {
        de.deserialize_map(self)
    }
}
impl<'de> Visitor<'de> for IgnoreMap<'_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("derived record map")
    }
    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<(), M::Error> {
        while next_key(&mut map, self.budget)?.is_some() {
            self.budget.begin(MAX_RECORD_BYTES);
            let result = map.next_value::<IgnoredAny>();
            self.budget.end();
            result?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn registered() -> BTreeSet<String> {
        BTreeSet::from(["mars-testnet".to_owned()])
    }
    fn h(value: u64) -> String {
        format!("{value:0128x}")
    }
    fn fixture(heights: &[u64], orphan: bool) -> Value {
        let mut blocks = serde_json::Map::new();
        let mut transactions = serde_json::Map::new();
        let mut references = serde_json::Map::new();
        for (height, canonical) in heights
            .iter()
            .copied()
            .map(|n| (n, true))
            .chain(orphan.then_some((99, false)))
        {
            let hash = h(height);
            let tx = h(height + 1000);
            let transaction = json!({"hash":tx,"transaction_type":1,"timestamp":height,"size_bytes":1,"block_hash":hash,"block_height":height,"inputs":[],"outputs":[]});
            blocks.insert(hash.clone(),json!({"chain_key":"mars-testnet","canonical":canonical,"finality":"observed","block":{"header":{"hash":hash,"parent_hash":h(height-1),"state_root":h(0),"merkle_root":h(0),"height":height,"time":height,"transaction_count":1},"body_available":true,"transaction_hashes":[tx],"transactions":[transaction.clone()]}}));
            transactions.insert(tx,json!({"chain_key":"mars-testnet","canonical":canonical,"transaction":transaction,"receipt":null}));
            if canonical {
                references.insert(height.to_string(), json!(hash));
            }
        }
        json!({"blocks":blocks,"canonical_heights":references,"transactions":transactions,"accounts":{},"contracts":{},"assets":{},"asset_transfers":{}})
    }
    fn envelope(chain: &Value) -> String {
        format!("{{\"schema_version\":1,\"chains\":{{\"mars-testnet\":{chain}}}}}")
    }
    fn inspect(input: &str) -> Result<SnapshotInspection, String> {
        inspect_reader(input.as_bytes(), &registered(), MAX_DECODED_BYTES)
    }

    #[test]
    fn streams_canonical_counts_and_summaries_without_orphan_false_positives() {
        let report = inspect(&envelope(&fixture(&[1, 2, 3], true))).unwrap();
        assert!(!report.structural_audit_verified);
        let chain = &report.chains[0];
        assert_eq!((chain.block_records, chain.transaction_records), (4, 4));
        assert_eq!(
            (
                chain.canonical_blocks,
                chain.canonical_transactions,
                chain.canonical_references
            ),
            (3, 3, 3)
        );
        assert_eq!((chain.first_height, chain.last_height), (Some(1), Some(3)));
        assert_eq!(chain.tip_hash, Some(h(3)));
        assert!(chain.reference_range_contiguous);
        assert!(chain.block_reference_summaries_match);
        assert!(chain.block_transaction_summaries_match);
        assert_eq!(chain.block_identity_summary.len(), 64);
    }

    #[test]
    fn references_accept_both_legacy_lexical_and_numeric_key_order() {
        let fixture = fixture(&(1..=12).collect::<Vec<_>>(), false);
        let lexical = envelope(&fixture);
        assert!(inspect(&lexical).unwrap().chains[0].reference_range_contiguous);
        let references = fixture["canonical_heights"].to_string();
        let numeric = format!(
            "{{{}}}",
            (1..=12)
                .map(|height| format!("\"{height}\":\"{}\"", h(height)))
                .collect::<Vec<_>>()
                .join(",")
        );
        let numeric = lexical.replace(&references, &numeric);
        let report = inspect(&numeric).unwrap();
        assert!(report.chains[0].reference_range_contiguous);
        assert!(report.chains[0].block_reference_summaries_match);
    }

    #[test]
    fn missing_height_or_mismatched_membership_is_reported_without_claiming_audit() {
        let report = inspect(&envelope(&fixture(&[1, 3], false))).unwrap();
        assert!(!report.chains[0].reference_range_contiguous);
        let mut snapshot = fixture(&[1, 2], false);
        snapshot["canonical_heights"]["1"] = json!(h(2));
        snapshot["transactions"]
            .as_object_mut()
            .unwrap()
            .remove(&h(1001));
        let report = inspect(&envelope(&snapshot)).unwrap();
        assert!(!report.chains[0].block_reference_summaries_match);
        assert!(!report.chains[0].block_transaction_summaries_match);
        assert!(!report.structural_audit_verified);
    }

    #[test]
    fn rejects_duplicate_fields_hashes_heights_bad_scope_and_invalid_envelopes() {
        let snapshot = fixture(&[1, 2], false);
        let input = envelope(&snapshot);
        let duplicate_block = format!("\"blocks\":{{\"{}\":{},", h(1), snapshot["blocks"][h(1)]);
        let bad_inputs = [
            input.replace(
                "\"schema_version\":1",
                "\"schema_version\":1,\"schema_version\":1",
            ),
            input.replacen("\"blocks\":{", &duplicate_block, 1),
            input.replace(
                "\"canonical_heights\":{",
                "\"canonical_heights\":{\"1\":\"00\",",
            ),
            input.replace("\"1\":", "\"01\":"),
            input.replace("\"schema_version\":1", "\"schema_version\":2"),
            input.replace(
                "\"chain_key\":\"mars-testnet\"",
                "\"chain_key\":\"other-chain\"",
            ),
            input[..input.len() - 1].to_owned(),
            input.clone() + "{}",
            "{\"chains\":{},\"schema_version\":1}".into(),
            "{\"schema_version\":1,\"chains\":{}}".into(),
        ];
        for input in bad_inputs {
            assert!(inspect(&input).is_err(), "accepted malformed snapshot");
        }
        let mut missing = snapshot.clone();
        missing.as_object_mut().unwrap().remove("canonical_heights");
        assert!(inspect(&envelope(&missing)).is_err());
        let mut wrong_identity = snapshot;
        wrong_identity["blocks"][h(1)]["block"]["header"]["hash"] = json!(h(4));
        assert!(inspect(&envelope(&wrong_identity)).is_err());
    }

    #[test]
    fn rejects_mismatched_receipt_association() {
        let mut snapshot = fixture(&[1], false);
        snapshot["transactions"][h(1001)]["receipt"] = json!({"transaction_hash":h(1001),"block_hash":h(2),"block_height":1,"transaction_index":0,"success":true,"gas_used":1,"effective_gas_price":"1","contract_address":null,"log_count":0,"logs":[]});
        assert!(inspect(&envelope(&snapshot)).is_err());
    }

    #[test]
    fn enforces_decoded_record_key_and_ignored_record_budgets() {
        let input = envelope(&fixture(&[1], false));
        assert!(inspect_reader(input.as_bytes(), &registered(), input.len() as u64 - 1).is_err());
        let budget = Rc::new(Budget::default());
        budget.begin(4);
        let mut reader = BudgetReader {
            inner: b"abcdefgh".as_slice(),
            budget: budget.clone(),
            remaining: 100,
        };
        let mut output = [0; 8];
        assert_eq!(reader.read(&mut output).unwrap(), 4);
        assert!(reader.read(&mut output).is_err());
        let large_key = "a".repeat(5000);
        assert!(inspect(&input.replace(
            "\"accounts\":{}",
            &format!("\"accounts\":{{\"{large_key}\":0}}")
        ))
        .is_err());
        let large = "x".repeat(MAX_RECORD_BYTES + 1);
        assert!(inspect(&input.replace(
            "\"accounts\":{}",
            &format!("\"accounts\":{{\"a\":\"{large}\"}}")
        ))
        .is_err());
    }

    #[test]
    fn compressed_and_plain_files_produce_identical_reports() {
        let input = envelope(&fixture(&[1, 2], false));
        let directory = std::env::temp_dir().join(format!(
            "nuls-snapshot-inspect-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        assert!(inspect_snapshot(&directory, &registered()).is_err());
        let plain = directory.join("snapshot.json");
        let compressed = directory.join("snapshot.zst");
        std::fs::write(&plain, &input).unwrap();
        std::fs::write(
            &compressed,
            zstd::stream::encode_all(input.as_bytes(), 1).unwrap(),
        )
        .unwrap();
        let plain_report = inspect_snapshot(&plain, &registered()).unwrap();
        let compressed_report = inspect_snapshot(&compressed, &registered()).unwrap();
        assert_eq!(
            serde_json::to_value(plain_report).unwrap(),
            serde_json::to_value(compressed_report).unwrap()
        );
        assert!(inspect_snapshot_reader(input.as_bytes(), &BTreeSet::new()).is_err());
        std::fs::remove_file(plain).unwrap();
        std::fs::remove_file(compressed).unwrap();
        std::fs::remove_dir(directory).unwrap();
    }
}
