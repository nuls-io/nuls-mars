//! Bounded migration from a legacy file into normalized SQL facts.
//! No `CanonicalIndex` is restored. Derived balances/caches are not authority.
use std::cell::Cell;
use std::collections::BTreeSet;
use std::fmt;
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::rc::Rc;

use crate::{IndexedBlock, IndexedTransaction, PgQueryStore};
use serde::de::{DeserializeSeed, Error, IgnoredAny, MapAccess, Visitor};

const BATCH: usize = 128;
const MAX_BATCH_BYTES: usize = 16 * 1024 * 1024;
const MAX_RECORD_BYTES: usize = 16 * 1024 * 1024;
const MAX_DECODED_BYTES: u64 = 64 * 1024 * 1024 * 1024;

#[derive(Debug, Default, serde::Serialize)]
pub struct ImportReport {
    pub blocks: u64,
    pub transactions: u64,
    pub chains: Vec<String>,
}

pub fn import_snapshot(
    path: &Path,
    store: &PgQueryStore,
    registered: &BTreeSet<String>,
) -> Result<ImportReport, String> {
    let file = File::open(path).map_err(|_| "migration snapshot could not be opened")?;
    if !file
        .metadata()
        .map_err(|_| "migration snapshot metadata unavailable")?
        .is_file()
    {
        return Err("migration snapshot must be a regular file".into());
    }
    let mut input = BufReader::with_capacity(128 * 1024, file);
    let compressed = input
        .fill_buf()
        .map_err(|_| "migration snapshot could not be read")?
        .starts_with(&[0x28, 0xb5, 0x2f, 0xfd]);
    let reader: Box<dyn Read> = if compressed {
        let mut decoder = zstd::stream::read::Decoder::with_buffer(input)
            .map_err(|_| "migration decompressor failed")?;
        decoder
            .window_log_max(27)
            .map_err(|_| "migration decompressor window rejected")?;
        Box::new(decoder)
    } else {
        Box::new(input)
    };
    let reader = BoundedRead {
        inner: reader,
        remaining: MAX_DECODED_BYTES,
    };
    let budget = Rc::new(ReadBudget::default());
    let reader = BudgetRead {
        inner: BufReader::with_capacity(128 * 1024, reader),
        budget: Rc::clone(&budget),
    };
    let mut de = serde_json::Deserializer::from_reader(reader);
    let mut report = ImportReport::default();
    Root {
        store,
        registered,
        report: &mut report,
        budget: &budget,
    }
    .deserialize(&mut de)
    .map_err(|error| {
        eprintln!(
            "snapshot migration parser failure: category={:?} line={} column={}",
            error.classify(),
            error.line(),
            error.column()
        );
        "migration snapshot validation/import failed; recovering rows retained for resumable retry"
    })?;
    de.end()
        .map_err(|_| "migration snapshot has invalid trailing data; rows remain recovering")?;
    if report.chains.is_empty() {
        return Err("migration snapshot contains no registered chain".into());
    }
    for chain in &report.chains {
        store.finish_import(chain).map_err(|error| {
            // Error category only: never log SQL, credentials or record data.
            eprintln!(
                "snapshot migration final validation failed: code={:?}",
                error.code
            );
            "migration canonical continuity and coverage validation failed"
        })?;
    }
    Ok(report)
}

#[derive(Default)]
struct ReadBudget {
    used: Cell<usize>,
    limit: Cell<usize>,
}
impl ReadBudget {
    fn begin(&self) {
        self.used.set(0);
        self.limit.set(MAX_RECORD_BYTES);
    }
    fn end(&self) {
        self.limit.set(0);
    }
}
struct BudgetRead<R> {
    inner: R,
    budget: Rc<ReadBudget>,
}
impl<R: Read> Read for BudgetRead<R> {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        if self.budget.limit.get() > 0 && self.budget.used.get() >= self.budget.limit.get() {
            return Err(std::io::Error::other(
                "migration record exceeds byte budget",
            ));
        }
        let n = self.inner.read(bytes)?;
        self.budget
            .used
            .set(self.budget.used.get().saturating_add(n));
        Ok(n)
    }
}

struct BoundedRead {
    inner: Box<dyn Read>,
    remaining: u64,
}
impl Read for BoundedRead {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        if self.remaining == 0 {
            let mut extra = [0];
            return if self.inner.read(&mut extra)? == 0 {
                Ok(0)
            } else {
                Err(std::io::Error::other("decoded migration limit"))
            };
        }
        let limit = bytes
            .len()
            .min(self.remaining.min(usize::MAX as u64) as usize);
        let n = self.inner.read(&mut bytes[..limit])?;
        self.remaining -= n as u64;
        Ok(n)
    }
}

struct Root<'a> {
    store: &'a PgQueryStore,
    registered: &'a BTreeSet<String>,
    report: &'a mut ImportReport,
    budget: &'a ReadBudget,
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
        let mut version = None;
        let mut chains = false;
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(M::Error::custom("duplicate root field"));
            }
            match key.as_str() {
                "schema_version" => {
                    let value = map.next_value::<u16>()?;
                    if value != 1 {
                        return Err(M::Error::custom("unsupported snapshot version"));
                    }
                    version = Some(value);
                }
                "chains" => {
                    if version != Some(1) {
                        return Err(M::Error::custom("schema version must precede records"));
                    }
                    map.next_value_seed(Chains {
                        store: self.store,
                        registered: self.registered,
                        report: self.report,
                        budget: self.budget,
                    })?;
                    chains = true;
                }
                _ => return Err(M::Error::custom("unknown snapshot root field")),
            }
        }
        if version != Some(1) || !chains {
            return Err(M::Error::custom("snapshot envelope incomplete"));
        }
        Ok(())
    }
}
struct Chains<'a> {
    store: &'a PgQueryStore,
    registered: &'a BTreeSet<String>,
    report: &'a mut ImportReport,
    budget: &'a ReadBudget,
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
        while let Some(key) = map.next_key::<String>()? {
            if !self.registered.contains(&key) || !seen.insert(key.clone()) {
                return Err(M::Error::custom("unknown or duplicate chain"));
            }
            map.next_value_seed(Chain {
                store: self.store,
                chain: &key,
                report: self.report,
                budget: self.budget,
            })?;
            self.report.chains.push(key);
        }
        Ok(())
    }
}
struct Chain<'a> {
    store: &'a PgQueryStore,
    chain: &'a str,
    report: &'a mut ImportReport,
    budget: &'a ReadBudget,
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
        let starting_blocks = self.report.blocks;
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(M::Error::custom("duplicate chain field"));
            }
            match key.as_str() {
                "blocks" => {
                    map.next_value_seed(Records {
                        store: self.store,
                        chain: self.chain,
                        kind: Kind::Blocks,
                        report: self.report,
                        budget: self.budget,
                    })?;
                    blocks = true;
                }
                "transactions" => {
                    if !blocks {
                        return Err(M::Error::custom("transaction facts precede blocks"));
                    }
                    map.next_value_seed(Records {
                        store: self.store,
                        chain: self.chain,
                        kind: Kind::Transactions,
                        report: self.report,
                        budget: self.budget,
                    })?;
                    transactions = true;
                }
                "canonical_heights" => {
                    if !blocks {
                        return Err(M::Error::custom("references precede blocks"));
                    }
                    map.next_value_seed(CanonicalRefs {
                        store: self.store,
                        chain: self.chain,
                        expected: self.report.blocks - starting_blocks,
                    })?;
                }
                "accounts" | "contracts" | "assets" | "asset_transfers" => {
                    map.next_value_seed(IgnoreMap)?;
                }
                _ => return Err(M::Error::custom("unknown chain field")),
            }
        }
        if !blocks || !transactions {
            return Err(M::Error::custom("missing canonical facts"));
        }
        Ok(())
    }
}
#[derive(Clone, Copy)]
enum Kind {
    Blocks,
    Transactions,
}
struct Records<'a> {
    store: &'a PgQueryStore,
    chain: &'a str,
    kind: Kind,
    report: &'a mut ImportReport,
    budget: &'a ReadBudget,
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
        f.write_str("bounded fact records")
    }
    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<(), M::Error> {
        let mut blocks = Vec::new();
        let mut transactions = Vec::new();
        let mut bytes = 0usize;
        let mut previous: Option<String> = None;
        while let Some(key) = map.next_key::<String>()? {
            if key.len() > 130 {
                return Err(M::Error::custom("record hash exceeds bound"));
            }
            if previous.as_ref().is_some_and(|prior| prior >= &key) {
                return Err(M::Error::custom(
                    "fact keys must be strictly ordered and unique",
                ));
            }
            previous = Some(key.clone());
            match self.kind {
                Kind::Blocks => {
                    self.budget.begin();
                    let item = map.next_value::<IndexedBlock>();
                    self.budget.end();
                    let mut item = item?;
                    if item.chain_key != self.chain || !same_hash(&key, &item.block.header.hash) {
                        return Err(M::Error::custom("block scope mismatch"));
                    }
                    if item.canonical {
                        item.block.transactions = None;
                        bytes = bytes.saturating_add(
                            serde_json::to_vec(&item.block)
                                .map_err(M::Error::custom)?
                                .len(),
                        );
                        blocks.push((item.block, item.finality));
                    }
                    if blocks.len() >= BATCH || bytes >= MAX_BATCH_BYTES {
                        self.report.blocks += self
                            .store
                            .import_blocks_batch(self.chain, &blocks)
                            .map_err(|error| {
                            eprintln!(
                                "snapshot migration block batch failed: {:?}: {}",
                                error.code, error.message
                            );
                            M::Error::custom("block batch failed")
                        })?;
                        blocks.clear();
                        bytes = 0;
                    }
                }
                Kind::Transactions => {
                    self.budget.begin();
                    let item = map.next_value::<IndexedTransaction>();
                    self.budget.end();
                    let item = item?;
                    if item.chain_key != self.chain || !same_hash(&key, &item.transaction.hash) {
                        return Err(M::Error::custom("transaction scope mismatch"));
                    }
                    if item.canonical {
                        bytes = bytes.saturating_add(
                            serde_json::to_vec(&item).map_err(M::Error::custom)?.len(),
                        );
                        transactions.push(item);
                    }
                    if transactions.len() >= BATCH || bytes >= MAX_BATCH_BYTES {
                        self.report.transactions += self
                            .store
                            .import_transactions_batch(self.chain, &transactions)
                            .map_err(|error| {
                                eprintln!(
                                    "snapshot migration transaction batch failed: {:?}: {}",
                                    error.code, error.message
                                );
                                M::Error::custom("transaction batch failed")
                            })?;
                        transactions.clear();
                        bytes = 0;
                    }
                }
            }
        }
        if !blocks.is_empty() {
            self.report.blocks += self
                .store
                .import_blocks_batch(self.chain, &blocks)
                .map_err(|_| M::Error::custom("block batch failed"))?;
        }
        if !transactions.is_empty() {
            self.report.transactions += self
                .store
                .import_transactions_batch(self.chain, &transactions)
                .map_err(|_| M::Error::custom("transaction batch failed"))?;
        }
        eprintln!(
            "snapshot migration: chain={} blocks={} transactions={}",
            self.chain, self.report.blocks, self.report.transactions
        );
        Ok(())
    }
}
fn same_hash(left: &str, right: &str) -> bool {
    left.trim_start_matches("0x")
        .eq_ignore_ascii_case(right.trim_start_matches("0x"))
}
struct CanonicalRefs<'a> {
    store: &'a PgQueryStore,
    chain: &'a str,
    expected: u64,
}
impl<'de> DeserializeSeed<'de> for CanonicalRefs<'_> {
    type Value = ();
    fn deserialize<D: serde::Deserializer<'de>>(self, de: D) -> Result<(), D::Error> {
        de.deserialize_map(self)
    }
}
impl CanonicalRefs<'_> {
    fn check(&self, heights: &[String], hashes: &[String]) -> Result<(), String> {
        self.store.with_read(|tx|{
            let matched:i64=tx.query_one("SELECT count(*) FROM unnest($3::text[],$4::text[]) AS r(height,hash) JOIN explorer.nuls_service_api_blocks b ON b.deployment_namespace=$1 AND b.chain_key=$2 AND b.height=r.height::numeric AND b.hash=r.hash AND b.canonical",&[&self.store.namespace(),&self.chain,&heights,&hashes]).map_err(|_|nuls_api_bridge::NativeServiceError::internal("snapshot reference check unavailable"))?.get(0);
            if matched!=heights.len() as i64{return Err(nuls_api_bridge::NativeServiceError::invalid_params("snapshot canonical references disagree"));}Ok(())
        }).map_err(|_|"snapshot canonical references disagree".into())
    }
}
impl<'de> Visitor<'de> for CanonicalRefs<'_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("canonical height references")
    }
    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<(), M::Error> {
        let mut heights = Vec::new();
        let mut hashes = Vec::new();
        let mut count = 0u64;
        let mut previous: Option<(String, u64)> = None;
        let mut order = 0u8;
        while let Some(key) = map.next_key::<String>()? {
            let height = key
                .parse::<u64>()
                .map_err(|_| M::Error::custom("invalid canonical height"))?;
            if let Some((prior, n)) = &previous {
                let lexical = key > *prior;
                let numeric = height > *n;
                if (order == 1 && !numeric) || (order == 2 && !lexical) || (!numeric && !lexical) {
                    return Err(M::Error::custom("duplicate or unordered canonical height"));
                }
                if order == 0 && numeric != lexical {
                    order = if numeric { 1 } else { 2 };
                }
            }
            previous = Some((key.clone(), height));
            let hash = map.next_value::<String>()?;
            if hash.trim_start_matches("0x").len() != 128 {
                return Err(M::Error::custom("invalid canonical reference hash"));
            }
            heights.push(key);
            hashes.push(format!(
                "0x{}",
                hash.trim_start_matches("0x").to_ascii_lowercase()
            ));
            count += 1;
            if heights.len() >= BATCH {
                self.check(&heights, &hashes).map_err(M::Error::custom)?;
                heights.clear();
                hashes.clear();
            }
        }
        if !heights.is_empty() {
            self.check(&heights, &hashes).map_err(M::Error::custom)?;
        }
        if count != self.expected {
            return Err(M::Error::custom("canonical reference count disagrees"));
        }
        Ok(())
    }
}
struct IgnoreMap;
impl<'de> DeserializeSeed<'de> for IgnoreMap {
    type Value = ();
    fn deserialize<D: serde::Deserializer<'de>>(self, de: D) -> Result<(), D::Error> {
        de.deserialize_map(self)
    }
}
impl<'de> Visitor<'de> for IgnoreMap {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("derived records to ignore")
    }
    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<(), M::Error> {
        while let Some(key) = map.next_key::<String>()? {
            if key.len() > 1024 {
                return Err(M::Error::custom("derived key exceeds bound"));
            }
            map.next_value::<IgnoredAny>()?;
        }
        Ok(())
    }
}
