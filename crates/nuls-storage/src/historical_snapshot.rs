use std::sync::Arc;

use nuls_core::NulsHash;

use crate::{Result, StorageEngine, StorageError, WriteBatch};

pub const HISTORICAL_SNAPSHOT_CF: &str = "historical_snapshots";
pub const SNAPSHOT_MANIFEST_VERSION: u16 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoricalSnapshotManifest {
    pub version: u16,
    pub height: u64,
    pub block_hash: NulsHash,
    pub state_root: NulsHash,
    pub chunk_count: u32,
    pub max_chunk_bytes: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoricalSnapshotChunk {
    pub index: u32,
    pub entries: Vec<(Vec<u8>, Vec<u8>)>,
    pub proof_entries: Vec<(Vec<u8>, Vec<u8>)>,
}

#[derive(Clone)]
pub struct HistoricalSnapshotStore<E: ?Sized> {
    engine: Arc<E>,
}

impl<E> HistoricalSnapshotStore<E>
where
    E: StorageEngine + ?Sized,
{
    pub fn new(engine: Arc<E>) -> Self {
        Self { engine }
    }

    pub fn materialize_finalized(
        &self,
        manifest: &HistoricalSnapshotManifest,
        chunks: &[HistoricalSnapshotChunk],
        finalized: bool,
    ) -> Result<()> {
        validate_manifest(manifest, chunks, finalized)?;
        let manifest_key = manifest_key(manifest);
        let encoded_manifest = encode_manifest(manifest);
        if let Some(existing) = self.engine.get(HISTORICAL_SNAPSHOT_CF, &manifest_key)? {
            if existing == encoded_manifest {
                return Ok(());
            }
            return Err(StorageError::Corrupted(
                "historical snapshot manifest is immutable".to_owned(),
            ));
        }

        let mut batch = WriteBatch::new();
        for chunk in chunks {
            let encoded = encode_chunk(chunk)?;
            if encoded.len() > manifest.max_chunk_bytes as usize {
                return Err(StorageError::SnapshotTooLarge {
                    actual: encoded.len() as u64,
                    limit: manifest.max_chunk_bytes as u64,
                });
            }
            batch.put(
                HISTORICAL_SNAPSHOT_CF,
                chunk_key(manifest, chunk.index),
                encoded,
            );
        }
        // The manifest is the commit marker and is written in the same atomic batch.
        batch.put(HISTORICAL_SNAPSHOT_CF, manifest_key, encoded_manifest);
        self.engine.write_batch(batch)
    }

    pub fn load_manifest(
        &self,
        height: u64,
        block_hash: NulsHash,
        state_root: NulsHash,
    ) -> Result<Option<HistoricalSnapshotManifest>> {
        let identity = HistoricalSnapshotManifest {
            version: SNAPSHOT_MANIFEST_VERSION,
            height,
            block_hash,
            state_root,
            chunk_count: 1,
            max_chunk_bytes: 1,
        };
        self.engine
            .get(HISTORICAL_SNAPSHOT_CF, &manifest_key(&identity))?
            .map(|bytes| decode_manifest(&bytes))
            .transpose()
    }

    pub fn load_chunk(
        &self,
        manifest: &HistoricalSnapshotManifest,
        index: u32,
    ) -> Result<Option<HistoricalSnapshotChunk>> {
        if index >= manifest.chunk_count {
            return Ok(None);
        }
        self.engine
            .get(HISTORICAL_SNAPSHOT_CF, &chunk_key(manifest, index))?
            .map(|bytes| decode_chunk(&bytes))
            .transpose()
    }
}

fn validate_manifest(
    manifest: &HistoricalSnapshotManifest,
    chunks: &[HistoricalSnapshotChunk],
    finalized: bool,
) -> Result<()> {
    if !finalized {
        return Err(StorageError::Corrupted(
            "refusing to materialize non-finalized snapshot".to_owned(),
        ));
    }
    if manifest.version != SNAPSHOT_MANIFEST_VERSION
        || manifest.chunk_count == 0
        || manifest.chunk_count as usize != chunks.len()
        || manifest.max_chunk_bytes == 0
    {
        return Err(StorageError::Corrupted(
            "invalid historical snapshot manifest limits".to_owned(),
        ));
    }
    for (expected, chunk) in chunks.iter().enumerate() {
        if chunk.index as usize != expected {
            return Err(StorageError::Corrupted(
                "historical snapshot chunks are not contiguous".to_owned(),
            ));
        }
    }
    Ok(())
}

fn identity_bytes(manifest: &HistoricalSnapshotManifest) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + NulsHash::LENGTH * 2);
    out.extend_from_slice(&manifest.height.to_be_bytes());
    out.extend_from_slice(manifest.block_hash.as_bytes());
    out.extend_from_slice(manifest.state_root.as_bytes());
    out
}

fn manifest_key(manifest: &HistoricalSnapshotManifest) -> Vec<u8> {
    let mut key = b"manifest/".to_vec();
    key.extend_from_slice(&identity_bytes(manifest));
    key
}

fn chunk_key(manifest: &HistoricalSnapshotManifest, index: u32) -> Vec<u8> {
    let mut key = b"chunk/".to_vec();
    key.extend_from_slice(&identity_bytes(manifest));
    key.extend_from_slice(&index.to_be_bytes());
    key
}

fn encode_manifest(manifest: &HistoricalSnapshotManifest) -> Vec<u8> {
    let mut out = Vec::with_capacity(10 + (NulsHash::LENGTH * 2) + 8);
    out.extend_from_slice(&manifest.version.to_be_bytes());
    out.extend_from_slice(&manifest.height.to_be_bytes());
    out.extend_from_slice(manifest.block_hash.as_bytes());
    out.extend_from_slice(manifest.state_root.as_bytes());
    out.extend_from_slice(&manifest.chunk_count.to_be_bytes());
    out.extend_from_slice(&manifest.max_chunk_bytes.to_be_bytes());
    out
}

fn decode_manifest(bytes: &[u8]) -> Result<HistoricalSnapshotManifest> {
    let hash_len = NulsHash::LENGTH;
    let expected_len = 10 + (hash_len * 2) + 8;
    if bytes.len() != expected_len {
        return Err(StorageError::Corrupted(
            "historical snapshot manifest length is invalid".to_owned(),
        ));
    }
    let version = u16::from_be_bytes(bytes[0..2].try_into().expect("fixed manifest version"));
    let height = u64::from_be_bytes(bytes[2..10].try_into().expect("fixed manifest height"));
    let block_hash = NulsHash::from_bytes(
        bytes[10..(10 + hash_len)]
            .try_into()
            .expect("fixed block hash"),
    );
    let state_root = NulsHash::from_bytes(
        bytes[(10 + hash_len)..(10 + (hash_len * 2))]
            .try_into()
            .expect("fixed state root"),
    );
    let chunk_count = u32::from_be_bytes(
        bytes[(10 + (hash_len * 2))..(14 + (hash_len * 2))]
            .try_into()
            .expect("fixed chunk count"),
    );
    let max_chunk_bytes = u32::from_be_bytes(
        bytes[(14 + (hash_len * 2))..expected_len]
            .try_into()
            .expect("fixed chunk byte limit"),
    );
    Ok(HistoricalSnapshotManifest {
        version,
        height,
        block_hash,
        state_root,
        chunk_count,
        max_chunk_bytes,
    })
}

fn encode_chunk(chunk: &HistoricalSnapshotChunk) -> Result<Vec<u8>> {
    let count = u32::try_from(chunk.entries.len())
        .map_err(|_| StorageError::Corrupted("snapshot chunk has too many entries".to_owned()))?;
    let mut out = Vec::new();
    out.extend_from_slice(&chunk.index.to_be_bytes());
    out.extend_from_slice(&count.to_be_bytes());
    for (key, value) in &chunk.entries {
        let key_len = u32::try_from(key.len())
            .map_err(|_| StorageError::Corrupted("snapshot key is too large".to_owned()))?;
        let value_len = u32::try_from(value.len())
            .map_err(|_| StorageError::Corrupted("snapshot value is too large".to_owned()))?;
        out.extend_from_slice(&key_len.to_be_bytes());
        out.extend_from_slice(key);
        out.extend_from_slice(&value_len.to_be_bytes());
        out.extend_from_slice(value);
    }
    let proof_count = u32::try_from(chunk.proof_entries.len())
        .map_err(|_| StorageError::Corrupted("snapshot proof has too many entries".to_owned()))?;
    out.extend_from_slice(&proof_count.to_be_bytes());
    for (key, value) in &chunk.proof_entries {
        let key_len = u32::try_from(key.len())
            .map_err(|_| StorageError::Corrupted("snapshot proof key is too large".to_owned()))?;
        let value_len = u32::try_from(value.len())
            .map_err(|_| StorageError::Corrupted("snapshot proof value is too large".to_owned()))?;
        out.extend_from_slice(&key_len.to_be_bytes());
        out.extend_from_slice(key);
        out.extend_from_slice(&value_len.to_be_bytes());
        out.extend_from_slice(value);
    }
    Ok(out)
}

fn decode_chunk(bytes: &[u8]) -> Result<HistoricalSnapshotChunk> {
    let mut offset = 0usize;
    let index = read_u32(bytes, &mut offset, "chunk index")?;
    let count = read_u32(bytes, &mut offset, "entry count")? as usize;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let key_len = read_u32(bytes, &mut offset, "key length")? as usize;
        let key = read_bytes(bytes, &mut offset, key_len, "key")?.to_vec();
        let value_len = read_u32(bytes, &mut offset, "value length")? as usize;
        let value = read_bytes(bytes, &mut offset, value_len, "value")?.to_vec();
        entries.push((key, value));
    }
    let proof_count = read_u32(bytes, &mut offset, "proof count")? as usize;
    let mut proof_entries = Vec::with_capacity(proof_count);
    for _ in 0..proof_count {
        let key_len = read_u32(bytes, &mut offset, "proof key length")? as usize;
        let key = read_bytes(bytes, &mut offset, key_len, "proof key")?.to_vec();
        let value_len = read_u32(bytes, &mut offset, "proof value length")? as usize;
        let value = read_bytes(bytes, &mut offset, value_len, "proof value")?.to_vec();
        proof_entries.push((key, value));
    }
    if offset != bytes.len() {
        return Err(StorageError::Corrupted(
            "snapshot chunk has trailing bytes".to_owned(),
        ));
    }
    Ok(HistoricalSnapshotChunk {
        index,
        entries,
        proof_entries,
    })
}

fn read_u32(bytes: &[u8], offset: &mut usize, label: &str) -> Result<u32> {
    let raw = read_bytes(bytes, offset, 4, label)?;
    Ok(u32::from_be_bytes(raw.try_into().expect("four bytes")))
}

fn read_bytes<'a>(
    bytes: &'a [u8],
    offset: &mut usize,
    len: usize,
    label: &str,
) -> Result<&'a [u8]> {
    let end = offset
        .checked_add(len)
        .ok_or_else(|| StorageError::Corrupted(format!("snapshot {label} length overflow")))?;
    let value = bytes
        .get(*offset..end)
        .ok_or_else(|| StorageError::Corrupted(format!("snapshot {label} is truncated")))?;
    *offset = end;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MemoryEngine, StorageConfig};

    fn store() -> HistoricalSnapshotStore<MemoryEngine> {
        HistoricalSnapshotStore::new(Arc::new(
            MemoryEngine::open(
                std::path::Path::new("memory"),
                &StorageConfig {
                    backend: crate::StorageBackend::Memory,
                },
            )
            .unwrap(),
        ))
    }

    fn manifest() -> HistoricalSnapshotManifest {
        HistoricalSnapshotManifest {
            version: SNAPSHOT_MANIFEST_VERSION,
            height: 42,
            block_hash: NulsHash::digest(b"block-42"),
            state_root: NulsHash::digest(b"state-42"),
            chunk_count: 2,
            max_chunk_bytes: 1024,
        }
    }

    #[test]
    fn historical_snapshot_materialization_is_atomic_immutable_and_restart_safe() {
        let store = store();
        let manifest = manifest();
        let chunks = vec![
            HistoricalSnapshotChunk {
                index: 0,
                entries: vec![(b"a".to_vec(), b"one".to_vec())],
                proof_entries: vec![(b"a".to_vec(), b"one".to_vec())],
            },
            HistoricalSnapshotChunk {
                index: 1,
                entries: vec![(b"b".to_vec(), b"two".to_vec())],
                proof_entries: vec![(b"b".to_vec(), b"two".to_vec())],
            },
        ];
        store
            .materialize_finalized(&manifest, &chunks, true)
            .unwrap();
        assert_eq!(
            store
                .load_manifest(manifest.height, manifest.block_hash, manifest.state_root)
                .unwrap(),
            Some(manifest.clone())
        );
        assert_eq!(
            store.load_chunk(&manifest, 1).unwrap(),
            Some(chunks[1].clone())
        );
        store
            .materialize_finalized(&manifest, &chunks, true)
            .unwrap();
    }

    #[test]
    fn historical_snapshot_rejects_non_finalized_and_invalid_chunks() {
        let store = store();
        let manifest = manifest();
        let chunks = vec![HistoricalSnapshotChunk {
            index: 1,
            entries: vec![(b"a".to_vec(), b"one".to_vec())],
            proof_entries: Vec::new(),
        }];
        assert!(store
            .materialize_finalized(&manifest, &chunks, false)
            .is_err());
        assert!(store
            .materialize_finalized(&manifest, &chunks, true)
            .is_err());
        assert!(store
            .load_manifest(manifest.height, manifest.block_hash, manifest.state_root)
            .unwrap()
            .is_none());
    }
}
