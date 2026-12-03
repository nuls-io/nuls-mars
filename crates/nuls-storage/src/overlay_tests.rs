use super::*;

#[test]
fn overlay_isolates_writes_deletions_and_snapshot_versions() {
    let base = MemoryEngine::new();
    base.put("state", b"a", b"one").unwrap();
    base.put("state", b"b", b"two").unwrap();
    let overlay = MemoryEngine::overlay(base.create_snapshot().unwrap());
    base.put("state", b"a", b"later").unwrap();
    assert_eq!(overlay.get("state", b"a").unwrap(), Some(b"one".to_vec()));
    let mut changes = WriteBatch::new();
    changes.put("state", b"a", b"overlay");
    changes.delete("state", b"b");
    changes.put("state", b"c", b"new");
    overlay.write_batch(changes).unwrap();
    let snapshot = overlay.create_snapshot().unwrap();
    overlay.delete("state", b"a").unwrap();
    overlay.put("state", b"b", b"restored").unwrap();
    assert_eq!(
        snapshot.iterator("state", b"").collect::<Vec<_>>(),
        vec![
            (b"a".to_vec(), b"overlay".to_vec()),
            (b"c".to_vec(), b"new".to_vec()),
        ]
    );
    assert_eq!(base.get("state", b"a").unwrap(), Some(b"later".to_vec()));
    assert_eq!(base.get("state", b"b").unwrap(), Some(b"two".to_vec()));
    assert_eq!(base.get("state", b"c").unwrap(), None);
    let nested = MemoryEngine::overlay(snapshot);
    assert_eq!(nested.get("state", b"b").unwrap(), None);
    assert_eq!(
        nested.get("state", b"a").unwrap(),
        Some(b"overlay".to_vec())
    );
}

#[test]
fn overlay_point_reads_do_not_materialize_the_backing_state() {
    struct PointOnly;
    impl StorageSnapshot for PointOnly {
        fn get(&self, _: &str, key: &[u8]) -> Result<Option<Vec<u8>>> {
            Ok(Some(key.to_vec()))
        }
        fn iterator(&self, _: &str, _: &[u8]) -> StorageIterator {
            panic!("point reads must not iterate backing state")
        }
    }
    let overlay = MemoryEngine::overlay(Box::new(PointOnly));
    assert_eq!(overlay.get("state", b"a").unwrap(), Some(b"a".to_vec()));
    overlay.put("state", b"b", b"local").unwrap();
    overlay.delete("state", b"a").unwrap();
    assert_eq!(overlay.get("state", b"a").unwrap(), None);
    let snapshot = overlay.create_snapshot().unwrap();
    assert_eq!(
        snapshot.get("state", b"b").unwrap(),
        Some(b"local".to_vec())
    );
    assert_eq!(
        overlay.read_tables().unwrap().get("state").unwrap().len(),
        1
    );
}
