//! The encrypted store: records, batches, the generation and a restored copy.

use std::path::PathBuf;

use ecpqai_core::store::{Batch, Random, Store};
use ecpqai_core::Error;

const KEY: [u8; 32] = [7; 32];
const SESSIONS: u8 = 1;
const KEYS: u8 = 2;

/// A counter is enough here: the store only needs nonces that do not repeat.
fn random(start: u64) -> Random {
    let mut counter = start;
    Box::new(move |out: &mut [u8]| {
        counter += 1;
        for (index, byte) in out.iter_mut().enumerate() {
            *byte = (counter >> (8 * (index % 8))) as u8;
        }
    })
}

struct Directory(PathBuf);

impl Directory {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("ecpqai-store-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn file(&self) -> PathBuf {
        self.0.join("store.db")
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn put(store: &mut Store, kind: u8, name: &[u8], value: &[u8]) -> u64 {
    let mut batch = Batch::new();
    batch.put(kind, name, value);
    store.commit(batch).unwrap()
}

#[test]
fn records_survive_reopening_and_are_separated_by_kind() {
    let directory = Directory::new("reopen");
    let mut store = Store::open(&directory.file(), &KEY, 0, random(0)).unwrap();
    assert_eq!((store.generation(), store.restored()), (0, false));
    assert_eq!(put(&mut store, SESSIONS, b"alice", b"state one"), 1);
    assert_eq!(put(&mut store, KEYS, b"alice", b"a key"), 2);
    drop(store);

    let store = Store::open(&directory.file(), &KEY, 2, random(100)).unwrap();
    assert_eq!((store.generation(), store.restored()), (2, false));
    assert_eq!(store.get(SESSIONS, b"alice").unwrap().unwrap().to_vec(), b"state one");
    assert_eq!(store.get(KEYS, b"alice").unwrap().unwrap().to_vec(), b"a key");
    assert!(store.get(SESSIONS, b"bob").unwrap().is_none());
}

#[test]
fn a_batch_is_applied_as_a_whole() {
    let directory = Directory::new("batch");
    let mut store = Store::open(&directory.file(), &KEY, 0, random(0)).unwrap();
    let mut batch = Batch::new();
    for index in 0..500u32 {
        batch.put(SESSIONS, &index.to_be_bytes(), &[index as u8; 200]);
    }
    assert_eq!(store.commit(batch).unwrap(), 1);

    let mut batch = Batch::new();
    batch.put(SESSIONS, &7u32.to_be_bytes(), b"replaced");
    batch.delete(SESSIONS, &8u32.to_be_bytes());
    batch.put(KEYS, b"new", b"value");
    assert_eq!(store.commit(batch).unwrap(), 2);
    assert_eq!(store.get(SESSIONS, &7u32.to_be_bytes()).unwrap().unwrap().to_vec(), b"replaced");
    assert!(store.get(SESSIONS, &8u32.to_be_bytes()).unwrap().is_none());

    let mut listed = store.list(SESSIONS).unwrap();
    assert_eq!(listed.len(), 499);
    listed.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(listed[0].0, 0u32.to_be_bytes());
    assert_eq!(listed[9].1.to_vec(), vec![10u8; 200]);

    // A batch that cannot be written changes nothing, not even the generation.
    let mut bad = Batch::new();
    bad.put(SESSIONS, b"fine", b"value");
    bad.put(SESSIONS, &[0; 300], b"name too long");
    assert_eq!(store.commit(bad).err(), Some(Error::Input));
    assert!(store.get(SESSIONS, b"fine").unwrap().is_none());
    assert_eq!(store.generation(), 2);
    let mut reserved = Batch::new();
    reserved.put(0, b"generation", &[0; 8]);
    assert_eq!(store.commit(reserved).err(), Some(Error::Input));
}

#[test]
fn the_file_shows_no_names_and_no_values() {
    let directory = Directory::new("opaque");
    let mut store = Store::open(&directory.file(), &KEY, 0, random(0)).unwrap();
    put(&mut store, SESSIONS, b"a-recognisable-name", b"a-recognisable-value");
    drop(store);
    let mut bytes = std::fs::read(directory.file()).unwrap();
    if let Ok(wal) = std::fs::read(directory.0.join("store.db-wal")) {
        bytes.extend_from_slice(&wal);
    }
    let contains = |needle: &[u8]| bytes.windows(needle.len()).any(|window| window == needle);
    assert!(!contains(b"a-recognisable-name"));
    assert!(!contains(b"a-recognisable-value"));
}

#[test]
fn another_key_or_a_moved_record_is_rejected() {
    let directory = Directory::new("wrong-key");
    let mut store = Store::open(&directory.file(), &KEY, 0, random(0)).unwrap();
    put(&mut store, SESSIONS, b"alice", b"state");
    put(&mut store, SESSIONS, b"bob", b"other");
    drop(store);
    assert_eq!(Store::open(&directory.file(), &[8; 32], 0, random(0)).err(), Some(Error::Rejected));

    // Someone with access to the file gives Alice's place the record stored for Bob.
    let connection = rusqlite::Connection::open(directory.file()).unwrap();
    let rows: Vec<(Vec<u8>, Vec<u8>)> = connection.prepare("SELECT id, data FROM record WHERE kind = 1").unwrap().query_map([], |row| Ok((row.get(0)?, row.get(1)?))).unwrap().map(Result::unwrap).collect();
    assert_eq!(rows.len(), 2);
    connection.execute("UPDATE record SET data = ?1 WHERE kind = 1 AND id = ?2", rusqlite::params![rows[1].1, rows[0].0]).unwrap();
    drop(connection);
    let store = Store::open(&directory.file(), &KEY, 0, random(50)).unwrap();
    let results = [store.get(SESSIONS, b"alice"), store.get(SESSIONS, b"bob")];
    assert_eq!(results.iter().filter(|result| result.is_err()).count(), 1);
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
}

#[test]
fn a_restored_copy_is_detected() {
    let directory = Directory::new("restored");
    let copy = directory.0.join("copy.db");
    let mut store = Store::open(&directory.file(), &KEY, 0, random(0)).unwrap();
    put(&mut store, SESSIONS, b"alice", b"epoch 1");
    drop(store);
    // WAL content is folded into the file when the last connection closes.
    std::fs::copy(directory.file(), &copy).unwrap();

    let mut store = Store::open(&directory.file(), &KEY, 1, random(10)).unwrap();
    let known = put(&mut store, SESSIONS, b"alice", b"epoch 2");
    assert_eq!(known, 2);
    drop(store);

    // The application still remembers generation 2; the file is the older copy.
    let mut restored = Store::open(&copy, &KEY, known, random(20)).unwrap();
    assert!(restored.restored());
    assert_eq!(restored.get(SESSIONS, b"alice").unwrap().unwrap().to_vec(), b"epoch 1");
    restored.restore_handled();
    assert!(!restored.restored());

    // A file that is ahead of the application's number is fine: the write happened and the
    // application was stopped before it could note it.
    assert!(!Store::open(&directory.file(), &KEY, 1, random(30)).unwrap().restored());
    // A missing file where one is expected counts as restored too.
    assert!(Store::open(&directory.0.join("empty.db"), &KEY, 5, random(40)).unwrap().restored());
}

#[test]
fn two_connections_keep_one_generation() {
    let directory = Directory::new("shared");
    let mut first = Store::open(&directory.file(), &KEY, 0, random(0)).unwrap();
    let mut second = Store::open(&directory.file(), &KEY, 0, random(1000)).unwrap();
    assert_eq!(put(&mut first, SESSIONS, b"a", b"1"), 1);
    assert_eq!(put(&mut second, SESSIONS, b"b", b"2"), 2);
    assert_eq!(put(&mut first, SESSIONS, b"c", b"3"), 3);
    assert_eq!(second.get(SESSIONS, b"c").unwrap().unwrap().to_vec(), b"3");
}
