//! The encrypted store (section 14.1).
//!
//! One SQLite file. Every record is encrypted under a key derived from the storage key and
//! from the record's place, and is found by a keyed hash of its name, so the file shows the
//! number and size of the records of each kind and nothing else. A batch of changes is one
//! transaction.
//!
//! The store counts its batches. The application keeps the same number outside the file, in
//! the hardware-protected item that holds the storage key, and passes it in when it opens
//! the store. A store that is behind that number was restored from a copy.

use std::path::Path;

use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use zeroize::Zeroizing;

use crate::encoding::{frame, label, vec, Reader};
use crate::primitives::{hmac, kdf, key32, open, seal};
use crate::{Error, Result};

/// Reserved for the store itself.
const KIND_META: u8 = 0;
const GENERATION: &[u8] = b"generation";
const NONCE: usize = 12;
const NAME_MAX: usize = 256;

pub type Random = Box<dyn FnMut(&mut [u8]) + Send>;

/// A record with its name.
pub type Record = (Vec<u8>, Zeroizing<Vec<u8>>);

pub struct Store {
    connection: Connection,
    index_key: Zeroizing<[u8; 32]>,
    record_key: Zeroizing<[u8; 32]>,
    generation: u64,
    restored: bool,
    random: Random,
}

/// Changes that are written together or not at all.
#[derive(Default)]
pub struct Batch {
    puts: Vec<(u8, Vec<u8>, Zeroizing<Vec<u8>>)>,
    deletes: Vec<(u8, Vec<u8>)>,
}

impl Batch {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn put(&mut self, kind: u8, name: &[u8], value: &[u8]) {
        self.puts.push((kind, name.to_vec(), Zeroizing::new(value.to_vec())));
    }

    pub fn delete(&mut self, kind: u8, name: &[u8]) {
        self.deletes.push((kind, name.to_vec()));
    }

    pub fn is_empty(&self) -> bool {
        self.puts.is_empty() && self.deletes.is_empty()
    }
}

fn storage<T>(result: rusqlite::Result<T>) -> Result<T> {
    result.map_err(|_| Error::Storage)
}

impl Store {
    /// Opens or creates the store. `known_generation` is the number kept outside the file,
    /// zero for a device that has never written.
    pub fn open(path: &Path, storage_key: &[u8; 32], known_generation: u64, random: Random) -> Result<Self> {
        let connection = storage(Connection::open(path))?;
        storage(connection.busy_timeout(std::time::Duration::from_secs(10)))?;
        storage(connection.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA secure_delete = ON;
             CREATE TABLE IF NOT EXISTS record (
                 kind INTEGER NOT NULL,
                 id BLOB NOT NULL,
                 data BLOB NOT NULL,
                 PRIMARY KEY (kind, id)
             ) WITHOUT ROWID;",
        ))?;
        let mut store = Self {
            connection,
            index_key: key32(&kdf(&label("store index"), storage_key, b"", 32)),
            record_key: key32(&kdf(&label("store records"), storage_key, b"", 32)),
            generation: 0,
            restored: false,
            random,
        };
        store.generation = store.stored_generation(&store.connection)?;
        if store.generation == 0 {
            // Records without a generation this key can find: the file belongs to another key.
            let occupied: bool = storage(store.connection.query_row("SELECT EXISTS (SELECT 1 FROM record)", [], |row| row.get(0)))?;
            if occupied {
                return Err(Error::Rejected);
            }
        }
        store.restored = store.generation < known_generation;
        Ok(store)
    }

    /// Number of batches written. The application stores it outside the file after every
    /// commit and before anything the batch produced leaves the device.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// True if the file is older than the application's record of it. Sessions found in
    /// such a store must not be used to send.
    pub fn restored(&self) -> bool {
        self.restored
    }

    /// Called once the sessions have been replaced and the keys renewed.
    pub fn restore_handled(&mut self) {
        self.restored = false;
    }

    fn id(&self, kind: u8, name: &[u8]) -> [u8; 32] {
        let mut id = [0u8; 32];
        id.copy_from_slice(&hmac(&self.index_key[..], &frame(&[&[kind], name]))[..32]);
        id
    }

    fn keys(&self, kind: u8, id: &[u8; 32]) -> (Zeroizing<Vec<u8>>, Vec<u8>) {
        let aad = frame(&[&label("store record"), &[kind], id]);
        (kdf(&aad, &self.record_key[..], b"", 32), aad)
    }

    fn nonce(&mut self) -> [u8; NONCE] {
        let mut nonce = [0u8; NONCE];
        (self.random)(&mut nonce);
        nonce
    }

    fn encrypt(&self, kind: u8, name: &[u8], value: &[u8], nonce: [u8; NONCE]) -> Result<([u8; 32], Vec<u8>)> {
        if name.len() > NAME_MAX {
            return Err(Error::Input);
        }
        let id = self.id(kind, name);
        let (key, aad) = self.keys(kind, &id);
        let mut data = nonce.to_vec();
        let mut plain = Zeroizing::new(vec(name));
        plain.extend_from_slice(value);
        let sealed = seal(&key, &data, &aad, &plain)?;
        data.extend_from_slice(&sealed);
        Ok((id, data))
    }

    fn decrypt(&self, kind: u8, id: &[u8; 32], data: &[u8]) -> Result<Record> {
        if data.len() < NONCE {
            return Err(Error::Rejected);
        }
        let (key, aad) = self.keys(kind, id);
        let plain = open(&key, &data[..NONCE], &aad, &data[NONCE..])?;
        let mut reader = Reader::new(&plain);
        let name = reader.vec(0, NAME_MAX).map_err(|_| Error::Rejected)?.to_vec();
        let value = Zeroizing::new(reader.bytes(reader.remaining())?.to_vec());
        Ok((name, value))
    }

    pub fn get(&self, kind: u8, name: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let id = self.id(kind, name);
        let data: Option<Vec<u8>> = storage(self.connection.query_row("SELECT data FROM record WHERE kind = ?1 AND id = ?2", params![kind, &id[..]], |row| row.get(0)).optional())?;
        match data {
            Some(data) => {
                let (stored_name, value) = self.decrypt(kind, &id, &data)?;
                if stored_name != name {
                    return Err(Error::Rejected);
                }
                Ok(Some(value))
            }
            None => Ok(None),
        }
    }

    /// Every record of a kind, with its name.
    pub fn list(&self, kind: u8) -> Result<Vec<Record>> {
        let mut statement = storage(self.connection.prepare("SELECT id, data FROM record WHERE kind = ?1"))?;
        let rows = storage(statement.query_map(params![kind], |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))))?;
        let mut out = Vec::new();
        for row in rows {
            let (id, data) = storage(row)?;
            let id: [u8; 32] = id.try_into().map_err(|_| Error::Rejected)?;
            out.push(self.decrypt(kind, &id, &data)?);
        }
        Ok(out)
    }

    fn stored_generation(&self, connection: &Connection) -> Result<u64> {
        let id = self.id(KIND_META, GENERATION);
        let data: Option<Vec<u8>> = storage(connection.query_row("SELECT data FROM record WHERE kind = ?1 AND id = ?2", params![KIND_META, &id[..]], |row| row.get(0)).optional())?;
        match data {
            Some(data) => {
                let (_, value) = self.decrypt(KIND_META, &id, &data)?;
                let bytes: [u8; 8] = value[..].try_into().map_err(|_| Error::Rejected)?;
                Ok(u64::from_be_bytes(bytes))
            }
            None => Ok(0),
        }
    }

    /// Writes the batch in one transaction and returns the new generation.
    pub fn commit(&mut self, batch: Batch) -> Result<u64> {
        if batch.puts.iter().any(|(kind, ..)| *kind == KIND_META) || batch.deletes.iter().any(|(kind, _)| *kind == KIND_META) {
            return Err(Error::Input);
        }
        let mut rows = Vec::with_capacity(batch.puts.len() + 1);
        for (kind, name, value) in &batch.puts {
            let nonce = self.nonce();
            let (id, data) = self.encrypt(*kind, name, value, nonce)?;
            rows.push((*kind, id, data));
        }
        let deletes: Vec<(u8, [u8; 32])> = batch.deletes.iter().map(|(kind, name)| (*kind, self.id(*kind, name))).collect();

        let generation_nonce = self.nonce();
        let transaction = storage(rusqlite::Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate))?;
        // Another process that shares the file may have written since this one last looked.
        let generation = self.stored_generation(&transaction)?.max(self.generation).checked_add(1).ok_or(Error::State)?;
        let (id, data) = self.encrypt(KIND_META, GENERATION, &generation.to_be_bytes(), generation_nonce)?;
        rows.push((KIND_META, id, data));
        {
            let mut delete = storage(transaction.prepare("DELETE FROM record WHERE kind = ?1 AND id = ?2"))?;
            for (kind, id) in &deletes {
                storage(delete.execute(params![kind, &id[..]]))?;
            }
            let mut put = storage(transaction.prepare("INSERT INTO record (kind, id, data) VALUES (?1, ?2, ?3) ON CONFLICT (kind, id) DO UPDATE SET data = excluded.data"))?;
            for (kind, id, data) in &rows {
                storage(put.execute(params![kind, &id[..], data]))?;
            }
        }
        storage(transaction.commit())?;
        self.generation = generation;
        Ok(generation)
    }
}
