//! Runs the core for another process, for tests of the TypeScript layer.
//!
//! Reads requests from standard input (operation as two bytes, length as four, then the
//! arguments) and writes answers to standard output (status as one byte, length as four,
//! then the result). All integers are big-endian.
//!
//! Operations from 60001 are not part of the core. They stand in for what a deployment
//! provides: root keys that sign a policy, and a transparency log with witnesses.

use std::collections::BTreeMap;
use std::io::{Read, Write};

use ecpqai_core::api::{self, Session};
use ecpqai_core::checkpoint::{self, base64_encode, key_id, Checkpoint};
use ecpqai_core::devices::DeviceList;
use ecpqai_core::encoding::{frame, unframe};
use ecpqai_core::policy::{self, LogKey, Policy, Signed, Witness, WITNESS_ED25519};
use ecpqai_core::transparency::{self as kt, Hash};
use ecpqai_core::{root, signature, Error, Result};
use zeroize::Zeroizing;

const ORIGIN: &str = "keys.example/v1";
const DAY: u64 = 24 * 60 * 60 * 1000;

fn witness_seed(index: u8) -> [u8; 32] {
    [0x70 + index; 32]
}

fn log_key() -> (signature::PrivateKey, Vec<u8>) {
    let key = signature::PrivateKey { ed25519: Zeroizing::new([8; 32]), ml_dsa: Zeroizing::new([9; 32]) };
    let public_key = signature::public_key(&key).expect("log key");
    (key, public_key)
}

/// Five root keys, and a policy signed by three of them.
fn authority(now: u64) -> Result<Vec<u8>> {
    let keys: Vec<root::PrivateKey> = (1..=5u8).map(|tag| root::PrivateKey { hybrid: signature::PrivateKey { ed25519: Zeroizing::new([tag; 32]), ml_dsa: Zeroizing::new([tag ^ 0x55; 32]) }, slh_dsa: Zeroizing::new([tag ^ 0x33; 96]) }).collect();
    let roots = keys.iter().map(root::public_key).collect::<Result<Vec<_>>>()?;
    let policy = Policy {
        serial: 1,
        issued: now - DAY,
        expires: now + 80 * DAY,
        write_suites: vec![1],
        read_suites: vec![1],
        min_protocol_version: 1,
        deep_step_days: 0,
        log_keys: vec![LogKey { origin: ORIGIN.as_bytes().to_vec(), key: log_key().1, not_before: now - DAY, not_after: now + 80 * DAY }],
        witnesses: (0..3u8).map(|index| Ok(Witness { name: format!("w{index}.example").into_bytes(), operator: index, signature_type: WITNESS_ED25519, key: enigm_crypto_native::ed25519_public_key(&witness_seed(index)).map_err(|_| Error::Input)?.to_vec() })).collect::<Result<Vec<_>>>()?,
        witness_quorum: 2,
        witness_quorum_pq: 0,
        witness_quorum_both: 0,
    };
    let encoded = policy.encode()?;
    let signatures = (0..3usize).map(|index| Ok((index as u8, root::sign(&keys[index], &roots[index], policy::PURPOSE, &encoded, &[9; 32])?))).collect::<Result<Vec<_>>>()?;
    let signed = Signed { policy: encoded, signatures }.encode()?;
    Ok(frame(&[&frame(&roots.iter().map(|root| &root[..]).collect::<Vec<_>>()), &signed]))
}

fn split(n: usize) -> usize {
    let mut k = 1;
    while k * 2 < n {
        k *= 2;
    }
    k
}

fn tree_root(leaves: &[Hash]) -> Hash {
    match leaves.len() {
        1 => leaves[0],
        n => kt::node_hash(&tree_root(&leaves[..split(n)]), &tree_root(&leaves[split(n)..])),
    }
}

fn inclusion(index: usize, leaves: &[Hash]) -> Vec<Hash> {
    if leaves.len() == 1 {
        return Vec::new();
    }
    let k = split(leaves.len());
    let (mut proof, other) = if index < k { (inclusion(index, &leaves[..k]), tree_root(&leaves[k..])) } else { (inclusion(index - k, &leaves[k..]), tree_root(&leaves[..k])) };
    proof.push(other);
    proof
}

fn consistency(m: usize, leaves: &[Hash], whole: bool) -> Vec<Hash> {
    let n = leaves.len();
    if m == n {
        return if whole { Vec::new() } else { vec![tree_root(leaves)] };
    }
    let k = split(n);
    let (mut proof, other) = if m <= k { (consistency(m, &leaves[..k], whole), tree_root(&leaves[k..])) } else { (consistency(m - k, &leaves[k..], false), tree_root(&leaves[..k])) };
    proof.push(other);
    proof
}

fn map_root(entries: &[(Hash, Hash)]) -> Hash {
    if entries.is_empty() {
        return kt::map_empty();
    }
    let middle = entries.len() / 2;
    kt::map_node(&entries[middle].0, &entries[middle].1, &map_root(&entries[..middle]), &map_root(&entries[middle + 1..]))
}

/// The proof for a key in the wire form of the core: value, left, right, ancestors.
fn map_proof(entries: &[(Hash, Hash)], key: &Hash) -> (Hash, Hash, Hash, Vec<Vec<u8>>) {
    let middle = entries.len() / 2;
    let (left, right) = (&entries[..middle], &entries[middle + 1..]);
    if &entries[middle].0 == key {
        return (entries[middle].1, map_root(left), map_root(right), Vec::new());
    }
    let goes_right = key > &entries[middle].0;
    let mut proof = map_proof(if goes_right { right } else { left }, key);
    proof.3.push(frame(&[&entries[middle].0, &entries[middle].1, &map_root(if goes_right { left } else { right }), &[u8::from(goes_right)]]));
    proof
}

#[derive(Default)]
struct Log {
    leaves: Vec<Hash>,
    map: BTreeMap<Hash, Hash>,
    last_event: Hash,
}

impl Log {
    fn entries(&self) -> Vec<(Hash, Hash)> {
        self.map.iter().map(|(key, value)| (*key, *value)).collect()
    }

    /// Replays a device list and records where it stands.
    fn record(&mut self, entries: &[u8]) -> Result<Vec<u8>> {
        let mut held: Option<DeviceList> = None;
        for item in unframe(entries)? {
            let parts = unframe(item)?;
            let [entry, signed] = parts[..] else {
                return Err(Error::Input);
            };
            match &mut held {
                None => held = Some(DeviceList::start(entry, signed, None)?),
                Some(list) => list.apply(entry, signed)?,
            }
        }
        let list = held.ok_or(Error::Input)?;
        let tag = kt::account_tag(&list.account_id);
        self.map.insert(tag, kt::value(list.era, list.seq, &list.head, &list.genesis));
        self.last_event = kt::event(&tag, list.era, list.seq, &list.head);
        self.leaves.push(kt::leaf_hash(&kt::leaf(&self.last_event, &map_root(&self.entries()))));
        Ok(frame(&[&(self.leaves.len() as u64).to_be_bytes()]))
    }

    fn note(&self, now: u64) -> Result<Vec<u8>> {
        let (key, public_key) = log_key();
        let checkpoint = Checkpoint { origin: ORIGIN.to_string(), size: self.leaves.len() as u64, root: tree_root(&self.leaves) };
        let mut bytes = key_id(ORIGIN, checkpoint::LOG_SIGNATURE_TYPE, &public_key).to_be_bytes().to_vec();
        bytes.extend_from_slice(&signature::sign(&key, &public_key, checkpoint::PURPOSE, checkpoint.text().as_bytes(), &[6; 32])?);
        let mut note = format!("{}\n\u{2014} {ORIGIN} {}\n", checkpoint.text(), base64_encode(&bytes));
        let seconds = now / 1000 - 30;
        for index in 0..2u8 {
            let name = format!("w{index}.example");
            let seed = witness_seed(index);
            let public_key = enigm_crypto_native::ed25519_public_key(&seed).map_err(|_| Error::Input)?;
            let mut bytes = key_id(&name, &[WITNESS_ED25519], &public_key).to_be_bytes().to_vec();
            bytes.extend_from_slice(&seconds.to_be_bytes());
            bytes.extend_from_slice(&enigm_crypto_native::ed25519_sign(&seed, &checkpoint::cosigned_text(seconds, &checkpoint)).map_err(|_| Error::Input)?);
            note.push_str(&format!("\u{2014} {name} {}\n", base64_encode(&bytes)));
        }
        Ok(frame(&[note.as_bytes(), &(self.leaves.len() as u64).to_be_bytes()]))
    }

    fn proof(&self, account_id: &[u8]) -> Result<Vec<u8>> {
        let entries = self.entries();
        let tag = kt::account_tag(account_id);
        if !self.map.contains_key(&tag) {
            return Err(Error::Input);
        }
        let (value, left, right, ancestors) = map_proof(&entries, &tag);
        let inclusion = inclusion(self.leaves.len() - 1, &self.leaves).concat();
        let ancestors = frame(&ancestors.iter().map(|ancestor| &ancestor[..]).collect::<Vec<_>>());
        Ok(frame(&[&frame(&[&self.last_event, &map_root(&entries), &inclusion, &value, &left, &right, &ancestors])]))
    }
}

fn number(bytes: &[u8]) -> Result<u64> {
    Ok(u64::from_be_bytes(bytes.try_into().map_err(|_| Error::Input)?))
}

fn fixture(log: &mut Log, operation: u16, arguments: &[u8]) -> Result<Vec<u8>> {
    let fields = unframe(arguments)?;
    match (operation, &fields[..]) {
        (60001, [now]) => authority(number(now)?),
        (60002, [entries]) => log.record(entries),
        (60003, [now]) => log.note(number(now)?),
        (60004, [size]) => {
            let size = number(size)? as usize;
            let proof = if size == 0 || size > log.leaves.len() { Vec::new() } else { consistency(size, &log.leaves, true) };
            Ok(frame(&[&proof.concat()]))
        }
        (60005, [account_id]) => log.proof(account_id),
        _ => Err(Error::Input),
    }
}

fn main() -> std::io::Result<()> {
    let (mut input, mut output) = (std::io::stdin().lock(), std::io::stdout().lock());
    let mut session = Session::default();
    let mut log = Log::default();
    loop {
        let mut head = [0u8; 6];
        if input.read_exact(&mut head).is_err() {
            return Ok(());
        }
        let mut arguments = vec![0u8; u32::from_be_bytes([head[2], head[3], head[4], head[5]]) as usize];
        input.read_exact(&mut arguments)?;
        let operation = u16::from_be_bytes([head[0], head[1]]);
        let outcome = if operation > 60000 { fixture(&mut log, operation, &arguments) } else { api::call(&mut session, operation, &arguments) };
        let (status, result) = match outcome {
            Ok(result) => (0, result),
            Err(error) => (api::status(error), Vec::new()),
        };
        output.write_all(&[status])?;
        output.write_all(&(result.len() as u32).to_be_bytes())?;
        output.write_all(&result)?;
        output.flush()?;
    }
}
