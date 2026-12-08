//! The side of key transparency that writes: what a log operator needs to build the tree and
//! the account map, sign checkpoints and take in the cosignatures of witnesses (section 12).
//!
//! The functions over whole lists of leaves are straightforward and linear. An operator with a
//! large log keeps the inner nodes itself; the hashes and formats here are what it must
//! reproduce.

use crate::checkpoint::{self, base64_encode, key_id, Checkpoint, Note, LOG_SIGNATURE_TYPE};
use crate::policy::{WITNESS_ED25519, WITNESS_ML_DSA_44};
use crate::transparency::{self, map_empty, map_node, node_hash, Ancestor, Hash, MapProof};
use crate::{signature, Error, Result};

/// Signature type of the note signature that witnesses check: Ed25519 over the note text.
const NOTE_ED25519: u8 = 0x01;

fn split(n: usize) -> usize {
    let mut k = 1;
    while k * 2 < n {
        k *= 2;
    }
    k
}

/// Root of the tree over these leaf hashes (RFC 6962). The empty tree has no root here.
pub fn tree_root(leaves: &[Hash]) -> Result<Hash> {
    match leaves.len() {
        0 => Err(Error::Input),
        1 => Ok(leaves[0]),
        n => Ok(node_hash(&tree_root(&leaves[..split(n)])?, &tree_root(&leaves[split(n)..])?)),
    }
}

/// Proof that the leaf at `index` is in the tree over these leaves.
pub fn inclusion_proof(index: usize, leaves: &[Hash]) -> Result<Vec<Hash>> {
    if index >= leaves.len() {
        return Err(Error::Input);
    }
    if leaves.len() == 1 {
        return Ok(Vec::new());
    }
    let k = split(leaves.len());
    let (mut proof, other) = if index < k { (inclusion_proof(index, &leaves[..k])?, tree_root(&leaves[k..])?) } else { (inclusion_proof(index - k, &leaves[k..])?, tree_root(&leaves[..k])?) };
    proof.push(other);
    Ok(proof)
}

fn consistency(m: usize, leaves: &[Hash], whole: bool) -> Result<Vec<Hash>> {
    let n = leaves.len();
    if m == n {
        return Ok(if whole { Vec::new() } else { vec![tree_root(leaves)?] });
    }
    let k = split(n);
    let (mut proof, other) = if m <= k { (consistency(m, &leaves[..k], whole)?, tree_root(&leaves[k..])?) } else { (consistency(m - k, &leaves[k..], false)?, tree_root(&leaves[..k])?) };
    proof.push(other);
    Ok(proof)
}

/// Proof that the tree over these leaves extends the tree over the first `old_size` of them.
pub fn consistency_proof(old_size: usize, leaves: &[Hash]) -> Result<Vec<Hash>> {
    if old_size == 0 || old_size > leaves.len() {
        return Err(Error::Input);
    }
    consistency(old_size, leaves, true)
}

fn sorted(entries: &[(Hash, Hash)]) -> Result<()> {
    if entries.windows(2).all(|pair| pair[0].0 < pair[1].0) {
        Ok(())
    } else {
        Err(Error::Input)
    }
}

/// Where the root of the treap over these sorted entries is: the entry with the highest
/// priority, the lower key winning a tie.
fn top(entries: &[(Hash, Hash)]) -> usize {
    let mut best = 0;
    let mut best_priority = transparency::map_priority(&entries[0].0);
    for (index, entry) in entries.iter().enumerate().skip(1) {
        let priority = transparency::map_priority(&entry.0);
        if priority > best_priority {
            best = index;
            best_priority = priority;
        }
    }
    best
}

fn map_root_of(entries: &[(Hash, Hash)]) -> Hash {
    if entries.is_empty() {
        return map_empty();
    }
    let middle = top(entries);
    map_node(&entries[middle].0, &entries[middle].1, &map_root_of(&entries[..middle]), &map_root_of(&entries[middle + 1..]))
}

/// Root of the account map: the treap over the entries, which must be sorted by key and have
/// no key twice.
pub fn map_root(entries: &[(Hash, Hash)]) -> Result<Hash> {
    sorted(entries)?;
    Ok(map_root_of(entries))
}

fn map_proof_of(entries: &[(Hash, Hash)], key: &Hash) -> Option<MapProof> {
    if entries.is_empty() {
        return None;
    }
    let middle = top(entries);
    let (left, right) = (&entries[..middle], &entries[middle + 1..]);
    if &entries[middle].0 == key {
        return Some(MapProof { value: entries[middle].1, left: map_root_of(left), right: map_root_of(right), ancestors: Vec::new() });
    }
    let goes_right = key > &entries[middle].0;
    let mut proof = map_proof_of(if goes_right { right } else { left }, key)?;
    proof.ancestors.push(Ancestor { key: entries[middle].0, value: entries[middle].1, sibling: map_root_of(if goes_right { left } else { right }), right: goes_right });
    Some(proof)
}

/// Proof of what the map holds for `key`.
pub fn map_proof(entries: &[(Hash, Hash)], key: &Hash) -> Result<MapProof> {
    sorted(entries)?;
    map_proof_of(entries, key).ok_or(Error::Input)
}

/// Signs a checkpoint as its log: the note text, the Ed25519 note signature that witnesses
/// check, and the hybrid signature that clients require. The log key is a hybrid identity
/// key; its Ed25519 half is the key the witnesses are given.
pub fn sign_checkpoint(key: &signature::PrivateKey, public_key: &[u8], checkpoint: &Checkpoint, randomness: &[u8; 32]) -> Result<String> {
    if public_key.len() != signature::PUBLIC_KEY {
        return Err(Error::Input);
    }
    let text = checkpoint.text();
    Note::parse(format!("{text}\n\u{2014} x AAAAAA==\n").as_bytes())?;
    let ed25519_key = &public_key[..signature::ED25519_PUBLIC_KEY];
    let mut for_witnesses = key_id(&checkpoint.origin, &[NOTE_ED25519], ed25519_key).to_be_bytes().to_vec();
    for_witnesses.extend_from_slice(&enigm_crypto_native::ed25519_sign(&key.ed25519[..], text.as_bytes()).map_err(|_| Error::Input)?);
    let mut for_clients = key_id(&checkpoint.origin, LOG_SIGNATURE_TYPE, public_key).to_be_bytes().to_vec();
    for_clients.extend_from_slice(&signature::sign(key, public_key, checkpoint::PURPOSE, text.as_bytes(), randomness)?);
    let origin = &checkpoint.origin;
    Ok(format!("{text}\n\u{2014} {origin} {}\n\u{2014} {origin} {}\n", base64_encode(&for_witnesses), base64_encode(&for_clients)))
}

/// The witness-facing verifier key of a log: `origin+keyid+base64(0x01 || Ed25519 key)`.
pub fn log_vkey(origin: &str, public_key: &[u8]) -> Result<String> {
    if public_key.len() != signature::PUBLIC_KEY {
        return Err(Error::Input);
    }
    let ed25519_key = &public_key[..signature::ED25519_PUBLIC_KEY];
    let id = key_id(origin, &[NOTE_ED25519], ed25519_key);
    Ok(format!("{origin}+{id:08x}+{}", base64_encode(&[&[NOTE_ED25519][..], ed25519_key].concat())))
}

/// What a witness answered to a checkpoint.
pub struct WitnessAnswer {
    /// Cosignature lines that verified, to append to the note, with the type of each.
    pub accepted: Vec<(u8, String)>,
    /// Lines that are not a cosignature of one of the listed keys. They are not kept, and
    /// the operator should know when a witness sends something it does not understand.
    pub ignored: usize,
}

/// Takes the lines a witness returned for a checkpoint. `keys` lists the witness's keys with
/// their signature types. A line of a listed key that does not verify is an error: the
/// answer is not to be trusted in part.
pub fn witness_answer(checkpoint: &Checkpoint, witness: &str, keys: &[(u8, Vec<u8>)], answer: &str) -> Result<WitnessAnswer> {
    let mut out = WitnessAnswer { accepted: Vec::new(), ignored: 0 };
    for line in answer.split('\n').filter(|line| !line.is_empty()) {
        let note = format!("{}\n{line}\n", checkpoint.text());
        let Ok(parsed) = Note::parse(note.as_bytes()) else {
            out.ignored += 1;
            continue;
        };
        let listed = keys.iter().find(|(signature_type, key)| {
            matches!(*signature_type, WITNESS_ED25519 | WITNESS_ML_DSA_44) && parsed.signatures.first().is_some_and(|(name, id, _)| *name == witness && *id == key_id(witness, &[*signature_type], key))
        });
        match listed {
            Some((signature_type, key)) => {
                checkpoint::verify_cosignature(witness, *signature_type, key, &parsed.signatures[0].2, checkpoint)?;
                out.accepted.push((*signature_type, line.to_string()));
            }
            None => out.ignored += 1,
        }
    }
    Ok(out)
}
