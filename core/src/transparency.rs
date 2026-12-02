//! Key transparency (section 12): the hashes of the log, Merkle proofs and the account map.
//!
//! Checkpoints and their signatures are handled elsewhere. The functions here take a tree
//! size and a root hash that have already been authenticated.

use sha2::{Digest, Sha256};

use crate::encoding::{frame, hash32, label, u32be};
use crate::primitives::equal;
use crate::{Error, Result};

pub type Hash = [u8; 32];

const MAP_DEPTH_MAX: usize = 256;

pub fn account_tag(account_id: &[u8]) -> Hash {
    hash32(&frame(&[&label("kt account"), account_id]))
}

pub fn event(account_tag: &Hash, era: u32, seq: u32, entry_hash: &[u8; 64]) -> Hash {
    hash32(&frame(&[&label("kt event"), account_tag, &u32be(era), &u32be(seq), entry_hash]))
}

/// The bytes of a log leaf.
pub fn leaf(event: &Hash, map_root: &Hash) -> Vec<u8> {
    frame(&[&label("kt leaf"), event, map_root])
}

/// What the map holds for an account: where its device list stands.
pub fn value(era: u32, seq: u32, entry_hash: &[u8; 64], genesis_hash: &[u8; 64]) -> Hash {
    hash32(&frame(&[&label("kt value"), &u32be(era), &u32be(seq), entry_hash, genesis_hash]))
}

fn sha256(parts: &[&[u8]]) -> Hash {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

// The log: RFC 6962.

pub fn leaf_hash(leaf: &[u8]) -> Hash {
    sha256(&[&[0], leaf])
}

pub fn node_hash(left: &Hash, right: &Hash) -> Hash {
    sha256(&[&[1], left, right])
}

/// Checks that the leaf with this hash is at `index` in the tree of `size` leaves with this
/// root (RFC 9162, section 2.1.3.2).
pub fn verify_inclusion(index: u64, size: u64, leaf_hash: &Hash, proof: &[Hash], root: &Hash) -> Result<()> {
    if index >= size {
        return Err(Error::Rejected);
    }
    let (mut node, mut last) = (index, size - 1);
    let mut current = *leaf_hash;
    for sibling in proof {
        if last == 0 {
            return Err(Error::Rejected);
        }
        if node & 1 == 1 || node == last {
            current = node_hash(sibling, &current);
            if node & 1 == 0 {
                while node & 1 == 0 && node != 0 {
                    node >>= 1;
                    last >>= 1;
                }
            }
        } else {
            current = node_hash(&current, sibling);
        }
        node >>= 1;
        last >>= 1;
    }
    if last == 0 && equal(&current, root) {
        Ok(())
    } else {
        Err(Error::Rejected)
    }
}

/// Checks that the tree of `second_size` leaves extends the tree of `first_size` leaves
/// (RFC 9162, section 2.1.4.2).
pub fn verify_consistency(first_size: u64, second_size: u64, first_root: &Hash, second_root: &Hash, proof: &[Hash]) -> Result<()> {
    if first_size == 0 || first_size > second_size {
        return Err(Error::Rejected);
    }
    if first_size == second_size {
        return if proof.is_empty() && equal(first_root, second_root) { Ok(()) } else { Err(Error::Rejected) };
    }
    let mut path: Vec<Hash> = Vec::with_capacity(proof.len() + 1);
    if first_size.is_power_of_two() {
        path.push(*first_root);
    }
    path.extend_from_slice(proof);
    let (mut node, mut last) = (first_size - 1, second_size - 1);
    while node & 1 == 1 {
        node >>= 1;
        last >>= 1;
    }
    let mut hashes = path.iter();
    let seed = hashes.next().ok_or(Error::Rejected)?;
    let (mut first, mut second) = (*seed, *seed);
    for hash in hashes {
        if last == 0 {
            return Err(Error::Rejected);
        }
        if node & 1 == 1 || node == last {
            first = node_hash(hash, &first);
            second = node_hash(hash, &second);
            while node & 1 == 0 && node != 0 {
                node >>= 1;
                last >>= 1;
            }
        } else {
            second = node_hash(&second, hash);
        }
        node >>= 1;
        last >>= 1;
    }
    if last == 0 && equal(&first, first_root) && equal(&second, second_root) {
        Ok(())
    } else {
        Err(Error::Rejected)
    }
}

// The map: a binary search tree ordered by key. Clients check the ordering only; the log
// builds it as a treap (see `map_priority`).

pub fn map_empty() -> Hash {
    sha256(&[&frame(&[&label("kt empty")])])
}

pub fn map_node(key: &Hash, value: &Hash, left: &Hash, right: &Hash) -> Hash {
    sha256(&[&frame(&[&label("kt node"), key, value, left, right])])
}

/// The priority of a key in the map. The map is the treap of its keys: a search tree by key
/// in which every node has a higher priority than its children. Its shape then depends only
/// on the keys it holds, so anyone who replays the log computes the same roots, and an
/// insertion changes only the nodes on one path.
pub fn map_priority(key: &Hash) -> Hash {
    sha256(&[&frame(&[&label("kt priority"), key])])
}

/// One ancestor of the node a proof is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ancestor {
    pub key: Hash,
    pub value: Hash,
    /// Hash of the ancestor's other child.
    pub sibling: Hash,
    /// True if the path continues in the ancestor's right child.
    pub right: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapProof {
    pub value: Hash,
    pub left: Hash,
    pub right: Hash,
    /// From the parent of the node up to the root.
    pub ancestors: Vec<Ancestor>,
}

/// Checks that the map with this root holds `proof.value` for `key`. The ordering is checked
/// at every ancestor, so a key has one place in the tree.
pub fn verify_map(root: &Hash, key: &Hash, proof: &MapProof) -> Result<()> {
    if proof.ancestors.len() > MAP_DEPTH_MAX {
        return Err(Error::Rejected);
    }
    let mut current = map_node(key, &proof.value, &proof.left, &proof.right);
    for ancestor in &proof.ancestors {
        let ordered = if ancestor.right { key > &ancestor.key } else { key < &ancestor.key };
        if !ordered {
            return Err(Error::Rejected);
        }
        current = if ancestor.right { map_node(&ancestor.key, &ancestor.value, &ancestor.sibling, &current) } else { map_node(&ancestor.key, &ancestor.value, &current, &ancestor.sibling) };
    }
    if equal(&current, root) {
        Ok(())
    } else {
        Err(Error::Rejected)
    }
}

/// What a client holds about an account's device list.
pub struct AccountState<'a> {
    pub account_id: &'a [u8],
    pub era: u32,
    pub seq: u32,
    pub entry_hash: &'a [u8; 64],
    pub genesis_hash: &'a [u8; 64],
}

/// The proof for an account (section 12.3): the last leaf of the tree with its inclusion
/// proof, and the account's place in that leaf's map.
pub struct AccountProof {
    pub last_event: Hash,
    pub map_root: Hash,
    pub inclusion: Vec<Hash>,
    pub map: MapProof,
}

/// Checks that the log, at the checkpoint with this size and root, records exactly this
/// state for the account.
pub fn verify_account(size: u64, root: &Hash, state: &AccountState, proof: &AccountProof) -> Result<()> {
    let last = size.checked_sub(1).ok_or(Error::Rejected)?;
    verify_inclusion(last, size, &leaf_hash(&leaf(&proof.last_event, &proof.map_root)), &proof.inclusion, root)?;
    if !equal(&proof.map.value, &value(state.era, state.seq, state.entry_hash, state.genesis_hash)) {
        return Err(Error::Rejected);
    }
    verify_map(&proof.map_root, &account_tag(state.account_id), &proof.map)
}
