//! The log and the account map: proofs made by a small builder and checked by the core.

use ecpqai_core::transparency::{self as kt, AccountProof, AccountState, Ancestor, Hash, MapProof};
use ecpqai_core::Error;

fn hex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

// A log builder that follows the definitions of RFC 6962 directly.

fn split(n: usize) -> usize {
    let mut k = 1;
    while k * 2 < n {
        k *= 2;
    }
    k
}

fn root(leaves: &[Hash]) -> Hash {
    match leaves.len() {
        1 => leaves[0],
        n => {
            let k = split(n);
            kt::node_hash(&root(&leaves[..k]), &root(&leaves[k..]))
        }
    }
}

fn inclusion(index: usize, leaves: &[Hash]) -> Vec<Hash> {
    if leaves.len() == 1 {
        return Vec::new();
    }
    let k = split(leaves.len());
    if index < k {
        let mut proof = inclusion(index, &leaves[..k]);
        proof.push(root(&leaves[k..]));
        proof
    } else {
        let mut proof = inclusion(index - k, &leaves[k..]);
        proof.push(root(&leaves[..k]));
        proof
    }
}

fn consistency(m: usize, leaves: &[Hash], whole: bool) -> Vec<Hash> {
    let n = leaves.len();
    if m == n {
        return if whole { Vec::new() } else { vec![root(leaves)] };
    }
    let k = split(n);
    if m <= k {
        let mut proof = consistency(m, &leaves[..k], whole);
        proof.push(root(&leaves[k..]));
        proof
    } else {
        let mut proof = consistency(m - k, &leaves[k..], false);
        proof.push(root(&leaves[..k]));
        proof
    }
}

fn leaves(count: usize) -> Vec<Hash> {
    (0..count).map(|i| kt::leaf_hash(&(i as u32).to_be_bytes())).collect()
}

#[test]
fn known_roots_of_rfc_6962() {
    let inputs = ["", "00", "10", "2021", "3031", "40414243", "5051525354555657", "606162636465666768696a6b6c6d6e6f"];
    let hashes: Vec<Hash> = inputs.iter().map(|input| kt::leaf_hash(&hex(input))).collect();
    assert_eq!(root(&hashes[..1]).to_vec(), hex("6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"));
    assert_eq!(root(&hashes).to_vec(), hex("5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328"));
}

#[test]
fn inclusion_proofs_for_every_leaf_of_every_size() {
    for size in 1..=40usize {
        let all = leaves(size);
        let tree_root = root(&all);
        for index in 0..size {
            let proof = inclusion(index, &all);
            kt::verify_inclusion(index as u64, size as u64, &all[index], &proof, &tree_root).unwrap();
            // Another position, another leaf, a longer or shorter proof.
            if size > 1 {
                let other = (index + 1) % size;
                assert!(kt::verify_inclusion(other as u64, size as u64, &all[index], &proof, &tree_root).is_err());
                assert!(kt::verify_inclusion(index as u64, size as u64, &all[other], &proof, &tree_root).is_err());
                assert!(kt::verify_inclusion(index as u64, size as u64, &all[index], &proof[1..], &tree_root).is_err());
            }
            let mut longer = proof.clone();
            longer.push([0; 32]);
            assert!(kt::verify_inclusion(index as u64, size as u64, &all[index], &longer, &tree_root).is_err());
        }
        assert_eq!(kt::verify_inclusion(size as u64, size as u64, &all[0], &[], &tree_root), Err(Error::Rejected));
    }
}

#[test]
fn consistency_proofs_between_every_pair_of_sizes() {
    let all = leaves(40);
    for second in 1..=40usize {
        for first in 1..=second {
            let proof = consistency(first, &all[..second], true);
            let (first_root, second_root) = (root(&all[..first]), root(&all[..second]));
            kt::verify_consistency(first as u64, second as u64, &first_root, &second_root, &proof).unwrap();
            if first < second {
                // A tree that does not extend the first one.
                let mut forked = all[..second].to_vec();
                forked[0] = [9; 32];
                assert!(kt::verify_consistency(first as u64, second as u64, &first_root, &root(&forked), &proof).is_err());
                assert!(kt::verify_consistency(first as u64, second as u64, &[9; 32], &second_root, &proof).is_err());
                assert!(kt::verify_consistency(first as u64, second as u64, &first_root, &second_root, &proof[..proof.len() - 1]).is_err());
            }
        }
    }
    assert!(kt::verify_consistency(5, 4, &[0; 32], &[0; 32], &[]).is_err());
    assert!(kt::verify_consistency(0, 4, &[0; 32], &[0; 32], &[]).is_err());
}

// A map builder: a balanced search tree over sorted keys.

fn map_root(entries: &[(Hash, Hash)]) -> Hash {
    if entries.is_empty() {
        return kt::map_empty();
    }
    let middle = entries.len() / 2;
    kt::map_node(&entries[middle].0, &entries[middle].1, &map_root(&entries[..middle]), &map_root(&entries[middle + 1..]))
}

fn map_proof(entries: &[(Hash, Hash)], key: &Hash) -> MapProof {
    let middle = entries.len() / 2;
    let (left, right) = (&entries[..middle], &entries[middle + 1..]);
    if &entries[middle].0 == key {
        return MapProof { value: entries[middle].1, left: map_root(left), right: map_root(right), ancestors: Vec::new() };
    }
    let goes_right = key > &entries[middle].0;
    let mut proof = map_proof(if goes_right { right } else { left }, key);
    proof.ancestors.push(Ancestor { key: entries[middle].0, value: entries[middle].1, sibling: map_root(if goes_right { left } else { right }), right: goes_right });
    proof
}

fn entries(count: u8) -> Vec<(Hash, Hash)> {
    let mut entries: Vec<(Hash, Hash)> = (0..count).map(|i| (kt::account_tag(&[i; 16]), [i; 32])).collect();
    entries.sort();
    entries
}

#[test]
fn every_key_of_the_map_has_a_proof_and_only_one_place() {
    for count in [1u8, 2, 3, 7, 50] {
        let all = entries(count);
        let tree_root = map_root(&all);
        for (key, value) in &all {
            let proof = map_proof(&all, key);
            assert_eq!(&proof.value, value);
            kt::verify_map(&tree_root, key, &proof).unwrap();
            let mut other_value = proof.clone();
            other_value.value = [0xee; 32];
            assert!(kt::verify_map(&tree_root, key, &other_value).is_err());
        }
    }
    // A second node for a key that is already in the tree, hung where the order forbids it:
    // in the place of the smallest key, with a root computed to match.
    let all = entries(7);
    let target = all[5].0;
    let mut forged = map_proof(&all, &all[0].0);
    forged.value = [0xee; 32];
    let mut forged_root = kt::map_node(&target, &forged.value, &forged.left, &forged.right);
    for ancestor in &forged.ancestors {
        forged_root = if ancestor.right { kt::map_node(&ancestor.key, &ancestor.value, &ancestor.sibling, &forged_root) } else { kt::map_node(&ancestor.key, &ancestor.value, &forged_root, &ancestor.sibling) };
    }
    assert_eq!(kt::verify_map(&forged_root, &target, &forged), Err(Error::Rejected));
    // The same proof is fine for a key that belongs there.
    let small = [0u8; 32];
    let mut honest_root = kt::map_node(&small, &forged.value, &forged.left, &forged.right);
    for ancestor in &forged.ancestors {
        honest_root = kt::map_node(&ancestor.key, &ancestor.value, &honest_root, &ancestor.sibling);
    }
    kt::verify_map(&honest_root, &small, &forged).unwrap();
}

#[test]
fn an_account_is_proved_against_a_checkpoint() {
    let account = [0x42u8; 16];
    let (entry_hash, genesis_hash) = ([5u8; 64], [6u8; 64]);
    let tag = kt::account_tag(&account);
    let mut map = entries(20);
    map.push((tag, kt::value(0, 3, &entry_hash, &genesis_hash)));
    map.sort();
    let map_root = map_root(&map);

    // The log has nine earlier leaves; the last one records this account's entry.
    let last_event = kt::event(&tag, 0, 3, &entry_hash);
    let mut log = leaves(9);
    log.push(kt::leaf_hash(&kt::leaf(&last_event, &map_root)));
    let (size, tree_root) = (log.len() as u64, root(&log));
    let proof = AccountProof { last_event, map_root, inclusion: inclusion(log.len() - 1, &log), map: map_proof(&map, &tag) };
    let state = AccountState { account_id: &account, era: 0, seq: 3, entry_hash: &entry_hash, genesis_hash: &genesis_hash };
    kt::verify_account(size, &tree_root, &state, &proof).unwrap();

    // The service shows a shorter list, another first entry, or another account's place.
    for wrong in [
        AccountState { seq: 2, ..AccountState { account_id: &account, era: 0, seq: 3, entry_hash: &entry_hash, genesis_hash: &genesis_hash } },
        AccountState { account_id: &account, era: 0, seq: 3, entry_hash: &entry_hash, genesis_hash: &[7; 64] },
        AccountState { account_id: &[0x43; 16], era: 0, seq: 3, entry_hash: &entry_hash, genesis_hash: &genesis_hash },
    ] {
        assert_eq!(kt::verify_account(size, &tree_root, &wrong, &proof), Err(Error::Rejected));
    }
    // A leaf that is not the last one of the tree.
    let earlier = AccountProof { inclusion: inclusion(log.len() - 1, &log), ..AccountProof { last_event, map_root, inclusion: Vec::new(), map: map_proof(&map, &tag) } };
    let mut longer = log.clone();
    longer.push(kt::leaf_hash(b"a newer leaf"));
    assert_eq!(kt::verify_account(longer.len() as u64, &root(&longer), &state, &earlier), Err(Error::Rejected));
    assert_eq!(kt::verify_account(0, &tree_root, &state, &proof), Err(Error::Rejected));
}
