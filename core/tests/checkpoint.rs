//! Checkpoints: the note format, the log's signature, witness cosignatures and the quorum.

use ecpqai_core::checkpoint::{self, base64_decode, base64_encode, key_id, Checkpoint, Note};
use ecpqai_core::policy::{LogKey, Policy, Witness, WITNESS_ED25519, WITNESS_ML_DSA_44};
use ecpqai_core::transparency as kt;
use ecpqai_core::{signature, Error};
use ml_dsa::{Keypair, MlDsa44, SigningKey};
use zeroize::Zeroizing;

const DAY: u64 = 24 * 60 * 60 * 1000;
const NOW: u64 = 1_800_000_000_000;
const ORIGIN: &str = "keys.example/v1";

#[test]
fn base64_is_canonical() {
    for data in [&b""[..], b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar"] {
        assert_eq!(base64_decode(&base64_encode(data)).unwrap(), data);
    }
    assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    assert_eq!(base64_encode(b"fo"), "Zm8=");
    // Unused bits set, missing padding, padding in the middle, another alphabet.
    for bad in ["Zm9=", "Zm8", "Zg==Zg==", "Zm9-", "Z===", "Zm8=\n"] {
        assert_eq!(base64_decode(bad), Err(Error::Input), "{bad}");
    }
}

#[test]
fn the_examples_of_the_specifications_parse() {
    // The verifier key and note of c2sp.org/signed-note.
    let vkey = base64_decode("AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k").unwrap();
    assert_eq!(key_id("example.com/foo", &vkey[..1], &vkey[1..]), 0x530d_903a);

    // The checkpoint of c2sp.org/tlog-checkpoint.
    let note = "example.com/behind-the-sofa\n20852163\nCsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=\n\n\u{2014} example.com/behind-the-sofa Az3grlgtzPICa5OS8npVmf1Myq/5IZniMp+ZJurmRDeOoRDe4URYN7u5/Zhcyv2q1gGzGku9nTo+zyWE+xeMcTOAYQ8=\n";
    let parsed = Note::parse(note.as_bytes()).unwrap();
    assert_eq!((parsed.checkpoint.origin.as_str(), parsed.checkpoint.size), ("example.com/behind-the-sofa", 20_852_163));
    assert_eq!(parsed.checkpoint.text(), parsed.text);
    assert_eq!(parsed.signatures.len(), 1);
    assert_eq!((parsed.signatures[0].0, parsed.signatures[0].2.len()), ("example.com/behind-the-sofa", 64));
}

struct Cosigner {
    name: &'static str,
    operator: u8,
    signature_type: u8,
    seed: [u8; 32],
}

impl Cosigner {
    fn ml_dsa(&self) -> SigningKey<MlDsa44> {
        SigningKey::<MlDsa44>::from_seed(&self.seed.into())
    }

    fn public_key(&self) -> Vec<u8> {
        if self.signature_type == WITNESS_ED25519 {
            enigm_crypto_native::ed25519_public_key(&self.seed).unwrap().to_vec()
        } else {
            self.ml_dsa().verifying_key().encode().to_vec()
        }
    }

    /// A signature line for the checkpoint, stating `seconds` as its time.
    fn cosign(&self, checkpoint: &Checkpoint, seconds: u64) -> String {
        let mut bytes = key_id(self.name, &[self.signature_type], &self.public_key()).to_be_bytes().to_vec();
        bytes.extend_from_slice(&seconds.to_be_bytes());
        if self.signature_type == WITNESS_ED25519 {
            bytes.extend_from_slice(&enigm_crypto_native::ed25519_sign(&self.seed, &checkpoint::cosigned_text(seconds, checkpoint)).unwrap());
        } else {
            // FIPS 204 with an empty context: the message is prefixed with two zero bytes.
            let message = checkpoint::cosigned_subtree(self.name, seconds, checkpoint);
            let signed = self.ml_dsa().expanded_key().sign_internal(&[&[0u8, 0], &message], &[7u8; 32].into());
            bytes.extend_from_slice(&signed.encode());
        }
        format!("\u{2014} {} {}\n", self.name, base64_encode(&bytes))
    }
}

/// Four operators. The first runs two witnesses.
fn cosigners() -> Vec<Cosigner> {
    vec![
        Cosigner { name: "a.example/w1", operator: 1, signature_type: WITNESS_ML_DSA_44, seed: [1; 32] },
        Cosigner { name: "a.example/w2", operator: 1, signature_type: WITNESS_ED25519, seed: [2; 32] },
        Cosigner { name: "b.example/w", operator: 2, signature_type: WITNESS_ED25519, seed: [3; 32] },
        Cosigner { name: "c.example/w", operator: 3, signature_type: WITNESS_ED25519, seed: [4; 32] },
        Cosigner { name: "d.example/w", operator: 4, signature_type: WITNESS_ML_DSA_44, seed: [5; 32] },
    ]
}

struct Log {
    key: signature::PrivateKey,
    public_key: Vec<u8>,
}

fn log() -> Log {
    let key = signature::PrivateKey { ed25519: Zeroizing::new([8; 32]), ml_dsa: Zeroizing::new([9; 32]) };
    let public_key = signature::public_key(&key).unwrap();
    Log { key, public_key }
}

impl Log {
    fn sign(&self, checkpoint: &Checkpoint) -> String {
        let mut bytes = key_id(ORIGIN, checkpoint::LOG_SIGNATURE_TYPE, &self.public_key).to_be_bytes().to_vec();
        bytes.extend_from_slice(&signature::sign(&self.key, &self.public_key, checkpoint::PURPOSE, checkpoint.text().as_bytes(), &[6; 32]).unwrap());
        format!("\u{2014} {ORIGIN} {}\n", base64_encode(&bytes))
    }
}

fn policy(log: &Log) -> Policy {
    Policy {
        serial: 1,
        issued: NOW - DAY,
        expires: NOW + 60 * DAY,
        write_suites: vec![1],
        read_suites: vec![1],
        min_protocol_version: 1,
        deep_step_days: 0,
        log_keys: vec![LogKey { origin: ORIGIN.as_bytes().to_vec(), key: log.public_key.clone(), not_before: NOW - DAY, not_after: NOW + 60 * DAY }],
        witnesses: cosigners().iter().map(|cosigner| Witness { name: cosigner.name.as_bytes().to_vec(), operator: cosigner.operator, signature_type: cosigner.signature_type, key: cosigner.public_key() }).collect(),
        witness_quorum: 3,
        witness_quorum_pq: 1,
        witness_quorum_both: 0,
    }
}

fn sample() -> Checkpoint {
    Checkpoint { origin: ORIGIN.to_string(), size: 42, root: [0x5a; 32] }
}

fn note(checkpoint: &Checkpoint, lines: &[String]) -> Vec<u8> {
    format!("{}\n{}", checkpoint.text(), lines.concat()).into_bytes()
}

const SECONDS: u64 = NOW / 1000 - 60;

#[test]
fn a_checkpoint_needs_the_log_and_a_quorum_of_operators() {
    let (log, witnesses, checkpoint) = (log(), cosigners(), sample());
    let policy = policy(&log);
    let line = |index: usize| witnesses[index].cosign(&checkpoint, SECONDS);

    // Operators 1 (post-quantum), 2 and 3.
    let good = note(&checkpoint, &[log.sign(&checkpoint), line(0), line(2), line(3)]);
    assert_eq!(checkpoint::verify(&good, &policy, NOW).unwrap(), checkpoint);
    // Both witnesses of operator 1 and one more operator: two operators.
    let two = note(&checkpoint, &[log.sign(&checkpoint), line(0), line(1), line(2)]);
    assert_eq!(checkpoint::verify(&two, &policy, NOW), Err(Error::Rejected));
    // Three operators, none post-quantum.
    let classical = note(&checkpoint, &[log.sign(&checkpoint), line(1), line(2), line(3)]);
    assert_eq!(checkpoint::verify(&classical, &policy, NOW), Err(Error::Rejected));
    // A quorum without the log's own signature.
    let unsigned = note(&checkpoint, &[line(0), line(2), line(3)]);
    assert_eq!(checkpoint::verify(&unsigned, &policy, NOW), Err(Error::Rejected));
    // Signatures of keys the policy does not name are ignored.
    let stranger = Cosigner { name: "x.example/w", operator: 9, signature_type: WITNESS_ED25519, seed: [77; 32] };
    let extra = note(&checkpoint, &[log.sign(&checkpoint), stranger.cosign(&checkpoint, SECONDS), line(4), line(2), line(3)]);
    assert_eq!(checkpoint::verify(&extra, &policy, NOW).unwrap(), checkpoint);
}

#[test]
fn cosignatures_must_be_fresh_and_valid() {
    let (log, witnesses, checkpoint) = (log(), cosigners(), sample());
    let policy = policy(&log);
    let line = |index: usize, seconds: u64| witnesses[index].cosign(&checkpoint, seconds);

    // One of the three is 25 hours old, or dated in the future: it does not count.
    for seconds in [NOW / 1000 - 25 * 3600, NOW / 1000 + 3600] {
        let stale = note(&checkpoint, &[log.sign(&checkpoint), line(0, SECONDS), line(2, SECONDS), line(3, seconds)]);
        assert_eq!(checkpoint::verify(&stale, &policy, NOW), Err(Error::Rejected));
        // A fourth operator makes up for it.
        let enough = note(&checkpoint, &[log.sign(&checkpoint), line(0, SECONDS), line(2, SECONDS), line(3, seconds), line(4, SECONDS)]);
        assert!(checkpoint::verify(&enough, &policy, NOW).is_ok());
    }
    // The same note a day later: every cosignature has aged out.
    let good = note(&checkpoint, &[log.sign(&checkpoint), line(0, SECONDS), line(2, SECONDS), line(3, SECONDS)]);
    assert!(checkpoint::verify(&good, &policy, NOW + DAY - 120_000).is_ok());
    assert_eq!(checkpoint::verify(&good, &policy, NOW + DAY + 120_000), Err(Error::Rejected));

    // A cosignature made for another checkpoint, under a key the policy knows: the note is
    // refused even though four other operators would be enough.
    let other = Checkpoint { size: 43, ..sample() };
    for index in [3usize, 4] {
        let mut lines = vec![log.sign(&checkpoint), line(0, SECONDS), line(2, SECONDS), line(3, SECONDS), line(4, SECONDS)];
        lines[index] = witnesses[index].cosign(&other, SECONDS);
        assert_eq!(checkpoint::verify(&note(&checkpoint, &lines), &policy, NOW), Err(Error::Rejected));
    }
    // The log signed another root.
    let lines = [log.sign(&other), line(0, SECONDS), line(2, SECONDS), line(3, SECONDS)];
    assert_eq!(checkpoint::verify(&note(&checkpoint, &lines), &policy, NOW), Err(Error::Rejected));
    // The log key is outside its validity.
    assert_eq!(checkpoint::verify(&good, &policy, NOW - 2 * DAY), Err(Error::Rejected));
}

#[test]
fn malformed_notes_are_refused() {
    let (log, checkpoint) = (log(), sample());
    let signature = log.sign(&checkpoint);
    let text = checkpoint.text();
    let cases = [
        format!("{text}extension line\n\n{signature}"),
        format!("{ORIGIN}\n042\n{}\n\n{signature}", base64_encode(&[0x5a; 32])),
        format!("{ORIGIN}\n42\n{}\n\n{signature}", base64_encode(&[0x5a; 31])),
        format!("{text}{signature}"),
        format!("{text}\n{signature}{signature}"),
        format!("{text}\n{}", signature.replace('\u{2014}', "-")),
        format!("{text}\n{}", signature.trim_end()),
        format!("bad name\n42\n{}\n\n{signature}", base64_encode(&[0x5a; 32])),
        format!("{text}\n{signature}\u{7}"),
    ];
    for (index, case) in cases.iter().enumerate() {
        assert_eq!(Note::parse(case.as_bytes()).err(), Some(Error::Input), "case {index}");
    }
    assert!(Note::parse(format!("{text}\n{signature}").as_bytes()).is_ok());
}

#[test]
fn a_new_checkpoint_must_extend_the_one_held() {
    let leaves: Vec<kt::Hash> = (0..3u8).map(|i| kt::leaf_hash(&[i])).collect();
    let two = kt::node_hash(&leaves[0], &leaves[1]);
    let three = kt::node_hash(&two, &leaves[2]);
    let held = Checkpoint { origin: ORIGIN.to_string(), size: 2, root: two };
    let new = Checkpoint { origin: ORIGIN.to_string(), size: 3, root: three };

    checkpoint::extends(&held, &new, &[leaves[2]]).unwrap();
    checkpoint::extends(&held, &held, &[]).unwrap();
    // A smaller tree, another root for the same size, a tree that forks, another log.
    assert_eq!(checkpoint::extends(&new, &held, &[leaves[2]]), Err(Error::Rejected));
    assert_eq!(checkpoint::extends(&held, &Checkpoint { root: [1; 32], ..held.clone() }, &[]), Err(Error::Rejected));
    assert_eq!(checkpoint::extends(&held, &Checkpoint { root: [1; 32], ..new.clone() }, &[leaves[2]]), Err(Error::Rejected));
    assert_eq!(checkpoint::extends(&held, &Checkpoint { origin: "other.example/v1".to_string(), ..new.clone() }, &[leaves[2]]), Err(Error::Rejected));
}

/// A checkpoint of Enigm's test log as public witnesses cosigned it, fetched on 3 Dec 2026.
/// The witnesses run their own software: this is the check that our reading of the C2SP
/// documents matches theirs.
#[test]
fn cosignatures_of_real_witnesses_verify() {
    let directory = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
    let note = std::fs::read(format!("{directory}/witnessed-checkpoint.txt")).unwrap();
    let listed: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(format!("{directory}/witnesses.json")).unwrap()).unwrap();
    let witnesses: Vec<Witness> = listed
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
        .map(|(index, witness)| Witness {
            name: witness["name"].as_str().unwrap().as_bytes().to_vec(),
            operator: index as u8,
            signature_type: WITNESS_ED25519,
            key: base64_decode(witness["publicKey"].as_str().unwrap()).unwrap(),
        })
        .collect();
    assert_eq!(witnesses.len(), 3);
    let mut policy = policy(&log());
    policy.witnesses = witnesses;

    let parsed = Note::parse(&note).unwrap();
    assert_eq!(parsed.checkpoint.origin, "keys.enigm.dev/v1");
    let found = checkpoint::cosigners(&parsed, &policy).unwrap();
    assert_eq!(found.iter().map(|(index, _)| *index).collect::<Vec<_>>(), vec![0, 1, 2]);
    assert!(found.iter().all(|(_, seconds)| *seconds == found[0].1 && *seconds > 1_700_000_000));

    // The same cosignatures over another tree size do not verify.
    let (size, text) = (parsed.checkpoint.size, String::from_utf8(note.clone()).unwrap());
    let altered = text.replacen(&format!("\n{size}\n"), &format!("\n{}\n", size + 1), 1);
    let parsed = Note::parse(altered.as_bytes()).unwrap();
    assert_eq!(checkpoint::cosigners(&parsed, &policy).err(), Some(Error::Rejected));
}

#[test]
fn a_policy_can_require_both_cosignatures_and_nothing_less_passes() {
    let (log, witnesses, checkpoint) = (log(), cosigners(), sample());
    let mut policy = policy(&log);
    // Operator 1 has a post-quantum witness and a classical one. Both are required.
    policy.witness_quorum = 1;
    policy.witness_quorum_pq = 1;
    policy.witness_quorum_both = 1;
    let line = |index: usize| witnesses[index].cosign(&checkpoint, SECONDS);

    let both = note(&checkpoint, &[log.sign(&checkpoint), line(0), line(1)]);
    assert_eq!(checkpoint::verify(&both, &policy, NOW).unwrap(), checkpoint);
    // The classical cosignature alone, even with every other operator's: refused, not
    // accepted at a lower level.
    let classical_only = note(&checkpoint, &[log.sign(&checkpoint), line(1), line(2), line(3)]);
    assert_eq!(checkpoint::verify(&classical_only, &policy, NOW), Err(Error::Rejected));
    let post_quantum_only = note(&checkpoint, &[log.sign(&checkpoint), line(0), line(4)]);
    assert_eq!(checkpoint::verify(&post_quantum_only, &policy, NOW), Err(Error::Rejected));
    // A post-quantum cosignature that does not verify condemns the note even though the
    // classical one is good.
    let other = Checkpoint { size: 43, ..sample() };
    let forged = note(&checkpoint, &[log.sign(&checkpoint), witnesses[0].cosign(&other, SECONDS), line(1)]);
    assert_eq!(checkpoint::verify(&forged, &policy, NOW), Err(Error::Rejected));
}

/// A checkpoint of the test log cosigned by one public witness with both algorithms, as it
/// answered on 3 Dec 2026. Its ML-DSA-44 cosignature is made by software that is not ours:
/// this is the check of that format against a real witness.
#[test]
fn a_real_witness_cosigns_with_both_algorithms() {
    let directory = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
    let note = std::fs::read(format!("{directory}/dual-cosigned-checkpoint.txt")).unwrap();
    let listed: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(format!("{directory}/dual-witness.json")).unwrap()).unwrap();
    // One operator, listed with its classical and its post-quantum witness.
    let witnesses: Vec<Witness> = listed
        .as_array()
        .unwrap()
        .iter()
        .map(|witness| Witness {
            name: witness["name"].as_str().unwrap().as_bytes().to_vec(),
            operator: 1,
            signature_type: witness["type"].as_u64().unwrap() as u8,
            key: base64_decode(witness["publicKey"].as_str().unwrap()).unwrap(),
        })
        .collect();
    assert_eq!(witnesses.iter().map(|witness| (witness.signature_type, witness.key.len())).collect::<Vec<_>>(), vec![(WITNESS_ED25519, 32), (WITNESS_ML_DSA_44, 1312)]);
    let mut policy = policy(&log());
    policy.witnesses = witnesses;
    policy.witness_quorum = 1;
    policy.witness_quorum_pq = 1;
    policy.witness_quorum_both = 1;
    assert!(policy.encode().is_ok());

    let parsed = Note::parse(&note).unwrap();
    let found = checkpoint::cosigners(&parsed, &policy).unwrap();
    assert_eq!(found.iter().map(|(index, _)| *index).collect::<Vec<_>>(), vec![0, 1]);
    // Both state the same time, and together they meet a quorum that requires both.
    assert_eq!(found[0].1, found[1].1);
    assert!(policy.quorum_met(&[0, 1]));
    assert!(!policy.quorum_met(&[0]));
    assert!(!policy.quorum_met(&[1]));

    // The post-quantum cosignature does not hold for another root.
    let text = String::from_utf8(note).unwrap();
    let root_line = text.lines().nth(2).unwrap().to_string();
    let other_root = base64_encode(&[7u8; 32]);
    let altered = text.replacen(&root_line, &other_root, 1);
    let parsed = Note::parse(altered.as_bytes()).unwrap();
    assert_eq!(checkpoint::cosigners(&parsed, &policy).err(), Some(Error::Rejected));
}
