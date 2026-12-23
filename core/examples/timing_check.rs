//! A statistical check that decapsulation takes the same time whether the ciphertext is valid
//! or not, in FrodoKEM-1344 (`frodo`) and in ML-KEM-1024 (`ml-kem`):
//!
//! `cargo run --release --example timing_check -- frodo`
//!
//! A valid ciphertext and a changed one are measured next to each other, in random order and
//! from the same buffer, and what counts is the difference within each pair, so that the noise
//! of the machine hides less. The fifth of the differences at each end is left out, and t is
//! that of the trimmed mean (Tukey and McLaughlin). A value of |t| below 4.5 means that no
//! difference was detected with this many measurements. It says nothing about caches or other
//! machines; the specification asks for it on the phones that ship.

use std::hint::black_box;
use std::time::Instant;

use ecpqai_core::{frodo, kem};

const PAIRS: usize = 20_000;

fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("frodo") => {
            let (public_key, private_key) = frodo::keypair(&[1; frodo::KEYGEN_RANDOMNESS]).unwrap();
            let (valid, _) = frodo::encapsulate(&public_key, &[2; frodo::ENCAPSULATION_RANDOMNESS]).unwrap();
            compare(&valid, |ciphertext| drop(black_box(frodo::decapsulate(&private_key, black_box(ciphertext)).unwrap())));
        }
        Some("ml-kem") => {
            let public_key = kem::ml_kem_public_key(&[1; 64]);
            let (valid, _) = kem::ml_kem_encapsulate(&public_key, &[2; 32]).unwrap();
            compare(&valid, |ciphertext| drop(black_box(kem::ml_kem_decapsulate(&[1; 64], &public_key, black_box(ciphertext)).unwrap())));
        }
        _ => {
            eprintln!("Say which one to measure: frodo or ml-kem.");
            std::process::exit(2);
        }
    }
}

/// Measures the operation with a valid ciphertext and with the same one after a bit changes.
fn compare(valid: &[u8], decapsulate: impl Fn(&[u8])) -> ! {
    let mut changed = valid.to_vec();
    changed[valid.len() / 2] ^= 1;
    let mut buffer = valid.to_vec();
    let mut total = 0.0;
    let mut time = |ciphertext: &[u8]| {
        buffer.copy_from_slice(ciphertext);
        let start = Instant::now();
        decapsulate(&buffer);
        let nanoseconds = start.elapsed().as_nanos() as f64;
        total += nanoseconds;
        nanoseconds
    };
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut differences = Vec::with_capacity(PAIRS);
    for _ in 0..PAIRS {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let valid_first = (state >> 33) & 1 == 1;
        let (first, second) = if valid_first { (time(valid), time(&changed)) } else { (time(&changed), time(valid)) };
        differences.push(if valid_first { first - second } else { second - first });
    }

    differences.sort_by(f64::total_cmp);
    let cut = PAIRS / 5;
    let kept = &differences[cut..PAIRS - cut];
    let mean = kept.iter().sum::<f64>() / kept.len() as f64;
    // For the variance, what was left out counts as the last value that was kept on its side.
    let last = |value: f64| value.clamp(kept[0], kept[kept.len() - 1]);
    let centre = differences.iter().map(|value| last(*value)).sum::<f64>() / PAIRS as f64;
    let variance = differences.iter().map(|value| (last(*value) - centre).powi(2)).sum::<f64>() / (PAIRS as f64 - 1.0);
    let t = mean / (variance.sqrt() / (kept.len() as f64 / PAIRS as f64 * (PAIRS as f64).sqrt()));
    println!("valid minus changed: {mean:.1} ns of {:.0}, over {PAIRS} pairs", total / (2 * PAIRS) as f64);
    println!("t = {t:.2}");
    std::process::exit(if t.abs() < 4.5 { 0 } else { 1 });
}
