//! A statistical check that FrodoKEM decapsulation takes the same time whether the
//! ciphertext is valid or not (the method of dudect: Welch's t-test on two classes).
//!
//! `cargo run --release --example timing_check`. A value of |t| below about 4.5 means no
//! difference was detected with this many measurements. It says nothing about caches or
//! other machines; the specification asks for it on the phones that ship.

use std::time::Instant;

use ecpqai_core::frodo;

fn main() {
    let (public_key, private_key) = frodo::keypair(&[1; frodo::KEYGEN_RANDOMNESS]).unwrap();
    let (valid, _) = frodo::encapsulate(&public_key, &[2; frodo::ENCAPSULATION_RANDOMNESS]).unwrap();
    let mut invalid = valid.clone();
    invalid[frodo::CIPHERTEXT / 2] ^= 1;

    let rounds = 6000usize;
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let (mut classes, mut times) = (Vec::with_capacity(rounds), Vec::with_capacity(rounds));
    for _ in 0..rounds {
        // The class of each measurement is drawn at random, so that drift over the run
        // affects both alike.
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let class = (state >> 33) & 1 == 1;
        let ciphertext = if class { &invalid } else { &valid };
        let start = Instant::now();
        std::hint::black_box(frodo::decapsulate(&private_key, ciphertext).unwrap());
        times.push(start.elapsed().as_nanos() as f64);
        classes.push(class);
    }
    // Drop the slowest tenth: interruptions, not the code under test.
    let mut sorted = times.clone();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let cutoff = sorted[rounds * 9 / 10];
    let stats = |wanted: bool| {
        let values: Vec<f64> = times.iter().zip(&classes).filter(|(time, class)| **class == wanted && **time <= cutoff).map(|(time, _)| *time).collect();
        let mean = values.iter().sum::<f64>() / values.len() as f64;
        let variance = values.iter().map(|value| (value - mean).powi(2)).sum::<f64>() / (values.len() as f64 - 1.0);
        (mean, variance, values.len() as f64)
    };
    let (mean_valid, variance_valid, count_valid) = stats(false);
    let (mean_invalid, variance_invalid, count_invalid) = stats(true);
    let t = (mean_valid - mean_invalid) / (variance_valid / count_valid + variance_invalid / count_invalid).sqrt();
    println!("valid   {:>10.1} ns over {count_valid} measurements", mean_valid);
    println!("invalid {:>10.1} ns over {count_invalid} measurements", mean_invalid);
    println!("t = {t:.2}");
    std::process::exit(if t.abs() < 4.5 { 0 } else { 1 });
}
