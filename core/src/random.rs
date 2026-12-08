//! Random bytes (section 3.5): the operating system generator mixed with a secret of the
//! device, so that a weak generator alone does not expose keys.

use crate::encoding::{frame, label};
use crate::primitives::kdf;
use crate::store::Random;

/// A source for one device. `device_secret` is at least 32 random bytes that the
/// application created once and keeps with the storage key.
pub fn system(device_secret: &[u8]) -> Random {
    let secret = zeroize::Zeroizing::new(device_secret.to_vec());
    let mut counter = 0u64;
    Box::new(move |out: &mut [u8]| {
        let mut fresh = zeroize::Zeroizing::new(vec![0u8; out.len() + 32]);
        // Without the operating system generator nothing may be produced.
        getrandom::fill(&mut fresh).expect("the operating system random generator failed");
        counter = counter.wrapping_add(1);
        for (index, block) in out.chunks_mut(8192).enumerate() {
            let info = frame(&[&label("random"), &counter.to_be_bytes(), &(index as u64).to_be_bytes()]);
            block.copy_from_slice(&kdf(&secret, &fresh, &info, block.len()));
        }
    })
}
