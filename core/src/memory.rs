//! What an operation leaves in memory (section 14.2).
//!
//! The types that hold keys erase them when they are dropped, but not the copies that a value
//! leaves when it moves. To reduce those, the blocks released through this allocator are erased
//! and, after a call outside the public list, a fixed region of the stack. It is no guarantee:
//! registers, a stack deeper than that region and the copies of others are out of its reach.

#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout};
use std::hint::black_box;

/// An allocator that erases the blocks released through it.
pub struct Erasing<A>(pub A);

// SAFETY: every block comes from the inner allocator and goes back to it with the layout it was
// asked for. A block is written only while it is being released, inside its own size. Resizing is
// left to the default of the trait, a new block and a copy, so that the old one is erased too.
unsafe impl<A: GlobalAlloc> GlobalAlloc for Erasing<A> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.0.alloc(layout)
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        self.0.alloc_zeroed(layout)
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        core::ptr::write_bytes(block, 0, layout.size());
        // Without this the compiler may leave the write out, because nothing reads it.
        black_box(block);
        self.0.dealloc(block, layout);
    }
}

#[cfg(not(test))]
#[global_allocator]
static ALLOCATOR: Erasing<std::alloc::System> = Erasing(std::alloc::System);

/// More than the deepest operation measured in optimised builds, the signature of a policy with a
/// root key. A module for WebAssembly has 1 MB of stack in all, and uses less of it.
pub const STACK: usize = if cfg!(target_arch = "wasm32") { 896 << 10 } else { 1280 << 10 };

/// Erases `STACK` bytes below the function that calls it, where the operations it has called ran.
/// Those must not be inlined into it.
#[inline(never)]
pub fn erase_stack() {
    black_box(&mut [0u8; STACK]);
}

#[cfg(all(test, unix, feature = "messaging"))]
mod tests {
    use std::alloc::System;
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

    use super::{black_box, Erasing, GlobalAlloc, Layout};
    use crate::api::{is_public, op};
    use crate::encoding::{frame, unframe};
    use crate::ffi::{ecpqai_buffer_free, ecpqai_call, ecpqai_session_free, ecpqai_session_new, Handle};

    static RELEASED: AtomicUsize = AtomicUsize::new(0);
    static NOT_ERASED: AtomicUsize = AtomicUsize::new(0);

    /// The allocator of the system, looking at every block that comes back to it.
    struct Watching;

    // SAFETY: the allocator of the system does the work, with the arguments it would have had.
    unsafe impl GlobalAlloc for Watching {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            System.alloc(layout)
        }

        unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
            RELEASED.fetch_add(1, Relaxed);
            if core::slice::from_raw_parts(block, layout.size()).iter().any(|byte| *byte != 0) {
                NOT_ERASED.fetch_add(1, Relaxed);
            }
            System.dealloc(block, layout);
        }

        // Not to be used: the system would release the old block without erasing it.
        unsafe fn realloc(&self, block: *mut u8, layout: Layout, size: usize) -> *mut u8 {
            NOT_ERASED.fetch_add(1, Relaxed);
            System.realloc(block, layout, size)
        }
    }

    #[global_allocator]
    static ALLOCATOR: Erasing<Watching> = Erasing(Watching);

    /// The libraries do this only when a feature in Cargo.toml asks for it.
    #[test]
    fn the_types_that_hold_keys_erase_them() {
        fn erased<T: zeroize::ZeroizeOnDrop>() {}
        erased::<ml_dsa::SigningKey<ml_dsa::MlDsa87>>();
        erased::<slh_dsa::SigningKey<slh_dsa::Sha2_256s>>();
        erased::<ml_kem::ml_kem_1024::DecapsulationKey>();
        erased::<aes::Aes256>();
        // HMAC keeps its key in two of these.
        erased::<sha2::Sha512>();
    }

    #[test]
    fn a_block_is_erased_before_it_is_released() {
        let before = RELEASED.load(Relaxed);
        let mut buffer = black_box(vec![0xa5u8; 100]);
        // This does not fit in the block it has, which is given back.
        buffer.resize(100_000, 0xa5);
        drop(black_box(buffer));
        assert!(RELEASED.load(Relaxed) >= before + 2);
        assert_eq!(NOT_ERASED.load(Relaxed), 0);
    }

    /// How much of the stack is looked at after an operation, far more than any of them uses.
    const LOOKED_AT: usize = 4 << 20;
    /// The part next to the call, which is left out: its own arguments and return address.
    const NEXT_TO_THE_CALL: usize = 512;

    #[inline(never)]
    fn clear() {
        black_box(&mut [0u8; LOOKED_AT + (64 << 10)]);
    }

    /// Makes the call with some room above it, so that whoever looks at its stack later does not
    /// write there. Returns the status, and where that stack starts.
    #[inline(never)]
    fn call(handle: *mut Handle, operation: u16, input: &[u8], output: &mut *mut u8, length: &mut usize) -> (i32, usize) {
        let mut room = [0u8; 32 << 10];
        let start = black_box(&raw mut room) as usize;
        let status = unsafe { ecpqai_call(handle, operation, input.as_ptr(), input.len(), output, length) };
        black_box(&mut room);
        (status, start)
    }

    /// Runs an operation. Returns its answer or its status, and how many words of the stack it
    /// ran on are not zero.
    fn run(handle: *mut Handle, operation: u16, arguments: &[&[u8]]) -> (Result<Vec<Vec<u8>>, i32>, usize) {
        let input = frame(arguments);
        let (mut output, mut length) = (core::ptr::null_mut(), 0usize);
        clear();
        let (status, start) = call(handle, operation, &input, &mut output, &mut length);
        let end = (start - NEXT_TO_THE_CALL) & !7;
        // SAFETY: the stack of this thread is larger than that, and nothing uses this part now.
        let left = (end - LOOKED_AT..end).step_by(8).filter(|word| unsafe { (*word as *const u64).read_volatile() } != 0).count();
        if status != 0 {
            return (Err(status), left);
        }
        let answer = unframe(unsafe { core::slice::from_raw_parts(output, length) }).unwrap().into_iter().map(<[u8]>::to_vec).collect();
        unsafe { ecpqai_buffer_free(output, length) };
        (Ok(answer), left)
    }

    fn operations() {
        let directory = std::env::temp_dir().join(format!("ecpqai-memory-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("store.db");
        let path = path.to_str().unwrap().as_bytes();
        let number = |value: u64| value.to_be_bytes();
        let day = 24 * 60 * 60 * 1000;
        let now = 1_800_000_000_000u64;

        let handle = ecpqai_session_new();
        // Erasing leaves a return address at its far end, also after a call that does nothing.
        let (refused, nothing) = run(handle, 0, &[]);
        assert!(refused.is_err() && nothing <= 4);
        let private = |operation: u16, arguments: &[&[u8]]| {
            let (answer, left) = run(handle, operation, arguments);
            assert!(!is_public(operation) && left <= nothing, "operation {operation} leaves {left} words");
            answer.unwrap()
        };

        // Identities, one-shot envelopes and the key of the log.
        let (seeds, setup_seeds) = ([3u8; 64], [5u8; 208]);
        let identity = private(op::IDENTITY_PUBLIC_KEY, &[&seeds]).remove(0);
        let signature = private(op::SIGN, &[&seeds, b"purpose", b"message", &[4; 32]]).remove(0);
        let key = private(op::SETUP_KEY_CREATE, &[&seeds, &setup_seeds, &[9; 16], &[8; 16], &number(1), &number(now - day), &number(now + day), &[4; 32]]);
        let sealed = private(op::ENVELOPE_SEAL, &[&seeds, &identity, &key[0], &key[1], b"context", b"payload", &number(now), &[6; 204]]).remove(0);
        private(op::ENVELOPE_SENDER, &[&identity, &key[0], &setup_seeds, b"context", &sealed, &number(now)]);
        private(op::ENVELOPE_OPEN, &[&identity, &key[0], &setup_seeds, b"context", &sealed, &number(now), &identity]);
        private(op::LOG_SIGN_CHECKPOINT, &[&seeds, b"keys.example/v1", &number(42), &[5; 32], &[7; 32]]);

        // A root key and the signature of a policy, which uses the most stack.
        let root = [7u8; 160];
        private(op::ROOT_PUBLIC_KEY, &[&root]);
        let log = frame(&[b"keys.example/v1", &identity, &number(now - day), &number(now + 60 * day)]);
        let witness = frame(&[b"w.example/one", &number(1), &number(4), &[1; 32]]);
        let suites = frame(&[&number(1)]);
        let policy = run(handle, op::POLICY_ENCODE, &[&number(1), &number(now - day), &number(now + 60 * day), &suites, &suites, &number(1), &number(0), &frame(&[&log]), &frame(&[&witness]), &number(1), &number(0), &number(0)]).0.unwrap();
        private(op::ROOT_SIGN_POLICY, &[&root, &policy[0], &[2; 32]]);

        // A device and its store.
        let created = private(op::CREATE, &[path, &[7; 32], &number(0), &[8; 32], &[9; 16], &number(now), &number(0), &[0; 64]]);
        private(op::MAINTENANCE, &[&number(now + 40 * day), &[1]]);
        private(op::LINK_CODE, &[&number(now)]);
        private(op::PROVE_DEVICE, &[&[1; 32]]);
        private(op::FILE_ENCRYPT, &[&[1; 100_000], &[2; 16], &[3; 32], &[4; 32]]);
        let state = private(op::STATE, &[]);
        private(op::CLOSE, &[]);
        private(op::OPEN, &[path, &[7; 32], &state[0], &[8; 32], &[9; 16], &created[0]]);

        // A verification has nothing to hide and leaves what it used, so the count works.
        assert!(is_public(op::VERIFY_SIGNATURE));
        let (valid, left) = run(handle, op::VERIFY_SIGNATURE, &[&identity, b"purpose", b"message", &signature]);
        assert!(valid.unwrap() == [[1]] && left > nothing);

        unsafe { ecpqai_session_free(handle) };
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    #[cfg_attr(debug_assertions, ignore = "a build without optimisation uses more stack than is erased")]
    fn an_operation_with_secrets_leaves_nothing_behind() {
        std::thread::Builder::new().stack_size(16 << 20).spawn(operations).unwrap().join().unwrap();
        assert!(RELEASED.load(Relaxed) > 1000);
        assert_eq!(NOT_ERASED.load(Relaxed), 0);
    }
}
