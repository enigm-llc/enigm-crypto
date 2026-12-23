//! The operations that need no device for WebAssembly, without any glue library. Most of them
//! verify; those that `api::is_public` leaves out are given a private key.
//!
//! The host writes the arguments into memory it gets from `ecpqai_alloc`, calls
//! `ecpqai_verify`, and reads the answer: one status byte, the length of the result as four
//! little-endian bytes, then the result. It releases both buffers with `ecpqai_free`, which
//! erases them.

#![allow(unsafe_code)]

use crate::{api, memory};

#[no_mangle]
pub extern "C" fn ecpqai_alloc(length: usize) -> *mut u8 {
    let mut buffer = vec![0u8; length].into_boxed_slice();
    let pointer = buffer.as_mut_ptr();
    core::mem::forget(buffer);
    pointer
}

/// # Safety
/// `pointer` and `length` are what `ecpqai_alloc` or `ecpqai_verify` gave.
#[no_mangle]
pub unsafe extern "C" fn ecpqai_free(pointer: *mut u8, length: usize) {
    if !pointer.is_null() {
        drop(Box::from_raw(core::ptr::slice_from_raw_parts_mut(pointer, length)));
    }
}

/// Kept out of `ecpqai_verify`, which then erases a fixed region of the stack, where this has run.
#[inline(never)]
fn run(operation: u16, input: &[u8]) -> crate::Result<Vec<u8>> {
    api::verify(operation, input).unwrap_or(Err(crate::Error::Input))
}

/// # Safety
/// `input` points to `length` bytes from `ecpqai_alloc`.
#[no_mangle]
pub unsafe extern "C" fn ecpqai_verify(operation: u32, input: *const u8, length: usize) -> *mut u8 {
    let input = if length == 0 { &[][..] } else { core::slice::from_raw_parts(input, length) };
    // No operation has the number 0, so one that is out of range is refused like it.
    let operation = u16::try_from(operation).unwrap_or(0);
    let outcome = run(operation, input);
    if !api::is_public(operation) {
        memory::erase_stack();
    }
    let (status, result) = match outcome {
        Ok(result) => (0u8, result),
        Err(error) => (api::status(error), Vec::new()),
    };
    let mut answer = Vec::with_capacity(5 + result.len());
    answer.push(status);
    answer.extend_from_slice(&(result.len() as u32).to_le_bytes());
    answer.extend_from_slice(&result);
    let mut answer = answer.into_boxed_slice();
    let pointer = answer.as_mut_ptr();
    core::mem::forget(answer);
    pointer
}
