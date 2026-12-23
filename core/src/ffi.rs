//! The C interface: a session, one call, and the release of what a call returned.
//!
//! See `include/ecpqai.h`. A session may be used from any thread, one call at a time; calls
//! on the same session from several threads wait for each other.

#![allow(unsafe_code)]

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Mutex;

use zeroize::Zeroize;

use crate::api::{self, Session};
use crate::memory;

pub struct Handle(Mutex<Session>);

/// Status of a call that could not run at all: a null pointer, or a fault inside the core.
pub const FAILED: i32 = -1;

#[no_mangle]
pub extern "C" fn ecpqai_session_new() -> *mut Handle {
    Box::into_raw(Box::new(Handle(Mutex::new(Session::default()))))
}

/// # Safety
/// `handle` comes from `ecpqai_session_new` and is not used afterwards.
#[no_mangle]
pub unsafe extern "C" fn ecpqai_session_free(handle: *mut Handle) {
    if !handle.is_null() {
        drop(Box::from_raw(handle));
    }
}

/// Kept out of `ecpqai_call`, which then erases a fixed region of the stack, where this has run.
#[inline(never)]
fn run(handle: &Handle, operation: u16, input: &[u8]) -> std::thread::Result<crate::Result<Vec<u8>>> {
    catch_unwind(AssertUnwindSafe(|| {
        // A session whose earlier call faulted is still usable: every operation writes its
        // changes in one batch or not at all.
        let mut session = handle.0.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        api::call(&mut session, operation, input)
    }))
}

/// Runs an operation. Returns 0 and a buffer to release with `ecpqai_buffer_free`, or a
/// status above 0 as listed in the header, or -1.
///
/// # Safety
/// `handle` comes from `ecpqai_session_new`; `input` points to `input_length` readable
/// bytes, or is null with a length of zero; `output` and `output_length` are writable.
#[no_mangle]
pub unsafe extern "C" fn ecpqai_call(handle: *mut Handle, operation: u16, input: *const u8, input_length: usize, output: *mut *mut u8, output_length: *mut usize) -> i32 {
    if handle.is_null() || output.is_null() || output_length.is_null() || (input.is_null() && input_length != 0) {
        return FAILED;
    }
    *output = core::ptr::null_mut();
    *output_length = 0;
    let input = if input_length == 0 { &[][..] } else { core::slice::from_raw_parts(input, input_length) };
    let result = run(&*handle, operation, input);
    if !api::is_public(operation) {
        memory::erase_stack();
    }
    match result {
        Ok(Ok(bytes)) => {
            let mut boxed = bytes.into_boxed_slice();
            *output_length = boxed.len();
            *output = boxed.as_mut_ptr();
            core::mem::forget(boxed);
            0
        }
        Ok(Err(error)) => i32::from(api::status(error)),
        Err(_) => FAILED,
    }
}

/// Erases and releases a buffer that `ecpqai_call` returned.
///
/// # Safety
/// `buffer` and `length` are exactly what a call returned, and are not used afterwards.
#[no_mangle]
pub unsafe extern "C" fn ecpqai_buffer_free(buffer: *mut u8, length: usize) {
    if !buffer.is_null() {
        let mut boxed = Box::from_raw(core::ptr::slice_from_raw_parts_mut(buffer, length));
        boxed.zeroize();
    }
}
