//! The C interface, called the way an application would.

use ecpqai_core::api::op;
use ecpqai_core::encoding::{frame, unframe};
use ecpqai_core::ffi::{ecpqai_buffer_free, ecpqai_call, ecpqai_session_free, ecpqai_session_new, Handle};

fn call(handle: *mut Handle, operation: u16, arguments: &[&[u8]]) -> Result<Vec<Vec<u8>>, i32> {
    let input = frame(arguments);
    let (mut output, mut length) = (core::ptr::null_mut(), 0usize);
    let status = unsafe { ecpqai_call(handle, operation, input.as_ptr(), input.len(), &mut output, &mut length) };
    if status != 0 {
        assert!(output.is_null() && length == 0);
        return Err(status);
    }
    let bytes = unsafe { core::slice::from_raw_parts(output, length) }.to_vec();
    unsafe { ecpqai_buffer_free(output, length) };
    Ok(unframe(&bytes).unwrap().into_iter().map(<[u8]>::to_vec).collect())
}

#[test]
fn a_session_is_created_used_and_released() {
    let directory = std::env::temp_dir().join(format!("ecpqai-ffi-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join("store.db");
    let path = path.to_str().unwrap().as_bytes();
    let (key, secret, account) = ([7u8; 32], [8u8; 32], [9u8; 16]);
    let now = 1_800_000_000_000u64.to_be_bytes();
    let zero = 0u64.to_be_bytes();

    let handle = ecpqai_session_new();
    // Nothing is open yet.
    assert_eq!(call(handle, op::STATE, &[]), Err(5));
    let created = call(handle, op::CREATE, &[path, &key, &zero, &secret, &account, &now, &zero, &[0; 64]]).unwrap();
    assert_eq!(created.len(), 8);
    let device_id = created[0].clone();
    assert_eq!((device_id.len(), created[3].len(), created[5].len()), (16, 23178, 1658));

    let state = call(handle, op::STATE, &[]).unwrap();
    assert_eq!((&state[2][..], &state[3][..]), (&account[..], &device_id[..]));
    let identity = state[4].clone();
    let generation = u64::from_be_bytes(state[0][..].try_into().unwrap());

    // The first entry verifies as a device list of one device with that identity.
    let entries = frame(&[&frame(&[&created[1], &created[2]])]);
    let list = call(handle, op::DEVICE_LIST_VERIFY, &[&entries]).unwrap();
    assert_eq!(unframe(&list[4]).unwrap().len(), 1);
    assert_eq!(call(handle, op::VERIFY_SIGNATURE, &[&identity, b"setup key", &created[3], &created[4]]).unwrap(), vec![vec![1u8]]);
    assert_eq!(call(handle, op::VERIFY_SIGNATURE, &[&identity, b"receive key", &created[3], &created[4]]).unwrap(), vec![vec![0u8]]);

    // Wrong arguments are refused without disturbing the session.
    assert_eq!(call(handle, op::STATE, &[b"unexpected"]), Err(1));
    assert_eq!(call(handle, 9999, &[]), Err(1));
    assert_eq!(call(handle, op::IDENTITY_KEY_ID, &[b"short"]), Err(1));
    let malformed = [0xffu8; 7];
    let (mut output, mut length) = (core::ptr::null_mut(), 0usize);
    assert_eq!(unsafe { ecpqai_call(handle, op::STATE, malformed.as_ptr(), malformed.len(), &mut output, &mut length) }, 1);
    assert_eq!(unsafe { ecpqai_call(core::ptr::null_mut(), op::STATE, core::ptr::null(), 0, &mut output, &mut length) }, -1);

    // Closed and opened again, the device is the same.
    call(handle, op::CLOSE, &[]).unwrap();
    let opened = call(handle, op::OPEN, &[path, &key, &generation.to_be_bytes(), &secret, &account, &device_id]).unwrap();
    assert_eq!(opened[0], vec![0u8]);
    assert_eq!(call(handle, op::STATE, &[]).unwrap()[4], identity);
    // With another storage key it does not open.
    call(handle, op::CLOSE, &[]).unwrap();
    assert_eq!(call(handle, op::OPEN, &[path, &[1; 32], &zero, &secret, &account, &device_id]), Err(2));

    unsafe { ecpqai_session_free(handle) };
    let _ = std::fs::remove_dir_all(&directory);
}

/// Section 14.4 leaves out a processor without AES instructions. Run this on one:
/// `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="qemu-x86_64 -cpu max,-aes" cargo test --release
/// --test ffi -- --ignored without_aes`.
#[test]
#[ignore = "needs a processor without AES instructions"]
fn a_processor_without_aes_instructions_gets_no_store() {
    let path = std::env::temp_dir().join(format!("ecpqai-ffi-aes-{}.db", std::process::id()));
    let name = path.to_str().unwrap().as_bytes();
    let (key, secret, account) = ([7u8; 32], [8u8; 32], [9u8; 16]);
    let now = 1_800_000_000_000u64.to_be_bytes();
    let zero = 0u64.to_be_bytes();
    let handle = ecpqai_session_new();
    assert_eq!(call(handle, op::CREATE, &[name, &key, &zero, &secret, &account, &now, &zero, &[0; 64]]).err(), Some(7));
    assert_eq!(call(handle, op::JOIN, &[name, &key, &zero, &secret, &account, &now]).err(), Some(7));
    assert_eq!(call(handle, op::OPEN, &[name, &key, &zero, &secret, &account, &[0; 16]]).err(), Some(7));
    assert!(!path.exists());
    // What needs no device still works, as in a service.
    assert_eq!(call(handle, op::IDENTITY_PUBLIC_KEY, &[&[3; 64]]).unwrap()[0].len(), 2624);
    unsafe { ecpqai_session_free(handle) };
}

/// The C header names every operation of the core, with the same number.
#[test]
fn the_header_names_every_operation() {
    let header: Vec<_> = include_str!("../include/ecpqai.h").lines().filter_map(|line| line.strip_prefix("#define ECPQAI_OP_")?.split_once(' ')).collect();
    let core: Vec<_> = include_str!("../src/api.rs").lines().filter_map(|line| line.strip_prefix("    pub const ")?.strip_suffix(';')?.split_once(": u16 = ")).collect();
    assert!(core.contains(&("OPEN", "102")));
    assert_eq!(header, core);
}

#[test]
fn a_store_path_must_be_absolute_and_plain() {
    let directory = std::env::temp_dir().join(format!("ecpqai-ffi-path-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(directory.join("inner")).unwrap();
    let (key, secret, account) = ([7u8; 32], [8u8; 32], [9u8; 16]);
    let now = 1_800_000_000_000u64.to_be_bytes();
    let zero = 0u64.to_be_bytes();
    let handle = ecpqai_session_new();
    let base = directory.to_str().unwrap();
    // The application names the file of its store. A relative path depends on the working
    // directory, and `.` or `..` steps can leave the directory it meant: both are refused
    // before anything is opened or created.
    for path in ["relative.db".to_string(), format!("{base}/inner/../escaped.db"), format!("{base}/./dot.db"), format!("{base}/"), String::new(), format!("{base}/nul\0.db")] {
        assert_eq!(call(handle, op::CREATE, &[path.as_bytes(), &key, &zero, &secret, &account, &now, &zero, &[0; 64]]).err(), Some(1), "{path:?}");
        assert_eq!(call(handle, op::OPEN, &[path.as_bytes(), &key, &zero, &secret, &account, &[0; 16]]).err(), Some(1), "{path:?}");
        assert_eq!(call(handle, op::JOIN, &[path.as_bytes(), &key, &zero, &secret, &account, &now]).err(), Some(1), "{path:?}");
    }
    assert!(!directory.join("escaped.db").exists() && !std::path::Path::new("relative.db").exists());
    // An absolute path to a file is fine.
    let good = format!("{base}/inner/store.db");
    call(handle, op::CREATE, &[good.as_bytes(), &key, &zero, &secret, &account, &now, &zero, &[0; 64]]).unwrap();
    unsafe { ecpqai_session_free(handle) };
    let _ = std::fs::remove_dir_all(&directory);
}
