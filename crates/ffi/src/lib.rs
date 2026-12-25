//! The only crate allowed to contain `unsafe` or C.
//!
//! `sodium` binds libsodium. The C shim below is the calling convention that
//! further shims (libarchive) plug into. C is never trusted about lengths: the caller owns a
//! zeroed buffer, and the reported size is checked before it is used.

pub mod sodium;

use std::ffi::c_int;

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum FfiError {
    #[error("C call failed with code {0}")]
    Failed(c_int),
    #[error("C call claims to have written {written} bytes into a {capacity} byte buffer")]
    Overrun { written: usize, capacity: usize },
}

/// The byte-producing convention documented in `csrc/shim.h`.
type Producer = unsafe extern "C" fn(out: *mut u8, cap: usize, written: *mut usize) -> c_int;

mod sys {
    use std::ffi::c_int;

    unsafe extern "C" {
        pub fn feed_shim_compiler(out: *mut u8, cap: usize, written: *mut usize) -> c_int;
    }
}

/// Identifies the C compiler the shims were built with, for release diagnostics.
///
/// # Errors
/// If the name does not fit the buffer.
pub fn compiler() -> Result<String, FfiError> {
    // SAFETY: `feed_shim_compiler` follows the `Producer` convention.
    let bytes = unsafe { produce(sys::feed_shim_compiler, 256) }?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Collects the output of `producer` into a buffer of at most `capacity` bytes.
///
/// # Safety
/// `producer` must write only to `out[..cap]` and `*written`, must accept a
/// `cap` of zero, and must not keep either pointer after returning.
unsafe fn produce(producer: Producer, capacity: usize) -> Result<Vec<u8>, FfiError> {
    let mut buffer = vec![0_u8; capacity];
    let mut written = 0_usize;
    // SAFETY: both pointers come from live exclusive borrows, `buffer` is valid
    // for writes of `capacity` bytes, and the caller vouches for `producer`.
    let code = unsafe { producer(buffer.as_mut_ptr(), capacity, &raw mut written) };
    if code != 0 {
        return Err(FfiError::Failed(code));
    }
    if written > capacity {
        return Err(FfiError::Overrun { written, capacity });
    }
    buffer.truncate(written);
    Ok(buffer)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Miri cannot execute C, so these stand in for the shims and let it check
    // the pointer handling in `produce`.

    unsafe extern "C" fn fills_buffer(out: *mut u8, cap: usize, written: *mut usize) -> c_int {
        for offset in 0..cap {
            // SAFETY: `offset < cap`, and `out` is valid for `cap` bytes.
            let slot = unsafe { out.add(offset) };
            // SAFETY: `slot` is in bounds, as above.
            unsafe { slot.write(0xAB) };
        }
        // SAFETY: `written` is valid for writes by the `Producer` convention.
        unsafe { written.write(cap) };
        0
    }

    unsafe extern "C" fn lies_about_length(_: *mut u8, cap: usize, written: *mut usize) -> c_int {
        // SAFETY: `written` is valid for writes by the `Producer` convention.
        unsafe { written.write(cap + 1) };
        0
    }

    unsafe extern "C" fn fails(_: *mut u8, _: usize, _: *mut usize) -> c_int {
        -7
    }

    #[test]
    fn output_is_collected_up_to_capacity() {
        for capacity in [0, 1, 64] {
            // SAFETY: `fills_buffer` follows the `Producer` convention.
            let bytes = unsafe { produce(fills_buffer, capacity) };
            assert_eq!(bytes, Ok(vec![0xAB; capacity]));
        }
    }

    #[test]
    fn overlong_length_is_rejected() {
        // SAFETY: `lies_about_length` writes nothing out of bounds.
        let result = unsafe { produce(lies_about_length, 8) };
        assert_eq!(
            result,
            Err(FfiError::Overrun {
                written: 9,
                capacity: 8
            })
        );
    }

    #[test]
    fn error_code_is_propagated() {
        // SAFETY: `fails` touches neither pointer.
        let result = unsafe { produce(fails, 8) };
        assert_eq!(result, Err(FfiError::Failed(-7)));
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls into C")]
    fn c_shim_is_linked() {
        assert_ne!(compiler().unwrap(), "");
    }
}
