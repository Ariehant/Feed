//! XChaCha20-Poly1305 from libsodium.

use std::{ptr, sync::OnceLock};

use libsodium_sys as sys;
use zeroize::Zeroizing;

pub const KEY_LEN: usize = sys::crypto_aead_xchacha20poly1305_ietf_KEYBYTES as usize;
pub const NONCE_LEN: usize = sys::crypto_aead_xchacha20poly1305_ietf_NPUBBYTES as usize;
pub const TAG_LEN: usize = sys::crypto_aead_xchacha20poly1305_ietf_ABYTES as usize;

/// Encrypts and authenticates `plaintext`, and authenticates `aad`. The result
/// is the ciphertext followed by the tag. A nonce must never repeat for a key;
/// at 24 bytes, random ones do not.
///
/// # Panics
/// If libsodium breaks its documented contract.
#[must_use]
pub fn seal(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    init();
    let mut out = vec![0; plaintext.len() + TAG_LEN];
    let mut written = 0;
    // SAFETY: `out` is writable for the plaintext length plus the tag, which is
    // the most libsodium writes. Every input pointer comes with its own length,
    // and key and nonce have the required size by type. `nsec` is unused.
    let code = unsafe {
        sys::crypto_aead_xchacha20poly1305_ietf_encrypt(
            out.as_mut_ptr(),
            &raw mut written,
            plaintext.as_ptr(),
            plaintext.len() as u64,
            aad.as_ptr(),
            aad.len() as u64,
            ptr::null(),
            nonce.as_ptr(),
            key.as_ptr(),
        )
    };
    assert_eq!((code, written), (0, out.len() as u64), "libsodium contract");
    out
}

/// Reverses [`seal`]. `None` means the input was not produced with this key,
/// nonce and `aad`, or was altered.
///
/// # Panics
/// If libsodium breaks its documented contract.
#[must_use]
pub fn open(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    sealed: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    init();
    let mut out = Zeroizing::new(vec![0; sealed.len().checked_sub(TAG_LEN)?]);
    let mut written = 0;
    // SAFETY: `out` is writable for the ciphertext length minus the tag, which
    // is what libsodium writes, and `sealed` is at least a tag long. Every input
    // pointer comes with its own length, and key and nonce have the required
    // size by type. `nsec` is unused.
    let code = unsafe {
        sys::crypto_aead_xchacha20poly1305_ietf_decrypt(
            out.as_mut_ptr(),
            &raw mut written,
            ptr::null_mut(),
            sealed.as_ptr(),
            sealed.len() as u64,
            aad.as_ptr(),
            aad.len() as u64,
            nonce.as_ptr(),
            key.as_ptr(),
        )
    };
    if code != 0 {
        return None;
    }
    assert_eq!(written, out.len() as u64, "libsodium contract");
    Some(out)
}

fn init() {
    static READY: OnceLock<()> = OnceLock::new();
    READY.get_or_init(|| {
        // SAFETY: takes no arguments and is safe to call from any thread.
        let code = unsafe { sys::sodium_init() };
        assert!(code >= 0, "libsodium failed to initialise");
    });
}

// Miri cannot execute C.
#[cfg(all(test, not(miri)))]
mod tests {
    use super::*;

    const KEY: [u8; KEY_LEN] = [7; KEY_LEN];
    const NONCE: [u8; NONCE_LEN] = [9; NONCE_LEN];

    #[test]
    fn matches_the_published_test_vector() {
        // draft-irtf-cfrg-xchacha-03, appendix A.3.1.
        let key: [u8; KEY_LEN] = std::array::from_fn(|i| 0x80 + u8::try_from(i).unwrap());
        let nonce: [u8; NONCE_LEN] = std::array::from_fn(|i| 0x40 + u8::try_from(i).unwrap());
        let aad = [
            0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        ];
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you \
                          only one tip for the future, sunscreen would be it.";
        let sealed = seal(&key, &nonce, &aad, plaintext);
        assert_eq!(sealed[..4], [0xbd, 0x6d, 0x17, 0x9d]);
        assert_eq!(
            sealed[plaintext.len()..],
            [
                0xc0, 0x87, 0x59, 0x24, 0xc1, 0xc7, 0x98, 0x79, 0x47, 0xde, 0xaf, 0xd8, 0x78, 0x0a,
                0xcf, 0x49
            ]
        );
    }

    #[test]
    fn round_trips_including_empty_input() {
        for plaintext in [&b""[..], b"secret"] {
            let sealed = seal(&KEY, &NONCE, b"aad", plaintext);
            assert_eq!(
                open(&KEY, &NONCE, b"aad", &sealed).unwrap().as_slice(),
                plaintext
            );
        }
    }

    #[test]
    fn any_change_is_detected() {
        let sealed = seal(&KEY, &NONCE, b"aad", b"secret");
        for index in 0..sealed.len() {
            let mut altered = sealed.clone();
            altered[index] ^= 1;
            assert!(open(&KEY, &NONCE, b"aad", &altered).is_none());
        }
        assert!(open(&[8; KEY_LEN], &NONCE, b"aad", &sealed).is_none());
        assert!(open(&KEY, &[8; NONCE_LEN], b"aad", &sealed).is_none());
        assert!(open(&KEY, &NONCE, b"AAD", &sealed).is_none());
        assert!(open(&KEY, &NONCE, b"aad", &sealed[..TAG_LEN - 1]).is_none());
    }
}
