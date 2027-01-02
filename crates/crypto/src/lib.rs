//! Envelope encryption and random credentials.
//!
//! The key encryption key (KEK) lives outside the database, in a [`KeyRing`].
//! Each tenant has a random data encryption key ([`Dek`]), stored only in
//! wrapped form. Destroying a tenant's wrapped DEK makes everything sealed with
//! it unreadable, wherever copies exist.

mod keys;
mod token;

pub use keys::{BackupKey, CryptoError, Dek, KeyRing, Purpose, WrappedDek};
pub use token::{Token, hash_credential};

/// # Panics
/// If the operating system cannot provide randomness, which leaves no safe way
/// to continue.
fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).expect("the OS random number generator failed");
    bytes
}
