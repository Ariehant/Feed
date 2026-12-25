//! Time-based one-time passwords (RFC 6238): SHA-1, 6 digits, 30 seconds, the
//! only parameters every authenticator app supports.

use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;

const STEP_SECONDS: u64 = 30;

/// The current time step.
///
/// # Panics
/// If the system clock is before 1970 or absurdly far in the future.
#[must_use]
pub fn current_step() -> i64 {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("the clock is after 1970");
    i64::try_from(elapsed.as_secs() / STEP_SECONDS).expect("the clock is sane")
}

/// The code shown by an authenticator during `step`.
///
/// # Panics
/// Never: HMAC accepts keys of any length.
#[must_use]
pub fn code_at(secret: &[u8], step: i64) -> String {
    let mut mac = Hmac::<Sha1>::new_from_slice(secret).expect("any key length is valid");
    mac.update(&step.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = usize::from(digest[19] & 0x0f);
    let word = u32::from_be_bytes([
        digest[offset] & 0x7f,
        digest[offset + 1],
        digest[offset + 2],
        digest[offset + 3],
    ]);
    format!("{:06}", word % 1_000_000)
}

/// The step in which `code` is valid, allowing one step of clock drift. Steps up
/// to `last_used` are refused, so an observed code cannot be replayed.
#[must_use]
pub fn matching_step(secret: &[u8], code: &str, last_used: i64) -> Option<i64> {
    let now = current_step();
    (now - 1..=now + 1)
        .filter(|step| *step > last_used)
        .find(|step| code_at(secret, *step) == code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_rfc_6238_vectors() {
        let secret = b"12345678901234567890";
        for (seconds, code) in [
            (59, "287082"),
            (1_111_111_109, "081804"),
            (1_234_567_890, "005924"),
            (20_000_000_000, "353130"),
        ] {
            assert_eq!(code_at(secret, seconds / 30), code);
        }
    }

    #[test]
    fn codes_tolerate_drift_but_not_replay() {
        let secret = b"secret";
        let now = current_step();
        let code = code_at(secret, now);
        assert_eq!(matching_step(secret, &code, 0), Some(now));
        assert_eq!(matching_step(secret, &code, now + 1), None);
        assert_eq!(matching_step(secret, &code_at(secret, now - 5), 0), None);
        assert_eq!(matching_step(secret, "", 0), None);
    }
}
