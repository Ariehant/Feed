//! What Stripe sends to the webhook.

use data_encoding::HEXLOWER_PERMISSIVE;
use hmac::{Hmac, KeyInit, Mac};
use serde::Deserialize;
use sha2::Sha256;

/// In seconds. A message that somebody recorded is worthless after that.
const TOLERANCE: i64 = 5 * 60;

#[derive(Deserialize)]
struct Event {
    data: Data,
}

#[derive(Deserialize)]
struct Data {
    object: Object,
}

#[derive(Deserialize)]
struct Object {
    #[serde(rename = "object")]
    kind: Option<String>,
    id: Option<String>,
    customer: Option<serde_json::Value>,
}

/// Checks the `Stripe-Signature` header, which looks like `t=<time>,v1=<hex>`.
/// While a secret is being replaced it has one `v1` for each. `now` and the time
/// are Unix times.
pub fn is_signed(secret: &[u8], header: &str, body: &[u8], now: i64) -> bool {
    let fields = || {
        header
            .split(',')
            .filter_map(|part| part.trim().split_once('='))
    };
    let Some((_, time)) = fields().find(|(name, _)| *name == "t") else {
        return false;
    };
    let Ok(sent) = time.parse::<i64>() else {
        return false;
    };
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(secret) else {
        return false;
    };
    mac.update(time.as_bytes());
    mac.update(b".");
    mac.update(body);
    now.saturating_sub(sent).saturating_abs() <= TOLERANCE
        && fields()
            .filter(|(name, _)| *name == "v1")
            .filter_map(|(_, hex)| HEXLOWER_PERMISSIVE.decode(hex.as_bytes()).ok())
            // Compares in constant time.
            .any(|claimed| mac.clone().verify_slice(&claimed).is_ok())
}

/// The customer that an event is about, if any. Nothing else in it is used: by
/// now it may be out of date.
pub fn customer(body: &[u8]) -> Option<String> {
    let event: Event = serde_json::from_slice(body).ok()?;
    let object = event.data.object;
    if object.kind.as_deref() == Some("customer") {
        return object.id;
    }
    match object.customer? {
        serde_json::Value::String(id) => Some(id),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Made with openssl, not with the code above:
    // printf '1700000000.{"id":"evt_1"}' | openssl dgst -sha256 -hmac whsec_test
    const SECRET: &[u8] = b"whsec_test";
    const BODY: &[u8] = br#"{"id":"evt_1"}"#;
    const TAG: &str = "c89214b5b5da833daed6f0b8c5bb6bd58cea9022bd80ccc78230f3942d632925";
    const SENT: i64 = 1_700_000_000;

    #[test]
    fn only_recent_messages_with_the_right_signature_count() {
        let good = format!("t=1700000000,v1={TAG}");
        assert!(is_signed(SECRET, &good, BODY, SENT));
        assert!(is_signed(SECRET, &good, BODY, SENT + TOLERANCE));
        assert!(!is_signed(SECRET, &good, BODY, SENT + TOLERANCE + 1));
        assert!(!is_signed(SECRET, &good, BODY, SENT - TOLERANCE - 1));
        assert!(!is_signed(b"whsec_other", &good, BODY, SENT));
        assert!(!is_signed(SECRET, &good, b"{}", SENT));

        // Two secrets at once, and schemes that do not count.
        let rolling = format!("t=1700000000,v1={},v1={TAG},v0=00", "0".repeat(64));
        assert!(is_signed(SECRET, &rolling, BODY, SENT));
        for bad in [
            String::new(),
            format!("v1={TAG}"),
            format!("t=1700000001,v1={TAG}"),
            format!("t=x,v1={TAG}"),
            format!("t=1700000000,v0={TAG}"),
            format!("t=1700000000,v1={}", &TAG[..32]),
            "t=1700000000,v1=".to_owned(),
            "t=1700000000".to_owned(),
            format!("t={},v1={TAG}", i64::MIN),
        ] {
            assert!(!is_signed(SECRET, &bad, BODY, SENT), "{bad}");
        }
    }

    #[test]
    fn the_customer_is_found_in_any_kind_of_event() {
        let of = |object: &str| customer(format!(r#"{{"data":{{"object":{object}}}}}"#).as_bytes());
        let subscription = r#"{"object":"subscription","id":"sub_1","customer":"cus_1"}"#;
        assert_eq!(of(subscription).as_deref(), Some("cus_1"));
        let customer_itself = r#"{"object":"customer","id":"cus_2"}"#;
        assert_eq!(of(customer_itself).as_deref(), Some("cus_2"));
        assert_eq!(of(r#"{"object":"price","id":"price_1"}"#), None);
        assert_eq!(of(r#"{"object":"charge","id":"c","customer":null}"#), None);
        assert_eq!(customer(b"[]"), None);
    }
}
