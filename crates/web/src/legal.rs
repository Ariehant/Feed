//! The pages that say who runs the service and on what terms. What only the operator
//! knows comes from the settings.

use axum::{
    Router,
    http::HeaderMap,
    response::{IntoResponse, Response},
    routing::get,
};
use bytes::Bytes;
use feed_common::config::{ConfigError, Env};
use time::{Duration, OffsetDateTime, format_description::well_known::Rfc3339};
use url::Url;

use crate::site::{HTML, TEXT, serve, tag_of};

/// To be changed along with the texts.
const CHANGED: &str = "2 January 2027";
/// How long `security.txt` is good for. It is dated anew every day.
const VALID: Duration = Duration::days(90);

const PAGES: [(&str, &str, &str); 4] = [
    (
        "/privacy",
        "Privacy policy",
        include_str!("../assets/site/privacy.html"),
    ),
    (
        "/terms",
        "Terms of service",
        include_str!("../assets/site/terms.html"),
    ),
    (
        "/dpa",
        "Agreement on data processing",
        include_str!("../assets/site/dpa.html"),
    ),
    (
        "/security",
        "Security",
        include_str!("../assets/site/security.html"),
    ),
];

/// What the pages call it, and the setting. Production does not start without these.
const SETTINGS: [(&str, &str); 9] = [
    ("operator", "FEED_LEGAL_NAME"),
    ("address", "FEED_LEGAL_ADDRESS"),
    ("email", "FEED_LEGAL_EMAIL"),
    ("country", "FEED_LEGAL_COUNTRY"),
    ("hosting", "FEED_LEGAL_HOSTING"),
    ("storage", "FEED_LEGAL_STORAGE"),
    ("backups", "FEED_LEGAL_BACKUPS"),
    ("model", "FEED_LEGAL_MODEL"),
    ("mail", "FEED_LEGAL_MAIL"),
];
const SECURITY: &str = "FEED_SECURITY_CONTACT";

/// The pages with everything filled in.
pub struct Legal {
    pages: Vec<(&'static str, Bytes)>,
    /// Where to report flaws: a `mailto:` or `https:` address.
    contact: Option<Url>,
    origin: String,
}

impl Legal {
    /// Reads the operator's details. A page says which are missing.
    ///
    /// # Errors
    /// If a setting is malformed.
    pub fn from_env(env: &Env, public_url: &Url) -> Result<Self, ConfigError> {
        let contact: Option<Url> = env.optional(SECURITY)?;
        if let Some(contact) = &contact
            && !["mailto", "https"].contains(&contact.scheme())
        {
            return Err(ConfigError::Invalid {
                key: SECURITY.to_owned(),
                reason: "it has to start with mailto: or https://".to_owned(),
            });
        }
        let mut values = vec![("changed", CHANGED.to_owned())];
        for (name, key) in SETTINGS {
            let value: Option<String> = env.optional(key)?;
            let value = value.unwrap_or_else(|| format!("[{key} is not set]"));
            let value = escape(&value);
            values.push((
                name,
                if name == "email" {
                    format!("<a href=\"mailto:{value}\">{value}</a>")
                } else {
                    value
                },
            ));
        }
        values.push((
            "security",
            match &contact {
                Some(contact) => {
                    let address = escape(contact.as_str());
                    let shown = address.trim_start_matches("mailto:");
                    format!("<a href=\"{address}\">{shown}</a>")
                }
                None => format!("[{SECURITY} is not set]"),
            },
        ));
        let ntfy: Option<Url> = env.optional("FEED_NTFY_URL")?;
        let ntfy = ntfy.as_ref().and_then(Url::host_str).unwrap_or("ntfy.sh");
        values.push(("ntfy", escape(ntfy)));

        let frame = include_str!("../assets/site/legal.html");
        let pages = PAGES.map(|(path, title, body)| {
            let mut page = frame.replace("{{title}}", title).replace("{{body}}", body);
            for (name, value) in &values {
                page = page.replace(&format!("{{{{{name}}}}}"), value);
            }
            (path, Bytes::from(page))
        });
        Ok(Self {
            pages: pages.into(),
            contact,
            origin: public_url.origin().ascii_serialization(),
        })
    }

    pub(crate) fn router(self) -> Router {
        let mut router = Router::new();
        for (path, page) in self.pages {
            let tag = tag_of(&page);
            let handler = async move |headers: HeaderMap| serve(&tag, HTML, page, &headers);
            router = router.route(path, get(handler));
        }
        let (contact, origin) = (self.contact, self.origin);
        // Without a contact it would be of no use, and is not valid either.
        if let Some(contact) = contact {
            let handler = async move || security_txt(&contact, &origin, OffsetDateTime::now_utc());
            router = router.route("/.well-known/security.txt", get(handler));
        }
        router
    }
}

/// See RFC 9116.
fn security_txt(contact: &Url, origin: &str, now: OffsetDateTime) -> Response {
    let expires = now.replace_time(time::Time::MIDNIGHT) + VALID;
    let Ok(expires) = expires.format(&Rfc3339) else {
        return axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let content = format!(
        "Contact: {contact}\n\
         Expires: {expires}\n\
         Preferred-Languages: en\n\
         Canonical: {origin}/.well-known/security.txt\n\
         Policy: {origin}/security\n"
    );
    ([(axum::http::header::CONTENT_TYPE, TEXT)], content).into_response()
}

fn escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for char in text.chars() {
        match char {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            // What a setting says cannot name another.
            '{' => escaped.push_str("&#123;"),
            char => escaped.push(char),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use axum::body::to_bytes;
    use time::macros::datetime;

    use super::*;

    fn legal(settings: &'static [(&str, &str)]) -> Result<Legal, ConfigError> {
        let env = Env::from_fn(move |key| {
            let found = settings.iter().find(|(name, _)| *name == key);
            found.map(|(_, value)| (*value).to_owned())
        });
        Legal::from_env(&env, &"https://feed.example/".parse().unwrap())
    }

    fn text(legal: &Legal) -> String {
        let pages = legal.pages.iter();
        pages
            .map(|(_, page)| std::str::from_utf8(page).unwrap())
            .collect()
    }

    #[test]
    fn every_blank_is_filled_in_and_nothing_gets_out_of_its_place() {
        let legal = legal(&[
            ("FEED_LEGAL_NAME", "Smith & <b>Sons</b>"),
            ("FEED_LEGAL_ADDRESS", "{{email}}"),
            ("FEED_LEGAL_EMAIL", "legal@example.com"),
            ("FEED_LEGAL_COUNTRY", "Estonia"),
            ("FEED_LEGAL_HOSTING", "a host"),
            ("FEED_LEGAL_STORAGE", "a store"),
            ("FEED_LEGAL_BACKUPS", "another store"),
            ("FEED_LEGAL_MODEL", "a model"),
            ("FEED_LEGAL_MAIL", "a mailer"),
            ("FEED_SECURITY_CONTACT", "mailto:security@example.com"),
        ])
        .unwrap();
        let text = text(&legal);
        assert!(!text.contains("{{") && !text.contains("is not set"));
        assert!(text.contains("Smith &amp; &lt;b&gt;Sons&lt;/b&gt;, &#123;&#123;email}}"));
        assert!(text.contains(r#"<a href="mailto:security@example.com">security@example.com</a>"#));
        assert!(text.contains("The law of Estonia applies"));
    }

    #[test]
    fn a_page_says_what_is_missing() {
        let text = text(&legal(&[]).unwrap());
        for (_, key) in SETTINGS.iter().chain(&[("", SECURITY)]) {
            assert!(text.contains(&format!("[{key} is not set]")), "{key}");
        }
    }

    #[test]
    fn a_contact_that_is_a_script_is_refused() {
        assert!(legal(&[("FEED_SECURITY_CONTACT", "javascript:alert(1)")]).is_err());
    }

    #[tokio::test]
    async fn security_txt_has_what_the_standard_asks_for() {
        let contact = "mailto:security@example.com".parse().unwrap();
        let now = datetime!(2027-01-02 13:14:15 UTC);
        let answer = security_txt(&contact, "https://feed.example", now);
        let content = to_bytes(answer.into_body(), 1000).await.unwrap();
        assert_eq!(
            std::str::from_utf8(&content).unwrap(),
            "Contact: mailto:security@example.com\n\
             Expires: 2027-04-02T00:00:00Z\n\
             Preferred-Languages: en\n\
             Canonical: https://feed.example/.well-known/security.txt\n\
             Policy: https://feed.example/security\n"
        );
    }
}
