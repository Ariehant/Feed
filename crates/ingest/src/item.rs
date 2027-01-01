//! Items as they are stored: cleaned, and identified by their content.

use time::OffsetDateTime;
use url::Url;

use crate::{
    adapter::{Entry, MAX_URL},
    text::{Fingerprint, MAX_BODY_CHARS},
};

/// Query parameters that say how a reader got to a page, not which page it is.
const TRACKING: [&str; 9] = [
    "fbclid", "gclid", "dclid", "msclkid", "igshid", "mc_cid", "mc_eid", "yclid", "_hsenc",
];

pub struct Item {
    /// Covers every field a reader can see. The pool is shared, so items are
    /// one and the same only if nothing about them differs. Matching by link
    /// alone would let anyone publish under someone else's link first, and have
    /// their version shown to every tenant.
    pub content_hash: [u8; 32],
    pub url: Option<String>,
    pub canonical_url: Option<String>,
    pub title: String,
    pub body: String,
    /// Exactly what the feed contained.
    pub raw: String,
    pub raw_hash: Option<blake3::Hash>,
    pub fingerprint: Option<Fingerprint>,
    pub published_at: Option<OffsetDateTime>,
}

impl From<Entry> for Item {
    fn from(entry: Entry) -> Self {
        // Anything else is a mistake, and some years do not fit into the database.
        let published_at = entry
            .published_at
            .filter(|at| (1970..=9000).contains(&at.year()));
        let raw = entry.body.as_str();
        let raw_hash = (!raw.is_empty()).then(|| blake3::hash(raw.as_bytes()));
        let title = entry.title.to_title();
        let body = entry.body.to_text(MAX_BODY_CHARS);
        let mut hasher = blake3::Hasher::new_derive_key("feed 2026 item identity");
        let mut add = |field: Option<&[u8]>| {
            // Prefixed with the length, so fields cannot run into each other.
            let length = field.map_or(u64::MAX, |bytes| bytes.len() as u64);
            hasher
                .update(&length.to_le_bytes())
                .update(field.unwrap_or_default());
        };
        add(entry.url.as_ref().map(|url| url.as_str().as_bytes()));
        add(Some(title.as_bytes()));
        add(Some(body.as_bytes()));
        add(raw_hash.as_ref().map(|hash| hash.as_bytes().as_slice()));
        let published = published_at.map(|at| at.unix_timestamp().to_le_bytes());
        add(published.as_ref().map(<[u8; 8]>::as_slice));
        Self {
            content_hash: hasher.finalize().into(),
            canonical_url: entry.url.as_ref().and_then(canonical),
            url: entry.url.map(Into::into),
            fingerprint: Fingerprint::of(&body),
            title,
            body,
            raw_hash,
            raw: match entry.body {
                crate::text::Markup::Html(raw) | crate::text::Markup::Text(raw) => raw,
            },
            published_at,
        }
    }
}

/// One spelling for all links to the same page, to compare and never to open.
/// `None` for a site's front page, which many unrelated entries link to.
fn canonical(url: &Url) -> Option<String> {
    let mut url = url.clone();
    // Cannot fail between these two schemes. The port follows the scheme.
    let _ = url.set_scheme("https");
    let host = url.host_str()?.trim_end_matches('.').to_owned();
    url.set_host(Some(&host)).ok()?;
    if let Some(at) = url.fragment().and_then(|fragment| fragment.find(":~:")) {
        let fragment = url.fragment()?[..at].to_owned();
        url.set_fragment(
            Some(&fragment)
                .filter(|f| !f.is_empty())
                .map(String::as_str),
        );
    }
    let mut query: Vec<(String, String)> = url
        .query_pairs()
        .filter(|(name, _)| !name.starts_with("utm_") && !TRACKING.contains(&name.as_ref()))
        .map(|(name, value)| (name.into_owned(), value.into_owned()))
        .collect();
    query.sort_unstable();
    url.set_query(None);
    if !query.is_empty() {
        url.query_pairs_mut().extend_pairs(query);
    }
    let path = url.path().trim_end_matches('/').to_owned();
    if path.is_empty() && url.query().is_none() {
        return None;
    }
    url.set_path(&path);
    // Spelling the query out can make it three times as long.
    Some(url.into()).filter(|url: &String| url.len() <= MAX_URL)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::text::Markup;

    fn canonical_text(url: &str) -> Option<String> {
        canonical(&Url::parse(url).unwrap())
    }

    #[test]
    fn spellings_of_one_page_share_a_canonical_url() {
        for url in [
            "https://a.example/post?id=1&b=2",
            "http://A.example/post?b=2&id=1",
            "http://a.example:80/post/?id=1&b=2",
            "https://a.example./post?utm_source=rss&id=1&utm_medium=x&b=2&fbclid=abc",
            "https://a.example/post?id=1&b=2#:~:text=quoted",
        ] {
            let expected = Some("https://a.example/post?b=2&id=1");
            assert_eq!(canonical_text(url).as_deref(), expected, "{url}");
        }
    }

    #[test]
    fn different_pages_keep_different_canonical_urls() {
        let urls = [
            "https://a.example/post",
            "https://a.example/Post",
            "https://a.example/post?id=1",
            "https://a.example/post?id=2",
            "https://a.example/post#v2",
            "https://b.example/post",
            "https://a.example:8443/post",
        ];
        let canonical: std::collections::HashSet<_> =
            urls.iter().map(|url| canonical_text(url)).collect();
        assert_eq!(canonical.len(), urls.len());
        assert_eq!(canonical_text("https://a.example/?utm_source=x"), None);
    }

    #[test]
    fn every_visible_field_is_part_of_the_identity() {
        let entry = Entry {
            key: "1".to_owned(),
            url: Url::parse("https://a.example/1").ok(),
            title: Markup::Text("Title".to_owned()),
            body: Markup::Html("<p>Body</p>".to_owned()),
            published_at: Some(OffsetDateTime::UNIX_EPOCH),
        };
        let hash = |change: fn(&mut Entry)| {
            let mut changed = entry.clone();
            change(&mut changed);
            Item::from(changed).content_hash
        };
        let original = hash(|_| {});
        // The key only means something within one feed.
        assert_eq!(original, hash(|entry| entry.key = "2".to_owned()));
        let changes: [fn(&mut Entry); 7] = [
            |entry| entry.url = Url::parse("https://a.example/1?utm_source=x").ok(),
            |entry| entry.url = None,
            |entry| entry.title = Markup::Text("TitleBody".to_owned()),
            |entry| entry.body = Markup::Html("<p>Other</p>".to_owned()),
            |entry| entry.body = Markup::Html("<p>Body</p><script>evil()</script>".to_owned()),
            |entry| entry.published_at = None,
            |entry| entry.published_at = Some(OffsetDateTime::from_unix_timestamp(1).unwrap()),
        ];
        for (index, change) in changes.into_iter().enumerate() {
            assert_ne!(original, hash(change), "change {index}");
        }
    }

    /// The budget is 5 ms for the 99th percentile. Long articles with plenty of
    /// markup: 60 KB each, where most feeds stay below 10.
    #[test]
    #[ignore = "timing; run with --release"]
    fn processing_an_entry_stays_within_budget() {
        use crate::adapter::Kind;
        let paragraph = "<p>The <a href=\"https://a.example/x\">quick</a> brown fox &amp; \
            <code>memcpy(dst, src, 4096)</code> jumps over CVE-2026-1234.</p>\n";
        let article = paragraph.repeat(60_000 / paragraph.len());
        let mut times = Vec::new();
        for n in 0..1000 {
            let document = format!(
                "<rss version='2.0'><channel><item><guid>{n}</guid><title>T {n}</title>\
                 <link>https://a.example/{n}</link>\
                 <description><![CDATA[{article}]]></description></item></channel></rss>"
            );
            let started = std::time::Instant::now();
            let parsed = Kind::Rss.parse(document.as_bytes(), None);
            let item = Item::from(parsed.unwrap().entries.remove(0));
            times.push(started.elapsed());
            assert!(item.body.len() > 30_000);
        }
        times.sort_unstable();
        let (median, p99) = (times[500], times[990]);
        println!("median {median:?}, p99 {p99:?}");
        assert!(p99.as_millis() < 5, "{p99:?}");
    }
}
