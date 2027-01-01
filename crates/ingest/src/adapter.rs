//! Turns what a source delivers into entries. One [`Adapter`] per source type.

use std::{fmt, str::FromStr};

use feed_fetch::UrlError;
use feed_rs::model::{self, Link};
use serde::Deserialize;
use time::{Date, OffsetDateTime, format_description::well_known::Iso8601};
use url::Url;

use crate::{
    limits::{MAX_ENTRIES, decode, within_limits},
    text::Markup,
};

/// A source type. Stored in `feeds.adapter`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// RSS, Atom or JSON Feed.
    Rss,
    /// One of the JSON APIs known to this program.
    JsonApi,
    /// A route of the configured `RSSHub` instance, written `rsshub://<route>`.
    RssHub,
    /// Documents pushed to us. Never fetched.
    Webhook,
}

impl Kind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rss => "rss",
            Self::JsonApi => "json_api",
            Self::RssHub => "rsshub",
            Self::Webhook => "webhook",
        }
    }

    /// Parses a document from a source of this type, within limits. `base` is
    /// where it came from, for resolving relative links.
    ///
    /// # Errors
    /// If the document is too large or not in the expected format.
    pub fn parse(self, body: &[u8], base: Option<&Url>) -> Result<Document, ParseError> {
        let body = decode(body);
        if !within_limits(&body) {
            return Err(ParseError::TooLarge);
        }
        let document = self.adapter().parse(&body, base)?;
        if document.entries.len() > MAX_ENTRIES {
            return Err(ParseError::TooLarge);
        }
        Ok(document)
    }

    /// The registry.
    fn adapter(self) -> &'static dyn Adapter {
        match self {
            Self::Rss | Self::RssHub | Self::Webhook => &Syndication,
            Self::JsonApi => &JsonApi,
        }
    }
}

impl FromStr for Kind {
    type Err = String;

    fn from_str(name: &str) -> Result<Self, String> {
        [Self::Rss, Self::JsonApi, Self::RssHub, Self::Webhook]
            .into_iter()
            .find(|kind| kind.as_str() == name)
            .ok_or_else(|| format!("unknown adapter {name}"))
    }
}

/// A source as the user entered it, in canonical spelling.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Source {
    pub kind: Kind,
    /// Equal for equal sources: this is what makes tenants share a feed.
    pub url: String,
    /// Groups feeds for the limit on simultaneous requests.
    pub host: String,
}

const RSSHUB: &str = "rsshub://";
/// Of a link. Longer ones do not fit into an index.
pub const MAX_URL: usize = 2048;

impl Source {
    /// # Errors
    /// If the URL may not be fetched.
    pub fn parse(text: &str) -> Result<Self, UrlError> {
        let text = text.trim();
        if let Some(route) = text.strip_prefix(RSSHUB) {
            // Resolved against a placeholder to validate and normalise it.
            let base = parse_base("https://rsshub.invalid/")?;
            let url = join_route(&base, route)?;
            return Ok(Self {
                kind: Kind::RssHub,
                url: format!("{RSSHUB}{}", &url[url::Position::BeforePath..][1..]),
                host: "rsshub".to_owned(),
            });
        }
        let url = feed_fetch::parse_url(text)?;
        let host = url.host_str().ok_or(UrlError::Invalid)?.to_owned();
        let known = host == "api.github.com" && url.path() == "/advisories"
            || host == "www.cisa.gov"
                && url.path() == "/sites/default/files/feeds/known_exploited_vulnerabilities.json";
        Ok(Self {
            kind: if known { Kind::JsonApi } else { Kind::Rss },
            url: url.into(),
            host,
        })
    }
}

fn parse_base(text: &str) -> Result<Url, UrlError> {
    feed_fetch::parse_url(text)
}

/// Appends a route to the `RSSHub` base without letting it leave that host.
fn join_route(base: &Url, route: &str) -> Result<Url, UrlError> {
    let mut text = base.as_str().trim_end_matches('/').to_owned();
    text.push('/');
    text.push_str(route.trim_start_matches('/'));
    let url = feed_fetch::parse_url(&text)?;
    if url.origin() != base.origin() || url.path() == "/" {
        return Err(UrlError::Invalid);
    }
    // Routes that fetch whatever address they are given, which would go around
    // the guard. They are off by default, but that is not ours to rely on.
    let inner = url.path().strip_prefix(base.path().trim_end_matches('/'));
    let inner = inner.and_then(|inner| inner.strip_prefix('/'));
    let inner = inner.ok_or(UrlError::Invalid)?.trim_start_matches('/');
    let first = inner.split('/').next().unwrap_or_default();
    if first.eq_ignore_ascii_case("rsshub") || first.contains('%') {
        return Err(UrlError::Invalid);
    }
    Ok(url)
}

/// The address to request for a stored feed URL.
///
/// # Errors
/// If it may not be fetched, or needs an `RSSHub` instance and there is none.
pub fn fetch_url(url: &str, rsshub: Option<&Url>) -> Result<Url, UrlError> {
    match url.strip_prefix(RSSHUB) {
        Some(route) => join_route(rsshub.ok_or(UrlError::Scheme)?, route),
        None => feed_fetch::parse_url(url),
    }
}

/// One entry of a document, still untrusted.
#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    /// Identifies the entry within its feed.
    pub key: String,
    pub url: Option<Url>,
    pub title: Markup,
    pub body: Markup,
    pub published_at: Option<OffsetDateTime>,
}

#[derive(Debug)]
pub struct Document {
    pub title: Option<Markup>,
    pub entries: Vec<Entry>,
}

#[derive(Debug, thiserror::Error)]
pub enum ParseError {
    #[error("not a document this source type delivers: {0}")]
    Format(String),
    #[error("the document has too many parts")]
    TooLarge,
    /// A bug in a parser, but one that only this document sets off.
    #[error("the parser crashed: {0}")]
    Crashed(tokio::task::JoinError),
}

impl ParseError {
    fn new(cause: impl fmt::Display) -> Self {
        Self::Format(cause.to_string())
    }

    /// What subscribers see.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Format(_) | Self::Crashed(_) => "not_a_feed",
            Self::TooLarge => "too_large",
        }
    }
}

trait Adapter: Sync {
    fn parse(&self, body: &[u8], base: Option<&Url>) -> Result<Document, ParseError>;
}

/// Only links a browser may safely follow. In particular not `javascript:`. Nor
/// one to the feed itself, which says nothing and may have a secret in it.
fn web_link(href: &str, base: Option<&Url>) -> Option<Url> {
    let url = match base {
        Some(base) => base.join(href).ok()?,
        None => Url::parse(href).ok()?,
    };
    let page = |url: &Url| url[..url::Position::AfterQuery].to_owned();
    if base.is_some_and(|base| page(base) == page(&url)) {
        return None;
    }
    (matches!(url.scheme(), "http" | "https") && url.as_str().len() <= MAX_URL).then_some(url)
}

/// RSS, Atom and JSON Feed. The parser resolves only the five predefined XML
/// entities and character references, so there is nothing to expand or include.
struct Syndication;

impl Adapter for Syndication {
    fn parse(&self, body: &[u8], base: Option<&Url>) -> Result<Document, ParseError> {
        let feed = feed_rs::parser::Builder::new()
            .base_uri(base)
            .build()
            .parse(body)
            .map_err(ParseError::new)?;
        Ok(Document {
            title: feed.title.map(from_text),
            entries: feed
                .entries
                .into_iter()
                .map(|entry| from_entry(entry, base))
                .collect(),
        })
    }
}

fn from_entry(entry: model::Entry, base: Option<&Url>) -> Entry {
    let is_page = |link: &&Link| matches!(link.rel.as_deref(), None | Some("alternate"));
    let link = entry.links.iter().find(is_page).or(entry.links.first());
    let content = entry.content.and_then(|content| {
        let body = content.body?;
        // Anything but plain text gets the stricter treatment.
        Some(if is_plain(&content.content_type) {
            Markup::Text(body)
        } else {
            Markup::Html(body)
        })
    });
    let instant = entry.published.or(entry.updated);
    Entry {
        key: entry.id,
        url: link.and_then(|link| web_link(&link.href, base)),
        // RSS does not say whether a title is HTML, and both occur.
        title: entry.title.map_or_default(from_text),
        body: content
            .or(entry.summary.map(|text| Markup::Html(text.content)))
            .unwrap_or_default(),
        published_at: instant
            .and_then(|at| OffsetDateTime::from_unix_timestamp(at.timestamp().as_second()).ok()),
    }
}

fn is_plain(content_type: &impl AsRef<str>) -> bool {
    content_type.as_ref().starts_with("text/plain")
}

fn from_text(text: model::Text) -> Markup {
    if is_plain(&text.content_type) {
        Markup::Text(text.content)
    } else {
        Markup::Html(text.content)
    }
}

/// JSON APIs whose shape is built in. Users cannot supply their own mapping:
/// feeds are shared, so one tenant's mapping would decide what others read.
struct JsonApi;

#[derive(Deserialize)]
#[serde(untagged)]
enum Known {
    /// <https://www.cisa.gov/known-exploited-vulnerabilities-catalog>
    #[serde(rename_all = "camelCase")]
    KnownExploited {
        title: String,
        vulnerabilities: Vec<Exploited>,
    },
    /// <https://docs.github.com/en/rest/security-advisories/global-advisories>
    GitHubAdvisories(Vec<Advisory>),
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Exploited {
    #[serde(rename = "cveID")]
    cve_id: String,
    vulnerability_name: String,
    date_added: String,
    short_description: String,
    required_action: String,
}

#[derive(Deserialize)]
struct Advisory {
    ghsa_id: String,
    html_url: String,
    summary: String,
    description: Option<String>,
    published_at: String,
}

impl Adapter for JsonApi {
    fn parse(&self, body: &[u8], _: Option<&Url>) -> Result<Document, ParseError> {
        let known = serde_json::from_slice(body).map_err(ParseError::new)?;
        Ok(match known {
            Known::KnownExploited {
                title,
                vulnerabilities,
            } => Document {
                title: Some(Markup::Text(title)),
                entries: vulnerabilities.into_iter().map(Entry::from).collect(),
            },
            Known::GitHubAdvisories(advisories) => Document {
                title: Some(Markup::Text("GitHub Advisory Database".to_owned())),
                entries: advisories.into_iter().map(Entry::from).collect(),
            },
        })
    }
}

impl From<Exploited> for Entry {
    fn from(item: Exploited) -> Self {
        let id = &item.cve_id;
        Self {
            url: web_link(&format!("https://nvd.nist.gov/vuln/detail/{id}"), None),
            title: Markup::Text(format!("{id}: {}", item.vulnerability_name)),
            body: Markup::Text(format!(
                "{}\n\n{}",
                item.short_description, item.required_action
            )),
            published_at: Date::parse(&item.date_added, &Iso8601::DATE)
                .ok()
                .map(|date| date.midnight().assume_utc()),
            key: item.cve_id,
        }
    }
}

impl From<Advisory> for Entry {
    fn from(item: Advisory) -> Self {
        Self {
            key: item.ghsa_id,
            url: web_link(&item.html_url, None),
            title: Markup::Text(item.summary),
            body: Markup::Text(item.description.unwrap_or_default()),
            published_at: OffsetDateTime::parse(&item.published_at, &Iso8601::DEFAULT).ok(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(kind: Kind, body: &str) -> Document {
        let base = Url::parse("https://blog.example/feeds/all.xml").unwrap();
        kind.parse(body.as_bytes(), Some(&base)).unwrap()
    }

    fn entry(body: &str) -> Entry {
        let mut entries = parse(Kind::Rss, body).entries;
        assert_eq!(entries.len(), 1);
        entries.remove(0)
    }

    fn rss(item: &str) -> String {
        format!("<rss version='2.0'><channel><title>T</title><item>{item}</item></channel></rss>")
    }

    #[test]
    fn rss_atom_and_json_feed_yield_the_same_entry() {
        let expected = Entry {
            key: "id-1".to_owned(),
            url: Url::parse("https://blog.example/post").ok(),
            title: Markup::Text("A title".to_owned()),
            body: Markup::Html("<p>Body</p>".to_owned()),
            published_at: OffsetDateTime::from_unix_timestamp(1_798_196_645).ok(),
        };
        for body in [
            rss("<guid>id-1</guid><link>/post</link><title>A title</title>
                 <description>&lt;p&gt;Body&lt;/p&gt;</description>
                 <pubDate>Fri, 25 Dec 2026 11:04:05 GMT</pubDate>"),
            "<feed xmlns='http://www.w3.org/2005/Atom'><id>f</id><title>T</title>
             <updated>2026-12-25T00:00:00Z</updated><entry><id>id-1</id>
             <link rel='enclosure' href='/x.mp3'/><link href='/post'/><title>A title</title>
             <content type='html'>&lt;p&gt;Body&lt;/p&gt;</content>
             <published>2026-12-25T12:04:05+01:00</published></entry></feed>"
                .to_owned(),
            r#"{"version": "https://jsonfeed.org/version/1.1", "title": "T", "items": [
                {"id": "id-1", "url": "https://blog.example/post", "title": "A title",
                 "content_html": "<p>Body</p>", "date_published": "2026-12-25T11:04:05Z"}]}"#
                .to_owned(),
        ] {
            assert_eq!(entry(&body), expected, "{body}");
        }
    }

    #[test]
    fn entities_are_neither_expanded_nor_loaded() {
        let bomb = |body: &str| {
            format!(
                "<?xml version='1.0'?><!DOCTYPE rss [
                   <!ENTITY a 'aaaaaaaaaa'><!ENTITY b '&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;'>
                   <!ENTITY c '&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;'>
                   <!ENTITY file SYSTEM 'file:///etc/passwd'>
                   <!ENTITY remote SYSTEM 'http://169.254.169.254/'>]>{}",
                rss(&format!("<guid>1</guid><title>x{body}y</title>"))
            )
        };
        for reference in ["&c;", "&file;", "&remote;"] {
            // Refusing the document would be just as good.
            let parsed = Kind::Rss.parse(bomb(reference).as_bytes(), None);
            let shown = format!("{parsed:?}");
            assert!(!shown.contains("aaaaaaaaaa"), "{shown}");
            assert!(!shown.contains("root:"), "{shown}");
            assert!(shown.len() < 500, "{shown}");
        }
    }

    #[test]
    fn only_web_links_survive() {
        for (link, expected) in [
            ("https://a.example/x", Some("https://a.example/x")),
            ("../x", Some("https://blog.example/x")),
            ("javascript:alert(1)", None),
            ("data:text/html,x", None),
            ("file:///etc/passwd", None),
        ] {
            let entry = entry(&rss(&format!("<guid>1</guid><link>{link}</link>")));
            assert_eq!(entry.url.as_ref().map(Url::as_str), expected, "{link}");
        }
    }

    #[test]
    fn hostile_documents_fail_or_finish_quickly() {
        let depth = 200_000;
        let nested = "<b>".repeat(depth) + &"</b>".repeat(depth);
        let started = std::time::Instant::now();
        for body in [
            rss(&format!("<description>{nested}</description>")),
            rss(&nested),
            format!("{}{}", "[".repeat(depth), "]".repeat(depth)),
            format!("{{\"a\":{}{}}}", "[".repeat(depth), "]".repeat(depth)),
            "<rss version='2.0'><channel><item>".to_owned(),
            String::new(),
            "\0\u{1}\u{2}".to_owned(),
            "<html><body>Not a feed</body></html>".to_owned(),
        ] {
            for kind in [Kind::Rss, Kind::JsonApi] {
                let _ = kind.parse(body.as_bytes(), None);
            }
        }
        assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
    }

    #[test]
    fn known_json_apis_are_understood() {
        let kev = r#"{"title": "CISA Catalog of Known Exploited Vulnerabilities",
            "catalogVersion": "2026.12.23", "count": 1, "vulnerabilities": [{
            "cveID": "CVE-2026-1", "vendorProject": "V", "product": "P",
            "vulnerabilityName": "V P SQL Injection", "dateAdded": "2026-12-23",
            "shortDescription": "Bad.", "requiredAction": "Patch.", "dueDate": "2026-12-26"}]}"#;
        let document = parse(Kind::JsonApi, kev);
        assert_eq!(
            document.entries,
            [Entry {
                key: "CVE-2026-1".to_owned(),
                url: Url::parse("https://nvd.nist.gov/vuln/detail/CVE-2026-1").ok(),
                title: Markup::Text("CVE-2026-1: V P SQL Injection".to_owned()),
                body: Markup::Text("Bad.\n\nPatch.".to_owned()),
                published_at: OffsetDateTime::from_unix_timestamp(1_797_984_000).ok(),
            }]
        );
        let github = r#"[{"ghsa_id": "GHSA-x", "cve_id": null, "summary": "S",
            "html_url": "https://github.com/advisories/GHSA-x", "description": null,
            "published_at": "2026-12-23T00:00:00Z", "updated_at": "2026-12-24T00:00:00Z"}]"#;
        let entry = parse(Kind::JsonApi, github).entries.remove(0);
        assert_eq!(entry.key, "GHSA-x");
        assert_eq!(entry.url.unwrap().path(), "/advisories/GHSA-x");
        assert_eq!(entry.published_at.unwrap().unix_timestamp(), 1_797_984_000);

        let other = br#"{"items": []}"#;
        assert!(Kind::JsonApi.parse(other, None).is_err());
    }

    #[test]
    fn sources_are_recognised_and_normalised() {
        for (text, kind, url) in [
            (
                "https://A.example/feed#x",
                Kind::Rss,
                "https://a.example/feed",
            ),
            (
                "https://api.github.com/advisories?per_page=100",
                Kind::JsonApi,
                "https://api.github.com/advisories?per_page=100",
            ),
            ("rsshub://a/b?c=d", Kind::RssHub, "rsshub://a/b?c=d"),
            ("rsshub:///a/../b", Kind::RssHub, "rsshub://b"),
        ] {
            let source = Source::parse(text).unwrap();
            assert_eq!((source.kind, source.url.as_str()), (kind, url));
        }
        for text in ["webhook:x", "rsshub://", "rsshub://..", "http://10.0.0.1/"] {
            assert!(Source::parse(text).is_err(), "{text}");
        }
    }

    #[test]
    fn an_rsshub_route_cannot_leave_the_instance() {
        let base = Url::parse("https://hub.example/").unwrap();
        for route in [
            "a/b",
            "/a/b",
            "//evil.example/x",
            "@evil.example/x",
            "\\\\evil/x",
        ] {
            let url = fetch_url(&format!("rsshub://{route}"), Some(&base)).unwrap();
            assert_eq!(url.host_str(), Some("hub.example"), "{route}");
        }
        assert!(fetch_url("rsshub://a", None).is_err());
    }
}
