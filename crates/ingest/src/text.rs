//! Reduces untrusted markup to plain text, and compares texts.

use std::{cell::RefCell, collections::HashSet};

use lol_html::{
    HtmlRewriter, MemorySettings, Settings, doc_text, element,
    html_content::{Element, TextChunk, TextType},
};

/// How much of an entry's markup is looked at. The rest stays in the raw copy.
const MAX_MARKUP: usize = 1024 * 1024;
pub const MAX_BODY_CHARS: usize = 100_000;
pub const MAX_TITLE_CHARS: usize = 500;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Markup {
    Html(String),
    Text(String),
}

impl Default for Markup {
    fn default() -> Self {
        Self::Text(String::new())
    }
}

impl Markup {
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Html(source) | Self::Text(source) => source,
        }
    }

    /// Text on several lines, at most `max` characters. Not HTML: whoever puts
    /// it on a page has to escape it.
    #[must_use]
    pub fn to_text(&self, max: usize) -> String {
        match self {
            Self::Html(source) => tidy(&strip_tags(source), max),
            Self::Text(source) => tidy(source, max),
        }
    }

    /// The same on a single line. Titles declared as text often hold entities.
    #[must_use]
    pub fn to_title(&self) -> String {
        let text = match self {
            Self::Html(source) => strip_tags(source),
            Self::Text(source) => html_escape::decode_html_entities(source).into_owned(),
        };
        tidy(&text.replace(['\n', '\r'], " "), MAX_TITLE_CHARS)
    }
}

/// Everything a reader would see: no tags, scripts, styles or comments.
fn strip_tags(html: &str) -> String {
    let text = RefCell::new(String::new());
    let settings = Settings::new()
        .with_strict(false)
        .with_memory_settings(MemorySettings::new().with_max_allowed_memory_usage(MAX_MARKUP))
        .append_element_content_handler(element!("*", |element: &mut Element| {
            if is_block(&element.tag_name()) {
                text.borrow_mut().push('\n');
            }
            Ok(())
        }))
        .append_document_content_handler(doc_text!(|chunk: &mut TextChunk| {
            if matches!(chunk.text_type(), TextType::Data | TextType::RCData) {
                text.borrow_mut().push_str(chunk.as_str());
            }
            Ok(())
        }));
    let mut rewriter = HtmlRewriter::new(settings, |_: &[u8]| {});
    let source = &html.as_bytes()[..html.floor_char_boundary(MAX_MARKUP)];
    // On malformed input, what was read so far is still worth keeping.
    if rewriter.write(source).is_ok() {
        let _ = rewriter.end();
    }
    html_escape::decode_html_entities(&text.take()).into_owned()
}

fn is_block(tag: &str) -> bool {
    matches!(
        tag,
        "address"
            | "article"
            | "aside"
            | "blockquote"
            | "br"
            | "dd"
            | "details"
            | "div"
            | "dl"
            | "dt"
            | "figcaption"
            | "figure"
            | "footer"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "header"
            | "hr"
            | "li"
            | "main"
            | "nav"
            | "ol"
            | "p"
            | "pre"
            | "section"
            | "summary"
            | "table"
            | "td"
            | "th"
            | "tr"
            | "ul"
    )
}

/// Collapses white space, drops invisible characters and cuts to length.
#[must_use]
pub fn tidy(text: &str, max: usize) -> String {
    let mut out = String::new();
    let (mut length, mut newlines, mut space) = (0, 0, false);
    for c in text.chars() {
        if c == '\n' {
            newlines += 1;
        } else if c.is_whitespace() {
            space = true;
        } else if !is_deceptive(c) {
            if length > 0 {
                let gap = match newlines {
                    0 if space => " ",
                    0 => "",
                    1 => "\n",
                    _ => "\n\n",
                };
                out.push_str(gap);
                length += gap.len();
            }
            if length >= max {
                break;
            }
            out.push(c);
            length += 1;
            (newlines, space) = (0, false);
        }
    }
    out.truncate(out.trim_end().len());
    out
}

/// Control characters, which Postgres and terminals choke on, and those that
/// reorder text, which can make a title read as something it is not.
fn is_deceptive(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// What decides whether two items from different feeds are copies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fingerprint {
    /// Differs in few bits for texts that share most of their phrases.
    pub simhash: u64,
    /// Equal only if both texts contain the same numbers. Advisories written
    /// from a template differ in little else.
    pub numbers: u64,
}

/// Below this many words, unrelated texts look alike.
const MIN_WORDS: usize = 40;

impl Fingerprint {
    #[must_use]
    pub fn of(text: &str) -> Option<Self> {
        let lower = text.to_lowercase();
        let words: Vec<&str> = lower
            .split(|c: char| !c.is_alphanumeric())
            .filter(|word| !word.is_empty())
            .collect();
        if words.len() < MIN_WORDS {
            return None;
        }
        let mut votes = [0_i32; 64];
        let phrases: HashSet<&[&str]> = words.windows(3).collect();
        for phrase in phrases {
            let hash = hash64(phrase);
            for (bit, vote) in votes.iter_mut().enumerate() {
                *vote += if hash >> bit & 1 == 1 { 1 } else { -1 };
            }
        }
        let simhash = votes
            .iter()
            .enumerate()
            .filter(|(_, vote)| **vote > 0)
            .fold(0, |hash, (bit, _)| hash | 1 << bit);

        let has_digit = |word: &&&str| word.bytes().any(|byte| byte.is_ascii_digit());
        let mut numbers: Vec<&str> = words.iter().filter(has_digit).copied().collect();
        numbers.sort_unstable();
        numbers.dedup();
        Some(Self {
            simhash,
            numbers: hash64(&numbers),
        })
    }
}

fn hash64(words: &[&str]) -> u64 {
    let mut hasher = blake3::Hasher::new();
    for word in words {
        hasher.update(word.as_bytes()).update(b" ");
    }
    let mut first = [0; 8];
    first.copy_from_slice(&hasher.finalize().as_bytes()[..8]);
    u64::from_le_bytes(first)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(html: &str) -> String {
        Markup::Html(html.to_owned()).to_text(MAX_BODY_CHARS)
    }

    #[test]
    fn markup_becomes_readable_text() {
        for (html, expected) in [
            (
                "<p>One <b>two</b>&nbsp;three</p><p>Four</p>",
                "One two three\nFour",
            ),
            ("a<br>b<br/><br/>c", "a\nb\n\nc"),
            ("x &lt;script&gt; &amp;amp; y", "x <script> &amp; y"),
            ("a&am<!-- -->p;b", "a&b"),
            ("no tags at all", "no tags at all"),
            ("1 < 2 and 3 > 2", "1 < 2 and 3 > 2"),
            ("", ""),
        ] {
            assert_eq!(text(html), expected, "{html}");
        }
    }

    #[test]
    fn nothing_active_or_hidden_survives() {
        for html in [
            "ok<script>alert(1)</script>",
            "ok<SCRIPT src=x>evil()</SCRIPT >",
            "ok<style>body{}</style>",
            "ok<!-- comment -->",
            "ok<iframe><b>inner</b></iframe>",
            "ok<img src=x onerror=alert(1)>",
            "ok<svg onload=alert(1)>",
            "ok<noscript>enable scripts</noscript>",
            "ok<script>unclosed",
            "ok<a href=\"javascript:alert(1)",
            "o\0k",
            "\u{202e}ok\u{2066}",
        ] {
            assert_eq!(text(html), "ok", "{html}");
        }
    }

    #[test]
    fn size_is_bounded() {
        let long = Markup::Html("<b>é</b> ".repeat(300_000));
        assert_eq!(long.to_text(1000).chars().count(), 999);
        let title = Markup::Text("x".repeat(10_000)).to_title();
        assert_eq!(title.len(), MAX_TITLE_CHARS);
        let deep = "<div>".repeat(200_000) + "end";
        assert!(text(&deep).len() <= 3);
    }

    #[test]
    fn titles_are_one_line() {
        let title = |markup: Markup| markup.to_title();
        assert_eq!(title(Markup::Text("A &amp; B\n C".to_owned())), "A & B C");
        assert_eq!(
            title(Markup::Text("Use <b> tags".to_owned())),
            "Use <b> tags"
        );
        assert_eq!(title(Markup::Html("<p>A</p><p>B</p>".to_owned())), "A B");
    }

    const ADVISORY: &str = "A flaw was found in the way the kernel handles page table entries \
        when a process unmaps a region while another thread is faulting it in. A local user with \
        no special privileges could use this flaw to read memory of other processes, or possibly \
        to raise their privileges on the system. The issue is tracked as CVE-2026-1234 and is \
        fixed in version 6.18. Users should update as soon as packages are available for them.";

    #[test]
    fn copies_are_close_and_different_texts_are_not() {
        let original = Fingerprint::of(ADVISORY).unwrap();
        let distance = |text: &str| {
            let other = Fingerprint::of(text).unwrap();
            (original.simhash ^ other.simhash).count_ones()
        };
        assert_eq!(distance(&ADVISORY.to_uppercase()), 0);
        assert_eq!(distance(&ADVISORY.replace(". ", ".\n\n")), 0);
        let unrelated = "The conference returns next spring with three tracks of talks and a day \
            of workshops. Proposals are welcome until the end of the month, and speakers get \
            free admission plus help with travel. We especially want to hear from people who \
            have never given a talk before. Tickets go on sale in January at the usual place.";
        assert!(distance(unrelated) > 15);
    }

    #[test]
    fn a_different_cve_is_never_the_same_text() {
        let original = Fingerprint::of(ADVISORY).unwrap();
        let sibling = Fingerprint::of(&ADVISORY.replace("1234", "1235")).unwrap();
        assert_ne!(original.numbers, sibling.numbers);
        // Nearly the same phrases, so only the numbers tell these apart.
        for id in ["1238", "1243", "1251"] {
            let sibling = Fingerprint::of(&ADVISORY.replace("1234", id)).unwrap();
            assert!((original.simhash ^ sibling.simhash).count_ones() <= 3);
            assert_ne!(original.numbers, sibling.numbers);
        }
        assert_eq!(Fingerprint::of("too short to judge"), None);
    }
}
