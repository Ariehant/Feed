//! Refuses documents that would take far more memory or time to parse than
//! their size suggests. Eight megabytes hold hundreds of thousands of empty
//! elements, each of which the parser turns into a structure of its own.

use std::borrow::Cow;

use encoding_rs::{Encoding, UTF_8};
use quick_xml::{NsReader, encoding::DecodingReader, events::Event};

/// Entries in a document. The longest feeds with full archives have about half.
pub const MAX_ENTRIES: usize = 5000;
/// Elements and attributes, or JSON values.
const MAX_NODES: usize = 100_000;
/// Bytes in one tag. Looking for repeated attributes takes quadratic time.
const MAX_TAG: usize = 16 * 1024;

/// `document` as UTF-8, and without an XML declaration that may say otherwise.
///
/// The feed parser can decode too, but changes the encoding while it reads. Then
/// [`within_limits`] would have to do exactly the same to see the same document,
/// and some declarations make it panic.
pub fn decode(document: &[u8]) -> Cow<'_, [u8]> {
    let (encoding, mark) = match Encoding::for_bom(document) {
        Some((encoding, mark)) => (encoding, mark),
        None if document.starts_with(b"<\0?\0") => (encoding_rs::UTF_16LE, 0),
        None if document.starts_with(b"\0<\0?") => (encoding_rs::UTF_16BE, 0),
        None => (declared(document).unwrap_or(UTF_8), 0),
    };
    match encoding.decode_without_bom_handling(&document[mark..]).0 {
        Cow::Borrowed(text) => Cow::Borrowed(&text.as_bytes()[declaration(text.as_bytes())..]),
        Cow::Owned(text) => {
            let mut bytes = text.into_bytes();
            bytes.drain(..declaration(&bytes));
            Cow::Owned(bytes)
        }
    }
}

/// How long the XML declaration at the start is, with the space before it.
fn declaration(document: &[u8]) -> usize {
    let start = document.len() - document.trim_ascii_start().len();
    if !document[start..].starts_with(b"<?xml") {
        return 0;
    }
    let end = document[start..]
        .windows(2)
        .take(MAX_TAG)
        .position(|two| two == b"?>");
    end.map_or(0, |end| start + end + 2)
}

/// The encoding that the declaration names. It was readable, so it cannot be one
/// in which ASCII looks different.
fn declared(document: &[u8]) -> Option<&'static Encoding> {
    let text = document[..declaration(document)].trim_ascii_end();
    let (_, value) = std::str::from_utf8(text).ok()?.split_once("encoding")?;
    let value = value.trim_start().strip_prefix('=')?.trim_start();
    let quote = value.chars().next().filter(|c| matches!(c, '"' | '\''))?;
    let (label, _) = value[1..].split_once(quote)?;
    Encoding::for_label_no_replacement(label.as_bytes())
        .filter(|encoding| encoding.is_ascii_compatible())
}

/// Whether `document`, from [`decode`], is safe to parse. Says nothing about
/// whether it is valid.
pub fn within_limits(document: &[u8]) -> bool {
    // Decides as the feed parser does.
    match document.iter().find(|byte| matches!(byte, b'<' | b'{')) {
        Some(b'<') => xml(document),
        _ => json(document),
    }
}

/// Uses the feed parser's own tokenizer with the same settings. Anything else
/// could be made to see a different document.
fn xml(document: &[u8]) -> bool {
    let mut reader = NsReader::from_reader(DecodingReader::new(document));
    let config = reader.config_mut();
    config.expand_empty_elements = true;
    config.trim_markup_names_in_closing_tags = true;
    config.trim_text(false);

    let (mut nodes, mut entries) = (0, 0);
    let mut buffer = Vec::new();
    loop {
        buffer.clear();
        match reader.read_event_into(&mut buffer) {
            // One that `decode` did not take away, so not where it belongs. The feed
            // parser would follow it all the same.
            Ok(Event::Decl(decl)) if decl.encoder().is_some_and(|other| other != UTF_8) => {
                return false;
            }
            Ok(Event::Start(tag)) => {
                let text: &str = tag.as_ref();
                if text.len() > MAX_TAG {
                    return false;
                }
                nodes += 1 + text.matches('=').count();
                let name = tag.local_name();
                if matches!(name.as_ref(), "item" | "entry") {
                    entries += 1;
                }
                if nodes > MAX_NODES || entries > MAX_ENTRIES {
                    return false;
                }
            }
            // The feed parser gets no further than this either.
            Ok(Event::Eof) | Err(_) => return true,
            Ok(_) => {}
        }
    }
}

fn json(document: &[u8]) -> bool {
    let (mut nodes, mut quoted, mut escaped) = (0, false, false);
    for byte in document {
        match byte {
            _ if escaped => escaped = false,
            b'\\' if quoted => escaped = true,
            b'"' => quoted = !quoted,
            b'{' | b'[' | b',' if !quoted => nodes += 1,
            _ => {}
        }
    }
    nodes <= MAX_NODES
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapter::{Kind, ParseError};

    fn rss(content: &str) -> Vec<u8> {
        format!("<rss version='2.0'><channel>{content}</channel></rss>").into_bytes()
    }

    #[test]
    fn large_but_ordinary_documents_pass() {
        let body = "<p>a, b = c</p>".repeat(1000);
        let item =
            format!("<item><guid>1</guid><description><![CDATA[{body}]]></description></item>");
        assert!(within_limits(&rss(&item.repeat(500))));
        assert!(within_limits(&rss(&"<item/>".repeat(MAX_ENTRIES))));
        let text = "a,[{\\\"".repeat(1_000_000);
        let json = format!("{{\"items\": [{{\"content_text\": \"{text}\"}}]}}");
        assert!(within_limits(json.as_bytes()));
    }

    #[test]
    fn documents_with_too_many_parts_do_not() {
        let attributes = " a=''".repeat(5000);
        let utf16 = |text: &[u8]| {
            let units = std::str::from_utf8(text).unwrap().encode_utf16();
            let bytes = units.flat_map(u16::to_le_bytes);
            [0xff, 0xfe].into_iter().chain(bytes).collect::<Vec<u8>>()
        };
        let entries = rss(&"<item/>".repeat(MAX_ENTRIES + 1));
        for document in [
            utf16(&entries),
            entries,
            rss(&"<x:entry></x:entry>".repeat(MAX_ENTRIES + 1)),
            rss(&format!("<item>{}</item>", "<link/>".repeat(MAX_NODES))),
            rss(&format!(
                "<item>{}</item>",
                "<a b='' c=''/>".repeat(MAX_NODES / 2)
            )),
            rss(&format!("<item{attributes}/>")),
            format!("{{\"items\": [{}{{}}]}}", "{},".repeat(MAX_NODES)).into_bytes(),
            format!("[{}1]", "1,".repeat(MAX_NODES)).into_bytes(),
        ] {
            let start = String::from_utf8_lossy(&document[..80]).into_owned();
            let parsed = Kind::Rss.parse(&document, None);
            assert!(matches!(parsed, Err(ParseError::TooLarge)), "{start}");
        }
    }

    /// The feed parser changes its encoding as the declaration says.
    #[test]
    fn a_declared_encoding_hides_nothing() {
        let mut latin =
            b"<?xml version='1.0' encoding='windows-1252'?><!--                     \xe9 -->"
                .to_vec();
        latin.extend(rss(&"<item/>".repeat(MAX_ENTRIES + 1)));
        let parsed = Kind::Rss.parse(&latin, None);
        assert!(matches!(parsed, Err(ParseError::TooLarge)), "{parsed:?}");
    }

    #[test]
    fn documents_are_read_in_the_encoding_that_they_declare() {
        let title = |document: &[u8]| {
            let parsed = Kind::Rss.parse(document, None).unwrap();
            parsed.entries[0].title.clone().to_title()
        };
        let item = |title: &[u8]| {
            let (before, after) = (
                b"<rss version='2.0'><channel><item><title>",
                b"</title></item></channel></rss>",
            );
            [&before[..], title, &after[..]].concat()
        };
        let far = " ".repeat(100);
        for (declaration, text) in [
            (
                "<?xml version='1.0' encoding='windows-1252'?>".to_owned(),
                &b"caf\xe9"[..],
            ),
            // The parser panics if this is so long.
            (
                format!("<?xml version='1.0'{far}encoding='windows-1252'?>"),
                b"caf\xe9",
            ),
            ("<?xml version='1.0'?>".to_owned(), "caf\u{e9}".as_bytes()),
            (
                "\u{feff}<?xml version='1.0' encoding='utf-8'?>".to_owned(),
                "caf\u{e9}".as_bytes(),
            ),
            // Cannot be true, or nobody could read the declaration.
            (
                "<?xml version='1.0' encoding='utf-16'?>".to_owned(),
                "caf\u{e9}".as_bytes(),
            ),
            (String::new(), "caf\u{e9}".as_bytes()),
        ] {
            let document = [declaration.as_bytes(), &item(text)].concat();
            assert_eq!(title(&document), "caf\u{e9}", "{declaration}");
        }
    }
}
