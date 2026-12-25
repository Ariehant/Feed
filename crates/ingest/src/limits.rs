//! Refuses documents that would take far more memory or time to parse than
//! their size suggests. Eight megabytes hold hundreds of thousands of empty
//! elements, each of which the parser turns into a structure of its own.

use std::io::BufRead;

use quick_xml::{NsReader, encoding::DecodingReader, events::Event};

/// Entries in a document. The longest feeds with full archives have about half.
pub const MAX_ENTRIES: usize = 5000;
/// Elements and attributes, or JSON values.
const MAX_NODES: usize = 100_000;
/// Bytes in one tag. Looking for repeated attributes takes quadratic time.
const MAX_TAG: usize = 16 * 1024;

/// Whether `document` is safe to parse. Says nothing about whether it is valid.
pub fn within_limits(document: &[u8]) -> bool {
    // Decides as the feed parser does.
    match document.iter().find(|byte| matches!(byte, b'<' | b'{')) {
        Some(b'<') => xml(document),
        _ => json(document),
    }
}

/// Uses the feed parser's own tokenizer with the same settings. Anything else
/// could be made to see a different document.
fn xml(document: impl BufRead) -> bool {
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
}
