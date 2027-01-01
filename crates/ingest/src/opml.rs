//! Reads the list of feeds that other feed readers export.

use std::collections::HashSet;

use quick_xml::{NsReader, XmlVersion, events::Event};

use crate::{
    adapter::Source,
    limits::{decode, within_limits},
    subscriptions::Wanted,
};

/// Larger than any plan allows, so that nobody misses one that was cut off.
const MAX_FEEDS: usize = 5000;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum OpmlError {
    #[error("not an OPML document")]
    Format,
    #[error("the document has too many parts")]
    TooLarge,
}

#[derive(Debug, Default)]
pub struct Opml {
    /// Each feed once, in the order of the document.
    pub feeds: Vec<Wanted>,
    /// Entries with an address that may not be fetched.
    pub refused: usize,
}

/// # Errors
/// If `document` is something else, broken or too large.
pub fn parse(document: &[u8]) -> Result<Opml, OpmlError> {
    let document = decode(document);
    if !within_limits(&document) {
        return Err(OpmlError::TooLarge);
    }
    let mut reader = NsReader::from_reader(document.as_ref());
    reader.config_mut().expand_empty_elements = true;
    let (mut found, mut seen, mut is_opml) = (Opml::default(), HashSet::new(), false);
    let mut buffer = Vec::new();
    loop {
        buffer.clear();
        let tag = match reader.read_event_into(&mut buffer) {
            Ok(Event::Start(tag)) => tag,
            Ok(Event::Eof) if is_opml => return Ok(found),
            Ok(Event::Eof) | Err(_) => return Err(OpmlError::Format),
            Ok(_) => continue,
        };
        if !is_opml {
            if tag.local_name().as_ref() != "opml" {
                return Err(OpmlError::Format);
            }
            is_opml = true;
        }
        if tag.local_name().as_ref() != "outline" {
            continue;
        }
        // Some programs write xmlurl. Folders have no address at all.
        let address = tag
            .attributes()
            .with_checks(false)
            .filter_map(Result::ok)
            .find(|attribute| attribute.key.as_ref().eq_ignore_ascii_case("xmlUrl"));
        let Some(address) = address else { continue };
        // Knows the five entities of XML itself, and refuses any other.
        let source = address
            .normalized_value(XmlVersion::Implicit1_0)
            .ok()
            .and_then(|url| Source::parse(&url).ok());
        match source {
            None => found.refused += 1,
            Some(source) if seen.insert(source.url.clone()) => found.feeds.push(Wanted {
                source,
                title: None,
                poll_minutes: None,
            }),
            Some(_) => {}
        }
        if found.feeds.len() + found.refused > MAX_FEEDS {
            return Err(OpmlError::TooLarge);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn urls(body: &str) -> (Vec<String>, usize) {
        let found = parse(format!("<?xml version='1.0'?><opml version='2.0'><head><title>x</title></head><body>{body}</body></opml>").as_bytes()).unwrap();
        let urls = found.feeds.into_iter().map(|feed| feed.source.url);
        (urls.collect(), found.refused)
    }

    #[test]
    fn feeds_in_folders_are_found_once_and_in_order() {
        let (found, refused) = urls(
            "<outline text='Security'>
                 <outline type='rss' text='B' xmlUrl='https://b.example/feed?a=1&amp;b=2'/>
                 <outline type='rss' text='A' xmlurl=' https://a.example/feed '></outline>
             </outline>
             <outline text='B again' xmlUrl='https://b.example/feed?a=1&amp;b=2#x'/>
             <outline text='a link' type='link' url='https://c.example/'/>",
        );
        assert_eq!(
            found,
            ["https://b.example/feed?a=1&b=2", "https://a.example/feed"]
        );
        assert_eq!(refused, 0);
    }

    #[test]
    fn addresses_that_may_not_be_fetched_are_counted() {
        let (found, refused) = urls(
            "<outline xmlUrl='http://169.254.169.254/latest'/><outline xmlUrl='file:///etc/passwd'/>
             <outline xmlUrl='https://u:p@a.example/'/><outline xmlUrl='&x;'/><outline xmlUrl=''/>
             <outline xmlUrl='webhook:00000000-0000-0000-0000-000000000000'/>
             <outline xmlUrl='sample:'/><outline xmlUrl='https://a.example/'/>",
        );
        assert_eq!((found.len(), refused), (1, 7));
    }

    #[test]
    fn entities_are_not_expanded() {
        let document = "<!DOCTYPE opml [<!ENTITY a 'https://a.example/'><!ENTITY f SYSTEM 'file:///etc/passwd'>]>
            <opml><body><outline xmlUrl='&a;'/><outline xmlUrl='&f;'/></body></opml>";
        let found = parse(document.as_bytes()).unwrap();
        assert_eq!((found.feeds.len(), found.refused), (0, 2));
    }

    #[test]
    fn other_and_oversized_documents_are_refused() {
        for document in [
            "",
            "hello",
            "{}",
            "<rss><channel/></rss>",
            "<opml><body></opml>",
            "<opml><outline",
        ] {
            let error = parse(document.as_bytes()).unwrap_err();
            assert_eq!(error, OpmlError::Format, "{document}");
        }
        let many: Vec<String> = (0..=MAX_FEEDS)
            .map(|n| format!("<outline xmlUrl='https://a.example/{n}'/>"))
            .collect();
        let many = many.concat();
        let error = parse(format!("<opml>{many}</opml>").as_bytes()).unwrap_err();
        assert_eq!(error, OpmlError::TooLarge);
    }

    #[test]
    fn documents_in_utf16_are_read() {
        let text = "<?xml version='1.0' encoding='UTF-16'?><opml><outline xmlUrl='https://a.example/'/></opml>";
        let bytes = text.encode_utf16().flat_map(u16::to_le_bytes);
        let document: Vec<u8> = [0xff, 0xfe].into_iter().chain(bytes).collect();
        assert_eq!(parse(&document).unwrap().feeds.len(), 1);
    }
}
