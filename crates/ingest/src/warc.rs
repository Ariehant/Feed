//! Keeps the response an item came from, as evidence of what was published.
//!
//! Written here rather than with libarchive, whose WARC writer only produces
//! `resource` records: those have no place for the HTTP status and headers.

use std::io::{self, Write};

use data_encoding::BASE32;
use feed_fetch::Fetched;
use flate2::{Compression, write::GzEncoder};
use sha2::{Digest, Sha256};
use time::{format_description::well_known::Rfc3339, macros::format_description};
use uuid::Uuid;

/// One gzip-compressed WARC 1.1 `response` record.
///
/// The body is stored decompressed, so the headers that described how it was
/// transferred are replaced by its actual length.
///
/// # Errors
/// Only if the date cannot be formatted.
pub fn record(response: &Fetched) -> io::Result<Vec<u8>> {
    let mut http = format!("HTTP/1.1 {}\r\n", response.status).into_bytes();
    for (name, value) in &response.headers {
        let framing = [
            "connection",
            "content-encoding",
            "content-length",
            "transfer-encoding",
        ];
        if !framing.contains(&name.as_str()) {
            http.extend([name.as_str().as_bytes(), b": ", value.as_bytes(), b"\r\n"].concat());
        }
    }
    write!(http, "content-length: {}\r\n\r\n", response.body.len())?;

    let date = response
        .at
        .replace_nanosecond(0)
        .map_err(io::Error::other)?;
    let mut warc = GzEncoder::new(Vec::new(), Compression::default());
    write!(
        warc,
        "WARC/1.1\r\n\
         WARC-Type: response\r\n\
         WARC-Record-ID: <urn:uuid:{}>\r\n\
         WARC-Date: {}\r\n\
         WARC-Target-URI: {}\r\n\
         WARC-Payload-Digest: sha256:{}\r\n\
         Content-Type: application/http;msgtype=response\r\n\
         Content-Length: {}\r\n\r\n",
        Uuid::new_v4(),
        date.format(&Rfc3339).map_err(io::Error::other)?,
        response.url,
        BASE32.encode(&Sha256::digest(&response.body)),
        http.len() + response.body.len(),
    )?;
    warc.write_all(&http)?;
    warc.write_all(&response.body)?;
    warc.write_all(b"\r\n\r\n")?;
    warc.finish()
}

/// Where a record is stored: by day, then by content.
///
/// # Errors
/// Only if the date cannot be formatted.
pub fn key(response: &Fetched, record: &[u8]) -> io::Result<String> {
    let day = response
        .at
        .format(format_description!("[year]/[month]/[day]"))
        .map_err(io::Error::other)?;
    Ok(format!("warc/{day}/{}.warc.gz", blake3::hash(record)))
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use feed_fetch::Validators;
    use flate2::read::GzDecoder;
    use time::OffsetDateTime;

    use super::*;

    #[test]
    fn a_record_describes_the_response_exactly() {
        let response = Fetched {
            url: "https://a.example/feed?x=1".parse().unwrap(),
            status: 200,
            headers: [
                ("content-type", "text/xml"),
                ("content-encoding", "gzip"),
                ("transfer-encoding", "chunked"),
            ]
            .into_iter()
            .map(|(name, value)| (name.parse().unwrap(), value.parse().unwrap()))
            .collect(),
            body: b"<rss/>\r\n\r\n\0\xff".as_slice().into(),
            at: OffsetDateTime::from_unix_timestamp(1_798_196_645).unwrap(),
            validators: Validators::default(),
            permit: None,
        };
        let compressed = record(&response).unwrap();
        let mut warc = Vec::new();
        GzDecoder::new(&compressed[..])
            .read_to_end(&mut warc)
            .unwrap();
        let http = b"HTTP/1.1 200\r\ncontent-type: text/xml\r\ncontent-length: 12\r\n\r\n\
                     <rss/>\r\n\r\n\0\xff";
        let (head, block) = warc.split_at(warc.len() - http.len() - 4);
        assert_eq!(block, [http.as_slice(), b"\r\n\r\n"].concat());
        let head = std::str::from_utf8(head).unwrap();
        assert!(
            head.starts_with("WARC/1.1\r\nWARC-Type: response\r\n"),
            "{head}"
        );
        assert!(
            head.contains("\r\nWARC-Date: 2026-12-25T11:04:05Z\r\n"),
            "{head}"
        );
        assert!(head.contains("\r\nWARC-Target-URI: https://a.example/feed?x=1\r\n"));
        assert!(head.ends_with(&format!("\r\nContent-Length: {}\r\n\r\n", http.len())));
        let key = key(&response, &compressed).unwrap();
        assert!(
            key.starts_with("warc/2026/12/25/") && key.ends_with(".warc.gz"),
            "{key}"
        );
    }
}
