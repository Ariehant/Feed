//! Lists of feeds to start with. A pack is nothing but that: adding one
//! subscribes to its feeds, and nobody can tell afterwards how they got there.
//!
//! `cargo run -p feed-ingest --example check-packs` fetches every feed once.

use serde::Serialize;

use crate::{adapter::Source, subscriptions::Wanted};

#[derive(Debug, Serialize)]
pub struct Pack {
    pub id: &'static str,
    pub name: &'static str,
    pub about: &'static str,
    /// The most useful first, since not every plan has room for all.
    pub feeds: &'static [Feed],
}

#[derive(Debug, Serialize)]
pub struct Feed {
    pub title: &'static str,
    pub url: &'static str,
    /// Less often than usual, if its publisher asks for that.
    #[serde(skip)]
    poll_minutes: Option<i32>,
}

const fn feed(title: &'static str, url: &'static str) -> Feed {
    Feed {
        title,
        url,
        poll_minutes: None,
    }
}

const QUARKSLAB: Feed = feed("Quarkslab", "https://blog.quarkslab.com/feeds/all.rss.xml");
const SYNACKTIV: Feed = feed(
    "Synacktiv",
    "https://www.synacktiv.com/en/feed/lastblog.xml",
);

pub const PACKS: [Pack; 5] = [
    Pack {
        id: "kernel",
        name: "Kernel and low-level",
        about: "Operating systems, exploitation and memory safety.",
        feeds: &[
            feed("oss-security", "https://seclists.org/rss/oss-sec.rss"),
            feed("Google Project Zero", "https://projectzero.google/feed.xml"),
            feed(
                "Zero Day Initiative",
                "https://www.zerodayinitiative.com/blog?format=rss",
            ),
            SYNACKTIV,
            QUARKSLAB,
            feed("LWN.net", "https://lwn.net/headlines/rss"),
            feed("Alexander Popov", "https://a13xp0p0v.github.io/feed.xml"),
        ],
    },
    Pack {
        id: "malware",
        name: "Malware and reversing",
        about: "Samples taken apart, campaigns and reversing tools.",
        feeds: &[
            feed("Securelist by Kaspersky", "https://securelist.com/feed/"),
            feed(
                "Check Point Research",
                "https://research.checkpoint.com/feed/",
            ),
            feed("Cisco Talos", "https://blog.talosintelligence.com/rss/"),
            feed("Unit 42", "https://unit42.paloaltonetworks.com/feed/"),
            feed("SentinelLabs", "https://www.sentinelone.com/labs/feed/"),
            feed(
                "Elastic Security Labs",
                "https://www.elastic.co/security-labs/rss/feed.xml",
            ),
            feed(
                "WeLiveSecurity by ESET",
                "https://www.welivesecurity.com/en/rss/feed/",
            ),
            feed(
                "Malware Traffic Analysis",
                "https://www.malware-traffic-analysis.net/blog-entries.rss",
            ),
            feed("Objective-See", "https://objective-see.com/rss.xml"),
        ],
    },
    Pack {
        id: "crypto",
        name: "Crypto and PQC",
        about: "Papers, protocols, implementations and the post-quantum move.",
        feeds: &[
            Feed {
                title: "IACR ePrint",
                url: "https://eprint.iacr.org/rss/rss.xml",
                poll_minutes: Some(24 * 60),
            },
            feed(
                "Cloudflare on post-quantum",
                "https://blog.cloudflare.com/tag/post-quantum/rss",
            ),
            feed(
                "Cryptographic Engineering",
                "https://blog.cryptographyengineering.com/feed/",
            ),
            feed("Filippo Valsorda", "https://words.filippo.io/rss/"),
            feed("Trail of Bits", "https://blog.trailofbits.com/feed/"),
            feed(
                "ImperialViolet",
                "https://www.imperialviolet.org/iv-rss.xml",
            ),
        ],
    },
    Pack {
        id: "hardware",
        name: "Hardware",
        about: "Firmware, chips, fault injection and embedded devices.",
        feeds: &[
            feed("Eclypsium", "https://eclypsium.com/feed/"),
            feed("Binarly", "https://www.binarly.io/blog/rss.xml"),
            feed(
                "Hackaday security hacks",
                "https://hackaday.com/category/security-hacks/feed/",
            ),
            QUARKSLAB,
            feed("Ken Shirriff", "https://www.righto.com/feeds/posts/default"),
            feed(
                "bunnie's blog",
                "https://www.bunniestudios.com/blog/?feed=rss2",
            ),
            feed(
                "Reversemode",
                "https://www.reversemode.com/feeds/posts/default?alt=rss",
            ),
        ],
    },
    Pack {
        id: "blue",
        name: "Blue team",
        about: "What is being exploited, advisories, detection and response.",
        feeds: &[
            feed(
                "CISA known exploited vulnerabilities",
                "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            ),
            feed(
                "CISA advisories",
                "https://www.cisa.gov/cybersecurity-advisories/all.xml",
            ),
            feed("The DFIR Report", "https://thedfirreport.com/feed/"),
            feed(
                "SANS Internet Storm Center",
                "https://isc.sans.edu/rssfeed_full.xml",
            ),
            feed(
                "Zero Day Initiative advisories",
                "https://www.zerodayinitiative.com/rss/published/",
            ),
            feed(
                "Microsoft Security",
                "https://www.microsoft.com/en-us/security/blog/feed/",
            ),
            feed(
                "NCSC UK",
                "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml",
            ),
            feed("Huntress", "https://www.huntress.com/blog/rss.xml"),
        ],
    },
];

/// The feeds of the packs with these ids, each once. Takes the first of each
/// pack, then the second of each, and so on: then there is something of every
/// pack even if the plan has no room for all. `None` if there is no such pack.
#[must_use]
pub fn choose(ids: &[String]) -> Option<Vec<Wanted>> {
    let chosen: Vec<&Pack> = ids
        .iter()
        .map(|id| PACKS.iter().find(|pack| pack.id == id))
        .collect::<Option<_>>()?;
    let longest = chosen.iter().map(|pack| pack.feeds.len()).max()?;
    let mut wanted: Vec<Wanted> = Vec::new();
    for place in 0..longest {
        for feed in chosen.iter().filter_map(|pack| pack.feeds.get(place)) {
            let source = Source::parse(feed.url).ok()?;
            if !wanted.iter().any(|other| other.source == source) {
                wanted.push(Wanted {
                    source,
                    title: Some(feed.title),
                    poll_minutes: feed.poll_minutes,
                });
            }
        }
    }
    Some(wanted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapter::Kind;

    #[test]
    fn every_feed_can_be_added_as_it_is_written() {
        for pack in &PACKS {
            for feed in pack.feeds {
                let source = Source::parse(feed.url).unwrap();
                // Or the same feed would exist twice in the pool.
                assert_eq!(source.url, feed.url);
                assert!(feed.url.starts_with("https://"), "{}", feed.url);
                assert_ne!(feed.title, "");
            }
            assert!(pack.feeds.len() >= 3, "enough for the smallest plan");
        }
        let kev = Source::parse(PACKS[4].feeds[0].url).unwrap();
        assert_eq!(kev.kind, Kind::JsonApi);
    }

    #[test]
    fn several_packs_take_turns() {
        let wanted = choose(&["kernel".to_owned(), "hardware".to_owned()]).unwrap();
        let titles: Vec<_> = wanted.iter().filter_map(|one| one.title).collect();
        assert_eq!(
            titles[..4],
            [
                "oss-security",
                "Eclypsium",
                "Google Project Zero",
                "Binarly"
            ]
        );
        let twice = titles.iter().filter(|title| **title == "Quarkslab");
        assert_eq!(twice.count(), 1);
        assert_eq!(titles.len(), 13);
        assert!(choose(&["kernel".to_owned(), "other".to_owned()]).is_none());
        assert!(choose(&[]).is_none());
    }
}
