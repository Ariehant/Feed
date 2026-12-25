//! Turns a classification into a priority for one tenant:
//!
//! `score = tier weight + keyword hits - recency decay`, between 0 and 100.
//!
//! The allowlist bonus is not here: it forces P1 and skips the model, so
//! `app.deliver_to` applies it on delivery. The model's own score and priority
//! hint are stored but not used, since an item's text can influence them freely.

use std::collections::HashMap;

use time::Duration;

use crate::verdict::Tier;

/// Points for each of a tenant's keywords that occurs in the item.
const KEYWORD: i64 = 15;
const MAX_KEYWORDS: i64 = 45;
/// Points lost per full day since publication.
const DECAY: i64 = 1;
const MAX_DECAY: i64 = 20;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Score {
    pub score: i16,
    /// 1 to 4. What P1 to P4 mean is up to the channels.
    pub priority: i16,
}

fn weight(tier: Tier) -> i64 {
    match tier {
        Tier::Exploited => 80,
        Tier::Vulnerability => 55,
        Tier::Research => 40,
        // Not knowing must not hide an item.
        Tier::Tooling | Tier::Unknown => 30,
        Tier::News => 15,
        Tier::Other => 0,
    }
}

/// `tier` is `None` if there is no classification.
#[must_use]
pub fn score(tier: Option<Tier>, keyword_hits: usize, age: Duration) -> Score {
    let hits = i64::try_from(keyword_hits).unwrap_or(i64::MAX);
    let keywords = hits.saturating_mul(KEYWORD).min(MAX_KEYWORDS);
    let decay = (age.whole_days().max(0))
        .saturating_mul(DECAY)
        .min(MAX_DECAY);
    let points = weight(tier.unwrap_or(Tier::Unknown)) + keywords - decay;
    let score = i16::try_from(points.clamp(0, 100)).unwrap_or(0);
    let priority = match score {
        75.. => 1,
        50.. => 2,
        25.. => 3,
        _ => 4,
    };
    Score { score, priority }
}

/// An item's words, for looking up many keywords quickly: one item may be
/// scored for thousands of tenants.
pub struct Words<'a> {
    words: Vec<&'a str>,
    places: HashMap<&'a str, Vec<usize>>,
}

impl<'a> Words<'a> {
    /// `text` must be in lower case.
    #[must_use]
    pub fn of(text: &'a str) -> Self {
        let words: Vec<&str> = split(text).collect();
        let mut places: HashMap<&str, Vec<usize>> = HashMap::new();
        for (place, word) in words.iter().enumerate() {
            places.entry(word).or_default().push(place);
        }
        Self { words, places }
    }

    /// Whether the keyword's words occur next to each other. Punctuation does
    /// not matter, so `use-after-free` also finds `use after free`.
    #[must_use]
    pub fn contain(&self, keyword: &str) -> bool {
        let wanted: Vec<&str> = split(keyword).collect();
        let Some(places) = wanted.first().and_then(|first| self.places.get(first)) else {
            return false;
        };
        places
            .iter()
            .any(|place| self.words[*place..].starts_with(&wanted))
    }
}

fn split(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|word| !word.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn priority(tier: Tier, hits: usize, days: i64) -> i16 {
        score(Some(tier), hits, Duration::days(days)).priority
    }

    #[test]
    fn each_tier_has_its_bucket() {
        let fresh = |tier| priority(tier, 0, 0);
        assert_eq!(fresh(Tier::Exploited), 1);
        assert_eq!(fresh(Tier::Vulnerability), 2);
        assert_eq!(fresh(Tier::Research), 3);
        assert_eq!(fresh(Tier::Tooling), 3);
        assert_eq!(fresh(Tier::Unknown), 3);
        assert_eq!(fresh(Tier::News), 4);
        assert_eq!(fresh(Tier::Other), 4);
        assert_eq!(
            score(None, 0, Duration::ZERO),
            score(Some(Tier::Unknown), 0, Duration::ZERO)
        );
    }

    #[test]
    fn keywords_raise_the_priority_up_to_a_limit() {
        assert_eq!(priority(Tier::Vulnerability, 1, 0), 2);
        assert_eq!(priority(Tier::Vulnerability, 2, 0), 1);
        assert_eq!(priority(Tier::Research, 1, 0), 2);
        assert_eq!(priority(Tier::News, 1, 0), 3);
        // However many hits, marketing is never urgent.
        assert_eq!(priority(Tier::Other, usize::MAX, 0), 3);
        assert_eq!(score(Some(Tier::Exploited), 9, Duration::ZERO).score, 100);
    }

    #[test]
    fn older_items_count_less() {
        let points = |hours| score(Some(Tier::Exploited), 0, Duration::hours(hours)).score;
        assert_eq!(
            (points(0), points(23), points(24), points(24 * 5)),
            (80, 80, 79, 75)
        );
        assert_eq!(priority(Tier::Exploited, 0, 6), 2);
        assert_eq!(points(24 * 1000), 60);
        assert_eq!(points(-48), 80); // dated in the future
        assert_eq!(score(Some(Tier::Other), 0, Duration::MAX).score, 0);
    }

    #[test]
    fn keywords_match_whole_words() {
        let text = "a use-after-free in the linux kernel's ksmbd (cve-2026-1234), usefully";
        let words = Words::of(text);
        for keyword in [
            "use after free",
            "use-after-free",
            "kernel",
            "linux kernel",
            "cve-2026-1234",
            "a",
        ] {
            assert!(words.contain(keyword), "{keyword}");
        }
        for keyword in [
            "ker",
            "smb",
            "kernel linux",
            "useful",
            "cve-2026-123",
            "usefully x",
            "",
            "-",
        ] {
            assert!(!words.contain(keyword), "{keyword}");
        }
    }
}
