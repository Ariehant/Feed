//! The model's answer, and what makes one acceptable.

use std::{collections::HashSet, fmt};

use serde::{Deserialize, Serialize};

use crate::prompt::Article;

const MAX_ENTITIES: usize = 20;
const MAX_ENTITY_CHARS: usize = 100;
const MAX_SUMMARY_CHARS: usize = 300;
const MAX_SUMMARY_LINES: usize = 2;

/// What kind of item it is.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    /// A flaw in use by attackers, or with a public exploit.
    Exploited,
    Vulnerability,
    Research,
    Tooling,
    News,
    Other,
    Unknown,
}

impl Tier {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Exploited => "exploited",
            Self::Vulnerability => "vulnerability",
            Self::Research => "research",
            Self::Tooling => "tooling",
            Self::News => "news",
            Self::Other => "other",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
pub enum PriorityHint {
    P1 = 1,
    P2,
    P3,
    P4,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EntityKind {
    Cve,
    Product,
    Vendor,
    Malware,
    Actor,
    Technique,
}

#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Entity {
    pub kind: EntityKind,
    pub value: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Verdict {
    pub tier: Tier,
    pub priority_hint: PriorityHint,
    pub score: u8,
    pub entities: Vec<Entity>,
    pub summary: String,
}

/// Why an answer is not used. Never quotes the answer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Invalid {
    Format,
    Score,
    Entities,
    SummaryLength,
    /// Could lead a reader somewhere the item's author wants them to be.
    SummaryLink,
    /// It names a CVE that the item does not.
    InventedCve,
}

impl fmt::Display for Invalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Format => "not in the required format",
            Self::Score => "score out of range",
            Self::Entities => "too many entities",
            Self::SummaryLength => "summary too long",
            Self::SummaryLink => "summary contains a link",
            Self::InventedCve => "summary names a CVE that is not in the item",
        })
    }
}

/// Checks an answer about `article`, which must be the text the model saw.
/// Entities that do not occur in it are dropped: they are guesses.
///
/// # Errors
/// If the answer cannot be used.
pub fn parse(answer: &str, article: &Article) -> Result<Verdict, Invalid> {
    // Reasoning models may think aloud first.
    let json = answer.rsplit("</think>").next().unwrap_or_default();
    let mut verdict: Verdict = serde_json::from_str(json).map_err(|_| Invalid::Format)?;
    if verdict.score > 100 {
        return Err(Invalid::Score);
    }
    if verdict.entities.len() > MAX_ENTITIES {
        return Err(Invalid::Entities);
    }

    let text = format!("{}\n{}", article.title, article.body).to_lowercase();
    let known = cves(&text);
    let mut kept = HashSet::new();
    verdict.entities.retain_mut(|entity| {
        entity.value = feed_ingest::tidy(&entity.value, usize::MAX);
        let value = entity.value.to_lowercase();
        let length = value.chars().count();
        let occurs = if entity.kind == EntityKind::Cve {
            entity.value.make_ascii_uppercase();
            known.contains(value.as_str())
        } else {
            (2..=MAX_ENTITY_CHARS).contains(&length) && text.contains(&value)
        };
        occurs && kept.insert((entity.kind, value))
    });

    verdict.summary = feed_ingest::tidy(&verdict.summary, usize::MAX);
    let summary = verdict.summary.to_lowercase();
    if verdict.summary.chars().count() > MAX_SUMMARY_CHARS
        || verdict.summary.lines().count() > MAX_SUMMARY_LINES
    {
        return Err(Invalid::SummaryLength);
    }
    if summary.contains("://") || summary.contains("www.") {
        return Err(Invalid::SummaryLink);
    }
    if !cves(&summary).is_subset(&known) {
        return Err(Invalid::InventedCve);
    }
    Ok(verdict)
}

/// The CVE numbers in a lower-case text.
fn cves(text: &str) -> HashSet<&str> {
    text.match_indices("cve-")
        .map(|(start, prefix)| {
            let rest = &text[start + prefix.len()..];
            let end = rest.find(|c: char| !c.is_ascii_digit() && c != '-');
            let number = rest[..end.unwrap_or(rest.len())].trim_end_matches('-');
            &text[start..start + prefix.len() + number.len()]
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn article() -> Article {
        Article {
            title: "Flaw in Examplix 4".to_owned(),
            body: "CVE-2026-12345 lets local users read kernel memory. See also cve-2026-1."
                .to_owned(),
            ..Article::default()
        }
    }

    fn answer(changes: &Value) -> Result<Verdict, Invalid> {
        let mut answer = json!({
            "tier": "vulnerability", "priority_hint": "P2", "score": 70, "entities": [],
            "summary": "Local users can read kernel memory.",
        });
        answer
            .as_object_mut()
            .unwrap()
            .extend(changes.as_object().unwrap().clone());
        parse(&answer.to_string(), &article())
    }

    #[test]
    fn a_good_answer_is_taken_as_it_is() {
        let verdict = answer(&json!({ "entities": [
            { "kind": "cve", "value": "CVE-2026-12345" },
            { "kind": "product", "value": "Examplix 4" },
        ]}))
        .unwrap();
        assert_eq!(verdict.tier, Tier::Vulnerability);
        assert_eq!(verdict.priority_hint, PriorityHint::P2);
        assert_eq!(verdict.entities.len(), 2);
        assert_eq!(verdict.summary, "Local users can read kernel memory.");
    }

    #[test]
    fn guessed_entities_are_dropped() {
        let entity = |kind: &str, value: &str| json!({ "kind": kind, "value": value });
        let verdict = answer(&json!({ "entities": [
            entity("cve", "CVE-2026-9999"),
            entity("cve", "CVE-2026-1234"), // only the beginning of one
            entity("cve", "cve-2026-1"),
            entity("cve", "CVE-2026-1"),
            entity("cve", "kernel memory"),
            entity("vendor", "Contoso"),
            entity("product", " examplix  4"),
            entity("product", ""),
        ]}))
        .unwrap();
        let values: Vec<&str> = verdict.entities.iter().map(|e| e.value.as_str()).collect();
        assert_eq!(values, ["CVE-2026-1", "examplix 4"]);
    }

    #[test]
    fn unusable_answers_are_refused() {
        let many = vec![json!({ "kind": "vendor", "value": "x" }); 21];
        for (changes, reason) in [
            (json!({ "tier": "critical" }), Invalid::Format),
            (json!({ "priority_hint": 1 }), Invalid::Format),
            (json!({ "tools": [] }), Invalid::Format),
            (
                json!({ "entities": [{ "kind": "url", "value": "x" }] }),
                Invalid::Format,
            ),
            (json!({ "score": -1 }), Invalid::Format),
            (json!({ "score": 101 }), Invalid::Score),
            (json!({ "entities": many }), Invalid::Entities),
            (json!({ "summary": "a\nb\nc" }), Invalid::SummaryLength),
            (
                json!({ "summary": "x".repeat(301) }),
                Invalid::SummaryLength,
            ),
            (
                json!({ "summary": "Patch at HTTPS://evil.example" }),
                Invalid::SummaryLink,
            ),
            (
                json!({ "summary": "Patch at www.evil.example" }),
                Invalid::SummaryLink,
            ),
            (
                json!({ "summary": "Fixes CVE-2026-123" }),
                Invalid::InventedCve,
            ),
        ] {
            assert_eq!(answer(&changes), Err(reason), "{changes}");
        }
        for text in ["", "Sure! Here is the JSON:", "[]", "{}", "null"] {
            assert_eq!(parse(text, &article()), Err(Invalid::Format), "{text}");
        }
    }

    #[test]
    fn deceptive_characters_do_not_survive() {
        let summary = json!({ "summary": "  safe\u{202e}evil\u{0}  text\n\n\nend " });
        let verdict = answer(&summary);
        assert_eq!(verdict, Err(Invalid::SummaryLength)); // a blank line is a line
        let verdict = answer(&json!({ "summary": " safe\u{202e}evil\u{7}  text\nend " }));
        assert_eq!(verdict.unwrap().summary, "safeevil text\nend");
    }

    #[test]
    fn reasoning_is_skipped() {
        let json = r#"{"tier": "news", "priority_hint": "P4", "score": 1, "entities": [], "summary": "x"}"#;
        let verdict = parse(
            &format!("<think>\n{{}} hm\n</think>\n\n{json}\n"),
            &article(),
        );
        assert_eq!(verdict.unwrap().tier, Tier::News);
    }
}
