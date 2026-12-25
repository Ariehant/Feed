//! Measures how well a model sorts the 50 items in `golden/items.json`.
//!
//! `record` asks the model from the `FEED_MODEL_*` settings and stores its
//! answers in `golden/answers.json`. `check` judges the stored answers, so CI
//! needs no model. Record again after any change to the prompt or the model.

use std::{collections::BTreeMap, fs, path::Path, process::ExitCode};

use anyhow::{Context, bail};
use feed_classify::{
    Model,
    model::AskError,
    prompt::{Article, PROMPT_VERSION},
    score::score,
    verdict::{self, Tier},
};
use feed_common::config::Env;
use serde::{Deserialize, Serialize};
use time::Duration;

/// What each bucket must reach, in percent. Each has 12 or 13 items, so this
/// forgives two mistakes.
const PRECISION: usize = 80;
const RECALL: usize = 80;

#[derive(Deserialize)]
struct Item {
    id: String,
    tier: Tier,
    title: String,
    body: String,
}

#[derive(Deserialize, Serialize)]
struct Recording {
    model: String,
    prompt_version: i32,
    /// As the model gave them, by item.
    answers: BTreeMap<String, String>,
}

fn article(item: &Item) -> Article {
    Article {
        title: item.title.clone(),
        body: item.body.clone(),
        ..Article::default()
    }
}

/// The bucket of a fresh item for a tenant without keywords: 1 to 4.
fn bucket(tier: Option<Tier>) -> usize {
    usize::from(score(tier, 0, Duration::ZERO).priority.unsigned_abs())
}

/// Expected and actual bucket of every item. An unusable answer counts as what
/// the worker would make of it.
fn judge(items: &[Item], answers: &BTreeMap<String, String>) -> Vec<(usize, usize)> {
    let actual = |item: &Item| {
        let answer = answers.get(&item.id).map_or("", String::as_str);
        let verdict = verdict::parse(answer, &article(item)).ok();
        bucket(verdict.map(|verdict| verdict.tier))
    };
    let judged = items
        .iter()
        .map(|item| (bucket(Some(item.tier)), actual(item)));
    judged.collect()
}

/// Precision and recall of a bucket, in percent, rounded down.
fn quality(judged: &[(usize, usize)], bucket: usize) -> (usize, usize) {
    let count = |matches: fn(&(usize, usize), usize) -> bool| {
        judged.iter().filter(|pair| matches(pair, bucket)).count()
    };
    let right = count(|pair, bucket| *pair == (bucket, bucket));
    let percent = |of: usize| (right * 100).checked_div(of).unwrap_or(0);
    (
        percent(count(|pair, bucket| pair.1 == bucket)),
        percent(count(|pair, bucket| pair.0 == bucket)),
    )
}

fn passes(judged: &[(usize, usize)]) -> bool {
    (1..=4).all(|bucket| {
        let (precision, recall) = quality(judged, bucket);
        precision >= PRECISION && recall >= RECALL
    })
}

async fn record(items: &[Item], path: &Path) -> anyhow::Result<()> {
    let model = Model::from_env(&Env::process())?.context("FEED_MODEL_ENDPOINT is not set")?;
    let mut answers = BTreeMap::new();
    for item in items {
        let answer = match model.ask(&article(item)).await {
            Ok(answer) => answer,
            // The model's fault, so it counts. Anything else is not.
            Err(AskError::Answer(reason)) => format!("({reason})"),
            Err(error) => bail!("{}: {error:?}", item.id),
        };
        println!("{}", item.id);
        answers.insert(item.id.clone(), answer);
    }
    let recording = Recording {
        model: model.name().to_owned(),
        prompt_version: PROMPT_VERSION,
        answers,
    };
    fs::write(path, serde_json::to_string_pretty(&recording)? + "\n")?;
    Ok(())
}

fn check(items: &[Item], path: &Path) -> anyhow::Result<bool> {
    let Ok(text) = fs::read_to_string(path) else {
        // Shown on the summary page of the CI run.
        println!("::warning::golden set NOT CHECKED: no answers of a real model are recorded yet");
        return Ok(true);
    };
    let recording: Recording = serde_json::from_str(&text)?;
    if recording.prompt_version != PROMPT_VERSION {
        bail!("the prompt has changed since the answers were recorded; record them again");
    }
    let judged = judge(items, &recording.answers);
    println!("model {}, prompt version {PROMPT_VERSION}", recording.model);
    for bucket in 1..=4 {
        let (precision, recall) = quality(&judged, bucket);
        println!("P{bucket}: precision {precision}%, recall {recall}%");
    }
    for (item, (expected, actual)) in items.iter().zip(&judged) {
        if expected != actual {
            println!("  {}: P{actual} instead of P{expected}", item.id);
        }
    }
    Ok(passes(&judged))
}

#[tokio::main]
async fn main() -> anyhow::Result<ExitCode> {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("golden");
    let items: Vec<Item> = serde_json::from_str(&fs::read_to_string(folder.join("items.json"))?)?;
    let answers = folder.join("answers.json");
    match std::env::args().nth(1).as_deref() {
        Some("record") => record(&items, &answers).await?,
        Some("check") => {}
        _ => bail!("usage: golden record|check"),
    }
    let passed = check(&items, &answers)?;
    if !passed {
        println!("FAILED: every bucket needs {PRECISION}% precision and {RECALL}% recall");
    }
    Ok(if passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn items() -> Vec<Item> {
        serde_json::from_str(include_str!("../golden/items.json")).unwrap()
    }

    fn answer(tier: Tier) -> String {
        json!({ "tier": tier, "priority_hint": "P1", "score": 1, "entities": [], "summary": "" })
            .to_string()
    }

    fn answers(tier: impl Fn(usize, &Item) -> Tier) -> BTreeMap<String, String> {
        let items = items();
        let all = items.iter().enumerate();
        all.map(|(n, item)| (item.id.clone(), answer(tier(n, item))))
            .collect()
    }

    #[test]
    fn the_set_is_balanced() {
        let items = items();
        let ids: std::collections::HashSet<&str> =
            items.iter().map(|item| item.id.as_str()).collect();
        assert_eq!((items.len(), ids.len()), (50, 50));
        for wanted in 1..=4 {
            let count = items
                .iter()
                .filter(|item| bucket(Some(item.tier)) == wanted)
                .count();
            assert!((12..=13).contains(&count), "P{wanted}: {count}");
        }
    }

    #[test]
    fn a_perfect_model_passes_and_a_careless_one_does_not() {
        assert!(passes(&judge(&items(), &answers(|_, item| item.tier))));
        assert!(!passes(&judge(&items(), &answers(|_, _| Tier::Exploited))));
        assert!(!passes(&judge(&items(), &BTreeMap::new())));
        // One bucket is enough to fail: three of 12 exploited flaws are missed.
        let misses = |allowed: usize| {
            answers(move |n, item| {
                if n < allowed {
                    Tier::Vulnerability
                } else {
                    item.tier
                }
            })
        };
        assert!(passes(&judge(&items(), &misses(2))));
        assert!(!passes(&judge(&items(), &misses(3))));
    }
}
