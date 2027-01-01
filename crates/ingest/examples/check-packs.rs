//! Fetches every feed of the starter packs, as the worker would, and says which
//! do not work. Needs the internet, so no test does this.
//!
//!     cargo run -p feed-ingest --example check-packs

use std::{error::Error, num::NonZeroU32, process::ExitCode};

use feed_fetch::{Fetcher, Outcome, Validators};
use feed_ingest::{
    adapter::{Source, fetch_url},
    packs::PACKS,
};

const EGRESS: NonZeroU32 = NonZeroU32::new(10 * 1024 * 1024).unwrap();

async fn check(fetcher: &Fetcher, url: &str) -> Result<usize, Box<dyn Error>> {
    let source = Source::parse(url)?;
    let url = fetch_url(&source.url, None)?;
    match fetcher.fetch(url, &Validators::default()).await? {
        Outcome::NotModified => Err("answered that nothing changed".into()),
        Outcome::Fetched(response) => {
            let document = source.kind.parse(&response.body, Some(&response.url))?;
            Ok(document.entries.len())
        }
    }
}

#[tokio::main]
async fn main() -> Result<ExitCode, Box<dyn Error>> {
    let fetcher = Fetcher::new("feed/check-packs", EGRESS)?;
    let mut failed = 0;
    for pack in &PACKS {
        println!("{}", pack.name);
        for feed in pack.feeds {
            match check(&fetcher, feed.url).await {
                Ok(0) => {
                    failed += 1;
                    println!("  EMPTY  {}", feed.url);
                }
                Ok(count) => println!("  ok     {} ({count} entries)", feed.url),
                Err(error) => {
                    failed += 1;
                    println!("  FAILED {}: {error}", feed.url);
                }
            }
        }
    }
    println!("{failed} failed");
    Ok(if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}
