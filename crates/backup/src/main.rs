//! Backs up every night, tries the backups out every month, and restores them.

use std::{net::SocketAddr, path::PathBuf, time::Duration};

use anyhow::{Context, bail};
use feed_backup::{Vault, back_up, bring_back, drill, dumps, restore, save_keys, take_over};
use feed_common::{
    config::{ConfigError, Env},
    health, shutdown, telemetry,
};
use feed_crypto::KeyRing;
use feed_db::DbConfig;
use feed_store::Store;
use sqlx::ConnectOptions;
use time::{OffsetDateTime, Time};
use tokio::{
    net::TcpListener,
    sync::watch,
    time::{Instant, sleep},
};
use url::Url;

const USAGE: &str = "usage:
  feed-backup serve           back up every night, and try the backup out every month
  feed-backup healthcheck     ask the running service whether its backups are in order
  feed-backup now             back up now
  feed-backup list            list the dumps that can be restored
  feed-backup drill           try out the latest dump
  feed-backup restore [dump]  put a dump, by default the latest, in place of the database";

/// How soon a deleted tenant's key is gone from the backup, too.
const EVERY: Duration = Duration::from_mins(5);
/// How soon a backup or drill that failed is tried again.
const RETRY: Duration = Duration::from_hours(1);
/// A night and some time for the backup itself.
const OVERDUE: Duration = Duration::from_hours(26);
const DRILL_EVERY: Duration = Duration::from_hours(30 * 24);
const DRILL_OVERDUE: Duration = Duration::from_hours(32 * 24);

struct Settings {
    db: DbConfig,
    ring: KeyRing,
    originals: Store,
    bucket: Store,
    scratch: PathBuf,
}

impl Settings {
    fn from_env(env: &Env) -> anyhow::Result<Self> {
        Ok(Self {
            db: DbConfig::from_env(env)?,
            ring: KeyRing::parse(&env.secret("FEED_KEK")?).context("FEED_KEK_FILE")?,
            originals: Store::from_env(env, "FEED_S3")?,
            bucket: Store::from_env(env, "FEED_BACKUP_S3")?,
            scratch: env.required("FEED_BACKUP_SCRATCH")?,
        })
    }

    async fn vault(&self) -> anyhow::Result<Vault> {
        Vault::open(self.bucket.clone(), &self.ring).await
    }

    async fn back_up(&self) -> anyhow::Result<()> {
        let vault = Vault::create(self.bucket.clone(), &self.ring).await?;
        let dump = back_up(&self.db, &self.originals, &vault, &self.ring).await?;
        tracing::info!(%dump, "backed up");
        Ok(())
    }

    async fn save_keys(&self) -> anyhow::Result<()> {
        let mut db = self.db.connect_options().connect().await?;
        save_keys(&mut db, &self.vault().await?, &self.ring).await
    }

    async fn restore(&self, wanted: Option<&str>) -> anyhow::Result<()> {
        const NEW: &str = "feed_restored";
        let vault = self.vault().await?;
        let known = dumps(&vault).await?;
        let dump = match wanted {
            Some(wanted) => known.iter().find(|(name, _)| name == wanted),
            None => known.last(),
        };
        let (dump, _) = dump.context("there is no such dump; see `feed-backup list`")?;
        tracing::info!(%dump, "restoring");
        let restored = restore(&self.db, &vault, &self.ring, dump, NEW).await?;
        tracing::info!(
            rows = restored.rows,
            shredded = restored.shredded,
            orphans = restored.orphans,
            "the database is complete"
        );
        let originals = bring_back(&self.originals, &vault, &self.ring).await?;
        tracing::info!(originals, "the object storage is complete");
        let aside = take_over(&self.db, NEW).await?;
        tracing::info!(%aside, "restored; drop the database that was there once you do not need it");
        Ok(())
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let env = Env::process();
    if args[..] == ["healthcheck"] {
        let bind = env.required("FEED_BIND")?;
        return health::probe(bind).await.context("health check");
    }
    if !matches!(
        args[..],
        ["serve" | "now" | "list" | "drill" | "restore"] | ["restore", _]
    ) {
        bail!(USAGE);
    }
    telemetry::init();
    let settings = Settings::from_env(&env)?;
    match args[..] {
        ["serve"] => serve(&env, settings).await,
        ["now"] => settings.back_up().await,
        ["list"] => {
            for (dump, _) in dumps(&settings.vault().await?).await? {
                println!("{dump}");
            }
            Ok(())
        }
        ["drill"] => {
            let vault = settings.vault().await?;
            drill::run(&vault, &settings.ring, &settings.scratch).await
        }
        _ => settings.restore(args.get(1).copied()).await,
    }
}

/// When a backup and a drill last succeeded.
#[derive(Clone, Copy, Default)]
struct Last {
    backup: Option<OffsetDateTime>,
    drill: Option<OffsetDateTime>,
}

impl Last {
    async fn load(vault: &Vault) -> anyhow::Result<Self> {
        Ok(Self {
            backup: dumps(vault).await?.last().map(|(_, at)| *at),
            drill: drill::last(vault).await?,
        })
    }

    fn is_fine(self, now: OffsetDateTime) -> bool {
        self.backup.is_some_and(|at| now - at < OVERDUE)
            && self.drill.is_some_and(|at| now - at < DRILL_OVERDUE)
    }
}

/// Whether the last backup is from before the last time it was `hour` o'clock, in UTC.
fn is_due(last: Option<OffsetDateTime>, hour: Time, now: OffsetDateTime) -> bool {
    let today = now.replace_time(hour);
    let latest = if today <= now {
        today
    } else {
        today - time::Duration::DAY
    };
    last.is_none_or(|last| last < latest)
}

async fn serve(env: &Env, settings: Settings) -> anyhow::Result<()> {
    let bind: SocketAddr = env.required("FEED_BIND")?;
    let hour: u8 = env.optional("FEED_BACKUP_HOUR")?.unwrap_or(3);
    let hour = Time::from_hms(hour, 0, 0).map_err(|error| ConfigError::Invalid {
        key: "FEED_BACKUP_HOUR".to_owned(),
        reason: error.to_string(),
    })?;
    let ping: Option<Url> = env.optional("FEED_BACKUP_PING_URL")?;
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()?;

    let (report, state) = watch::channel(Last::default());
    let routes = health::router(move || {
        let last = *state.borrow();
        async move { last.is_fine(OffsetDateTime::now_utc()) }
    });
    let listener = TcpListener::bind(bind).await?;
    let stop = shutdown::signalled()?;
    tokio::select! {
        result = axum::serve(listener, routes) => result?,
        () = stop => {}
        // Whatever is interrupted is done anew after the next start.
        () = async {
            let mut failed: Option<Instant> = None;
            loop {
                let rest = failed.is_some_and(|at| at.elapsed() < RETRY);
                let result = if rest {
                    settings.save_keys().await.map(|()| false)
                } else {
                    round(&settings, hour, &report).await
                };
                match result {
                    Ok(backed_up) => {
                        if !rest {
                            failed = None;
                        }
                        if let Some(url) = ping.as_ref().filter(|_| backed_up) {
                            send(&http, url).await;
                        }
                    }
                    Err(error) => {
                        tracing::error!("the backup failed: {error:#}");
                        failed.get_or_insert_with(Instant::now);
                    }
                }
                sleep(EVERY).await;
            }
        } => {}
    }
    Ok(())
}

/// Does what is due. Returns whether that was a backup.
async fn round(
    settings: &Settings,
    hour: Time,
    report: &watch::Sender<Last>,
) -> anyhow::Result<bool> {
    let now = OffsetDateTime::now_utc();
    let vault = Vault::create(settings.bucket.clone(), &settings.ring).await?;
    let mut last = Last::load(&vault).await?;
    report.send_replace(last);
    let due = is_due(last.backup, hour, now);
    if due {
        settings.back_up().await?;
        last.backup = Some(now);
        report.send_replace(last);
    } else {
        settings.save_keys().await?;
    }
    if last.drill.is_none_or(|at| now - at > DRILL_EVERY) {
        drill::run(&vault, &settings.ring, &settings.scratch).await?;
        last.drill = Some(now);
        report.send_replace(last);
    }
    Ok(due)
}

/// Tells a monitoring service that all is well. If it hears nothing, it raises an alarm.
async fn send(http: &reqwest::Client, url: &Url) {
    let answer = http.get(url.clone()).send().await;
    if let Err(error) = answer.and_then(reqwest::Response::error_for_status) {
        let error = error.without_url();
        tracing::warn!(%error, "the monitoring service could not be told");
    }
}

#[cfg(test)]
mod tests {
    use time::macros::{datetime, time};

    use super::*;

    #[test]
    fn a_backup_is_due_once_a_night() {
        let due = |last, now| is_due(Some(last), time!(03:00), now);
        let night = datetime!(2027-01-02 03:00 UTC);
        assert!(is_due(None, time!(03:00), night));
        assert!(!due(night, datetime!(2027-01-02 03:05 UTC)));
        assert!(!due(night, datetime!(2027-01-03 02:59 UTC)));
        assert!(due(night, datetime!(2027-01-03 03:00 UTC)));
        // One made by hand in the afternoon does not stand in for the night's.
        let afternoon = datetime!(2027-01-02 15:00 UTC);
        assert!(!due(afternoon, datetime!(2027-01-02 23:00 UTC)));
        assert!(due(afternoon, datetime!(2027-01-03 03:01 UTC)));
    }

    #[test]
    fn health_needs_a_recent_backup_and_a_drill() {
        let now = datetime!(2027-02-10 12:00 UTC);
        let fine = |backup, drill| {
            Last {
                backup: Some(backup),
                drill: Some(drill),
            }
            .is_fine(now)
        };
        assert!(fine(
            datetime!(2027-02-10 03:00 UTC),
            datetime!(2027-01-15 03:00 UTC)
        ));
        assert!(!fine(
            datetime!(2027-02-09 03:00 UTC),
            datetime!(2027-01-15 03:00 UTC)
        ));
        assert!(!fine(
            datetime!(2027-02-10 03:00 UTC),
            datetime!(2027-01-05 03:00 UTC)
        ));
        assert!(!Last::default().is_fine(now));
    }
}
