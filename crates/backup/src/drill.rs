//! Tries out the latest dump, with nothing but the KEK and the bucket.

use std::{path::Path, process::Stdio, time::Duration};

use anyhow::{Context, bail, ensure};
use feed_crypto::KeyRing;
use feed_db::{DbConfig, keystore};
use secrecy::SecretString;
use sqlx::{ConnectOptions, postgres::PgSslMode};
use time::OffsetDateTime;
use tokio::{
    fs,
    process::{Child, Command},
    time::{Instant, sleep},
};

use crate::{
    Restored, dumps, objects, postgres, restore,
    vault::{Keystore, Vault},
};

/// Where the image has the script that creates the roles.
const ROLES: &str = "/docker-entrypoint-initdb.d/10-roles.sql";
const SECRETS: &str = "/run/secrets";
const START: Duration = Duration::from_secs(60);
/// How many originals are looked at. Opening one shows that its name and content belong
/// together.
const SAMPLE: usize = 200;
const LAST: &str = "drill";

/// Restores the latest dump into a server of its own in `scratch`, checks it, and removes
/// it again. Remembers in the bucket that it succeeded.
///
/// # Errors
/// If anything is not as it should be.
pub async fn run(vault: &Vault, ring: &KeyRing, scratch: &Path) -> anyhow::Result<()> {
    let (dump, _) = dumps(vault).await?.pop().context("there is no dump")?;
    let directory = scratch.join("drill");
    clear(&directory).await?;
    let result = in_scratch(vault, ring, &dump, &directory).await;
    clear(&directory).await?;
    let restored = result.with_context(|| format!("trying out {dump}"))?;
    let now = OffsetDateTime::now_utc().unix_timestamp();
    vault.put(LAST, now.to_string().as_bytes()).await?;
    tracing::info!(
        %dump,
        rows = restored.rows,
        shredded = restored.shredded,
        orphans = restored.orphans,
        "the drill succeeded: this dump can be restored"
    );
    Ok(())
}

/// When a drill last succeeded.
///
/// # Errors
/// If the bucket cannot be read.
pub async fn last(vault: &Vault) -> anyhow::Result<Option<OffsetDateTime>> {
    let Some(at) = vault.find(LAST).await? else {
        return Ok(None);
    };
    let at: i64 = std::str::from_utf8(&at)?.parse()?;
    Ok(Some(OffsetDateTime::from_unix_timestamp(at)?))
}

async fn clear(directory: &Path) -> anyhow::Result<()> {
    match fs::remove_dir_all(directory).await {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            Err(error).with_context(|| format!("emptying {}", directory.display()))
        }
        _ => Ok(()),
    }
}

async fn in_scratch(
    vault: &Vault,
    ring: &KeyRing,
    dump: &str,
    directory: &Path,
) -> anyhow::Result<Restored> {
    fs::create_dir(directory).await?;
    let (db, mut server) = start(directory).await?;
    let result = async {
        let restored = restore(&db, vault, ring, dump, "restored").await?;
        check(&db, vault, ring).await?;
        anyhow::Ok(restored)
    };
    let result = result.await;
    server.kill().await?;
    result
}

/// Starts an empty server that only listens on a socket in `directory`, and creates the
/// roles in the same way as the real one.
async fn start(directory: &Path) -> anyhow::Result<(DbConfig, Child)> {
    let data = directory.join("data");
    let mut initdb = Command::new("initdb");
    initdb.arg("--pgdata").arg(&data);
    initdb.args(["--auth=trust", "--username=postgres", "--no-sync"]);
    postgres::run(initdb, b"").await?;

    let socket = directory.to_str().context("the directory's name")?;
    let mut server = Command::new("postgres")
        .arg("-D")
        .arg(&data)
        .args(["-c", "listen_addresses=", "-c", "fsync=off"])
        .args(["-c", &format!("unix_socket_directories={socket}")])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .context("starting postgres")?;
    let db = |name: &str| DbConfig {
        host: socket.to_owned(),
        port: 5432,
        name: name.to_owned(),
        user: "postgres".to_owned(),
        password: SecretString::default(),
        ssl_mode: PgSslMode::Disable,
        ssl_root_cert: None,
        max_connections: 1,
    };
    let started = Instant::now();
    while let Err(error) = db("postgres").connect_options().connect().await {
        if let Some(status) = server.try_wait()? {
            bail!("postgres ended with {status}");
        }
        ensure!(
            started.elapsed() < START,
            "postgres does not start: {error}"
        );
        sleep(Duration::from_millis(200)).await;
    }

    // The real passwords are not needed, and not here.
    let roles = fs::read_to_string(ROLES).await.context(ROLES)?;
    let passwords = directory.join("passwords");
    fs::create_dir(&passwords).await?;
    for role in [
        "migrator",
        "web",
        "worker",
        "superadmin",
        "backup",
        "pgbouncer",
    ] {
        fs::write(passwords.join(format!("db_{role}_password")), "unused").await?;
    }
    let passwords = passwords.to_str().context("the directory's name")?;
    let mut psql = postgres::client("psql", &db("postgres"));
    psql.args(["--no-psqlrc", "--quiet"]);
    postgres::run(psql, roles.replace(SECRETS, passwords).as_bytes()).await?;
    Ok((db("feed"), server))
}

/// Everything that is sealed opens, the audit log is as it was written, and originals are
/// what they were.
async fn check(db: &DbConfig, vault: &Vault, ring: &KeyRing) -> anyhow::Result<()> {
    let options = db.connect_options().database("restored");
    let mut restored = options.connect().await?;
    let sealed = keystore::check_all(&mut restored, ring).await?;
    let breaks = sqlx::query("SELECT FROM app.audit_breaks()")
        .fetch_all(&mut restored)
        .await?;
    ensure!(breaks.is_empty(), "{} audit logs are broken", breaks.len());
    let (tenants, keys): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM app.tenants),
                (SELECT count(DISTINCT tenant_id) FROM keystore.tenant_keys)",
    )
    .fetch_one(&mut restored)
    .await?;
    ensure!(tenants == keys, "{tenants} tenants, but {keys} have keys");

    let (_, deks) = Keystore::keys(vault, ring).await?;
    let names = vault.list("objects/").await?;
    let step = names.len().div_ceil(SAMPLE).max(1);
    let sample = names.iter().step_by(step);
    let mut originals = 0;
    for name in sample {
        originals += usize::from(objects::read(vault, &deks, name).await?.is_some());
    }
    tracing::info!(tenants, sealed, originals, "the restored data was checked");
    Ok(())
}
