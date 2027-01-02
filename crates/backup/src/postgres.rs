//! Runs Postgres' own programs.

use std::process::Stdio;

use anyhow::{Context, ensure};
use feed_db::DbConfig;
use secrecy::ExposeSecret;
use sqlx::postgres::PgSslMode;
use tokio::{io::AsyncWriteExt, process::Command};

/// A client program that is told how to connect.
pub(crate) fn client(program: &str, db: &DbConfig) -> Command {
    let mut command = Command::new(program);
    command
        .args(["--no-password", "--host", &db.host])
        .args(["--port", &db.port.to_string()])
        .args(["--username", &db.user, "--dbname", &db.name])
        .env("PGPASSWORD", db.password.expose_secret())
        .env(
            "PGSSLMODE",
            match db.ssl_mode {
                PgSslMode::Disable => "disable",
                PgSslMode::Allow => "allow",
                PgSslMode::Prefer => "prefer",
                PgSslMode::Require => "require",
                PgSslMode::VerifyCa => "verify-ca",
                PgSslMode::VerifyFull => "verify-full",
            },
        );
    if let Some(path) = &db.ssl_root_cert {
        command.env("PGSSLROOTCERT", path);
    }
    command
}

/// Runs a program to its end, and returns what it wrote.
pub(crate) async fn run(mut command: Command, input: &[u8]) -> anyhow::Result<Vec<u8>> {
    let program = command
        .as_std()
        .get_program()
        .to_string_lossy()
        .into_owned();
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("starting {program}"))?;
    let mut stdin = child.stdin.take().context("no standard input")?;
    let feed = async move {
        // If it ends before it has read everything, its status says why.
        let _ = stdin.write_all(input).await;
    };
    let ((), output) = tokio::join!(feed, child.wait_with_output());
    let output = output?;
    ensure!(
        output.status.success(),
        "{program} failed: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(output.stdout)
}
