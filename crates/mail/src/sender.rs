use std::{str::FromStr, sync::Arc, time::Duration};

use feed_crypto::KeyRing;
use lettre::{
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
    message::{Mailbox, header::ContentType},
    transport::smtp::authentication::Credentials,
};
use sqlx::PgPool;

use crate::{Email, MailError, delete, receive};

const MAX_ATTEMPTS: i32 = 5;
const BATCH: i32 = 10;

/// How the SMTP connection is protected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmtpSecurity {
    /// TLS from the first byte (usually port 465).
    Implicit,
    /// Mandatory upgrade to TLS (usually port 587).
    StartTls,
    /// No encryption. Only for a local mail catcher.
    None,
}

impl FromStr for SmtpSecurity {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "implicit" => Ok(Self::Implicit),
            "starttls" => Ok(Self::StartTls),
            "none" => Ok(Self::None),
            _ => Err("expected implicit, starttls or none"),
        }
    }
}

pub struct SmtpConfig {
    pub host: String,
    pub port: u16,
    pub security: SmtpSecurity,
    pub credentials: Option<(String, String)>,
    pub from: Mailbox,
}

/// Moves messages from the queue to an SMTP server.
pub struct Sender {
    pool: PgPool,
    ring: Arc<KeyRing>,
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
}

impl Sender {
    /// # Errors
    /// If the host name is not valid for TLS.
    pub fn new(
        pool: PgPool,
        ring: Arc<KeyRing>,
        config: SmtpConfig,
    ) -> Result<Self, lettre::transport::smtp::Error> {
        type Transport = AsyncSmtpTransport<Tokio1Executor>;
        let builder = match config.security {
            SmtpSecurity::Implicit => Transport::relay(&config.host)?,
            SmtpSecurity::StartTls => Transport::starttls_relay(&config.host)?,
            SmtpSecurity::None => Transport::builder_dangerous(&config.host),
        }
        .port(config.port)
        .timeout(Some(Duration::from_secs(20)));
        let builder = match config.credentials {
            Some((user, password)) => builder.credentials(Credentials::new(user, password)),
            None => builder,
        };
        Ok(Self {
            pool,
            ring,
            transport: builder.build(),
            from: config.from,
        })
    }

    /// Sends one batch and returns how many messages it took from the queue.
    /// Failed messages stay queued and are retried a limited number of times.
    ///
    /// # Errors
    /// If the database is unavailable. SMTP failures are logged instead.
    pub async fn run_once(&self) -> Result<usize, MailError> {
        let batch = receive(&self.pool, &self.ring, BATCH).await?;
        let taken = batch.len();
        for queued in batch {
            let finished = match &queued.email {
                None => true,
                Some(email) => self.send(queued.id, queued.attempt, email).await,
            };
            if finished {
                delete(&self.pool, queued.id).await?;
            }
        }
        Ok(taken)
    }

    /// Returns whether the message is finished with, sent or not.
    async fn send(&self, id: i64, attempt: i32, email: &Email) -> bool {
        let message = match self.compose(email) {
            Ok(message) => message,
            Err(error) => {
                tracing::error!(id, %error, "email cannot be composed; dropped");
                return true;
            }
        };
        match self.transport.send(message).await {
            Ok(_) => {
                tracing::info!(id, "email sent");
                true
            }
            Err(error) if error.is_permanent() || attempt >= MAX_ATTEMPTS => {
                tracing::error!(id, attempt, %error, "email dropped");
                true
            }
            Err(error) => {
                tracing::warn!(id, attempt, %error, "email not sent; will retry");
                false
            }
        }
    }

    fn compose(&self, email: &Email) -> Result<Message, Box<dyn std::error::Error + Send + Sync>> {
        Ok(Message::builder()
            .from(self.from.clone())
            .to(Mailbox::new(None, email.to.parse()?))
            .subject(&email.subject)
            .header(ContentType::TEXT_PLAIN)
            .body(email.body.clone())?)
    }
}
