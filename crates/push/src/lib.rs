//! Notifications: P1 items at once, P2 in a daily and P3 in a weekly digest.
//!
//! The database decides what is due and queues it (`app.queue_pushes`). What is
//! queued names a tenant, a channel and items. Text and addresses are looked up
//! at the last moment, so a notification never shows what was deleted or
//! archived since, nor goes to a channel that was removed.

mod notice;
pub mod settings;
mod worker;

use std::fmt;

use feed_common::config::{ConfigError, Env};
use feed_crypto::Purpose;
use feed_fetch::Reach;
use serde::{Deserialize, Serialize};
use url::Url;

pub use worker::Pusher;

const PUBLIC_NTFY: &str = "https://ntfy.sh/";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[serde(rename_all = "lowercase")]
#[sqlx(type_name = "text", rename_all = "lowercase")]
pub enum Channel {
    Ntfy,
    Webhook,
    Email,
}

impl Channel {
    fn purpose(self) -> Purpose {
        match self {
            Self::Webhook => Purpose::PushWebhook,
            Self::Ntfy | Self::Email => Purpose::PushTopic,
        }
    }
}

impl fmt::Display for Channel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Ntfy => "ntfy",
            Self::Webhook => "webhook",
            Self::Email => "email",
        })
    }
}

/// Where a tenant's own webhook is.
#[derive(Serialize, Deserialize)]
struct Webhook {
    url: String,
    /// Signs what is sent.
    secret: String,
}

/// The ntfy server that all tenants' topics are on. Chosen by the operator.
#[derive(Clone, Debug)]
pub struct NtfyServer(Url);

impl NtfyServer {
    /// # Errors
    /// If `FEED_NTFY_URL` is not a usable URL. A topic is as good as a password,
    /// so without TLS the server has to be on a private network.
    pub fn from_env(env: &Env) -> Result<Self, ConfigError> {
        const KEY: &str = "FEED_NTFY_URL";
        let url = match env.optional::<Url>(KEY)? {
            Some(url) => url,
            None => PUBLIC_NTFY
                .parse()
                .map_err(|error: url::ParseError| invalid(KEY, error.to_string()))?,
        };
        let server = Self(url);
        // ntfy does not work below a path.
        if server.0.path() != "/" || server.0.query().is_some() || server.0.fragment().is_some() {
            return Err(invalid(KEY, "expected https://host/".to_owned()));
        }
        if !matches!(server.0.scheme(), "http" | "https")
            || !server.reach().allows_literal(&server.0)
        {
            return Err(invalid(KEY, "expected https, or a private host".to_owned()));
        }
        Ok(server)
    }

    fn reach(&self) -> Reach {
        if self.0.scheme() == "https" {
            Reach::Anywhere
        } else {
            Reach::Private
        }
    }

    /// Where a browser shows the topic.
    #[must_use]
    pub fn page(&self, topic: &str) -> String {
        format!("{}{topic}", self.0)
    }

    /// Makes the Android app subscribe to the topic.
    #[must_use]
    pub fn app_link(&self, topic: &str) -> String {
        let host = &self.0[url::Position::BeforeHost..url::Position::AfterPort];
        let insecure = if self.0.scheme() == "http" {
            "&secure=false"
        } else {
            ""
        };
        format!("ntfy://{host}/{topic}?display=Feed{insecure}")
    }

    /// As one enters it in the app.
    #[must_use]
    pub fn host(&self) -> String {
        self.0.as_str().trim_end_matches('/').to_owned()
    }
}

fn invalid(key: &str, reason: String) -> ConfigError {
    ConfigError::Invalid {
        key: key.to_owned(),
        reason,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server(url: &'static str) -> Result<NtfyServer, ConfigError> {
        NtfyServer::from_env(&Env::from_fn(move |_| Some(url.to_owned())))
    }

    #[test]
    fn links_lead_to_the_topic() {
        let public = NtfyServer::from_env(&Env::from_fn(|_| None)).unwrap();
        assert_eq!(public.page("feed-x"), "https://ntfy.sh/feed-x");
        assert_eq!(
            public.app_link("feed-x"),
            "ntfy://ntfy.sh/feed-x?display=Feed"
        );
        assert_eq!(public.host(), "https://ntfy.sh");
        let own = server("http://ntfy.internal:8080").unwrap();
        assert_eq!(
            own.app_link("feed-x"),
            "ntfy://ntfy.internal:8080/feed-x?display=Feed&secure=false"
        );
    }

    #[test]
    fn topics_do_not_cross_the_internet_in_the_clear() {
        assert_eq!(server("http://10.0.0.5/").unwrap().reach(), Reach::Private);
        assert_eq!(server("https://1.1.1.1/").unwrap().reach(), Reach::Anywhere);
        for url in [
            "http://1.1.1.1/",
            "ftp://ntfy.sh/",
            "https://ntfy.sh/topic",
            "https://ntfy.sh/?a=b",
        ] {
            assert!(server(url).is_err(), "{url}");
        }
    }
}
