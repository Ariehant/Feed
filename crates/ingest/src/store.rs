//! Object storage for originals. Objects are never changed, only deleted.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use bytes::Bytes;
use feed_common::config::{ConfigError, Env};
use reqwest::{Client, Method, StatusCode, redirect};
use rusty_s3::{Bucket, Credentials, S3Action, UrlStyle};
use secrecy::ExposeSecret;
use tokio::time::sleep;
use url::Url;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const TIMEOUT: Duration = Duration::from_secs(30);
/// Pauses before each further attempt. Together with the timeouts this stays
/// below the deadline of a poll.
const RETRIES: [Duration; 2] = [Duration::from_millis(500), Duration::from_secs(3)];
/// How long a signed request is valid. Allows for clocks that differ a little.
const SIGNATURE_LIFETIME: Duration = Duration::from_secs(300);
const SSE_HEADER: &str = "x-amz-server-side-encryption";

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("status {0}")]
    Status(StatusCode),
    #[error(transparent)]
    Transport(reqwest::Error),
}

impl From<reqwest::Error> for StoreError {
    fn from(error: reqwest::Error) -> Self {
        // The URL carries a signature, and this ends up in the logs.
        Self::Transport(error.without_url())
    }
}

impl StoreError {
    fn is_temporary(&self) -> bool {
        match self {
            Self::Transport(_) => true,
            Self::Status(status) => {
                status.is_server_error() || *status == StatusCode::TOO_MANY_REQUESTS
            }
        }
    }
}

#[derive(Clone)]
pub struct Store(Arc<Backend>);

enum Backend {
    S3(Box<S3>),
    Memory(Mutex<HashMap<String, Bytes>>),
}

struct S3 {
    client: Client,
    bucket: Bucket,
    credentials: Credentials,
    /// Asks the service to encrypt at rest, for example with `AES256`.
    encryption: Option<String>,
}

impl Store {
    /// Any S3-compatible service, from the `FEED_S3_*` settings.
    ///
    /// # Errors
    /// If a setting is missing or malformed.
    pub fn from_env(env: &Env) -> Result<Self, ConfigError> {
        let endpoint: Url = env.required("FEED_S3_ENDPOINT")?;
        let region: String = env.required("FEED_S3_REGION")?;
        let name: String = env.required("FEED_S3_BUCKET")?;
        let key: String = env.required("FEED_S3_ACCESS_KEY_ID")?;
        let secret = env.secret("FEED_S3_SECRET_ACCESS_KEY")?;
        let invalid = |reason: String| ConfigError::Invalid {
            key: "FEED_S3_ENDPOINT".to_owned(),
            reason,
        };
        let client = Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(TIMEOUT)
            .redirect(redirect::Policy::none())
            .build()
            .map_err(|error| invalid(error.to_string()))?;
        Ok(Self(Arc::new(Backend::S3(Box::new(S3 {
            client,
            bucket: Bucket::new(endpoint, UrlStyle::Path, name, region)
                .map_err(|error| invalid(error.to_string()))?,
            credentials: Credentials::new(key, secret.expose_secret()),
            encryption: env.optional("FEED_S3_SSE")?,
        })))))
    }

    /// Keeps everything in memory, for tests.
    #[must_use]
    pub fn in_memory() -> Self {
        Self(Arc::new(Backend::Memory(Mutex::default())))
    }

    /// Writes an object. Keys contain a hash of the content, so writing one
    /// again changes nothing.
    ///
    /// # Errors
    /// If the service is unavailable or refuses.
    pub async fn put(&self, key: &str, content: Bytes) -> Result<(), StoreError> {
        match &*self.0 {
            Backend::S3(s3) => s3.send(Method::PUT, key, content).await.map(drop),
            Backend::Memory(objects) => {
                let mut objects = objects.lock().unwrap_or_else(PoisonError::into_inner);
                objects.insert(key.to_owned(), content);
                Ok(())
            }
        }
    }

    /// Deletes an object, if it exists.
    ///
    /// # Errors
    /// If the service is unavailable or refuses.
    pub async fn delete(&self, key: &str) -> Result<(), StoreError> {
        match &*self.0 {
            Backend::S3(s3) => match s3.send(Method::DELETE, key, Bytes::new()).await {
                Err(StoreError::Status(StatusCode::NOT_FOUND)) => Ok(()),
                result => result.map(drop),
            },
            Backend::Memory(objects) => {
                let mut objects = objects.lock().unwrap_or_else(PoisonError::into_inner);
                objects.remove(key);
                Ok(())
            }
        }
    }

    /// # Errors
    /// If the object does not exist or the service is unavailable.
    pub async fn get(&self, key: &str) -> Result<Bytes, StoreError> {
        match &*self.0 {
            Backend::S3(s3) => s3.send(Method::GET, key, Bytes::new()).await,
            Backend::Memory(objects) => {
                let objects = objects.lock().unwrap_or_else(PoisonError::into_inner);
                let found = objects.get(key).cloned();
                found.ok_or(StoreError::Status(StatusCode::NOT_FOUND))
            }
        }
    }
}

impl S3 {
    async fn send(&self, method: Method, key: &str, content: Bytes) -> Result<Bytes, StoreError> {
        let mut pauses = RETRIES.into_iter();
        loop {
            let error = match self.attempt(&method, key, content.clone()).await {
                Ok(body) => return Ok(body),
                Err(error) => error,
            };
            match pauses.next() {
                Some(pause) if error.is_temporary() => sleep(pause).await,
                _ => return Err(error),
            }
        }
    }

    async fn attempt(
        &self,
        method: &Method,
        key: &str,
        content: Bytes,
    ) -> Result<Bytes, StoreError> {
        let credentials = Some(&self.credentials);
        let mut encryption = None;
        let url = if method == Method::PUT {
            let mut action = self.bucket.put_object(credentials, key);
            encryption = self.encryption.as_deref();
            if let Some(algorithm) = encryption {
                action.headers_mut().insert(SSE_HEADER, algorithm);
            }
            action.sign(SIGNATURE_LIFETIME)
        } else if method == Method::DELETE {
            self.bucket
                .delete_object(credentials, key)
                .sign(SIGNATURE_LIFETIME)
        } else {
            self.bucket
                .get_object(credentials, key)
                .sign(SIGNATURE_LIFETIME)
        };
        let mut request = self.client.request(method.clone(), url).body(content);
        if let Some(algorithm) = encryption {
            request = request.header(SSE_HEADER, algorithm);
        }
        let response = request.send().await?;
        if !response.status().is_success() {
            return Err(StoreError::Status(response.status()));
        }
        Ok(response.bytes().await?)
    }
}

/// The key of an entry's original content.
#[must_use]
pub fn raw_key(hash: &blake3::Hash) -> String {
    let hex = hash.to_hex();
    format!("raw/{}/{hex}", &hex[..2])
}

#[cfg(test)]
mod tests {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    use super::*;

    /// A store whose service gives these answers in turn, and what it was asked.
    async fn answering(statuses: &'static [u16]) -> (Store, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let log = requests.clone();
        tokio::spawn(async move {
            for status in statuses {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                // Only a DELETE ends without a body.
                let end = |request: &[u8]| {
                    let deletes = request.starts_with(b"DELETE");
                    request.ends_with(if deletes { b"\r\n\r\n" } else { b"content" })
                };
                while !end(&request) {
                    stream.read_buf(&mut request).await.unwrap();
                }
                log.lock()
                    .unwrap()
                    .push(String::from_utf8(request).unwrap());
                let reply = format!(
                    "HTTP/1.1 {status} X\r\nconnection: close\r\ncontent-length: 0\r\n\r\n"
                );
                stream.write_all(reply.as_bytes()).await.unwrap();
            }
        });
        let store = Store(Arc::new(Backend::S3(Box::new(S3 {
            client: Client::builder().no_proxy().build().unwrap(),
            bucket: Bucket::new(endpoint.parse().unwrap(), UrlStyle::Path, "b", "r").unwrap(),
            credentials: Credentials::new("id", "very-secret"),
            encryption: Some("AES256".to_owned()),
        }))));
        (store, requests)
    }

    #[tokio::test]
    async fn encryption_is_requested_and_signed() {
        let (store, requests) = answering(&[200]).await;
        store.put("raw/ab/cd", "content".into()).await.unwrap();
        let request = requests.lock().unwrap().remove(0);
        assert!(request.starts_with("PUT /b/raw/ab/cd?"), "{request}");
        assert!(request.contains("x-amz-server-side-encryption: AES256\r\n"));
        let signed = "X-Amz-SignedHeaders=host%3Bx-amz-server-side-encryption&";
        assert!(request.contains(signed), "{request}");
        assert!(!request.contains("very-secret"));
    }

    #[tokio::test]
    async fn only_temporary_failures_are_retried() {
        let (store, requests) = answering(&[503, 200]).await;
        store.put("k", "content".into()).await.unwrap();
        assert_eq!(requests.lock().unwrap().len(), 2);

        let (store, requests) = answering(&[403, 200]).await;
        let error = store.put("k", "content".into()).await.unwrap_err();
        assert_eq!(error.to_string(), "status 403 Forbidden");
        assert_eq!(requests.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn deleting_twice_is_no_failure() {
        let (store, requests) = answering(&[204, 404, 403]).await;
        store.delete("raw/ab/cd").await.unwrap();
        store.delete("raw/ab/cd").await.unwrap();
        assert!(store.delete("raw/ab/cd").await.is_err());
        let request = requests.lock().unwrap().remove(0);
        assert!(request.starts_with("DELETE /b/raw/ab/cd?"), "{request}");
    }

    #[tokio::test]
    async fn errors_do_not_reveal_signatures() {
        let (store, _) = answering(&[]).await;
        let error = store.put("k", "content".into()).await.unwrap_err();
        let shown = format!("{error} {error:?}");
        assert!(!shown.contains("X-Amz"), "{shown}");
    }
}
