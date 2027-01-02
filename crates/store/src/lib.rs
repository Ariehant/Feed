//! Object storage: any S3-compatible service.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use bytes::Bytes;
use feed_common::config::{ConfigError, Env};
use reqwest::{Client, Method, RequestBuilder, StatusCode, redirect};
use rusty_s3::{Bucket, Credentials, S3Action, UrlStyle, actions::ListObjectsV2};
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
    #[error("the list of objects is malformed")]
    List,
}

impl From<reqwest::Error> for StoreError {
    fn from(error: reqwest::Error) -> Self {
        // The URL carries a signature, and this ends up in the logs.
        Self::Transport(error.without_url())
    }
}

impl StoreError {
    /// Whether it failed because there is no such object.
    #[must_use]
    pub fn is_missing(&self) -> bool {
        matches!(self, Self::Status(StatusCode::NOT_FOUND))
    }

    fn is_temporary(&self) -> bool {
        match self {
            Self::Transport(_) => true,
            Self::List => false,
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
    /// The bucket that settings with this prefix describe, such as
    /// `FEED_S3_ENDPOINT` for `FEED_S3`.
    ///
    /// # Errors
    /// If a setting is missing or malformed.
    pub fn from_env(env: &Env, prefix: &str) -> Result<Self, ConfigError> {
        let setting = |name| format!("{prefix}_{name}");
        let endpoint: Url = env.required(&setting("ENDPOINT"))?;
        let region: String = env.required(&setting("REGION"))?;
        let name: String = env.required(&setting("BUCKET"))?;
        let key: String = env.required(&setting("ACCESS_KEY_ID"))?;
        let secret = env.secret(&setting("SECRET_ACCESS_KEY"))?;
        let invalid = |reason: String| ConfigError::Invalid {
            key: setting("ENDPOINT"),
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
            encryption: env.optional(&setting("SSE"))?,
        })))))
    }

    /// Keeps everything in memory, for tests.
    #[must_use]
    pub fn in_memory() -> Self {
        Self(Arc::new(Backend::Memory(Mutex::default())))
    }

    /// Writes an object, in place of the one that had this name.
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

    /// The names of all objects that start with `prefix`, in order.
    ///
    /// # Errors
    /// If the service is unavailable or refuses.
    pub async fn list(&self, prefix: &str) -> Result<Vec<String>, StoreError> {
        match &*self.0 {
            Backend::S3(s3) => s3.list(prefix).await,
            Backend::Memory(objects) => {
                let objects = objects.lock().unwrap_or_else(PoisonError::into_inner);
                let mut keys: Vec<String> = objects
                    .keys()
                    .filter(|key| key.starts_with(prefix))
                    .cloned()
                    .collect();
                keys.sort_unstable();
                Ok(keys)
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
    async fn list(&self, prefix: &str) -> Result<Vec<String>, StoreError> {
        let mut keys = Vec::new();
        let mut next: Option<String> = None;
        loop {
            let body = answer(|| {
                let mut action = self.bucket.list_objects_v2(Some(&self.credentials));
                action.with_prefix(prefix);
                if let Some(token) = &next {
                    action.with_continuation_token(token);
                }
                self.client.get(action.sign(SIGNATURE_LIFETIME))
            })
            .await?;
            let page = std::str::from_utf8(&body)
                .ok()
                .and_then(|body| ListObjectsV2::parse_response(body).ok())
                .ok_or(StoreError::List)?;
            keys.extend(page.contents.into_iter().map(|object| object.key));
            let more = page.next_continuation_token;
            if more.is_none() {
                return Ok(keys);
            }
            // The same page again would mean doing this for ever.
            if more == next {
                return Err(StoreError::List);
            }
            next = more;
        }
    }

    async fn send(&self, method: Method, key: &str, content: Bytes) -> Result<Bytes, StoreError> {
        answer(|| self.request(&method, key, content.clone())).await
    }

    fn request(&self, method: &Method, key: &str, content: Bytes) -> RequestBuilder {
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
        let request = self.client.request(method.clone(), url).body(content);
        match encryption {
            Some(algorithm) => request.header(SSE_HEADER, algorithm),
            None => request,
        }
    }
}

/// Sends what `request` makes, again after a while if that may help.
async fn answer(request: impl Fn() -> RequestBuilder) -> Result<Bytes, StoreError> {
    let mut pauses = RETRIES.into_iter();
    loop {
        let error = match attempt(request()).await {
            Ok(body) => return Ok(body),
            Err(error) => error,
        };
        match pauses.next() {
            Some(pause) if error.is_temporary() => sleep(pause).await,
            _ => return Err(error),
        }
    }
}

async fn attempt(request: RequestBuilder) -> Result<Bytes, StoreError> {
    let response = request.send().await?;
    if !response.status().is_success() {
        return Err(StoreError::Status(response.status()));
    }
    Ok(response.bytes().await?)
}

/// Whether an object is what its name says: names of originals have a hash of them.
#[must_use]
pub fn is_intact(key: &str, content: &[u8]) -> bool {
    let name = key.rsplit('/').next().unwrap_or_default();
    let hash = name.split('.').next().unwrap_or_default();
    blake3::Hash::from_hex(hash).is_ok_and(|hash| hash == blake3::hash(content))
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

    #[test]
    fn names_tell_whether_the_content_is_intact() {
        let key = raw_key(&blake3::hash(b"x"));
        assert!(is_intact(&key, b"x") && !is_intact(&key, b"y"));
        let warc = format!("warc/2027/01/02/{}.warc.gz", blake3::hash(b"x"));
        assert!(is_intact(&warc, b"x") && !is_intact(&warc, b"y"));
        assert!(!is_intact("raw/ab/other", b"x"));
    }

    #[tokio::test]
    async fn errors_do_not_reveal_signatures() {
        let (store, _) = answering(&[]).await;
        let error = store.put("k", "content".into()).await.unwrap_err();
        let shown = format!("{error} {error:?}");
        assert!(!shown.contains("X-Amz"), "{shown}");
    }
}
