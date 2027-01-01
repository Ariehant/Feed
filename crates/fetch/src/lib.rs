//! Fetches untrusted URLs: public addresses only, few redirects, capped size.

mod guard;

use std::{
    io::{self, Write},
    num::NonZeroU32,
    sync::Arc,
    time::{Duration, Instant},
};

use bytes::Bytes;
use flate2::write::MultiGzDecoder;
use governor::{DefaultDirectRateLimiter, Quota, RateLimiter};
use guard::{ResolveError, Resolver};
use reqwest::{
    Client, ClientBuilder, StatusCode,
    header::{self, HeaderMap, HeaderValue},
    redirect,
};
use time::OffsetDateTime;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use url::Url;

pub use guard::{Reach, UrlError, is_public, parse_url};

/// Applies to what is received and, separately, to what it decompresses to.
pub const MAX_BODY: usize = 8 * 1024 * 1024;
const MAX_REDIRECTS: usize = 5;
/// For one fetch, redirects included.
const DEADLINE: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// A large body has to arrive within this time once it has its permit, not
/// counting what our own limits take. Otherwise two slow servers could keep
/// everybody else's large feeds waiting.
const LARGE_DEADLINE: Duration = Duration::from_secs(10);

/// Bodies up to this size are read freely. For anything larger a fetch must
/// hold one of a few permits, so many large feeds cannot exhaust memory. The
/// permit is held until the response is dropped.
const SMALL_BODY: usize = 512 * 1024;
const LARGE_BODIES: usize = 2;

/// Feeds are served under all of these. HTML is left out on purpose.
const CONTENT_TYPES: [&str; 9] = [
    "application/atom+xml",
    "application/feed+json",
    "application/json",
    "application/rdf+xml",
    "application/rss+xml",
    "application/x-rss+xml",
    "application/xml",
    "text/plain",
    "text/xml",
];

#[derive(Debug, thiserror::Error)]
pub enum FetchError {
    #[error(transparent)]
    Url(#[from] UrlError),
    #[error("the host name does not resolve")]
    Dns,
    #[error("the host name resolves to a private or reserved address")]
    Blocked,
    #[error("too many redirects")]
    Redirects,
    #[error("the redirect has no usable target")]
    RedirectTarget,
    #[error("redirected from https to http")]
    Downgrade,
    #[error("the server answered {status}")]
    Status {
        status: u16,
        retry_after: Option<Duration>,
    },
    #[error("the content type is not one used for feeds")]
    ContentType,
    #[error("the response is larger than {MAX_BODY} bytes")]
    TooLarge,
    #[error("the response has an unsupported or broken encoding")]
    Encoding,
    #[error("timed out")]
    Timeout,
    #[error("connection failed: {0}")]
    Transport(#[source] reqwest::Error),
}

impl From<reqwest::Error> for FetchError {
    fn from(error: reqwest::Error) -> Self {
        let mut source = std::error::Error::source(&error);
        while let Some(cause) = source {
            match cause.downcast_ref::<ResolveError>() {
                Some(ResolveError::Dns) => return Self::Dns,
                Some(ResolveError::Blocked) => return Self::Blocked,
                None => source = cause.source(),
            }
        }
        // The URL may hold a private token, and this ends up in the logs.
        if error.is_timeout() {
            Self::Timeout
        } else {
            Self::Transport(error.without_url())
        }
    }
}

/// What the server told us last time, for a conditional request.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Validators {
    pub etag: Option<String>,
    pub last_modified: Option<String>,
}

/// A successful response.
pub struct Fetched {
    /// After redirects. Relative links in the body are relative to this.
    pub url: Url,
    pub status: u16,
    pub headers: HeaderMap,
    /// Decompressed.
    pub body: Bytes,
    pub at: OffsetDateTime,
    pub validators: Validators,
    /// Present if the body is large. Keeps other large ones waiting.
    pub permit: Option<OwnedSemaphorePermit>,
}

pub enum Outcome {
    NotModified,
    Fetched(Box<Fetched>),
}

/// A client that connects only to addresses within `reach` and follows no
/// redirects. Address literals bypass name resolution, so check those with
/// [`Reach::allows_literal`].
pub fn guarded(reach: Reach) -> ClientBuilder {
    builder(Resolver::system(reach))
}

/// Resolves only the given names, to the given addresses, **unchecked**.
#[cfg(feature = "testing")]
pub fn unguarded(
    lookup: impl Fn(&str) -> Option<std::net::SocketAddr> + Send + Sync + 'static,
) -> ClientBuilder {
    builder(Resolver {
        lookup: Arc::new(move |name| {
            let found = lookup(&name).into_iter().collect();
            Box::pin(async move { Ok(found) })
        }),
        allows: |_| true,
    })
}

fn builder(resolver: Resolver) -> ClientBuilder {
    Client::builder()
        .dns_resolver(resolver)
        // A proxy would resolve names itself, out of the guard's sight.
        .no_proxy()
        .redirect(redirect::Policy::none())
}

/// Shared by all fetches of a process, so its limits apply to their sum.
pub struct Fetcher {
    client: Client,
    egress: DefaultDirectRateLimiter,
    egress_burst: NonZeroU32,
    large_bodies: Arc<Semaphore>,
}

impl Fetcher {
    /// `user_agent` should name a contact URL. `egress` limits the bytes
    /// received per second.
    ///
    /// # Errors
    /// If the user agent is not a valid header value, or TLS cannot be set up.
    pub fn new(user_agent: &str, egress: NonZeroU32) -> Result<Self, reqwest::Error> {
        Self::with_builder(user_agent, egress, guarded(Reach::Public))
    }

    /// Resolves only the given names, to the given addresses, **unchecked**.
    ///
    /// # Panics
    /// If the client cannot be built.
    #[cfg(feature = "testing")]
    #[must_use]
    pub fn for_tests(
        lookup: impl Fn(&str) -> Option<std::net::SocketAddr> + Send + Sync + 'static,
    ) -> Self {
        #[expect(clippy::expect_used, reason = "test support")]
        Self::with_builder("feed-test", NonZeroU32::MAX, unguarded(lookup))
            .expect("static settings")
    }

    fn with_builder(
        user_agent: &str,
        egress: NonZeroU32,
        builder: ClientBuilder,
    ) -> Result<Self, reqwest::Error> {
        // Redirects are followed below, where each target is checked.
        let client = builder
            .user_agent(user_agent)
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(DEADLINE)
            .pool_max_idle_per_host(0)
            .build()?;
        Ok(Self {
            client,
            egress: RateLimiter::direct(Quota::per_second(egress)),
            egress_burst: egress,
            large_bodies: Arc::new(Semaphore::new(LARGE_BODIES)),
        })
    }

    /// Fetches `url`, unless it is unchanged according to `validators`.
    ///
    /// # Errors
    /// If the URL may not be fetched, or the server does not deliver a feed.
    pub async fn fetch(&self, url: Url, validators: &Validators) -> Result<Outcome, FetchError> {
        tokio::time::timeout(DEADLINE, self.follow(url, validators))
            .await
            .map_err(|_| FetchError::Timeout)?
    }

    async fn follow(&self, mut url: Url, validators: &Validators) -> Result<Outcome, FetchError> {
        for _ in 0..=MAX_REDIRECTS {
            guard::check_url(&url)?;
            let mut request = self
                .client
                .get(url.clone())
                .header(header::ACCEPT, CONTENT_TYPES.join(", "))
                .header(header::ACCEPT_ENCODING, "gzip");
            if let Some(etag) = &validators.etag {
                request = request.header(header::IF_NONE_MATCH, etag);
            }
            if let Some(date) = &validators.last_modified {
                request = request.header(header::IF_MODIFIED_SINCE, date);
            }
            let response = request.send().await?;
            let status = response.status();
            match status {
                StatusCode::OK => return self.read(url, response).await,
                StatusCode::NOT_MODIFIED if *validators != Validators::default() => {
                    return Ok(Outcome::NotModified);
                }
                StatusCode::MOVED_PERMANENTLY
                | StatusCode::FOUND
                | StatusCode::SEE_OTHER
                | StatusCode::TEMPORARY_REDIRECT
                | StatusCode::PERMANENT_REDIRECT => {
                    let target = text(response.headers(), &header::LOCATION);
                    url = redirect_target(&url, target.as_deref())?;
                }
                _ => {
                    return Err(FetchError::Status {
                        status: status.as_u16(),
                        retry_after: text(response.headers(), &header::RETRY_AFTER)
                            .and_then(|seconds| seconds.trim().parse().ok())
                            .map(Duration::from_secs),
                    });
                }
            }
        }
        Err(FetchError::Redirects)
    }

    async fn read(&self, url: Url, mut response: reqwest::Response) -> Result<Outcome, FetchError> {
        let headers = std::mem::take(response.headers_mut());
        let content_type = text(&headers, &header::CONTENT_TYPE).unwrap_or_default();
        let essence = content_type.split(';').next().unwrap_or_default().trim();
        if !CONTENT_TYPES
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(essence))
        {
            return Err(FetchError::ContentType);
        }
        let mut body = match headers.get(header::CONTENT_ENCODING) {
            None => Body::Plain(Capped::default()),
            Some(value) if value.as_bytes().eq_ignore_ascii_case(b"identity") => {
                Body::Plain(Capped::default())
            }
            Some(value) if value.as_bytes().eq_ignore_ascii_case(b"gzip") => {
                Body::Gzip(Box::new(MultiGzDecoder::new(Capped::default())))
            }
            Some(_) => return Err(FetchError::Encoding),
        };

        let mut received = 0;
        let mut permit = None;
        let mut left = LARGE_DEADLINE;
        loop {
            let chunk = if permit.is_none() {
                response.chunk().await?
            } else {
                let since = Instant::now();
                let chunk = tokio::time::timeout(left, response.chunk())
                    .await
                    .map_err(|_| FetchError::Timeout)??;
                left = left.saturating_sub(since.elapsed());
                chunk
            };
            let Some(chunk) = chunk else { break };
            received += chunk.len();
            if received > MAX_BODY {
                return Err(FetchError::TooLarge);
            }
            self.charge(chunk.len()).await;
            // In pieces, so that what one step can inflate to stays small.
            for piece in chunk.chunks(1024) {
                if permit.is_none() && body.len() > SMALL_BODY {
                    permit = self.large_bodies.clone().acquire_owned().await.ok();
                }
                body.write(piece)?;
            }
        }
        let validators = Validators {
            etag: text(&headers, &header::ETAG),
            last_modified: text(&headers, &header::LAST_MODIFIED),
        };
        Ok(Outcome::Fetched(Box::new(Fetched {
            url,
            status: StatusCode::OK.as_u16(),
            headers,
            body: body.finish()?.into(),
            at: OffsetDateTime::now_utc(),
            validators,
            permit,
        })))
    }

    /// Waits until the global budget covers `bytes`.
    async fn charge(&self, bytes: usize) {
        let mut left = u32::try_from(bytes).unwrap_or(u32::MAX);
        while let Some(due) = NonZeroU32::new(left.min(self.egress_burst.get())) {
            // Cannot fail: `due` never exceeds the burst size.
            let _ = self.egress.until_n_ready(due).await;
            left -= due.get();
        }
    }
}

/// Where a redirect leads. The result is still to be checked.
fn redirect_target(from: &Url, location: Option<&str>) -> Result<Url, FetchError> {
    let target = location
        .and_then(|location| from.join(location).ok())
        .ok_or(FetchError::RedirectTarget)?;
    if from.scheme() == "https" && target.scheme() == "http" {
        return Err(FetchError::Downgrade);
    }
    Ok(target)
}

fn text(headers: &HeaderMap, name: &header::HeaderName) -> Option<String> {
    let value = headers.get(name).map(HeaderValue::to_str)?.ok()?;
    // Stored and sent back, so it must not be arbitrarily long.
    (value.len() <= 2048).then(|| value.to_owned())
}

/// Collects up to [`MAX_BODY`] bytes and fails beyond that.
#[derive(Default)]
struct Capped {
    bytes: Vec<u8>,
    overflowed: bool,
}

impl Write for Capped {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.bytes.len() + data.len() > MAX_BODY {
            self.overflowed = true;
            return Err(io::Error::other("body too large"));
        }
        self.bytes.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

enum Body {
    Plain(Capped),
    Gzip(Box<MultiGzDecoder<Capped>>),
}

impl Body {
    fn sink(&self) -> &Capped {
        match self {
            Self::Plain(sink) => sink,
            Self::Gzip(decoder) => decoder.get_ref(),
        }
    }

    fn len(&self) -> usize {
        self.sink().bytes.len()
    }

    fn write(&mut self, data: &[u8]) -> Result<(), FetchError> {
        let written = match self {
            Self::Plain(sink) => sink.write_all(data),
            Self::Gzip(decoder) => decoder.write_all(data),
        };
        written.map_err(|_| self.failure())
    }

    fn failure(&self) -> FetchError {
        if self.sink().overflowed {
            FetchError::TooLarge
        } else {
            FetchError::Encoding
        }
    }

    fn finish(mut self) -> Result<Vec<u8>, FetchError> {
        if let Self::Gzip(decoder) = &mut self
            && decoder.try_finish().is_err()
        {
            return Err(self.failure());
        }
        Ok(match self {
            Self::Plain(sink) => sink.bytes,
            Self::Gzip(mut decoder) => std::mem::take(&mut decoder.get_mut().bytes),
        })
    }
}

#[cfg(test)]
mod tests;
