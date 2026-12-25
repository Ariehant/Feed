//! Asks a model behind an `OpenAI`-compatible endpoint. No tools are offered.

use std::time::Duration;

use feed_common::config::{ConfigError, Env};
use feed_fetch::{Reach, UrlError};
use reqwest::{Certificate, Client, ClientBuilder, Identity, StatusCode};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use serde_json::{Value, json};
use url::Url;

use crate::{
    prompt::{Article, OVERHEAD_TOKENS, messages, schema},
    verdict::{self, Invalid, Verdict},
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const TIMEOUT: Duration = Duration::from_secs(120);
/// An answer takes a few hundred tokens. More is allowed for models that think.
const DEFAULT_MAX_TOKENS: u32 = 1024;
const MAX_RESPONSE: usize = 256 * 1024;
/// What an item is about shows early. More would only cost time.
const MAX_BODY_CHARS: usize = 24_000;
/// Assumed for tenants' own models.
const OWN_CONTEXT_TOKENS: u32 = 8192;

/// A model and how to reach it.
pub struct Model {
    client: Client,
    url: Url,
    name: String,
    key: Option<SecretString>,
    /// Whether the server can enforce a JSON Schema, or only JSON as such.
    json_schema: bool,
    max_tokens: u32,
    body_chars: usize,
}

/// Why there is no verdict.
#[derive(Debug)]
pub enum AskError {
    /// There was no answer, which says nothing about the item. The text is a
    /// code that tells a tenant what is wrong with their model.
    Unreachable(String),
    /// There was one, but not a usable one. Another try may go better.
    Answer(Invalid),
    /// The server did not like the question, perhaps because of its length.
    Question(StatusCode),
}

#[derive(Deserialize)]
struct Completion {
    choices: Vec<Choice>,
}

#[derive(Deserialize)]
struct Choice {
    message: Message,
}

#[derive(Deserialize)]
struct Message {
    content: Option<String>,
}

impl Model {
    /// The operator's model, from the `FEED_MODEL_*` settings. `None` if there
    /// is no endpoint. It must have a private address, or be reached with a
    /// client certificate.
    ///
    /// # Errors
    /// If a setting is missing or malformed, or the endpoint is public.
    pub fn from_env(env: &Env) -> Result<Option<Self>, ConfigError> {
        let Some(endpoint) = env.optional::<Url>("FEED_MODEL_ENDPOINT")? else {
            return Ok(None);
        };
        let invalid = |key: &str, reason: String| ConfigError::Invalid {
            key: key.to_owned(),
            reason,
        };
        let certificate = env.optional_secret("FEED_MODEL_CLIENT_CERT")?;
        let reach = if certificate.is_some() {
            Reach::Anywhere
        } else {
            Reach::Private
        };
        if !reach.allows_literal(&endpoint) {
            let reason = "a public address needs FEED_MODEL_CLIENT_CERT_FILE";
            return Err(invalid("FEED_MODEL_ENDPOINT", reason.to_owned()));
        }
        let mut builder = feed_fetch::guarded(reach);
        if let Some(pem) = certificate {
            let identity = Identity::from_pem(pem.expose_secret().as_bytes())
                .map_err(|error| invalid("FEED_MODEL_CLIENT_CERT_FILE", error.to_string()))?;
            builder = builder.identity(identity).https_only(true);
        }
        if let Some(pem) = env.optional_secret("FEED_MODEL_CA")? {
            let roots = Certificate::from_pem_bundle(pem.expose_secret().as_bytes())
                .map_err(|error| invalid("FEED_MODEL_CA_FILE", error.to_string()))?;
            builder = builder.tls_certs_only(roots);
        }
        let json_schema = match env
            .optional::<String>("FEED_MODEL_RESPONSE_FORMAT")?
            .as_deref()
        {
            None | Some("json_schema") => true,
            Some("json_object") => false,
            Some(_) => {
                let reason = "expected json_schema or json_object";
                return Err(invalid("FEED_MODEL_RESPONSE_FORMAT", reason.to_owned()));
            }
        };
        let context: u32 = env.required("FEED_MODEL_CONTEXT_TOKENS")?;
        let max_tokens = env
            .optional("FEED_MODEL_MAX_TOKENS")?
            .unwrap_or(DEFAULT_MAX_TOKENS);
        let body_chars = body_chars(context, max_tokens).ok_or_else(|| {
            let reason = format!("leaves no room for an item and {max_tokens} tokens of answer");
            invalid("FEED_MODEL_CONTEXT_TOKENS", reason)
        })?;
        Ok(Some(Self {
            client: client(builder)
                .map_err(|error| invalid("FEED_MODEL_ENDPOINT", error.to_string()))?,
            url: completions(endpoint)
                .map_err(|error| invalid("FEED_MODEL_ENDPOINT", error.to_string()))?,
            name: env.required("FEED_MODEL_NAME")?,
            key: env.optional_secret("FEED_MODEL_API_KEY")?,
            json_schema,
            max_tokens,
            body_chars,
        }))
    }

    /// A tenant's own model. `client` must be one that reaches only public
    /// addresses, over TLS.
    pub(crate) fn own(
        client: Client,
        endpoint: &str,
        name: String,
        key: SecretString,
    ) -> Result<Self, UrlError> {
        Ok(Self {
            client,
            url: completions(feed_fetch::parse_url(endpoint)?)?,
            name,
            key: Some(key),
            json_schema: false,
            max_tokens: DEFAULT_MAX_TOKENS,
            body_chars: body_chars(OWN_CONTEXT_TOKENS, DEFAULT_MAX_TOKENS).unwrap_or_default(),
        })
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Classifies one item. Later attempts, counted from 1, send less of it.
    ///
    /// # Errors
    /// If there is no usable answer.
    pub async fn classify(&self, article: &Article, attempt: u32) -> Result<Verdict, AskError> {
        let article = article.shortened(self.body_chars >> attempt.saturating_sub(1).min(8));
        let answer = self.ask(&article).await?;
        verdict::parse(&answer, &article).map_err(AskError::Answer)
    }

    /// The answer as it came.
    ///
    /// # Errors
    /// If there is none.
    pub async fn ask(&self, article: &Article) -> Result<String, AskError> {
        let marker =
            getrandom::u64().map_err(|_| AskError::Unreachable("no_randomness".to_owned()))?;
        let mut request = self
            .client
            .post(self.url.clone())
            .json(&self.request(article, marker));
        if let Some(key) = &self.key {
            request = request.bearer_auth(key.expose_secret());
        }
        let mut response = request.send().await.map_err(|error| unreachable(&error))?;
        match response.status() {
            StatusCode::OK => {}
            status @ (StatusCode::BAD_REQUEST
            | StatusCode::PAYLOAD_TOO_LARGE
            | StatusCode::UNPROCESSABLE_ENTITY) => return Err(AskError::Question(status)),
            status => return Err(AskError::Unreachable(format!("http_{}", status.as_u16()))),
        }
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|error| unreachable(&error))?
        {
            if body.len() + chunk.len() > MAX_RESPONSE {
                return Err(AskError::Answer(Invalid::Format));
            }
            body.extend_from_slice(&chunk);
        }
        serde_json::from_slice::<Completion>(&body)
            .ok()
            .and_then(|completion| completion.choices.into_iter().next()?.message.content)
            .ok_or(AskError::Answer(Invalid::Format))
    }

    fn request(&self, article: &Article, marker: u64) -> Value {
        let format = if self.json_schema {
            json!({
                "type": "json_schema",
                "json_schema": { "name": "classification", "strict": true, "schema": schema() },
            })
        } else {
            json!({ "type": "json_object" })
        };
        json!({
            "model": self.name,
            "messages": messages(article, marker),
            "response_format": format,
            "temperature": 0,
            "max_tokens": self.max_tokens,
            "stream": false,
        })
    }
}

/// Says no more than what the operator or tenant can act on. The error itself
/// would name the endpoint, or tell whether an internal name exists.
fn unreachable(error: &reqwest::Error) -> AskError {
    AskError::Unreachable(
        if error.is_timeout() {
            "timeout"
        } else {
            "unreachable"
        }
        .to_owned(),
    )
}

pub(crate) fn client(builder: ClientBuilder) -> Result<Client, reqwest::Error> {
    builder
        .user_agent("feed")
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(TIMEOUT)
        .build()
}

/// `https://host/v1` becomes `https://host/v1/chat/completions`.
fn completions(mut endpoint: Url) -> Result<Url, UrlError> {
    if !matches!(endpoint.scheme(), "http" | "https") {
        return Err(UrlError::Scheme);
    }
    endpoint.set_query(None);
    endpoint
        .path_segments_mut()
        .map_err(|()| UrlError::Invalid)?
        .pop_if_empty()
        .extend(["chat", "completions"]);
    Ok(endpoint)
}

/// How much of an item fits. Two characters per token is little for prose, but
/// feeds also carry code, hex dumps and other scripts. If it is still too much,
/// the next attempt sends half.
fn body_chars(context: u32, max_tokens: u32) -> Option<usize> {
    let room = context.checked_sub(max_tokens.checked_add(OVERHEAD_TOKENS)?)?;
    let chars = usize::try_from(room).ok()?.saturating_mul(2);
    (chars >= 1000).then_some(chars.min(MAX_BODY_CHARS))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn from_env(
        pairs: &'static [(&'static str, &'static str)],
    ) -> Result<Option<Model>, ConfigError> {
        Model::from_env(&Env::from_fn(move |key| {
            let found = pairs.iter().find(|(name, _)| *name == key);
            found.map(|(_, value)| (*value).to_owned())
        }))
    }

    #[test]
    fn nothing_is_assumed_about_the_model() {
        assert!(from_env(&[]).unwrap().is_none());
        for (missing, pairs) in [
            (
                "FEED_MODEL_CONTEXT_TOKENS",
                &[("FEED_MODEL_ENDPOINT", "http://model:8000/v1")][..],
            ),
            (
                "FEED_MODEL_NAME",
                &[
                    ("FEED_MODEL_ENDPOINT", "http://model:8000/v1"),
                    ("FEED_MODEL_CONTEXT_TOKENS", "8192"),
                ],
            ),
        ] {
            let error = from_env(pairs).err().unwrap();
            assert_eq!(error.to_string(), format!("{missing} is not set"));
        }
    }

    #[test]
    fn a_public_endpoint_needs_a_client_certificate() {
        let refused = from_env(&[
            ("FEED_MODEL_ENDPOINT", "https://1.1.1.1/v1"),
            ("FEED_MODEL_NAME", "m"),
            ("FEED_MODEL_CONTEXT_TOKENS", "8192"),
        ]);
        assert!(matches!(refused, Err(ConfigError::Invalid { .. })));
        let private = from_env(&[
            ("FEED_MODEL_ENDPOINT", "http://10.0.0.5:8000/v1/"),
            ("FEED_MODEL_NAME", "m"),
            ("FEED_MODEL_CONTEXT_TOKENS", "8192"),
        ]);
        let model = private.unwrap().unwrap();
        assert_eq!(
            model.url.as_str(),
            "http://10.0.0.5:8000/v1/chat/completions"
        );
    }

    #[tokio::test]
    async fn a_name_with_a_public_address_is_not_contacted_either() {
        // Resolves to loopback, which a client for public addresses must refuse.
        let client = client(feed_fetch::guarded(Reach::Public)).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut model =
            Model::own(client, "http://localhost/", "m".to_owned(), "k".into()).unwrap();
        model
            .url
            .set_port(Some(listener.local_addr().unwrap().port()))
            .unwrap();
        let error = model.ask(&Article::default()).await.unwrap_err();
        assert!(matches!(error, AskError::Unreachable(code) if code == "unreachable"));
        listener.set_nonblocking(true).unwrap();
        assert!(listener.accept().is_err(), "it was contacted");
    }

    #[test]
    fn long_items_are_cut_to_fit() {
        assert_eq!(body_chars(8192, 1024), Some(11_336));
        assert_eq!(body_chars(1_000_000, 1024), Some(MAX_BODY_CHARS));
        assert_eq!(body_chars(2048, 1024), None);
        assert_eq!(body_chars(100, 1024), None);
        assert_eq!(body_chars(u32::MAX, u32::MAX), None);
    }

    #[test]
    fn no_tools_are_offered() {
        let client = client(feed_fetch::guarded(Reach::Public)).unwrap();
        let model = Model::own(client, "https://a.example/v1", "m".to_owned(), "k".into()).unwrap();
        let request = model.request(&Article::default(), 1);
        assert!(request.get("tools").is_none() && request.get("functions").is_none());
    }
}
