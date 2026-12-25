//! A stand-in for an `OpenAI`-compatible server, with and without TLS.
#![allow(dead_code, reason = "each test uses a part")]

use std::{
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpListener,
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        RootCertStore, ServerConfig,
        crypto::aws_lc_rs,
        pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
        server::WebPkiClientVerifier,
    },
};

/// What the model says to a user message, or the status it fails with.
type Answer = Box<dyn FnMut(&str) -> Result<Value, u16> + Send>;

pub struct Request {
    pub headers: String,
    pub body: Value,
}

impl Request {
    /// The message that contains the item.
    pub fn item(&self) -> &str {
        self.body["messages"][1]["content"].as_str().unwrap()
    }
}

#[derive(Clone)]
pub struct FakeModel {
    pub address: SocketAddr,
    pub requests: Arc<Mutex<Vec<Request>>>,
    pub connections: Arc<AtomicUsize>,
    answer: Arc<Mutex<Answer>>,
    delay: Arc<Mutex<Duration>>,
}

impl FakeModel {
    pub async fn start() -> Self {
        Self::listen(None).await
    }

    pub async fn with_tls(tls: ServerConfig) -> Self {
        Self::listen(Some(TlsAcceptor::from(Arc::new(tls)))).await
    }

    async fn listen(tls: Option<TlsAcceptor>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let this = Self {
            address: listener.local_addr().unwrap(),
            requests: Arc::default(),
            connections: Arc::default(),
            answer: Arc::new(Mutex::new(Box::new(|item| Ok(verdict(item))))),
            delay: Arc::default(),
        };
        let server = this.clone();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                server.connections.fetch_add(1, Ordering::SeqCst);
                let (server, tls) = (server.clone(), tls.clone());
                tokio::spawn(async move {
                    match tls {
                        None => server.serve(stream).await,
                        Some(tls) => {
                            if let Ok(stream) = tls.accept(stream).await {
                                server.serve(stream).await;
                            }
                        }
                    }
                });
            }
        });
        this
    }

    pub fn answers(&self, answer: impl FnMut(&str) -> Result<Value, u16> + Send + 'static) {
        *self.answer.lock().unwrap() = Box::new(answer);
    }

    pub fn takes(&self, delay: Duration) {
        *self.delay.lock().unwrap() = delay;
    }

    pub fn calls(&self) -> usize {
        self.requests.lock().unwrap().len()
    }

    async fn serve(&self, mut stream: impl AsyncRead + AsyncWrite + Unpin) {
        let mut data = Vec::new();
        loop {
            let end = data.windows(4).position(|window| window == b"\r\n\r\n");
            if let Some(end) = end {
                let headers = String::from_utf8(data[..end].to_vec()).unwrap();
                let length: usize = headers
                    .lines()
                    .find_map(|line| {
                        line.to_lowercase()
                            .strip_prefix("content-length: ")?
                            .parse()
                            .ok()
                    })
                    .unwrap();
                if data.len() >= end + 4 + length {
                    let body = serde_json::from_slice(&data[end + 4..]).unwrap();
                    self.requests
                        .lock()
                        .unwrap()
                        .push(Request { headers, body });
                    break;
                }
            }
            if stream.read_buf(&mut data).await.unwrap_or(0) == 0 {
                return;
            }
        }
        let delay = *self.delay.lock().unwrap();
        tokio::time::sleep(delay).await;
        let item = self
            .requests
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .item()
            .to_owned();
        let answer = (self.answer.lock().unwrap())(&item);
        let (status, body) = match answer {
            Ok(content) => {
                let content = content
                    .as_str()
                    .map_or_else(|| content.to_string(), ToOwned::to_owned);
                (
                    200,
                    json!({ "choices": [{ "message": { "role": "assistant", "content": content } }] }),
                )
            }
            Err(status) => (status, json!({ "error": "no" })),
        };
        let body = body.to_string();
        let reply = format!(
            "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
             connection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(reply.as_bytes()).await;
        let _ = stream.shutdown().await;
    }
}

/// A good answer. The tier is the word after `tier:` in the item, if any.
pub fn verdict(item: &str) -> Value {
    let tier = item
        .split_once("tier:")
        .and_then(|(_, rest)| rest.split_whitespace().next())
        .unwrap_or("vulnerability");
    json!({
        "tier": tier, "priority_hint": "P2", "score": 50, "entities": [], "summary": "Something happened.",
    })
}

/// A certificate authority for one test.
pub struct Authority(CertifiedIssuer<'static, KeyPair>);

impl Authority {
    pub fn new() -> Self {
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let key = KeyPair::generate().unwrap();
        Self(CertifiedIssuer::self_signed(params, key).unwrap())
    }

    pub fn pem(&self) -> String {
        self.0.pem()
    }

    /// A certificate with its key, in PEM.
    pub fn issue(&self, name: &str) -> String {
        let key = KeyPair::generate().unwrap();
        let params = CertificateParams::new(vec![name.to_owned()]).unwrap();
        let certificate = params.signed_by(&key, &self.0).unwrap();
        certificate.pem() + &key.serialize_pem()
    }

    /// A server with a certificate for `name`, which may ask for one in return.
    pub fn server(&self, name: &str, clients: Option<&Self>) -> ServerConfig {
        let key = KeyPair::generate().unwrap();
        let params = CertificateParams::new(vec![name.to_owned()]).unwrap();
        let certificate = params.signed_by(&key, &self.0).unwrap();
        let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let provider = Arc::new(aws_lc_rs::default_provider());
        let builder = ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap();
        let builder = match clients {
            None => builder.with_no_client_auth(),
            Some(authority) => {
                let mut roots = RootCertStore::empty();
                roots.add(authority.0.der().clone()).unwrap();
                let verifier =
                    WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                        .build()
                        .unwrap();
                builder.with_client_cert_verifier(verifier)
            }
        };
        builder
            .with_single_cert(vec![certificate.der().clone()], key)
            .unwrap()
    }
}
