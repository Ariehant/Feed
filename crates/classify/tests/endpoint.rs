//! How the model is reached: privately, or with certificates on both sides.
#![allow(clippy::unwrap_used, reason = "integration test")]

mod fake;

use std::{collections::HashMap, fs, path::PathBuf};

use fake::{Authority, FakeModel};
use feed_classify::{Model, model::AskError, prompt::Article, verdict::Tier};
use feed_common::config::{ConfigError, Env};

struct Files(PathBuf);

impl Files {
    fn new(test: &str) -> Self {
        let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(test);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn write(&self, name: &str, content: &str) -> String {
        let path = self.0.join(name);
        fs::write(&path, content).unwrap();
        path.to_str().unwrap().to_owned()
    }
}

fn model(settings: &[(&str, String)]) -> Result<Model, ConfigError> {
    let mut all: HashMap<String, String> = settings
        .iter()
        .map(|(key, value)| ((*key).to_owned(), value.clone()))
        .collect();
    all.insert("FEED_MODEL_NAME".to_owned(), "fake".to_owned());
    all.insert("FEED_MODEL_CONTEXT_TOKENS".to_owned(), "8192".to_owned());
    Model::from_env(&Env::from_fn(move |key| all.get(key).cloned())).map(Option::unwrap)
}

fn article() -> Article {
    Article {
        title: "Notes".to_owned(),
        body: format!("tier:research {}", "x".repeat(100_000)),
        ..Article::default()
    }
}

#[tokio::test]
async fn a_private_endpoint_gets_a_strict_question() {
    let server = FakeModel::start().await;
    let files = Files::new("private");
    let model = model(&[
        (
            "FEED_MODEL_ENDPOINT",
            format!("http://{}/v1", server.address),
        ),
        (
            "FEED_MODEL_API_KEY_FILE",
            files.write("key", "secret-key\n"),
        ),
    ])
    .unwrap();
    let verdict = model.classify(&article(), 1).await.unwrap();
    assert_eq!(verdict.tier, Tier::Research);
    model.classify(&article(), 2).await.unwrap();

    let requests = server.requests.lock().unwrap();
    let headers = &requests[0].headers;
    assert!(headers.starts_with("POST /v1/chat/completions HTTP/1.1"));
    assert!(
        headers.contains("authorization: Bearer secret-key"),
        "{headers}"
    );
    let body = &requests[0].body;
    assert_eq!(
        (body["model"].as_str(), body["temperature"].as_i64()),
        (Some("fake"), Some(0))
    );
    assert_eq!(body["response_format"]["json_schema"]["strict"], true);
    // The markers around an item cannot be foreseen.
    let marker = |n: usize| requests[n].item().lines().next().unwrap().to_owned();
    assert!(marker(0).starts_with("ITEM ") && marker(0) != marker(1));
    // Cut to fit, and the second attempt sends half.
    let sent: Vec<usize> = requests
        .iter()
        .map(|request| request.item().matches('x').count())
        .collect();
    assert!((11_300..11_336).contains(&sent[0]), "{sent:?}");
    assert!((5_600..5_668).contains(&sent[1]), "{sent:?}");
}

#[tokio::test]
async fn failures_are_told_apart() {
    let server = FakeModel::start().await;
    let model = model(&[("FEED_MODEL_ENDPOINT", format!("http://{}", server.address))]).unwrap();
    for (status, answered) in [
        (400, true),
        (413, true),
        (422, true),
        (401, false),
        (404, false),
        (429, false),
        (500, false),
        (302, false),
    ] {
        server.answers(move |_| Err(status));
        let error = model.classify(&article(), 1).await.unwrap_err();
        assert_eq!(
            matches!(error, AskError::Question(_)),
            answered,
            "{status}: {error:?}"
        );
        assert_eq!(
            matches!(error, AskError::Unreachable(_)),
            !answered,
            "{status}: {error:?}"
        );
    }
    // The first would be fine, if it were not for its size.
    let huge = fake::verdict("").to_string() + &" ".repeat(300 * 1024);
    for answer in [huge, "not JSON".to_owned()] {
        server.answers(move |_| Ok(answer.clone().into()));
        let error = model.classify(&article(), 1).await.unwrap_err();
        assert!(matches!(error, AskError::Answer(_)), "{error:?}");
    }
}

#[tokio::test]
async fn with_a_client_certificate_both_sides_are_verified() {
    let (servers, clients, stranger) = (Authority::new(), Authority::new(), Authority::new());
    let server = FakeModel::with_tls(servers.server("localhost", Some(&clients))).await;
    let files = Files::new("mtls");
    let try_with = async |client: &Authority, ca: &Authority| {
        let model = model(&[
            (
                "FEED_MODEL_ENDPOINT",
                format!("https://localhost:{}/v1", server.address.port()),
            ),
            (
                "FEED_MODEL_CLIENT_CERT_FILE",
                files.write("client", &client.issue("feed")),
            ),
            ("FEED_MODEL_CA_FILE", files.write("ca", &ca.pem())),
        ]);
        model.unwrap().classify(&article(), 1).await.is_ok()
    };
    assert!(try_with(&clients, &servers).await);
    assert!(
        !try_with(&stranger, &servers).await,
        "server took any client"
    );
    assert!(
        !try_with(&clients, &stranger).await,
        "client took any server"
    );
    assert_eq!(server.calls(), 1);

    // A server that speaks no TLS gets nothing, although it would answer.
    let plain = FakeModel::start().await;
    let model = model(&[
        (
            "FEED_MODEL_ENDPOINT",
            format!("http://{}/v1", plain.address),
        ),
        (
            "FEED_MODEL_CLIENT_CERT_FILE",
            files.write("client", &clients.issue("feed")),
        ),
    ]);
    assert!(model.unwrap().classify(&article(), 1).await.is_err());
    assert_eq!(plain.calls(), 0);
}
