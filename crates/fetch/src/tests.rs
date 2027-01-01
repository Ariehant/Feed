use std::{
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use flate2::{Compression, write::GzEncoder};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

use super::*;

/// A server on loopback that counts connections and answers each request, given
/// as text, with raw bytes.
struct Server {
    address: SocketAddr,
    connections: Arc<AtomicUsize>,
}

impl Server {
    async fn start(answer: impl Fn(&str) -> Vec<u8> + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let address = SocketAddr::from(([127, 0, 0, 1], port));
        let connections = Arc::new(AtomicUsize::new(0));
        let (counter, answer) = (connections.clone(), Arc::new(answer));
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                counter.fetch_add(1, Ordering::SeqCst);
                let answer = answer.clone();
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    while !request.ends_with(b"\r\n\r\n") {
                        if stream.read_buf(&mut request).await.unwrap_or(0) == 0 {
                            return;
                        }
                    }
                    let reply = answer(&String::from_utf8(request).unwrap());
                    // The client may hang up early, which is what some tests want.
                    let _ = stream.write_all(&reply).await;
                });
            }
        });
        Self {
            address,
            connections,
        }
    }

    fn hits(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    /// `private.test` and `public.test` both lead here, but only the latter
    /// passes the check, as if it were on the internet.
    fn fetcher(&self, allows: fn(IpAddr) -> bool) -> Fetcher {
        let public = self.address;
        let private = SocketAddr::new("127.0.0.2".parse().unwrap(), public.port());
        let resolver = Resolver {
            lookup: Arc::new(move |name| {
                Box::pin(async move {
                    match name.as_str() {
                        "public.test" => Ok(vec![public]),
                        "private.test" => Ok(vec![private]),
                        _ => Err(io::Error::other("no such name")),
                    }
                })
            }),
            allows,
        };
        Fetcher::with_builder(
            "feed-test (+https://example.com)",
            NonZeroU32::MAX,
            builder(resolver),
        )
        .unwrap()
    }
}

fn only_public_test(ip: IpAddr) -> bool {
    ip == IpAddr::from([127, 0, 0, 1])
}

fn reply(status: &str, headers: &str, body: &[u8]) -> Vec<u8> {
    let length = body.len();
    let head = format!("HTTP/1.1 {status}\r\ncontent-length: {length}\r\n{headers}\r\n");
    [head.as_bytes(), body].concat()
}

fn feed(body: &[u8]) -> Vec<u8> {
    reply("200 OK", "content-type: application/rss+xml\r\n", body)
}

fn gzip(body: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(body).unwrap();
    encoder.finish().unwrap()
}

async fn get(fetcher: &Fetcher, url: &str) -> Result<Fetched, FetchError> {
    match fetcher
        .fetch(Url::parse(url).unwrap(), &Validators::default())
        .await?
    {
        Outcome::Fetched(response) => Ok(*response),
        Outcome::NotModified => panic!("no validators were sent"),
    }
}

#[tokio::test]
async fn a_feed_is_fetched_with_an_honest_user_agent() {
    let server = Server::start(|request| feed(request.as_bytes())).await;
    let fetched = get(&server.fetcher(only_public_test), "http://public.test/a?b")
        .await
        .unwrap();
    let request = String::from_utf8(fetched.body.to_vec()).unwrap();
    assert!(request.starts_with("GET /a?b HTTP/1.1\r\n"), "{request}");
    assert!(request.contains("user-agent: feed-test (+https://example.com)\r\n"));
    assert!(request.contains("host: public.test\r\n"));
}

#[tokio::test]
async fn private_addresses_are_never_connected_to() {
    let server = Server::start(|_| feed(b"secret")).await;
    // First proof that the server is reachable when the check permits it.
    assert!(
        get(&server.fetcher(|_| true), "http://private.test/")
            .await
            .is_ok()
    );
    assert_eq!(server.hits(), 1);

    for name in ["public.test", "private.test"] {
        let error = get(&server.fetcher(is_public), &format!("http://{name}/")).await;
        assert!(matches!(error, Err(FetchError::Blocked)), "{name}");
    }
    let production = Fetcher::new("test", NonZeroU32::MAX).unwrap();
    for (url, blocked_by_name) in [
        ("http://localhost/", true),
        ("http://127.0.0.1/", false),
        ("http://169.254.169.254/latest/meta-data/", false),
        ("http://10.0.0.1/", false),
        ("http://[::1]/", false),
    ] {
        match get(&production, url).await.err().unwrap() {
            FetchError::Blocked => assert!(blocked_by_name, "{url}"),
            FetchError::Url(UrlError::Address) => assert!(!blocked_by_name, "{url}"),
            other => panic!("{url}: {other}"),
        }
    }
    assert_eq!(server.hits(), 1);
}

#[tokio::test]
async fn redirect_targets_are_checked_like_the_first_url() {
    for (target, expected) in [
        ("http://private.test/", "Blocked"),
        ("http://169.254.169.254/", "Url(Address)"),
        ("//10.0.0.1/", "Url(Address)"),
        ("http://[::1]/", "Url(Address)"),
        ("http://public.test:22/", "Url(Port)"),
        ("file:///etc/passwd", "Url(Scheme)"),
        ("http://user:pw@public.test/", "Url(Credentials)"),
        ("http://", "RedirectTarget"),
        ("http://unknown.test/", "Dns"),
    ] {
        for status in ["301 M", "302 F", "303 S", "307 T", "308 P"] {
            let location = format!("location: {target}\r\n");
            let server = Server::start(move |_| reply(status, &location, b"")).await;
            let error = get(&server.fetcher(only_public_test), "http://public.test/").await;
            assert_eq!(format!("{:?}", error.err().unwrap()), expected, "{target}");
            assert_eq!(server.hits(), 1, "{target}");
        }
    }
}

#[tokio::test]
async fn redirects_are_followed_up_to_the_limit() {
    let server = Server::start(|request| {
        let path = request.split(' ').nth(1).unwrap();
        match path.trim_start_matches('/').parse::<u32>() {
            Ok(0) => feed(b"done"),
            Ok(left) => reply("302 Found", &format!("location: /{}\r\n", left - 1), b""),
            Err(_) => reply("404 Not Found", "", b""),
        }
    })
    .await;
    let fetcher = server.fetcher(only_public_test);
    let last = get(&fetcher, "http://public.test/5").await.unwrap();
    assert_eq!(last.url.as_str(), "http://public.test/0");
    let error = get(&fetcher, "http://public.test/6").await;
    assert!(matches!(error, Err(FetchError::Redirects)));
}

#[tokio::test]
async fn bodies_are_capped_before_and_after_decompression() {
    let gzip_header = "content-type: text/xml\r\ncontent-encoding: gzip\r\n";
    let cases: [(Vec<u8>, Option<usize>); 6] = [
        (feed(&vec![b'x'; MAX_BODY]), Some(MAX_BODY)),
        (feed(&vec![b'x'; MAX_BODY + 1]), None),
        (
            reply("200 OK", gzip_header, &gzip(&vec![0; MAX_BODY])),
            Some(MAX_BODY),
        ),
        (
            reply("200 OK", gzip_header, &gzip(&vec![0; MAX_BODY + 1])),
            None,
        ),
        // A bomb: 64 MiB of zeros in about 64 KiB.
        (
            reply("200 OK", gzip_header, &gzip(&vec![0; 64 << 20])),
            None,
        ),
        // Large on the wire although it holds nothing: many empty members.
        (
            reply("200 OK", gzip_header, &gzip(b"").repeat(MAX_BODY / 20 + 1)),
            None,
        ),
    ];
    for (index, (answer, expected)) in cases.into_iter().enumerate() {
        let server = Server::start(move |_| answer.clone()).await;
        let result = get(&server.fetcher(only_public_test), "http://public.test/").await;
        match (result, expected) {
            (Ok(fetched), Some(length)) => assert_eq!(fetched.body.len(), length, "{index}"),
            (Err(FetchError::TooLarge), None) => {}
            (Ok(_), None) => panic!("case {index} was accepted"),
            (Err(error), _) => panic!("case {index}: {error}"),
        }
    }
}

/// Large bodies have few places. A server that is slow on purpose would keep one.
#[tokio::test]
async fn a_slow_large_body_gives_its_place_back() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = Server {
        address: listener.local_addr().unwrap(),
        connections: Arc::default(),
    };
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let head = "HTTP/1.1 200 OK\r\ncontent-type: text/xml\r\ncontent-length: 2000000\r\n\r\n";
        stream.write_all(head.as_bytes()).await.unwrap();
        stream
            .write_all(&vec![b'x'; SMALL_BODY + 2048])
            .await
            .unwrap();
        // Something all the time, so that no timeout for silence ends it.
        while stream.write_all(b"x").await.is_ok() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });
    let fetcher = server.fetcher(only_public_test);
    let from = Instant::now();
    let result = get(&fetcher, "http://public.test/").await;
    assert!(matches!(result, Err(FetchError::Timeout)));
    assert!(from.elapsed() < LARGE_DEADLINE + Duration::from_secs(3));
    assert_eq!(fetcher.large_bodies.available_permits(), LARGE_BODIES);
}

#[tokio::test]
async fn compressed_bodies_are_decompressed() {
    let headers = "content-type: Text/XML; charset=utf-8\r\ncontent-encoding: gzip\r\n";
    let whole = gzip(b"<rss/>");
    let cut = whole[..whole.len() - 6].to_vec();
    for (body, headers, expected) in [
        (whole, headers.to_owned(), Some("<rss/>")),
        (cut, headers.to_owned(), None),
        (b"plain".to_vec(), headers.to_owned(), None),
        (b"x".to_vec(), headers.replace("gzip", "br"), None),
    ] {
        let server = Server::start(move |_| reply("200 OK", &headers, &body)).await;
        let result = get(&server.fetcher(only_public_test), "http://public.test/").await;
        match expected {
            Some(text) => assert_eq!(result.unwrap().body, text),
            None => assert!(matches!(result, Err(FetchError::Encoding))),
        }
    }
}

#[tokio::test]
async fn only_feed_content_types_are_accepted() {
    for (headers, accepted) in [
        (
            "content-type: application/atom+xml; charset=utf-8\r\n",
            true,
        ),
        ("content-type: application/json\r\n", true),
        ("content-type: text/html\r\n", false),
        ("content-type: image/svg+xml\r\n", false),
        ("content-type: application/octet-stream\r\n", false),
        ("", false),
    ] {
        let server = Server::start(move |_| reply("200 OK", headers, b"x")).await;
        let result = get(&server.fetcher(only_public_test), "http://public.test/").await;
        assert_eq!(result.is_ok(), accepted, "{headers}");
        if !accepted {
            assert!(matches!(result, Err(FetchError::ContentType)));
        }
    }
}

#[tokio::test]
async fn validators_make_the_request_conditional() {
    let server = Server::start(|request| {
        if request.contains("if-none-match: \"v1\"\r\n")
            && request.contains("if-modified-since: Fri, 25 Dec 2026 00:00:00 GMT\r\n")
        {
            return reply("304 Not Modified", "", b"");
        }
        let headers = "content-type: text/xml\r\netag: \"v1\"\r\n\
                       last-modified: Fri, 25 Dec 2026 00:00:00 GMT\r\n";
        reply("200 OK", headers, b"<rss/>")
    })
    .await;
    let fetcher = server.fetcher(only_public_test);
    let first = get(&fetcher, "http://public.test/").await.unwrap();
    let url = Url::parse("http://public.test/").unwrap();
    let second = fetcher.fetch(url, &first.validators).await.unwrap();
    assert!(matches!(second, Outcome::NotModified));
}

#[tokio::test]
async fn failures_keep_what_the_scheduler_needs_and_hide_the_url() {
    let server = Server::start(|request| {
        if request.starts_with("GET /busy") {
            reply("429 Too Many Requests", "retry-after: 120\r\n", b"")
        } else if request.starts_with("GET /odd") {
            // Not modified, although no condition was sent.
            reply("304 Not Modified", "", b"")
        } else {
            b"nonsense\r\n\r\n".to_vec()
        }
    })
    .await;
    let fetcher = server.fetcher(only_public_test);
    match get(&fetcher, "http://public.test/busy")
        .await
        .err()
        .unwrap()
    {
        FetchError::Status {
            status: 429,
            retry_after: Some(wait),
        } => assert_eq!(wait.as_secs(), 120),
        other => panic!("{other}"),
    }
    let odd = get(&fetcher, "http://public.test/odd").await;
    assert!(matches!(odd, Err(FetchError::Status { status: 304, .. })));
    let error = get(&fetcher, "http://public.test/?token=hunter2").await;
    let error = error.err().unwrap();
    assert!(matches!(error, FetchError::Transport(_)));
    assert!(!format!("{error} {error:?}").contains("hunter2"));
}

#[tokio::test]
async fn egress_is_limited_across_fetches() {
    let server = Server::start(|_| feed(&vec![b'x'; 30_000])).await;
    let mut fetcher = server.fetcher(only_public_test);
    let budget = NonZeroU32::new(50_000).unwrap();
    fetcher.egress = RateLimiter::direct(Quota::per_second(budget));
    fetcher.egress_burst = budget;
    let started = std::time::Instant::now();
    for _ in 0..3 {
        get(&fetcher, "http://public.test/").await.unwrap();
    }
    // 90 KB with a burst of 50 KB leaves 40 KB to wait for.
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_millis(750), "{elapsed:?}");
}

#[test]
fn a_redirect_never_leaves_tls() {
    let target = |from: &str, to| redirect_target(&from.parse().unwrap(), to);
    for to in ["http://a.example/", "http://b.example/"] {
        let refused = target("https://a.example/", Some(to));
        assert!(matches!(refused, Err(FetchError::Downgrade)), "{to}");
    }
    for (from, to, expected) in [
        ("https://a.example/x", "/y", "https://a.example/y"),
        ("https://a.example/x", "//b.example/", "https://b.example/"),
        (
            "http://a.example/x",
            "https://a.example/x",
            "https://a.example/x",
        ),
    ] {
        assert_eq!(target(from, Some(to)).unwrap().as_str(), expected);
    }
    let missing = target("https://a.example/", None);
    assert!(matches!(missing, Err(FetchError::RedirectTarget)));
}
