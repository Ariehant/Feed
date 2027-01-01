//! Decides which addresses and URLs may be fetched.
//!
//! Feed URLs come from users, so every one is a potential attempt to reach
//! something only this server can: cloud metadata, the database, the host.
//! The address check happens inside DNS resolution, and the connection is made
//! to exactly the addresses that passed. A name that changes its answer between
//! check and use (DNS rebinding) therefore gains nothing.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
};

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use url::{Host, Url};

const MAX_URL: usize = 2048;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum UrlError {
    #[error("not a valid URL")]
    Invalid,
    #[error("only http and https are supported")]
    Scheme,
    #[error("only the standard ports 80 and 443 are allowed")]
    Port,
    #[error("the URL must not contain a user name or password")]
    Credentials,
    #[error("the URL points to a private or reserved address")]
    Address,
}

/// Parses a URL and checks everything that does not need DNS. The fragment is
/// removed, so equal feeds compare equal.
///
/// # Errors
/// If the URL is malformed or may not be fetched.
pub fn parse_url(text: &str) -> Result<Url, UrlError> {
    if text.len() > MAX_URL {
        return Err(UrlError::Invalid);
    }
    let mut url = Url::parse(text.trim()).map_err(|_| UrlError::Invalid)?;
    url.set_fragment(None);
    check_url(&url)?;
    Ok(url)
}

/// The part of [`parse_url`] that also applies to redirect targets.
pub(crate) fn check_url(url: &Url) -> Result<(), UrlError> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err(UrlError::Scheme);
    }
    if url.as_str().len() > MAX_URL {
        return Err(UrlError::Invalid);
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(UrlError::Credentials);
    }
    // `port` is `None` for the scheme's own port. Others would allow scanning.
    if url.port().is_some() {
        return Err(UrlError::Port);
    }
    // Address literals never reach the resolver. The parser has already turned
    // spellings like 0x7f.1 and 2130706433 into plain addresses.
    match url.host() {
        Some(Host::Domain(_)) => Ok(()),
        Some(Host::Ipv4(ip)) if is_public_v4(ip) => Ok(()),
        Some(Host::Ipv6(ip)) if is_public_v6(ip) => Ok(()),
        Some(_) => Err(UrlError::Address),
        None => Err(UrlError::Invalid),
    }
}

/// Whether an address belongs to the public internet.
#[must_use]
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_public_v4(ip),
        IpAddr::V6(ip) => is_public_v6(ip),
    }
}

/// Which addresses a client may connect to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reach {
    /// The public internet only. For anything a user can influence.
    Public,
    /// Private and local addresses only, so that data cannot leave by mistake.
    Private,
    Anywhere,
}

impl Reach {
    fn predicate(self) -> fn(IpAddr) -> bool {
        match self {
            Self::Public => is_public,
            Self::Private => |ip| !is_public(ip),
            Self::Anywhere => |_| true,
        }
    }

    /// Whether `url` names a host, or an address within reach.
    #[must_use]
    pub fn allows_literal(self, url: &Url) -> bool {
        match url.host() {
            Some(Host::Domain(_)) => true,
            Some(Host::Ipv4(ip)) => self.predicate()(ip.into()),
            Some(Host::Ipv6(ip)) => self.predicate()(ip.into()),
            None => false,
        }
    }
}

/// Everything except the special-purpose blocks of the IANA registry, and one
/// address that a cloud uses like them.
fn is_public_v4(ip: Ipv4Addr) -> bool {
    !matches!(
        ip.octets(),
        [0 | 10 | 127 | 224..=255, ..]          // this network, private, loopback, multicast, reserved
        | [100, 64..=127, ..]                   // carrier-grade NAT
        | [169, 254, ..]                        // link-local, cloud metadata
        | [172, 16..=31, ..]                    // private
        | [168, 63, 129, 16]                    // public, but the host's own services on Azure
        | [192, 0, 0 | 2, _]                    // protocol assignments, documentation
        | [192, 88, 99, _]                      // 6to4 relays
        | [192, 168, ..]                        // private
        | [198, 18 | 19, ..]                    // benchmarking
        | [198, 51, 100, _]                     // documentation
        | [203, 0, 113, _] // documentation
    )
}

/// Only global unicast (`2000::/3`), which leaves out loopback, unique local,
/// link-local, multicast, NAT64 and IPv4-mapped addresses, minus the blocks
/// inside it that are reserved or embed an IPv4 address.
fn is_public_v6(ip: Ipv6Addr) -> bool {
    let [a, b, ..] = ip.segments();
    (0x2000..=0x3fff).contains(&a)
        && !(a == 0x2001 && b < 0x0200)         // protocol assignments, Teredo, ORCHID
        && !(a == 0x2001 && b == 0x0db8)        // documentation
        && a != 0x2002                          // 6to4
        && !(a == 0x3fff && b < 0x1000) // documentation
}

/// Why a name could not be turned into addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum ResolveError {
    #[error("the name does not resolve")]
    Dns,
    #[error("the name resolves to a private or reserved address")]
    Blocked,
}

type Lookup = Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>>;

/// Resolves names and refuses those with any address that is not public.
#[derive(Clone)]
pub(crate) struct Resolver {
    pub lookup: Arc<dyn Fn(String) -> Lookup + Send + Sync>,
    pub allows: fn(IpAddr) -> bool,
}

impl Resolver {
    pub fn system(reach: Reach) -> Self {
        Self {
            lookup: Arc::new(|name| {
                Box::pin(async move {
                    // Port 0 means the port belonging to the URL's scheme.
                    let found = tokio::net::lookup_host((name, 0)).await?;
                    Ok(found.collect())
                })
            }),
            allows: reach.predicate(),
        }
    }

    async fn vetted(self, name: String) -> Result<Vec<SocketAddr>, ResolveError> {
        let found = (self.lookup)(name).await.map_err(|_| ResolveError::Dns)?;
        if found.is_empty() {
            return Err(ResolveError::Dns);
        }
        // One bad address condemns the name: a mixed answer is an attack.
        if !found.iter().all(|address| (self.allows)(address.ip())) {
            return Err(ResolveError::Blocked);
        }
        Ok(found)
    }
}

impl Resolve for Resolver {
    fn resolve(&self, name: Name) -> Resolving {
        let resolver = self.clone();
        Box::pin(async move {
            let vetted = resolver.vetted(name.as_str().to_owned()).await?;
            Ok(Box::new(vetted.into_iter()) as Addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_that_are_not_public_are_refused() {
        for ip in [
            // The brief's list.
            "127.0.0.1",
            "169.254.169.254",
            "10.0.0.0",
            "10.255.255.255",
            "::1",
            // The rest of the registry, at the edges of each block.
            "0.0.0.0",
            "100.64.0.0",
            "100.127.255.255",
            "127.255.255.255",
            "172.16.0.0",
            "172.31.255.255",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.0.0",
            "192.168.255.255",
            "198.18.0.0",
            "198.19.255.255",
            "198.51.100.1",
            "168.63.129.16",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:8.8.8.8",
            "::127.0.0.1",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b:1::1",
            "100::1",
            "2001::1",
            "2001:1ff::1",
            "2001:db8::1",
            "2002:7f00:1::1",
            "3fff::1",
            "fc00::1",
            "fd00:ec2::254",
            "fe80::1",
            "fec0::1",
            "ff02::1",
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn public_addresses_next_to_reserved_blocks_are_allowed() {
        for ip in [
            "1.1.1.1",
            "9.255.255.255",
            "11.0.0.0",
            "100.63.255.255",
            "100.128.0.0",
            "169.253.255.255",
            "172.15.255.255",
            "172.32.0.0",
            "192.0.1.1",
            "192.167.255.255",
            "198.17.255.255",
            "198.20.0.0",
            "223.255.255.255",
            "2001:200::1",
            "2606:4700:4700::1111",
            "2a00:1450::1",
        ] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn urls_that_reach_inside_are_refused() {
        for (url, expected) in [
            ("http://127.0.0.1/", UrlError::Address),
            ("http://127.1/", UrlError::Address),
            ("http://2130706433/", UrlError::Address),
            ("http://0x7f.0.0.1/", UrlError::Address),
            ("http://0177.0.0.1/", UrlError::Address),
            ("http://①②⑦.0.0.1/", UrlError::Address),
            (
                "http://169.254.169.254/latest/meta-data/",
                UrlError::Address,
            ),
            ("http://10.1.2.3/", UrlError::Address),
            ("http://0/", UrlError::Address),
            ("http://[::1]/", UrlError::Address),
            ("http://[::ffff:127.0.0.1]/", UrlError::Address),
            ("http://[fd00:ec2::254]/", UrlError::Address),
            ("http://example.com:22/", UrlError::Port),
            ("https://example.com:5432/", UrlError::Port),
            ("http://example.com:443/", UrlError::Port),
            ("http://user@example.com/", UrlError::Credentials),
            ("http://example.com:80@10.0.0.1/", UrlError::Credentials),
            ("http://:secret@example.com/", UrlError::Credentials),
            ("file:///etc/passwd", UrlError::Scheme),
            ("gopher://example.com/", UrlError::Scheme),
            ("ftp://example.com/", UrlError::Scheme),
            ("javascript:alert(1)", UrlError::Scheme),
            ("//example.com/", UrlError::Invalid),
            ("http://", UrlError::Invalid),
            ("", UrlError::Invalid),
        ] {
            assert_eq!(parse_url(url), Err(expected), "{url}");
        }
        let long = format!("https://example.com/{}", "a".repeat(MAX_URL));
        assert_eq!(parse_url(&long), Err(UrlError::Invalid));
    }

    #[test]
    fn ordinary_urls_are_normalised() {
        for (url, expected) in [
            (" HTTPS://Example.COM:443/a#b ", "https://example.com/a"),
            ("http://example.com:80", "http://example.com/"),
            ("https://8.8.8.8/feed", "https://8.8.8.8/feed"),
        ] {
            assert_eq!(parse_url(url).unwrap().as_str(), expected);
        }
    }

    #[tokio::test]
    async fn one_private_address_condemns_a_name() {
        let answer = |ips: &'static [&'static str]| Resolver {
            lookup: Arc::new(move |_| {
                let found = ips.iter().map(|ip| SocketAddr::new(ip.parse().unwrap(), 0));
                let found = Ok(found.collect());
                Box::pin(async move { found })
            }),
            allows: is_public,
        };
        let vet = async |ips| answer(ips).vetted("example.com".to_owned()).await;
        assert_eq!(vet(&["1.1.1.1"]).await.unwrap().len(), 1);
        assert_eq!(
            vet(&["1.1.1.1", "10.0.0.1"]).await,
            Err(ResolveError::Blocked)
        );
        assert_eq!(
            vet(&["10.0.0.1", "1.1.1.1"]).await,
            Err(ResolveError::Blocked)
        );
        assert_eq!(
            vet(&["2606:4700::1", "::1"]).await,
            Err(ResolveError::Blocked)
        );
        assert_eq!(vet(&[]).await, Err(ResolveError::Dns));
    }

    #[tokio::test]
    async fn the_system_resolver_is_vetted() {
        let found = Resolver::system(Reach::Public)
            .vetted("localhost".to_owned())
            .await;
        assert_eq!(found, Err(ResolveError::Blocked));
        let private = Resolver::system(Reach::Private);
        assert!(private.vetted("localhost".to_owned()).await.is_ok());
    }

    #[test]
    fn reach_also_covers_address_literals() {
        let allows = |reach: Reach, url: &str| reach.allows_literal(&Url::parse(url).unwrap());
        for (url, private) in [
            ("http://10.0.0.5:8000/v1", true),
            ("http://[fd00::1]/v1", true),
            ("https://1.1.1.1/v1", false),
            ("https://[2606:4700::1111]/v1", false),
        ] {
            assert_eq!(allows(Reach::Private, url), private, "{url}");
            assert_eq!(allows(Reach::Public, url), !private, "{url}");
            assert!(allows(Reach::Anywhere, url));
        }
        assert!(allows(Reach::Private, "http://model:8000/v1"));
    }
}
