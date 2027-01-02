# Penetration test before the launch

Of the state after M7 (`fd343f3`), in January 2027. Everything found that was worth
fixing was fixed with M8, and what was left as it is stands at the end.

**This was done by the builder, with the source at hand. It does not replace a test by
somebody else, which should happen before paying customers come.**

## How

1. Three reviews of the source, each starting from scratch: accounts and tenants;
   everything that reads what strangers write; the frontend, containers and releases.
2. Attacks on the running stack from the outside, with two accounts of different
   tenants, a member and an owner. They are kept in `scripts/e2e/attack.test.js`, and
   `scripts/smoke.sh` runs them on every push.
3. From inside one container to the others, as somebody who took it over would go.

| Tried from the outside | Result |
| --- | --- |
| All routes without signing in, without a CSRF token, as a member, as an owner on the console. The list of routes is compared with the source | refused |
| Ids of another tenant: items, sources, sessions, members, webhooks | 404 |
| About 1000 malformed queries and bodies: NUL, lone surrogates, deep nesting, huge numbers, XML entities | refused, no server error except finding 19 |
| 34 hosts inside, as literals, odd spellings and names, over http and https | never contacted |
| Session fixation, reuse after signing out, forged `X-Forwarded-For`, `Host` and `X-Forwarded-Host` | no effect |
| Request smuggling in six variants | refused |
| 300 connections that send a byte and then nothing | **finding 1** |

## Findings, all fixed

| # | Severity | What was possible | Now |
| --- | --- | --- | --- |
| 1 | high | A few hundred half-sent requests stayed open for good, until the proxy has no connections left | They end after 10 to 30 seconds |
| 2 | high | One entry with a very long link or an absurd date made every save of its feed fail, for all subscribers, again and again | Such links and dates are dropped. What still cannot be stored counts as a failure of the feed |
| 3 | high | A document in another encoding, such as UTF-16, was not seen by the limits on entries and elements, and could take the worker's memory | Documents are converted to UTF-8 first, and limits apply to the result |
| 4 | medium | A document that crashes the parser was fetched over and over | A crash counts as a failure of the feed |
| 5 | medium | A feed, or a webhook sender, could fill the database: only what reaches an inbox was limited | 5000 entries and 64 MiB of text per feed and day; 50 waiting documents per tenant |
| 6 | medium | Servers that send large bodies very slowly could occupy all places for large bodies | 10 seconds for such a body |
| 7 | medium | With a stolen superadmin session, the console was open whenever its owner had it open. The web process sees all sessions | The console has a cookie of its own, which only it gets, and serves its own scripts |
| 8 | medium | Whoever opened a signup link confirmed the account, even if somebody else had signed up with that address | The link also needs the password that was chosen |
| 9 | medium | Anybody could lock an account by guessing wrong passwords | A browser that has signed in before is counted apart |
| 10 | medium | No general limit on requests per address and per tenant | 50 a second, 500 at once; 30 passwords a minute per address; 30 changes a minute per tenant, 200 at once |
| 11 | medium | A source could hide an urgent item by sending a harmless copy of it first | A copy that is more urgent than the first one is shown, and raises an alert |
| 12 | medium | Web, worker and console shared networks, so whoever took over the worker could reach the other two directly | A network for each pair that talks. The smoke test checks who reaches whom |
| 13 | low | An app left open kept its session alive for ever by asking for the unread counts | Only what somebody does counts as use |
| 14 | low | A second factor could be set up in somebody else's open browser without their password | The password is asked for |
| 15 | low | An account without a second factor could be made superadmin | It is refused |
| 16 | low | Looking at a tenant or a log in the console left no trace | It is in the audit log |
| 17 | low | Another site could make an owner's browser download the export | Only the app can |
| 18 | low | The address of Azure's host service (168.63.129.16) is public by range, and was allowed | Blocked |
| 19 | low | A request refused before its body had arrived sometimes ended in a 502 instead of the reason. Found while testing the fix for 10 | The body is read to its end |
| 20 | low | Database statements and containers had no limits | Timeouts per role, memory limits per container |
| 21 | low | The console held Stripe's webhook secret, which it does not need | Taken away |
| 22 | low | A release could be made from any commit, its images had no SBOM and no scan, and the README verified one image of seven | Only from the default branch; SBOM attached, scan in CI (see 23), `scripts/verify-release.sh` checks all |
| 23 | low | The published images of Caddy, Meilisearch and PgBouncer had libraries with known flaws (OpenSSL, zlib, BusyBox, Go). The new scan found them | The same versions on other bases, without a shell where they need none. Caddy is built here, with current Go and libraries, and so is PgBouncer, without OpenSSL, which it had no use for |

No way was found into another tenant's data, and none to make the worker ask for an
address inside.

## Left as it is

- The app and the console share an origin. A script injected into the app could act on
  the console while it is open. The content security policy and Trusted Types are in the
  way of that. A host name of its own for the console would end it.
- `FEED_RSSHUB_URL`: RSSHub has routes that fetch whatever address they are given. The
  known ones are refused, but run it apart from everything else, with those routes off.
- The worker can reach whatever its host can, except that `feed-fetch` refuses it. If
  the worker itself is taken over, only the host's firewall is in the way: see "The
  host" in the README.
- The worker holds the master key of the search index. The index only holds what the
  worker can read anyway.
- A server that answers 429 to one notification pauses all of them for ntfy, since they
  come from one address.
- The scan fails on flaws for which the distribution has a fix. Others do not show: the
  images based on Debian have an OpenSSL without the fix for CVE-2026-120664, for
  example. Caddy has its own TLS in Go, and the app uses rustls.
- A flood of connections, as opposed to requests, has to be stopped by the provider.

## Not covered

Stripe, Gmail, GitHub, Google and ntfy.sh themselves. The server it will run on, since
there is none yet. Load has a test of its own, `scripts/load.sh`.
