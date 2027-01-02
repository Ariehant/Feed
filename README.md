# Feed

Multi-tenant feed triage for security researchers.

Status: **M9** (accounts, tenancy, encryption, fetch pool, classification, UI,
billing, onboarding, push, operator's console, audit log, hardening, backups).
What is left to do before a launch is in [docs/launch.md](docs/launch.md).

People can sign up, pick starter packs or import their feeds, work through what arrives,
sorted into four priorities, alone or as a team, be notified of what is urgent, and order
a bigger plan.

## Layout

| Path | Purpose |
| --- | --- |
| `crates/web` | HTTP application, and the pages in `assets/` that it serves |
| `crates/worker` | Polls feeds, delivers, classifies and indexes items, follows subscriptions, sends notifications and queued mail, deletes what expired or nobody has any more |
| `crates/admin` | The operator's console at `/admin`, and commands |
| `crates/backup` | Nightly backups, the monthly drill, and restoring |
| `crates/auth` | Accounts, sessions, second factor, OAuth |
| `crates/fetch` | HTTP client for untrusted URLs (SSRF guard, size and rate limits) |
| `crates/ingest` | Source adapters, deduplication, storage, delivery, webhooks |
| `crates/store` | Object storage |
| `crates/classify` | Model client, prompt, scoring, policies |
| `crates/push` | Notifications through ntfy, webhooks and email |
| `crates/billing` | Orders and subscriptions through Stripe |
| `crates/search` | Full-text search with Meilisearch |
| `crates/mail` | Encrypted mail queue and SMTP |
| `crates/crypto` | Envelope encryption, random tokens |
| `crates/migrate` | Applies migrations and exits; the only binary with DDL rights |
| `crates/db` | Connections, migrations, tenant transactions, key store |
| `crates/common` | Configuration, logging, health checks, shutdown |
| `crates/testing` | Support for integration tests |
| `crates/ffi` | libsodium binding; the only crate where `unsafe` and C are allowed |
| `deploy/` | Postgres (with pgmq), pgBouncer, Caddy, Meilisearch and a local object store |
| `scripts/e2e` | Tests of the UI in a real browser, and attacks on the running stack |
| `docs/` | [What the penetration test found](docs/pen-test.md), [what to do after a breach](docs/breach-runbook.md), and [before the launch](docs/launch.md) |

## Run it

Needs Docker with Compose; the Rust toolchain installs itself through rustup. The smoke
test also needs Node 22 and Chrome, or `E2E_BROWSER` with the path of a Chromium.

```sh
scripts/dev-secrets.sh       # once: random credentials in ./secrets (gitignored)
docker compose up --build
```

Then open <https://localhost> and accept the local certificate.

All mail is caught locally: read it at <http://localhost:8025>.

There is no HTTP listener. If 443 is taken, set `FEED_HTTPS_PORT` and `FEED_PUBLIC_URL`.
`.env.example` lists every setting.

No feed is fetched until you set `FEED_CRAWLER_CONTACT_URL` to a page of yours:
it is sent to every site, so that its owner can reach you. Items are not
classified until you [connect a model](#connecting-a-model).

## Check it

| Command | Covers |
| --- | --- |
| `cargo test --workspace` | Unit tests |
| `scripts/test-db.sh` | Tenant isolation, role privileges, the API, the console, the audit log, search, the fetch pool, classification, billing, push and backups, on real Postgres, pgBouncer and Meilisearch, and against `stripe-mock` |
| `scripts/smoke.sh` | Boots the full stack: TLS, hardening, who reaches whom, attacks from outside, signup by mail, feeds, classification, SSRF guard, webhooks, push through a real ntfy server, an order, the UI and the console in a browser, rotation of keys and passwords, a takedown, a changed audit log, secret leaks, and a restore after everything was lost |
| `scripts/load.sh` | Ten days' worth of items at once, while the worker is killed twice: all of them arrive, are classified and can be found |
| `scripts/check-launch.sh https://<host>` | A real installation, from the outside |
| `scripts/scan-images.sh` | Known flaws in the images that the smoke test built |
| `scripts/policy.sh` | `unsafe` confinement, digest and commit pinning, no committed secrets |
| `cargo +nightly-2026-12-25 miri test -p feed-ffi` | Undefined behaviour in `crates/ffi` |
| `cargo test --release -p feed-ingest --lib budget -- --ignored` | Processing time per entry (budget 5 ms) |
| `cargo run -p feed-classify --example golden check` | How well the model sorts, from its recorded answers |
| `cargo deny check`, `cargo audit --deny warnings` | Advisories, licenses, sources |

CI runs all of these except the timing on every push, and daily to catch new advisories.

## UI

Plain ES modules and CSS in `crates/web/assets`, compiled into the web binary.
There is no build step and no third-party script.

- `app/triage.js` holds the lists: Inbox, Archive, Digest and Search. A change is
  shown at once and saved behind it, one after the other per item. After the last
  answer the item takes on what the server says, so a failure undoes itself.
- `app/main.js` holds the frame, navigation and keys. The keys are listed in the
  app under `?`, and on `/docs`.
- Text becomes a text node, always. The content security policy forbids inline
  scripts and styles, and turning strings into markup (Trusted Types).
- `site/` holds the public pages. A new file also needs a line in
  `crates/web/src/site.rs`.

## Auth API

Everything is under `/api/auth`, takes and returns JSON, and reports failures as
`{"error": "<code>"}`. Mutating requests need the value from `GET /csrf` in an
`x-csrf-token` header, together with the cookie it sets.

| Endpoint | Body |
| --- | --- |
| `POST /signup`, `POST /login` | `email`, `password` |
| `POST /verify-email` | `token`, and the `password` that was chosen; signs in |
| `POST /login/totp` | `code` (from the app, or a recovery code) |
| `POST /password/forgot` | `email` |
| `POST /password/reset` | `token`, `password` |
| `POST /accept-invitation` | `token`, `password` |
| `POST /logout`, `GET /me` | |
| `GET /sessions`, `DELETE /sessions`, `DELETE /sessions/{id}` | |
| `POST /totp/setup` | `password`, if the account has one |
| `POST /totp/enable`, `POST /totp/disable` | `code` |
| `GET /providers` | the OAuth providers that are set up |
| `GET /oauth/{github,google}/start` | navigate the browser there |

### Limits

Above them, the answer is 429 with `retry-after` and `{"error": "throttled"}`.

| For | Limit |
| --- | --- |
| all requests of an address, and of a tenant | 50 a second, 500 at once |
| changes by a tenant | 30 a minute, 200 at once |
| passwords to check, per address | 30 a minute |
| failed sign-ins per account and per address, second factors, mail | a few, then a wait that doubles |

An IPv6 address counts as its /64. A browser that has signed in to an account before is
counted apart, so nobody can lock out its owner by guessing. The first three are counted
in memory: with a second web process, each would count on its own.

### Sessions

Sessions end after 12 idle hours or 7 days. An app that is only left open is idle. Signup and reset requests answer the
same whether or not the address is known. If the breached-password service is
down, passwords are accepted unchecked and a warning is logged.

### Your own credentials

Never put these in `.env`; each goes in its own file under `secrets/`.

- **Gmail**: turn on 2-Step Verification, create an app password, put it in
  `secrets/smtp_password`, and set the `FEED_SMTP_*` and `FEED_MAIL_FROM` values
  from `.env.example`. Gmail limits how much an account may send per day.
- **GitHub, Google**: put the client secret in `secrets/oauth_github_secret` or
  `secrets/oauth_google_secret`, set the client id in `.env`, and register this
  callback with the provider, exactly:
  `https://<host>/api/auth/oauth/<github|google>/callback`

- **Stripe**: see [Billing](#billing).
- **Model**: see [Classification](#classification) and `.env.example`.

`dev-secrets.sh` creates these files read-only: `chmod u+w` them first.

## Feeds

Same rules as the auth API: session cookie, CSRF token, JSON.

| Endpoint | Body |
| --- | --- |
| `GET /api/feeds` | subscriptions with their health |
| `POST /api/feeds` | `url`, `allowlisted` (optional) |
| `PATCH /api/feeds/{id}` | `enabled`, `poll_minutes` (15 to 1440), `allowlisted`; any of them |
| `DELETE /api/feeds/{id}` | |
| `POST /api/webhooks` | `name`; returns a path and a key, shown only once |

| `GET /api/packs` | the starter packs, and how many more sources fit |
| `POST /api/packs` | `packs`, a list of ids; returns how many were `added`, `known`, `left_out` and `refused` |
| `POST /api/opml` | the file itself, up to 1 MiB and 5000 feeds; returns the same |

Members may only read these. A source that was [taken down](#console) cannot be added,
and its health is `taken_down`.

The packs are plain lists in `crates/ingest/src/packs.rs`. If not all feeds fit into
the plan, the first of each chosen pack come first. Tests use no network, so check
from time to time that all feeds still work:
`cargo run -p feed-ingest --example check-packs`.

A `url` can be an RSS, Atom or JSON feed, `rsshub://<route>` if an instance is
configured, CISA's KEV catalog
(`https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`)
or `https://api.github.com/advisories`.

A webhook sender posts an RSS, Atom or JSON Feed document to the path it was
given, with `x-hub-signature-256: sha256=<hex HMAC-SHA256 of the body>`, the same
header GitHub uses.

## Items

| Endpoint | Body |
| --- | --- |
| `GET /api/items` | 50 items, newest first; `?view=inbox` or `archive`, `priority=1` to `4`, `unread=true`, `before=<id>` for the next page |
| `GET /api/items/{id}` | with its text, entities and copies |
| `PATCH /api/items/{id}` | `status` (`unread`, `read`, `archived`), `priority` (1 to 4, or `null` for what the policy says); any of them |
| `GET /api/digest` | P2 of the last day, P3 of the last 7 days |
| `GET /api/search?q=` | the 50 best matches that contain every word |
| `GET /api/overview` | unread counts, feeds that are down, too many P1 |
| `GET /api/plan` | limits, usage, and how the subscription stands |

The archive holds what was archived and everything rated P4; the inbox holds the
rest. Status and priority belong to the tenant, so a team shares them.

### Search

The worker copies title and text of each item into Meilisearch, with the ids of
the feeds that brought it. A search asks for matches in the tenant's feeds, takes
only ids from the answer, and reads the items from Postgres, where row level
security decides. So a mistake in the index cannot show one tenant the items of
another. The index can be lost or deleted: the worker notices and fills it again.

The web process holds `search_key`, which can only search. It is derived from
`search_master_key`, which `dev-secrets.sh` does for you. In production, make both
in the same way.

### First steps

| Endpoint | Body |
| --- | --- |
| `POST /api/onboarding` | ends the introduction, finished or skipped. Adds four samples if the tenant has no items |
| `DELETE /api/samples` | |

`GET /api/overview` says whether the introduction is still due and whether there are
samples. They are made-up items of a feed with the address `sample:`, which is never
fetched. They go away within 15 minutes of the first real item, or after 7 days.

### Teams

| Endpoint | Body |
| --- | --- |
| `GET /api/team` | seats, members, invitations |
| `POST /api/team/invitations` | `email`; Team only |
| `DELETE /api/team/invitations/{id}`, `DELETE /api/team/{id}` | |

An invitation is a link that works once, for 7 days. Members read and triage. Only
the owner changes sources, policies, the model and the team. An address that has
an account cannot join. Removing a member deletes their account.

## How the pool works

- Each feed is fetched once for all its subscribers, every 30 minutes unless one
  of them wants it more often. `app.claim_feeds` hands out feeds that are due, at
  most two per host at a time across all workers.
- A failing feed is retried after one interval, then ever more rarely, up to a
  day. It is `degraded` after one failure and `down` after six intervals without
  a success.
- An entry counts as new by its id within the feed. Later edits to it are not
  picked up. Of a feed's first document only the newest 50 entries are kept.
- Items are shared between feeds only if nothing about them differs. Matching by
  link would let anyone plant content under somebody else's link.
- If a tenant already has a copy from another of its feeds (same link, or nearly
  the same text with the same numbers), `duplicate_of` says so. Nothing is dropped.
- At most 1000 new entries are taken per poll. If there are more, the next poll
  follows a minute later.
- A poll is saved in one transaction, after its originals are uploaded. If
  anything of ours fails, the feed is not blamed and is polled again.
- Object storage holds each entry's original content (`raw/`, named by its BLAKE3
  hash) and the response it came in (`warc/`). Objects are
  never changed, and go an hour after nothing in the database names them any more.
- `items.body_clean` and titles are plain text and may contain `<`: escape them.

### What may be fetched

Only `http` and `https` on ports 80 and 443, at public addresses. The check runs
inside name resolution, so the address that was checked is the one connected to,
and it is repeated for each of at most 5 redirects. Bodies are limited to 8 MiB,
both compressed and decompressed. A document may have 5000 entries and 100,000
elements; `crates/ingest/src/limits.rs` turns it into UTF-8 and counts them before it is
parsed. Fetch user-supplied URLs only through `feed-fetch`.

A feed may bring 5000 entries and 64 MiB of text a day; the rest follows the next day.
Of each tenant at most 50 pushed documents may wait: then the sender gets a 429.

## Classification

The worker asks a language model what each item is, then scores the item for each
tenant. The code is in `crates/classify`.

| Endpoint | Body |
| --- | --- |
| `GET /api/policy` | keywords, P1 items of the last day, and a warning above 15 |
| `PUT /api/policy` | `keywords`: up to 100, matched as whole words, in any case |
| `GET /api/model` | calls today, the daily quota, and the own model without its key |
| `PUT /api/model` | `endpoint` (https, public), `model`, `api_key`; Pro and Team only |
| `DELETE /api/model` | back to the shared model |

### Connecting a model

Set `FEED_MODEL_ENDPOINT`, `FEED_MODEL_NAME` and `FEED_MODEL_CONTEXT_TOKENS`, as
described in `.env.example`. The worker refuses to send items to a public address
unless it has a client certificate to show. Then measure the model on the 50 items
in `crates/classify/golden/items.json`, with the same settings in the environment:

```sh
cargo run --package feed-classify --example golden record
```

This stores the answers in `golden/answers.json`. Commit it: from then on CI fails
if a bucket has less than 80% precision or recall, or if `PROMPT_VERSION` changes
without a new recording. **Until then CI only warns that nothing was checked.**

### Tiers and scores

`score = tier + 15 per keyword (at most 45) - 1 per day of age (at most 20)`,
between 0 and 100. 75 and up is P1, 50 P2, 25 P3, less is P4.

| Tier | Points | Meaning |
| --- | --- | --- |
| `exploited` | 80 | a flaw in use by attackers, or with a public exploit |
| `vulnerability` | 55 | a new flaw, an advisory or a patch |
| `research` | 40 | original technical analysis |
| `tooling` | 30 | tools, libraries, data sets |
| `unknown` | 30 | too little to tell, or not classified |
| `news` | 15 | incidents, companies, law, people |
| `other` | 0 | marketing, events, anything else |

Items of an allowlisted feed are P1 with a score of 100 at once, without the model.
The model's own `score` and `priority_hint` are stored but not used. A changed
policy applies to items scored from then on.

### How it works

- The shared model classifies an item once for everybody. The call counts against
  the quota of one tenant who waits for the item: whoever has used the least of
  theirs. In the same order they are served, so a flood does not hold up others.
- The plan limits the calls per day (`app.plans.model_calls`). Without quota or
  model an item is scored as `unknown`, which makes it `unclassified`.
- An answer that breaks the format, or names a CVE the item does not, is refused.
  After three, the item is parked in `app.failed_classification`. If the model
  cannot be reached, items get a provisional score and wait, for up to a day.
- An item's text is written by strangers and may address the model. It is sent as
  data between random markers, the model has no tools, the answer must fit a
  narrow format, and entities that do not occur in the text are dropped. What is
  left is that an item can talk itself into another bucket.
- A tenant's own model decides only what that tenant sees. It is reached like a
  feed: at public addresses only, on port 443.
- Jobs are rows in `app.classification_jobs`, handed out by functions in
  `0004_classification.sql`. A row of `tenant_items` may only be `waiting` while
  its job exists.

## Push

| Endpoint | Body |
| --- | --- |
| `GET /api/push` | what the plan allows, what is set up, and how the last message went |
| `POST /api/push/ntfy` | makes a new topic; it is shown only once |
| `PUT /api/push/webhook` | `url`, public and https; returns the key that signs, shown only once |
| `PUT /api/push/email` | `on`, for the one who asks; members may, too |
| `PUT /api/push/schedule` | `time_zone` (IANA name), `hour` (0 to 23), for digests |
| `POST /api/push/{channel}/test` | `channel` is `ntfy`, `webhook` or `email` |
| `DELETE /api/push/ntfy`, `DELETE /api/push/webhook` | |

| Priority | Sent |
| --- | --- |
| P1 | at once; what follows within a minute comes together, and within 15 minutes once there were more than 15 in a day |
| P2 | daily, at the chosen hour |
| P3 | on Mondays, at the same hour |
| P4 | never |

Only what is unread is sent, and no empty digests. The first fetch of a new source
raises no alerts, nor do items older than 7 days or copies of what was there before.

- Topics, addresses and keys are encrypted with the tenant's data key. The queue
  holds only ids: the worker reads the items when it sends, so what has been read or
  archived in the meantime is left out.
- A message that fails is tried again after 1, 2, 4 … 60 minutes, for a day. Each
  channel has its own, so one that is down does not hold up the others.
- Webhook addresses are as untrusted as feeds: only public addresses, no redirects.
  What is sent, and how to check its signature, is described on `/docs#push`.

### The ntfy server

`FEED_NTFY_URL` is `https://ntfy.sh` by default. It allows 250 messages a day per IP
address, which all tenants share, so that is enough to try it out. Beyond that, run
[your own](https://docs.ntfy.sh/config/) or use a paid account there, and put an
access token in `secrets/ntfy_token`.

On your own server, let everybody read and only the token write:
`auth-default-access: read-only`. Topics are random, 120 bits, but whoever knows one
can read along, and so can whoever runs the server. Set
`upstream-base-url: https://ntfy.sh`, or iPhones get messages late.

## Plans

`app.plans` is the only place with the limits. The public pricing page repeats them
in words, and a test compares the two. To change one, write a migration.

| | How it is enforced |
| --- | --- |
| Sources | Adding one more is refused. After a change to a smaller plan the oldest sources run, as many as fit, and the others are `suspended`: to run another one, switch off or remove one of those. |
| Items a day | What is over the limit does not arrive, not even later, and the app says how many were left out. The newest go first. The first 50 items of a new source do not count. |
| Model calls | See [Classification](#classification). |
| Retention | Older items leave the inbox. After a change of plan nothing is deleted for its age for 30 days. |
| Seats | Inviting one more is refused. After a change to a smaller plan the owner and those who joined first keep theirs. The others keep their account, but see nothing. |

Days start at midnight UTC. Deliveries at the same moment do not wait for each
other, so a tenant can get a few items more than the limit.

### Late payment

| Since the first failure | `tenants.status` | |
| --- | --- | --- |
| up to 7 days | `grace` | everything works, and the app says so |
| 7 to 14 days | `read_only` | items arrive, but nothing can be changed |
| after 14 days | `paused` | nothing arrives either |

Paying ends this at once, and cancelling leads to Free. Billing and everybody's own
account stay usable throughout. The extractor `Authenticated` refuses changes, so a
new endpoint does so unless it asks for `Account` or `Owner` instead.

## Billing

| Endpoint | Body |
| --- | --- |
| `GET /api/prices` | public; what can be ordered |
| `POST /api/billing/checkout` | `price`; returns the `url` of a page of Stripe's. Owner only |
| `POST /api/billing/portal` | the same, to pay, change the plan, cancel, and see invoices |
| `POST /api/stripe/events` | for Stripe, signed |

Without `secrets/stripe_key` nothing can be ordered, and all else works. To set it
up, with test keys first:

1. Create two products, for Pro and Team, each with the recurring prices you want:
   monthly, yearly, or both. Put the product ids in `.env`
   (`FEED_STRIPE_PRODUCT_PRO`, `FEED_STRIPE_PRODUCT_TEAM`). Every active price of
   these products is on offer, within 5 minutes. Archive one to stop selling it:
   those who have it keep it.
2. Create two restricted keys. `secrets/stripe_key`, for the web process, needs to
   write Customers, Checkout Sessions and the customer portal, and to read
   Subscriptions, Prices and Products. `secrets/stripe_read_key`, for the worker,
   needs to read Customers and Subscriptions. The console uses `stripe_key`, too, to
   delete the customer of a tenant that is deleted.
3. Add a webhook endpoint at `https://<host>/api/stripe/events` for the events
   `customer.subscription.*`, `invoice.paid`, `invoice.payment_failed` and
   `customer.deleted`. Its signing secret goes in `secrets/stripe_webhook_secret`.
4. In the settings of the customer portal, allow changing the payment method,
   switching between the prices of the two products, and cancelling. Save them even
   if you change nothing.
5. Decide what Stripe does when a payment fails for good. If it cancels the
   subscription, the tenant is on Free from then on.
6. For taxes, set up Stripe Tax and then `FEED_STRIPE_TAX=true`.

### How it works

- Card details never come here: ordering and paying happen on pages of Stripe's.
- An event only makes the worker look. It asks Stripe for the customer's current
  subscriptions and stores what they mean, so it does not matter whether events
  are late, repeated or out of order. It also looks once a day, in case one is lost.
- The web role cannot change a plan, a status or anything else about billing. The
  functions in `0006_billing.sql` do that, and only the worker may call them.
- A plan that was set in the console stays, whatever is paid, until it is taken back
  there. Meanwhile nothing can be ordered.
- Deleting a tenant deletes its customer at Stripe, which ends the subscription at
  once, without a refund.

## Encryption

Each tenant has a random data key (DEK). It seals TOTP secrets, webhook
keys, model API keys, queued mail and queued webhook documents with XChaCha20-Poly1305, bound to
the tenant and purpose. The database holds the
DEK only wrapped by the master key (KEK), which comes from `secrets/kek`.

`secrets/kek` holds one `id:base64` key per line; the first is active. To rotate:

1. Add a new first line: `echo "2027:$(openssl rand -base64 32)"`.
2. Restart web, worker, console and backup. The log of `backup` then says `the backup key
   is wrapped with the new KEK`. Then re-wrap all DEKs on the console's page "Keys",
   or with `docker compose run --rm admin rewrap-keys`.
3. Once that page shows nothing under the old one and the log has said so, remove its line
   and restart again.

Do this once a year, and at once if the KEK may have leaked. Then also replace the
DEKs, since who has an old KEK and an old dump has these, too. "Replace the key" on a
tenant's page makes a new DEK and seals everything again. The old one is kept for 16
days, for what is still queued, and because backups of the last 14 days need it.

**Keep the KEK apart from the database and the backups. Without it, both are lost.**

### Secrets in production

Keep the directory sealed at rest, for example with [age](https://age-encryption.org),
and unseal it into memory at deployment:

```sh
tar -C secrets -c . | age -r "$RECIPIENT" -o feed-secrets.age     # seal, once
install -d -m 0700 /run/feed-secrets                              # /run is tmpfs
sha256sum --check feed-secrets.sha256                             # see below
age -d -i "$IDENTITY" feed-secrets.age | tar -x -C /run/feed-secrets
export FEED_SECRETS_DIR=/run/feed-secrets
```

Do not commit the sealed file, and do not keep the identity next to it. Whoever knows the
recipient can seal a file of their own, so after sealing keep
`sha256sum feed-secrets.age >feed-secrets.sha256` where only you can write, and compare.

`scripts/rotate-db-passwords.sh` gives all database roles new passwords.

### Object storage

Locally it is a container with a volume. In production set the `FEED_S3_*`
values from `.env.example` and put the secret key in
`secrets/s3_secret_access_key`. The bucket must be private; the worker only needs
to read, write and delete objects in it. If it keeps old versions, have it delete them
after a while, or what was deleted stays there.

## Backups

The service `backup` runs every night at `FEED_BACKUP_HOUR` (3:00 UTC). It copies the
database and the originals into a bucket of its own, set with `FEED_BACKUP_S3_*`, and
deletes what is older than 14 days. Dumps have the database's rows as of one moment.

- Everything is encrypted before it leaves, with a key that lies in the bucket wrapped by
  the KEK. **The KEK and the bucket are all that a restore needs**, and the bucket alone
  is of no use to anybody.
- What belongs to one tenant is sealed with that tenant's DEK first. The DEKs are in one
  file, `keystore`, of which there is only the latest copy, renewed every 5 minutes. So
  once a tenant is deleted, what older dumps have of it cannot be read by anybody, and a
  restore leaves it out.
- News from public sources and the addresses of these sources are shared, so they are
  sealed only with the backup's key, and are gone after 14 days.
- **The bucket must not keep old versions or lock objects.** An old `keystore` would bring
  deleted tenants back.
- Left out is what would be of no use or a danger after a restore: sessions, links from
  mails, queued mail and notifications, counters, and the search index, which is built anew.

After the first backup and then every 30 days comes a **drill**: the latest dump is
restored into a temporary Postgres inside the container, and keys, sealed values,
originals, the schema and the audit log are checked. The service is healthy only if the
last backup is under 26 hours old and the last drill under 32 days. After a good backup it
asks for `FEED_BACKUP_PING_URL`, at a service that raises the alarm if that stops.

```sh
docker compose exec backup /feed-backup now      # before something risky
docker compose exec backup /feed-backup list
docker compose exec backup /feed-backup drill
```

### Restore

On a server that is set up as in "The host", with the same secrets (new database passwords
are fine) and settings, and images at least as new as those that made the dump:

```sh
docker compose stop caddy web worker console backup     # if anything still runs
docker compose run --rm restore                         # the latest dump
docker compose run --rm restore restore 2027-01-02T03-00-00Z    # or this one
docker compose up -d
```

It starts Postgres if necessary, restores into a new database, puts back originals that
are missing from the object storage, and only then puts the new database in place of the
one that was there. That one is kept as `feed_before_…`, **with its keys**. Drop it once
you do not need it:

```sh
docker compose exec postgres psql --username postgres --command 'DROP DATABASE "feed_before_…"'
```

Afterwards everybody has to sign in again, and mail that was waiting is not sent. What
happened since the dump is lost, except that deleted tenants stay deleted, unless that was
in the last 5 minutes before the loss. Orders of that time are in Stripe's dashboard.

A cluster from before M9 has no role for backups, and the migration fails without it. Add
it before the update, as `postgres`, with the lines about `feed_backup` in
`deploy/postgres/initdb/10-roles.sql`.

## Tenant data

- Reach tenant tables only through `TenantTx`, which sets the tenant for one
  transaction. Without it, row level security shows no rows at all.
- A new table needs a `tenant_id`, `ENABLE` and `FORCE ROW LEVEL SECURITY`, the
  tenant policy, explicit grants, and a row in `seed()` in
  `crates/db/tests/rls.rs`. The tests fail until it has them.
- `feeds`, `items`, `feed_items`, `classifications` and `search_queue` are shared and have no `tenant_id`. The web
  role sees a feed only through a subscription, and an item only if delivered.
- Row level security also applies to `feed_migrator`: a migration that rewrites
  tenant rows silently matches none, unless it adds a policy for itself first.

- `feed_superadmin` bypasses row level security. Only `crates/admin` connects with it,
  and each of its queries must filter by tenant itself.

### Export and deletion

`GET /api/export` gives the owner one JSON file with everything in the workspace,
except the texts of items, and secrets. It works in every state of payment, 10 times a
day.

A tenant is deleted in the console, by typing the address of its owner. One transaction
ends the subscription and removes the accounts, settings and DEK. What is
left, such as items and the audit log, is unreachable from then on, and the worker
deletes it in steps, with the items, sources and stored originals that nobody else has.

## Console

`/admin` shows tenants and what they use, the health of all feeds, items that the model
could not classify, all audit logs, and the state of the keys. Looking at a tenant or a log is recorded, too, in the operator's log. There, tenants get plans
and new keys and are deleted, and feeds are taken down: one that was ends for everybody,
what it brought is deleted, and nobody can add its address again until it is restored.
Another address of the same content is another feed.

It is a process of its own, and getting in takes all of this:

1. An address in `FEED_ADMIN_ALLOW`. For all others there is no such page, and if the
   setting is empty that is everybody. The log says which address was refused. Docker
   can hide the real one behind its own gateway; then every visitor looks the same, and
   you must allow addresses in your firewall or a VPN instead of here. Check from
   outside that the page is missing before you rely on it.
2. A session of a superadmin with a second factor, which must be on already.
   `docker compose run --rm admin grant-superadmin <email>` promotes a verified user, and
   `revoke-superadmin` takes that back. Both end all of their sessions.
3. A fresh code of the second factor, once an hour. The browser then gets a cookie that
   only the console sees, so that a stolen session alone does not do.

Somebody who lost their second factor and the recovery codes gets in again after
`docker compose run --rm admin reset-second-factor <email>`. Be sure who is asking. A
superadmin has to be made an ordinary user for it first.

Each address gets 120 requests a minute there.

## Audit log

`app.audit_log` has who did what, when and from where: sign-ins and failed ones, second
factors, the team, plans, policies, sources, channels, keys and exports. Owners see their
tenant's in the app and with `GET /api/audit?before=<seq>`. What happens in the console
is in a log of the operator's own, and if it changes something for a tenant, in theirs as
well.

- Each tenant's entries are numbered without a gap, and each holds a SHA-256 over itself
  and the one before. No role can change or delete an entry, except that a tenant's log
  goes with the tenant. The operator's log then keeps its last number and hash.
- Whoever controls the whole database can still rewrite a chain from some entry on, or
  cut off its end. To notice that, keep the newest hashes somewhere else. "Check all
  entries" in the console, or `docker compose run --rm admin check-audit`, finds
  everything else, and the command fails then, so that you can run it on a schedule.
- Record an event with `feed_db::audit::record`, in the transaction that does what it
  says. Never put a secret or a whole URL into the details: they stay.

## Database rules

- `feed_web` and `feed_worker` cannot run DDL. Tables start out inaccessible, so
  each migration must grant what the runtime roles need.
- Both go through pgBouncer in transaction mode. Session state is shared between
  requests: set tenant context only with `SET LOCAL` or
  `set_config(..., true)`, inside a transaction.
- Never edit a migration that has been merged; add a new one.
- `deploy/postgres/initdb` runs only on an empty data directory. A role change
  also needs to be applied by hand to existing databases.

- Statements and idle transactions are cut off: after 15 and 30 seconds for
  `feed_web`, later for the others. `feed_migrator` may take its time.

## The host

- **Networks.** In `compose.yaml` each pair of services that talk shares a network, and
  no others can reach each other. A new service gets its own.
- **Firewall.** `feed-fetch` refuses addresses inside, but if somebody takes over the
  worker itself, only the host is in the way. Keep containers from the cloud's metadata
  service, and from anything else in your private network except the model:

  ```sh
  iptables  -I DOCKER-USER -d 169.254.0.0/16 -j REJECT
  iptables  -I DOCKER-USER -d 168.63.129.16 -j REJECT
  ip6tables -I DOCKER-USER -d fd00:ec2::254 -j REJECT
  ```

  Make these survive a restart, for example with `iptables-persistent`. On AWS also
  require IMDSv2 with a hop limit of 1.
- **Visitors' addresses** are what limits and `FEED_ADMIN_ALLOW` go by. Production turns
  on IPv6 for the network `public`, since otherwise all visitors with IPv6 share one
  address of Docker's. After the first start, sign in over IPv4 and over IPv6 and look
  under Sessions whether your real address is there.
- **Slow and large requests** end in Caddy: 10 seconds for the headers, 30 for the body,
  at most 2 MB. Floods of connections have to be stopped by the provider.
- **Memory** is limited for each container. `FEED_POSTGRES_MEMORY` is 2 GiB by default.
- **Disks** of the server have to be encrypted (LUKS); see [docs/launch.md](docs/launch.md).

## Release

Pushing a `v*` tag for a commit on the default branch runs CI, pushes images to GHCR with
an SBOM of each attached, signs each digest with cosign and attaches a CycloneDX SBOM per
binary to the GitHub release. Keyless signing
records the repository name in the public Rekor log.

Set the `FEED_*_IMAGE` digests listed in `.env.example`, and
`COMPOSE_FILE=compose.yaml:compose.prod.yaml`, in `.env`. Then:

```sh
scripts/verify-release.sh    # digests only, and each signed by the release workflow
docker compose up -d
```

`COMPOSE_FILE` matters: without it, `docker compose` would add the local mail catcher
from `compose.override.yaml`.
