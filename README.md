# Feed

Multi-tenant feed triage for security researchers.

Status: **M1** (accounts, tenancy, encryption). People can sign up, sign in and
use a second factor through the JSON API. Feeds and the UI come later, so the
pages that emailed links point to do not exist yet.

## Layout

| Path | Purpose |
| --- | --- |
| `crates/web` | HTTP application |
| `crates/worker` | Sends queued mail, deletes expired rows |
| `crates/admin` | Operator commands |
| `crates/auth` | Accounts, sessions, second factor, OAuth |
| `crates/mail` | Encrypted mail queue and SMTP |
| `crates/crypto` | Envelope encryption, random tokens |
| `crates/migrate` | Applies migrations and exits; the only binary with DDL rights |
| `crates/db` | Connections, migrations, tenant transactions, key store |
| `crates/common` | Configuration, logging, health checks, shutdown |
| `crates/testing` | Support for integration tests |
| `crates/ffi` | libsodium binding; the only crate where `unsafe` and C are allowed |
| `deploy/` | Postgres (with pgmq), pgBouncer and Caddy |

## Run it

Needs Docker with Compose; the Rust toolchain installs itself through rustup.

```sh
scripts/dev-secrets.sh       # once: random credentials in ./secrets (gitignored)
docker compose up --build
curl --insecure https://localhost/healthz
```

All mail is caught locally: read it at <http://localhost:8025>.

Caddy issues a local certificate for `localhost`, hence `--insecure`. There is no
HTTP listener. If 443 is taken, set `FEED_HTTPS_PORT` and `FEED_PUBLIC_URL`.
`.env.example` lists every setting.

## Check it

| Command | Covers |
| --- | --- |
| `cargo test --workspace` | Unit tests |
| `scripts/test-db.sh` | Tenant isolation, role privileges and the auth API, on real Postgres and pgBouncer |
| `scripts/smoke.sh` | Boots the full stack: TLS, hardening, signup by mail, key rotation, secret leaks |
| `scripts/policy.sh` | `unsafe` confinement, digest and commit pinning, no committed secrets |
| `cargo +nightly-2026-12-25 miri test -p feed-ffi` | Undefined behaviour in `crates/ffi` |
| `cargo deny check`, `cargo audit --deny warnings` | Advisories, licenses, sources |

CI runs all of these on every push, and daily to catch new advisories.

## Auth API

Everything is under `/api/auth`, takes and returns JSON, and reports failures as
`{"error": "<code>"}`. Mutating requests need the value from `GET /csrf` in an
`x-csrf-token` header, together with the cookie it sets.

| Endpoint | Body |
| --- | --- |
| `POST /signup`, `POST /login` | `email`, `password` |
| `POST /verify-email` | `token` |
| `POST /login/totp` | `code` (from the app, or a recovery code) |
| `POST /password/forgot` | `email` |
| `POST /password/reset` | `token`, `password` |
| `POST /logout`, `GET /me` | |
| `GET /sessions`, `DELETE /sessions`, `DELETE /sessions/{id}` | |
| `POST /totp/setup`, `POST /totp/enable`, `POST /totp/disable` | `code`, except for setup |
| `GET /oauth/{github,google}/start` | navigate the browser there |

Sessions end after 12 idle hours or 7 days. Signup and reset requests answer the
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

`dev-secrets.sh` creates these files read-only: `chmod u+w` them first.

## Encryption

Each tenant has a random data key (DEK). It seals TOTP secrets and queued mail
with XChaCha20-Poly1305, bound to the tenant and purpose. The database holds the
DEK only wrapped by the master key (KEK), which comes from `secrets/kek`.

`secrets/kek` holds one `id:base64` key per line; the first is active. To rotate:

1. Add a new first line: `echo "2027:$(openssl rand -base64 32)"`.
2. Restart web and worker, then run `docker compose run --rm admin rewrap-keys`.
3. Remove the old line and restart again.

**Back up the KEK apart from the database. Without it, sealed data is lost.**

Deleting a tenant deletes its DEK. For that to reach backups too, dumps of the
data must exclude the `keystore` schema (`pg_dump --exclude-schema=keystore`),
and the keystore must be backed up separately, keeping only the latest copy.

### Secrets in production

Keep the directory sealed at rest, for example with [age](https://age-encryption.org),
and unseal it into memory at deployment:

```sh
tar -C secrets -c . | age -r "$RECIPIENT" -o feed-secrets.age     # seal, once
install -d -m 0700 /run/feed-secrets                              # /run is tmpfs
age -d -i "$IDENTITY" feed-secrets.age | tar -x -C /run/feed-secrets
export FEED_SECRETS_DIR=/run/feed-secrets
```

Do not commit the sealed file, and do not keep the identity next to it.

## Tenant data

- Reach tenant tables only through `TenantTx`, which sets the tenant for one
  transaction. Without it, row level security shows no rows at all.
- A new table needs a `tenant_id`, `ENABLE` and `FORCE ROW LEVEL SECURITY`, the
  tenant policy, explicit grants, and a row in `seed()` in
  `crates/db/tests/rls.rs`. The tests fail until it has them.
- Row level security also applies to `feed_migrator`: a migration that rewrites
  tenant rows silently matches none, unless it adds a policy for itself first.

To make a verified user superadmin:
`docker compose run --rm admin grant-superadmin <email>`

## Database rules

- `feed_web` and `feed_worker` cannot run DDL. Tables start out inaccessible, so
  each migration must grant what the runtime roles need.
- Both go through pgBouncer in transaction mode. Session state is shared between
  requests: set tenant context only with `SET LOCAL` or
  `set_config(..., true)`, inside a transaction.
- Never edit a migration that has been merged; add a new one.
- `deploy/postgres/initdb` runs only on an empty data directory. A role change
  also needs to be applied by hand to existing databases.

## Release

Pushing a `v*` tag runs CI, pushes images to GHCR, signs each digest with cosign
and attaches a CycloneDX SBOM per binary to the GitHub release. Keyless signing
records the repository name in the public Rekor log.

Verify a digest before deploying it:

```sh
cosign verify ghcr.io/ariehant/feed-web@sha256:... \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/[Aa]riehant/[Ff]eed/\.github/workflows/release\.yml@refs/tags/v'
```

Then set the `FEED_*_IMAGE` digests listed in `.env.example` and run:

```sh
docker compose -f compose.yaml -f compose.prod.yaml up -d
```

Naming the files matters: a plain `docker compose` would add the local mail
catcher from `compose.override.yaml`.
