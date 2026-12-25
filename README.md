# Feed

Multi-tenant feed triage for security researchers.

Status: **M0** (skeleton, CI, supply chain). There are no product features yet:
the web app and worker boot, connect to Postgres and report health.

## Layout

| Path | Purpose |
| --- | --- |
| `crates/web` | HTTP application |
| `crates/worker` | Background jobs (none yet) |
| `crates/migrate` | Applies migrations and exits; the only binary with DDL rights |
| `crates/db` | Connection settings, embedded migrations, privilege tests |
| `crates/common` | Configuration, logging, health checks, shutdown |
| `crates/ffi` | The only crate where `unsafe` and C are allowed |
| `deploy/` | Postgres (with pgmq), pgBouncer and Caddy |

## Run it

Needs Docker with Compose; the Rust toolchain installs itself through rustup.

```sh
scripts/dev-secrets.sh       # once: random credentials in ./secrets (gitignored)
docker compose up --build
curl --insecure https://localhost/healthz
```

Caddy issues a local certificate for `localhost`, hence `--insecure`. There is no
HTTP listener. Set `FEED_HTTPS_PORT` if 443 is taken.

## Check it

| Command | Covers |
| --- | --- |
| `cargo test --workspace` | Unit tests |
| `scripts/test-db.sh` | Role privileges and pool isolation, on real Postgres and pgBouncer |
| `scripts/smoke.sh` | Boots the full stack: TLS, headers, container hardening, secret leaks |
| `scripts/policy.sh` | `unsafe` confinement, digest and commit pinning, no committed secrets |
| `cargo +nightly-2026-12-25 miri test -p feed-ffi` | Undefined behaviour in `crates/ffi` |
| `cargo deny check`, `cargo audit --deny warnings` | Advisories, licenses, sources |

CI runs all of these on every push, and daily to catch new advisories.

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
