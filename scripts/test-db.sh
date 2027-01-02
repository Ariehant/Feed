#!/usr/bin/env bash
# Runs the integration tests against a throwaway Postgres + pgBouncer.
set -euo pipefail
cd "$(dirname "$0")/.."

scripts/dev-secrets.sh
compose() { docker compose -f compose.yaml -f compose.test.yaml "$@"; }
cleanup() { compose down --volumes --remove-orphans >/dev/null 2>&1; }
trap cleanup EXIT
cleanup

compose up --detach --build --wait postgres pgbouncer search stripe || { compose logs; exit 1; }
FEED_TEST_PG_PORT=${FEED_TEST_PG_PORT:-55432} \
    FEED_TEST_POOL_PORT=${FEED_TEST_POOL_PORT:-56432} \
    FEED_TEST_SEARCH_PORT=${FEED_TEST_SEARCH_PORT:-57700} \
    FEED_TEST_STRIPE_PORT=${FEED_TEST_STRIPE_PORT:-52111} \
    FEED_TEST_SECRETS=$PWD/secrets \
    cargo test --locked --no-fail-fast --package feed-db --package feed-ingest --package feed-classify --package feed-billing --package feed-push --package feed-web --package feed-admin --package feed-backup --tests -- --ignored --skip within_budget
