#!/usr/bin/env bash
# Builds and boots the whole stack, then checks it from the outside.
# FEED_COMPOSE_EXTRA may name an additional compose file (e.g. for a proxy).
set -euo pipefail
cd "$(dirname "$0")/.."

export FEED_DOMAIN=localhost FEED_HTTPS_PORT=${FEED_SMOKE_PORT:-58443}
base="https://localhost:$FEED_HTTPS_PORT"
files=(-f compose.yaml ${FEED_COMPOSE_EXTRA:+-f "$FEED_COMPOSE_EXTRA"})
work=$(mktemp -d)

compose() { docker compose --project-name feed-smoke "${files[@]}" "$@"; }
down() { compose down --volumes --remove-orphans >/dev/null 2>&1 || true; }
cleanup() {
    local status=$?
    ((status == 0)) || compose logs --tail 40 || true
    down
    rm -rf "$work"
}
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "ok   $*"; }
status() { curl --noproxy '*' --silent --max-time 10 --cacert "$work/ca.crt" --output /dev/null --write-out '%{http_code}' "$1"; }
wait_for_status() {
    local got=
    for _ in {1..20}; do
        got=$(status "$base/healthz" || true)
        [[ $got == "$1" ]] && return
        sleep 1
    done
    fail "/healthz is $got, expected $1"
}

scripts/dev-secrets.sh
down
compose up --detach --build --wait web worker caddy

for _ in {1..20}; do
    compose exec -T caddy cat /data/caddy/pki/authorities/local/root.crt >"$work/ca.crt" 2>/dev/null && break
    sleep 1
done
wait_for_status 200
pass "/healthz answers over verified TLS"

headers=$(curl --noproxy '*' --silent --head --cacert "$work/ca.crt" "$base/missing" | tr -d '\r')
for expected in \
    "strict-transport-security: max-age=63072000; includeSubDomains; preload" \
    "content-security-policy: default-src 'self';" \
    "x-content-type-options: nosniff" \
    "referrer-policy: no-referrer" \
    "permissions-policy: camera=()"; do
    grep --quiet --ignore-case --fixed-strings "$expected" <<<"$headers" || fail "missing header: $expected"
done
if grep --quiet --ignore-case '^server:' <<<"$headers"; then fail "server software is disclosed"; fi
pass "security headers are present on an error response"

tls() { openssl s_client -connect "localhost:$FEED_HTTPS_PORT" -servername localhost -cipher 'DEFAULT@SECLEVEL=0' "$1" </dev/null 2>&1 || true; }
grep --quiet 'Protocol *: TLSv1.2' <<<"$(tls -tls1_2)" || fail "TLS 1.2 does not work"
grep --quiet 'alert protocol version' <<<"$(tls -tls1_1)" || fail "TLS 1.1 was not refused by the server"
pass "TLS 1.1 is refused, TLS 1.2 accepted"

for id in $(compose ps --all --quiet); do
    docker inspect "$id" | jq --exit-status '.[0]
        | .Config.Labels["com.docker.compose.service"] as $service
        | (.Config.User | IN("", "0", "root") | not)
          and .HostConfig.ReadonlyRootfs
          and .HostConfig.CapDrop == ["ALL"]
          and (.HostConfig.SecurityOpt | index("no-new-privileges:true") != null)
          and ([.HostConfig.PortBindings // {} | keys[]] == (if $service == "caddy" then ["443/tcp"] else [] end))' \
        >/dev/null || fail "container is not hardened: $(docker inspect --format '{{.Name}}' "$id")"
    docker inspect "$id" >"$work/inspect"
    for secret in secrets/db_*; do
        if grep --quiet --fixed-strings "$(<"$secret")" "$work/inspect"; then fail "$secret is visible in docker inspect"; fi
    done
done
pass "containers are non-root, read-only, capability-free, and only 443 is published"

compose logs >"$work/logs" 2>&1
for secret in secrets/db_*; do
    if grep --quiet --fixed-strings "$(<"$secret")" "$work/logs"; then fail "$secret is in the logs"; fi
done
pass "no credentials in logs"

rss=$(docker stats --no-stream --format '{{.MemUsage}}' "$(compose ps --quiet worker)")
mib=$(awk '{ v = $1; if (v ~ /GiB/) m = 1024; else if (v ~ /MiB/) m = 1; else m = 0; sub(/[A-Za-z]+/, "", v); print int(v * m + 0.999) }' <<<"$rss")
((mib < 40)) || fail "idle worker uses $mib MiB"
pass "idle worker uses $mib MiB (budget 40)"

compose stop pgbouncer 2>/dev/null
wait_for_status 503
compose start pgbouncer 2>/dev/null
wait_for_status 200
pass "/healthz follows database availability"

compose stop web worker 2>/dev/null
for service in web worker; do
    code=$(docker inspect --format '{{.State.ExitCode}}' "$(compose ps --all --quiet "$service")")
    [[ $code == 0 ]] || fail "$service exited with $code on SIGTERM"
done
pass "services stop cleanly"
