#!/usr/bin/env bash
# Builds and boots the whole stack, then checks it from the outside.
# FEED_COMPOSE_EXTRA may name an additional compose file (e.g. for a proxy).
set -euo pipefail
cd "$(dirname "$0")/.."

export FEED_DOMAIN=localhost FEED_HTTPS_PORT=${FEED_SMOKE_PORT:-58443}
base="https://localhost:$FEED_HTTPS_PORT"
export FEED_PUBLIC_URL=$base FEED_MAIL_PORT=${FEED_SMOKE_MAIL_PORT:-58025}
export FEED_CRAWLER_CONTACT_URL=https://example.com/crawler
export FEED_MODEL_ENDPOINT=http://model:8000/v1 FEED_MODEL_NAME=smoke-model FEED_MODEL_CONTEXT_TOKENS=8192
export FEED_NTFY_URL=http://ntfy:8080
export FEED_ADMIN_ALLOW=
for name in NAME ADDRESS EMAIL COUNTRY HOSTING STORAGE BACKUPS MODEL MAIL; do export "FEED_LEGAL_$name=Smoke"; done
export FEED_SECURITY_CONTACT=mailto:security@example.com
export FEED_STRIPE_PRODUCT_PRO=prod_pro FEED_STRIPE_PRODUCT_TEAM=prod_team
files=(-f compose.yaml -f compose.override.yaml -f scripts/smoke/compose.yaml ${FEED_COMPOSE_EXTRA:+-f "$FEED_COMPOSE_EXTRA"})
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

# Prints the name of the first secret that occurs in a file.
find_secret() {
    local name
    for name in "$FEED_SECRETS_DIR"/{db_*,kek,s3_secret_access_key,search_master_key,search_key,stripe_*,ntfy_token}; do
        if grep --quiet --fixed-strings -- "$(cut -d: -f2 "$name")" "$1"; then
            basename "$name"
            return 0
        fi
    done
    return 1
}
# api <method> <path> [json]: calls the API like a browser would.
api() {
    local path=$2
    [[ $path == /api/* ]] || path="/api/auth$path"
    curl --noproxy '*' --silent --show-error --fail-with-body --max-time 20 --cacert "$work/ca.crt" \
        --cookie "$work/cookies" --cookie-jar "$work/cookies" --request "$1" \
        --header "x-csrf-token: ${csrf:-}" --header 'content-type: application/json' \
        ${3:+--data "$3"} "$base$path"
}
sql() { compose exec -T postgres psql --username postgres --dbname feed --tuples-only --no-align --command "$1"; }
# mailed_token <subject>: waits for a mail and prints the token in its link.
mailed_token() {
    local mail="http://127.0.0.1:$FEED_MAIL_PORT/api/v1" id
    for _ in {1..20}; do
        id=$(curl --noproxy '*' --silent "$mail/messages" |
            jq --raw-output --arg subject "$1" 'first(.messages[] | select(.Subject == $subject) | .ID) // empty')
        if [[ -n $id ]]; then
            curl --noproxy '*' --silent "$mail/message/$id" | jq --raw-output .Text | grep --only-matching --perl-regexp '#token=\K\S+'
            return
        fi
        sleep 1
    done
    fail "no mail titled '$1' arrived"
}

scripts/dev-secrets.sh
# A copy, because some are changed below, and nobody's real Stripe key is used.
export FEED_SECRETS_DIR=$work/secrets
mkdir -m 0700 "$FEED_SECRETS_DIR"
cp secrets/* "$FEED_SECRETS_DIR/"
chmod u+w "$FEED_SECRETS_DIR"/*
for name in stripe_key stripe_read_key stripe_webhook_secret; do
    openssl rand -hex 32 >"$FEED_SECRETS_DIR/$name"
done
printf 'tk_%s' "$(openssl rand -hex 16 | cut -c 1-29)" >"$FEED_SECRETS_DIR/ntfy_token"
: >"$FEED_SECRETS_DIR/ntfy_config"
down
compose --profile admin --profile restore build
# Its password is thrown away. Only the token is used.
hash=$(openssl rand -hex 16 | compose run --rm --no-deps --no-TTY feeds caddy hash-password 2>/dev/null)
cat >"$FEED_SECRETS_DIR/ntfy_config" <<EOF
base-url: http://ntfy:8080
listen-http: ":8080"
auth-file: /state/user.db
auth-default-access: read-only
auth-users: ["feed:$hash:user"]
auth-access: ["feed:feed-*:write-only"]
auth-tokens: ["feed:$(<"$FEED_SECRETS_DIR/ntfy_token")"]
EOF
chmod 0444 "$FEED_SECRETS_DIR"/ntfy_*
compose up --detach --wait web worker console search caddy mail objects feeds model stripe ntfy backup

for _ in {1..20}; do
    compose cp caddy:/data/caddy/pki/authorities/local/root.crt "$work/ca.crt" >/dev/null 2>&1 && break
    sleep 1
done
wait_for_status 200
pass "/healthz answers over verified TLS"

for path in /admin /admin/admin.js /admin/api/state; do
    [[ $(status "$base$path") == 404 ]] || fail "$path is not hidden"
done
pass "nobody sees the console until an address is allowed"

NO_PROXY='*' CURL_CA_BUNDLE=$work/ca.crt scripts/check-launch.sh "$base" >"$work/launch" || fail "$(<"$work/launch")"
pass "the check before a launch finds nothing"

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
          and ([.HostConfig.PortBindings // {} | keys[]] == (if $service == "caddy" then ["443/tcp"]
                                                                  elif $service == "mail" then ["8025/tcp"] else [] end))' \
        >/dev/null || fail "container is not hardened: $(docker inspect --format '{{.Name}}' "$id")"
    docker inspect "$id" >"$work/inspect"
    if leak=$(find_secret "$work/inspect"); then fail "$leak is visible in docker inspect"; fi
done
pass "containers are non-root, read-only, capability-free, and only 443 is published"

email=smoke@example.com
signed_up_at=$SECONDS
password=$(openssl rand -hex 16)
login() { api POST /login "$(jq --null-input --arg e "$email" --arg p "$1" '{email: $e, password: $p}')"; }
csrf=$(api GET /csrf | jq --raw-output .token)
api POST /signup "$(jq --null-input --arg e "$email" --arg p "$password" '{email: $e, password: $p}')"
token=$(mailed_token "Confirm your email address")
api POST /verify-email "$(jq --null-input --arg t "$token" --arg p "$password" '{token: $t, password: $p}')" >/dev/null
api POST /logout
login "$password" >/dev/null
[[ $(api GET /me | jq --raw-output .email) == "$email" ]] || fail "login did not work"
pass "signup, emailed link and login work"

# wait_for <what> <path> <jq filter>: until the filter yields true.
wait_for() {
    for _ in {1..30}; do
        [[ $(api GET "$2" | jq "$3") == true ]] && return
        sleep 1
    done
    fail "$1: $(api GET "$2")"
}
topic=$(api POST /api/push/ntfy | jq --raw-output .name)
# pushed <what> <jq filter>: waits until a message to the topic matches.
pushed() {
    for _ in {1..30}; do
        compose exec -T ntfy wget -qO- "http://127.0.0.1:8080/$topic/json?poll=1" |
            jq --slurp --exit-status "any(.[]; $2)" >/dev/null && return
        sleep 1
    done
    fail "$1"
}
api POST /api/push/ntfy/test '{}' >/dev/null
pushed "the test message did not arrive" '.title == "Push works"'
if compose exec -T ntfy wget -qO- --post-data x "http://127.0.0.1:8080/$topic" >/dev/null 2>&1; then
    fail "the ntfy server takes messages without the token"
fi
pass "a test push arrives at the ntfy server, $((SECONDS - signed_up_at)) s after signup"

api POST /api/feeds '{"url": "http://feeds.example.com/feed.xml"}' >/dev/null
api POST /api/feeds '{"url": "http://inside.example.com/feed.xml"}' >/dev/null
wait_for "the item did not arrive" /api/items \
    'length == 1 and .[0].title == "Smoke advisory" and .[0].excerpt == "Found by the smoke test"'
[[ $(compose exec -T objects sh -c 'find /data/feed/raw /data/feed/warc -type f | wc -l') == 2 ]] ||
    fail "the originals are not in object storage"
compose logs feeds | grep --quiet --fixed-strings '(+https://example.com/crawler)' || fail "no contact URL was sent"
pass "a feed is fetched, stored and delivered"

wait_for "the item was not classified" /api/items \
    '.[0] | .state == "classified" and .tier == "exploited" and .priority == 1 and .summary == "The smoke test found it."'
item=$(api GET /api/items | jq --raw-output '.[0].id')
[[ $(api GET "/api/items/$item" | jq --compact-output .entities) == '[{"kind":"product","value":"Smoke advisory"}]' ]] ||
    fail "an entity that is not in the text was kept, or one that is was lost"
took=$((SECONDS - signed_up_at))
((took < 180)) || fail "the first classified item took $took s"
[[ $(compose logs model | grep --count '"uri":"/v1/chat/completions"') == 1 ]] || fail "not exactly one model call"
[[ $(api GET /api/model | jq .calls_today) == 1 ]] || fail "the call was not counted"
api POST /api/onboarding '{}'
[[ $(api GET /api/overview | jq '[.onboarding, .samples] == [false, false]') == true ]] || fail "samples among real items"
pass "the first classified item arrives $took s after signup (budget 180)"

wait_for "a private address was not refused" /api/feeds \
    'any(.[]; .url == "http://inside.example.com/feed.xml" and .last_error == "unreachable")'
if compose logs feeds | grep --quiet --fixed-strings inside.example.com; then fail "a private address was contacted"; fi
compose logs worker | grep --quiet 'private or reserved address' || fail "the feed failed for another reason"
pass "a name with a private address is never contacted"

hook=$(api POST /api/webhooks '{"name": "Smoke hook"}')
document='{"version": "https://jsonfeed.org/version/1.1", "title": "x", "items": [{"id": "1", "title": "Pushed item", "content_text": "x"}]}'
signature=$(openssl dgst -sha256 -hmac "$(jq --raw-output .secret <<<"$hook")" <<<"$document" | cut -d' ' -f2)
curl --noproxy '*' --silent --fail --max-time 20 --cacert "$work/ca.crt" --data-binary @- \
    --header "x-hub-signature-256: sha256=$signature" "$base$(jq --raw-output .path <<<"$hook")" <<<"$document" ||
    fail "a signed document was refused"
wait_for "the pushed item did not arrive" /api/items 'any(.[]; .title == "Pushed item")'
pass "a signed webhook document is delivered"
pushed "the P1 item was not pushed" '.title == "P1: Pushed item" and (.click | contains("/app/item?id="))'
pass "a P1 item is pushed"

wait_for "the item is not found by search" "/api/search?q=smoke%20advisory" 'any(.[]; .title == "Smoke advisory")'
pass "search finds the item"

price=$(api GET /api/prices | jq --raw-output '.[] | select(.plan == "team") | .price')
[[ $(api POST /api/billing/checkout "{\"price\": \"$price\"}" | jq --raw-output .url) == "$base/app/billing?ordered" ]] ||
    fail "ordering does not lead to the payment page"
customer=$(sql \
    "SELECT stripe_customer_id FROM app.tenants WHERE id = (SELECT tenant_id FROM app.users WHERE email = '$email')")
[[ $(api GET /api/plan | jq --raw-output .name) == free ]] || fail "a plan was given away"
compose exec -T stripe touch "/state/$customer"
event="{\"data\": {\"object\": {\"object\": \"subscription\", \"customer\": \"$customer\"}}}"
# stripe_event <key>: sends the event signed with the key and prints the status.
stripe_event() {
    local now tag
    now=$(date +%s)
    tag=$(printf '%s.%s' "$now" "$event" | openssl dgst -sha256 -hmac "$1" | sed 's/.* //')
    curl --noproxy '*' --silent --max-time 20 --cacert "$work/ca.crt" --output /dev/null --write-out '%{http_code}' \
        --data-binary "$event" --header "stripe-signature: t=$now,v1=$tag" "$base/api/stripe/events"
}
[[ $(stripe_event wrong) == 401 ]] || fail "a forged message about a payment was accepted"
[[ $(stripe_event "$(<"$FEED_SECRETS_DIR/stripe_webhook_secret")") == 204 ]] || fail "a message from Stripe was refused"
wait_for "the plan did not follow the payment" /api/plan '.name == "team" and .payment.subscribed and .limits.seats == 10'
pass "an order leads to the paid plan, a forged message does not"

# Everything secret that the database has is encrypted or hashed.
compose exec -T postgres pg_dump --username postgres feed >"$work/dump"
if leak=$(find_secret "$work/dump"); then fail "$leak is in the database"; fi
if grep --quiet --fixed-strings -e "$topic" -e "$password" -e "$(jq --raw-output .secret <<<"$hook")" "$work/dump"; then
    fail "a topic, password or webhook key is in the database"
fi
pass "no secrets in the database"

# From one container to another, as somebody who took over the first would go.
# reaches <service> <host> <port>
reaches() {
    docker run --rm --network "container:$(compose ps --quiet "$1")" --entrypoint nc feed-smoke-feeds \
        -z -w 2 "$2" "$3" >/dev/null 2>&1
}
for path in "web pgbouncer 6432" "worker pgbouncer 6432" "console postgres 5432" "backup postgres 5432"; do
    read -r from to port <<<"$path"
    reaches "$from" "$to" "$port" || fail "$from does not reach $to:$port"
done
for path in "web worker 8080" "web console 8080" "web postgres 5432" "web mail 1025" "worker web 8080" \
    "worker console 8080" "worker caddy 443" "worker postgres 5432" "console web 8080" \
    "search worker 8080" "caddy pgbouncer 6432" "caddy postgres 5432" "caddy search 7700"; do
    read -r from to port <<<"$path"
    if reaches "$from" "$to" "$port"; then fail "$from reaches $to:$port"; fi
done
pass "a service reaches only the others that it needs"

# The app itself, in a browser that trusts exactly this server's key.
npm --prefix scripts/e2e ci --ignore-scripts --no-audit --no-fund --silent
spki=$(tls -tls1_2 | openssl x509 -noout -pubkey | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64)
browser_tests() {
    E2E_BASE=$base E2E_MAIL=http://127.0.0.1:$FEED_MAIL_PORT E2E_SPKI=$spki E2E_EMAIL=$email E2E_PASSWORD=$password \
        E2E_TOTP=${totp_secret:-} E2E_RECOVERY=${recovery:-} \
        NODE_EXTRA_CA_CERTS=$work/ca.crt NO_PROXY=localhost,127.0.0.1 \
        npm --prefix scripts/e2e run "$1" >"$work/e2e" 2>&1 || fail "$(<"$work/e2e")"
}
browser_tests test
pass "the app works in a browser: $(sed -n 's/^ℹ pass //p' "$work/e2e") tests"

# Rotate the master key: add a new one, re-wrap, then drop the old one.
new_key="new:$(openssl rand -base64 32)"
old_key=$(<"$FEED_SECRETS_DIR/kek")
printf '%s\n%s\n' "$new_key" "$old_key" >"$FEED_SECRETS_DIR/kek"
compose run --rm admin rewrap-keys >"$work/rewrap" 2>&1 || fail "$(<"$work/rewrap")"
# The service does this by itself once it has the new key.
compose run --rm backup list >"$work/list" 2>&1 || fail "$(<"$work/list")"
printf '%s\n' "$new_key" >"$FEED_SECRETS_DIR/kek"
# Docker's own addresses, one of which the proxy sees.
export FEED_ADMIN_ALLOW=10.0.0.0/8,172.16.0.0/12,192.168.0.0/16
COMPOSE_PROJECT_NAME=feed-smoke COMPOSE_FILE=$(IFS=:; set -- "${files[@]}"; printf %s "$*" | sed 's/^-f://; s/:-f:/:/g') \
    scripts/rotate-db-passwords.sh >"$work/rotate" 2>&1 || fail "$(<"$work/rotate")"
wait_for_status 200
api POST /password/forgot "{\"email\": \"$email\"}"
token=$(mailed_token "Reset your password")
password=$(openssl rand -hex 16)
api POST /password/reset "$(jq --null-input --arg t "$token" --arg p "$password" '{token: $t, password: $p}')"
login "$password" >/dev/null
pass "tenant data survives rotation of the master key and all database passwords"

# While the console can be reached, too.
browser_tests test:attack
compose logs web console search postgres pgbouncer caddy objects feeds model stripe ntfy mail >"$work/logs" 2>&1
if grep --quiet ssrf-marker "$work/logs"; then fail "the worker asked for something inside"; fi
pass "attacks from outside fail: $(sed -n 's/^ℹ pass //p' "$work/e2e") tests"

if compose run --rm admin grant-superadmin "$email" >/dev/null 2>&1; then fail "a superadmin without a second factor"; fi
# totp <secret>: the code of this moment (RFC 6238).
totp() {
    local mac offset
    mac=$(printf '%b' "$(printf '%016x' "$(($(date +%s) / 30))" | sed 's/../\\x&/g')" |
        openssl dgst -sha1 -mac HMAC -macopt "hexkey:$(base32 --decode <<<"$1" | od -An -v -tx1 | tr -d ' \n')" | sed 's/.* //')
    offset=$((16#${mac:39:1} * 2))
    printf '%06d' "$(((16#${mac:offset:8} & 0x7fffffff) % 1000000))"
}
totp_secret=$(api POST /totp/setup "{\"password\": \"$password\"}" | jq --raw-output .secret)
recovery=$(api POST /totp/enable "{\"code\": \"$(totp "$totp_secret")\"}" | jq --raw-output '.recovery_codes[0]')
compose run --rm admin grant-superadmin "$email" >"$work/grant" 2>&1 || fail "$(<"$work/grant")"
if api GET /me >/dev/null 2>&1; then fail "promotion left a session alive"; fi
pass "only an account with a second factor becomes a superadmin"

# The server removes directories that are empty.
originals() { compose exec -T objects find /data/feed -type f '(' -path '*/raw/*' -o -path '*/warc/*' ')' | sort; }
originals >"$work/originals"
browser_tests test:console
pass "the console works in a browser: $(sed -n 's/^ℹ pass //p' "$work/e2e") tests"
# The feed that was taken down had originals, which go after an hour.
for _ in {1..40}; do
    sql "UPDATE app.object_trash SET at = at - interval '2 hours'" >/dev/null
    gone=$(originals | comm -23 "$work/originals" - | wc -l)
    ((gone >= 2)) && break
    sleep 1
done
((gone >= 2)) || fail "the originals of a feed that was taken down are still there"
[[ $(sql "SELECT count(*) FROM app.items WHERE title = 'Smoke advisory'") == 0 ]] || fail "its items are still there"
pass "a feed that was taken down leaves nothing behind"

compose run --rm admin check-audit >"$work/check" 2>&1 || fail "$(<"$work/check")"
sql "SET session_replication_role = replica; UPDATE app.audit_log SET action = 'x.x' WHERE seq = 1" >/dev/null
if compose run --rm admin check-audit >/dev/null 2>&1; then fail "a changed audit log was not noticed"; fi
pass "a change to the audit log is noticed"

compose logs >"$work/logs" 2>&1
if leak=$(find_secret "$work/logs"); then fail "$leak is in the logs"; fi
if grep --quiet --fixed-strings -e "$topic" -e "$old_key" -e "$token" -e "$password" -e "$email" "$work/logs"; then
    fail "a token, password or address is in the logs"
fi
pass "no credentials or addresses in logs"

rss=$(docker stats --no-stream --format '{{.MemUsage}}' "$(compose ps --quiet worker)")
mib=$(awk '{ v = $1; if (v ~ /GiB/) m = 1024; else if (v ~ /MiB/) m = 1; else m = 0; sub(/[A-Za-z]+/, "", v); print int(v * m + 0.999) }' <<<"$rss")
((mib < 40)) || fail "idle worker uses $mib MiB"
pass "idle worker uses $mib MiB (budget 40)"

compose stop pgbouncer 2>/dev/null
wait_for_status 503
compose start pgbouncer 2>/dev/null
wait_for_status 200
pass "/healthz follows database availability"

# A disaster: the database, the index and the originals are gone. What is left is the
# bucket with the backups, and the KEK.
compose exec -T backup /feed-backup now >"$work/backup" 2>&1 || fail "$(<"$work/backup")"
if compose exec -T objects grep -rqaF -e "$email" -e "Pushed item" -e PGDMP /data/backup; then
    fail "the backup is not encrypted"
fi
tables="SELECT count(*) FROM app.tenant_items UNION ALL SELECT count(*) FROM app.audit_log UNION ALL SELECT count(*) FROM app.items"
sql "$tables" >"$work/before"
originals >"$work/originals"
compose stop web worker console backup 2>/dev/null
for service in web worker console backup; do
    code=$(docker inspect --format '{{.State.ExitCode}}' "$(compose ps --all --quiet "$service")")
    [[ $code == 0 ]] || fail "$service exited with $code on SIGTERM"
done
pass "services stop cleanly"

compose rm --stop --force postgres pgbouncer search backup web worker console >/dev/null 2>&1
docker volume rm feed-smoke_postgres-data feed-smoke_search-data feed-smoke_backup-scratch >/dev/null
compose exec -T objects sh -c 'rm -rf /data/feed/*'
compose run --rm restore >"$work/restore" 2>&1 || fail "$(<"$work/restore")"
sql "$tables" | diff "$work/before" - || fail "not everything was restored"
originals | diff "$work/originals" - || fail "not all originals were restored"
compose up --detach --wait web worker console search backup caddy
wait_for_status 200
if api GET /me >/dev/null 2>&1; then fail "a session outlived the disaster"; fi
login "$password" >/dev/null
api POST /login/totp "{\"code\": \"$(totp "$totp_secret")\"}" >/dev/null || fail "the second factor did not survive"
wait_for "search does not find a restored item" "/api/search?q=pushed%20item" 'any(.[]; .title == "Pushed item")'
pass "after the loss of database and originals, the KEK and the backups bring everything back"
