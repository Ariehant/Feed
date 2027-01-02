#!/usr/bin/env bash
# Ten days' worth of items arrive at once, and the worker is killed twice on the way.
# Every item has to end up in every inbox that it belongs in, classified and searchable.
#
# A normal day is 200 sources that publish 10 items each, read by 50 teams that follow 40
# of them each: 2,000 items and 20,000 deliveries. FEED_LOAD_FACTOR multiplies the items.
# FEED_COMPOSE_EXTRA may name an additional compose file (e.g. for a proxy).
set -euo pipefail
cd "$(dirname "$0")/.."

sources=200 teams=50 followed=40 a_day=10 factor=${FEED_LOAD_FACTOR:-10}
burst=$((a_day * factor))

export FEED_DOMAIN=localhost FEED_HTTPS_PORT=${FEED_LOAD_PORT:-57443}
base="https://localhost:$FEED_HTTPS_PORT"
export FEED_PUBLIC_URL=$base FEED_MAIL_PORT=${FEED_LOAD_MAIL_PORT:-57025}
export FEED_CRAWLER_CONTACT_URL=https://example.com/crawler
export FEED_MODEL_ENDPOINT=http://model:8000/v1 FEED_MODEL_NAME=load-model FEED_MODEL_CONTEXT_TOKENS=8192
export FEED_MODEL_CONCURRENCY=16
work=$(mktemp -d)
mkdir "$work/srv"
chmod 0755 "$work" "$work/srv"
files=(-f compose.yaml -f compose.override.yaml -f scripts/smoke/compose.yaml -f "$work/compose.json"
    ${FEED_COMPOSE_EXTRA:+-f "$FEED_COMPOSE_EXTRA"})

compose() { docker compose --project-name feed-load "${files[@]}" "$@"; }
down() { compose down --volumes --remove-orphans >/dev/null 2>&1 || true; }
cleanup() {
    local status=$?
    [[ -z ${prober:-} ]] || kill "$prober" 2>/dev/null || true
    ((status == 0)) || compose logs --tail 20 || true
    down
    rm -rf "$work"
}
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "ok   $*"; }
sql() { compose exec -T postgres psql --username postgres --dbname feed --tuples-only --no-align --quiet --command "$1"; }

# Each source is a host of its own, because at most two polls ask the same one at a time.
jq --null-input --arg srv "$work/srv" --argjson sources "$sources" '{services: {
    feeds: {volumes: ["\($srv):/srv:ro"],
            networks: {"fake-internet": {aliases: [range($sources) | "s\(.).example.com"]}}}}}' >"$work/compose.json"

# write <items>: what the sources publish. The texts differ like real ones do, or they
# would be taken for reports of the same thing.
write() {
    awk -v sources="$sources" -v items="$1" -v dir="$work/srv" 'BEGIN {
        srand(1)
        for (source = 0; source < sources; source++) {
            file = dir "/s" source ".xml"
            print "<rss version=\"2.0\"><channel><title>Source " source "</title>" >file
            for (item = 0; item < items; item++) {
                text = ""
                for (i = 0; i < 60; i++) text = text " w" int(rand() * 50000)
                printf "<item><guid>%d-%d</guid><link>http://s%d.example.com/%d</link><title>Report r%dx%d</title><description>%s</description></item>\n",
                    source, item, source, item, source, item, text >file
            }
            print "</channel></rss>" >file
            close(file)
        }
    }'
}

scripts/dev-secrets.sh >/dev/null
export FEED_SECRETS_DIR=$PWD/secrets
down
write 1
compose build --quiet web worker console search caddy objects feeds
compose up --detach --wait web worker search caddy mail objects feeds model >/dev/null 2>&1
for _ in {1..20}; do
    compose cp caddy:/data/caddy/pki/authorities/local/root.crt "$work/ca.crt" >/dev/null 2>&1 && break
    sleep 1
done

# One of the teams has somebody who uses the app all the while.
api() {
    curl --noproxy '*' --silent --show-error --fail-with-body --max-time 20 --cacert "$work/ca.crt" \
        --cookie "$work/cookies" --cookie-jar "$work/cookies" --request "$1" \
        --header "x-csrf-token: ${csrf:-}" --header 'content-type: application/json' ${3:+--data "$3"} "${@:4}" "$base/api$2"
}
password=$(openssl rand -hex 16)
csrf=$(api GET /auth/csrf | jq --raw-output .token)
api POST /auth/signup "{\"email\": \"load@example.com\", \"password\": \"$password\"}"
mail="http://127.0.0.1:$FEED_MAIL_PORT/api/v1"
for _ in {1..20}; do
    id=$(curl --noproxy '*' --silent "$mail/messages" | jq --raw-output '.messages[0].ID // empty')
    [[ -z $id ]] || break
    sleep 1
done
token=$(curl --noproxy '*' --silent "$mail/message/$id" | jq --raw-output .Text | grep --only-matching --perl-regexp '#token=\K\S+')
api POST /auth/verify-email "{\"token\": \"$token\", \"password\": \"$password\"}" >/dev/null

sql "
    INSERT INTO app.tenants (id, slug, name) SELECT gen_random_uuid(), 'load-' || n, 'x' FROM generate_series(2, $teams) n;
    UPDATE app.tenants SET plan = 'team', plan_fixed = true;
    INSERT INTO app.feeds (id, url, adapter, host)
    SELECT gen_random_uuid(), 'http://s' || n || '.example.com/s' || n || '.xml', 'rss', 's' || n || '.example.com'
    FROM generate_series(0, $sources - 1) n;
    INSERT INTO app.subscriptions (tenant_id, feed_id)
    SELECT t.id, f.id FROM (SELECT id, row_number() OVER (ORDER BY id) AS n FROM app.tenants) t
    JOIN (SELECT id, row_number() OVER (ORDER BY url) - 1 AS n FROM app.feeds WHERE adapter = 'rss') f
      ON (f.n - t.n * 7 + $sources * 7) % $sources < $followed;"

# progress: items, deliveries, and how much is still to be done for them.
progress() {
    sql "
        WITH mine AS (SELECT id FROM app.items WHERE title LIKE 'Report r%')
        SELECT (SELECT count(*) FROM mine),
               (SELECT count(*) FROM app.tenant_items t JOIN mine ON mine.id = t.item_id),
               (SELECT count(*) FROM app.tenant_items WHERE state = 'waiting' OR priority IS NULL)
             + (SELECT count(*) FROM app.classification_jobs) + (SELECT count(*) FROM app.search_queue)
             + (SELECT count(*) FROM pgmq.q_fanout)"
}
# settle <items per source> <seconds>: waits until all of them are where they belong.
settle() {
    local want="$((sources * $1))|$((teams * followed * $1))|0" got="" until=$((SECONDS + $2))
    while ((SECONDS < until)); do
        got=$(progress)
        [[ $got == "$want" ]] && return
        sleep 1
    done
    fail "items|deliveries|left to do: $got instead of $want"
}
settle 1 60

peak=0
note_memory() {
    local pid now
    pid=$(docker inspect --format '{{.State.Pid}}' "$(compose ps --all --quiet worker)")
    now=$(awk '/^VmHWM/ { print int($2 / 1024) }' "/proc/$pid/status")
    ((now <= peak)) || peak=$now
}
probe() {
    while sleep 0.5; do
        api GET /items '' --output /dev/null --write-out '%{time_total}\n' || echo failed
    done
}
probe >"$work/times" &
prober=$!

write $((burst + 1))
started=$SECONDS
sql "UPDATE app.feeds SET next_fetch_at = now() WHERE adapter = 'rss'"
worker=$(compose ps --quiet worker)
interrupted=0
for share in 4 2; do
    while (($(sql "SELECT count(*) FROM app.items WHERE title LIKE 'Report r%'") < sources * burst / share)); do sleep 0.2; done
    note_memory
    docker kill --signal KILL "$worker" >/dev/null
    docker start "$worker" >/dev/null
    # It would wait until the lost work is given out again, minutes later.
    cut=$(sql "
        WITH polls AS (
            UPDATE app.feeds SET leased_until = now(), next_fetch_at = now() WHERE lease IS NOT NULL RETURNING id
        ), calls AS (
            UPDATE app.classification_jobs SET leased_until = now() WHERE lease IS NOT NULL RETURNING item_id
        ) SELECT (SELECT count(*) FROM polls) + (SELECT count(*) FROM calls)")
    interrupted=$((interrupted + cut))
done
((interrupted > 0)) || fail "the worker was not at anything when it was killed"
settle $((burst + 1)) "${FEED_LOAD_SECONDS:-600}"
took=$((SECONDS - started))
note_memory
kill "$prober"
prober=

items=$((sources * burst)) deliveries=$((teams * followed * burst))
pass "$items items in $deliveries inboxes after $took s, none lost, though the worker was killed twice, with $interrupted tasks in hand"

[[ $(sql "SELECT (SELECT count(*) FROM app.failed_classification) + (SELECT coalesce(sum(left_out), 0) FROM app.item_usage)") == 0 ]] ||
    fail "some were given up or left out"
[[ $(sql "SELECT count(*) FROM (SELECT FROM app.tenant_items GROUP BY tenant_id, item_id HAVING count(*) > 1) twice") == 0 ]] ||
    fail "some were delivered twice"
pass "all of them have a classification and a priority"

# The index answers when it has applied what it was sent.
indexed() {
    # shellcheck disable=SC2016 # for the container to expand
    compose exec -T search bash -c 'exec 3<>/dev/tcp/127.0.0.1/7700
        printf "GET /indexes/items/stats HTTP/1.0\r\nAuthorization: Bearer %s\r\n\r\n" "$(</run/secrets/search_master_key)" >&3
        cat <&3' | tail -1 | jq .numberOfDocuments
}
total=$(sql "SELECT count(*) FROM app.items")
[[ $(indexed) == "$total" ]] || fail "$(indexed) of $total items are in the search index"
pass "all of them can be found"

((peak < 120)) || fail "the worker needed $peak MiB"
pass "the worker needed $peak MiB at most (budget 120)"

if grep --quiet failed "$work/times"; then fail "the app was not available all the time"; fi
slow=$(sort --numeric-sort "$work/times" | awk '{ t[NR] = $1 } END { print int(t[int(NR * 0.95 + 0.5)] * 1000) }')
((slow < 1000)) || fail "the inbox took $slow ms"
pass "meanwhile the inbox opened in $slow ms (95th percentile of $(wc -l <"$work/times"))"
