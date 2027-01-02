#!/usr/bin/env bash
# Checks an installation from the outside, as in docs/launch.md.
# Usage: scripts/check-launch.sh https://feed.example.com
set -euo pipefail

base=${1:?usage: $0 https://<host>}
base=${base%/}
host=${base#https://}
port=443
[[ $host != *:* ]] || port=${host##*:}
host=${host%:*}
bad=0
ok() { echo "ok   $*"; }
problem() { echo "FAIL $*"; bad=1; }
get() { curl --silent --show-error --max-time 20 "$@"; }
status() { get --output /dev/null --write-out '%{http_code}' "$1" || true; }

if [[ $(status "$base/healthz") == 200 ]]; then
    ok "it runs, and its certificate is valid"
else
    problem "$base/healthz does not answer with 200"
    exit 1
fi

if [[ $(status "$base/admin") == 404 ]]; then
    ok "the console is hidden from here"
else
    problem "the console can be reached from here (run this from an address that is not in FEED_ADMIN_ALLOW)"
fi

headers=$(get --head "$base/" | tr -d '\r')
for name in strict-transport-security content-security-policy x-content-type-options; do
    grep --quiet --ignore-case "^$name:" <<<"$headers" || problem "the header $name is missing"
done

for page in terms privacy dpa security; do
    content=$(get "$base/$page")
    if missing=$(grep --only-matching '\[FEED_[A-Z_]* is not set\]' <<<"$content" | sort --unique); then
        problem "/$page: ${missing//$'\n'/ }"
    elif ! grep --quiet '<h1>' <<<"$content"; then
        problem "/$page is not there"
    fi
done

contact=$(get "$base/.well-known/security.txt")
expires=$(sed -n 's/^Expires: //p' <<<"$contact")
if ! grep --quiet '^Contact: ' <<<"$contact"; then
    problem "security.txt is not there"
elif (($(date --date "${expires:-now}" +%s) < $(date +%s) + 86400)); then
    problem "security.txt has expired"
fi

# The internal services, and plain HTTP. On another port this is no real installation.
if ((port == 443)); then
    for other in 80 2375 5432 6432 7700 8080; do
        # shellcheck disable=SC2016 # the arguments are for the inner shell
        if timeout 3 bash -c 'exec 3<>"/dev/tcp/$1/$2"' _ "$host" "$other" 2>/dev/null; then
            problem "port $other is open"
        fi
    done
    days=$((($(date --date "$(openssl s_client -connect "$host:443" -servername "$host" </dev/null 2>/dev/null |
        openssl x509 -noout -enddate | cut -d= -f2)" +%s) - $(date +%s)) / 86400))
    ((days >= 14)) || problem "the certificate ends in $days days, so it is not being renewed"
fi

((bad == 0)) || exit 1
ok "headers, legal pages, security.txt and ports are in order"
