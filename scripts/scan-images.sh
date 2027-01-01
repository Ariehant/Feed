#!/usr/bin/env bash
# Looks for known flaws in the images that scripts/smoke.sh has built, and in the one
# that comes from elsewhere. Fails on serious ones for which there is a fix.
set -euo pipefail
cd "$(dirname "$0")/.."

scanner=anchore/grype:v0.124.0@sha256:4a04a5aa499cf7b31034a7a64adc098d642ab35b76535db878503dfacf8e9a77
pgbouncer=$(sed -n 's/^ *image: \(edoburu.*\)/\1/p' compose.yaml)
work=$(mktemp -d)
trap 'docker run --rm --volume "$work:/work" --entrypoint /bin/rm feed-smoke-caddy -rf /work/db 2>/dev/null; rm -rf "$work"' EXIT
failed=0
for image in feed-smoke-{web,worker,admin,migrate,postgres,caddy,search} "$pgbouncer"; do
    docker save --output "$work/image.tar" "$image"
    echo "== $image"
    docker run --rm --volume "$work:/work" --env GRYPE_DB_CACHE_DIR=/work/db "$scanner" \
        "docker-archive:/work/image.tar" --only-fixed --fail-on high --quiet || failed=1
done
exit "$failed"
