#!/usr/bin/env bash
# Checks the images that production is about to run: each must be a digest, and ours
# must be signed by this repository's release workflow, for a v* tag.
set -euo pipefail
cd "$(dirname "$0")/.."

images=$(docker compose -f compose.yaml -f compose.prod.yaml --profile admin config --images | sort -u)
if grep --invert-match --extended-regexp '@sha256:[0-9a-f]{64}$' <<<"$images"; then
    echo "these are not digests" >&2
    exit 1
fi
while read -r image; do
    # Third-party images are named in compose.yaml, which came with the release.
    grep --quiet --fixed-strings "image: $image" compose.yaml && continue
    cosign verify "$image" >/dev/null \
        --certificate-oidc-issuer https://token.actions.githubusercontent.com \
        --certificate-identity-regexp '^https://github\.com/[Aa]riehant/[Ff]eed/\.github/workflows/release\.yml@refs/tags/v'
    echo "ok   $image"
done <<<"$images"
