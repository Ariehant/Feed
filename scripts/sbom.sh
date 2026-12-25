#!/usr/bin/env bash
# Writes a CycloneDX SBOM for each shipped binary into the given directory.
set -euo pipefail
cd "$(dirname "$0")/.."

out=${1:?usage: scripts/sbom.sh <output directory>}
mkdir -p "$out"
cargo cyclonedx --format json --spec-version 1.5
for crate in web worker migrate admin; do
    mv "crates/$crate/feed-$crate.cdx.json" "$out/"
done
find crates -name '*.cdx.json' -delete
