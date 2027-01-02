#!/usr/bin/env bash
# Repository rules that no off-the-shelf linter enforces.
set -euo pipefail
cd "$(dirname "$0")/.."

failed=0
# report <rule> <offending lines>: flags the rule if there are any.
report() {
    [[ -z $2 ]] && return
    failed=1
    printf 'VIOLATION: %s\n%s\n\n' "$1" "$2" >&2
}
files() { git ls-files --cached --others --exclude-standard -- "$@"; }
# search <pattern> <file>...: matching lines; no match is not an error.
search() { grep --with-filename --line-number --extended-regexp "$@" || (($? == 1)); }

mapfile -t manifests < <(files 'crates/*/Cargo.toml' ':!crates/ffi/Cargo.toml')
report "every crate except crates/ffi must inherit the workspace lints (which forbid unsafe)" \
    "$(for m in "${manifests[@]}"; do grep -Pzq '\[lints\]\nworkspace = true' "$m" || echo "$m"; done)"
[[ $(grep --count '^unsafe_code = "forbid"$' Cargo.toml) == 1 ]] ||
    report "the workspace must forbid unsafe_code" "Cargo.toml"

report "C sources belong in crates/ffi" "$(files '*.c' '*.h' '*.cc' '*.cpp' '*.S' ':!crates/ffi')"

mapfile -t dockerfiles < <(files '*Dockerfile*')
# A FROM naming an earlier stage of the same file needs no digest.
report "base images must be pinned by digest" "$(
    for f in "${dockerfiles[@]}"; do
        awk 'toupper($1) == "FROM" {
            if ($2 !~ /@sha256:[0-9a-f]+$/ && !($2 in stage)) print FILENAME ":" FNR ": " $0
            if (toupper($3) == "AS") stage[$4]
        }' "$f"
    done
)"
report "Dockerfiles must not name a syntax image, which would run unpinned code" \
    "$(search '^# *syntax *=' "${dockerfiles[@]}")"
report "Dockerfiles must not fetch code at build time with curl, wget or ADD <url> without a checksum" \
    "$(search '\b(curl|wget)\b|^ADD .*https?:' "${dockerfiles[@]}" |
        grep -vE ':[0-9]+:ADD --checksum=sha256:[0-9a-f]{64} https://[^ ]+ [^ ]+$' || true)"

# Dependabot changes one of these at a time, and the images would still be built with
# the old compiler.
toolchain=$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml)
report "every Dockerfile must use the toolchain of rust-toolchain.toml, which is $toolchain" \
    "$(search '^FROM rust:|^ENV RUSTUP_TOOLCHAIN=' "${dockerfiles[@]}" |
        grep --invert-match --fixed-strings --regexp="FROM rust:$toolchain-" --regexp="RUSTUP_TOOLCHAIN=$toolchain" || true)"

mapfile -t composes < <(files 'compose*.yaml')
report "compose images must be pinned by digest" \
    "$(search '^ *image:' "${composes[@]}" | grep -vE '@sha256:[0-9a-f]{64}$|\$\{FEED_[A-Z]+_IMAGE:\?' || true)"

mapfile -t workflows < <(files '.github/workflows/*')
report "actions must be pinned by commit" \
    "$(search 'uses:' "${workflows[@]}" | grep -vE 'uses: (\./|[^@ ]+@[0-9a-f]{40}( |$))' || true)"

report "secret files must not be committed" \
    "$(git ls-files -- 'secrets/*' '.env' '.env.*' '*.pem' '*.key' ':!.env.example')"

((failed == 0)) && echo "policy ok"
exit "$failed"
