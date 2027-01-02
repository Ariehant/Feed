#!/usr/bin/env bash
# Creates random local credentials in ./secrets. Never replaces existing ones.
set -euo pipefail
cd "$(dirname "$0")/.."

mkdir -p secrets
# The directory is the access boundary. The files must be world-readable because
# compose bind-mounts them into containers that run as other users.
chmod 0700 secrets
for name in postgres migrator web worker superadmin backup pgbouncer; do
    file="secrets/db_${name}_password"
    [[ -s $file ]] || openssl rand -hex 32 >"$file"
done
[[ -s secrets/s3_secret_access_key ]] || openssl rand -hex 32 >secrets/s3_secret_access_key
# The local store knows only one key. In production, backups have their own.
[[ -s secrets/backup_s3_secret_access_key ]] || cp secrets/s3_secret_access_key secrets/backup_s3_secret_access_key
[[ -s secrets/search_master_key ]] || openssl rand -hex 32 >secrets/search_master_key
# The web process's key, which can only search. Meilisearch derives it in the
# same way, from the id that crates/search/src/lib.rs gives it.
rm -f secrets/search_key
printf 6c9d3f3e-6a0a-4a55-9b1a-2f6a5d6e1a01 |
    openssl dgst -sha256 -hmac "$(<secrets/search_master_key)" | sed 's/.* //' >secrets/search_key
# Key ring for envelope encryption; the first line is the active key.
[[ -s secrets/kek ]] || printf 'dev:%s\n' "$(openssl rand -base64 32)" >secrets/kek
# Empty until you put your own credentials in; compose needs the files to exist.
for name in smtp_password oauth_github_secret oauth_google_secret model_api_key model_client_cert model_ca \
    ntfy_token stripe_key stripe_read_key stripe_webhook_secret; do
    [[ -e secrets/$name ]] || : >"secrets/$name"
done
rm -f secrets/pgbouncer_userlist
printf '"feed_pgbouncer" "%s"\n' "$(<secrets/db_pgbouncer_password)" >secrets/pgbouncer_userlist
chmod 0444 secrets/*
echo "secrets/ is ready"
