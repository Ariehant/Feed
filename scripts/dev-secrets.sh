#!/usr/bin/env bash
# Creates random local credentials in ./secrets. Never replaces existing ones.
set -euo pipefail
cd "$(dirname "$0")/.."

mkdir -p secrets
# The directory is the access boundary. The files must be world-readable because
# compose bind-mounts them into containers that run as other users.
chmod 0700 secrets
for name in postgres migrator web worker superadmin pgbouncer; do
    file="secrets/db_${name}_password"
    [[ -s $file ]] || openssl rand -hex 32 >"$file"
done
rm -f secrets/pgbouncer_userlist
printf '"feed_pgbouncer" "%s"\n' "$(<secrets/db_pgbouncer_password)" >secrets/pgbouncer_userlist
chmod 0444 secrets/*
echo "secrets/ is ready"
