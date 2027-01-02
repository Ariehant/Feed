#!/usr/bin/env bash
# Gives every database role a new password and restarts what uses them, which takes
# some seconds. For use after a breach, or when somebody leaves who knew them.
# Afterwards seal the secrets again, or the old ones are back after the next restart.
#
# Takes the running stack from COMPOSE_FILE and COMPOSE_PROJECT_NAME, like docker compose.
set -euo pipefail
cd "$(dirname "$0")/.."

dir=${FEED_SECRETS_DIR:-./secrets}
# put <name>: replaces a secret with what it reads.
put() {
    local new
    new=$(mktemp "$dir/.new.XXXXXX")
    cat >"$new"
    chmod 0444 "$new"
    mv -f "$new" "$dir/$1"
}

roles=(postgres migrator web worker superadmin backup pgbouncer)
declare -A passwords
sql="BEGIN;"
for role in "${roles[@]}"; do
    passwords[$role]=$(openssl rand -hex 32)
    name=feed_$role
    [[ $role == postgres ]] && name=postgres
    sql+="ALTER ROLE $name PASSWORD '${passwords[$role]}';"
done
# The files first: if the database refuses, running it again puts both right.
for role in "${roles[@]}"; do
    printf '%s\n' "${passwords[$role]}" | put "db_${role}_password"
done
printf '"feed_pgbouncer" "%s"\n' "${passwords[pgbouncer]}" | put pgbouncer_userlist
docker compose exec -T postgres psql --quiet --username postgres --set ON_ERROR_STOP=1 <<<"$sql COMMIT;"
docker compose up --detach --wait --force-recreate --no-deps pgbouncer web worker console backup
echo "every database password is new"
