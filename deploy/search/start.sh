#!/bin/sh
# The key is exported here so that it never appears in the container's
# configuration.
set -eu
MEILI_MASTER_KEY=$(cat /run/secrets/search_master_key)
export MEILI_MASTER_KEY
exec /bin/meilisearch
