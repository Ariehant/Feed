#!/bin/sh
# Buckets are directories: /data/feed and /data/backup. The key is exported here
# so that it never appears in the container's configuration.
set -eu
ROOT_SECRET_ACCESS_KEY=$(cat /run/secrets/s3_secret_access_key)
export ROOT_SECRET_ACCESS_KEY
exec /usr/local/bin/versitygw --port :7070 posix /data
