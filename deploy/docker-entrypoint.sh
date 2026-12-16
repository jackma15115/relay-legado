#!/bin/sh
set -eu

DATA_DIR="${RELAY_DATA_DIR:-/data}"
mkdir -p "$DATA_DIR"

# When started as root (e.g. default docker compose bind mount created by Docker
# as root:root), align data directory ownership and drop to non-root before exec.
if [ "$(id -u)" = "0" ]; then
  TARGET_UID="${PUID:-10001}"
  TARGET_GID="${PGID:-10001}"
  chown -R "${TARGET_UID}:${TARGET_GID}" "$DATA_DIR"
  exec su-exec "${TARGET_UID}:${TARGET_GID}" /usr/local/bin/relay-legado "$@"
fi

exec /usr/local/bin/relay-legado "$@"
