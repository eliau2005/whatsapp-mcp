#!/bin/sh
# Create ./secrets/{db_key,admin_password_hash,totp_secret} using the Docker image.
# The secrets directory is private to you; the files are world-readable *inside*
# it only so the container's non-root user (UID 65532) can read the bind mounts.
set -eu
IMAGE="${IMAGE:-whatsapp-mcp:latest}"
cd "$(dirname "$0")/.."
mkdir -p secrets
chmod 700 secrets

if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  docker compose build whatsapp-mcp
fi
run() { docker run --rm -i --entrypoint /usr/local/bin/whatsapp-mcp "$IMAGE" "$@"; }

if [ ! -s secrets/db_key ]; then
  run gen-key > secrets/db_key
  echo "Created secrets/db_key  -> back it up somewhere safe: without it the data cannot be decrypted."
fi

if [ ! -s secrets/admin_password_hash ]; then
  printf 'Choose an admin password (min 12 chars): '
  stty -echo 2>/dev/null || true; read -r PW; stty echo 2>/dev/null || true; echo
  printf '%s\n' "$PW" | run hash-password > secrets/admin_password_hash
  unset PW
  echo "Created secrets/admin_password_hash"
fi

if [ ! -s secrets/totp_secret ]; then
  OUT="$(run totp-setup)"
  printf '%s\n' "$OUT" | sed '/^Secret:/d'
  printf '%s\n' "$OUT" | awk '/^Secret:/ {print $2}' > secrets/totp_secret
  echo "Created secrets/totp_secret (scan the QR code above with your authenticator app)"
fi

chmod 444 secrets/*
echo "Done."
