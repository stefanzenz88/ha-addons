#!/bin/bash
# OpenProject-Add-on: Optionen aus /data/options.json übernehmen und den offiziellen All-in-One-Start ausführen.
set -e

OPTS=/data/options.json
opt() {
  ruby -rjson -e 'v = JSON.parse(File.read(ARGV[0]))[ARGV[1]]; print v.nil? ? "" : v' "$OPTS" "$1" 2>/dev/null
}

DATA=/var/openproject
mkdir -p "$DATA"

# SECRET_KEY_BASE einmalig erzeugen und dauerhaft ablegen (muss über Neustarts gleich bleiben)
KEYFILE="$DATA/.secret_key_base"
if [ ! -s "$KEYFILE" ]; then
  echo "[addon] Erzeuge neuen SECRET_KEY_BASE."
  tr -dc 'a-f0-9' < /dev/urandom | head -c 128 > "$KEYFILE"
  chmod 600 "$KEYFILE"
fi
export SECRET_KEY_BASE="$(cat "$KEYFILE")"

export OPENPROJECT_HOST__NAME="$(opt host_name)"
export OPENPROJECT_HTTPS="$(opt https)"
export OPENPROJECT_DEFAULT__LANGUAGE="$(opt language)"
export OPENPROJECT_WEB_WORKERS="$(opt web_workers)"
export TZ=Europe/Vienna

if [ -f "$DATA/pgdata/PG_VERSION" ]; then
  echo "[addon] Vorhandene Datenbank gefunden (PostgreSQL $(cat "$DATA/pgdata/PG_VERSION"))."
else
  echo "[addon] Erster Start: Datenbank wird angelegt und befüllt – das dauert einige Minuten."
  echo "[addon] Danach Login mit admin / admin (Kennwort wird beim ersten Login geändert)."
fi
echo "[addon] Host-Name: $OPENPROJECT_HOST__NAME  HTTPS: $OPENPROJECT_HTTPS"

cd /app
exec ./docker/prod/entrypoint.sh ./docker/prod/supervisord
