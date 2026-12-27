#!/bin/sh
# docker compose run --rm backup: dumps both databases and archives the secrets and step volumes into /backups
set -eu
# the backup contains all secrets: nobody else may read it, not even while it's being written
umask 077
stamp=$(date -u +%Y%m%dT%H%M%SZ)
work=$(mktemp -d)
PGPASSWORD="$(cat /data/secrets/db/postgres_password)"
export PGHOST=db PGUSER=postgres PGPASSWORD
pg_dump -Fc -d stepca -f "$work/stepca.dump"
pg_dump -Fc -d tinypki -f "$work/tinypki.dump"
tar -C /data -cf "$work/volumes.tar" secrets step
out="/backups/tinypki-$stamp.tar"
tar -C "$work" -cf "$out" stepca.dump tinypki.dump volumes.tar
chmod 600 "$out"
chown "$(stat -c %u:%g /backups)" "$out"
echo "Backup written to ./backups/tinypki-$stamp.tar. It contains all secrets: store it safely."
