#!/bin/sh
# docker compose run --rm restore <file>: restores a backup from /backups into empty volumes
set -eu
name="${1:?usage: docker compose run --rm restore <backup file in ./backups>}"
file="/backups/$(basename "$name")"
[ -f "$file" ] || { echo "Backup $file not found"; exit 1; }
if [ -e /data/secrets/webapp ] || [ -e /data/step/config ] || [ -n "$(find /var/lib/postgresql -name PG_VERSION)" ]; then
  echo "The secrets, step and pgdata volumes must be empty. Restoring replaces an installation; to discard the"
  echo "current one (irreversibly): docker compose down -v"
  exit 1
fi
work=$(mktemp -d)
tar -C "$work" -xf "$file"
tar -C /data -xpf "$work/volumes.tar"
echo "Restored the secrets and step volumes"
mkdir -p /run/secrets
ln -s /data/secrets/db /run/secrets/db
docker-entrypoint.sh postgres -c listen_addresses=127.0.0.1 &
until pg_isready -q -h 127.0.0.1 -U postgres; do sleep 1; done
PGPASSWORD="$(cat /data/secrets/db/postgres_password)"
export PGHOST=127.0.0.1 PGUSER=postgres PGPASSWORD
pg_restore --clean --if-exists --single-transaction -d stepca "$work/stepca.dump"
pg_restore --clean --if-exists --single-transaction -d tinypki "$work/tinypki.dump"
echo "Restored the stepca and tinypki databases"
gosu postgres pg_ctl -D "$PGDATA" -m fast -w stop
wait
echo "Done. Start TinyPKI with: docker compose up -d"
