# Attach TinyPKI to an existing Step CA

In attach mode Step CA and its database stay where they are. TinyPKI only needs:

* HTTPS access to Step CA (`STEPCA_URL`, whose hostname must be in Step CA's `dnsNames`),
* read access to three tables of Step CA's PostgreSQL database,
* a database of its own (it can live on the same PostgreSQL server),
* once, for the bootstrap: the password of a JWK provisioner whose admin is a Step CA super admin.

Nothing in `ca.json` changes, except `crl.idpURL` if you want TinyPKI to put a CRL distribution point into
certificates (see below).

## 1. Step CA must use PostgreSQL

TinyPKI indexes Step CA's database directly. A CA on Badger (the default) has to be migrated first, with the
`tinypki-ca` image (nothing is deleted: `ca.json` is backed up and the Badger directory renamed):

```
docker run --rm -v /path/to/steppath:/home/step \
  -e STEPCA_DB_HOST=db.example.lan -e STEPCA_DB_USER=stepca -e STEPCA_DB_NAME=stepca \
  -e STEPCA_DB_PASSWORD_FILE=/run/pw -v /path/to/stepca-db-password:/run/pw:ro \
  ghcr.io/tinypki/tinypki-ca:4 migrate-badger
```

The `stepca` role needs `CREATEDB`, because Step CA issues `CREATE DATABASE` on every start.

Remote provisioner management (`"enableAdmin": true` in `ca.json`) is needed for the managed bootstrap and
for configuring Step CA in the panel. Without it, see "Without remote provisioner management" below.

## 2. Database access for TinyPKI

Once Step CA has started on PostgreSQL (it creates its tables then), as a superuser:

```sql
CREATE ROLE tinypki LOGIN PASSWORD '<long random password>';
CREATE DATABASE tinypki OWNER tinypki;

-- for gateway-dmz, which decides who can use the services behind the gateway. TinyPKI itself gives it the few permissions it needs
CREATE ROLE tinypki_gateway LOGIN PASSWORD '<another long random password>';
GRANT CONNECT ON DATABASE tinypki TO tinypki_gateway;

\connect stepca
GRANT CONNECT ON DATABASE stepca TO tinypki;
GRANT USAGE ON SCHEMA public TO tinypki;
GRANT SELECT ON x509_certs, x509_certs_data, revoked_x509_certs TO tinypki;
```

## 3. Configure and start

Next to `compose.attach.yml`, create `.env`:

```
TINYPKI_HOSTNAME=pki.example.lan
STEPCA_URL=https://ca.example.lan:9000
STEPCA_FINGERPRINT=<SHA-256 fingerprint of Step CA's root, e.g. from `step certificate fingerprint root_ca.crt`>
STEPCA_DATABASE_URL=postgresql://tinypki:<password>@db.example.lan:5432/stepca
TINYPKI_DATABASE_URL=postgresql://tinypki:<password>@db.example.lan:5432/tinypki
TINYPKI_GATEWAY_DATABASE_URL=postgresql://tinypki_gateway:<other password>@db.example.lan:5432/tinypki
```

`gateway-dmz` only connects with TLS. If the database server has none, add `?sslmode=disable` to its URL.

Then:

```
docker compose -f compose.attach.yml up -d
```

TinyPKI starts indexing all existing certificates right away. The optional settings are the same as in the bundle, see the
[Setup Guide](setup-guide.md#configuration), except for `TINYPKI_CA_NAME`: your CA already has a name.

With `-f`, Compose doesn't read a `compose.override.yml` by itself: add `-f compose.override.yml` to every command, or set
`COMPOSE_FILE=compose.attach.yml:compose.override.yml` in `.env` and leave out `-f`.

## 4. Bootstrap (once)

Put the password of the super admin's JWK provisioner (`admin`, super admin `step` by default; override with
`TINYPKI_BOOTSTRAP_ADMIN_PROVISIONER` and `TINYPKI_BOOTSTRAP_ADMIN_SUBJECT` in `.env`) into
`./stepca-admin-password`, and run:

```
docker compose -f compose.attach.yml run --rm bootstrap
```

It creates TinyPKI's provisioner `tinypki` and Step CA admin `tinypki-admin` (type `ADMIN`), the provisioner `collaborators`
[for people](setup-guide.md#a-provisioner-for-people),
and prints the setup link for the first administrator. The password isn't stored
anywhere by TinyPKI; delete the file afterwards.

### Without remote provisioner management

Create a JWK provisioner for TinyPKI yourself, with `"disableRenewal": true` in its claims
([why](setup-guide.md#using-an-existing-jwk-provisioner-instead)), and register it instead (put its password into
`./stepca-admin-password`):

```
docker compose -f compose.attach.yml run --rm bootstrap \
  sh -c "alembic upgrade head && python3 -m app.cli bootstrap --provisioner tinypki \
         --provisioner-password-file /run/secrets/bootstrap/stepca_password"
```

## CRL distribution point

Certificates issued through TinyPKI carry [the CRL's address](setup-guide.md#crl), `http://TINYPKI_HOSTNAME/public/api/crl/<key identifier>.crl`,
as the CRL distribution point only if Step CA's CRL names exactly the same URL as its Issuing
Distribution Point. The key identifier is the one of the certificate that Step CA signs with, in lower case:

```
step certificate inspect --format json intermediate_ca.crt | jq -r .extensions.subject_key_id
```

Set the address in `ca.json`, restart Step CA, and run the bootstrap again:

```json
"crl": {"enabled": true, "generateOnRevoke": true, "idpURL": "http://pki.example.lan/public/api/crl/73efb6c8f421536e3757ab56219a0c03fe0fe51c.crl"}
```

`doctor` (below) shows both URLs when they differ. After Step CA gets another key, the address has to be changed too.

## Reverse proxies

As in the bundle, the panel, the portal and the services are apart, each behind a Caddy of its own: `caddy-admin`, by default at
`https://TINYPKI_HOSTNAME:14443` ([hide it](setup-guide.md#who-can-reach-the-panel) from the Internet), `caddy-portal`, at `https://TINYPKI_HOSTNAME`, and `gateway`, at
every other hostname. `sni-router` shares port `443` between the last two. `caddy-http` answers plain HTTP, with the CRL or a redirect. The addresses and ports are changed
[in the same way](setup-guide.md#panel-and-extranet). TinyPKI issues their certificates through its
provisioner, so Step CA doesn't have to reach them.

Servers that use ACME connect to your Step CA at `STEPCA_URL`, as before.

## Checking the setup

```
docker compose -f compose.attach.yml exec webapp python -m app.cli doctor
```

## Backups

Back up the `secrets` volume (TinyPKI's master secret) and the `tinypki` database together with your existing
Step CA backups. Without the master secret the provisioner key stored in TinyPKI can't be decrypted. These backups contain secrets, so
encrypt them, for example [with restic](setup-guide.md#encrypted-backups-with-restic).
