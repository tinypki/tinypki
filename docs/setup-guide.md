# Setup Guide

## Prerequisites

1. Install [Docker Engine](https://docs.docker.com/engine/install/) 26 or later, with Docker Compose 2.26 or later
   ([27 or later](#ipv6) for IPv6)
2. Optionally, install [Step CLI](https://github.com/smallstep/cli/releases) for advanced Step CA configuration

## Configuration

The whole bundle is a single `compose.yml`. Its settings are in `.env` next to it; two of them matter from the start:
```
TINYPKI_HOSTNAME=pki.example.lan
TINYPKI_CA_NAME=Example Ltd
```
The address where collaborators get certificates, the CRL distribution point and Step CA's CRL Issuing Distribution Point follow
from the hostname. The panel has the same hostname and [a port of its own](#panel-and-extranet). The rest is optional:

| Variable | Default | |
|---|---|---|
| `TINYPKI_HOSTNAME` | `tinypki.localhost` | see [Hostname](#hostname) |
| `TINYPKI_ADMIN_HOSTNAME`, `TINYPKI_ADMIN_BIND`, `TINYPKI_ADMIN_PORT` | the same as `TINYPKI_HOSTNAME`, all addresses, `14443` | see [Who can reach the panel](#who-can-reach-the-panel) |
| `TINYPKI_VERSION` | `5` | the version of the images, see [Updating](#updating) |
| `TINYPKI_CA_NAME` | `TinyPKI` | see [Name of the CA](#name-of-the-ca) |
| `TINYPKI_SERVICES_PORT`, `TINYPKI_PORTAL_PORT`, `TINYPKI_HTTP_PORT`, `TINYPKI_SERVICES_BIND`, `TINYPKI_PORTAL_BIND` | `443`, `8443`, `80` | see [Ports](#ports) |
| `TINYPKI_CRL_URL` | `http://TINYPKI_HOSTNAME/public/api/crl` | where CRLs are published, without the name of a file: see [CRL](#crl) |
| `TINYPKI_IPV6` | `false` | see [IPv6](#ipv6) |
| `TINYPKI_PUBLIC_ACME...`, `TINYPKI_WILDCARD_DOMAIN`, `TINYPKI_DNS_...` | | see [Certificates of TinyPKI's addresses](#certificates-of-tinypkis-addresses) |
| `STEPCA_BIND`, `STEPCA_PORT`, `STEPCA_HOSTNAME` | `127.0.0.1`, `9000`, `localhost` | the address of Step CA, for [Step CLI](#step-cli) and [ACME](#acme-for-servers) |
| `TINYPKI_BACKUP_DIR` | `./backups` | see [Backup and restore](#backup-and-restore) |
| `TINYPKI_SMTP_...`, `TINYPKI_TWILIO_...` | | see [Verifying invited collaborators](#verifying-invited-collaborators) |
| `TINYPKI_ENABLE_OIDC`, `TINYPKI_ENABLE_OAUTH` | `false` | allow signing in with [identity providers](#identity-providers) |
| `TINYPKI_DISABLE_...`, `TINYPKI_REQUIRE_CODE` | | turn off features you don't use, or always require a one-time code: see [Feature switches](feature-switches.md) |
| `TINYPKI_SERVICES_HSTS`, `TINYPKI_PORTAL_HSTS` | `false` | browsers use only HTTPS and don't ignore certificate errors: see [HSTS](#hsts) |

To change anything that has no variable, use a `compose.override.yml` next to `compose.yml`, which Compose reads by itself. Then
`compose.yml` can be replaced when you [update](#updating).

### Panel and extranet

TinyPKI has three addresses, each with a reverse proxy of its own (all are Caddy). A fourth one answers plain HTTP, see
[Ports](#ports).

| | Portal | Services | Panel |
|---|---|---|---|
| Address | `https://TINYPKI_HOSTNAME:TINYPKI_PORTAL_PORT` | hostnames of [published services](services.md), port `TINYPKI_SERVICES_PORT` | `https://TINYPKI_ADMIN_HOSTNAME:TINYPKI_ADMIN_PORT` |
| For | everybody who gets a certificate; it can face the Internet | collaborators who use a service; it can face the Internet | administrators and operators |
| Offers | the page `/access`, where invitations are redeemed, the CRL and the root certificates | the services | the panel, the API and its documentation |
| Without a client certificate | everything: it never asks for one | nothing: the TLS handshake fails, whatever hostname is asked for | nothing: the TLS handshake fails |
| Service in `compose.yml` | `caddy-portal` | `gateway` | `caddy-admin` |

The first two are the *extranet*. Neither can connect to TinyPKI itself, only to a small program in front of it, see [below](#between-the-internet-and-tinypki).
The panel has nothing like that: `caddy-admin` passes everything on to `webapp`, for everybody who has a certificate of your CA.

Without a valid certificate, the browser shows an error of its own instead of the panel, such as `ERR_BAD_SSL_CLIENT_AUTH_CERT`. If you
have just imported your certificate, or once chose "Cancel" when asked for it, restart the browser.

#### Who can reach the panel

By default, the panel listens on all addresses of the machine, on port `14443`, so that you can set TinyPKI up from anywhere. Without a
certificate of your CA, nobody gets further than Caddy's TLS handshake.

> [!IMPORTANT]
> **Don't leave the panel open to the whole Internet.** Whoever gets into it controls the CA, and one error in Caddy or in TinyPKI, or one stolen
> certificate of an administrator, could be enough. Hide it at once, or limit it to certain addresses at first and hide it later.

From the best way to the least one can do:

1. **A VPN**, such as WireGuard. Let the panel listen only on the server's address in it, and add a name for that address to DNS (or
   `/etc/hosts`):
   ```
   TINYPKI_ADMIN_BIND=10.8.0.1
   TINYPKI_ADMIN_HOSTNAME=pki-admin.example.lan
   ```
2. **Only the server itself**, with an SSH tunnel for the one who needs it. The name `admin.tinypki.localhost` works in browsers without DNS:
   ```
   TINYPKI_ADMIN_BIND=127.0.0.1
   TINYPKI_ADMIN_HOSTNAME=admin.tinypki.localhost
   ```
   ```
   ssh -L 14443:127.0.0.1:14443 <server>
   ```
3. **A firewall that allows only certain addresses** to connect to port `14443`, such as your office's. Use the one of your hosting provider, in
   front of the server, if it has one.

After changing `.env`, run `docker compose up -d`.

> [!WARNING]
> Docker publishes ports past the rules of `ufw` and `firewalld`: a rule there that closes port `14443` has no effect. On the server itself, the
> rules have to be in the chain [`DOCKER-USER`](https://docs.docker.com/engine/network/packet-filtering-firewalls/), for example, to allow only
> `203.0.113.7`:
> ```
> iptables -I DOCKER-USER -p tcp -m conntrack --ctorigdstport 14443 --ctdir ORIGINAL -j DROP
> iptables -I DOCKER-USER -p tcp -s 203.0.113.7 -m conntrack --ctorigdstport 14443 --ctdir ORIGINAL -j RETURN
> ```
> They are gone after a restart of the machine unless you save them, and IPv6 needs its own, with `ip6tables`. Check from another address that the
> port is closed.

With another hostname than the portal's, the panel's name has to be in DNS too. Its certificate is always from your own CA.

### Between the Internet and TinyPKI

The reverse proxies of the extranet can't connect to `webapp`. Behind them are two small programs, each for one purpose:
```
Internet ─┬─ caddy-portal ─┬─ portal-dmz ─ webapp ─ Step CA, database
          ├─ caddy-http ───┘
          └─ gateway ─────── gateway-dmz ─ database
                └─ published services
```

**`portal-dmz`** is the only way to `webapp`:

* It serves the portal's pages, and knows the few endpoints of the API that the portal needs. Everything else is refused there.
* It doesn't forward requests. It checks every parameter, including the certificate signing request and its signature, and
  makes a new request of them. Other headers, cookies and fields are left out. Answers of `webapp` are checked too, for
  example where they send the browser.
* It refuses a certificate signing request that asks to be a CA, or for any extension other than the Subject Alternative Names, the key
  usage, the extended key usage and the subject key identifier.
* It has no connection to Step CA and the database, and never gets anybody's client certificate.

**`gateway-dmz`** decides about every request to a [published service](services.md):

* `gateway` asks it whether the certificate is valid and gives access to the service, before the service gets the request.
* It reads what it needs from the database, with a role that can read only the columns that it needs, no secrets among them, and can add
  [audit events](#logs-and-audit-events). It can't change anything, and has no connection to `webapp` and Step CA.
* It remembers each answer for 5 seconds, so that a page with a hundred pictures is decided about once.
* It is a second lock: `gateway` removes headers that a client has no business sending and picks the service by the hostname; `gateway-dmz`
  checks both again, and refuses the request if anything slipped through, however the header's name is written.

In the bundle, neither has a way out to the Internet. Both run without root privileges and with a read-only file system.

`caddy-portal` and `gateway` each have a token of their own, which only the program behind them accepts (`caddy-http` has none, and gets
nothing but the [CRL](#crl)). `portal-dmz` has one for `webapp`, with which `webapp` refuses everything that isn't a part of the portal,
even with an administrator's certificate. The portal's reverse proxy can't read the keys of the services, and the other way around.

What this doesn't protect from: correct requests still reach the `webapp` that holds the key of TinyPKI's provisioner. An
error in how it handles them would still be serious, so keep TinyPKI up to date.

### Networks and privileges

Each service of the bundle is only in the Docker networks that it needs:

| Network | Services | Way out |
|---|---|---|
| `database` | `db`, and what uses it: `ca`, `webapp`, `bootstrap`, `backup` | no |
| `panel` | `caddy-admin`, and what it publishes: `frontend`, `webapp` | no |
| `intranet` | `caddy-admin` with its published port, apart from the extranet | yes |
| `gateway-database` | `gateway-dmz`, `db` | no |
| `gateway-dmz` | `gateway`, `gateway-dmz` | no |
| `portal-dmz` | `portal-dmz`, `webapp` | no |
| `extranet` | `caddy-portal`, `caddy-http`, `portal-dmz` | no |
| `edge` | `caddy-portal`, `gateway`, `caddy-http` with their published ports | yes |
| `wildcard` | `wildcard`, which obtains [wildcard certificates](#public-ca-with-dns-01) | yes |
| `default` | `webapp`, `ca` with its published port; for identity providers, SMTP and Twilio, and for checks of ACME and webhooks | yes |

So `caddy-admin` can't connect to the database or to Step CA. The attach mode has no `database` and
`gateway-database` networks: `webapp` and `gateway-dmz` connect to your Step CA and database through `default`.

All of them run without Linux capabilities, except for the few that the compose file names for a service, and can't gain any.
The reverse proxies have none at all, and don't run as root: the setting `net.ipv4.ip_unprivileged_port_start` of their containers lets
them use the ports 80 and 443. Docker refuses it together with `network_mode: host`.
All but PostgreSQL's (`db`, `backup` and `restore`) also have a read-only file system, apart from their volumes and what they keep in
memory. If you add a service or a `compose.override.yml`, connect it to the networks it needs: the database isn't in `default`.

These are up to ten networks, and Docker has room for about 30 on a machine by default. If it says `all predefined address pools have
been fully subnetted`, remove networks that nothing uses (`docker network prune`), or give Docker more addresses with
[`default-address-pools`](https://docs.docker.com/engine/network/#subnet-allocation).

### IPv6

If the server can be reached over IPv6, for example because its hostnames have `AAAA` records, set:
```
TINYPKI_IPV6=true
```
Otherwise it works, too, but Docker then hides who connects: everybody who uses IPv6 has the same private address, such as `172.18.0.1`. They
share one limit of requests to the portal, the logs don't tell them apart, and [services](services.md) may take them for users in your
own network.

It needs Docker 27 or later, and a system with IPv6. If `docker compose up` says `could not find an available, non-overlapping
IPv6 address pool` or `Cannot read IPv6 setup for bridge`, one of them is missing. Compose creates the networks `edge` and `intranet` anew when
you change the setting, so services and the panel are interrupted for a moment.

### Limits

A flood of requests from the Internet shouldn't take the whole machine. The compose files limit:

* **memory**: 512 MB each for `caddy-portal`, `gateway`, `caddy-http`, `caddy-admin`, `portal-dmz` and `gateway-dmz`, and 1 GB for `webapp`. What needs more is
  restarted;
* **processor time**: `caddy-portal`, `gateway`, `caddy-http`, `caddy-admin`, `portal-dmz` and `gateway-dmz` get a quarter of the usual share when there isn't enough for
  all, and as much as they like otherwise;
* **logs**: 100 MB per service, in Docker's `json-file` format.

Change them in a `compose.override.yml`, for example if thousands of users use `gateway` at the same time, or if you collect logs
with another driver:
```yaml
services:
  gateway:
    mem_limit: 2g
    logging: !override
      driver: journald
```

### Name of the CA

`TINYPKI_CA_NAME` becomes a part of the CA's certificates: `Example Ltd Root CA` and `Example Ltd Intermediate CA`. It is
used only when the CA is created, on the first start. Afterwards it can't be changed without replacing the CA and every
certificate; `ca` then logs a warning if the variable has another value.

### Ports

| Port | Reverse proxy | For | Variables |
|---|---|---|---|
| `443` | `gateway` | [published services](services.md); nobody gets in without a client certificate | `TINYPKI_SERVICES_PORT`, `TINYPKI_SERVICES_BIND` |
| `8443` | `caddy-portal` | the portal, for everybody: invitations, signing in, the CRL | `TINYPKI_PORTAL_PORT`, `TINYPKI_PORTAL_BIND` |
| `80` | `caddy-http` | the [CRL](#crl) and checks by [a public CA](#certificates-of-tinypkis-addresses); everything else is redirected to port 443 | `TINYPKI_HTTP_PORT` |
| `14443` | `caddy-admin` | the panel, only for administrators and operators; [hide it](#who-can-reach-the-panel) | `TINYPKI_ADMIN_PORT`, `TINYPKI_ADMIN_BIND` |
| `9000` on `127.0.0.1` | none: Step CA itself | [Step CLI](#step-cli) and [ACME](#acme-for-servers) | `STEPCA_PORT`, `STEPCA_BIND` |

Open 443, 8443 and 80 to the Internet, the last one for programs that check certificates with the CRL, for certificates with
`http-01` and for the redirect. Don't open 14443 to everybody:
see [Who can reach the panel](#who-can-reach-the-panel). Without `..._BIND` the first four are open on all addresses of the machine.

The reverse proxies are four programs, not one, so that an error in one of them can't open another one's doors. If Caddy ever mixed up
hostnames, for example, port 443 would still refuse everybody without a certificate, because it knows no hostname where that is
different, and port 8443 would have nothing to mix up, because it knows only TinyPKI's own.

Apart from the CRL, the redirect is the same for every hostname and path, so it doesn't tell which services exist. It also leads from
`http://TINYPKI_HOSTNAME` to port 443, where nothing is without a certificate: give collaborators the portal's complete address,
`https://TINYPKI_HOSTNAME:8443/access`, which is also in invitations.

### Hostname

* `tinypki.localhost`, or any other name ending with `.localhost`, is for trying TinyPKI out on a single machine.
  Browsers resolve these names to the machine they run on, without DNS or `/etc/hosts`, so other machines can't reach
  TinyPKI under them.
* For any other name, set up DNS (or `/etc/hosts`) so that it points to TinyPKI.

Choose the hostname before issuing certificates: the [CRL's](#crl) URL is a part of every certificate. After changing it, run
[bootstrap by hand](#bootstrap), so that new certificates get the new URL.

### Certificates of TinyPKI's addresses

There are three ways to get the certificates that the portal and the services identify themselves with:

| | Your own CA (default) | Public CA, `http-01` | Public CA, `dns-01` |
|---|---|---|---|
| Certificates | one for each hostname | one for each hostname | a wildcard one, `*.example.com` |
| Users without your root certificate | get a warning | get none | get none |
| Names of services become public | no | **yes**, in Certificate Transparency logs | no, only `*.example.com` |
| Needs | nothing; no public CA is ever contacted | public DNS records, port 80 open to the Internet | an account with a DNS provider that has an API |

For a gateway on the Internet, `dns-01` is the best choice. The [Tutorial](tutorial.md) shows it step by step, and
[DNS providers](dns-providers.md) what to do at each of them.

The panel's certificate is always from your CA, whose root administrators need to have anyway. Whoever signs in, signs in with a
certificate of your CA, whatever you choose here. There is no fallback: if a public CA refuses, the portal or the service can't be
opened. Names ending with `.localhost` can't have a public certificate.

#### Public CA with http-01
```
TINYPKI_PUBLIC_ACME=letsencrypt
TINYPKI_PUBLIC_ACME_EMAIL=pki@example.com
```
`TINYPKI_PUBLIC_ACME` can also be the `https://` address of another CA's ACME directory. The e-mail address is optional.

The hostnames of the portal and of every service have to be in public DNS, and port 80 of that address has to lead to `caddy-http`, so
leave `TINYPKI_HTTP_PORT` at `80`. If there is no certificate, `docker compose logs caddy-portal` says why, for services
`docker compose logs gateway`.

#### Public CA with dns-01
```
COMPOSE_PROFILES=dns-01
TINYPKI_HOSTNAME=pki.example.com
TINYPKI_PUBLIC_ACME=letsencrypt
TINYPKI_PUBLIC_ACME_CHALLENGE=dns-01
TINYPKI_WILDCARD_DOMAIN=example.com
TINYPKI_DNS_PROVIDER=cloudflare
```
`TINYPKI_DNS_PROVIDER` is the code of one of the [providers that lego supports](https://go-acme.github.io/lego/dns/), whose page
names the variables it needs; for some, there is a [section here](dns-providers.md). Put them in a file called `dns-credentials.env` next to `compose.yml`, readable only by you, for example:
```
CLOUDFLARE_DNS_API_TOKEN=...
```
`docker compose logs wildcard` shows what happens. After an error it tries again in 15 minutes, or at once after
`docker compose restart wildcard`. To try it out without using up the limits of Let's Encrypt, start with
`TINYPKI_PUBLIC_ACME=https://acme-staging-v02.api.letsencrypt.org/directory`.

* The portal and all services have to be directly under the domain: `grafana.example.com`, but not `grafana.lab.example.com` or
  `example.com`. TinyPKI refuses other names.
* Whoever has the DNS provider's credentials can get certificates for your domain. They are only in the container `wildcard`, to which
  nobody can connect, and never in a reverse proxy. Give them as few permissions as the provider allows: only this zone, only
  DNS records. Better still, point `_acme-challenge.example.com` with a CNAME record to a zone used for nothing else, and give
  access only to that one; lego follows it.
* The portal and the services get a certificate and a key each, so neither reverse proxy has the other's key. Both keys are for
  every name in the domain, though. A domain used only for TinyPKI, such as `*.gw.example.com`, limits what a stolen key is good for.
* The hostnames still have to be in DNS for users to reach them, but a DNS server doesn't list its names. With a wildcard
  DNS record, not even guessing names tells which ones exist.

### Services

TinyPKI can also publish other internal websites, for collaborators whose certificate gives them access: see
[Services behind the reverse proxy](services.md).

### CRL

Certificates say where the CRL is, for example:
```
http://pki.example.com/public/api/crl/73efb6c8f421536e3757ab56219a0c03fe0fe51c.crl
```
The name of the file is the key identifier of the CA that signs the CRL. It's in every certificate too, as the Authority Key Identifier. A
certificate contains the address for as long as it's valid, so a CA with another key, when [it takes over](#replacing-the-cas-certificates),
has to have another address for its CRL. The page of a provisioner in the panel shows the complete address, and so does `doctor`. TinyPKI
publishes the CRL of the CA that issues certificates now, and answers with 404 for any other.

The address is plain HTTP on purpose: Windows, among others,
doesn't download CRLs over HTTPS, and then refuses the certificate or counts it as not checked. Nobody on the way can change the
CRL, because the CA signs it. `caddy-http` passes on only addresses of CRLs, and only to [`portal-dmz`](#between-the-internet-and-tinypki).
The same CRL is at `https://TINYPKI_HOSTNAME:TINYPKI_PORTAL_PORT/public/api/crl/` under the same name.

Whoever checks certificates with the CRL has to be able to reach port 80. TinyPKI and its services don't need it: they ask TinyPKI
about every request.

> [!IMPORTANT]
> Choose the address before issuing certificates, because it's a part of every one of them. If clients reach `caddy-http` on another
> port than 80, or port 80 can't be open, set the address in `.env`, without the name of the file, for example
> `TINYPKI_CRL_URL=https://pki.example.com:8443/public/api/crl`. After changing it later, run `docker compose up -d` and then
> [bootstrap by hand](#bootstrap), so that new certificates get it.

### HSTS

With HSTS (`Strict-Transport-Security`), browsers use only HTTPS for a hostname after the first visit, on every port, and for a year
don't offer to ignore certificate errors. It's off by default, with two separate switches for `.env`:

| Variable | With `true` |
|---|---|
| `TINYPKI_SERVICES_HSTS` | every published [service](services.md) sends it. Otherwise only a service that does so itself |
| `TINYPKI_PORTAL_HSTS` | the portal sends it, where collaborators redeem invitations |

The panel never sends it.

Turn a switch on once all the browsers trust the certificates of these hostnames, and nothing else is served over plain HTTP under
them. Too early, it locks users out: with certificates from TinyPKI's own CA they couldn't even download its root from the portal. That
also happens when you set up TinyPKI anew under the same hostname, since the new CA has another root.

Turning it off doesn't reach browsers that have remembered it already. To make one forget a hostname:

* Chrome, Edge and others based on Chromium: `chrome://net-internals/#hsts`, "Delete domain security policies",
* Firefox: History, "Manage history", find the site, "Forget About This Site" (which also deletes its cookies and other data).

### Limit for redeeming

Redeeming invitations (`/public/api/redeem/*`) is limited to 30 requests per minute and client address; change it
with `TINYPKI_REDEEM_RATE_LIMIT` in the environment of `webapp`, in a `compose.override.yml` (`0` turns it off). For what the page only reads to show
the progress (`/session` and `/providers`) it's four times as many.

Whoever sends more than five times as many altogether is refused before anything else is done, so a flood from one address doesn't keep others from the portal.

Independently of that, at most 10 of these requests are handled at the same time, and at most 5 from one address. The others get the
status 503 at once, and can be repeated after a few seconds. The portal also has its own connections to the database. That way
a flood of requests to it can slow down the panel, but not stop it. The services behind the gateway don't depend on `webapp` for
their requests.

TinyPKI opens up to 72 connections to PostgreSQL altogether, 16 of them from `gateway-dmz`, which matters if it shares the server with something else.

### Logs and audit events

The containers' logs are limited to 100 MB each (500 MB for `gateway`, which logs [every request to a service](services.md#who-did-what)), so that nobody can fill the disk. The oldest lines are deleted first. So that a flood of
requests doesn't push out everything else, `webapp` logs at most 60 requests a minute from one address and 600 altogether among those
that anybody can send, and once a minute says how many more there were. `/public/healthz` isn't logged. `portal-dmz` has the same limits for what it logs about requests.
`gateway-dmz` logs each decision, but not the requests for which it only remembers one.

What has to be known later is also in TinyPKI's database, where no stranger can push it out:

* everything that was changed in the panel or with its API, or refused to somebody signed in: who, when, from which address,
* that somebody used the panel or a [service](services.md), or was refused by one, once an hour for each certificate,
* accounts blocked and invitations cancelled because of wrong one-time codes, and certificates obtained without an invitation.

This prints it, one JSON object per line, for the last 7 days unless you say otherwise:
```
docker compose exec -T webapp python -m app.cli audit --days 30
```
Events are deleted after a year; change it with `TINYPKI_AUDIT_DAYS` in the environment of `webapp`, in a `compose.override.yml` (`0`
keeps them forever). They are part of the [backup](#backup-and-restore). Whoever takes over `webapp` or the database can delete them, so
if you need to rule that out, also send the logs to another machine, with one of
[Docker's logging drivers](https://docs.docker.com/engine/logging/configure/).

### Secrets

On every start the one-off `secrets` service generates the secrets that don't exist yet into the `secrets` volume,
one directory per service, each readable only by the user that service runs as; existing secrets are never
replaced. TinyPKI itself needs a single master secret, from which it derives its at-rest encryption,
redeem code and proxy keys. The PostgreSQL roles are separate: `stepca` owns Step CA's database, `tinypki` owns
TinyPKI's database and may only read the three Step CA tables it indexes.

> [!CAUTION]
> Back up the `secrets` volume together with the `pgdata` and `step` volumes. Losing the master secret makes
> the provisioner keys stored in TinyPKI unreadable.

The `webapp` runs as an unprivileged user (uid 10001), which owns its secrets. So do the reverse proxies, each as a user of its own:
`caddy-admin` (10003), `caddy-portal` (10004), `gateway` (10005) and `caddy-http` (10006). The first three are in the group 10001, which can
read the certificates that TinyPKI issues for them. A file that you mount into one of them has to be readable for its user.

To run TinyPKI outside of the bundle, see the variables documented in `webapp/app/config.py`
(`TINYPKI_SECRET`, `TINYPKI_DATABASE_URL`, `STEPCA_URL`, `STEPCA_DATABASE_URL`, ...); every variable may also be
read from a file with the `_FILE` suffix.

### Verifying the images

The images are built by [the project's GitHub workflow](../.github/workflows/ci.yml), which signs a statement about where each
of them comes from: the repository, the commit and the workflow. To check it with the [GitHub CLI](https://cli.github.com):

```
gh attestation verify oci://ghcr.io/tinypki/tinypki:5.4.0 --repo tinypki/tinypki
```

The same goes for the other images: `tinypki-frontend`, `tinypki-portal-dmz`, `tinypki-gateway-dmz`, `tinypki-ca`, `tinypki-gateway`, `tinypki-caddy-portal`,
`tinypki-caddy-http`, `tinypki-caddy-admin` and `tinypki-wildcard`. What an image consists of (SBOM), and how it was built, is stored with it:

```
docker buildx imagetools inspect ghcr.io/tinypki/tinypki:5.4.0 --format '{{json .SBOM}}'
docker buildx imagetools inspect ghcr.io/tinypki/tinypki:5.4.0 --format '{{json .Provenance}}'
```

Without `TINYPKI_VERSION` in `.env`, the images are the newest ones of version 5 (`5`). Set it to a version (e.g. `5.4.0`), and
change it when you have checked the new one, see [Updating](#updating). The image of PostgreSQL is pinned by
its digest in the compose file.

To build the images from this repository instead of pulling them:
```
docker compose -f compose.yml -f compose.build.yml up -d --build
```

### Known vulnerabilities in the images

When images are published, the summary of the workflow's run lists their known vulnerabilities for which there is a fix. Your own
scanner will show similar ones. Such a list says less about the security of an installation than it seems to.

**Where they come from.** TinyPKI is built on unmodified official releases:

| Image | Built on |
|---|---|
| `tinypki` | the official Python image, with the Python packages in `webapp/requirements.txt` |
| `tinypki-gateway`, `tinypki-caddy-portal`, `tinypki-caddy-http`, `tinypki-caddy-admin` | the official Caddy image, each with a configuration and a small program that starts Caddy and uses only Go's standard library |
| `tinypki-wildcard` | the official lego image, with a small program of the same kind that starts lego |
| `tinypki-frontend` | the official Caddy image, with the panel's files |
| `tinypki-ca` | Smallstep's official Step CA image, with a small program that prepares and starts Step CA and uses only Go's standard library, and a tool for moving old databases, built from Smallstep's source code |
| `tinypki-portal-dmz` | nothing but TinyPKI's own program, which uses only Go's standard library |
| `tinypki-gateway-dmz` | the same, with one library: `github.com/lib/pq`, which connects to PostgreSQL |

PostgreSQL is used as its maintainers publish it. A vulnerability in one of these
images is therefore in the original, too. In 5.0.0-rc1, all that were listed for `tinypki`, `tinypki-frontend` and `tinypki-ca`
were also in the official images below them, and there were none in the one that is now called
`tinypki-portal-dmz`.

**What they mean.** A scanner compares version numbers. It finds that an affected version is present, but not whether anybody can
reach the affected code, let alone exploit it. Some examples from 5.0.0-rc1:

| Listed | Why it doesn't affect TinyPKI |
|---|---|
| all *critical* ones in `tinypki-ca`, e.g. CVE-2026-39831 (SSH security keys) | They are in `step-kms-plugin`, a separate program for keys in hardware modules and cloud services. It's a part of Step CA's image, but TinyPKI never runs it. |
| CVE-2026-119586 in SQLite | It's in SQLite's command-line program, which isn't in the image. TinyPKI's database is PostgreSQL. |
| CVE-2026-107784 in Python | It's only on Windows. The image is Linux. |
| CVE-2026-124747 in BusyBox | It's in `wget`, when it resumes a download from an FTP server. TinyPKI downloads nothing with it. |

Not all of them can be ruled out like this. Caddy, for example, may be affected by some of the vulnerabilities in the version of Go
that it was built with, which can make it use a lot of memory or processor time. That's one of the reasons why the containers that
face the Internet have a [memory limit](#limits), no privileges and no connection to Step CA.

**Why we don't replace the affected parts ourselves.** We could update libraries inside of the official images, or build Caddy and
Step CA with newer ones. We don't, on purpose:

* Nobody else would have tested that combination. If it behaves in another way when it verifies certificates or reads requests,
  the result can be a real vulnerability in place of a theoretical one.
* Official releases are used, examined and reported on by many people. What is known about them wouldn't hold for our own builds.
* They are easier to audit: the images' digests can be compared with the ones that their maintainers publish.

Instead, new official images are adopted with TinyPKI's next releases, so [keep it up to date](#updating). If you find that one of
these vulnerabilities can be exploited in TinyPKI, that's a vulnerability of TinyPKI for us, wherever the code comes from:
[please report it](../SECURITY.md).

## Bootstrap

TinyPKI prepares Step CA and itself on the first start, in the one-off `bootstrap` service. Apart from Step CA
itself, it is the only service that can read Step CA's admin password; the `webapp` never sees it.
The password of Step CA's first JWK provisioner (`admin`, whose super admin is `step`) is used once to:

1. replace the key of `admin`, which Step CA always creates on the curve P-256, with a P-384 one encrypted with the same
   password. This happens only in the first bootstrap of the bundle, whose Step CA is new; an existing Step CA
   (`compose.attach.yml`) keeps its keys. Set `TINYPKI_BOOTSTRAP_ROTATE_ADMIN_KEY: "false"` in the environment of `bootstrap` to skip it;
2. create the JWK provisioner `tinypki`, with a P-384 key, a certificate template and a maximum certificate duration of
   17520 hours (2 years). Its private key is generated by TinyPKI and stored only in TinyPKI's database
   (encrypted at rest); Step CA doesn't publish an encrypted copy of it;
3. create a Step CA admin `tinypki-admin` of type `ADMIN` (not `SUPER_ADMIN`) bound to that provisioner, so that
   TinyPKI can configure Step CA later (see "Configuring Step CA") using short-lived certificates it issues to itself;
4. create the JWK provisioner `collaborators`, whose certificates are only for clients and valid for up to a year, and a blueprint with
   the same name: see [A provisioner for people](#a-provisioner-for-people). This happens only in the first bootstrap. If Step CA has a
   provisioner with this name already, it's left as it is, neither of the two is created, and bootstrap prints a warning;
5. create the blueprint `admin`, for administrators, and an invitation for the first administrator (`tinyadmin` by
   default, see `TINYPKI_BOOTSTRAP_FIRST_ADMIN`).

The `bootstrap` logs (`docker compose logs bootstrap`) then show the setup link and code for the first administrator, as well as the SHA-256 fingerprint
of Step CA's root certificate. Unless `STEPCA_FINGERPRINT` is set, TinyPKI pins this root on first
contact and verifies every later connection to Step CA against it.

Bootstrap is idempotent. To run it again by hand (e.g. after changing `TINYPKI_HOSTNAME`):
```
docker compose run --rm bootstrap python3 -m app.cli bootstrap
```

### Certificate template

Certificates issued through the provisioners `tinypki` and `collaborators` take their subject from the CSR and their SANs from the
invitation. TinyPKI only accepts a CSR whose subject is
exactly the invitation's Common Name (with only an e-mail address or a DNS name, it's the same as that), or empty if it has none: whoever redeems an invitation can't add an
organization or anything else. They also carry [the CRL's address](#crl) as the
CRL distribution point, but only if Step CA's CRL names the same URL as its Issuing Distribution Point
(in the bundle, `ca` sets it on every start). Otherwise bootstrap prints a
warning and leaves the distribution point out, because relying parties reject a CRL whose distribution point
doesn't match.

## Onboarding the first administrator

1. Open the setup link from the logs, enter the code and obtain the administrator certificate.
2. Download `https://tinypki.localhost:8443/public/api/roots.pem`, check its fingerprint against the logs and import it
   as a trusted root CA in your system/browser.
3. Import the administrator certificate as a client certificate in your system/browser.
4. Visit the panel, `https://tinypki.localhost:14443`, and select your client certificate.
5. Decide [who can reach the panel](#who-can-reach-the-panel). Until then, it's everybody who can connect to the machine.

> [!TIP]
> Browsers remember that no certificate was chosen before. If yours doesn't ask for the new one, restart it (close all
> windows) or try a private (incognito) window.

## Panel users

Panel users are managed on the "Panel users" page (and `/api/admins`). There are two roles:

* **Administrators** can do everything, including Step CA's configuration.
* **Operators** do the everyday work. They see all certificates, invitations and accounts, invite collaborators with the blueprints
  marked "Operators can invite collaborators with it" (new blueprints aren't), and revoke certificates and block accounts. They
  can't revoke certificates of panel users, invite new ones, or see and change any configuration.

The API enforces this; the panel only hides what an operator can't use. A role can be changed on the same page and applies at
once, also to certificates issued before. A client certificate signs in to the panel and the API when:

* a DNS SAN or an e-mail SAN of it equals a panel user's identity (its Common Name doesn't count),
* it was issued through a provisioner that is allowed for signing in, by default only `tinypki` (the same name from
  any other provisioner of the CA isn't enough, also if it's registered in TinyPKI),
* it is in TinyPKI's index of Step CA's database, not expired and not revoked.

Revoking a certificate in TinyPKI takes effect in the panel immediately, and at the [services](services.md) within 5 seconds. Revoking it
with other tools takes a few seconds more. If TinyPKI
can't read Step CA's database for 30 seconds, nobody can sign in or use a service (`503 INDEX_STALE`) until it works again, because
revocations could be missing from the index. Removing a panel user revokes all of their certificates for the panel
(reason "privilege withdrawn") and deletes administrator invitations with their name that weren't redeemed, so neither
works any more, also if the same name is invited again. Other certificates with the name, from a provisioner that isn't allowed for
signing in, and accounts of identity providers stay as they are, unless you choose to end this access too, for somebody who leaves. The last administrator with a valid certificate can't be removed. Deleting an administrator invitation that
wasn't redeemed also removes its identity, unless a valid certificate or another pending invitation stands for it.

Who becomes a panel user depends on the blueprint's setting "Access to this panel" (`grants_role` in the API: `ADMIN`,
`OPERATOR` or `null`). Everyone invited with a blueprint that has a role there, such as `admin`, which bootstrap creates, gets
it: the invitation's identity (its first DNS or e-mail SAN) can sign in. Everyone invited with any
other blueprint is a regular user, so create at least one more blueprint for them, and one with the role "Operator" if you
need it. Changing this setting of a blueprint applies to new invitations only. Somebody who already has the other role can't
be invited; change their role instead. The other names in such an invitation can't be those of other panel users, whom the
certificate could sign in as. Panel users can have another certificate, for [services](services.md), with a blueprint
whose provisioner isn't allowed for signing in, such as [`collaborators`](#a-provisioner-for-people): invited by an administrator, not by an
operator, or on their own, with an e-mail address that their account has confirmed. It doesn't let them in to the panel. Blueprints with a provisioner
that is allowed for signing in can't use a panel user's identity. A name that isn't
a panel user's yet can't be invited as one while valid certificates with that name exist (from a provisioner
allowed for signing in): they would become administrator certificates at once. Revoke them first.

Which provisioners are allowed for signing in is changed on the provisioner's page ("Allow signing in", or
`PUT /api/provisioners/<name>/sign-in`). Anyone who has the password of such a provisioner can issue a certificate with
an administrator's name, with Step CLI, and sign in; nobody has the key of `tinypki` except TinyPKI. Allowing a
provisioner is refused while valid certificates with administrators' names from it exist, and forbidding or removing
one is refused if no administrator could sign in afterwards. Blueprints for administrators need a provisioner that is
allowed.

TinyPKI never issues certificates for reserved names: its own Step CA admin (`tinypki-admin`) and the subjects of
all Step CA admins (read from Step CA's admin API; `step` when TinyPKI doesn't manage a provisioner). While that
list can't be read, TinyPKI issues no certificates at all.

To regain access, create an administrator invitation from the command line:
```
docker compose exec webapp python -m app.cli admin-link tinyadmin
```
With `--email` or `--phone`, a one-time code is required too. It uses a blueprint for administrators, and creates one if there is none. If their provisioners aren't allowed for
signing in, allow one first with
`python -m app.cli allow-sign-in <provisioner>`.

### A provisioner for people

Certificates of the provisioner `tinypki` are for clients and servers, because TinyPKI issues the ones of its own addresses through it. A
collaborator's certificate could therefore pass for the server with the DNS name in it, to whoever trusts your CA. That's why bootstrap
creates another one for them, `collaborators`, whose certificates are only for clients:

* Choose it in the blueprints for collaborators, with or without an invitation. The panel suggests it for new ones. Blueprints for servers
  and for panel users, such as `admin`, need `tinypki`.
* Don't allow signing in to the panel with it.
* [Services](services.md#whose-certificates-count) accept it if it's chosen under "Accepted provisioners". The panel does that for new
  services, together with `tinypki`, for panel users. With the API, name both in `provisioners`.

Both the provisioner and its blueprint are yours to change or delete. Bootstrap doesn't create them again, and only updates the address of
the CRL in the provisioner's template, unless you wrote the template by hand.

If there is none, for example because TinyPKI uses [an existing provisioner](#using-an-existing-jwk-provisioner-instead), create it
under "Provisioners": of the type JWK, with "Use it in TinyPKI", "Don't allow renewal" and a longest validity that is enough for your
blueprints (it's 24 hours otherwise). In its [certificate template](#certificate-templates), choose only "client", and this CA's CRL. With
the name `collaborators`, the panel suggests it too.

### An expired certificate in the browser

The portal at `https://TINYPKI_HOSTNAME:TINYPKI_PORTAL_PORT` never asks for a certificate, so collaborators can always get a new one there.
The services and the panel do: with an expired certificate, or one of another CA, the connection fails and the browser shows an error of
its own, such as `ERR_BAD_SSL_CLIENT_AUTH_CERT`. Browsers remember which certificate was chosen until they are restarted, so restart
the browser after installing the new one, and delete the expired one.

## Inviting collaborators

An invitation is a code that a person or a device exchanges for a certificate. It's based on a *blueprint*, which says what the
certificates are like. The one called `admin` is only for administrators. For everybody else, there is `collaborators`: for an e-mail
address, without access to the panel, valid for a year, with a key generated in the browser. Only administrators can use it until you
allow operators to. Change it under "Blueprints", or create more:

| Setting | |
|---|---|
| Access to this panel | "None" for everybody who isn't a [panel user](#panel-users) |
| Operators can invite collaborators with it, Available without an invitation | who else can give out certificates: [operators](#panel-users), or collaborators [on their own](#certificates-without-an-invitation) |
| Subject | whether you enter an e-mail address, a DNS name, or a common name and any alternative names. Access depends on the alternative names, at least one of which is required; the common name is only shown, for example when the browser asks which certificate to use. With an e-mail address or a DNS name, it's the same as that, unless it's longer than 64 characters |
| Key algorithm | ECDSA P-384 by default. RSA is for programs that don't know it, and ML-DSA is [an experiment](#post-quantum-keys) |
| Private key | generated in the browser, so that nobody else ever has it, or on the server, for browsers and devices that can't do that |
| Invitation validity | how long the code can be used |
| Default certificate validity | how long the certificate works; it can be changed for each invitation, up to the provisioner's limit (1 year for `collaborators`, 2 years for `tinypki`) |

Archive a blueprint that you don't want to use any more: it can't be chosen for new invitations, and nobody gets a certificate with it on
their own, but its certificates, pending invitations, rules of access groups and webhook keep working. It can be deleted once none of its certificates is valid, none of its invitations can be redeemed and no
[access group](services.md) has a rule with it. The records of its old invitations are deleted with it.

Then choose the blueprint under "Invitations", enter the names, and give the person the link and the code. Whoever has the code can use
it, once, so send it in a way that you trust, or [require more than the code](#verifying-invited-collaborators). At the end the person
downloads a `.p12` file with the certificate and its key, protected by a password that the page shows, and installs it in the system or
the browser (Firefox has a store of its own). TinyPKI keeps neither the key nor the password.

The portal is in English, Polish, German and French. It follows the browser's language, and has a menu to choose another one. After the
download it shows how to install the file on the system that the person seems to use, and on others. The panel is in English only, and so
are the messages with one-time codes.

### When a certificate expires

Certificates of collaborators aren't renewed, neither by TinyPKI nor with Step CA's own API, and TinyPKI doesn't write to
their owners. A blueprint can [call a webhook](#webhooks-about-expiring-certificates) in time, though. Invite the person again before the date on the page
"Certificates"; the old certificate works until it expires. This goes for administrators too: when the last administrator's
certificate has expired, `admin-link` [lets you in again](#panel-users).

So that people who all got their certificates on the same day don't all lose access on the same day, certificates that would be valid for
30 days or longer are valid for up to 10% less: a random number of minutes is taken off each. This goes for every blueprint, unless
"Shorten the validity by up to 10%, at random" is turned off in it, and also for a validity that is set in an invitation.

### Post-quantum keys

Blueprints can ask for ML-DSA keys (ML-DSA-44, 65 or 87), which a quantum computer couldn't forge signatures of. Treat them as an
experiment. Both ways of generating the key, installing the file, and signing in to the panel and to services have been tested with
Chrome 159 on Linux, and with nothing else. Expect other browsers, and phones in particular, to refuse to generate the key, to
import the file or to use the certificate. A browser that can't generate the key says so before the invitation is used.

* Keep an administrator's certificate with an ECDSA key.
* The certificates are signed by the CA, whose own keys are ECDSA. Step CA can have ML-DSA ones too: add `--kty ML-DSA-65` to both
  `step certificate create` commands when [replacing the CA's certificates](#replacing-the-cas-certificates). Then **everybody** needs
  a browser that knows ML-DSA, also for the portal and for services.
* They aren't what protects recorded traffic from being decrypted later. The key exchange does that, and it's already post-quantum
  (X25519MLKEM768) in browsers that support it, with any certificate.

### Webhooks about expiring certificates

TinyPKI can call an address of yours before certificates expire:

* **"Call a webhook before certificates expire" in a blueprint** is about its certificates that aren't revoked, whether somebody was
  invited or got them [without an invitation](#certificates-without-an-invitation). TinyPKI doesn't know whether somebody has
  a newer certificate already, so the old one is reported too.
* **"Reminder" on the page "CA certificates"** is about the root and the intermediate certificate of the CA itself.

For each you choose up to five times before the end, such as 30 and 7 days, and a certificate is reported once for each. TinyPKI checks every
10 minutes. If the server doesn't answer with a status from 200 to 299 within 15 seconds, TinyPKI tries again the next time, and `doctor`
[shows](#checking-the-setup) what is waiting. A server may therefore get the same report twice. "Send a test" sends a request with the event `test`.

The request is a `POST` with JSON, with at most 100 certificates in each:
```json
{
  "event": "certificates_expiring",
  "blueprint": "employees",
  "time": "2026-06-01T08:00:00Z",
  "text": "TinyPKI: 1 certificate of the blueprint \"employees\" expires soon.\n- janusz@example.com: 2026-06-30 10:15 UTC (in 29 days)",
  "certificates": [{
    "serial_no": "1234", "fingerprint_sha256": "ab12...", "subject_name": "CN=Janusz", "subject_alt_names": ["email:janusz@example.com"],
    "time_not_before": "2025-07-05T10:14:00Z", "time_not_after": "2026-06-30T10:15:00Z",
    "url": "https://admin.example.com:9443/certificates/1234"
  }]
}
```
For the CA's own certificates the event is `ca_certificates_expiring`, there is no `blueprint`, and each certificate has a `type` (`ROOT` or
`INTERMEDIATE`) instead of `subject_alt_names` and `url`.

Whoever knows the address could send such requests too. To tell TinyPKI's apart, compute the HMAC-SHA256 of the body with the secret that
"Show signing secret" gives, and compare `sha256=` and its hexadecimal form with the header `X-TinyPKI-Signature`. The secret belongs to the
address, and changes with it and with `TINYPKI_SECRET`. Operators see neither. The webapp has to be able to connect to the server, and redirects
aren't followed. An `https://` server needs a certificate that the system or your Step CA vouches for.

## Verifying invited collaborators

By default, whoever has the invitation code gets the certificate. An invitation can require more, in any combination:

* **a code sent by e-mail** to an address you enter,
* **a code sent by SMS** to a number you enter,
* **signing in** with an [identity provider](#identity-providers), with any account, or only with the one that has a given
  username or e-mail address.

The recipient sees only a part of the address or number. Codes have 6 digits, work for 10 minutes and allow 5 attempts; one
can be sent per minute, and 10 per day, to one address. An invitation can't be used any more after 5 wrong codes altogether,
whichever codes they were entered for and from whichever browser: it's shown as failed, and you create a new one. Without an
invitation, 5 wrong codes [block the account](#accounts) that signed in. After 10 wrong codes for one address or number within a day,
whoever entered them, none is sent there or accepted until the next day. What has been confirmed counts only in the browser that did it, for 30
minutes. If the identity provider vouches for the same e-mail address, no code is sent to it.

E-mail needs an SMTP server, in `.env`:
```
TINYPKI_SMTP_HOST=smtp.example.com
TINYPKI_SMTP_FROM=pki@example.com
TINYPKI_SMTP_USERNAME=pki@example.com
TINYPKI_SMTP_PASSWORD=...
```
`TINYPKI_SMTP_SECURITY` is `starttls` (default, port 587), `tls` (port 465) or `none` (port 25; only for a server on the same
host or network); `TINYPKI_SMTP_PORT` changes the port. The server's certificate has to be from a public CA or from this
Step CA.

SMS are sent through [Twilio](https://www.twilio.com/docs/messaging):
```
TINYPKI_TWILIO_ACCOUNT_SID=AC...
TINYPKI_TWILIO_AUTH_TOKEN=...
TINYPKI_TWILIO_FROM=+15005550006
```
`TINYPKI_TWILIO_FROM` is a number you have there, or the SID of a messaging service (`MG...`).

Run `docker compose up -d` after changing `.env`, and `doctor --deep` to check the connection to the SMTP server. If a
message can't be sent, the reason is in `docker compose logs webapp`.

## Identity providers

Collaborators can prove who they are with an account elsewhere: at any OpenID Connect provider (Google, Microsoft Entra ID,
Keycloak, Authentik, ...), or at a service that only has OAuth 2.0, such as GitHub.

This is off by default. Set `TINYPKI_ENABLE_OIDC=true` for OpenID Connect, or `TINYPKI_ENABLE_OAUTH=true` for GitHub and others with
only OAuth 2.0, in `.env`, and run `docker compose up -d` (see [Feature switches](feature-switches.md)). Then add the provider on
the "Identity providers" page. The form is filled in for the best known ones; you need to:

1. register an application at the provider, with the redirect URI that the form shows,
2. enter its client ID and secret (stored encrypted with TinyPKI's master secret),
3. press "Test signing in" on the list. It shows what the provider sent and what TinyPKI made of it, and issues nothing.

A provider never gives access to the panel. It is used by invitations that require signing in, and by blueprints available
without an invitation.

### Mapping

Each provider names its data differently. The mapping says where the attributes are, with
[JMESPath](https://jmespath.org/tutorial.html) expressions:

| Attribute | |
|---|---|
| `id` | Identifies the account; it must never change or pass to another person. OpenID Connect: always the claim `sub` |
| `username`, `name`, `email` | Can be used in certificates and conditions |
| `email_verified` | The provider vouches for the address. If it's anything but true, TinyPKI sends a code to it before it counts |
| `groups` | A list, for conditions |
| others | Any name you choose, for conditions |

With OpenID Connect, the expressions are applied to the claims of the ID token and of the userinfo endpoint. With OAuth 2.0,
you enter the addresses to read the user's data from, each with a name, and the expressions start with these names: for GitHub,
`user.login`, or `emails[?primary].email | [0]`. If an address answers "404 Not Found", its data are `null`.

### GitHub

There are two ways to connect it:

| | GitHub OAuth | GitHub App in an organization |
|---|---|---|
| Create it in | your or an organization's Developer settings → OAuth Apps | the organization's Developer settings → GitHub Apps |
| `groups` | all organizations of the user that let the app see them | only this organization, if the user is a member |
| GitHub asks users for | their e-mail addresses and read access to all their organizations, teams and projects (the scope `read:org`; GitHub has no narrower one) | their e-mail addresses, and in general terms to "act on your behalf", although the app can only read what is below |

A GitHub App needs no webhook, and these permissions, all read-only: "Members" of the organization and "Email addresses" of
the account. Use the redirect URI as its callback URL, generate a client secret, and install the app in the organization.

For a condition on the organization, use `groups` and the organization's **numeric id**, such as `12345678`. "Test signing in" shows it
next to the name, and so does `curl https://api.github.com/orgs/<name>`, as `id`. Don't use the name: when an organization
is renamed, anybody can take the old one, and would meet the condition. The id never changes.

If the organization is missing from `groups` of an OAuth app, it hasn't approved the app: an owner can do so in the
organization's settings, under Third-party Access.

### Certificates without an invitation

A blueprint that is "Available without an invitation" gives certificates to collaborators who sign in at
`https://TINYPKI_HOSTNAME:8443/access` with the provider chosen there:

* **Conditions** limit who gets one: an attribute has to be one of the given values (for lists such as `groups`, any element),
  or the e-mail address has to be in one of the given domains. All conditions have to be met.

  > [!CAUTION]
  > Without conditions, *everybody* with an account at the provider gets a certificate. That's fine for your own Keycloak;
  > for GitHub or Google it's the whole world.
* **Names** in the certificate come from the account: `{username}`, `{email}`, `{name}` or `{id}`, also inside a longer name.
  E-mail addresses are confirmed with a code unless the provider vouches for them.
  * The **alternative names** say who somebody is to TinyPKI and to [services](services.md). At least one is required, and
    `email:{email}` is the best one.
  * For usernames, use a domain below TinyPKI's own, in which there are no servers: `dns:{username}.users.tinypki.localhost`, with
    your `TINYPKI_HOSTNAME` instead of `tinypki.localhost`. The panel suggests it. Without such a domain, usernames with a dot
    are refused, because they could be the name of any host. Usernames that can't be a part of a DNS name, such as ones with `_`,
    `@` or spaces, get no certificate.
  * The **common name** is only shown, for example when the browser asks which certificate to use, and gives access to nothing of
    TinyPKI's. Other programs may look at it. Without one, it's the first alternative name.
* A name can't be used if it's reserved, or a panel user's, except for the e-mail address of a [panel user](#panel-users) in a blueprint
  whose provisioner isn't allowed for signing in. An alternative name can't be used either while a valid certificate or a pending
  invitation of somebody else has it. The common name may be the same: nobody verifies it. Whoever was invited before, without signing in,
  can change to this way at any time: a certificate or an invitation that doesn't belong to an account doesn't stand in the way of
  an e-mail address that the account has confirmed. Both certificates work until they expire or are revoked.
* Data with spaces around them, or with invisible characters, count as none, except in `{name}`: `"staff "` doesn't meet a condition on `staff`.
* An account can have 3 valid certificates of the blueprint by default.

Such a blueprint can't give access to the panel. Invitations with it work as with any other.

### Accounts

The "Accounts" page lists everybody who got a certificate, or entered a one-time code, after signing in, with their valid
certificates.

An account is blocked when 5 wrong codes have been entered with it in the
[self-service](#certificates-without-an-invitation), however many codes were sent and browsers were used. It can't get
certificates until you unblock it, which also starts the count from zero; the ones it has stay valid. Ask the person first: if
it wasn't them, somebody else uses their account at the provider, or claims an address there that isn't theirs. Wrong attempts
don't count any more once the same code is entered correctly.

> [!IMPORTANT]
> Deleting or disabling somebody's account at the provider doesn't affect certificates they already have, and neither does
> removing them from a group. Block the account in TinyPKI: that revokes all certificates it obtained and prevents new ones.
> A short validity (e.g. 30 days) limits how long a forgotten certificate works. See
> [Offboarding and access reviews](#offboarding-and-access-reviews).

Changing a provider's issuer (or, with OAuth 2.0, its authorization URL) makes all of its accounts new ones, because ids are
only unique within one provider.

### How long records are kept

Once a day, TinyPKI deletes:

* invitations, a year after their certificate has expired, or after the last day they could be redeemed,
* accounts, a year after their owner last signed in to get a certificate, if no invitation of theirs is left. Blocked accounts stay;
  otherwise the same person could get certificates again.

Change it with `TINYPKI_RECORDS_DAYS` in the environment of `webapp`, in a `compose.override.yml` (`0` keeps them forever). Events have
[a setting of their own](#logs-and-audit-events).

> [!NOTE]
> Certificates aren't deleted, neither expired nor revoked ones. They are in Step CA's database, which TinyPKI only reads, so the names
> and e-mail addresses in them stay there and in the panel.

### Ending access

| To stop | |
|---|---|
| one person | [End all of their access](#offboarding-and-access-reviews) |
| one account | Block it: revokes its certificates and prevents new ones. Revoking a certificate alone isn't enough if a blueprint is available to them without an invitation: they can sign in and get another one. That's why the panel offers to block the account, too, when you revoke a certificate that somebody signed in for |
| new certificates without an invitation | Turn off "Available without an invitation" in the blueprint |
| everything through a provider | Delete the provider. Its blueprints then only work with invitations, and pending invitations that require signing in with it are deleted. You choose whether to revoke the certificates its users have; otherwise they work until they expire |

Certificates of panel users are never revoked together with a provider: remove those users on the "Panel users" page.

## Offboarding and access reviews

> [!IMPORTANT]
> A certificate works until it expires or is revoked, whatever happens to its owner in the meantime. TinyPKI doesn't find out
> that somebody has left the company, an organization on GitHub or a group: it checks that only when they sign in to get a
> certificate. **Make revoking certificates a part of your offboarding procedure.**

When somebody leaves, or no longer needs access:

1. Open one of their certificates, or find them under "Accounts", and choose **"End this person's access"**. It shows everything with the
   same e-mail address or DNS name: their valid certificates, also others that their accounts obtained, accounts of identity providers,
   invitations that haven't been redeemed, and whether they are a panel user. After you confirm, the accounts are blocked, the invitations
   deleted and the certificates revoked, and they are removed from the panel's users.
2. TinyPKI only knows that two names belong to one person if an account obtained certificates with both. Search "Certificates" and
   "Accounts" for their name and other addresses, and do the same with what is left. Think of their devices and services too.

Operators can do this as well, except to panel users.

Services that accept the certificates have to check the CRL (see [CRL](#crl) for its address) and refresh it regularly. Otherwise
a revoked certificate still works there.

### Automatic offboarding

Whatever disables accounts in your organization can call TinyPKI's API as well. Invite the script with a blueprint for
operators, whose access is enough for this, and convert its certificate:
```
openssl pkcs12 -in bundle.p12 -noenc -out offboarding.pem
```
This ends all access of the person with an e-mail address, and can be repeated if it fails. It does, for example, with
`REVOKE_STILL_ISSUING`, when a certificate of theirs is being issued at that moment and can't be revoked yet:
```
TINYPKI=https://pki-admin.example.lan:14443    # the panel's address
EMAIL=janusz@example.com

curl -fsS --cert offboarding.pem --cacert root_ca.crt -X POST "$TINYPKI/api/people/$EMAIL/end-access"
```
`GET /api/people/$EMAIL` shows what they have. If you only know the username at the provider, find the account with
`GET /api/accounts?search=`, which also finds parts of names, and block it with `POST /api/accounts/{id}/block`. All endpoints are
described at `/public/docs`.
An operator can't touch panel users, so remove those by hand. The script's own certificate expires as well: replace it in time.

### Access reviews

Offboarding gets forgotten sometimes, so compare who has access with who should have it regularly, e.g. every quarter:

* the pages "Panel users", "Accounts" and "Certificates": does everybody there still need it?
* the pages "Services" and "Access groups", which [show who has access](services.md#access-groups) to each service: is it who should have it?
* the identity providers and the conditions of blueprints: do they still let in the right collaborators?

"Certificates", "Invitations" and "Accounts" can be filtered by status and blueprint, invitations also by who created them, and accounts by
their provider: for example, the valid certificates of one blueprint, the ones that expire within 30 days, or the accounts that have no
valid certificate any more. The search finds invitations also by the account that redeemed them, and both invitations and accounts by the
serial number of a certificate. The filters are in the page's address, so you can bookmark it. The API has the same ones
(`GET /api/x509/certs?status=VALID&blueprint=employees`).

This lists the accounts with valid certificates, to be compared with the list of your collaborators, by hand or by a script (100 per
page; add `&page_no=2` and so on):
```
curl -fsS --cert offboarding.pem --cacert root_ca.crt "$TINYPKI/api/accounts?status=WITH_CERTIFICATES" |
  jq -r '.accounts[] | [.id, .provider_name, .username, .email] | @tsv'
```
A short validity of certificates is a review of its own: whoever has to sign in again every 30 days gets no new certificate
once they no longer meet the blueprint's conditions.

## Using an existing JWK provisioner instead

If Step CA doesn't have remote provisioner management enabled, register an existing JWK provisioner instead:
```
docker compose run --rm bootstrap python3 -m app.cli bootstrap --provisioner my-provisioner --provisioner-password-file /path/to/password
```
TinyPKI then uses that provisioner as-is: configure its template and maximum duration in Step CA yourself, and set
`"disableRenewal": true` in its claims. Otherwise whoever has a certificate and can connect to Step CA can renew it there, as often as they
like, and TinyPKI doesn't revoke those copies when their account is blocked. The same goes for provisioners that you register in the
panel. `doctor` warns about it. If no other
provisioner is allowed for signing in to the panel yet, this one is.

JWK provisioners that TinyPKI uses, here or in the panel, need an EC key (P-256, which is Step CA's default, P-384 or
P-521), an RSA key of at least 2048 bits, or an Ed25519 key. Others are refused.

## Checking the setup

`doctor` checks TinyPKI's database and schema, the connection to Step CA and the pinned root, the access to Step
CA's database (and whether the role has more rights than needed), the bootstrap state and stored provisioners
(including whether they can be decrypted with the current master secret), the CRL's Issuing Distribution Point, the
index and the administrators, and says what to fix:
```
docker compose exec webapp python -m app.cli doctor
```
With `--deep` it also authenticates to Step CA's admin API as TinyPKI (issuing a short-lived certificate).

## Updating

Versions 5.x can be updated to newer versions 5.x. There is no way to update from versions 1 to 4, or to restore their backups: install
version 5 anew, with empty volumes.
With the database of such a version, `webapp` doesn't start, and says `Can't locate revision identified by ...` in its log.

1. [Make a backup](#backup-and-restore). There is no way back to an older version other than restoring one.
2. Read what the [new version](https://github.com/tinypki/tinypki/releases) changes.
3. Replace `compose.yml`, and the scripts in `postgres/` if you have them, with those of the new version, and set `TINYPKI_VERSION` in `.env` to the same version. `.env` and
   `compose.override.yml` stay otherwise as they are.
4. Run
   ```
   docker compose pull
   docker compose up -d
   ```
   The database is updated on start. `gateway-dmz` works only with the database of its own version: if the versions of the images differ,
   it stops, says so in its log, and nobody can use a service. `docker compose exec webapp python -m app.cli doctor` checks the result.

In the [attach mode](attach.md) it's the same with `compose.attach.yml`, and with [its own backup](attach.md#backups).

The project is still young. Within version 5, these are meant to keep working: the settings in `.env`, the data, the backups, the
addresses in certificates and the headers that [services](services.md) get. The panel's API and the inside of `compose.yml`, such as
the names of services and networks, may change with every version.

## Backup and restore

The scripts for this aren't needed to run TinyPKI, so they are downloaded separately, into the directory with `compose.yml`. Take them from
the same version:
```
curl --create-dirs -o postgres/backup.sh https://raw.githubusercontent.com/tinypki/tinypki/v5.4.0/postgres/backup.sh
curl --create-dirs -o postgres/restore.sh https://raw.githubusercontent.com/tinypki/tinypki/v5.4.0/postgres/restore.sh
```

Then
```
mkdir -p backups
docker compose run --rm backup
```
writes `backups/tinypki-<time>.tar` with dumps of both databases and the `secrets` and `step` volumes. It contains
every secret of the installation (including Step CA's keys and password), and isn't encrypted: don't copy it anywhere as it is, but
[with restic](#encrypted-backups-with-restic). Create the `backups` directory yourself, so that the files belong to your user.

To restore, on a new host or after discarding the current installation (`docker compose down -v`, irreversible):
```
docker compose run --rm restore tinypki-<time>.tar
docker compose up -d
```
`restore` refuses to run unless the `secrets`, `step` and `pgdata` volumes are empty.

> [!IMPORTANT]
> * Keep `.env`, `compose.yml`, `postgres/`, and `compose.override.yml` and `dns-credentials.env` if you have them, as well: they aren't in the
>   backup, and the addresses have to stay the same.
> * Whatever happened after the backup is lost, **also revocations**: certificates revoked since then work again. Revoke them once
>   more, and make backups regularly, for example every night with `cron`.

Certificates of the portal and the services aren't in the backup either; TinyPKI and Caddy obtain new ones on start.

### Encrypted backups with restic

We recommend [restic](https://restic.net) for keeping backups on another machine or in a cloud: it encrypts everything before it leaves the
server, and removes old backups. Choose where they go, and make a long random password. For example, with SFTP:
```
export RESTIC_REPOSITORY=sftp:backup@nas.example.lan:/srv/tinypki
export RESTIC_PASSWORD_FILE=$HOME/.tinypki-restic-password
(umask 077; openssl rand -base64 32 > "$RESTIC_PASSWORD_FILE")
restic init
```

> [!CAUTION]
> Keep a copy of this password somewhere else, for example in a password manager. If it's only on the server, the backups are lost
> together with it: nobody can decrypt them without the password.

Then, in the directory with `compose.yml`, with the same two variables, for example every night with `cron`:
```
docker compose run --rm -T backup &&
  restic backup --tag tinypki backups .env compose.yml postgres &&
  rm backups/tinypki-*.tar &&
  restic forget --tag tinypki --group-by tags --keep-daily 7 --keep-weekly 5 --keep-monthly 12 --prune
```
Add `compose.override.yml` and `dns-credentials.env` to the second line if you have them. The unencrypted file is deleted once restic has
stored it, and stays if that fails.

To restore on a new host, set the two variables, with the password from your copy, and run in an empty directory:
```
restic restore latest --tag tinypki --target .
docker compose run --rm restore "$(basename backups/tinypki-*.tar)"
docker compose up -d
rm backups/tinypki-*.tar
```
Try this before you need it, and run `restic check` from time to time.

The server knows the password and can write to the repository, so whoever takes it over can read the backups and delete them. Against
the latter, use storage that the server can only add to, such as restic's
[REST server](https://github.com/restic/rest-server) with `--append-only`, and run `restic forget` on another machine.

## CA certificates

The page "CA certificates" (and `/api/x509/authorities`) shows Step CA's root and intermediate certificates, and downloads each
as PEM or DER. Operators see it too. Everybody else gets them, as PEM, from `https://TINYPKI_HOSTNAME:8443/public/api/roots.pem` and
`/public/api/intermediates.pem`.

In the bundle both are valid for 10 years from the first start, and nothing renews them. No certificate works longer than they do.
[A webhook](#webhooks-about-expiring-certificates) can remind you in time, and `doctor` warns two years before.

### Replacing the CA's certificates

A new root and a new intermediate certificate, both with new keys, take over in three stages. Certificates issued before keep working until
they expire, and each stage needs only a restart of everything, which takes about a minute. TinyPKI has no command for it, because it's done once in
several years. This is for `compose.yml`; in the [attach mode](attach.md), the same goes for your own Step CA, but nobody has tried it.

**When to start.** No certificate works longer than the CA that issued it. So stage 2 has to come before the old CA has only as long left as your
longest certificates are valid (up to 2 years by default), and stage 1 as much earlier as you need to give everybody the new root. With
certificates for two years, begin three years before the end, and set [the webhook](#webhooks-about-expiring-certificates) to `3y`.

If a key of the CA **has leaked**, don't wait between the stages: go through all three on the same day, and invite everybody again. Until stage 3,
whoever has the key can make certificates that programs accept, though not TinyPKI's panel and services, which only know the ones that Step CA issued.

After every stage, run `docker compose exec webapp python -m app.cli doctor --deep`. It has to find no errors.

#### Stage 1: add the new root

1. [Make a backup](#backup-and-restore).
2. Create the new certificates and keys, for 10 years, and add the new root to the old one. Give them names that differ from the old ones, so that
   people can tell them apart. The keys have to have the same password as the old ones, as they do here:
   ```
   docker compose exec -T ca sh -eu <<'EOF'
   umask 077
   cd /home/step
   password=/run/secrets/ca/password
   step certificate create "TinyPKI Root CA 2" certs/root_ca_2.crt secrets/root_ca_key_2 \
     --profile root-ca --not-after 87600h --password-file $password
   step certificate create "TinyPKI Intermediate CA 2" certs/intermediate_ca_2.crt secrets/intermediate_ca_key_2 \
     --profile intermediate-ca --not-after 87599h --password-file $password \
     --ca certs/root_ca_2.crt --ca-key secrets/root_ca_key_2 --ca-password-file $password
   cp certs/root_ca.crt certs/root_ca_1.crt
   cat certs/root_ca_1.crt certs/root_ca_2.crt > certs/root_ca.crt
   EOF
   ```
3. Restart everything:
   ```
   docker compose down
   docker compose up -d --wait
   ```
4. Give everybody the new root, **in addition to the old one**: browsers, systems, ACME clients, and programs that have the root in a file. Both
   are on the page "CA certificates" and at `/public/api/roots.pem`. Services whose own certificate is checked with a CA that you
   entered in the panel, and Step CA's X5C provisioners, need it there too.

The old CA still issues all certificates, so whoever doesn't have the new root yet doesn't notice anything.

#### Stage 2: issue with the new CA

Once everybody has the new root:

1. [Make a backup](#backup-and-restore).
2. Let Step CA sign with the new key. The old intermediate certificate stays in the file, after the new one, for programs that send only their own
   certificate:
   ```
   docker compose exec -T ca sh -eu <<'EOF'
   umask 077
   cd /home/step
   cp certs/intermediate_ca.crt certs/intermediate_ca_1.crt
   cp secrets/intermediate_ca_key secrets/intermediate_ca_key_1
   cat certs/intermediate_ca_2.crt certs/intermediate_ca_1.crt > certs/intermediate_ca.crt
   cp secrets/intermediate_ca_key_2 secrets/intermediate_ca_key
   EOF
   ```
3. TinyPKI only trusts the root whose fingerprint it knows, which is still the old one. Get the fingerprint of the new one:
   ```
   docker compose exec -T ca step certificate fingerprint /home/step/certs/root_ca_2.crt
   ```
   and set it in `compose.override.yml`. It has to stay there from now on:
   ```yaml
   services:
     webapp:
       environment:
         STEPCA_FINGERPRINT: <fingerprint>
     bootstrap:
       environment:
         STEPCA_FINGERPRINT: <fingerprint>
   ```
4. Restart everything, but put the address of the new CA's [CRL](#crl) into the certificate templates before anything is issued:
   ```
   docker compose down
   docker compose up -d --wait ca
   docker compose run --rm bootstrap python3 -m app.cli bootstrap
   docker compose up -d --wait
   ```
   This changes the provisioners `tinypki` and `collaborators`, except for a template of `collaborators` that you wrote by hand. In the
   [certificate templates](#certificate-templates) of others, change the address in the panel.
5. Make a new invitation for yourself and every other administrator, and redeem it. **In stage 3 the old certificates stop working**, also in the
   panel.

If the fingerprint is missing or wrong, `webapp` doesn't start, and its log (`docker compose logs webapp`) says that Step CA's root isn't the one that
TinyPKI trusts. The panel and the services are down until you correct it and restart everything.

From now on until stage 3:

* The panel, the portal and services may go on using certificates of the old CA. New people therefore need both roots, and nobody may
  remove the old one yet.
* Step CA has only one CRL, and signs it with the new key. There is nothing at the address of the old one any more. Programs that check
  the CRL themselves and insist on it, such as `openssl verify -crl_check`, refuse certificates of the old CA. Invite the people who use such programs again right away. The panel and
  [services](services.md) behind TinyPKI aren't affected: they don't use the CRL, and revoking an old certificate works there as before.

#### Stage 3: remove the old CA

Once the last certificate of the old CA has expired or been replaced:

1. [Make a backup](#backup-and-restore).
2. Remove the old certificates and keys:
   ```
   docker compose exec -T ca sh -eu <<'EOF'
   umask 077
   cd /home/step
   cp certs/root_ca_2.crt certs/root_ca.crt
   cp certs/intermediate_ca_2.crt certs/intermediate_ca.crt
   cp secrets/root_ca_key_2 secrets/root_ca_key
   rm certs/*_1.crt certs/*_2.crt secrets/*_key_1 secrets/*_key_2
   EOF
   ```
3. Restart everything. TinyPKI obtains new certificates for the panel, the portal and the services that had old ones.
4. Tell everybody to remove the old root. Backups from before contain the old keys.

## Configuring Step CA

The "Step CA" section of the panel (and `/api/step-ca`) covers Step CA's remote provisioner management:

* **Provisioners** - all provisioners of Step CA. JWK and ACME ones can be created, changed and deleted: validity and
  renewal of certificates, X.509 and SSH templates, keys, ACME challenges, device attestation and directory metadata,
  webhooks. Provisioners of other types are only listed. "In use" marks the ones whose key TinyPKI holds, to issue
  and revoke certificates.
* **Name policy** - which names Step CA may issue certificates for, through any provisioner.
* **CA administrators** - who may configure Step CA with Step CLI. They have nothing to do with the panel's
  administrators.

TinyPKI does this as its Step CA admin `tinypki-admin`, so it needs the managed bootstrap. As that admin isn't a super
admin, changes of CA administrators ask for the name, provisioner and password of one (`step`, `admin`, and the password
from the `secrets` volume, see below). They are used for that request only and never stored. A name can't become a CA
administrator's while unexpired certificates with it exist from the same provisioner, even revoked ones: Step CA would
accept them, because it doesn't check whether an administrator's certificate is revoked.

Any administrator of the panel can change all of this. Every change is logged by `webapp`, with the identity of whoever
made it.

TinyPKI protects its own access: it obtains a new Step CA admin certificate after each change of the name policy or of
its provisioner `tinypki`, and reverts the change if that fails. The provisioner's key and name can't be changed, and
it can't have webhooks. Running bootstrap again resets the provisioner's certificate template and validity. The key of a
provisioner used by a Step CA super admin can only be changed with Step CLI.

> [!WARNING]
> Don't delete the name policy with Step CLI (`step ca policy authority remove`). With PostgreSQL, Step CA 0.31.0
> leaves an entry behind that it can't read, and **doesn't start any more**. The panel stores an empty policy instead.
> If it has happened already, delete the entry:
> ```
> docker compose exec db psql -U postgres stepca -c "DELETE FROM authority_policies WHERE nvalue IS NULL"
> ```
> Also avoid `step ca admin update`: until its next restart, Step CA then miscounts its super admins and may refuse to
> remove any of them, or let you remove the last one. The panel removes and adds the admin instead.

### ACME for servers

Servers can obtain and renew certificates by themselves, with any ACME client (certbot, Caddy, Traefik, cert-manager...). They
connect to Step CA itself, which by default only the machine that runs TinyPKI can reach:

1. Let Step CA listen on an address of this machine in your internal network, and give it a name there. In `.env`:
   ```
   STEPCA_BIND=10.0.0.5
   STEPCA_HOSTNAME=ca.example.lan
   ```
   Set up DNS for the name, and run `docker compose up -d`. Step CA adds the name to its own certificate.
2. Create a provisioner of the type ACME under "Provisioners", for example `servers`. Its page shows the address of its
   directory: `https://ca.example.lan:9000/acme/servers/directory`.
3. Make the client trust your root certificate, from `https://TINYPKI_HOSTNAME:8443/public/api/roots.pem`. For example:
   ```
   REQUESTS_CA_BUNDLE=roots.pem certbot certonly --standalone -d app.example.lan \
     --server https://ca.example.lan:9000/acme/servers/directory
   ```

Certificates are valid for 24 hours unless you change it, so the client has to renew them automatically.

Step CA has to reach the server to check that it controls the name: on port 80 for `http-01`, or 443 for `tls-alpn-01`. It
resolves names with the DNS of the host that runs Docker; that host's `/etc/hosts` doesn't count. With `dns-01` it only
needs the DNS record.

In the attach mode, clients connect to your own Step CA, as before.

> [!WARNING]
> ACME asks for no password: **everybody who can reach Step CA** can get a certificate for each name or IP address they
> control, without an invitation, and make Step CA connect to it. By default these certificates are for clients too, so services
> that accept any client certificate of your CA would accept them; choose only "server" in the provisioner's certificate
> template. They never give access to the panel.

#### Who can reach Step CA

With `STEPCA_BIND`, Step CA's whole API can be reached at that address, as in every installation of Step CA without TinyPKI, and
not only ACME. Changes need a certificate or a token there, but the list of provisioners, with their encrypted keys, is public.
The programs that protect what [faces the Internet](#between-the-internet-and-tinypki) don't protect this port. So use an address in a network that you trust, and
**don't open the port to the Internet**: `0.0.0.0` means all addresses of the machine, and Docker opens the port
[past the firewall](#panel-and-extranet) of `ufw` and `firewalld`.

If you want to limit it further:

* use an address in a VPN, such as WireGuard, that only your servers are connected to;
* limit the "Name policy" to your own domains; it applies to all provisioners;
* leave `STEPCA_BIND` as it is, and put a reverse proxy of your own in front of `127.0.0.1:9000`, which lets only
  `/acme/<provisioner>/` through. It has to keep the `Host` header, with the port, because Step CA builds the addresses for clients
  from it. The panel then shows another address than the one that clients use.

### Keys and validity

Keys of new JWK provisioners are P-384 unless another algorithm is chosen: RSA (2048, 3072 or 4096 bits), P-256, P-521 or
Ed25519. "Change key" replaces the key of an existing one, also with another algorithm. The key only signs requests for
certificates; the algorithm of the certificates' own keys is set in blueprints.

The shortest, default and longest validity are given in minutes, hours, days or years (365 days). Step CA only knows
hours, minutes and seconds, so TinyPKI converts them. Empty ones are inherited: 5 minutes, 24 hours and 24 hours for X.509
certificates, unless `ca.json` says otherwise. TinyPKI refuses combinations that contradict each other or these inherited
values, such as a default of 48 hours without a longest validity: Step CA would accept it and then fail to issue
certificates. TinyPKI can't read `ca.json`; if yours has other limits, set all three.

### Certificate templates

Except for `tinypki`, provisioners use Step CA's default X.509 template, whose certificates don't say where the CRL is.
The simple view of a provisioner's template sets:

- whether certificates are for servers, clients or both. What TinyPKI itself needs, such as clients for `tinypki`,
  can't be turned off;
- an organization, organizational unit and country for every certificate. If any of them is set, only the Common Name is
  taken from the CSR's subject, and everything else in it is ignored;
- the address of the CRL.

It applies to new certificates; renewed ones keep what they had. The advanced view edits the template itself, starting
with the current one.

TinyPKI offers the simple view as long as the template is exactly one that it would write itself. Once it has been
edited, in the advanced view or with any other tool, only the advanced view is left; clearing the template returns to Step
CA's default one. Settings changed elsewhere after the page was opened are never overwritten.

### What isn't available

* External Account Binding keys, and name policies of single provisioners or ACME accounts: open source Step CA answers
  "not implemented" (they are part of Smallstep's commercial offer). ACME provisioners can require External Account
  Binding, but then no new account can be registered.
* Settings in `ca.json` (default validity, CRL, database, SSH CA keys): Step CA doesn't offer them remotely.

**Read more:** [Configuring step-ca Provisioners](https://smallstep.com/docs/step-ca/provisioners/),
[certificate templates](https://smallstep.com/docs/step-ca/templates/),
[webhooks](https://smallstep.com/docs/step-ca/webhooks/), [policies](https://smallstep.com/docs/step-ca/policies/).

### Step CLI

To act as the super admin with Step CLI, obtain a certificate for `step` from the `admin` provisioner
and keep it out of the browser. Its password is in the `secrets` volume:
```
docker compose run --rm --no-deps bootstrap cat /run/secrets/bootstrap/stepca_password > stepca_password
step ca certificate step step.crt step.key --provisioner admin --password-file stepca_password --not-after 1h
```
