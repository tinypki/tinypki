# Tutorial: TinyPKI on the Internet, with a wildcard certificate

This is the recommended way to install TinyPKI: from scratch, with a certificate authority of its own for client certificates, and a
public wildcard certificate from Let's Encrypt for its addresses. Why this one:

* **Collaborators only install their client certificate**, which an ordinary user of a computer can usually do without an administrator.
  They don't have to trust your private CA: the portal and the services identify themselves with a publicly trusted certificate, so
  browsers show no warnings. A private CA in the list of trusted ones is a lot to ask, especially on somebody's own device.
* **New services need no further setup of DNS or certificates.** One DNS record and one wildcard name cover them all: publish a service in
  the panel, and it's available in a few seconds.
* **The names of your services stay private.** Every public certificate ends up in the public logs of Certificate Transparency, where
  anybody can look for `grafana.example.com`. With a wildcard certificate, they only see `*.gw.example.com`.

The price is an API key for your DNS, which TinyPKI keeps away from everything that faces the Internet.
[Certificates of TinyPKI's addresses](setup-guide.md#certificates-of-tinypkis-addresses) compares it with the other ways.

## The domain

You need **a public domain of your own**. The tutorial assumes that you have `example.com`, at any DNS provider with an API.

Set a part of it aside for TinyPKI. Here it's `gw.example.com`: everything under it, `*.gw.example.com`, is only for TinyPKI and the services that
it publishes. You can go on using `example.com` itself and all its other subdomains, such as `www.example.com`, for ordinary public
websites, on any server. They have nothing to do with TinyPKI, and the key of the wildcard certificate is good for none of them.

At the end you'll have:

| Address | |
|---|---|
| `https://pki.gw.example.com/access` | the portal, where collaborators get their certificates |
| `https://<service>.gw.example.com` | your internal websites, only for collaborators with a certificate |
| `https://pki.gw.example.com:14443` | the panel, only for administrators with a certificate |

## 1. What you need

* A Linux server with [Docker Engine](https://docs.docker.com/engine/install/) 26 and Docker Compose 2.26, or later.
* Ports 443 and 80 open to it from the Internet. If it's behind a router, forward them. Port 80 isn't needed for the wildcard
  certificate, but for the [CRL](setup-guide.md#crl).
* Port 14443, for the panel, open to **your own address only**, if your hosting provider has a firewall in front of the server and your
  address is fixed. Otherwise open it to everybody for now; [step 8](#8-before-you-rely-on-it) hides it. `ufw` and `firewalld` on the server
  itself [don't limit it](setup-guide.md#who-can-reach-the-panel).
* The public domain from above, whose DNS provider has an API.

## 2. DNS records

Add one record to the zone `example.com`:

| Name | Type | Value |
|---|---|---|
| `*.gw` | `A` | (public IP address where TinyPKI listens) |

It covers the portal and every service that you'll ever publish. (For IPv6, see [IPv6](setup-guide.md#ipv6) before you add an `AAAA` record.)

If the domain has `CAA` records, one of them has to allow Let's Encrypt to issue wildcard certificates:
`0 issuewild "letsencrypt.org"`.

## 3. Access to your DNS provider's API

To prove that the domain is yours, TinyPKI adds a `TXT` record to it for a moment, now and with every renewal. It needs an API key for that.
How to get one depends on your provider. Follow the section of yours, and come back with two things: the lines for the file
`dns-credentials.env`, and the value of `TINYPKI_DNS_PROVIDER`.

| Your DNS provider | What to do |
|---|---|
| Amazon Route 53 | [Amazon Route 53](dns-providers.md#amazon-route-53) |
| Cloudflare | [Cloudflare](dns-providers.md#cloudflare) |
| DigitalOcean | [DigitalOcean](dns-providers.md#digitalocean) |
| Gandi | [Gandi](dns-providers.md#gandi) |
| Hetzner | [Hetzner](dns-providers.md#hetzner) |
| OVH | [OVH](dns-providers.md#ovh) |
| any other one | [Another provider](dns-providers.md#another-provider): more than a hundred are supported |
| one without an API | [A zone only for the challenge](dns-providers.md#a-zone-only-for-the-challenge) |

## 4. Configuration

On the server:
```
mkdir tinypki && cd tinypki
curl -O https://raw.githubusercontent.com/tinypki/tinypki/v5.3.1/compose.yml
install -m 600 /dev/null dns-credentials.env
```

Put the lines from [your provider's section](#3-access-to-your-dns-providers-api) into `dns-credentials.env`, with your key and without quotes.

And this into a new file `.env`, with your provider's code in the last line:
```
TINYPKI_VERSION=5.3.1
TINYPKI_CA_NAME=Example Ltd
TINYPKI_HOSTNAME=pki.gw.example.com

COMPOSE_PROFILES=dns-01
TINYPKI_PUBLIC_ACME=https://acme-staging-v02.api.letsencrypt.org/directory
TINYPKI_PUBLIC_ACME_CHALLENGE=dns-01
TINYPKI_WILDCARD_DOMAIN=gw.example.com
TINYPKI_DNS_PROVIDER=<code of your provider>
```

* `TINYPKI_CA_NAME` is shown in certificates and **can't be changed later**. The hostname is a part of every certificate too, so
  choose it now.
* The portal and the services have to be directly under `TINYPKI_WILDCARD_DOMAIN`: `wiki.gw.example.com`, but not `wiki.it.gw.example.com`.
* `TINYPKI_PUBLIC_ACME` is Let's Encrypt's test environment for now. The real one issues only 5 certificates a week for the same
  name, and TinyPKI takes two: one for the portal and one for the services.

## 5. Start

```
docker compose up -d
docker compose logs -f wildcard
```

After a minute or two, the log should say twice that the server responded with a certificate. If there is an error instead, fix it and run
`docker compose up -d --force-recreate wildcard`; see also [If it doesn't work](#if-it-doesnt-work).

Then switch to real certificates: in `.env`, set
```
TINYPKI_PUBLIC_ACME=letsencrypt
```
and run `docker compose up -d` again. Once the log shows two new certificates, `https://pki.gw.example.com/access` opens without a
warning. From now on, they are renewed automatically.

## 6. Your administrator certificate

On its first start, TinyPKI has set up its certificate authority and an invitation for you:
```
docker compose logs bootstrap
```

1. Open the link from the log, enter the code, and save the `.p12` file and the password that the page shows.
2. Import the file as a client certificate: into the system for Chrome, Edge and Safari, or into Firefox itself (Settings → Certificates → Your
   Certificates). The page shows the steps for your system after the download.
3. The panel's own certificate is from your new CA, so your browser has to trust it. Download
   `https://pki.gw.example.com/public/api/roots.pem`, compare its fingerprint with the one in the log, and import it as a
   trusted authority. Only administrators need this:
   ```
   openssl x509 -in roots.pem -noout -fingerprint -sha256
   ```
4. Open `https://pki.gw.example.com:14443` and choose your certificate. If the browser doesn't ask for it and
   shows a connection error, restart it: without a certificate, the panel doesn't answer.

The panel can now be reached from the Internet, though nobody gets past the TLS handshake without a certificate of your CA. That's for setting
TinyPKI up conveniently, and shouldn't stay so: [step 8](#8-before-you-rely-on-it) has it hidden.

## 7. The first service and the first collaborator

In the panel:

1. **Blueprints** → there are two. `collaborators` is for everybody who uses your services: its certificates are for an e-mail address, and
   give no access to the panel. `admin` makes everybody an administrator.
2. **Access groups** → create `staff`, with the condition "Blueprint" and the value `collaborators`.
3. **Services** → "Publish service": the hostname `wiki.gw.example.com`, the address at which the server reaches it, e.g.
   `http://10.0.0.5:3000`, and the group `staff`. DNS and the certificate are there already.
4. **Invitations** → invite somebody with the blueprint `collaborators`, and send them the link and the code.

They import their certificate as you did, without the root certificate, and open `https://wiki.gw.example.com`. Without a certificate,
the connection just fails.

Instead of an invitation, collaborators can also sign in with an account at GitHub, Google or your own identity provider (OpenID Connect or
OAuth 2.0). That's optional and off by default: see [Identity providers](setup-guide.md#identity-providers).

> [!IMPORTANT]
> The service must be reachable **only** through TinyPKI, and needs a few settings of its own. Read
> [Before you publish a service](services.md#before-you-publish-a-service).

## 8. Before you rely on it

* **Hide the panel.** It controls the whole CA, and nobody but administrators and operators needs to connect to it. Put it behind a VPN, or let the
  firewall in front of the server allow only certain addresses to use port 14443:
  [Who can reach the panel](setup-guide.md#who-can-reach-the-panel).
* **Make a backup**, and repeat it regularly. It contains all keys and isn't encrypted, so store it
  [with restic](setup-guide.md#encrypted-backups-with-restic), together with `compose.yml`, `postgres/`, `.env` and
  `dns-credentials.env`, which aren't in it. The script for it is [a file of its own](setup-guide.md#backup-and-restore):
  ```
  curl --create-dirs -o postgres/backup.sh https://raw.githubusercontent.com/tinypki/tinypki/v5.3.1/postgres/backup.sh
  mkdir -p backups
  docker compose run --rm backup
  ```
* **Check the setup** with `docker compose exec webapp python -m app.cli doctor`.
* **Invite a second administrator**, or note how to [regain access](setup-guide.md#panel-users): certificates expire, and nobody reminds you.
* Read [Updating](setup-guide.md#updating) before you change `TINYPKI_VERSION`, and the [Security Guide](security-guidelines.md).

## If it doesn't work

| | |
|---|---|
| `docker compose up` says that `dns-credentials.env` doesn't exist | create it next to `compose.yml`, see [Configuration](#4-configuration) |
| The log of `wildcard` says that the API refused the request | the key is mistyped, lacks one of the rights, is for another zone, has expired, or doesn't allow the server's address |
| It waits for the propagation of the record and gives up | the provider's DNS servers are slow. Allow more time in `dns-credentials.env`, with the variable that ends with `_PROPAGATION_TIMEOUT` on [lego's page](https://go-acme.github.io/lego/dns/) for your provider, in seconds |
| The browser still warns about the portal | it has the test certificate: did you set `TINYPKI_PUBLIC_ACME=letsencrypt` and run `docker compose up -d`? |
| The portal doesn't open at all | `docker compose logs caddy-portal` says what it's waiting for, and `docker compose logs sni-router` whether connections get there. Otherwise check the `A` record, the firewall and port 443 |
| The panel doesn't open | with an error about certificates, restart the browser and choose yours. If nothing answers, check port 14443 in the firewall, and `docker compose logs caddy-admin` |
| A published service doesn't open | "Not published" in the panel says why, or `docker compose logs gateway` |

TinyPKI tries again by itself 15 minutes after an error.
