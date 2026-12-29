# TinyPKI Gateway

**Self-hosted mTLS gateway with its own certificate authority.** Publish internal websites on the Internet, and let in only
collaborators and devices whose certificate you issued. For small businesses and home labs.

Say you want your coworkers to reach your internal services from anywhere, but don't want to make everybody install yet another VPN. Put
the services behind mTLS instead: whoever has no certificate from you doesn't get past the gateway, and those who have one just open
the website in their browser.

Collaborators get their client certificates entirely in a web application, with an invitation that you create for them, or by signing
in at GitHub, Google or your own identity provider (OpenID Connect or OAuth 2.0). You decide who can use which service, and revoking a
certificate ends the access within seconds. The certificates come from [Step CA](https://smallstep.com/docs/step-ca/), either
the bundled one or one that you already have.

<img width="1600" height="1000" alt="The certificates page of the TinyPKI panel" src="docs/img/certificates.png" />

<img width="1600" height="1000" alt="The services page of the TinyPKI panel: internal websites, and who can use them" src="docs/img/services.png" />

## Description

All features are available both in the web panel and via the JSON API. The panel (`frontend/`, React and Ant Design) is
a separate application that uses only the public JSON API served by the backend (`webapp/`, FastAPI).

## Quick start

Suitable for trying out TinyPKI locally and experiments:

```
curl -O https://raw.githubusercontent.com/tinypki/tinypki/v5.3.0/compose.yml
echo "TINYPKI_VERSION=5.3.0" > .env
echo "TINYPKI_HOSTNAME=tinypki.localhost" >> .env
echo "TINYPKI_CA_NAME=Example Ltd" >> .env
docker compose up -d
docker compose logs bootstrap
```

The last command prints the setup link and invitation code for the first administrator.

Exposed ports:

| Port | Purpose | Address |
|---|---|---|
| 8443 (HTTPS) | Public portal for obtaining certificates | `https://tinypki.localhost:8443` |
| 14443 (HTTPS) | Admin-only dashboard | `https://tinypki.localhost:14443` |
| 443 (HTTPS) | Published services, behind mTLS | `https://<service>.tinypki.localhost` |
| 80 (HTTP) | Redirects to HTTPS 443 and CRL service | `http://tinypki.localhost` |

See the [Demo Guide](docs/demo-guide.md) for more details.

## Production use

In the production setup, the gateway can publish any number of services with a single, publicly trusted wildcard certificate from
Let's Encrypt. The private PKI is then used for client certificates. Each published service is protected with mTLS, and available only
to the collaborators you give access to it.

See the [Tutorial](docs/tutorial.md) for more details.

## Compatibility
The following versions were tested for compatibility and are shipped with TinyPKI:
* Step CA v0.31.0 (2026-12-15); Step CLI v0.31.1 (2026-12-16)
* Caddy v2.11.9 (2026-11-05)

## Documentation

* [Tutorial](docs/tutorial.md) - the recommended installation from scratch, step by step, with a public wildcard certificate;
* [DNS Providers](docs/dns-providers.md) - the step of the tutorial that depends on where your DNS is;
* [Demo Guide](docs/demo-guide.md) - a minimal guide if you want to quickly setup the project to try it on;
* [Setup Guide](docs/setup-guide.md) - the full setup guide;
* [Migrating existing Step CA](docs/migration.md) - moving an existing Step CA instance into the bundle;
* [Attaching to existing Step CA](docs/attach.md) - running TinyPKI next to an existing Step CA that stays where it is;
* [Services](docs/services.md) - publishing internal websites for collaborators with a certificate;
* [Feature Switches](docs/feature-switches.md) - turning features off for the whole installation, or always requiring a one-time code;
* [Security Guide](docs/security-guidelines.md) - security-critical information;
* [Audit Guide](docs/audit.md) - what faces the Internet, and which files to read to check it;
* [Local Development](docs/local-development.md) - tips for setting up local development;
* [Dependency Updates](docs/dependency-updates.md) - what to review before updating Caddy or Step CA;
