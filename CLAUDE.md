# TinyPKI

A panel and a portal for certificates issued by Step CA, and a reverse proxy that publishes internal services to people who have such
a certificate.

**Before changing the version of Caddy or Step CA, go through [docs/dependency-updates.md](docs/dependency-updates.md).**

## Documentation

For working on TinyPKI:

| Document | What it is for |
|---|---|
| [docs/dependency-updates.md](docs/dependency-updates.md) | the checklist for updating Caddy and Step CA: what to review in their code, and what of ours depends on it |
| [docs/local-development.md](docs/local-development.md) | running it locally, how dependencies are pinned, the checks and the end-to-end tests |
| [docs/audit.md](docs/audit.md) | a map of what faces the Internet: which programs answer, which files decide, and what they promise. Read it before changing any of them |
| [SECURITY.md](SECURITY.md) | how to report a vulnerability |

For those who install and use it:

| Document | What it is for |
|---|---|
| [README.md](README.md) | what TinyPKI is, a quick start, and the versions it was tested with |
| [docs/tutorial.md](docs/tutorial.md) | the recommended installation, step by step, with a public wildcard certificate |
| [docs/dns-providers.md](docs/dns-providers.md) | the step of the tutorial that depends on the DNS provider |
| [docs/demo-guide.md](docs/demo-guide.md) | a minimal setup for trying it out, not for production |
| [docs/setup-guide.md](docs/setup-guide.md) | the reference: all settings, the panel and the extranet, certificates, blueprints, updating, backups |
| [docs/services.md](docs/services.md) | publishing internal services: who gets in, which headers they get, settings for popular applications |
| [docs/feature-switches.md](docs/feature-switches.md) | turning features on or off for the whole installation |
| [docs/security-guidelines.md](docs/security-guidelines.md) | what administrators have to take care of |
| [docs/attach.md](docs/attach.md) | using a Step CA that stays where it is |
| [docs/migration.md](docs/migration.md) | moving an existing Step CA into the bundle |
