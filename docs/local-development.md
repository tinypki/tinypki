# Local development

The simplest way is to run only the `secrets`, `db` and `ca` services of `compose.yml` via Docker
(`docker compose -f compose.yml -f compose.build.yml up -d ca`), and then run the webapp locally with the variables
documented in `webapp/app/config.py` in `webapp/.env`, for example:

```
TINYPKI_SECRET=<at least 32 random characters>
TINYPKI_DATABASE_URL=postgresql://tinypki:<password>@localhost:5432/tinypki
STEPCA_URL=https://localhost:9000
STEPCA_DATABASE_URL=postgresql://tinypki:<password>@localhost:5432/stepca
UNSAFE_OVERRIDE_CLIENT_CN={"Common Name": "tinyadmin"}
```

`UNSAFE_OVERRIDE_CLIENT_CN` turns authentication off. With `"Role": "OPERATOR"` or `"Role": null` in it, you see the panel as
an operator or as somebody without access.

The database password is in the `secrets` volume (`db/tinypki_password`). To reach the `db` service, publish its port, which
takes another network than its own internal one, in a `compose.override.yml` (with `-f`, if you use that option):

```
services:
  db:
    networks: [default]
    ports: ["127.0.0.1:5432:5432"]
```

If Step CA keeps on throwing "401 Unauthorized" you may need to adjust `STEPCA_INIT_DNS_NAMES` (before the CA is
initialized) to cover the exact hostname/IP that TinyPKI is using to connect to Step CA.

Start it with `python3 -m main` in `webapp/`; it serves the API on port 8080.

The API documentation at `/public/docs` needs Swagger UI's files, which only the image contains (nothing is loaded
from other hosts). To have them in a local checkout too (the version is pinned in `webapp/swagger-ui`):

```
cd webapp/swagger-ui
npm ci --ignore-scripts
cp node_modules/swagger-ui-dist/swagger-ui-bundle.js node_modules/swagger-ui-dist/swagger-ui.css ../app/docs_assets/
```

Requests other than `/public/...` must carry a reverse proxy's header (`X-TinyPKI-Proxy: <token> <certificate>`,
see `webapp/app/internal/proxy.py`), unless `UNSAFE_OVERRIDE_CLIENT_CN` is set.

## Frontend

`frontend/` has two React applications (TypeScript, Vite, [Ant Design](https://ant.design)): the panel in `src/`, and the
portal in `portal/`, which use the same components but are built apart. They need Node.js 24:

```
cd frontend
npm ci
npm run dev      # http://localhost:5173, forwards API requests to the webapp on port 8080
npm run dev:portal    # the portal instead
npm test
npm run build    # type check and production build into dist/panel and dist/portal
```

With `UNSAFE_OVERRIDE_CLIENT_CN` set in the webapp, no client certificate is needed. The API is described in
`/public/docs`; `src/api/types.ts` mirrors its models.

Browsers send the client certificate with every request, so the API refuses state-changing requests coming from other
websites (`webapp/app/internal/cross_site.py`). The panel and the API must therefore share an origin; the development
server's proxy takes care of that.

### The portal's languages

The portal (`frontend/portal/`) is translated, the panel isn't. **To add a language**, copy `languages/en.tsx`, translate it, and add it to
`LANGUAGES` in `language.tsx`, with the locale of Ant Design. The compiler finds texts that are missing. In the instructions for
installing a certificate, use the names that buttons and menus have in that language.

The API's messages are in English. `messages.ts` lists the ones that the portal translates, and shows others as they are. If you change
such a message, change it there, too; a test compares them.

## portal-dmz and gateway-dmz

`portal-dmz/` is the Go program between the portal's reverse proxy and the webapp. It has no dependencies. `endpoints.go` lists
what it lets through: **a new public endpoint, parameter or field of the API has to be added there too**; the end-to-end tests
compare the list with the API's description. Its image is built by `frontend/Dockerfile`, because it contains the portal.

`gateway-dmz/` is the Go program that decides who can use the services behind the gateway. It reads the webapp's database, so the two
have to agree:

* **A new migration** needs its number in `expectedSchema` in `store.go`, after checking that the queries there still mean the same.
  gateway-dmz refuses to work with any other schema. A test fails if the number isn't the newest one.
* **A new column in its queries** has to be added to `webapp/app/internal/gateway_role.py`, or its role in the database can't read it.
* **The rules of who gets in** are there twice: in `decide.go` and `certificate.go`, and for what the panel shows in
  `webapp/app/internal/gateway.py`. `gateway-dmz/testdata/decisions.json` has certificates and hundreds of cases with the expected
  answers, which the tests of both check. How to write it anew after a change is at the top of `webapp/tests/test_gateway_decisions.py`.

**It has to stay small and easy to read**: whoever wants to know who gets in should be able to read all of it. `authorize.go` has every
condition, one after another; the database's driver is its only dependency.

`python3 tests/checks.py portal-dmz` and `gateway-dmz` run their tests without Go on your machine.

## Reverse proxies

`caddy/` has the four reverse proxies, an image for each: `admin/`, `portal/`, `gateway/` and `http/` contain the Caddyfile and `main.go`,
which starts the Caddy of the official image. The steps that they share are in `start/`. Caddy itself is never changed or built here.
`router/` starts nginx, which shares port 443 between two of them. `wildcard/` is no reverse proxy: it starts lego, which obtains certificates for two of them, and it shares the checks of the settings.

**They have to stay easy to [audit](audit.md)**, for people and for programs: a Caddyfile is complete, even if a few lines are the same in
another one; `main.go` says from top to bottom what happens; and the compose files only describe the deployment. They contain no scripts: the ones for
backups are in `postgres/`, and mounted read-only. The exception is the SQL that creates the databases, so that an installation needs
only `compose.yml`.

## Step CA's image

`images/tinypki-ca/` has the Go program that starts the Step CA of the official image. `main.go` says from top to bottom what happens on
every start: it creates the CA if there is none, brings two settings in `ca.json` up to date, and then replaces itself with Step CA.
It has no dependencies, and is meant to be as easy to read as the ones of the reverse proxies.

## Dependencies

Everything that gets into the images or runs in CI is pinned by its hash, so that a build uses exactly what the commit says.
Nothing is updated by itself, security fixes included:

* **Python:** the direct dependencies are in `webapp/pyproject.toml`, and everything with hashes in `webapp/requirements.txt`. After
  changing the first one, write the second one with the command at its top. The image can't be built if they don't match.
  The tools of the [checks](#checks) are in `[dependency-groups]` and `webapp/requirements-dev.txt` in the same way.
* **npm:** `package-lock.json` in `frontend/` and `webapp/swagger-ui/`.
* **Go:** `portal-dmz/`, `caddy/` and `images/tinypki-ca/` have no dependencies, and `gateway-dmz/` has one, the driver for PostgreSQL, pinned by its `go.sum`; for the tool that moves old databases, `images/tinypki-ca/Dockerfile` names a commit of Step CA's repository, whose `go.sum` pins the rest.
* **Images:** the digests in the Dockerfiles, compose files and `tests/checks.py`, next to the tags. Change both; the digest of a tag is shown by
  `docker buildx imagetools inspect <image>:<tag>`. It must be the one of the whole list of platforms, which is the first in the output.
* **Actions:** the commits in `.github/workflows/ci.yml`, with the versions in comments.

Alpine's packages that a Dockerfile adds (`libpq`, and compilers that don't get into the image) aren't pinned, because Alpine
removes old versions. `apk` checks their signatures, and the image's SBOM lists the versions.

For every image that it publishes, CI stores an SBOM and the provenance, signs an attestation
([how to verify it](setup-guide.md#verifying-the-images)), and lists known vulnerabilities in the summary of the run.

## Checks

What can be checked without starting TinyPKI, in less than a minute. It only needs Docker:

```
python3 tests/checks.py                    # everything
python3 tests/checks.py pytest -k redeem   # or ruff, mypy, portal-dmz, gateway-dmz, caddy, tinypki-ca, shellcheck; the rest is passed on to it
```

* `ruff` and `mypy`: the linter and the type checker, configured in `webapp/pyproject.toml`.
* `pytest`: the webapp's unit tests (`webapp/tests`), and `tests/static`, which compares `compose.yml` with `compose.attach.yml`, and what the webapp and the Go
  programs have to agree about. **What
  both files have must be the same in them**; the differences that are meant to be are listed in the test.
* `portal-dmz`, `gateway-dmz` and `caddy`: formatting, `go vet` and the tests of these two and of the programs that start the reverse proxies.
* `shellcheck`: the shell scripts.

The frontend's tests and type check run when its image is built.

## End-to-end tests

`tests/e2e/e2e.py` starts the bundle (four times) and the attach mode in their own compose projects (ports 19000-19460) and
goes through installation, the separation of the panel, the extranet and what is behind it, onboarding of the first administrator, sign-in, direct requests to the webapp without
the reverse proxy, Step CA's configuration, administrators, revocation, the CRL, doctor, backup and restore, the
rate limit, attaching to a separate Step CA, and operators, identity providers and one-time codes, for which
`tests/e2e/mock_services.py` plays an OpenID Connect and an OAuth 2.0 provider, an SMTP server and Twilio, and services behind the reverse proxy
(`tests/e2e/echo_service.py`). Every scenario has a file, with a class whose methods are its steps, in the order in which they run
(`tests/e2e/common.py` explains it). It needs Docker with Compose and `openssl`, and cleans up after itself:

```
python3 tests/e2e/e2e.py              # builds the images from this repository
python3 tests/e2e/e2e.py --only attach # or bundle, access, wildcard, rotation; two can run at the same time with --no-build, if Docker has room for 18 networks
python3 tests/e2e/e2e.py --keep       # keep the containers on failure
```

CI (`.github/workflows/ci.yml`) runs the checks and these tests on pull requests, pushes to `master` and GitHub releases. Pushes to
`master` then publish the images (linux/amd64 and linux/arm64) as `edge` and `sha-<commit>`. A release with the tag `vX.Y.Z` publishes
`X.Y.Z`, `X.Y`, `X` and `latest`, besides `sha-<commit>`. The tag alone publishes nothing.

To try the release itself, publish a release candidate first, for example `v5.0.0-rc1`, and mark it as a pre-release on GitHub. It
publishes only `5.0.0-rc1` and `sha-<commit>`, so nobody gets it without asking for it.
