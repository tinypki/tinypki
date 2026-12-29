# Checklist for updating Caddy and Step CA

TinyPKI's security depends on these two more than on anything else: Caddy checks the client certificates and decides which headers a
service gets, and Step CA issues the certificates. Go through this checklist **before** changing the version of either one. It's written
for an LLM that does the review, but it works for people just as well. How the versions are pinned is in
[Dependencies](local-development.md#dependencies).

## How to work

* **Read the source code, not only the release notes.** Clone the repository, and compare the tag in use with the new one
  (`git diff <old>..<new>`). Read the code around each change too: a harmless line can be dangerous where it stands.
* **Cover every release in between**, not only the newest one.
* **Include the libraries.** Compare `go.mod` of both versions, and review those that matter here in the same way.
* **Take your time.** Being thorough and precise is worth more here than being quick.
* **Prove it.** For every suspicion, name the file and the line, and try it against a running container if that's possible. Say clearly
  what you confirmed, what you only suspect, and what you couldn't check.
* **Bugs in Caddy are reported to Caddy**, not worked around in TinyPKI. The report describes the problem; whether the update can wait is
  a separate question.

The versions in use:

| | Where |
|---|---|
| Caddy | `caddy/Dockerfile`, `frontend/Dockerfile`, and the command in [Auditing](audit.md#is-this-what-runs) |
| Step CA | `images/tinypki-ca/Dockerfile`, which also names the commit that the tool for moving a database from Badger is built from; "Compatibility" in `README.md` |

## Caddy

What to read on our side first: `webapp/app/internal/service.caddy.j2` and `gateway_config.py` next to it, which write the configuration
of published services, the Caddyfiles in `caddy/*/` and `frontend/`, and `caddy/start/`, which starts Caddy.

### 1. Release notes

- [ ] Is there any change that is dangerous to us, or that breaks something we use? Look also for changed defaults and deprecated options.

### 2. Client certificates

- [ ] Did the code that handles client certificates change, in Caddy itself (`client_auth`, `trust_pool`, connection policies) or in
      CertMagic?
- [ ] Look for vulnerabilities in it, above all where it decides who gets in. Can the authentication be bypassed? Can somebody get more
      rights than their certificate gives them?
- [ ] Can a connection made for one hostname be used for another one with other requirements, for example with a resumed TLS session,
      a reused HTTP/2 connection, or a `Host` that differs from the SNI?
- [ ] Do the placeholders with the certificate (`{tls_client_certificate_der_base64}`, `{http.request.tls.client.*}`) still have the
      same content, and only that of a certificate that was verified?

### 3. Headers: what changed

- [ ] Did the handling of special headers change (`Host`, `Connection`, `Upgrade`, `X-Forwarded-*`), or of ordinary ones
      (such as `X-CSRF-Token`)?
- [ ] Go through `service.caddy.j2` line by line, and compare what it relies on with the new rules for parsing and handling. Could they
      cause a bug or a vulnerability here? Among others:
  - Caddy and the service, or Caddy and `gateway-dmz`, understand a different host (host confusion);
  - the request is handled by the site of another host;
  - a header's value isn't passed on, is cut off, or is filled in incorrectly;
  - `request_header -*` leaves a header behind, or one that was removed comes back;
  - a header with several values, an empty value, or another spelling of its name is treated differently than before;
  - a placeholder inside a value that the client sent is replaced.

### 4. Headers: how Caddy really handles them

Do this one even if nothing in this area changed between the releases.

- [ ] Read `service.caddy.j2`, and then Caddy's implementation, carefully and precisely, to find out what it does with each kind of header,
      ordinary and special, from reading the request until it's sent to the service. Go's `net/http` is a part of that way.
- [ ] Is there any attack surface, or are there bugs, because headers are confused with one another, or because Caddy doesn't validate them
      well enough?

There have been CVEs of this kind, for example path injection through the `Host` header. Caddy could be expected to validate that header,
and still doesn't: it compares only what is before the `:` and passes on the rest. That is why the template sets `Host` from the
service's settings. These are the vectors to look for.

### 5. The generated configuration

- [ ] Is the configuration that TinyPKI writes still valid, **in every variant**? Look for breaking changes in the release notes, and also
      in the source code of the directives that we use.
- [ ] Does each directive still mean the same? A configuration that Caddy accepts can still do something else, for example because the
      order of directives or the precedence of matchers changed.

The variants come from these settings, so check each of them, and those that can affect each other together:

* where certificates are from: `certificates-private`, `certificates-dns-01` and `certificates-http-01` in the Caddyfiles, and in
  the template a service with a certificate file or without one;
* `hsts` and `foreign_requests`, on and off;
* the usual headers only, and with additional ones;
* the internal address with `http://` and `https://`, with a CA of its own (`upstream_ca`), and with a "Host header" (`upstream_host`);
* the public address with the standard port and with another one.

`caddy validate` with the new image finds what is no longer accepted, but not what means something else now.

### 6. Vulnerabilities in new code

- [ ] Review the code that was added or changed between the releases, with its context, for vulnerabilities that may affect us. Include
      Caddy's own dependencies, such as CertMagic.

## Step CA

What to read on our side first: `webapp/app/stepapi/` and `webapp/app/routers/step_ca/`, which use its API, `webapp/app/indexer.py`, which
reads its database, and `images/tinypki-ca/`, which writes its configuration and starts it.

### 1. Release notes

- [ ] Is there any change that is dangerous to us, or that breaks something we use?

### 2. Database

- [ ] Did the layout of the database change: tables, keys, or the format of the values? They are written through `smallstep/nosql`, so
      review that as well.
- [ ] Do the indexer and TinyPKI's own data model (`webapp/app/dbmodels/index.py`) still work with it? The indexer reads `x509_certs`,
      `x509_certs_data` and `revoked_x509_certs`. A revocation that it misses would let somebody in, so check that table most carefully.
- [ ] Do existing databases still work after the update, and does the tool that moves them from Badger (`badger-migration`)?
- [ ] Are the [rights in attach mode](attach.md) still enough?

### 3. API

- [ ] Did the API change: new options, or existing behavior that we rely on and that was redefined or fixed? Are there new caveats?
- [ ] Check each endpoint that we use:
  - `/1.0/sign` and `/1.0/revoke`, with the tokens that TinyPKI makes for them;
  - `/admin/provisioners` with their webhooks, `/admin/admins` and `/admin/policy`;
  - `/provisioners`, `/roots.pem`, `/intermediates.pem`, `/ssh/roots`, `/1.0/crl`, `/health` and `/version`.
- [ ] Do certificate templates, name policies and webhooks still behave in the same way?
- [ ] Are our workarounds still needed, and still correct? Search the repository for the version in use, for example `Step CA 0.31.0`.

### 4. Vulnerabilities in new code

- [ ] Review the code that was added or changed between the releases, with its context, for vulnerabilities that may affect us. Include
      Step CA's own dependencies, such as `smallstep/crypto`.

## Before the update is committed

- [ ] Change the version and the digest in every place in the table above.
- [ ] Run the [checks](local-development.md#checks) and all [end-to-end tests](local-development.md#end-to-end-tests) with the new images. If
      the review found a case that no test covers, add one.
- [ ] Write a summary: the versions compared, an answer to every question above, what was found, and what couldn't be checked. End it
      with a clear recommendation: update, update with changes, or wait.
