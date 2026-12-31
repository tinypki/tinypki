# Auditing what faces the Internet

This is a map for everybody who wants to check whether what TinyPKI exposes to the Internet is secure: which programs answer there,
which files decide what they do, and in what order to read them. It's little enough to read all of it.

What isn't here is either not reachable from the Internet by default (Step CA, the database), or Caddy, Go and Python
themselves, which TinyPKI uses as their maintainers publish them.

## What answers

Two containers publish ports that are meant for the Internet, and a third one the panel's. Behind port 443 are two more. `sni-router` is
the official image of nginx, and the other four are Caddy's, all unchanged, with one configuration file and one small program that
starts nginx or Caddy. Of TinyPKI's own services, `caddy-portal` and `caddy-http` can only connect to
`portal-dmz`, and `gateway` only to `gateway-dmz`. They aren't cut off
from other networks: `gateway` has to reach the published services, and with `http-01`, Caddy has to reach the public CA.

| Port | Container | Without a certificate of your CA | What decides |
|---|---|---|---|
| 443 | `sni-router` | passes the connection on to one of the next two, by its hostname, without decrypting it | [`caddy/router/nginx.conf`](../caddy/router/nginx.conf) |
| 443, any hostname but the portal's | `gateway` | the TLS handshake fails | [`caddy/gateway/Caddyfile`](../caddy/gateway/Caddyfile), and for each service [`service.caddy.j2`](../webapp/app/internal/service.caddy.j2) |
| 443, `TINYPKI_HOSTNAME` | `caddy-portal` | the portal, and a few endpoints of the API | [`caddy/portal/Caddyfile`](../caddy/portal/Caddyfile) |
| 80 | `caddy-http` | the CRL, checks by a public CA, a redirect | [`caddy/http/Caddyfile`](../caddy/http/Caddyfile) |
| 14443 | `caddy-admin` | the TLS handshake fails | [`caddy/admin/Caddyfile`](../caddy/admin/Caddyfile), then `webapp` |

The panel's port is open after the installation, but [shouldn't stay so](setup-guide.md#who-can-reach-the-panel). Only the TLS handshake of Caddy
is between it and everybody else: behind that, `caddy-admin` passes requests on to `webapp`, with the panel's token, and there is no small
program in between. What follows is about the others, unless it says something else.

```
Internet ─┬─ 443   sni-router ─┬─ gateway ───────┬─ published services
          │                    │                 └─ gateway-dmz ─ database
          │                    │
          │                    └─ caddy-portal ──┬─ portal-dmz ─ webapp ─ Step CA, database
          ├─ 80    caddy-http ───────────────────┘
          └─ 14443 caddy-admin ──── webapp        (until you hide it)
```

## In what order to read it

1. **[`compose.yml`](../compose.yml)**: `ports` says what is published, and `networks` who can connect to whom. Look at `sni-router`,
   `gateway`, `caddy-portal`, `caddy-http`, `gateway-dmz`, `portal-dmz`, and at the end of the file.
2. **`nginx.conf` and the Caddyfiles** in the table, about 50 lines each. Each one is complete and includes nothing from this repository, except that
   the gateway's imports the services.
3. **[`service.caddy.j2`](../webapp/app/internal/service.caddy.j2)**: what happens to a request to a published service.
   [`gateway_config.py`](../webapp/app/internal/gateway_config.py) fills it in, and refuses values that could change its meaning.
4. **How nginx and Caddy are started**: `main.go` next to each configuration lists the steps, most of which are in
   [`caddy/start/`](../caddy/start). These programs
   see no requests.
5. **[`gateway-dmz/`](../gateway-dmz)**, which decides about every request to a published service, about 1200 lines. It uses Go's standard
   library, and a driver for PostgreSQL. The beginning of [`main.go`](../gateway-dmz/main.go) says what is in which file:
   * [`server.go`](../gateway-dmz/server.go): what the gateway asks, and that it is the gateway;
   * [`authorize.go`](../gateway-dmz/authorize.go): all conditions, one after another. The only "yes" is at its end;
   * [`decide.go`](../gateway-dmz/decide.go) and [`certificate.go`](../gateway-dmz/certificate.go): whether the settings of a service name
     this certificate. The panel's own version of these rules is [`internal/gateway.py`](../webapp/app/internal/gateway.py), and both are
     tested with the [same examples](../gateway-dmz/testdata/decisions.json);
   * [`store.go`](../gateway-dmz/store.go): all queries. What its role in the database may read is in
     [`internal/gateway_role.py`](../webapp/app/internal/gateway_role.py);
   * [`cache.go`](../gateway-dmz/cache.go): for how long answers are remembered.
6. **[`portal-dmz/`](../portal-dmz)**, through which everything has to go that gets to `webapp`. It uses only Go's standard library:
   * [`endpoints.go`](../portal-dmz/endpoints.go): the complete list of what is let through, with every parameter;
   * [`server.go`](../portal-dmz/server.go): how a request is checked, made anew, and how the answer is checked;
   * [`validate.go`](../portal-dmz/validate.go): what each parameter may look like;
   * `documents.go` (the CRL and the CA's certificates), `files.go` (the portal's pages) and `log.go`.
7. **What answers behind it**, in `webapp/app/`: [`internal/proxy.py`](../webapp/app/internal/proxy.py) and
   [`internal/access.py`](../webapp/app/internal/access.py) decide who sent a request and what they may do;
   [`routers/public_api_redeem.py`](../webapp/app/routers/public_api_redeem.py) and
   [`routers/public_api_proxy.py`](../webapp/app/routers/public_api_proxy.py) have the endpoints.

## What to look for

These are the promises. If you find a way around one of them, please [report it](../SECURITY.md).

* Nobody gets an answer over HTTP from `gateway` and `caddy-admin` without a certificate of the CA, whatever hostname they ask for
  (`require_and_verify`, for all of them).
* `sni-router` protects nothing, and nothing relies on it to: the hostname that it goes by is whatever the client says. Every promise
  here has to hold for a connection that got to the wrong one of the two reverse proxies, too.
* A client can't choose the address that it's logged with: `sni-router` says it, and `gateway` and `caddy-portal`, which have no published
  ports, answer nobody who connects without that. Other containers in the network `edge` could say something else.
* `gateway` asks `gateway-dmz` about every request, before the service gets it (`forward_auth`). An open WebSocket is the exception: it's
  checked when it's opened.
* `gateway-dmz` says yes only if every condition is met, and no if it can't find out. A yes is good for 5 seconds at most.
* A client can't tell a service who it is, or under which address it was asked for. All headers but [the usual ones](services.md#which-headers-a-service-gets)
  are removed first. Then `Remote-*` is set from the answer of `gateway-dmz`, and `Host` from the settings.
* A client can't tell `gateway-dmz` or `webapp` which certificate it has. Only a reverse proxy's token makes them believe the header
  `X-TinyPKI-Proxy`, and the reverse proxy replaces that header.
* `portal-dmz` lets nothing through that isn't in `endpoints.go`, and passes no request on as it came.
* With the token of `portal-dmz`, `webapp` answers only what the portal needs, even if an administrator's certificate comes with the request.
* Neither `sni-router`, the three reverse proxies nor the two programs behind them have the key of the CA or the panel's token (`caddy-admin` has the token). Only `gateway-dmz` can
  connect to the database, where it can read no secrets, and can only add audit events. None of them runs as root or has capabilities, and
  their file systems are read-only.

`tests/e2e/bundle.py` and `tests/e2e/access.py` try most of these against real containers.

## Is this what runs?

[Verify the images' attestations](setup-guide.md#verifying-the-images): they say from which commit each one was built. To see for yourself
what was added to Caddy's image, compare the image's configuration with the repository, and Caddy with the official image:

```
docker run --rm --entrypoint cat ghcr.io/tinypki/tinypki-gateway:5.3.1 /etc/caddy/Caddyfile
docker run --rm --entrypoint sha256sum ghcr.io/tinypki/tinypki-gateway:5.3.1 /usr/bin/caddy
docker run --rm --entrypoint sha256sum caddy:2.11.9-alpine /usr/bin/caddy
```

The services of a running installation are in `docker compose exec gateway cat /run/tinypki/gateway/gateway.caddy`, and the whole
configuration that Caddy uses in `docker compose exec gateway cat /config/caddy/autosave.json`.
