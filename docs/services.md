# Services behind the reverse proxy

Collaborators often need a certificate to get to something: Grafana, a wiki, an internal application. A reverse proxy only for this
(the Caddy called `gateway`, see [Panel and extranet](setup-guide.md#panel-and-extranet)) can publish such services, also to the
Internet, and let in only collaborators whose certificate gives them access. They get the certificate from an invitation or by signing
in, and open `https://grafana.example.com` in the same browser. No VPN is needed, and the services don't need to know anything about
certificates.

Every request is checked, not just the first one:

1. Caddy verifies during the TLS handshake that the certificate is from your CA. Nobody gets further without one, under any
   hostname: this Caddy serves nothing else.
2. It asks [`gateway-dmz`](setup-guide.md#between-the-internet-and-tinypki), a small program of TinyPKI's, whether the certificate is valid and gives
   access to this service. The answer is remembered for 5 seconds, so revoking a certificate, or changing who can use the service, takes
   effect within 5 seconds.
3. Only then does the service get the request.

Who gets in depends on the whole hostname, never on the path. Programs often disagree about what a path like `/public/..;/admin`
means, and rules for paths have been bypassed that way in many reverse proxies. If a part of an application is for other collaborators,
publish it under a hostname of its own.

If `gateway-dmz` doesn't answer, or TinyPKI doesn't know the latest revocations, nobody gets in. While `webapp` is restarted, for up to 30
seconds, the services go on working. Whoever isn't named explicitly has no
access; there is no "everybody with a certificate" by accident.

Only services that speak HTTP can be published, WebSocket included. SSH, RDP and databases can't.

## Publishing a service

1. Add its hostname to DNS, with the same address as `TINYPKI_HOSTNAME`. It has to be a name of its own; a path of
   TinyPKI's address isn't possible. Services are on port `443`, unless you
   [change it](setup-guide.md#ports).
2. Create a group under "Access groups", for example `staff`, unless you only want to name individual collaborators.
3. Under "Services", choose "Publish service" and enter:
   * **Public hostname**, for example `grafana.example.com`,
   * **Internal address**, for example `http://10.0.0.5:3000`: how Caddy reaches the service,
   * the groups and collaborators who can use it.

After a few seconds it's available. If not, "Not published" in the list says why, and otherwise
`docker compose logs gateway`.

**"Check the connection"** in the list tries it when you press the button, and never by itself: whether the hostname is in DNS, whether its
port answers with a valid certificate, and whether the internal address answers a request. TinyPKI does this from its own container,
`webapp`. If you gave `gateway` a network of its own, as below, `webapp` can't see the services there, and the result says so.

> [!IMPORTANT]
> The service has to be reachable **only** through Caddy. Whoever can connect to its internal address directly needs no
> certificate, and can claim to be anybody in the headers below. Use a firewall, or a Docker network.

To publish a container of another Compose project, connect `gateway` to its network in a `compose.override.yml` and enter the
container's name, for example `http://grafana:3000`:
```yaml
services:
  gateway:
    networks: [edge, gateway-dmz, monitoring]
networks:
  monitoring:
    external: true
```
Many services have to know the address of `gateway` (see [Before you publish a service](#before-you-publish-a-service)), and Docker may
give the container another one when it's created anew. Give it a fixed one in the network that it shares with the service, whose
subnet you choose when you create it, for example with `docker network create --subnet 172.30.0.0/24 monitoring`:
```yaml
services:
  gateway:
    networks:
      monitoring:
        ipv4_address: 172.30.0.250
networks:
  monitoring:
    external: true
```
A service on another machine sees the address of the machine that TinyPKI runs on instead.

A service on the host itself is reached under the host's address, not `localhost`, which would be Caddy's own container.
TinyPKI refuses that and the names of its own containers and addresses, so that the panel can't publish Step CA, the database or
itself; `gateway` has no connection to them anyway. An administrator can publish everything else that it can connect to.

### If the service uses HTTPS

With `https://` in the internal address, its certificate has to be for the host in that address, from a public CA or from the
one in "CA of the internal address". There is no way to skip the check.

Services get the public hostname in the `Host` header. If one only answers under its internal name, enter that as "Host header".
Both are from the settings, never from the request.

### Certificates of the hostnames

They come from the same place as [the portal's](setup-guide.md#certificates-of-tinypkis-addresses): with `TINYPKI_PUBLIC_ACME`, from the public CA, one for each
service, whose name becomes public that way, or a wildcard one for all of them. Without it, or for names ending with `.localhost`, TinyPKI issues them for 90 days with your CA and renews them.

## Before you publish a service

The reverse proxy keeps everybody without a certificate away. It doesn't make up for what a service itself does without:

* **Keep the service's own login**, unless it signs users in with the headers [below](#who-somebody-is). Without either, everybody
  who can use the service is its administrator, and nobody knows who did what. It also protects from
  [other websites](#requests-from-other-websites) in cases that the reverse proxy can't recognize.
* **Finish its setup first**, and change its default password. Otherwise the first visitor can become its administrator.
* **Tell it the address of the reverse proxy**, usually as a "trusted proxy", so that it takes the users' addresses from
  `X-Forwarded-For`. Otherwise it sees everybody under one address, and a private one: it may take them all for users in your
  own network and let them do more, or lock everybody out after the wrong passwords of one user. Enter exactly this address,
  never a whole network. If you use fail2ban, exclude it there.
* **Add the headers it needs** besides [the usual ones](#which-headers-a-service-gets), if something in it doesn't work.
* **Don't open a second way in** for webhooks, public links or mobile applications that can't use a client certificate. If you
  need one, let only these paths through.

What this means for some popular applications; `GATEWAY` stands for the address of the reverse proxy:

| Application | Settings |
|---|---|
| AdGuard Home | at least one user; `dns.trusted_proxies` with `GATEWAY` |
| Dozzle | with `forward-proxy`, `DOZZLE_AUTH_HEADER_ROLES=Remote-Groups`; give access only through groups named after its roles, such as `dozzle_none`: whoever has no group gets all roles |
| ESPHome | `ESPHOME_USERNAME` and `ESPHOME_PASSWORD`: whoever can use it can run programs |
| Forgejo, Gitea | `REVERSE_PROXY_TRUSTED_PROXIES=GATEWAY`; leave `ENABLE_REVERSE_PROXY_AUTHENTICATION_API` off |
| Frigate | publish port `8971`, never `5000`, which has no login; `auth.trusted_proxies` with `GATEWAY` |
| Grafana | see [below](#who-somebody-is); additional headers: "Grafana" |
| Guacamole | `REMOTE_IP_VALVE_ENABLED=true` and `REMOTE_IP_VALVE_INTERNAL_PROXIES` with `GATEWAY`; replace `guacadmin`; additional header `Guacamole-Token` |
| Home Assistant | `use_x_forwarded_for: true` and `trusted_proxies` with `GATEWAY` |
| Jellyfin | `GATEWAY` under "Known proxies", then restart it; additional header `X-Emby-Authorization` |
| Miniflux | to sign in with the headers: `AUTH_PROXY_HEADER=Remote-User` and `TRUSTED_REVERSE_PROXY_NETWORKS=GATEWAY/32` |
| n8n | `N8N_PROXY_HOPS=1`; choose an authentication for every webhook; additional headers `push-ref`, `browser-id` |
| Navidrome | to sign in with the headers: `ND_EXTAUTH_TRUSTEDSOURCES=GATEWAY/32`; create the administrator first; additional headers `X-ND-Authorization`, `X-ND-Client-Unique-Id` |
| Nextcloud | `trusted_proxies` with `GATEWAY`, `overwriteprotocol` `https`; additional headers: "Nextcloud" |
| Node-RED | `adminAuth`: whoever can use the editor can run programs |
| Odoo | `proxy_mode = True`, `list_db = False` and a strong `admin_passwd` |
| Open WebUI | to sign in with the headers: `WEBUI_AUTH_TRUSTED_EMAIL_HEADER=Remote-Email` |
| Paperless-ngx | `PAPERLESS_TRUSTED_PROXIES=GATEWAY`; to sign in with the headers, `PAPERLESS_ENABLE_HTTP_REMOTE_USER`, but not `..._API` |
| Prometheus | leave `--web.enable-admin-api` and `--web.enable-lifecycle` off |
| Proxmox VE | `https://` with `/etc/pve/pve-root-ca.pem` as the CA; in `/etc/default/pveproxy`, `PROXY_REAL_IP_HEADER="X-Forwarded-For"` and `PROXY_REAL_IP_ALLOW_FROM="GATEWAY"`; additional headers: "Proxmox VE" |
| Uptime Kuma | leave "Disable Auth" off; "Trust Proxy" on |
| Vaultwarden | `IP_HEADER=X-Forwarded-For` and `IP_HEADER_TRUSTED_PROXIES=GATEWAY`; never `DISABLE_ADMIN_TOKEN`; additional headers `Device-Type`, `Bitwarden-Client-Version` |

They are from the applications' documentation and source code in December 2026. Check them with your version. Names in
quotes are buttons that add [several headers](#which-headers-a-service-gets).

### Which headers a service gets

Of what a client sends, a service gets only the usual headers: what browsers send to every website, cookies, `Authorization`, and
what many applications have in common, such as `X-Requested-With`, `X-CSRF-Token`, `X-API-Key` and `X-Auth-Token`. The
complete list is `CLIENT_HEADERS` in [gateway_config.py](../webapp/app/internal/gateway_config.py). All others are removed: a service
could take any of them for the word of a reverse proxy, for example about who the user is.

If something in a service doesn't work, such as uploading files or a mobile application, it may need more. Look into its
documentation, or for headers that the browser's developer tools show with the request, and enter them under
"More settings" > "Additional headers", with their complete names. The buttons there add the ones for:

* **WebDAV**, for file managers and synchronization;
* **Resumable uploads**, with [tus](https://tus.io/) or the later standard of the IETF;
* **Grafana**, **Nextcloud** (with WebDAV) and **Proxmox VE**.

Don't add a header with which the service signs users in, such as `X-WEBAUTH-USER` for Grafana. Anybody who can use the service
could put another name in it. `Remote-*`, `X-Forwarded-*` and others that only the reverse proxy may set are refused.

## Access groups

Nobody is added to a group by hand. A group has rules, and whoever's certificate meets **one** of them belongs to it. A rule
has conditions, which **all** have to be met; one of the values is enough for a condition.

| Condition | Meets it |
|---|---|
| Blueprint | a certificate that TinyPKI issued with this blueprint |
| E-mail or DNS name | an e-mail address or a DNS name among the certificate's alternative names, never its common name; `*@example.com` for a whole domain |
| Identity provider | a certificate whose owner signed in with it, on their own or with an invitation |
| Organization (O), organizational unit (OU) | the certificate's subject |
| Provisioner | a certificate issued through it |

**Prefer blueprints.** A blueprint for each kind of collaborator, for example `employees` and `contractors`, says who somebody is at
the moment they are invited, and they can't choose it. O and OU don't work well for this: they are set in a
[provisioner's template](setup-guide.md#certificate-templates), so everybody with a certificate from that provisioner has the same ones.

* TinyPKI only knows the blueprint and the identity provider of certificates it issued itself. One that was renewed directly with
  Step CA, which is only possible with other provisioners than `tinypki`, counts as another certificate, without them.
* Conditions on the identity provider's own data, such as groups at GitHub, belong to the
  [blueprint](setup-guide.md#certificates-without-an-invitation). They are checked when the certificate is issued, not later.
* A blueprint or identity provider that a group uses can't be deleted, and neither can a group that a service uses.

The page "Access groups" shows who belongs to a group at the moment, and "Services" who can use a service and why: whose valid
certificates give access, by name, blueprint and expiry date. Before you save a change, **"Show who would belong to it"** or **"Show who
could use it"** compares it with what is in use, and says who would gain access and who would lose it. For a group, this includes the
services that name it.

## Whose certificates count

A name only means something if not everybody can get a certificate with it. That's why services accept only certificates of
provisioners allowed for signing in to the panel, by default `tinypki`. Others have to be chosen for each
service under "Accepted provisioners". For new services, the panel chooses [the one for collaborators](setup-guide.md#a-provisioner-for-people)
there, next to `tinypki`; with the API, name it yourself. Be careful with ACME provisioners: whoever controls a DNS name gets a certificate
for it.

[Operators](setup-guide.md#panel-users) choose the names in the certificates they invite collaborators to. If a service names
collaborators, an operator can invite somebody under such a name. If that isn't acceptable, use groups with blueprints that aren't available to operators.

## Who somebody is

A service gets these headers if you turn on "Tell the service who it is". Do so only for a service that signs users in with them; the
others don't need to know.

| Header | |
|---|---|
| `Remote-User` | the first e-mail address among the certificate's alternative names, or else the first DNS name, in lower case |
| `Remote-Name` | the common name as it is in the certificate, only for showing: it can be anything, also somebody else's name |
| `Remote-Email` | the first e-mail address in the certificate, in lower case |
| `Remote-Groups` | this service's access groups that the person belongs to, separated by commas |

Headers without a value are left out. Values are UTF-8. Caddy removes these headers from what clients send themselves, in any
spelling, as it does with everything but [the usual ones](#which-headers-a-service-gets). So the service can use them to sign users in
without a password. The client's address, as Caddy sees it, is in `X-Forwarded-For`. For Grafana:
```
GF_AUTH_PROXY_ENABLED=true
GF_AUTH_PROXY_HEADER_NAME=Remote-User
GF_AUTH_PROXY_HEADERS=Name:Remote-Name Email:Remote-Email
# the address of the reverse proxy: nobody else can say who they are
GF_AUTH_PROXY_WHITELIST=172.30.0.250
# otherwise Grafana doesn't check where a request comes from if users sign in this way
GF_SECURITY_CSRF_ALWAYS_CHECK=true
# signing in with a password would still work, also as admin with the default one
GF_SECURITY_ADMIN_PASSWORD=<something long and random>
GF_AUTH_BASIC_ENABLED=false
GF_AUTH_DISABLE_LOGIN_FORM=true
```

If a service signs users in with these headers:

* Use exactly these names. A header that isn't in the table comes from the client, if at all, who can put anybody's name in it.
  Never allow such a header as an additional one.
* **`Remote-User` is the account.** Never use `Remote-Name` for that. Don't let collaborators choose the alternative names
  themselves: in blueprints for self-service, `email:{email}` is the best one.
* Somebody who is named directly, and isn't in any of the service's groups, has no `Remote-Groups`. If the service decides
  about permissions by group, give access to groups only: some take a missing header for "everything is allowed".

## Who did what

The gateway logs every request to a service, also the refused ones, as one JSON object per line:
```
docker compose logs --no-log-prefix gateway | grep http.log.access
```

| Field | |
|---|---|
| `ts`, `request.host`, `request.method`, `request.uri`, `status` | when, which service, what, and how it ended |
| `request.client_ip` | the address |
| `request.tls.client_serial`, `client_fingerprint` | the certificate's serial number and SHA-256 fingerprint. Search for them on the page "Certificates" |
| `request.tls.client_common_name`, `client_emails`, `client_dns_names` | the names in it. The common name may be empty, and only the alternative names [say who somebody is](#who-somebody-is) |

What one certificate was used for, with `jq`:
```
docker compose logs --no-log-prefix gateway | grep http.log.access |
  jq -r 'select(.request.tls.client_serial == "<serial number>") | [(.ts | todate), .request.host, .request.method, .request.uri, .status] | @tsv'
```

* Headers, cookies, what was sent and the part of the address after `?` aren't logged, because they contain passwords and tokens. Some
  applications put secrets into the path too, for example in links for sharing.
* A WebSocket connection is one line, written when it ends. What went through it isn't known.
* The log is limited to 500 MB, and is lost when the container is created anew, for example by an update. To keep it, send it to
  another machine or program with one of [Docker's logging drivers](https://docs.docker.com/engine/logging/configure/). That somebody used a service at all is
  [remembered for a year](setup-guide.md#logs-and-audit-events).
* It's personal data: tell your collaborators about it, and don't keep it longer than you need it.

## Requests from other websites

A browser sends the client certificate with every request to a service, also when another website makes it. So a page that somebody
with access opens could otherwise use the service as them. Cookies have the setting `SameSite` against this; certificates have
nothing like it.

That's why the reverse proxy refuses, with status `403`, what another website sends and what could change something: requests with
other methods than `GET`, `HEAD` and `OPTIONS`, and WebSocket. Your other services count as other websites, too. Programs such as `curl` aren't
affected.

* If something needs such requests, such as signing in with SAML, returning from a payment, or an office suite that is embedded in
  another service, turn on "Accept requests from other websites" for this service. It then has to protect itself.
* Links from other websites work, so a service that changes something with a plain link (`GET`) isn't protected from it.

## What collaborators see

* **Without a certificate**, or with an expired one or one of another CA: nothing. The TLS handshake fails, and the browser shows
  an error of its own.
  Whoever scans your addresses doesn't learn what the service is, or how to get in. Tell collaborators to get their certificate at
  `https://TINYPKI_HOSTNAME:8443/access` first, and to restart the browser after installing it: browsers remember that no
  certificate was chosen.
* **With a certificate that gives no access**: a page that says who they are and which service it is.

Administrators see on a certificate's page which services it gives access to, and why. The log of `gateway-dmz` has a line for every
decision, granted or refused: at most one every 5 seconds per certificate and service. Connections closed because
there was no certificate aren't in it.

## Limits

* A service isn't invisible: its hostname is in DNS, and whoever connects to it sees the server's certificate and that a client
  certificate of your CA, by its name, is asked for. TLS works that way. With a
  [wildcard certificate](setup-guide.md#public-ca-with-dns-01), at least names that don't exist look the same. The service itself gets no request from them.
* A client can send headers after the body of a request ("trailers"), and Caddy passes them on, whatever their names are. Nearly all
  programs keep them apart from the headers. Don't let a service merge them, e.g. with `MergeTrailers` in Apache.
* Without [`TINYPKI_IPV6`](setup-guide.md#ipv6), users who connect over IPv6 appear in `X-Forwarded-For` with a private address of
  Docker's. A service that allows more in the local network, such as Home Assistant with `trusted_networks`, would count them in.
* Connections can only be upgraded to WebSocket, not to other protocols, such as `h2c`.
* An open WebSocket isn't checked again until it's closed, which Caddy does after an hour. After revoking a certificate, existing
  connections can last that long; restart `gateway` to close them at once.
* If Caddy can't start with the configuration of the services, it starts without them. The portal and the panel don't depend
  on it, so you can fix it there.
* `TINYPKI_DISABLE_GATEWAY=true` turns all of it off: see [Feature switches](feature-switches.md).
