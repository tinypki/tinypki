# Demo Guide

This is the simplified guide for a quick try-on and demonstrations. It's not suitable for production deployments
nor getting a broader understanding of the TinyPKI ecosystem.

## Prerequisites

1. Install [Docker Engine](https://docs.docker.com/engine/install/) 26 or later, with Docker Compose 2.26 or later

## Installation

1. Launch TinyPKI, in a new directory:
   ```
   curl -O https://raw.githubusercontent.com/tinypki/tinypki/v5.3.0/compose.yml
   echo "TINYPKI_VERSION=5.3.0" > .env
   echo "TINYPKI_HOSTNAME=tinypki.localhost" >> .env
   echo "TINYPKI_CA_NAME=Example Ltd" >> .env
   docker compose up -d
   docker compose logs bootstrap
   ```

2. Look for the box in the output of the last command:
   ```
   First administrator setup link:
     1. Open https://tinypki.localhost:8443/access
     2. Enter the code: XXXX-XXXX-XXXX-XXXX-XXXX
   ```

All secrets are generated on the first start (the `secrets` service) and kept in the `secrets` volume. Then
TinyPKI bootstraps itself (the `bootstrap` service): it creates its own JWK provisioner and Step CA admin, another
provisioner for collaborators, the blueprints `admin` and `collaborators`, and an invitation for the first administrator.

Exposed ports:

| Port | Purpose | Address |
|---|---|---|
| 8443 (HTTPS) | Public portal for obtaining certificates | `https://tinypki.localhost:8443` |
| 14443 (HTTPS) | Admin-only dashboard | `https://tinypki.localhost:14443` |
| 443 (HTTPS) | Published services, behind mTLS | `https://<service>.tinypki.localhost` |
| 80 (HTTP) | Redirects to HTTPS 443 and CRL service | `http://tinypki.localhost` |

## Configuration

`tinypki.localhost` works only on the machine that runs TinyPKI. Browsers resolve `*.localhost` names to it by
themselves, so there is no need to edit `/etc/hosts`.

1. Open https://tinypki.localhost:8443/access (accept the certificate warning), enter the code from the logs and
   follow the steps to obtain your administrator certificate (`CN=tinyadmin`).
2. Install it as a client certificate in your browser/system. The page shows how after the download.
3. Optional: to get rid of the certificate warnings, download the root certificate from
   https://tinypki.localhost:8443/public/api/roots.pem and install it as a trusted CA. Without it, accept the warning at
   each of the addresses below.
4. Visit https://tinypki.localhost:14443/ for the panel, and choose your certificate when the browser asks for it. If it doesn't ask,
   restart the browser. The panel has a port of its own, apart from the one where collaborators
   get certificates: see [Panel and extranet](setup-guide.md#panel-and-extranet).

## Publishing a service

As an example, spin off an internal [Excalidraw](https://github.com/excalidraw/excalidraw), a whiteboard for drawing:

1. Start it in the network `tinypki_edge`, where TinyPKI's reverse proxy can reach it under the name of its container:
   ```
   docker run -d --name excalidraw-container --network tinypki_edge excalidraw/excalidraw
   ```

2. In the panel, open "Services", choose "Publish service" and enter:

   | Field | Value |
   |---|---|
   | Name | `Excalidraw` |
   | Public hostname | `draw.tinypki.localhost` |
   | Internal address | `http://excalidraw-container` |
   | Collaborators | `tinyadmin`, confirmed with Enter: the name in your own certificate |

> [!NOTE]
> The services that you publish don't have to run in Docker, and can even be on another machine. The only condition is that the
> container `tinypki-gateway-1` can connect to the internal address.

<img width="1600" height="1000" alt="The form for publishing a service in the TinyPKI panel, filled in for Excalidraw" src="img/publish-service.png" />

3. Click "Publish service". After a few seconds, open https://draw.tinypki.localhost and choose your certificate: you should see
   the whiteboard. Without a certificate, the connection just fails.

[Services](services.md) has more about publishing, and what to take care of with real applications.

## Inviting a collaborator

1. In the panel, open "Invitations" and choose "New invitation". Leave the blueprint `collaborators`, and enter the
   person's e-mail address, for example `janusz@example.com`. TinyPKI doesn't send anything to it. Don't use the blueprint
   `admin`: everyone invited with it becomes an administrator of the panel.
2. Click "Create invitation". Copy the code, which is shown only once, and the address: that's what you would send to the collaborator.
3. Give them access to the service: under "Services", edit `Excalidraw`, add `janusz@example.com` to "Collaborators", next to `tinyadmin`, and
   save the changes. It has to be the same address as in the invitation.
4. Now play the collaborator. Because `tinypki.localhost` works only on this machine, do it here: open
   https://tinypki.localhost:8443/access in a private window, enter the code, and install the certificate as you did with your own.
5. Close all private windows and open a new one, so that the browser asks for a certificate again. Open
   https://draw.tinypki.localhost and choose the certificate of `janusz@example.com`: the whiteboard opens. This certificate gives
   no access to the panel.

To see access being refused, remove `janusz@example.com` from the service again and reload the page after a few seconds.

With more collaborators, use [access groups](services.md#access-groups) instead of naming everybody in each service. See also
[Inviting collaborators](setup-guide.md#inviting-collaborators).
