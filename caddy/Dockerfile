# The reverse proxies: four images, each one with the target of its name. All of them are the official image of Caddy, in which nothing
# is changed, with a Caddyfile and a small program that starts Caddy (start/). An image has nothing of the others'. Two more belong to
# them: wildcard obtains certificates, and router is in front of portal and gateway
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine3.25@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY . .
RUN test -z "$(gofmt -l .)" && go vet ./... && go test ./...
RUN for name in admin portal gateway http router wildcard; do \
      CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o "/out/$name" "./$name" || exit 1; \
    done

FROM caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0 AS caddy
# the compose files choose a user for each of them (webapp/app/secrets_util.py); without that, it isn't root either
USER nobody
ENTRYPOINT ["/usr/local/bin/tinypki-start"]
CMD []

FROM caddy AS admin
COPY --from=build /out/admin /usr/local/bin/tinypki-start
COPY admin/Caddyfile /etc/caddy/Caddyfile

FROM caddy AS portal
COPY --from=build /out/portal /usr/local/bin/tinypki-start
COPY portal/Caddyfile /etc/caddy/Caddyfile

FROM caddy AS gateway
COPY --from=build /out/gateway /usr/local/bin/tinypki-start
COPY gateway/Caddyfile /etc/caddy/Caddyfile

FROM caddy AS http
COPY --from=build /out/http /usr/local/bin/tinypki-start
COPY http/Caddyfile /etc/caddy/Caddyfile

# The official image of nginx, unchanged, with a configuration and a program that fills in the hostname and starts it
FROM nginx:1.30.9-alpine@sha256:83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce AS router
COPY --from=build /out/router /usr/local/bin/tinypki-start
COPY router/nginx.conf /etc/nginx/tinypki.conf
USER nobody
ENTRYPOINT ["/usr/local/bin/tinypki-start"]
CMD []

# The official image of lego, unchanged, with a program that starts it. It needs root to read the DNS provider's credentials
FROM goacme/lego:v5.10.3@sha256:0fa29493509862be957ae838f71b1694dc62f57bd39deedad339b9d62d43bbf3 AS wildcard
COPY --from=build /out/wildcard /usr/local/bin/tinypki-start
ENTRYPOINT ["/usr/local/bin/tinypki-start"]
CMD []
