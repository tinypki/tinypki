# The program that decides who can use the services behind the gateway, and nothing else
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine3.25@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
# the database's driver: go refuses anything but what go.sum names
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN test -z "$(gofmt -l .)" && go vet ./... && go test ./...
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /gateway-dmz .

FROM scratch
COPY --from=build /gateway-dmz /gateway-dmz
# see webapp/app/secrets_util.py
USER 10007:10007
EXPOSE 8080
ENTRYPOINT ["/gateway-dmz"]
