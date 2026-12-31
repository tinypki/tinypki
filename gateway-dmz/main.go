// Decides about every single request to a service behind the gateway: may the owner of this client certificate use this service?
//
//	browser -> gateway --(may they?)--> gateway-dmz -> database
//	              └----(only if so)--> the service
//
// The gateway (Caddy) has verified during the TLS handshake that the certificate is from the CA, and asks here before it passes
// anything on. Status 200 means yes, and everything else means no, also when this program doesn't answer.
//
// This is the whole program, in the order in which it is best read:
//
//	server.go       the request: is it from the gateway, and what exactly does it ask?
//	cache.go        answers are remembered for a few seconds; the same question is never looked up twice at the same time
//	authorize.go    all conditions, one after another, from what is known about the certificate and the service
//	decide.go       the last of them: do the service's settings name this certificate?
//	certificate.go  what is read from the certificate itself
//	store.go        all queries to the database
//	answer.go       what the gateway, and whoever is refused, get to see
//	refusal.html    the page for whoever is refused
//
// It connects to the database with a role that can read only what the queries in store.go name, and can write only audit events. It
// never connects to anything else. Apart from the database's driver it uses only Go's standard library.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"
)

const listenAddress = ":8080"

func main() {
	if len(os.Args) == 2 && os.Args[1] == "healthcheck" {
		healthcheck()
		return
	}
	if len(os.Args) != 1 {
		fail("usage: gateway-dmz [healthcheck]")
	}
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))

	disabled, err := parseSwitch(os.Getenv("TINYPKI_DISABLE_GATEWAY"))
	if err != nil {
		fail("TINYPKI_DISABLE_GATEWAY: %v", err)
	}
	password := ""
	if os.Getenv("GATEWAY_DMZ_DATABASE_PASSWORD_FILE") != "" {
		password = secretFrom("GATEWAY_DMZ_DATABASE_PASSWORD_FILE")
	}
	database, err := openStore(required("GATEWAY_DMZ_DATABASE_URL"), password)
	if err != nil {
		fail("GATEWAY_DMZ_DATABASE_URL: %v", err)
	}
	token := secretFrom("GATEWAY_DMZ_TOKEN_FILE")
	if len(token) < 16 || strings.ContainsAny(token, " \t\r\n") {
		fail("GATEWAY_DMZ_TOKEN_FILE: a token has at least 16 characters and no whitespace")
	}

	// Without the database, or with another version of its schema, this program is of no use. Docker starts it again
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := database.checkSchema(ctx); err != nil {
		fail("%v", err)
	}

	server := &http.Server{
		Addr: listenAddress,
		Handler: newServer(config{token: token, disabled: disabled,
			portalURL: strings.TrimSuffix(strings.TrimSuffix(os.Getenv("TINYPKI_PUBLIC_URL"), "/"), ":443")}, database, func(err error) { fail("%v", err) }),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	slog.Info("Listening", "address", listenAddress, "schema", expectedSchema)
	fail("%v", server.ListenAndServe())
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}

func required(name string) string {
	value := os.Getenv(name)
	if value == "" {
		fail("%s must be set", name)
	}
	return value
}

// Secrets come from files only: environment variables are shown by `docker inspect`.
func secretFrom(name string) string {
	content, err := os.ReadFile(required(name))
	if err != nil {
		fail("%s: %v", name, err)
	}
	return strings.TrimSpace(string(content))
}

// The same values as in the webapp. Anything unclear stops the start, instead of being taken for one or the other.
func parseSwitch(value string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "true", "1", "yes", "y", "on", "t":
		return true, nil
	case "", "false", "0", "no", "n", "off", "f":
		return false, nil
	}
	return false, fmt.Errorf("expected true or false, got %q", value)
}

func healthcheck() {
	client := http.Client{Timeout: 4 * time.Second}
	res, err := client.Get("http://127.0.0.1" + listenAddress + "/healthz")
	if err != nil {
		fail("%v", err)
	}
	if res.StatusCode != http.StatusOK {
		fail("HTTP %d", res.StatusCode)
	}
}
