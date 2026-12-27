// Starts the reverse proxy of the panel, for the internal network. What it does with requests is in the Caddyfile.
package main

import "github.com/tinypki/tinypki/caddy/start"

// written by TinyPKI: Step CA's certificates, and this proxy's own with its key (server.pem), which TinyPKI also renews
const files = "/run/tinypki/admin"

func main() {
	caddy := start.Variables{
		"TINYPKI_ADMIN_HOSTNAME": start.Setting("TINYPKI_ADMIN_HOSTNAME"),
		"PROXY_AUTH_TOKEN":       start.Token(),
	}
	start.WaitFor(files+"/server.pem", "Waiting for TinyPKI to issue the certificate (after bootstrap)")

	caddy.ReloadOnChange(files)
	caddy.RunCaddy()
}
