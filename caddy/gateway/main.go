// Starts the reverse proxy of the services, which faces the Internet. What it does with requests is in the Caddyfile.
package main

import (
	"maps"

	"github.com/tinypki/tinypki/caddy/start"
)

// Written by TinyPKI: Step CA's certificates, the services published in the panel (gateway.caddy), and their certificates with the
// keys (service-*.pem)
const files = "/run/tinypki/gateway"

func main() {
	certificates := start.ChooseCertificates()

	caddy := start.Variables{
		"PROXY_AUTH_TOKEN":  start.Token(),
		"CERTIFICATES":      certificates.From,
		"ACME_DIRECTORY":    certificates.Directory,
		"ACME_EMAIL_OPTION": certificates.EmailOption(),
		// a pattern, because Caddy accepts one that matches nothing
		"CADDY_SERVICES": files + "/gateway*.caddy",
	}

	start.WaitFor(files+"/roots.pem", "Waiting for TinyPKI to write Step CA's certificates")
	start.WaitFor(files+"/intermediates.pem", "Waiting for TinyPKI to write Step CA's certificates")
	if certificates.From == start.DNS01 {
		start.WaitForWildcard()
	}

	// always with the services: if Caddy can't start with them now, the next change may repair them
	caddy.ReloadOnChange(files, start.WildcardFiles)

	if problem := caddy.Problem(); problem != "" {
		start.Say("Caddy can't start with the services published in the panel; starting without them:\n%s", problem)
		withoutServices := maps.Clone(caddy)
		withoutServices["CADDY_SERVICES"] = files + "/no-services*.caddy"
		withoutServices.RunCaddy()
	}
	caddy.RunCaddy()
}
