// Starts the reverse proxy of the portal, which faces the Internet. What it does with requests is in the Caddyfile.
package main

import "github.com/tinypki/tinypki/caddy/start"

// written by TinyPKI: Step CA's certificates, and this proxy's own with its key (server.pem), unless that is from a public CA
const files = "/run/tinypki/portal"

func main() {
	hostname := start.Setting("TINYPKI_HOSTNAME")
	certificates := start.ChooseCertificates()
	certificates.MustSuit(hostname)

	caddy := start.Variables{
		"TINYPKI_HOSTNAME":  hostname,
		"HSTS":              start.Switch("TINYPKI_PORTAL_HSTS"),
		"PROXY_AUTH_TOKEN":  start.Token(),
		"CERTIFICATES":      certificates.From,
		"ACME_DIRECTORY":    certificates.Directory,
		"ACME_EMAIL_OPTION": certificates.EmailOption(),
		"CERTIFICATE_FILE":  "",
	}

	switch certificates.From {
	case start.Private:
		caddy["CERTIFICATE_FILE"] = start.WaitFor(files+"/server.pem", "Waiting for TinyPKI to issue the certificate (after bootstrap)")
	case start.DNS01:
		caddy["CERTIFICATE_FILE"] = start.WaitForWildcard()
	case start.HTTP01:
		// Caddy obtains it by itself
	}

	caddy.ReloadOnChange(files, start.WildcardFiles)
	caddy.RunCaddy()
}
