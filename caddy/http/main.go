// Starts the reverse proxy for plain HTTP, which faces the Internet: the CRL, checks by a public CA, and redirects. It has no
// secrets and no certificates. What it does with requests is in the Caddyfile.
package main

import "github.com/tinypki/tinypki/caddy/start"

func main() {
	start.Variables{
		"TINYPKI_HOSTNAME":      start.Setting("TINYPKI_HOSTNAME"),
		"TINYPKI_SERVICES_PORT": start.Setting("TINYPKI_SERVICES_PORT"),
		"CERTIFICATES":          start.ChooseCertificates().From,
	}.RunCaddy()
}
