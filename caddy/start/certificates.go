package start

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
)

const letsEncrypt = "https://acme-v02.api.letsencrypt.org/directory"

// Where the certificates of the portal and of the services are from. The Caddyfiles have a part for each.
const (
	Private = "private" // TinyPKI issues them
	HTTP01  = "http-01" // Caddy obtains them from the public CA
	DNS01   = "dns-01"  // the "wildcard" service does, and writes them to WildcardFiles
)

// WildcardFiles is the directory with the wildcard certificate and its key.
const WildcardFiles = "/run/tinypki/wildcard"

// Certificates says where they are from.
type Certificates struct {
	From string
	// of the public CA: the address of its ACME directory, and an e-mail address for it, which may be empty
	Directory, Email string
	// only with DNS01: the certificate is for every name directly under it
	WildcardDomain string
}

var domain = regexp.MustCompile(`\A[a-z0-9]([a-z0-9.-]*[a-z0-9-])?\z`)

func chooseCertificates(ca, challenge, email, wildcardDomain string) (c Certificates, err error) {
	if err := errors.Join(checkPlain("TINYPKI_PUBLIC_ACME", ca), checkPlain("TINYPKI_PUBLIC_ACME_EMAIL", email)); err != nil {
		return c, err
	}

	switch {
	case ca == "" && challenge != "":
		return c, errors.New("TINYPKI_PUBLIC_ACME_CHALLENGE needs TINYPKI_PUBLIC_ACME")
	case ca == "":
		return Certificates{From: Private}, nil
	case ca == "letsencrypt":
		c.Directory = letsEncrypt
	case strings.HasPrefix(ca, "https://"):
		c.Directory = ca
	default:
		return c, errors.New("TINYPKI_PUBLIC_ACME must be letsencrypt or the https:// URL of an ACME directory")
	}

	switch challenge {
	case "", HTTP01:
		c.From = HTTP01
	case DNS01:
		c.From = DNS01
		if !domain.MatchString(wildcardDomain) {
			return c, errors.New("dns-01 needs TINYPKI_WILDCARD_DOMAIN, e.g. example.com for *.example.com")
		}
		c.WildcardDomain = wildcardDomain
	default:
		return c, errors.New("TINYPKI_PUBLIC_ACME_CHALLENGE must be http-01 or dns-01")
	}

	c.Email = email
	return c, nil
}

// EmailOption is a line for the Caddyfile, which is empty without an address.
func (c Certificates) EmailOption() string {
	if c.Email == "" {
		return ""
	}
	return "email " + c.Email
}

// Whether a certificate from the public CA can be for this hostname.
func (c Certificates) check(hostname string) error {
	if c.From == Private {
		return nil
	}
	if hostname == "localhost" || strings.HasSuffix(hostname, ".localhost") {
		return fmt.Errorf("no public CA issues certificates for %s. Unset TINYPKI_PUBLIC_ACME or change TINYPKI_HOSTNAME", hostname)
	}
	if c.From == DNS01 {
		// a wildcard is for one label
		label, found := strings.CutSuffix(hostname, "."+c.WildcardDomain)
		if !found || label == "" || strings.Contains(label, ".") {
			return fmt.Errorf("TINYPKI_HOSTNAME must be a name directly under %s, e.g. pki.%s", c.WildcardDomain, c.WildcardDomain)
		}
	}
	return nil
}

// ChooseCertificates decides it from the settings TINYPKI_PUBLIC_ACME... and TINYPKI_WILDCARD_DOMAIN.
func ChooseCertificates() Certificates {
	c, err := chooseCertificates(os.Getenv("TINYPKI_PUBLIC_ACME"), os.Getenv("TINYPKI_PUBLIC_ACME_CHALLENGE"),
		os.Getenv("TINYPKI_PUBLIC_ACME_EMAIL"), os.Getenv("TINYPKI_WILDCARD_DOMAIN"))
	if err != nil {
		Fail(err)
	}
	return c
}

// MustSuit stops the start if they can't be for this hostname.
func (c Certificates) MustSuit(hostname string) {
	if err := c.check(hostname); err != nil {
		Fail(err)
	}
}

// WaitForWildcard returns the file with the wildcard certificate and its key, once it is there.
func WaitForWildcard() string {
	return WaitFor(WildcardFiles+"/server.pem",
		"Waiting for the wildcard certificate (docker compose logs wildcard; it needs COMPOSE_PROFILES=dns-01)")
}
