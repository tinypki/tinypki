package main

import (
	"crypto/x509"
	"encoding/asn1"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// How the certificate was issued. Empty: not known.
type issuance struct {
	provisioner string // of Step CA
	// only of certificates that TinyPKI has issued itself: the blueprint, and the identity provider that its owner signed in with
	blueprint, identityProvider string
}

// What the settings of a service can ask about a certificate.
type facts struct {
	issuance
	serialNo string
	// Who it belongs to: DNS names and then e-mail addresses among the alternative names, in lower case
	identities []string
	// Only for showing. It has no type, so a username there could pass for somebody's e-mail address
	commonName                         string
	organizations, organizationalUnits []string
}

var (
	oidCommonName         = asn1.ObjectIdentifier{2, 5, 4, 3}
	oidOrganization       = asn1.ObjectIdentifier{2, 5, 4, 10}
	oidOrganizationalUnit = asn1.ObjectIdentifier{2, 5, 4, 11}
	oidExtendedKeyUsage   = asn1.ObjectIdentifier{2, 5, 29, 37}
)

func factsOf(cert *x509.Certificate, i issuance) facts {
	f := facts{issuance: i, serialNo: cert.SerialNumber.String(),
		organizations: subjectValues(cert, oidOrganization), organizationalUnits: subjectValues(cert, oidOrganizationalUnit)}

	if names := subjectValues(cert, oidCommonName); len(names) > 0 {
		f.commonName = names[0]
	}
	// a name that looks like one of the other type doesn't count
	for _, name := range cert.DNSNames {
		if !strings.Contains(name, "@") {
			f.identities = appendIdentity(f.identities, name)
		}
	}
	for _, address := range cert.EmailAddresses {
		if strings.Contains(address, "@") {
			f.identities = appendIdentity(f.identities, address)
		}
	}
	return f
}

func appendIdentity(identities []string, name string) []string {
	if name = strings.ToLower(strings.TrimSpace(name)); name != "" {
		identities = append(identities, name)
	}
	return identities
}

func subjectValues(cert *x509.Certificate, oid asn1.ObjectIdentifier) []string {
	var values []string
	for _, attribute := range cert.Subject.Names {
		if text, isText := attribute.Value.(string); isText && attribute.Type.Equal(oid) {
			values = append(values, text)
		}
	}
	return values
}

// The first e-mail address, or "".
func (f facts) email() string {
	if i := slices.IndexFunc(f.identities, func(name string) bool { return strings.Contains(name, "@") }); i >= 0 {
		return f.identities[i]
	}
	return ""
}

// Who it is, in one name: the first e-mail address, or else the first DNS name.
func (f facts) name() string {
	if email := f.email(); email != "" {
		return email
	}
	if len(f.identities) > 0 {
		return f.identities[0]
	}
	return f.serialNo
}

// A certificate that says what it is for has to be for this. One that doesn't say is for everything.
func allowsClientAuth(cert *x509.Certificate) bool {
	for _, extension := range cert.Extensions {
		if extension.Id.Equal(oidExtendedKeyUsage) {
			return slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageClientAuth)
		}
	}
	return true
}

func isPrintable(value string) bool {
	return utf8.ValidString(value) && !strings.ContainsFunc(value, func(r rune) bool { return !unicode.IsPrint(r) })
}

func allPrintable(values []string) bool {
	return !slices.ContainsFunc(values, func(value string) bool { return !isPrintable(value) })
}
