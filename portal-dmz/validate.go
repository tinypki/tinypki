package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Every check returns the value to pass on, which can be written differently from what was received.
type check func(string) (string, error)

func pattern(expression string, maxLength int) check {
	compiled := regexp.MustCompile(`\A(?:` + expression + `)\z`)
	return func(value string) (string, error) {
		if len(value) > maxLength || !compiled.MatchString(value) {
			return "", errors.New("Incorrect format.")
		}
		return value, nil
	}
}

var (
	checkRedeemCode = pattern(`[A-Z0-9]{4}(-[A-Z0-9]{4}){4}`, 24)
	// JWE Compact Serialization
	checkToken   = pattern(`[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+){4}`, 4096)
	checkStep    = pattern(`[0-9a-f]{16}`, 16)
	checkCode    = pattern(`[0-9]{6}`, 6)
	checkBoolean = pattern(`true|false`, 5)
	checkSession = pattern(`[A-Za-z0-9_-]{43}`, 43)
	// what TinyPKI sent to the identity provider; "test." marks an administrator's test
	checkState = pattern(`(test\.)?[A-Za-z0-9_-]{43}`, 48)
	// RFC 6749: printable ASCII
	checkProviderCode  = pattern(`[\x20-\x7e]+`, 8192)
	checkProviderError = pattern(`[\x20-\x7e]+`, 256)
	checkIssuer        = pattern(`https?://[\x21-\x7e]+`, 1024)
)

// Names that administrators choose, of blueprints and identity providers.
func checkName(value string) (string, error) {
	if value == "" || !utf8.ValidString(value) || utf8.RuneCountInString(value) > 256 {
		return "", errors.New("Incorrect name.")
	}
	for _, r := range value {
		if unicode.IsControl(r) || r == utf8.RuneError {
			return "", errors.New("Incorrect name.")
		}
	}
	return value, nil
}

const maxCSRSize = 32 << 10

// Whether a CSR may ask for the extension. The certificate templates of TinyPKI and Step CA take none of them from the CSR, but one
// that an administrator wrote could, and whoever redeems an invitation must not get a CA that way.
func allowedExtension(extension pkix.Extension) bool {
	switch extension.Id.String() {
	case "2.5.29.14", "2.5.29.17", "2.5.29.37": // subject key identifier, Subject Alternative Names, extended key usage
		return true
	case "2.5.29.15": // key usage, except for signing certificates (bit 5) and CRLs (bit 6)
		var usage asn1.BitString
		rest, err := asn1.Unmarshal(extension.Value, &usage)
		return err == nil && len(rest) == 0 && usage.At(5) == 0 && usage.At(6) == 0
	case "2.5.29.19": // basic constraints, only an empty sequence: not a CA
		return string(extension.Value) == "\x30\x00"
	}
	return false
}

// A PKCS#10 request with a key and a signature that TinyPKI can use, encoded anew. Whether its names and its algorithm are
// the ones that belong to the invitation is checked by the webapp.
func checkCSR(value string) (string, error) {
	if len(value) > maxCSRSize {
		return "", errors.New("The CSR is too long.")
	}
	block, rest := pem.Decode([]byte(value))
	if block == nil || (block.Type != "CERTIFICATE REQUEST" && block.Type != "NEW CERTIFICATE REQUEST") ||
		len(strings.TrimSpace(string(rest))) > 0 {
		return "", errors.New("The CSR isn't in the PEM format.")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return "", errors.New("The CSR can't be read.")
	}

	// Of a name in an encoding that isn't meant for text, Step CA sees nothing, but the webapp reads it
	for _, attribute := range csr.Subject.Names {
		if _, isText := attribute.Value.(string); !isText {
			return "", errors.New("The CSR's subject isn't encoded as text.")
		}
	}

	for _, extension := range csr.Extensions {
		if !allowedExtension(extension) {
			return "", errors.New("The CSR asks for an extension that isn't allowed.")
		}
	}

	switch key := csr.PublicKey.(type) {
	case *rsa.PublicKey:
		// The webapp accepts no longer keys either. Whoever sends the CSR chooses what verifying its signature costs, and nothing
		// limits the number of requests yet: 8192 bits and a large exponent take nearly 10 times as long as the most allowed here
		if key.N.BitLen() < 2048 || key.N.BitLen() > 4096 {
			return "", errors.New("The CSR's key must have between 2048 and 4096 bits.")
		}
		if key.E != 65537 {
			return "", errors.New("The public exponent of the CSR's key must be 65537.")
		}
	case *ecdsa.PublicKey, ed25519.PublicKey, *mldsa.PublicKey:
	default:
		return "", errors.New("The CSR's key is of an unsupported type.")
	}

	switch csr.SignatureAlgorithm {
	case x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA,
		x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS,
		x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512, x509.PureEd25519,
		x509.MLDSA44, x509.MLDSA65, x509.MLDSA87:
	default:
		return "", errors.New("The CSR is signed with an unsupported algorithm.")
	}

	if csr.CheckSignature() != nil {
		return "", errors.New("The CSR's signature is incorrect.")
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr.Raw})), nil
}

// The last entry of X-Forwarded-For, which the reverse proxy added itself.
func clientAddress(header string) string {
	address, err := netip.ParseAddr(strings.TrimSpace(header[strings.LastIndex(header, ",")+1:]))
	if err != nil {
		return ""
	}
	return address.Unmap().WithZone("").String()
}

// Where the webapp may send browsers: back to the portal, to an identity provider, or on to the panel after a test.
func checkLocation(value, adminURL string) error {
	if value == "/access" || value == "/access?sign-in=expired" {
		return nil
	}
	if len(value) > 32<<10 {
		return errors.New("too long")
	}
	for _, c := range []byte(value) {
		if c <= 0x20 || c >= 0x7f || c == '\\' {
			return errors.New("incorrect characters")
		}
	}
	if adminURL != "" && strings.HasPrefix(value, adminURL+"/api/identity-provider-test/callback?") {
		return nil
	}
	target, err := url.Parse(value)
	if err != nil || target.Scheme != "https" || target.Host == "" || target.User != nil {
		return errors.New("not an address of an identity provider")
	}
	return nil
}
