package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"reflect"
	"testing"
	"time"
)

func certificate(t *testing.T, change func(*x509.Certificate)) *x509.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(4711), Subject: pkix.Name{CommonName: "Grażyna"},
		EmailAddresses: []string{"Grazyna@example.com"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	if change != nil {
		change(template)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// What the database knows about a certificate that gives access.
func allowed(cert *x509.Certificate) record {
	fingerprint := sha256.Sum256(cert.Raw)
	return record{
		indexIsFresh: true,
		certificate:  &indexedCertificate{fingerprint: hex.EncodeToString(fingerprint[:]), issuance: issuance{provisioner: "tinypki", blueprint: "staff"}},
		service:      &service{name: "Wiki", sendIdentity: true, groups: []string{"staff"}},
		groups:       map[string][]rule{"staff": {{"blueprints": {"staff"}}}}, signInProvisioners: []string{"tinypki"},
	}
}

func TestAccess(t *testing.T) {
	cert := certificate(t, nil)
	a := authorize(time.Now(), cert, allowed(cert))
	want := []header{{"Remote-User", "grazyna@example.com"}, {"Remote-Name", "Grażyna"}, {"Remote-Email", "grazyna@example.com"}, {"Remote-Groups", "staff"}}
	if a.refusal != nil || a.serialNo != "4711" || a.name != "grazyna@example.com" || !a.expires.Equal(cert.NotAfter) || !reflect.DeepEqual(a.identity, want) {
		t.Errorf("%+v", a)
	}
	known := allowed(cert)
	known.service.sendIdentity = false
	if a := authorize(time.Now(), cert, known); a.refusal != nil || a.identity != nil {
		t.Errorf("without telling who it is: %+v", a)
	}
}

// Each condition alone is enough for a no: everything else is as in TestAccess.
func TestEveryCondition(t *testing.T) {
	for name, c := range map[string]struct {
		certificate func(*x509.Certificate)
		known       func(*record)
		later       time.Duration
		want        refusal
	}{
		"index":               {known: func(r *record) { r.indexIsFresh = false }, want: indexStale},
		"not in the index":    {known: func(r *record) { r.certificate = nil }, want: certificateUnknown},
		"another fingerprint": {known: func(r *record) { r.certificate.fingerprint = "00" + r.certificate.fingerprint[2:] }, want: certificateUnknown},
		"revoked":             {known: func(r *record) { r.certificate.revoked = true }, want: certificateRevoked},
		"expired":             {later: 2 * time.Hour, want: certificateExpired},
		"not yet valid":       {later: -2 * time.Hour, want: certificateExpired},
		"for servers": {certificate: func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} },
			want: certificateInvalid},
		"no such service":          {known: func(r *record) { r.service = nil }, want: noSuchService},
		"nobody is named":          {known: func(r *record) { r.service.groups = nil }, want: accessDenied},
		"group that doesn't exist": {known: func(r *record) { r.groups = nil }, want: accessDenied},
		"group with others":        {known: func(r *record) { r.groups["staff"][0]["blueprints"][0] = "guests" }, want: accessDenied},
		"provisioner":              {known: func(r *record) { r.signInProvisioners = []string{"acme"} }, want: accessDenied},
		"provisioner isn't known":  {known: func(r *record) { r.certificate.provisioner = "" }, want: accessDenied},
		"service accepts another":  {known: func(r *record) { r.service.provisioners = []string{"acme"} }, want: accessDenied},
		"service accepts none":     {known: func(r *record) { r.service.provisioners = []string{} }, want: accessDenied},
		"line break in the name":   {certificate: func(c *x509.Certificate) { c.Subject.CommonName = "a\r\nRemote-User: root" }, want: certificateInvalid},
		"name that fits no header": {known: func(r *record) { r.service.groups, r.groups["a\nb"] = []string{"a\nb"}, r.groups["staff"] }, want: identityUnusable},
	} {
		t.Run(name, func(t *testing.T) {
			cert := certificate(t, c.certificate)
			known := allowed(cert)
			if c.known != nil {
				c.known(&known)
			}
			a := authorize(time.Now().Add(c.later), cert, known)
			if a.refusal == nil || a.refusal.code != c.want.code || a.identity != nil {
				t.Errorf("%+v", a)
			}
		})
	}
}
