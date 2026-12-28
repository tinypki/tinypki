package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, name, content string) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(file, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return file
}

func certificate(t *testing.T, keyID []byte) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), SubjectKeyId: keyID, Subject: pkix.Name{Organization: []string{"Test"}},
		NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestUpdate(t *testing.T) {
	// the first one counts
	crt := write(t, "intermediate_ca.crt", certificate(t, []byte{0x0a, 0xbc})+certificate(t, []byte{0xff}))
	c := config{"crt": crt, "dnsNames": []any{"localhost", "ca"}, "crl": map[string]any{"generateOnRevoke": true}}

	if changed, err := update(c, "", ""); changed || err != nil {
		t.Errorf("without settings: %v %v", changed, err)
	}
	if changed, err := update(c, "http://pki.example/crl/", "ca.example"); !changed || err != nil {
		t.Errorf("%v %v", changed, err)
	}
	if c.get("crl", "idpURL") != "http://pki.example/crl/0abc.crl" || c.get("crl", "enabled") != true || c.get("crl", "generateOnRevoke") != true {
		t.Errorf("crl: %v", c["crl"])
	}
	if names := c["dnsNames"].([]any); len(names) != 3 || names[2] != "ca.example" {
		t.Errorf("dnsNames: %v", names)
	}
	if changed, err := update(c, "http://pki.example/crl", "ca.example"); changed || err != nil {
		t.Errorf("the second time: %v %v", changed, err)
	}
	// another CA has another address
	c["crt"] = write(t, "intermediate_ca_2.crt", certificate(t, []byte{0xff}))
	if changed, err := update(c, "http://pki.example/crl", ""); !changed || err != nil || c.get("crl", "idpURL") != "http://pki.example/crl/ff.crl" {
		t.Errorf("another CA: %v %v %v", changed, err, c["crl"])
	}
}

func TestNoAddressWithoutTheIssuer(t *testing.T) {
	for name, crt := range map[string]any{
		"no setting": nil, "no file": "/does/not/exist", "no certificate": write(t, "a.crt", "nothing"),
		"no key identifier": write(t, "b.crt", certificate(t, nil)),
	} {
		c := config{"crt": crt}
		if changed, err := update(c, "http://pki.example/crl", "ca.example"); err == nil || changed || len(c) != 1 {
			t.Errorf("%s: %v %v", name, changed, c)
		}
	}
}

func TestConfigKeepsWhatItDoesNotKnow(t *testing.T) {
	file := write(t, "ca.json", `{"tls": {"minVersion": 1.20, "big": 12345678901234567890}, "other": ["<a> & b", null], "authority": {"claims": {}}}`)
	c, err := readConfig(file)
	if err != nil {
		t.Fatal(err)
	}
	c.usePostgreSQL("postgresql://a:b@c:1/d", "d")
	if err := c.write(file); err != nil {
		t.Fatal(err)
	}

	content, _ := os.ReadFile(file)
	for _, part := range []string{"1.20", "12345678901234567890", `"<a> & b"`, "null", `"claims": {}`, `"enableAdmin": true`, `"type": "postgresql"`} {
		if !strings.Contains(string(content), part) {
			t.Errorf("%s is missing in %s", part, content)
		}
	}
	if info, _ := os.Stat(file); info.Mode().Perm() != 0o600 {
		t.Errorf("others can read the password: %v", info.Mode())
	}
	if entries, _ := os.ReadDir(filepath.Dir(file)); len(entries) != 1 {
		t.Errorf("files are left: %v", entries)
	}
	for _, content := range []string{"", "null", "[]", `{"a": `} {
		if _, err := readConfig(write(t, "ca.json", content)); err == nil {
			t.Errorf("%q was accepted", content)
		}
	}
}

func TestDatabaseURL(t *testing.T) {
	const password = `p@ss:/?#[]%20+& "ł`
	dbPasswordFile = write(t, "password", password+"\n")
	address, err := url.Parse(databaseURL())
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := address.User.Password(); got != password || address.User.Username() != "stepca" || address.Host != "db:5432" || address.Path != "/stepca" {
		t.Errorf("%s", address)
	}
}

func TestBadgerVersion(t *testing.T) {
	for name, expected := range map[any]string{"badgerv2": "-v2", "badgerV2": "-v2", "badger": "-v1", "badgerV1": "-v1", "postgresql": "", nil: ""} {
		got, err := badgerVersion(config{"db": map[string]any{"type": name}})
		if got != expected || (err == nil) != (expected != "") {
			t.Errorf("%v: %q %v", name, got, err)
		}
	}
}
