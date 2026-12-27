package start

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestSettings(t *testing.T) {
	for _, value := range []string{"a b", "a{b}", `a"b`, "a\nb", "a\n", "a`b", "a;b", "a$b", "a#b", "ł"} {
		if checkPlain("X", value) == nil {
			t.Errorf("%q was accepted", value)
		}
	}
	if err := checkPlain("X", "https://ca.example:9000/a_b?c=%20&d=1"); err != nil {
		t.Error(err)
	}
	for value, expected := range map[string]bool{"": false, "True": true, "on": true, "0": false, "NO": false} {
		if is, err := isOn("X", value); err != nil || is != expected {
			t.Errorf("%q: %v %v", value, is, err)
		}
	}
	if _, err := isOn("X", "maybe"); err == nil {
		t.Error("neither true nor false was accepted")
	}
}

func TestChooseCertificates(t *testing.T) {
	for _, c := range []struct{ ca, challenge, email, domain, from, directory, option string }{
		{from: Private},
		{ca: "letsencrypt", from: HTTP01, directory: letsEncrypt},
		{ca: "https://ca.example/dir", challenge: HTTP01, email: "pki@example.com", from: HTTP01, directory: "https://ca.example/dir", option: "email pki@example.com"},
		{ca: "letsencrypt", challenge: DNS01, domain: "gw.example.com", from: DNS01, directory: letsEncrypt},
	} {
		got, err := chooseCertificates(c.ca, c.challenge, c.email, c.domain)
		if err != nil || got.From != c.from || got.Directory != c.directory || got.EmailOption() != c.option {
			t.Errorf("%+v: %+v %v", c, got, err)
		}
	}
	for _, c := range [][4]string{
		{"http://ca.example"}, {"other"}, {"https://ca.example/ {"}, {"", HTTP01}, {"letsencrypt", "tls-alpn-01"}, {"letsencrypt", "", "a b"},
		{"letsencrypt", DNS01}, {"letsencrypt", DNS01, "", ".example.com"}, {"letsencrypt", DNS01, "", "example.com."},
		{"letsencrypt", DNS01, "", "Example.com"}, {"letsencrypt", DNS01, "", "-example.com"}, {"letsencrypt", DNS01, "", "*.example.com"},
	} {
		if got, err := chooseCertificates(c[0], c[1], c[2], c[3]); err == nil {
			t.Errorf("%q was accepted: %+v", c, got)
		}
	}
}

func TestHostnameForPublicCA(t *testing.T) {
	http, dns := Certificates{From: HTTP01}, Certificates{From: DNS01, WildcardDomain: "example.com"}
	for _, c := range []struct {
		certificates Certificates
		hostname     string
		good         bool
	}{
		{Certificates{From: Private}, "tinypki.localhost", true}, {http, "tinypki.localhost", false}, {http, "localhost", false},
		{http, "pki.example.org", true}, {dns, "pki.example.com", true}, {dns, "a.pki.example.com", false},
		{dns, "example.com", false}, {dns, "pki.example.org", false}, {dns, "pkiexample.com", false},
	} {
		if err := c.certificates.check(c.hostname); (err == nil) != c.good {
			t.Errorf("%+v, %s: %v", c.certificates, c.hostname, err)
		}
	}
}

func TestChecksum(t *testing.T) {
	directory := t.TempDir()
	write := func(name, content string) string {
		if err := os.WriteFile(filepath.Join(directory, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return checksum([]string{directory, "/does/not/exist"})
	}
	first := write("server.pem", "a")
	if write(".server.pem", "b") != first || write("notes.txt", "c") != first {
		t.Error("other files count")
	}
	second := write("gateway.caddy", "d")
	if second == first || write("server.pem", "e") == second {
		t.Error("a change wasn't noticed")
	}
}

func TestSignalsReachCaddy(t *testing.T) {
	signals := make(chan os.Signal, 1)
	go func() {
		time.Sleep(300 * time.Millisecond)
		signals <- syscall.SIGTERM
	}()
	if code, _ := runUntilEnd(exec.Command("sh", "-c", `trap "exit 7" TERM; while true; do sleep 0.05; done`), signals); code != 7 {
		t.Errorf("exit code: %d", code)
	}
	if code, _ := runUntilEnd(exec.Command("sh", "-c", "exit 3"), nil); code != 3 {
		t.Errorf("exit code: %d", code)
	}
}
