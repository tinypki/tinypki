package main

import (
	"os"
	"strings"
	"testing"
)

func TestFillIn(t *testing.T) {
	template, err := os.ReadFile("nginx.conf")
	if err != nil {
		t.Fatal(err)
	}
	for _, ipv6 := range []bool{true, false} {
		got, err := fillIn(string(template), "pki.example.com", ipv6)
		if err != nil || strings.Contains(got, "{$") || !strings.Contains(got, "\t\tpki.example.com caddy-portal:443;\n") ||
			strings.Contains(got, "listen [::]:443") != ipv6 {
			t.Errorf("IPv6 %v: %v\n%s", ipv6, err, got)
		}
	}
	// the first ones would mean something else to nginx
	for _, hostname := range []string{"~.*", ".example.com", "*.example.com", "a;b", "a b", "", "10.0.0.1", "::1", "example.com."} {
		if _, err := fillIn(string(template), hostname, true); err == nil {
			t.Errorf("%q was accepted", hostname)
		}
	}
}
