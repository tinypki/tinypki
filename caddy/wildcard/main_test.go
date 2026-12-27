package main

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/tinypki/tinypki/caddy/start"
)

func TestHandOver(t *testing.T) {
	from, to := filepath.Join(t.TempDir(), "portal-example.com"), t.TempDir()
	write := func(name, content string) {
		if err := os.WriteFile(from+name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	file := filepath.Join(to, "server.pem")

	write(".crt", "chain\n")
	if handOver(from, to) == nil {
		t.Error("there was no key")
	}
	write(".key", "key\n")
	for _, chain := range []string{"chain\n", "renewed\n"} {
		write(".crt", chain)
		if err := handOver(from, to); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(file)
		content, _ := os.ReadFile(file)
		if err != nil || info.Mode().Perm() != 0o640 || string(content) != chain+"key\n" {
			t.Errorf("%v %v %q", err, info, content)
		}
		if err := handOver(from, to); err != nil {
			t.Fatal(err)
		}
		if again, _ := os.Stat(file); !os.SameFile(info, again) {
			t.Error("the same certificate was written again")
		}
	}
	if entries, _ := os.ReadDir(to); len(entries) != 1 {
		t.Errorf("files: %v", entries)
	}
}

func TestLego(t *testing.T) {
	certificates := start.Certificates{From: start.DNS01, Directory: "https://ca.example/dir", WildcardDomain: "example.com"}
	arguments := lego(context.Background(), certificates, "httpreq", "/data/x", "portal-example.com").Args
	if !slices.Contains(arguments, "*.example.com") || slices.Contains(arguments, "--email") {
		t.Errorf("%q", arguments)
	}
	certificates.Email = "pki@example.com"
	if arguments = lego(context.Background(), certificates, "httpreq", "/data/x", "portal-example.com").Args; !slices.Contains(arguments, "pki@example.com") {
		t.Errorf("%q", arguments)
	}
}
