// Obtains wildcard certificates from a public CA with lego, for the reverse proxies of the portal and of the services, and renews
// them. It proves that the domain is ours with records in its DNS (dns-01), so nobody has to be able to connect to it.
//
// There are two certificates with keys of their own, so that neither reverse proxy has the other's.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/tinypki/tinypki/caddy/start"
)

const (
	// lego's account at the CA, the certificates and their keys
	data = "/data"
	// the volumes that the reverse proxies read as start.WildcardFiles
	out = "/out"
	// variables of the DNS provider, for lego only
	credentials = "/run/secrets/dns-credentials"

	checkEvery = 12 * time.Hour
	// public CAs limit how often one may fail
	retryAfter = 15 * time.Minute
)

func main() {
	certificates := start.ChooseCertificates()
	if certificates.From != start.DNS01 {
		start.Fail(errors.New("set TINYPKI_PUBLIC_ACME and TINYPKI_PUBLIC_ACME_CHALLENGE=dns-01"))
	}
	provider := os.Getenv("TINYPKI_DNS_PROVIDER")
	if provider == "" {
		start.Fail(errors.New("set TINYPKI_DNS_PROVIDER, see https://go-acme.github.io/lego/dns/"))
	}

	// whatever is written here is only for this user, unless something else is said
	syscall.Umask(0o077)
	stopped, _ := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	// another CA starts anew
	hash := sha256.Sum256([]byte(certificates.Directory))
	directory := filepath.Join(data, hex.EncodeToString(hash[:8]))

	for {
		pause := checkEvery

		for _, proxy := range []string{"portal", "gateway"} {
			name := proxy + "-" + certificates.WildcardDomain
			err := lego(stopped, certificates, provider, directory, name).Run()
			if err == nil {
				err = handOver(filepath.Join(directory, "certificates", name), filepath.Join(out, proxy))
			}
			if err != nil && stopped.Err() == nil {
				start.Say("No certificate for the %s, trying again in 15 minutes: %v", proxy, err)
				pause = retryAfter
			}
		}

		select {
		case <-stopped.Done():
			return
		case <-time.After(pause):
		}
	}
}

// Obtains the certificate if there is none yet, and renews it when about a third of its validity is left. Otherwise it does nothing.
func lego(stopped context.Context, certificates start.Certificates, provider, directory, name string) *exec.Cmd {
	arguments := []string{"run", "--accept-tos", "--server", certificates.Directory, "--path", directory, "--cert.name", name,
		"--key-type", "EC384", "--domains", "*." + certificates.WildcardDomain, "--dns", provider, "--env-file", credentials}
	if certificates.Email != "" {
		arguments = append(arguments, "--email", certificates.Email)
	}

	cmd := exec.CommandContext(stopped, "/lego", arguments...)
	// so that it can remove its records from the DNS
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 5 * time.Second
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd
}

// Gives the certificate and its key to a reverse proxy, in one file. It never sees one that isn't complete, and a certificate that is
// still the same stays untouched.
func handOver(certificate, directory string) error {
	chain, err := os.ReadFile(certificate + ".crt")
	if err != nil {
		return err
	}
	key, err := os.ReadFile(certificate + ".key")
	if err != nil {
		return err
	}
	content, file, unfinished := append(chain, key...), filepath.Join(directory, "server.pem"), filepath.Join(directory, ".new")

	if current, err := os.ReadFile(file); err == nil && bytes.Equal(current, content) {
		return nil
	}
	if err := os.WriteFile(unfinished, content, 0o600); err != nil {
		return err
	}
	// the reverse proxy runs as another user, in the group that this container has
	if err := os.Chmod(unfinished, 0o640); err != nil {
		return err
	}
	return os.Rename(unfinished, file)
}
