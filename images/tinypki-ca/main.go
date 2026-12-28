// The first program in the container of Step CA. It creates the CA if there is none yet, brings a few settings in ca.json up to date,
// and then becomes Step CA. Nothing of it is left running. It uses only Go's standard library.
//
//	main.go     what happens on every start, from top to bottom
//	create.go   the first start: `step ca init`
//	config.go   reading and writing ca.json
//	migrate.go  "docker compose run --rm ca migrate-badger", once, for a CA from elsewhere
//
// On its own first start, Step CA moves the provisioners from ca.json into the database, and makes "step" the super admin of the first
// JWK provisioner.
package main

import (
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

// Settings, which are environment variables. Step CA's image sets the first two.
var (
	stepPath     = setting("STEPPATH", "/home/step")
	configFile   = setting("CONFIGPATH", filepath.Join(stepPath, "config/ca.json"))
	passwordFile = setting("STEPCA_PASSWORD_FILE", filepath.Join(stepPath, "secrets/password"))

	// used only when the CA is created
	initName        = setting("STEPCA_INIT_NAME", "")
	initDNSNames    = setting("STEPCA_INIT_DNS_NAMES", "localhost,ca")
	initProvisioner = setting("STEPCA_INIT_PROVISIONER", "admin")

	// brought up to date on every start, if they are set
	crlURL   = setting("STEPCA_CRL_IDP_URL", "")
	hostname = setting("STEPCA_HOSTNAME", "")
)

func main() {
	// a command instead of Step CA
	if len(os.Args) > 1 {
		if os.Args[1] == "migrate-badger" {
			migrateBadger()
			return
		}
		become(os.Args[1], os.Args[2:]...)
	}

	if !exists(configFile) {
		createCA()
	}
	warnIfNameDiffers()
	if exists(filepath.Join(stepPath, "db/MANIFEST")) {
		fail(fmt.Errorf("this CA still uses a Badger database in %s/db. Migrate it to PostgreSQL first:\n"+
			"    docker compose run --rm ca migrate-badger", stepPath))
	}

	config, err := readConfig(configFile)
	if err != nil {
		fail(err)
	}
	if config.get("db", "type") != "postgresql" {
		fail(errors.New("ca.json must use a PostgreSQL database (db.type = postgresql), TinyPKI indexes it"))
	}
	if config.get("authority", "enableAdmin") != true {
		say("WARNING: remote provisioner management (authority.enableAdmin) is disabled; TinyPKI's bootstrap needs it")
	}

	changed, err := update(config, crlURL, hostname)
	if err != nil {
		fail(err)
	}
	if changed {
		if err := config.write(configFile); err != nil {
			fail(err)
		}
	}

	become("/usr/local/bin/step-ca", "--password-file", passwordFile, configFile)
}

// Changes the only two settings in ca.json that are managed after the CA was created, and says whether they were different before.
func update(c config, crlURL, hostname string) (changed bool, err error) {
	if crlURL != "" {
		address, err := crlAddress(c, crlURL)
		if err != nil {
			return false, err
		}
		if c.get("crl", "idpURL") != address {
			say("Setting crl.idpURL to %s", address)
			c.set("crl", "enabled", true)
			c.set("crl", "idpURL", address)
			changed = true
		}
	}

	// Step CA issues its own certificate for these names on every start
	names, _ := c["dnsNames"].([]any)
	if hostname != "" && !slices.Contains(names, any(hostname)) {
		say("Adding %s to the names of Step CA's own certificate", hostname)
		c["dnsNames"] = append(names, hostname)
		changed = true
	}
	return changed, nil
}

// Certificates contain this address for ever. With the key that signs the CRL in it, a CA that takes over later has another one. As in
// webapp/app/internal/crl.py.
func crlAddress(c config, crlURL string) (string, error) {
	file, _ := c["crt"].(string)
	issuer, err := readCertificate(file)
	if err != nil {
		return "", fmt.Errorf("the CA's intermediate certificate, whose key identifier is a part of the CRL's address: %w", err)
	}
	if len(issuer.SubjectKeyId) == 0 {
		return "", fmt.Errorf("the CA's intermediate certificate %s has no key identifier, which is a part of the CRL's address", file)
	}
	return strings.TrimSuffix(crlURL, "/") + "/" + hex.EncodeToString(issuer.SubjectKeyId) + ".crl", nil
}

// The name is a part of the CA's certificates, so it can't be changed afterwards.
func warnIfNameDiffers() {
	root, err := readCertificate(filepath.Join(stepPath, "certs/root_ca.crt"))
	// a CA from elsewhere may have its root in another file, or no organization in it
	if initName == "" || err != nil || len(root.Subject.Organization) == 0 {
		return
	}
	if name := root.Subject.Organization[0]; name != initName {
		say("WARNING: this CA was created with the name '%s'; setting it to '%s' now has no effect", name, initName)
	}
}

// The first certificate in the file. There may be more, after the one that Step CA signs with.
func readCertificate(file string) (*x509.Certificate, error) {
	content, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	for block, rest := pem.Decode(content); block != nil; block, rest = pem.Decode(rest) {
		if block.Type == "CERTIFICATE" {
			return x509.ParseCertificate(block.Bytes)
		}
	}
	return nil, fmt.Errorf("%s has no certificate", file)
}

// Replaces this program with another one, which gets the container's signals from then on. It doesn't return.
func become(program string, arguments ...string) {
	path, err := exec.LookPath(program)
	if err != nil {
		fail(err)
	}
	fail(syscall.Exec(path, append([]string{program}, arguments...), os.Environ()))
}

func setting(name, otherwise string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return otherwise
}

// Whether the file is there. If that can't be found out, it's an error and not a "no": without ca.json, a new CA is created.
func exists(file string) bool {
	_, err := os.Stat(file)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		fail(err)
	}
	return err == nil
}

// Writes to the container's log.
func say(format string, args ...any) { fmt.Fprintf(os.Stderr, "[tinypki-ca] "+format+"\n", args...) }

// Says what is wrong, and ends the program.
func fail(err error) {
	say("ERROR: %v", err)
	os.Exit(1)
}
