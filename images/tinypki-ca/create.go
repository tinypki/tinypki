package main

import (
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"strings"
)

// Step CA's PostgreSQL database.
var (
	dbHost         = setting("STEPCA_DB_HOST", "db")
	dbPort         = setting("STEPCA_DB_PORT", "5432")
	dbUser         = setting("STEPCA_DB_USER", "stepca")
	dbName         = setting("STEPCA_DB_NAME", "stepca")
	dbPasswordFile = setting("STEPCA_DB_PASSWORD_FILE", "")
)

// Creates the keys and certificates of a new CA, and its ca.json.
func createCA() {
	// both passwords before anything is created, so that nothing is left half done without them
	if _, err := os.ReadFile(passwordFile); err != nil {
		fail(fmt.Errorf("STEPCA_PASSWORD_FILE must be readable to initialize a new CA: %w", err))
	}
	database := databaseURL()

	say("Initializing a new CA")
	name := initName
	if name == "" {
		name = "TinyPKI"
	}
	step := exec.Command("step", "ca", "init",
		"--name", name,
		"--dns", initDNSNames,
		"--address", ":9000",
		"--provisioner", initProvisioner,
		"--password-file", passwordFile,
		"--provisioner-password-file", passwordFile,
		"--deployment-type", "standalone")
	step.Env = append(os.Environ(), "STEPPATH="+stepPath)
	step.Stderr = os.Stderr
	if err := step.Run(); err != nil {
		fail(fmt.Errorf("step ca init: %w", err))
	}

	config, err := readConfig(configFile)
	if err != nil {
		fail(err)
	}
	config.usePostgreSQL(database, dbName)
	config["crl"] = map[string]any{"enabled": true, "generateOnRevoke": true}
	if err := config.write(configFile); err != nil {
		fail(err)
	}
	say("CA initialized (database: %s/%s, remote provisioner management enabled)", dbHost, dbName)
}

// The address of the database, with the password in it.
func databaseURL() string {
	password, err := os.ReadFile(dbPasswordFile)
	if err != nil {
		fail(fmt.Errorf("STEPCA_DB_PASSWORD_FILE must be a readable file with the password of the role '%s': %w", dbUser, err))
	}
	address := url.URL{
		Scheme: "postgresql",
		User:   url.UserPassword(dbUser, strings.TrimRight(string(password), "\n")),
		Host:   dbHost + ":" + dbPort,
		Path:   "/" + dbName,
	}
	return address.String()
}
