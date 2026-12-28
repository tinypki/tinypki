package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// Moves an existing CA from its Badger database to PostgreSQL, once. Nothing is deleted: ca.json is copied and the directory of the
// Badger database renamed.
func migrateBadger() {
	badger := filepath.Join(stepPath, "db")
	config, err := readConfig(configFile)
	if err != nil {
		fail(err)
	}
	if !exists(filepath.Join(badger, "MANIFEST")) {
		fail(fmt.Errorf("no Badger database found in %s", badger))
	}
	version, err := badgerVersion(config)
	if err != nil {
		fail(err)
	}
	database := databaseURL()

	say("Migrating %s (%s) to %s/%s", badger, version, dbHost, dbName)
	// from Step CA's own repository, see the Dockerfile
	tool := exec.Command("badger-migration", version, "-dir", badger, "-type=postgresql", "-database", database)
	tool.Stdout, tool.Stderr = os.Stdout, os.Stderr
	if err := tool.Run(); err != nil {
		fail(fmt.Errorf("badger-migration: %w", err))
	}

	stamp := time.Now().UTC().Format("20060102T150405Z")
	backup, kept := configFile+".bak-"+stamp, badger+".badger-"+stamp
	original, err := os.ReadFile(configFile)
	if err != nil {
		fail(err)
	}
	if err := os.WriteFile(backup, original, 0o600); err != nil {
		fail(err)
	}
	config.usePostgreSQL(database, dbName)
	config.set("crl", "enabled", true)
	if err := config.write(configFile); err != nil {
		fail(err)
	}
	if err := os.Rename(badger, kept); err != nil {
		fail(err)
	}
	say("Done. ca.json backed up as %s, the Badger database kept as %s", backup, kept)
}

// The option of badger-migration for the version of Badger that ca.json names.
func badgerVersion(c config) (string, error) {
	switch name := c.get("db", "type"); name {
	case "badgerv2", "badgerV2":
		return "-v2", nil
	case "badger", "badgerv1", "badgerV1":
		return "-v1", nil
	default:
		return "", fmt.Errorf("unexpected db.type in ca.json: %v", name)
	}
}
