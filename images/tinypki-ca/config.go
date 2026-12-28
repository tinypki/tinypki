package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// All of ca.json. What this program doesn't know stays as it is, only the order may change.
type config map[string]any

func readConfig(file string) (config, error) {
	content, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var c config
	decoder := json.NewDecoder(bytes.NewReader(content))
	// numbers are written again exactly as they were
	decoder.UseNumber()
	if err := decoder.Decode(&c); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	if c == nil {
		return nil, fmt.Errorf("%s is empty", file)
	}
	return c, nil
}

// Step CA never sees a file that isn't complete. Only this user can read it: the database's password is in it.
func (c config) write(file string) error {
	unfinished, err := os.CreateTemp(filepath.Dir(file), filepath.Base(file)+".")
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(unfinished)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(c); err != nil {
		return err
	}
	if err := unfinished.Close(); err != nil {
		return err
	}
	return os.Rename(unfinished.Name(), file)
}

// The value of part.name, or nil if there is none.
func (c config) get(part, name string) any {
	values, _ := c[part].(map[string]any)
	return values[name]
}

func (c config) set(part, name string, value any) {
	values, _ := c[part].(map[string]any)
	if values == nil {
		values = map[string]any{}
		c[part] = values
	}
	values[name] = value
}

// What TinyPKI needs: it reads Step CA's database, and manages the provisioners.
func (c config) usePostgreSQL(address, database string) {
	c["db"] = map[string]any{"type": "postgresql", "dataSource": address, "database": database}
	c.set("authority", "enableAdmin", true)
}
