package start

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// One checksum of all certificates and configuration in the directories. Files whose names begin with a dot aren't finished yet.
func checksum(directories []string) string {
	hash := sha256.New()
	for _, directory := range directories {
		// sorted by name; a directory that can't be read counts as empty
		entries, _ := os.ReadDir(directory)
		for _, entry := range entries {
			name := entry.Name()
			if strings.HasPrefix(name, ".") || filepath.Ext(name) != ".pem" && filepath.Ext(name) != ".caddy" {
				continue
			}
			content, err := os.ReadFile(filepath.Join(directory, name))
			if err != nil {
				continue
			}
			fmt.Fprintf(hash, "%s %d\n", name, len(content))
			hash.Write(content)
		}
	}
	return hex.EncodeToString(hash.Sum(nil))
}
