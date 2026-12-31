// Starts the nginx that shares port 443 between the portal and the services. What it does with connections is in nginx.conf.
package main

import (
	"fmt"
	"net"
	"os"
	"regexp"
	"strings"
	"syscall"

	"github.com/tinypki/tinypki/caddy/start"
)

const (
	template = "/etc/nginx/tinypki.conf"
	// in memory, the rest of the file system is read-only
	configuration = "/run/nginx/nginx.conf"
)

func main() {
	content, err := os.ReadFile(template)
	if err != nil {
		start.Fail(err)
	}
	// a system without IPv6 can't listen there
	_, noIPv6 := os.Stat("/proc/net/if_inet6")

	filledIn, err := fillIn(string(content), start.Setting("TINYPKI_HOSTNAME"), noIPv6 == nil)
	if err != nil {
		start.Fail(err)
	}
	if err := os.WriteFile(configuration, []byte(filledIn), 0o600); err != nil {
		start.Fail(err)
	}
	// nginx takes this program's place
	start.Fail(syscall.Exec("/usr/sbin/nginx", []string{"nginx", "-e", "stderr", "-c", configuration}, os.Environ()))
}

var name = regexp.MustCompile(`\A[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?\z`)

func fillIn(template, hostname string, ipv6 bool) (string, error) {
	// Browsers don't say which address they connect to if it isn't a name, so the portal couldn't be told from the services
	if !name.MatchString(hostname) || net.ParseIP(hostname) != nil {
		return "", fmt.Errorf("TINYPKI_HOSTNAME must be a hostname, and not an address: %q", hostname)
	}
	listenIPv6 := ""
	if ipv6 {
		listenIPv6 = "listen [::]:443 so_keepalive=on;"
	}
	return strings.NewReplacer("{$TINYPKI_HOSTNAME}", hostname, "{$LISTEN_IPV6}", listenIPv6).Replace(template), nil
}
