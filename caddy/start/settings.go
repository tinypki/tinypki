package start

import (
	"fmt"
	"os"
	"regexp"
	"strings"
)

// These settings become a part of Caddy's configuration, where spaces, quotes and braces would mean something else.
var plain = regexp.MustCompile(`\A[A-Za-z0-9.:/@_+~%?=&-]*\z`)

func checkPlain(name, value string) error {
	if !plain.MatchString(value) {
		return fmt.Errorf("%s has a character that can't be in it: %q", name, value)
	}
	return nil
}

func isOn(name, value string) (bool, error) {
	switch strings.ToLower(value) {
	case "true", "t", "yes", "y", "on", "1":
		return true, nil
	case "", "false", "f", "no", "n", "off", "0":
		return false, nil
	}
	return false, fmt.Errorf("%s must be true or false", name)
}

// Setting is the value of an environment variable, which has to be set.
func Setting(name string) string {
	value := os.Getenv(name)
	if value == "" {
		Fail(fmt.Errorf("%s must be set", name))
	}
	if err := checkPlain(name, value); err != nil {
		Fail(err)
	}
	return value
}

// Switch is the value of an environment variable that turns something on: "on" or "off".
func Switch(name string) string {
	on, err := isOn(name, os.Getenv(name))
	if err != nil {
		Fail(err)
	}
	if on {
		return "on"
	}
	return "off"
}
