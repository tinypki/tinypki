// Package start has the steps in which TinyPKI's reverse proxies start the Caddy of the official image: the main.go of each one says
// which, and in what order. A step that isn't possible ends the program.
//
// Everything that has to do with requests is Caddy's part, and is in the Caddyfiles: these programs never see any. They use only
// Go's standard library.
package start

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

const (
	tokenFile  = "/run/secrets/proxy/proxy_auth_token"
	checkEvery = 3 * time.Second
	// after Caddy has refused a configuration
	retryAfter = 30 * time.Second
)

// Say writes to the container's log.
func Say(format string, args ...any) { fmt.Fprintf(os.Stderr, format+"\n", args...) }

// Fail says what is wrong, and ends the program.
func Fail(err error) {
	Say("%v", err)
	os.Exit(1)
}

// Token is what this reverse proxy proves itself with to whatever it passes requests on to.
func Token() string {
	content, err := os.ReadFile(tokenFile)
	if err != nil {
		Fail(err)
	}
	token := strings.TrimSpace(string(content))
	if token == "" || !plain.MatchString(token) {
		Fail(errors.New(tokenFile + " has no token that Caddy can use"))
	}
	return token
}

// WaitFor returns the file's name once it is there and has something in it.
func WaitFor(file, message string) string {
	for {
		if info, err := os.Stat(file); err == nil && info.Size() > 0 {
			return file
		}
		Say("%s", message)
		time.Sleep(2 * time.Second)
	}
}

// Variables are the values that a Caddyfile has as {$NAME}.
type Variables map[string]string

// Caddy with one of its commands, and the image's Caddyfile.
func (v Variables) caddy(command string, options ...string) *exec.Cmd {
	cmd := exec.Command("caddy", append([]string{command, "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"}, options...)...)
	cmd.Env = os.Environ()
	for name, value := range v {
		cmd.Env = append(cmd.Env, name+"="+value)
	}
	return cmd
}

// Problem is why Caddy can't start with them, or "" if it can.
func (v Variables) Problem() string {
	output, err := v.caddy("validate").CombinedOutput()
	if err == nil {
		return ""
	}
	lines := strings.Split(strings.TrimSpace(string(output)), "\n")
	return fmt.Sprintf("%v: %s", err, lines[len(lines)-1])
}

// ReloadOnChange has the running Caddy load its configuration again, with these variables, whenever a certificate or a Caddyfile in
// the directories changes. Caddy doesn't notice that by itself. It goes on in the background.
func (v Variables) ReloadOnChange(directories ...string) {
	// now, before Caddy reads the files, so that no change is missed
	loaded := checksum(directories)

	go func() {
		for {
			time.Sleep(checkEvery)
			current := checksum(directories)
			if current == loaded {
				continue
			}
			reload := v.caddy("reload", "--force")
			reload.Stdout, reload.Stderr = os.Stdout, os.Stderr
			if err := reload.Run(); err != nil {
				Say("Caddy can't use the new configuration and keeps the previous one")
				time.Sleep(retryAfter)
				continue
			}
			loaded = current
		}
	}()
}

// RunCaddy starts Caddy, and ends with it.
func (v Variables) RunCaddy() {
	// This program is the container's first process, so it gets the signals that are meant for Caddy
	signals := make(chan os.Signal, 8)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGINT, syscall.SIGQUIT)

	caddy := v.caddy("run")
	caddy.Stdout, caddy.Stderr = os.Stdout, os.Stderr
	code, err := runUntilEnd(caddy, signals)
	if err != nil {
		Fail(err)
	}
	os.Exit(code)
}

func runUntilEnd(cmd *exec.Cmd, signals <-chan os.Signal) (exitCode int, err error) {
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	ended := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(ended)
	}()
	for {
		select {
		case received := <-signals:
			_ = cmd.Process.Signal(received)
		case <-ended:
			if code := cmd.ProcessState.ExitCode(); code >= 0 {
				return code, nil
			}
			return 0, fmt.Errorf("Caddy was ended: %s", cmd.ProcessState)
		}
	}
}
