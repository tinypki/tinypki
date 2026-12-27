package main

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	before, out := slog.Default(), &bytes.Buffer{}
	slog.SetDefault(slog.New(slog.NewJSONHandler(out, nil)))
	t.Cleanup(func() { slog.SetDefault(before) })
	return out
}

func TestLogOfOneClient(t *testing.T) {
	out := captureLog(t)
	h, _ := setUp(t, jsonReply(200, "{}"))
	for i := range 3 * linesPerClient {
		// one host with many addresses
		send(h, "GET", "/api/other", "", "X-Forwarded-For", fmt.Sprintf("2001:db8::%x", i+1))
	}
	if n := strings.Count(out.String(), "\n"); n != linesPerClient {
		t.Errorf("%d lines", n)
	}
	// neither others nor the gateway are affected
	send(h, "GET", "/api/other", "", "X-Forwarded-For", "192.0.2.1")
	send(h, "GET", "/other", "", proxyHeader, gatewayToken, "X-Forwarded-For", "2001:db8::1")
	if n := strings.Count(out.String(), "\n"); n != linesPerClient+2 {
		t.Errorf("%d lines", n)
	}
}

func TestLogOfManyClients(t *testing.T) {
	out := captureLog(t)
	l := newRequestLog("portal")
	written := 0
	for i := range 3 * maxClients {
		if l.allows(fmt.Sprintf("10.0.%d.%d", i/256, i%256), l.since) {
			written++
		}
	}
	l.allows("10.0.0.7", l.since)
	if written != linesAltogether || len(l.clients) != maxClients {
		t.Errorf("%d lines, %d clients", written, len(l.clients))
	}
	l.report(l.since.Add(time.Minute - 1))
	if out.Len() > 0 {
		t.Errorf("too early: %s", out)
	}
	l.report(l.since.Add(time.Minute))
	l.report(l.since.Add(time.Minute))
	if n := strings.Count(out.String(), "\n"); n != 1 || !strings.Contains(out.String(), `"skipped":2401,"most_from":"10.0.0.7","lines":2`) {
		t.Errorf("%d lines: %s", n, out)
	}
	if !l.allows("10.0.0.7", l.since) {
		t.Error("nothing is logged in the next minute")
	}
}
