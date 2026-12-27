package main

import (
	"context"
	"log/slog"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

const (
	// lines a minute: about one client, and altogether
	linesPerClient, linesAltogether = 60, 600
	// clients that are counted apart in a minute
	maxClients = 1000
)

// What is logged about requests. Anybody can send these, and the log has a limited size: whoever makes it grow quickly also makes
// it forget what happened before. So only so many lines are written in a minute; the others are counted, and one line says how
// many there were. As in the webapp (internal/log_budget.py), but errors count too: clients can cause them by hanging up.
type requestLog struct {
	of string // each has its own limit, so that a flood of requests to the portal doesn't hide what is wrong with the gateway

	mu               sync.Mutex
	since            time.Time
	clients          map[string]int
	written, skipped int
}

func newRequestLog(of string) *requestLog {
	return &requestLog{of: of, since: time.Now(), clients: map[string]int{}}
}

func (l *requestLog) write(r *http.Request, level slog.Level, message string, args ...any) {
	client := clientOf(r)
	if l.allows(client, time.Now()) {
		slog.Log(context.Background(), level, message, append(args, "client", client)...)
	}
}

func (l *requestLog) allows(client string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.startMinute(now)
	client = network(client)
	lines, known := l.clients[client]
	if known || len(l.clients) < maxClients {
		l.clients[client]++
	}
	if lines >= linesPerClient || l.written >= linesAltogether {
		l.skipped++
		return false
	}
	l.written++
	return true
}

// Called by the health check too, so that the line about a flood doesn't wait for the next request.
func (l *requestLog) report(now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.startMinute(now)
}

func (l *requestLog) startMinute(now time.Time) {
	if now.Sub(l.since) < time.Minute {
		return
	}
	if l.skipped > 0 {
		most, lines := "", 0
		for client, n := range l.clients {
			if n > lines {
				most, lines = client, n
			}
		}
		slog.Warn("Not everything was logged", "of", l.of, "skipped", l.skipped, "most_from", most, "lines", lines)
	}
	l.since, l.written, l.skipped = now, 0, 0
	clear(l.clients)
}

// One client: an IPv4 address, or an IPv6 /64, which a single host usually has to itself.
func network(client string) string {
	address, err := netip.ParseAddr(client)
	if err != nil || address.Is4() {
		return client
	}
	prefix, _ := address.Prefix(64)
	return prefix.String()
}
