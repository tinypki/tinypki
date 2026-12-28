package main

import (
	"crypto/sha256"
	"sync"
	"time"
)

const (
	// Yes or no: a revocation, or another change of who may use a service, takes effect after this time at the latest
	rememberAnswer = 5 * time.Second
	// that the database couldn't be asked, or can't be relied on
	rememberFailure = time.Second

	maxAnswers = 10_000
)

type question struct {
	hostname    string
	fingerprint [sha256.Size]byte // SHA-256 of the whole certificate
}

// Remembers answers, because browsers send many requests at once. While one request looks the answer up, all others with the same
// question wait for it at the lock of its entry, and then find the answer there. Other questions don't wait.
type cache struct {
	mu      sync.Mutex // only for the map, never held during a query
	entries map[question]*entry
}

type entry struct {
	mu     sync.Mutex // held while the answer is looked up
	answer answer
	until  time.Time
}

func newCache() *cache { return &cache{entries: map[question]*entry{}} }

// The answer that is remembered, or else the one of lookUp(). Also says whether it is a new one.
func (c *cache) get(q question, lookUp func() answer) (a answer, isNew bool) {
	arrived := time.Now()
	e := c.entry(q)

	e.mu.Lock()
	defer e.mu.Unlock()

	// Whoever has waited here counts from when they arrived. Queries take less time than answers are remembered (queryTimeout), so one
	// lookup is enough for everybody who was waiting for it
	if arrived.Before(e.until) {
		return e.answer, false
	}

	started := time.Now()
	e.answer = lookUp()

	if e.answer.isFailure() {
		e.until = time.Now().Add(rememberFailure)
		return e.answer, true
	}

	// from before the queries: what changes after them isn't in the answer
	e.until = started.Add(rememberAnswer)
	if expires := e.answer.expires; !expires.IsZero() && expires.Before(e.until) {
		e.until = expires
	}
	return e.answer, true
}

func (c *cache) entry(q question) *entry {
	c.mu.Lock()
	defer c.mu.Unlock()

	e := c.entries[q]
	if e == nil {
		if len(c.entries) >= maxAnswers {
			// start over; whoever is waiting for an entry still gets its answer
			clear(c.entries)
		}
		e = &entry{}
		c.entries[q] = e
	}
	return e
}
