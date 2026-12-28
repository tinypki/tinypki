package main

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

var q = question{hostname: "wiki.example.com"}

func TestAnswersAreRemembered(t *testing.T) {
	for name, c := range map[string]struct {
		answer answer
		after  time.Duration
	}{
		"yes":     {answer{}, rememberAnswer},
		"no":      {answer{refusal: &accessDenied}, rememberAnswer},
		"failure": {answer{refusal: &unavailable}, rememberFailure},
	} {
		synctest.Test(t, func(t *testing.T) {
			lookups, answers := 0, newCache()
			get := func(q question) bool {
				_, isNew := answers.get(q, func() answer { lookups++; return c.answer })
				return isNew
			}
			if !get(q) || get(q) || lookups != 1 {
				t.Errorf("%s: asked %d times", name, lookups)
			}
			// neither another service nor another certificate has the same answer
			if !get(question{hostname: "other.example.com"}) || !get(question{hostname: q.hostname, fingerprint: [32]byte{1}}) {
				t.Errorf("%s: the answer to another question", name)
			}
			time.Sleep(c.after - 1)
			if get(q) {
				t.Errorf("%s: forgotten too early", name)
			}
			time.Sleep(1)
			if !get(q) {
				t.Errorf("%s: remembered for too long", name)
			}
		})
	}
}

// The time counts from before the queries, and ends with the certificate.
func TestHowLongAYesIsGood(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		answers := newCache()
		answers.get(q, func() answer { time.Sleep(2 * time.Second); return answer{} })
		time.Sleep(3 * time.Second)
		if _, isNew := answers.get(q, func() answer { return answer{expires: time.Now().Add(time.Second)} }); !isNew {
			t.Error("5 seconds after it was asked")
		}
		time.Sleep(time.Second)
		if _, isNew := answers.get(q, func() answer { return answer{} }); !isNew {
			t.Error("the certificate has expired")
		}
	})
}

// With the real clock: the one of synctest doesn't go on while somebody waits for a lock.
func TestTheSameQuestionIsLookedUpOnce(t *testing.T) {
	const lookup, clients = 500 * time.Millisecond, 100
	for name, given := range map[string]answer{"yes": {name: "a"}, "no": {name: "a", refusal: &accessDenied}, "failure": {name: "a", refusal: &unavailable}} {
		var (
			lookups, isNew atomic.Int32
			wg             sync.WaitGroup
			answers        = newCache()
			lookingUp      = make(chan struct{})
		)
		for i := range clients {
			wg.Go(func() {
				// some arrive while it's being looked up already
				time.Sleep(time.Duration(i) * lookup / 2 / clients)
				a, first := answers.get(q, func() answer {
					lookups.Add(1)
					close(lookingUp)
					time.Sleep(lookup)
					return given
				})
				if a.name != "a" || a.refusal != given.refusal {
					t.Errorf("%s: %+v", name, a)
				}
				if first {
					isNew.Add(1)
				}
			})
		}
		// others don't wait for it
		<-lookingUp
		asked := time.Now()
		answers.get(question{hostname: "other.example.com"}, func() answer { return answer{} })
		if waited := time.Since(asked); waited > lookup/2 {
			t.Errorf("%s: another question waited %v", name, waited)
		}
		wg.Wait()
		if lookups.Load() != 1 || isNew.Load() != 1 {
			t.Errorf("%s: %d lookups, %d new answers", name, lookups.Load(), isNew.Load())
		}
	}
	if queryTimeout >= rememberAnswer {
		t.Error("whoever waits for a slow lookup would look it up again")
	}
}

func TestLookupThatPanics(t *testing.T) {
	answers := newCache()
	func() {
		defer func() { _ = recover() }()
		answers.get(q, func() answer { panic("x") })
	}()
	// neither locked for ever, nor an answer
	if a, isNew := answers.get(q, func() answer { return answer{refusal: &accessDenied} }); !isNew || a.refusal == nil {
		t.Errorf("%+v", a)
	}
}

func TestCacheHasALimit(t *testing.T) {
	answers := newCache()
	for i := range maxAnswers + 10 {
		answers.get(question{hostname: fmt.Sprint(i)}, func() answer { return answer{} })
	}
	if n := len(answers.entries); n != 10 {
		t.Errorf("%d answers", n)
	}
}
