package main

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// Who may use a service. The webapp has the same rules, to show in the panel what a certificate gives access to
// (webapp/app/internal/gateway.py). decide_test.go and webapp/tests/test_gateway_decisions.py check both with the same examples.

// The part of a service's settings that says who may use it.
type service struct {
	name         string
	sendIdentity bool
	// identities of certificates, and names of access groups
	collaborators, groups []string
	// whose certificates count at all; nil: those of the provisioners for signing in to the panel
	provisioners []string
}

type decision struct {
	// the certificate is from a provisioner that the service accepts
	trusted bool
	// why: the certificate's identities that the service names, and its groups that the certificate belongs to
	collaborators, groups []string
}

func (d decision) allowed() bool {
	return d.trusted && (len(d.collaborators) > 0 || len(d.groups) > 0)
}

func decide(s service, groups map[string][]rule, signInProvisioners []string, f facts) decision {
	accepted := s.provisioners
	if accepted == nil {
		accepted = signInProvisioners
	}
	// anybody who can get a certificate from another provisioner, e.g. with ACME, could choose somebody else's name
	if f.provisioner == "" || !slices.Contains(accepted, f.provisioner) {
		return decision{trusted: false}
	}

	d := decision{trusted: true}
	for _, identity := range f.identities {
		if slices.Contains(s.collaborators, identity) && !slices.Contains(d.collaborators, identity) {
			d.collaborators = append(d.collaborators, identity)
		}
	}
	for _, group := range s.groups {
		// one rule is enough
		if slices.ContainsFunc(groups[group], func(r rule) bool { return r.isMetBy(f) }) {
			d.groups = append(d.groups, group)
		}
	}
	return d
}

// One rule of an access group: conditions, each with the values that meet it.
type rule map[string][]string

// What each condition is about.
var conditions = map[string]func(facts) []string{
	"blueprints":           func(f facts) []string { return known(f.blueprint) },
	"identity_providers":   func(f facts) []string { return known(f.identityProvider) },
	"provisioners":         func(f facts) []string { return known(f.provisioner) },
	"organizations":        func(f facts) []string { return f.organizations },
	"organizational_units": func(f facts) []string { return f.organizationalUnits },
	"identities":           func(f facts) []string { return f.identities },
}

func known(value string) []string {
	if value == "" {
		return nil
	}
	return []string{value}
}

// Every condition that has values has to be met; one of the values is enough for each.
func (r rule) isMetBy(f facts) bool {
	conditionsMet := 0
	for name, allowed := range r {
		if len(allowed) == 0 {
			continue
		}
		matches := func(value string) bool { return slices.Contains(allowed, value) }
		if name == "identities" {
			matches = func(identity string) bool {
				return slices.ContainsFunc(allowed, func(pattern string) bool { return matchesIdentity(pattern, identity) })
			}
		}
		if !slices.ContainsFunc(conditions[name](f), matches) {
			return false
		}
		conditionsMet++
	}
	// a rule without any condition is met by nobody
	return conditionsMet > 0
}

// The pattern is an identity, or *@example.com for all e-mail addresses of exactly this domain.
func matchesIdentity(pattern, identity string) bool {
	if domain, isPattern := strings.CutPrefix(pattern, "*@"); isPattern {
		local, of, isAddress := strings.Cut(identity, "@")
		return isAddress && local != "" && of == domain
	}
	return pattern == identity
}

// Reads the rules of one group. A rule that isn't completely understood is an error, because ignoring a part of it would let in more
// people than it says.
func parseRules(content []byte) ([]rule, error) {
	var rules []rule
	if err := json.Unmarshal(content, &rules); err != nil {
		return nil, err
	}
	for _, r := range rules {
		conditionsGiven := 0
		for name, values := range r {
			if conditions[name] == nil {
				return nil, fmt.Errorf("unknown condition %q", name)
			}
			if values == nil {
				return nil, fmt.Errorf("the condition %q has no list of values", name)
			}
			conditionsGiven += len(values)
		}
		if conditionsGiven == 0 {
			return nil, fmt.Errorf("a rule without a condition")
		}
	}
	return rules, nil
}
