package main

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"reflect"
	"testing"
)

// Written by webapp/tests/test_gateway_decisions.py, which has more about it: what the webapp, in Python, makes of these certificates
// and settings. Here it has to be the same.
type examples struct {
	Certificates map[string]struct {
		PEM              string  `json:"pem"`
		Provisioner      *string `json:"provisioner"`
		Blueprint        *string `json:"blueprint"`
		IdentityProvider *string `json:"identity_provider"`
		Expected         struct {
			SerialNo            string   `json:"serial_no"`
			Name                string   `json:"name"`
			CommonName          string   `json:"common_name"`
			Email               string   `json:"email"`
			Identities          []string `json:"identities"`
			Organizations       []string `json:"organizations"`
			OrganizationalUnits []string `json:"organizational_units"`
			AllowsClientAuth    bool     `json:"allows_client_auth"`
			Printable           bool     `json:"printable"`
		} `json:"expected"`
	} `json:"certificates"`
	Patterns []struct {
		Pattern, Identity string
		Matches           bool
	} `json:"patterns"`
	Cases []struct {
		Certificate string
		Service     struct {
			Collaborators, Groups []string
			Provisioners          []string
		}
		Groups             map[string]json.RawMessage
		SignInProvisioners []string `json:"sign_in_provisioners"`
		Expected           struct {
			Allowed, Trusted      bool
			Collaborators, Groups []string
		}
	} `json:"cases"`
}

func readExamples(t *testing.T) (examples, map[string]*x509.Certificate, map[string]facts) {
	t.Helper()
	content, err := os.ReadFile("testdata/decisions.json")
	if err != nil {
		t.Fatal(err)
	}
	var e examples
	if err := json.Unmarshal(content, &e); err != nil {
		t.Fatal(err)
	}
	if len(e.Certificates) < 20 || len(e.Patterns) < 50 || len(e.Cases) < 500 {
		t.Fatal("examples are missing")
	}
	text := func(value *string) string {
		if value == nil {
			return ""
		}
		return *value
	}
	certificates, all := map[string]*x509.Certificate{}, map[string]facts{}
	for name, c := range e.Certificates {
		block, _ := pem.Decode([]byte(c.PEM))
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		certificates[name] = cert
		all[name] = factsOf(cert, issuance{text(c.Provisioner), text(c.Blueprint), text(c.IdentityProvider)})
	}
	return e, certificates, all
}

// Without a difference between an empty list and none.
func same(a, b []string) bool {
	return len(a) == 0 && len(b) == 0 || reflect.DeepEqual(a, b)
}

func TestCertificatesAsInPython(t *testing.T) {
	e, certificates, all := readExamples(t)
	for name, c := range e.Certificates {
		f, want := all[name], c.Expected
		if f.serialNo != want.SerialNo || f.name() != want.Name || f.commonName != want.CommonName || f.email() != want.Email ||
			!same(f.identities, want.Identities) || !same(f.organizations, want.Organizations) ||
			!same(f.organizationalUnits, want.OrganizationalUnits) {
			t.Errorf("%s: %+v\nin Python: %+v", name, f, want)
		}
		if got := allowsClientAuth(certificates[name]); got != want.AllowsClientAuth {
			t.Errorf("%s: client authentication: %v", name, got)
		}
		if got := isPrintable(f.commonName) && allPrintable(f.identities); got != want.Printable {
			t.Errorf("%s: printable: %v", name, got)
		}
	}
}

func TestPatternsAsInPython(t *testing.T) {
	e, _, _ := readExamples(t)
	for _, p := range e.Patterns {
		if got := matchesIdentity(p.Pattern, p.Identity); got != p.Matches {
			t.Errorf("%+v: %v", p, got)
		}
	}
}

func TestDecisionsAsInPython(t *testing.T) {
	e, _, all := readExamples(t)
	for i, c := range e.Cases {
		groups := map[string][]rule{}
		for name, content := range c.Groups {
			rules, err := parseRules(content)
			if err != nil {
				t.Fatalf("case %d, %s: %v", i, name, err)
			}
			groups[name] = rules
		}
		s := service{collaborators: c.Service.Collaborators, groups: c.Service.Groups, provisioners: c.Service.Provisioners}
		d, want := decide(s, groups, c.SignInProvisioners, all[c.Certificate]), c.Expected
		if d.allowed() != want.Allowed || d.trusted != want.Trusted || !same(d.collaborators, want.Collaborators) || !same(d.groups, want.Groups) {
			t.Errorf("case %d, %s: %+v\nin Python: %+v", i, c.Certificate, d, want)
		}
	}
}

func TestRulesThatCannotBeRead(t *testing.T) {
	for _, content := range []string{``, `{}`, `[1]`, `[null]`, `[{}]`, `[{"blueprints": []}]`, `[{"nonsense": ["x"]}]`, `[{"Blueprints": ["x"]}]`,
		`[{"blueprints": ["x"], "nonsense": []}]`, `[{"blueprints": ["x"], "identities": null}]`, `[{"blueprints": "x"}]`,
		`[{"blueprints": [1]}]`, `[{"blueprints": ["x"]}, {}]`} {
		if rules, err := parseRules([]byte(content)); err == nil {
			t.Errorf("%s: %v", content, rules)
		}
	}
	// even if one got here, nobody meets it
	for _, r := range []rule{nil, {}, {"blueprints": nil}} {
		if r.isMetBy(facts{issuance: issuance{blueprint: "x"}}) {
			t.Errorf("%v", r)
		}
	}
}
