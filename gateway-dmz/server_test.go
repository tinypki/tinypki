package main

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const token = "gateway-token-0123456789"

// Stands for the database.
type fake struct {
	known  record
	err    error
	asked  []string
	events []event
}

func (f *fake) find(_ context.Context, hostname, serialNo string) (record, error) {
	f.asked = append(f.asked, hostname+" "+serialNo)
	return f.known, f.err
}

func (f *fake) addEvent(_ context.Context, e event) error {
	f.events = append(f.events, e)
	return f.err
}

func (f *fake) checkSchema(context.Context) error { return f.err }

func setUp(known record) (*server, *fake, *[]error) {
	f, crashes := &fake{known: known}, &[]error{}
	return newServer(config{token: token, portalURL: "https://pki.example.com:8443"}, f, func(err error) { *crashes = append(*crashes, err) }), f, crashes
}

// As the gateway asks. Headers are pairs of a name and a value; an empty value removes it.
func ask(h http.Handler, cert *x509.Certificate, headers ...string) *httptest.ResponseRecorder {
	return askFor(h, "/authorize?hostname=wiki.example.com", cert, headers...)
}

func askFor(h http.Handler, target string, cert *x509.Certificate, headers ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", target, nil)
	r.Header.Set(proxyHeader, token+" "+base64.StdEncoding.EncodeToString(cert.Raw))
	r.Header.Set("X-Forwarded-Host", "wiki.example.com:443")
	r.Header.Set("X-Forwarded-For", "192.0.2.1")
	for i := 0; i < len(headers); i += 2 {
		// as they come from the network: every name is written in the same way, which leaves "_" and "." alone
		if r.Header.Del(headers[i]); headers[i+1] != "" {
			r.Header.Set(headers[i], headers[i+1])
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestYes(t *testing.T) {
	cert := certificate(t, nil)
	s, f, _ := setUp(allowed(cert))
	for range 3 {
		w := ask(s, cert, "Cookie", "secret=of-the-service", "X-Forwarded-Host", "Wiki.example.com.", "Remote-Addr", "x")
		if h := w.Header(); w.Code != 200 || w.Body.Len() != 0 || h.Get("Remote-User") != "grazyna@example.com" || h.Get("Remote-Name") != "Grażyna" ||
			h.Get("Remote-Groups") != "staff" {
			t.Errorf("%d %v %s", w.Code, h, w.Body)
		}
	}
	if len(f.asked) != 1 || f.asked[0] != "wiki.example.com 4711" {
		t.Errorf("asked: %v", f.asked)
	}
	if len(f.events) != 1 || f.events[0].name != "Service used" || f.events[0].by != "grazyna@example.com" || f.events[0].client != "192.0.2.1" ||
		fmt.Sprint(f.events[0].details) != "map[hostname:wiki.example.com serial_no:4711]" {
		t.Errorf("events: %+v", f.events)
	}
}

func TestNo(t *testing.T) {
	cert := certificate(t, nil)
	known := allowed(cert)
	known.groups, known.service.name = nil, "<b>Wiki"
	s, f, _ := setUp(known)
	for range 3 {
		w := ask(s, cert)
		if w.Code != 403 || w.Header().Get("Remote-User") != "" || w.Body.String() != `{"error":{"code":"SERVICE_ACCESS_DENIED","message":"Your certificate doesn't give access to this service."}}`+"\n" {
			t.Errorf("%d %v %s", w.Code, w.Header(), w.Body)
		}
	}
	// a no is remembered too
	if len(f.asked) != 1 || len(f.events) != 1 || f.events[0].name != "Access to a service refused" ||
		fmt.Sprint(f.events[0].details) != "map[hostname:wiki.example.com reason:SERVICE_ACCESS_DENIED serial_no:4711 trusted_provisioner:true]" {
		t.Errorf("asked: %v, events: %+v", f.asked, f.events)
	}
	page := ask(s, cert, "Accept", "text/html,*/*")
	if body := page.Body.String(); page.Code != 403 || !strings.Contains(body, "Hello <strong>grazyna@example.com</strong>") ||
		!strings.Contains(body, "<strong>&lt;b&gt;Wiki</strong>") || strings.Contains(body, "/access") ||
		!strings.Contains(page.Header().Get("Content-Security-Policy"), "default-src 'none'") {
		t.Errorf("%d %s", page.Code, body)
	}

	known = allowed(cert)
	known.certificate.revoked = true
	s, f, _ = setUp(known)
	page = ask(s, cert, "Accept", "text/html")
	if page.Code != 401 || !strings.Contains(page.Body.String(), `<a href="https://pki.example.com:8443/access">`) {
		t.Errorf("%d %s", page.Code, page.Body)
	}
	// whose it was isn't believed any more
	if len(f.events) != 1 || f.events[0].by != "" {
		t.Errorf("events: %+v", f.events)
	}
}

func TestQuestionsThatAreNotLookedUp(t *testing.T) {
	cert := certificate(t, nil)
	s, f, _ := setUp(allowed(cert))
	encoded := base64.StdEncoding.EncodeToString(cert.Raw)

	for _, c := range []struct {
		status  int
		headers []string
	}{
		{401, []string{proxyHeader, ""}},
		{401, []string{proxyHeader, encoded}},
		{401, []string{proxyHeader, "wrong " + encoded}},
		{401, []string{proxyHeader, strings.ToUpper(token) + " " + encoded}},
		{401, []string{proxyHeader, token}},
		{401, []string{proxyHeader, token + " "}},
		{401, []string{proxyHeader, token + " {http.request.tls.client.certificate_der_base64}"}},
		{401, []string{proxyHeader, token + " MIIx"}},
		{401, []string{proxyHeader, token + " " + encoded + "AAAA"}},
		{401, []string{proxyHeader, token + " " + encoded + " " + encoded}},
		// what the gateway should have noticed itself
		{400, []string{"Remote-User", "root"}},
		{400, []string{"Remote_user", "root"}},
		{400, []string{"Remote.Groups", "admins"}},
		{400, []string{"REMOTE-email", "a"}},
		{400, []string{"X_TinyPKI_Proxy", "x"}},
		{421, []string{"X-Forwarded-Host", ""}},
		{421, []string{"X-Forwarded-Host", "other.example.com"}},
		{421, []string{"X-Forwarded-Host", "wiki.example.com.evil.test"}},
	} {
		if w := ask(s, cert, c.headers...); w.Code != c.status {
			t.Errorf("%.60v: %d", c.headers, w.Code)
		}
	}
	for _, query := range []string{"", "hostname=", "hostname=wiki", "hostname=WIKI.example.com", "hostname=wiki.example.com%2f",
		"hostname=wiki.example.com&hostname=wiki.example.com", "hostname=wiki.example.com%0a", "hostname=" + strings.Repeat("a.", 200) + "a"} {
		if w := askFor(s, "/authorize?"+query, cert); w.Code != 422 {
			t.Errorf("%.60s: %d", query, w.Code)
		}
	}
	for _, target := range []string{"/", "/authorize/", "//authorize?hostname=wiki.example.com", "/internal/gateway/authorize?hostname=wiki.example.com"} {
		if w := askFor(s, target, cert); w.Code != 404 {
			t.Errorf("%s: %d", target, w.Code)
		}
	}
	// the header twice
	r := httptest.NewRequest("GET", "/authorize?hostname=wiki.example.com", nil)
	r.Header[http.CanonicalHeaderKey(proxyHeader)] = []string{token + " " + encoded, token + " " + encoded}
	w := httptest.NewRecorder()
	if s.ServeHTTP(w, r); w.Code != 401 {
		t.Errorf("two headers: %d", w.Code)
	}

	disabled := newServer(config{token: token, disabled: true}, f, nil)
	if w := ask(disabled, cert); w.Code != 403 || !strings.Contains(w.Body.String(), "FEATURE_DISABLED") {
		t.Errorf("turned off: %d", w.Code)
	}
	if len(f.asked)+len(f.events) != 0 {
		t.Errorf("asked: %v, events: %v", f.asked, f.events)
	}
}

func TestDatabaseThatFails(t *testing.T) {
	cert := certificate(t, nil)
	s, f, crashes := setUp(allowed(cert))
	f.err = errors.New("no connection")
	w := ask(s, cert)
	if w.Code != 503 || w.Header().Get("Retry-After") == "" || strings.Contains(w.Body.String(), "connection") || len(f.events) != 0 || len(*crashes) != 0 {
		t.Errorf("%d %s, events: %v, crashes: %v", w.Code, w.Body, f.events, *crashes)
	}
	if w := askFor(s, "/healthz", cert); w.Code != 503 {
		t.Errorf("health: %d", w.Code)
	}

	// another version of the schema ends the program, whoever notices it
	for _, target := range []string{"/authorize?hostname=wiki.example.com", "/healthz"} {
		s, f, crashes := setUp(allowed(cert))
		f.err = fmt.Errorf("%w: it is 9999", errSchema)
		if w := askFor(s, target, cert); w.Code != 503 || len(*crashes) != 1 {
			t.Errorf("%s: %d, crashes: %v", target, w.Code, *crashes)
		}
	}

	// an event that can't be stored changes nothing
	s, f, _ = setUp(allowed(cert))
	ask(s, cert)
	f.err = errors.New("no connection")
	if w := ask(s, cert); w.Code != 200 {
		t.Errorf("remembered: %d", w.Code)
	}
}

func TestClientAddress(t *testing.T) {
	for given, want := range map[string]string{"1.2.3.4": "1.2.3.4", "x, 1.2.3.4": "1.2.3.4", "1.2.3.4, ::ffff:5.6.7.8": "5.6.7.8",
		"fe80::1%eth0": "fe80::1", "1.2.3.4, x": "", "": ""} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("X-Forwarded-For", given)
		if got := clientAddress(r); got != want {
			t.Errorf("%q: %q", given, got)
		}
	}
}

func TestSwitch(t *testing.T) {
	for value, want := range map[string]bool{"": false, "false": false, " TRUE ": true, "1": true, "off": false} {
		if got, err := parseSwitch(value); err != nil || got != want {
			t.Errorf("%q: %v %v", value, got, err)
		}
	}
	if _, err := parseSwitch("maybe"); err == nil {
		t.Error("maybe")
	}
}
