package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

const (
	// "<token> <certificate>", the certificate as Base64 of its DER
	proxyHeader = "X-TinyPKI-Proxy"

	// Of all queries for one answer together. It has to be shorter than answers are remembered: see cache.go
	queryTimeout = 3 * time.Second
)

type config struct {
	token     string // of the gateway
	portalURL string // where to get a certificate; may be empty
	disabled  bool   // TINYPKI_DISABLE_GATEWAY
}

// The database, or what stands for it in the tests.
type records interface {
	find(ctx context.Context, hostname, serialNo string) (record, error)
	addEvent(ctx context.Context, e event) error
	checkSchema(ctx context.Context) error
}

type server struct {
	config
	records records
	answers *cache
	events  *hourly
	// ends the program
	crash func(error)
}

func newServer(c config, r records, crash func(error)) *server {
	return &server{config: c, records: r, answers: newCache(), events: &hourly{}, crash: crash}
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	setSecurityHeaders(w.Header())

	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/authorize":
		s.serveAuthorize(w, r)
	case r.Method == http.MethodGet && r.URL.Path == "/healthz":
		s.serveHealth(w, r)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// The gateway's question about one request, with that request's own headers.
func (s *server) serveAuthorize(w http.ResponseWriter, r *http.Request) {
	client := clientAddress(r)

	hostname, cert, reason := s.readQuestion(r)
	if reason != nil {
		slog.Warn("Question refused", "reason", reason.code, "message", reason.message, "hostname", hostname, "client", client)
		writeRefusal(w, r, *reason, s.portalURL)
		return
	}

	question := question{hostname: hostname, fingerprint: sha256.Sum256(cert.Raw)}
	a, isNew := s.answers.get(question, func() answer { return s.lookUp(hostname, cert) })
	if isNew {
		logAnswer(a, hostname, client)
	}
	s.remember(question, a, client)

	if a.refusal != nil {
		writeRefusal(w, r, *a.refusal, s.portalURL)
		return
	}
	writeGrant(w, a)
}

// Who asks, about which service and which certificate. Nothing is looked up before all of it is correct.
func (s *server) readQuestion(r *http.Request) (string, *x509.Certificate, *refusal) {
	// one header with both, so that a certificate is never read from one that the gateway passed on from a client
	values := r.Header.Values(proxyHeader)
	if len(values) != 1 {
		return "", nil, &notFromGateway
	}
	token, encoded, _ := strings.Cut(values[0], " ")
	if !sameToken(token, s.token) {
		return "", nil, &notFromGateway
	}
	if s.disabled {
		return "", nil, &gatewayDisabled
	}

	asked := r.URL.Query()["hostname"]
	if len(asked) != 1 || len(asked[0]) > 253 || !hostnamePattern.MatchString(asked[0]) {
		return "", nil, &refusal{status: 422, code: "INVALID_REQUEST", message: "The hostname is incorrect."}
	}
	hostname := asked[0]
	if reason := checkForwarded(r, hostname); reason != nil {
		return hostname, nil, reason
	}

	if encoded == "" {
		// the gateway refuses such connections during the TLS handshake
		return hostname, nil, &noCertificate
	}
	der, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return hostname, nil, &certificateInvalid
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return hostname, nil, &certificateInvalid
	}
	return hostname, cert, nil
}

var hostnamePattern = regexp.MustCompile(`\A[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+\z`)

func sameToken(a, b string) bool {
	x, y := sha256.Sum256([]byte(a)), sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(x[:], y[:]) == 1
}

// The gateway has already removed the headers that only it may send to a service, and chosen the service by the hostname. If an error
// there ever lets something through, it's noticed here.
func checkForwarded(r *http.Request, hostname string) *refusal {
	for name := range r.Header {
		if name == http.CanonicalHeaderKey(proxyHeader) {
			continue
		}
		plain := plainName(name)
		reserved := plain == plainName(proxyHeader)
		for _, identity := range identityHeaders {
			reserved = reserved || plain == plainName(identity)
		}
		if reserved {
			return &refusal{status: 400, code: "INVALID_REQUEST", message: "The request has a header that only the reverse proxy may set."}
		}
	}
	hosts := r.Header.Values("X-Forwarded-Host")
	if len(hosts) != 1 || hostnameOf(hosts[0]) != hostname {
		return &refusal{status: 421, code: "INVALID_REQUEST", message: "The request is for another hostname."}
	}
	return nil
}

// Letters and digits only, in lower case: a service may read "Remote_User" or "Remote.User" as Remote-User.
func plainName(name string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
			return r
		case r >= 'A' && r <= 'Z':
			return r + 'a' - 'A'
		}
		return -1
	}, name)
}

func hostnameOf(host string) string {
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	}
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

// The last entry of X-Forwarded-For, which the gateway added itself. Only for the log and the audit events.
func clientAddress(r *http.Request) string {
	values := r.Header.Values("X-Forwarded-For")
	if len(values) == 0 {
		return ""
	}
	last := values[len(values)-1]
	address, err := netip.ParseAddr(strings.TrimSpace(last[strings.LastIndex(last, ",")+1:]))
	if err != nil {
		return ""
	}
	return address.Unmap().WithZone("").String()
}

// Asks the database. This isn't bound to the request it is for: others may be waiting for the same answer.
func (s *server) lookUp(hostname string, cert *x509.Certificate) answer {
	ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
	defer cancel()

	known, err := s.records.find(ctx, hostname, cert.SerialNumber.String())
	if err != nil {
		s.reportFailure(err)
		return answer{refusal: &unavailable, serialNo: cert.SerialNumber.String()}
	}
	return authorize(time.Now(), cert, known)
}

func (s *server) serveHealth(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()

	if err := s.records.checkSchema(ctx); err != nil {
		s.reportFailure(err)
		w.WriteHeader(http.StatusServiceUnavailable)
	}
}

func (s *server) reportFailure(err error) {
	slog.Error("The database can't be used", "error", err.Error())
	if errors.Is(err, errSchema) {
		// TinyPKI has been updated without this program, or the other way round. What the tables mean may be different now
		s.crash(err)
	}
}
