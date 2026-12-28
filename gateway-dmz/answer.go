package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"html/template"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode"
)

type refusal struct {
	status        int
	code, message string
	// only with accessDenied: who it is, and what they wanted to use
	name, service string
}

var (
	notFromGateway  = refusal{status: 401, code: "PROXY_AUTH_INVALID", message: "This request didn't come through the reverse proxy."}
	gatewayDisabled = refusal{status: 403, code: "FEATURE_DISABLED", message: "This feature is turned off in this installation of TinyPKI."}
	noCertificate   = refusal{status: 401, code: "AUTH_NO_CLIENT_CERT", message: "A client certificate is required, but none was presented."}

	certificateInvalid = refusal{status: 401, code: "CLIENT_CERT_INVALID", message: "Your certificate is malformed or doesn't allow client authentication."}
	certificateUnknown = refusal{status: 401, code: "CLIENT_CERT_UNKNOWN", message: "Your certificate isn't known here. If it is new, try again in a few seconds."}
	certificateRevoked = refusal{status: 401, code: "CLIENT_CERT_REVOKED", message: "Your certificate is revoked."}
	certificateExpired = refusal{status: 401, code: "CLIENT_CERT_EXPIRED", message: "Your certificate is expired or not yet valid."}

	noSuchService = refusal{status: 404, code: "OBJECT_NOT_FOUND", message: "There is no such service."}
	accessDenied  = refusal{status: 403, code: "SERVICE_ACCESS_DENIED", message: "Your certificate doesn't give access to this service."}

	// failures: nobody gets in, but not because of who they are
	indexStale       = refusal{status: 503, code: "INDEX_STALE", message: "TinyPKI doesn't know the latest revocations at the moment. Try again later."}
	unavailable      = refusal{status: 503, code: "UNAVAILABLE", message: "TinyPKI doesn't answer at the moment. Try again later."}
	identityUnusable = refusal{status: 500, code: "IDENTITY_UNUSABLE", message: "The service can't be told who you are. Contact the administrator."}
)

func setSecurityHeaders(h http.Header) {
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
}

// --- yes ---

type header struct{ name, value string }

// Headers that a service gets from the gateway, and never from a client.
var identityHeaders = []string{"Remote-User", "Remote-Name", "Remote-Email", "Remote-Groups"}

func identityOf(f facts, d decision) []header {
	values := []string{f.name(), f.commonName, f.email(), strings.Join(d.groups, ",")}
	var out []header
	for i, name := range identityHeaders {
		// what isn't known is left out
		if value := strings.TrimSpace(values[i]); value != "" {
			out = append(out, header{name, value})
		}
	}
	return out
}

func fitsHeader(value string) bool {
	return len(value) <= 8<<10 && !strings.ContainsFunc(value, unicode.IsControl)
}

func writeGrant(w http.ResponseWriter, a answer) {
	for _, h := range a.identity {
		w.Header().Set(h.name, h.value)
	}
	w.WriteHeader(http.StatusOK)
}

// --- no ---

// The gateway passes this on to the client: a page for browsers, and JSON in the format of the webapp's errors for programs.
func writeRefusal(w http.ResponseWriter, r *http.Request, reason refusal, portalURL string) {
	if reason.status == http.StatusServiceUnavailable {
		w.Header().Set("Retry-After", "5")
	}
	if !strings.Contains(r.Header.Get("Accept"), "text/html") {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(reason.status)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": reason.code, "message": reason.message}})
		return
	}

	page := struct{ Title, Message, Name, Service, PortalURL string }{Title: "You can't use this service", Message: reason.message}
	if reason.service != "" {
		page.Title, page.Name, page.Service = "You don't have access", reason.name, reason.service
	}
	if reason.status == http.StatusUnauthorized {
		page.PortalURL = portalURL
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(reason.status)
	_ = refusalPage.Execute(w, page)
}

// The page is a part of the program: it's read from the file when that is built. html/template escapes every value for the place it is in.
//
//go:embed refusal.html
var refusalSource string

var refusalPage = template.Must(template.New("refusal").Parse(refusalSource))

// --- what is remembered about it ---

// Only new answers: at most one line every few seconds for each certificate and service.
func logAnswer(a answer, hostname, client string) {
	if a.refusal == nil {
		slog.Info("Access to a service granted", "hostname", hostname, "client", client, "identity", a.name, "serial_no", a.serialNo,
			"collaborators", a.decision.collaborators, "groups", a.decision.groups)
		return
	}
	slog.Warn("Access to a service refused", "hostname", hostname, "client", client, "reason", a.refusal.code, "identity", a.name,
		"serial_no", a.serialNo, "trusted_provisioner", a.decision.trusted)
}

// Once an hour for each certificate, service and reason. Failures aren't about anybody.
func (s *server) remember(q question, a answer, client string) {
	if a.isFailure() {
		return
	}
	key := eventKey{question: q}
	e := event{name: "Service used", by: a.name, client: client, details: map[string]any{"hostname": q.hostname, "serial_no": a.serialNo}}

	if a.refusal != nil {
		key.reason = a.refusal.code
		e.name = "Access to a service refused"
		e.details["reason"] = a.refusal.code
		if a.name != "" {
			e.details["trusted_provisioner"] = a.decision.trusted
		}
	}
	if !s.events.isFirst(key, time.Now()) {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
	defer cancel()
	if err := s.records.addEvent(ctx, e); err != nil {
		// it's in the log too, and the answer stays the same
		slog.Error("Unable to store an audit event", "event", e.name, "error", err.Error())
	}
}
