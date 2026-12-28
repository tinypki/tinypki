package main

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"time"
)

// What the database knows, all of it from the same moment.
type record struct {
	// the webapp's copy of Step CA's database is up to date, so that no revocation is missing
	indexIsFresh bool
	// nil: Step CA has issued no certificate with this serial number
	certificate *indexedCertificate
	// nil: no such service is published
	service *service
	// the groups that the service names, by name; one that doesn't exist is missing
	groups map[string][]rule
	// provisioners whose certificates can sign in to the panel
	signInProvisioners []string
}

type indexedCertificate struct {
	fingerprint string // SHA-256, in hexadecimal
	revoked     bool
	issuance
}

type answer struct {
	refusal *refusal // nil: yes
	// yes, but only until then
	expires time.Time

	// for the log and the audit events. A name is only there if the certificate is valid
	serialNo, name string
	decision       decision
	// what the service is told about whoever uses it
	identity []header
}

func (a answer) isFailure() bool { return a.refusal != nil && a.refusal.status >= 500 }

// All conditions for access. Each one ends with a no; the only yes is at the end.
//
// The webapp checks the certificates of the panel's users in the same way (webapp/app/internal/client_auth.py).
func authorize(now time.Time, cert *x509.Certificate, known record) answer {
	serialNo := cert.SerialNumber.String()
	no := func(reason refusal) answer { return answer{refusal: &reason, serialNo: serialNo} }

	if !known.indexIsFresh {
		return no(indexStale)
	}

	// --- is the certificate valid? ---

	fingerprint := sha256.Sum256(cert.Raw)
	if known.certificate == nil || known.certificate.fingerprint != hex.EncodeToString(fingerprint[:]) {
		return no(certificateUnknown)
	}
	if known.certificate.revoked {
		return no(certificateRevoked)
	}
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return no(certificateExpired)
	}
	if !allowsClientAuth(cert) {
		return no(certificateInvalid)
	}

	// --- does it give access to this service? ---

	if known.service == nil {
		return no(noSuchService)
	}
	facts := factsOf(cert, known.certificate.issuance)
	d := decide(*known.service, known.groups, known.signInProvisioners, facts)
	if !d.allowed() {
		reason := accessDenied
		reason.name, reason.service = facts.name(), known.service.name
		return answer{refusal: &reason, serialNo: serialNo, name: facts.name(), decision: d}
	}

	// --- can the service be told who it is? ---

	// these end up in headers, where a line break would start another one
	if !isPrintable(facts.commonName) || !allPrintable(facts.identities) {
		return no(certificateInvalid)
	}
	yes := answer{expires: cert.NotAfter, serialNo: serialNo, name: facts.name(), decision: d}
	if known.service.sendIdentity {
		yes.identity = identityOf(facts, d)
		for _, h := range yes.identity {
			if !fitsHeader(h.value) {
				return no(identityUnusable)
			}
		}
	}
	return yes
}
