package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sync"
	"time"

	"github.com/lib/pq"
)

// The newest migration of the webapp (webapp/alembic/versions). This program was written for this schema and for no other one.
const expectedSchema = "5003"

var errSchema = errors.New("the database's schema is of another version")

// All queries of this program. Values only get into them as parameters. The database's role can read exactly the columns named here,
// so a new one has to be added to webapp/app/internal/gateway_role.py too.
const (
	querySchema = `SELECT version_num FROM alembic_version`

	queryFreshness = `SELECT fresh_until > timezone('UTC', now()) FROM indexfreshness`

	// The blueprint and the account are only known if TinyPKI issued the certificate. The provider only counts if it still stands for the
	// same accounts: another one may have got its name since
	queryCertificate = `
		SELECT c.fingerprint_sha256,
		       EXISTS (SELECT 1 FROM revocation r WHERE r.serial_no = c.serial_no),
		       coalesce(c.provisioner_name, ''), coalesce(i.blueprint_name, ''), coalesce(p.name, '')
		FROM certificate c
		LEFT JOIN tinyinvitation i ON i.serial_no = c.serial_no
		LEFT JOIN account a ON a.id = i.account_id
		LEFT JOIN identityprovider p ON p.name = a.provider_name
		      AND a.issuer = CASE p.kind WHEN 'OIDC' THEN p.issuer ELSE p.authorization_url END
		WHERE c.serial_no = $1`

	queryService = `SELECT name, send_identity, collaborators, groups, provisioners FROM service WHERE hostname = $1 AND enabled`

	queryGroups = `SELECT name, rules FROM accessgroup WHERE name = ANY($1)`

	querySignInProvisioners = `SELECT name FROM tinyjwkprovisioner WHERE allows_sign_in`

	insertEvent = `INSERT INTO auditevent (time, event, by, client, details)
		VALUES (timezone('UTC', now()), $1, nullif($2, ''), nullif($3, ''), $4)`
)

type store struct{ db *sql.DB }

func openStore(address, password string) (*store, error) {
	target, err := url.Parse(address)
	if err != nil {
		// not the error itself, which would have the address with its password
		return nil, errors.New("it can't be read")
	}
	if password != "" {
		target.User = url.UserPassword(target.User.Username(), password)
	}
	connector, err := pq.NewConnector(target.String())
	if err != nil {
		return nil, errors.New("it isn't the address of a PostgreSQL database")
	}
	db := sql.OpenDB(connector)
	db.SetMaxOpenConns(16)
	db.SetMaxIdleConns(16)
	db.SetConnMaxLifetime(time.Hour)
	return &store{db}, nil
}

func (s *store) checkSchema(ctx context.Context) error {
	return schemaOf(ctx, s.db)
}

type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func schemaOf(ctx context.Context, q querier) error {
	versions, err := texts(ctx, q, querySchema)
	if err != nil {
		return fmt.Errorf("the version of the database's schema can't be read: %w", err)
	}
	if len(versions) != 1 || versions[0] != expectedSchema {
		return fmt.Errorf("%w: it is %q, and gateway-dmz needs %q. The images of webapp and gateway-dmz have to be of the same version of TinyPKI",
			errSchema, versions, expectedSchema)
	}
	return nil
}

// Everything that a decision needs, read in one transaction that sees the database as it was at one moment.
func (s *store) find(ctx context.Context, hostname, serialNo string) (known record, err error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return record{}, err
	}
	defer tx.Rollback() //nolint:errcheck // nothing was changed

	if err := schemaOf(ctx, tx); err != nil {
		return record{}, err
	}

	// no row: the webapp has never finished reading Step CA's database
	if err := tx.QueryRowContext(ctx, queryFreshness).Scan(&known.indexIsFresh); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return record{}, fmt.Errorf("index: %w", err)
	}

	var c indexedCertificate
	err = tx.QueryRowContext(ctx, queryCertificate, serialNo).Scan(&c.fingerprint, &c.revoked, &c.provisioner, &c.blueprint, &c.identityProvider)
	switch {
	case err == nil:
		known.certificate = &c
	case !errors.Is(err, sql.ErrNoRows):
		return record{}, fmt.Errorf("certificate: %w", err)
	}

	var (
		found                               service
		collaborators, groups, provisioners []byte
	)
	err = tx.QueryRowContext(ctx, queryService, hostname).Scan(&found.name, &found.sendIdentity, &collaborators, &groups, &provisioners)
	if errors.Is(err, sql.ErrNoRows) {
		return known, nil
	}
	if err != nil {
		return record{}, fmt.Errorf("service: %w", err)
	}
	if err := errors.Join(json.Unmarshal(collaborators, &found.collaborators), json.Unmarshal(groups, &found.groups)); err != nil {
		return record{}, fmt.Errorf("service %q: %w", found.name, err)
	}
	// NULL: not set. An empty list is something else, it accepts nobody
	if provisioners != nil {
		if err := json.Unmarshal(provisioners, &found.provisioners); err != nil {
			return record{}, fmt.Errorf("service %q: %w", found.name, err)
		}
	}
	known.service = &found

	if known.groups, err = findGroups(ctx, tx, found.groups); err != nil {
		return record{}, err
	}
	if known.signInProvisioners, err = texts(ctx, tx, querySignInProvisioners); err != nil {
		return record{}, fmt.Errorf("provisioners: %w", err)
	}
	return known, nil
}

func findGroups(ctx context.Context, tx *sql.Tx, names []string) (map[string][]rule, error) {
	rows, err := tx.QueryContext(ctx, queryGroups, pq.Array(names))
	if err != nil {
		return nil, fmt.Errorf("groups: %w", err)
	}
	defer rows.Close()

	groups := map[string][]rule{}
	for rows.Next() {
		var (
			name    string
			content []byte
		)
		if err := rows.Scan(&name, &content); err != nil {
			return nil, fmt.Errorf("groups: %w", err)
		}
		if groups[name], err = parseRules(content); err != nil {
			return nil, fmt.Errorf("group %q: %w", name, err)
		}
	}
	return groups, rows.Err()
}

// The only column of all rows.
func texts(ctx context.Context, q querier, query string) ([]string, error) {
	rows, err := q.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []string
	for rows.Next() {
		var value string
		if err := rows.Scan(&value); err != nil {
			return nil, err
		}
		out = append(out, value)
	}
	return out, rows.Err()
}

// --- audit events ---

// The same events as the webapp's own (webapp/app/internal/audit.py).
type event struct {
	name, by, client string
	details          map[string]any
}

func (s *store) addEvent(ctx context.Context, e event) error {
	details, err := json.Marshal(e.details)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, insertEvent, e.name, e.by, e.client, details)
	return err
}

// Which events have been stored in this hour: what happens again and again is stored only the first time.
type hourly struct {
	mu   sync.Mutex
	hour int64
	seen map[eventKey]bool
}

type eventKey struct {
	question
	reason string // "" for access
}

func (h *hourly) isFirst(key eventKey, now time.Time) bool {
	h.mu.Lock()
	defer h.mu.Unlock()

	if hour := now.Unix() / 3600; hour != h.hour || h.seen == nil {
		h.hour, h.seen = hour, map[eventKey]bool{}
	}
	if h.seen[key] {
		return false
	}
	h.seen[key] = true
	return true
}
