// Package store keeps pf-labd's state in PostgreSQL (schema lab).
package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/commonvtake/parallelf/pkg/auditlog/pgaudit"
	"github.com/commonvtake/parallelf/pkg/outbox"
	"github.com/commonvtake/parallelf/services/lab/internal/domain"
	"github.com/commonvtake/parallelf/services/lab/internal/isolation"
)

// Encoder turns changes into outbox events.
type Encoder interface {
	EnvironmentChanged(env domain.Environment, from, actor string, at time.Time) (outbox.Event, error)
	FindingChanged(f domain.Finding, from, actor string, at time.Time) (outbox.Event, error)
}

// Options configure the store.
type Options struct {
	Encoder Encoder
	NewID   func() string
	Now     func() time.Time
}

// Postgres is the store.
type Postgres struct {
	pool  *pgxpool.Pool
	opts  Options
	audit *pgaudit.Log
}

// ErrNameTaken is a live environment with the same name.
var ErrNameTaken = errors.New("an active environment already has this name")

// Open connects to the database.
func Open(ctx context.Context, url string, opts Options) (*Postgres, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, fmt.Errorf("parse database URL: %w", err)
	}
	cfg.MaxConns = 8
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &Postgres{pool: pool, opts: opts, audit: pgaudit.New("lab", opts.NewID, opts.Now)}, nil
}

// Close releases the pool.
func (s *Postgres) Close() { s.pool.Close() }

// Ping checks the connection.
func (s *Postgres) Ping(ctx context.Context) error { return s.pool.Ping(ctx) }

// Gauge runs a fixed query returning one number, for a metrics gauge read at
// scrape time. Callers pass only constant SQL.
func (s *Postgres) Gauge(ctx context.Context, query string) (float64, error) {
	var v float64
	err := s.pool.QueryRow(ctx, query).Scan(&v)
	return v, err
}

func (s *Postgres) now() time.Time { return s.opts.Now().UTC().Truncate(time.Microsecond) }

func (s *Postgres) inTx(ctx context.Context, fn func(tx pgx.Tx) error) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	return nil
}

func (s *Postgres) emit(ctx context.Context, tx pgx.Tx, evt outbox.Event, err error) error {
	if err != nil {
		return fmt.Errorf("encode event: %w", err)
	}
	return outbox.Insert(ctx, tx, "lab", evt)
}

func (s *Postgres) appendAudit(ctx context.Context, tx pgx.Tx, actor domain.Actor, action, rtype, rid, project string, details map[string]string) error {
	return s.audit.Append(ctx, tx, pgaudit.Record{
		Actor:  pgaudit.Actor{Type: actor.Type, ID: actor.ID, Name: actor.Name, RequestID: actor.RequestID},
		Action: action, ResourceType: rtype, ResourceID: rid, ProjectID: project, Details: details,
	})
}

// ListAudit returns audit entries, newest first.
func (s *Postgres) ListAudit(ctx context.Context, f pgaudit.Filter) ([]pgaudit.Entry, error) {
	return s.audit.List(ctx, s.pool, f)
}

// VerifyAudit recomputes the hash chain.
func (s *Postgres) VerifyAudit(ctx context.Context) (pgaudit.Verification, error) {
	return s.audit.Verify(ctx, s.pool)
}

// --- Environments --------------------------------------------------------------------

const envColumns = `e.id::text, e.name, e.project_id::text, e.profile, e.state, e.status_message, e.failure, e.ttl_seconds, e.expires_at,
	COALESCE(e.network_id::text, ''), e.network_name, COALESCE(e.cidr::text, ''), e.workloads, e.isolation,
	e.created_by, e.created_at, e.updated_at, e.state_since, e.ended_at`

// envRow carries the stored environment plus what only pf-labd needs.
type envRow struct {
	domain.Environment
	NetworkName string
}

func scanEnv(row pgx.Row) (envRow, error) {
	var e envRow
	var workloads, iso []byte
	err := row.Scan(&e.ID, &e.Name, &e.ProjectID, &e.Profile, &e.State, &e.StatusMessage, &e.Failure, &e.TTLSeconds, &e.ExpiresAt,
		&e.NetworkID, &e.NetworkName, &e.CIDR, &workloads, &iso, &e.CreatedBy, &e.CreatedAt, &e.UpdatedAt, &e.StateSince, &e.EndedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return envRow{}, domain.ErrNotFound
	}
	if err != nil {
		return envRow{}, fmt.Errorf("scan environment: %w", err)
	}
	_ = json.Unmarshal(workloads, &e.Workloads)
	_ = json.Unmarshal(iso, &e.Isolation)
	if e.Workloads == nil {
		e.Workloads = []domain.Workload{} // the API always lists them, possibly none
	}
	if e.Isolation.Checks == nil {
		e.Isolation.Checks = []isolation.Check{}
	}
	e.ExpiresAt, e.CreatedAt, e.UpdatedAt, e.StateSince = e.ExpiresAt.UTC(), e.CreatedAt.UTC(), e.UpdatedAt.UTC(), e.StateSince.UTC()
	return e, nil
}

// Environment is what the controller works on.
type Environment = envRow

// CreateEnvironment records a request; the controller provisions it.
func (s *Postgres) CreateEnvironment(ctx context.Context, in domain.EnvironmentInput, actor domain.Actor) (domain.Environment, error) {
	var out envRow
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		now := s.now()
		var err error
		out, err = scanEnv(tx.QueryRow(ctx, `
			INSERT INTO lab.environments AS e (id, name, project_id, profile, state, ttl_seconds, expires_at, created_by,
			                                   created_at, updated_at, state_since)
			VALUES ($1::text::uuid, $2, $3::text::uuid, $4, 'REQUESTED', $5, $6, $7, $8, $8, $8)
			RETURNING `+envColumns,
			s.opts.NewID(), in.Name, in.ProjectID, in.Profile, in.TTLSeconds, now.Add(time.Duration(in.TTLSeconds)*time.Second),
			actor.Label(), now))
		var pg *pgconn.PgError
		if errors.As(err, &pg) && pg.Code == "23505" {
			return ErrNameTaken
		}
		if err != nil {
			return fmt.Errorf("create environment: %w", err)
		}
		evt, eerr := s.opts.Encoder.EnvironmentChanged(out.Environment, "", actor.Label(), now)
		if err := s.emit(ctx, tx, evt, eerr); err != nil {
			return err
		}
		return s.appendAudit(ctx, tx, actor, "lab.environments.create", "environment", out.ID, out.ProjectID,
			map[string]string{"name": out.Name, "profile": out.Profile, "ttl_seconds": fmt.Sprint(out.TTLSeconds)})
	})
	return out.Environment, err
}

// GetEnvironment returns one environment.
func (s *Postgres) GetEnvironment(ctx context.Context, id string) (domain.Environment, error) {
	e, err := scanEnv(s.pool.QueryRow(ctx, `SELECT `+envColumns+` FROM lab.environments e WHERE e.id = $1::text::uuid`, id))
	return e.Environment, err
}

func collectEnvs(rows pgx.Rows, err error) ([]envRow, error) {
	if err != nil {
		return nil, fmt.Errorf("query environments: %w", err)
	}
	defer rows.Close()
	var out []envRow
	for rows.Next() {
		e, err := scanEnv(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ListEnvironments returns active environments, and ended ones when asked.
func (s *Postgres) ListEnvironments(ctx context.Context, includeEnded bool) ([]domain.Environment, error) {
	rows, err := collectEnvs(s.pool.Query(ctx, `SELECT `+envColumns+` FROM lab.environments e
		WHERE $1 OR e.ended_at IS NULL ORDER BY e.created_at DESC LIMIT 200`, includeEnded))
	if err != nil {
		return nil, err
	}
	out := make([]domain.Environment, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.Environment)
	}
	return out, nil
}

// ActiveEnvironments returns environments the controller must work on.
func (s *Postgres) ActiveEnvironments(ctx context.Context) ([]Environment, error) {
	return collectEnvs(s.pool.Query(ctx, `SELECT `+envColumns+` FROM lab.environments e
		WHERE e.ended_at IS NULL ORDER BY e.created_at`))
}

// UsedCIDRs returns the ranges live environments hold.
func (s *Postgres) UsedCIDRs(ctx context.Context) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT cidr::text FROM lab.environments WHERE ended_at IS NULL AND cidr IS NOT NULL`)
	if err != nil {
		return nil, fmt.Errorf("used ranges: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// Transition is a controller step on one environment.
type Transition struct {
	ExpectState string // the state the controller read; the step is dropped if it changed
	Env         Environment
	Actor       domain.Actor
	Action      string            // audit action when the state changes
	Details     map[string]string // audit details
}

// ErrStale means another actor changed the environment first.
var ErrStale = errors.New("environment changed concurrently")

// Apply saves a controller step. State changes are audited and emitted.
func (s *Postgres) Apply(ctx context.Context, t Transition) (domain.Environment, error) {
	var out envRow
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		cur, err := scanEnv(tx.QueryRow(ctx, `SELECT `+envColumns+` FROM lab.environments e WHERE e.id = $1::text::uuid FOR UPDATE`, t.Env.ID))
		if err != nil {
			return err
		}
		if cur.State != t.ExpectState {
			return ErrStale
		}
		now := s.now()
		e := t.Env
		since := cur.StateSince
		if e.State != cur.State {
			since = now
		}
		var ended any
		if !domain.Active(e.State) {
			ended = now
		}
		workloads, _ := json.Marshal(e.Workloads)
		iso, _ := json.Marshal(e.Isolation)
		var network, cidr any
		if e.NetworkID != "" {
			network = e.NetworkID
		}
		if e.CIDR != "" {
			cidr = e.CIDR
		}
		out, err = scanEnv(tx.QueryRow(ctx, `
			UPDATE lab.environments e SET state = $2, status_message = $3, network_id = $4::text::uuid, network_name = $5,
			       cidr = $6::cidr, workloads = $7, isolation = $8, updated_at = $9, state_since = $10, ended_at = $11,
			       failure = $12
			WHERE e.id = $1::text::uuid RETURNING `+envColumns,
			e.ID, e.State, truncate(e.StatusMessage, 1000), network, e.NetworkName, cidr, workloads, iso, now, since, ended,
			truncate(e.Failure, 1000)))
		var pg *pgconn.PgError
		if errors.As(err, &pg) && pg.Code == "23505" {
			return fmt.Errorf("range %s is held by another environment: %w", e.CIDR, ErrStale)
		}
		if err != nil {
			return fmt.Errorf("update environment: %w", err)
		}
		if out.State == cur.State {
			return nil
		}
		evt, eerr := s.opts.Encoder.EnvironmentChanged(out.Environment, cur.State, t.Actor.Label(), now)
		if err := s.emit(ctx, tx, evt, eerr); err != nil {
			return err
		}
		details := map[string]string{"from": cur.State, "to": out.State, "message": truncate(out.StatusMessage, 300)}
		for k, v := range t.Details {
			details[k] = v
		}
		action := t.Action
		if action == "" {
			action = "lab.environments." + strings.ToLower(out.State)
		}
		return s.appendAudit(ctx, tx, t.Actor, action, "environment", out.ID, out.ProjectID, details)
	})
	return out.Environment, err
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// RequestDestroy asks the controller to tear an environment down now.
func (s *Postgres) RequestDestroy(ctx context.Context, id string, actor domain.Actor) (domain.Environment, error) {
	var out envRow
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		cur, err := scanEnv(tx.QueryRow(ctx, `SELECT `+envColumns+` FROM lab.environments e WHERE e.id = $1::text::uuid FOR UPDATE`, id))
		if err != nil {
			return err
		}
		if !domain.Active(cur.State) || cur.State == domain.EnvDestroying {
			return domain.ErrInvalidState
		}
		now := s.now()
		out, err = scanEnv(tx.QueryRow(ctx, `UPDATE lab.environments e SET state = 'DESTROYING', status_message = $2,
			updated_at = $3, state_since = $3 WHERE e.id = $1::text::uuid RETURNING `+envColumns, id, "destroy requested by "+actor.Label(), now))
		if err != nil {
			return err
		}
		evt, eerr := s.opts.Encoder.EnvironmentChanged(out.Environment, cur.State, actor.Label(), now)
		if err := s.emit(ctx, tx, evt, eerr); err != nil {
			return err
		}
		return s.appendAudit(ctx, tx, actor, "lab.environments.destroy", "environment", id, out.ProjectID,
			map[string]string{"name": out.Name, "from": cur.State})
	})
	return out.Environment, err
}
