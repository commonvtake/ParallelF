package store

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/commonvtake/parallelf/services/lab/internal/domain"
)

// --- Experiments ------------------------------------------------------------------------

const expColumns = `x.id::text, x.title, COALESCE(x.environment_id::text, ''), x.target_id, x.target_sha256, x.technique,
	x.hypothesis, x.method, x.observations, x.result, x.status, x.created_by, x.created_at, x.updated_at,
	(SELECT count(*) FROM lab.findings f WHERE f.experiment_id = x.id)`

func scanExp(row pgx.Row) (domain.Experiment, error) {
	var x domain.Experiment
	err := row.Scan(&x.ID, &x.Title, &x.EnvironmentID, &x.TargetID, &x.TargetSHA256, &x.Technique, &x.Hypothesis, &x.Method,
		&x.Observations, &x.Result, &x.Status, &x.CreatedBy, &x.CreatedAt, &x.UpdatedAt, &x.FindingCount)
	if errors.Is(err, pgx.ErrNoRows) {
		return x, domain.ErrNotFound
	}
	if err != nil {
		return x, fmt.Errorf("scan experiment: %w", err)
	}
	x.CreatedAt, x.UpdatedAt = x.CreatedAt.UTC(), x.UpdatedAt.UTC()
	return x, nil
}

// CreateExperiment records a new experiment. targetSHA256 pins the
// target's vulnerable sources when the experiment names a target.
func (s *Postgres) CreateExperiment(ctx context.Context, in domain.ExperimentInput, targetSHA256 string, actor domain.Actor) (domain.Experiment, error) {
	var x domain.Experiment
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		var env any
		if in.EnvironmentID != "" {
			var exists bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM lab.environments WHERE id = $1::text::uuid)`, in.EnvironmentID).Scan(&exists); err != nil {
				return err
			}
			if !exists {
				return &domain.ValidationError{Errors: []domain.FieldError{{Field: "environment_id", Code: "not_found", Message: "No such environment."}}}
			}
			env = in.EnvironmentID
		}
		now := s.now()
		var err error
		x, err = scanExp(tx.QueryRow(ctx, `
			INSERT INTO lab.experiments AS x (id, title, environment_id, target_id, target_sha256, technique, hypothesis, method,
			                                  created_by, created_at, updated_at)
			VALUES ($1::text::uuid, $2, $3::text::uuid, $4, $5, $6, $7, $8, $9, $10, $10) RETURNING `+expColumns,
			s.opts.NewID(), strings.TrimSpace(in.Title), env, in.TargetID, targetSHA256, in.Technique,
			strings.TrimSpace(in.Hypothesis), strings.TrimSpace(in.Method), actor.Label(), now))
		if err != nil {
			return fmt.Errorf("create experiment: %w", err)
		}
		return s.appendAudit(ctx, tx, actor, "lab.experiments.create", "experiment", x.ID, "",
			map[string]string{"title": x.Title, "target": x.TargetID, "target_sha256": targetSHA256, "technique": x.Technique})
	})
	return x, err
}

// GetExperiment returns one experiment.
func (s *Postgres) GetExperiment(ctx context.Context, id string) (domain.Experiment, error) {
	return scanExp(s.pool.QueryRow(ctx, `SELECT `+expColumns+` FROM lab.experiments x WHERE x.id = $1::text::uuid`, id))
}

// ListExperiments returns experiments, newest first.
func (s *Postgres) ListExperiments(ctx context.Context) ([]domain.Experiment, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+expColumns+` FROM lab.experiments x ORDER BY x.created_at DESC LIMIT 500`)
	if err != nil {
		return nil, fmt.Errorf("list experiments: %w", err)
	}
	defer rows.Close()
	out := []domain.Experiment{}
	for rows.Next() {
		x, err := scanExp(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// UpdateExperiment records observations or concludes an experiment.
func (s *Postgres) UpdateExperiment(ctx context.Context, id string, u domain.ExperimentUpdate, actor domain.Actor) (domain.Experiment, error) {
	var x domain.Experiment
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		cur, err := scanExp(tx.QueryRow(ctx, `SELECT `+expColumns+` FROM lab.experiments x WHERE x.id = $1::text::uuid FOR UPDATE`, id))
		if err != nil {
			return err
		}
		if cur.Status == domain.ExperimentConcluded {
			return domain.ErrInvalidState
		}
		obs, result, status := cur.Observations, cur.Result, cur.Status
		if u.Observations != nil {
			obs = *u.Observations
		}
		if u.Result != nil {
			result = *u.Result
		}
		if u.Status != "" {
			status = u.Status
		}
		x, err = scanExp(tx.QueryRow(ctx, `UPDATE lab.experiments x SET observations = $2, result = $3, status = $4, updated_at = $5
			WHERE x.id = $1::text::uuid RETURNING `+expColumns, id, obs, result, status, s.now()))
		if err != nil {
			return fmt.Errorf("update experiment: %w", err)
		}
		return s.appendAudit(ctx, tx, actor, "lab.experiments.update", "experiment", id, "", map[string]string{"status": status})
	})
	return x, err
}

// --- Findings ---------------------------------------------------------------------------

const findingColumns = `f.id::text, f.experiment_id::text, f.title, f.cwe, f.severity, f.cvss_vector, f.description, f.mitigation,
	f.verification, f.status, f.created_by, f.created_at, f.updated_at`

func scanFinding(row pgx.Row) (domain.Finding, error) {
	var f domain.Finding
	err := row.Scan(&f.ID, &f.ExperimentID, &f.Title, &f.CWE, &f.Severity, &f.CVSSVector, &f.Description, &f.Mitigation,
		&f.Verification, &f.Status, &f.CreatedBy, &f.CreatedAt, &f.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return f, domain.ErrNotFound
	}
	if err != nil {
		return f, fmt.Errorf("scan finding: %w", err)
	}
	f.CreatedAt, f.UpdatedAt = f.CreatedAt.UTC(), f.UpdatedAt.UTC()
	return f, nil
}

// CreateFinding records a finding of an experiment.
func (s *Postgres) CreateFinding(ctx context.Context, experimentID string, in domain.FindingInput, actor domain.Actor) (domain.Finding, error) {
	var f domain.Finding
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		if _, err := scanExp(tx.QueryRow(ctx, `SELECT `+expColumns+` FROM lab.experiments x WHERE x.id = $1::text::uuid`, experimentID)); err != nil {
			return err
		}
		now := s.now()
		var err error
		f, err = scanFinding(tx.QueryRow(ctx, `
			INSERT INTO lab.findings AS f (id, experiment_id, title, cwe, severity, cvss_vector, description, mitigation,
			                               created_by, created_at, updated_at)
			VALUES ($1::text::uuid, $2::text::uuid, $3, $4, $5, $6, $7, $8, $9, $10, $10) RETURNING `+findingColumns,
			s.opts.NewID(), experimentID, strings.TrimSpace(in.Title), in.CWE, in.Severity, in.CVSSVector,
			strings.TrimSpace(in.Description), strings.TrimSpace(in.Mitigation), actor.Label(), now))
		if err != nil {
			return fmt.Errorf("create finding: %w", err)
		}
		evt, eerr := s.opts.Encoder.FindingChanged(f, "", actor.Label(), now)
		if err := s.emit(ctx, tx, evt, eerr); err != nil {
			return err
		}
		return s.appendAudit(ctx, tx, actor, "lab.findings.create", "finding", f.ID, "",
			map[string]string{"experiment_id": experimentID, "title": f.Title, "cwe": f.CWE, "severity": f.Severity})
	})
	return f, err
}

// GetFinding returns one finding.
func (s *Postgres) GetFinding(ctx context.Context, id string) (domain.Finding, error) {
	return scanFinding(s.pool.QueryRow(ctx, `SELECT `+findingColumns+` FROM lab.findings f WHERE f.id = $1::text::uuid`, id))
}

// ListFindings returns findings, newest first, optionally of one experiment.
func (s *Postgres) ListFindings(ctx context.Context, experimentID string) ([]domain.Finding, error) {
	var exp any
	if experimentID != "" {
		exp = experimentID
	}
	rows, err := s.pool.Query(ctx, `SELECT `+findingColumns+` FROM lab.findings f
		WHERE ($1::text IS NULL OR f.experiment_id = $1::text::uuid) ORDER BY f.created_at DESC LIMIT 500`, exp)
	if err != nil {
		return nil, fmt.Errorf("list findings: %w", err)
	}
	defer rows.Close()
	out := []domain.Finding{}
	for rows.Next() {
		f, err := scanFinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// AdvanceFinding moves a finding to mitigated or verified.
func (s *Postgres) AdvanceFinding(ctx context.Context, id string, u domain.FindingUpdate, actor domain.Actor) (domain.Finding, error) {
	var f domain.Finding
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		cur, err := scanFinding(tx.QueryRow(ctx, `SELECT `+findingColumns+` FROM lab.findings f WHERE f.id = $1::text::uuid FOR UPDATE`, id))
		if err != nil {
			return err
		}
		if err := domain.ValidateFindingUpdate(u, cur); err != nil {
			return err
		}
		mitigation := cur.Mitigation
		if strings.TrimSpace(u.Mitigation) != "" {
			mitigation = strings.TrimSpace(u.Mitigation)
		}
		verification := cur.Verification
		if strings.TrimSpace(u.Verification) != "" {
			verification = strings.TrimSpace(u.Verification)
		}
		now := s.now()
		f, err = scanFinding(tx.QueryRow(ctx, `UPDATE lab.findings f SET status = $2, mitigation = $3, verification = $4, updated_at = $5
			WHERE f.id = $1::text::uuid RETURNING `+findingColumns, id, u.Status, mitigation, verification, now))
		if err != nil {
			return fmt.Errorf("advance finding: %w", err)
		}
		evt, eerr := s.opts.Encoder.FindingChanged(f, cur.Status, actor.Label(), now)
		if err := s.emit(ctx, tx, evt, eerr); err != nil {
			return err
		}
		return s.appendAudit(ctx, tx, actor, "lab.findings."+f.Status, "finding", id, "",
			map[string]string{"from": cur.Status, "to": f.Status, "verification": verification})
	})
	return f, err
}
