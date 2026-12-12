// Package events encodes pf-labd domain events (parallelf.lab.v1).
package events

import (
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	labv1 "github.com/commonvtake/parallelf/gen/go/parallelf/lab/v1"
	"github.com/commonvtake/parallelf/pkg/outbox"
	"github.com/commonvtake/parallelf/services/lab/internal/domain"
)

// Source is the CloudEvents source of pf-labd events.
const Source = "/parallelf/lab/pf-labd"

// Subjects.
const (
	SubjectEnvironmentChanged = "pf.lab.evt.environment.changed"
	SubjectFindingChanged     = "pf.lab.evt.finding.changed"
)

// Encoder implements store.Encoder.
type Encoder struct{ enc *outbox.Encoder }

// NewEncoder returns an encoder.
func NewEncoder(newID func() string, now func() time.Time) *Encoder {
	return &Encoder{enc: outbox.NewEncoder(Source, newID, now)}
}

// EnvironmentChanged implements store.Encoder.
func (e *Encoder) EnvironmentChanged(env domain.Environment, from, actor string, at time.Time) (outbox.Event, error) {
	return e.enc.Encode(SubjectEnvironmentChanged, "environment/"+env.ID, env.ProjectID, &labv1.EnvironmentChanged{
		EnvironmentId: env.ID, Name: env.Name, ProjectId: env.ProjectID, PreviousState: from, State: env.State,
		IsolationStatus: env.Isolation.Status, NetworkId: env.NetworkID, Cidr: env.CIDR, Actor: actor,
		Message: env.StatusMessage, ChangedAt: timestamppb.New(at),
	})
}

// FindingChanged implements store.Encoder.
func (e *Encoder) FindingChanged(f domain.Finding, from, actor string, at time.Time) (outbox.Event, error) {
	return e.enc.Encode(SubjectFindingChanged, "finding/"+f.ID, "", &labv1.FindingChanged{
		FindingId: f.ID, ExperimentId: f.ExperimentID, Title: f.Title, Cwe: f.CWE, Severity: f.Severity,
		PreviousStatus: from, Status: f.Status, Actor: actor, ChangedAt: timestamppb.New(at),
	})
}
