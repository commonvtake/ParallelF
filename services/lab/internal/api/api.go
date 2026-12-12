// Package api serves pf-labd's user API under /api/v1/lab.
package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/commonvtake/parallelf/pkg/auditlog"
	"github.com/commonvtake/parallelf/pkg/authn"
	"github.com/commonvtake/parallelf/pkg/authz"
	"github.com/commonvtake/parallelf/pkg/httpx"
	"github.com/commonvtake/parallelf/pkg/ids"
	"github.com/commonvtake/parallelf/services/lab/internal/clients"
	"github.com/commonvtake/parallelf/services/lab/internal/domain"
	"github.com/commonvtake/parallelf/services/lab/internal/targets"
)

// Store is the persistence the API needs.
type Store interface {
	CreateEnvironment(ctx context.Context, in domain.EnvironmentInput, actor domain.Actor) (domain.Environment, error)
	GetEnvironment(ctx context.Context, id string) (domain.Environment, error)
	ListEnvironments(ctx context.Context, includeEnded bool) ([]domain.Environment, error)
	RequestDestroy(ctx context.Context, id string, actor domain.Actor) (domain.Environment, error)

	CreateExperiment(ctx context.Context, in domain.ExperimentInput, targetSHA256 string, actor domain.Actor) (domain.Experiment, error)
	GetExperiment(ctx context.Context, id string) (domain.Experiment, error)
	ListExperiments(ctx context.Context) ([]domain.Experiment, error)
	UpdateExperiment(ctx context.Context, id string, u domain.ExperimentUpdate, actor domain.Actor) (domain.Experiment, error)

	CreateFinding(ctx context.Context, experimentID string, in domain.FindingInput, actor domain.Actor) (domain.Finding, error)
	ListFindings(ctx context.Context, experimentID string) ([]domain.Finding, error)
	AdvanceFinding(ctx context.Context, id string, u domain.FindingUpdate, actor domain.Actor) (domain.Finding, error)

	ListAudit(ctx context.Context, f auditlog.Filter) ([]auditlog.View, error)
	VerifyAudit(ctx context.Context) (auditlog.Verification, error)
}

// Sensors reports NetGuard sensor health.
type Sensors interface {
	Sensors(ctx context.Context) ([]clients.Sensor, error)
}

// API serves the routes.
type API struct {
	store   Store
	sensors Sensors
	targets []targets.Target
	logger  *slog.Logger
	isTaken func(error) bool
}

// New returns an API. isTaken recognises the store's duplicate-name error.
func New(s Store, sensors Sensors, catalogue []targets.Target, isTaken func(error) bool, logger *slog.Logger) *API {
	if catalogue == nil {
		catalogue = []targets.Target{}
	}
	return &API{store: s, sensors: sensors, targets: catalogue, isTaken: isTaken, logger: logger}
}

// Register mounts the routes. authenticate must be authn.Require.
func (a *API) Register(mux *http.ServeMux, authenticate httpx.Middleware) {
	handle := func(pattern, permission string, h http.HandlerFunc) {
		mux.Handle(pattern, httpx.Chain(h, authenticate, authz.Require(permission)))
	}
	const base = "/api/v1/lab"
	handle("GET "+base+"/targets", authz.LabResourcesRead, a.listTargets)
	handle("GET "+base+"/environments", authz.LabResourcesRead, a.listEnvironments)
	handle("POST "+base+"/environments", authz.LabEnvironmentsManage, a.createEnvironment)
	handle("GET "+base+"/environments/{id}", authz.LabResourcesRead, a.getEnvironment)
	handle("DELETE "+base+"/environments/{id}", authz.LabEnvironmentsManage, a.destroyEnvironment)
	handle("GET "+base+"/experiments", authz.LabResourcesRead, a.listExperiments)
	handle("POST "+base+"/experiments", authz.LabFindingsManage, a.createExperiment)
	handle("GET "+base+"/experiments/{id}", authz.LabResourcesRead, a.getExperiment)
	handle("PATCH "+base+"/experiments/{id}", authz.LabFindingsManage, a.updateExperiment)
	handle("POST "+base+"/experiments/{id}/findings", authz.LabFindingsManage, a.createFinding)
	handle("GET "+base+"/findings", authz.LabResourcesRead, a.listFindings)
	handle("PATCH "+base+"/findings/{id}", authz.LabFindingsManage, a.advanceFinding)
	handle("GET "+base+"/audit", authz.LabAuditRead, a.listAudit)
	handle("GET "+base+"/audit/verify", authz.LabAuditRead, a.verifyAudit)
}

// List is the envelope of collection responses.
type List[T any] struct {
	Items []T `json:"items"`
}

func list[T any](items []T) List[T] {
	if items == nil {
		items = []T{}
	}
	return List[T]{Items: items}
}

func actor(r *http.Request) domain.Actor {
	p, _ := authn.PrincipalFrom(r.Context())
	if p == nil {
		return domain.Actor{Type: "user"}
	}
	return domain.Actor{Type: "user", ID: p.Subject, Name: p.Username, RequestID: httpx.RequestIDFrom(r.Context())}
}

func pathID(w http.ResponseWriter, r *http.Request, what string) (string, bool) {
	id := r.PathValue("id")
	if !ids.IsUUID(id) {
		httpx.WriteProblem(w, r, httpx.NotFound("No "+what+" has this id."))
		return "", false
	}
	return id, true
}

func (a *API) fail(w http.ResponseWriter, r *http.Request, err error) {
	var v *domain.ValidationError
	switch {
	case errors.As(err, &v):
		errs := make([]httpx.FieldError, 0, len(v.Errors))
		for _, e := range v.Errors {
			errs = append(errs, httpx.FieldError{Field: e.Field, Code: e.Code, Message: e.Message})
		}
		httpx.WriteProblem(w, r, httpx.Unprocessable("The request is not valid.", errs...))
	case errors.Is(err, domain.ErrNotFound):
		httpx.WriteProblem(w, r, httpx.NotFound("No such resource."))
	case errors.Is(err, domain.ErrInvalidState):
		httpx.WriteProblem(w, r, httpx.Conflict("The resource's current state does not allow this operation."))
	case a.isTaken != nil && a.isTaken(err):
		httpx.WriteProblem(w, r, httpx.Conflict("An active environment already has this name."))
	default:
		a.logger.ErrorContext(r.Context(), "request failed", slog.String("error", err.Error()))
		httpx.WriteProblem(w, r, httpx.Internal())
	}
}

func (a *API) listTargets(w http.ResponseWriter, _ *http.Request) {
	httpx.WriteJSON(w, http.StatusOK, list(a.targets))
}

func (a *API) target(id string) (targets.Target, bool) {
	for _, t := range a.targets {
		if t.ID == id {
			return t, true
		}
	}
	return targets.Target{}, false
}

// --- Environments ---------------------------------------------------------------

func (a *API) listEnvironments(w http.ResponseWriter, r *http.Request) {
	envs, err := a.store.ListEnvironments(r.Context(), r.URL.Query().Get("include") == "ended")
	if err != nil {
		a.fail(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, list(envs))
}

func (a *API) createEnvironment(w http.ResponseWriter, r *http.Request) {
	var in domain.EnvironmentInput
	if p := httpx.DecodeJSON(r, &in); p != nil {
		httpx.WriteProblem(w, r, *p)
		return
	}
	if err := domain.ValidateEnvironment(&in); err != nil {
		a.fail(w, r, err)
		return
	}
	// Lab networks must be monitored: refuse at once when no sensor is
	// healthy (the controller checks again before provisioning).
	sensors, err := a.sensors.Sensors(r.Context())
	if err != nil {
		a.logger.WarnContext(r.Context(), "sensor health unavailable", slog.String("error", err.Error()))
		httpx.WriteProblem(w, r, httpx.NewProblem("lab-sensor-unhealthy", http.StatusConflict, "Lab sensor unavailable",
			"NetGuard could not be asked for sensor health, so no lab environment can start. Check pf-netguardd."))
		return
	}
	if _, ok := clients.Healthy(sensors); !ok {
		httpx.WriteProblem(w, r, httpx.NewProblem("lab-sensor-unhealthy", http.StatusConflict, "Lab sensor unhealthy",
			"No NetGuard sensor is reporting without errors. Lab networks must be monitored: start pf-ng-sensor (make ng-sensor-install) and retry."))
		return
	}
	env, err := a.store.CreateEnvironment(r.Context(), in, actor(r))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	w.Header().Set("Location", "/api/v1/lab/environments/"+env.ID)
	httpx.WriteJSON(w, http.StatusAccepted, env)
}

func (a *API) getEnvironment(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "environment")
	if !ok {
		return
	}
	env, err := a.store.GetEnvironment(r.Context(), id)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, env)
}

func (a *API) destroyEnvironment(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "environment")
	if !ok {
		return
	}
	env, err := a.store.GetEnvironment(r.Context(), id)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if r.URL.Query().Get("confirm") != env.Name {
		httpx.WriteProblem(w, r, httpx.NewProblem("confirmation-required", http.StatusPreconditionRequired, "Confirmation required",
			"Destroying an environment deletes its VMs and network. Repeat its name in the confirm query parameter: ?confirm="+env.Name))
		return
	}
	env, err = a.store.RequestDestroy(r.Context(), id, actor(r))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusAccepted, env)
}

// --- Experiments and findings ---------------------------------------------------------

func (a *API) listExperiments(w http.ResponseWriter, r *http.Request) {
	xs, err := a.store.ListExperiments(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, list(xs))
}

func (a *API) createExperiment(w http.ResponseWriter, r *http.Request) {
	var in domain.ExperimentInput
	if p := httpx.DecodeJSON(r, &in); p != nil {
		httpx.WriteProblem(w, r, *p)
		return
	}
	if err := domain.ValidateExperiment(in); err != nil {
		a.fail(w, r, err)
		return
	}
	sha := ""
	if in.TargetID != "" {
		t, ok := a.target(in.TargetID)
		if !ok {
			httpx.WriteProblem(w, r, httpx.Unprocessable("The request is not valid.",
				httpx.FieldError{Field: "target_id", Code: "not_found", Message: "No such target in the catalogue."}))
			return
		}
		sha = t.VulnSHA256
	}
	x, err := a.store.CreateExperiment(r.Context(), in, sha, actor(r))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, x)
}

// ExperimentDetail is an experiment with its findings.
type ExperimentDetail struct {
	domain.Experiment
	Findings []domain.Finding `json:"findings"`
}

func (a *API) getExperiment(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "experiment")
	if !ok {
		return
	}
	x, err := a.store.GetExperiment(r.Context(), id)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	fs, err := a.store.ListFindings(r.Context(), id)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, ExperimentDetail{Experiment: x, Findings: list(fs).Items})
}

func (a *API) updateExperiment(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "experiment")
	if !ok {
		return
	}
	var u domain.ExperimentUpdate
	if p := httpx.DecodeJSON(r, &u); p != nil {
		httpx.WriteProblem(w, r, *p)
		return
	}
	if err := domain.ValidateExperimentUpdate(u); err != nil {
		a.fail(w, r, err)
		return
	}
	x, err := a.store.UpdateExperiment(r.Context(), id, u, actor(r))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, x)
}

func (a *API) createFinding(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "experiment")
	if !ok {
		return
	}
	var in domain.FindingInput
	if p := httpx.DecodeJSON(r, &in); p != nil {
		httpx.WriteProblem(w, r, *p)
		return
	}
	if err := domain.ValidateFinding(in); err != nil {
		a.fail(w, r, err)
		return
	}
	f, err := a.store.CreateFinding(r.Context(), id, in, actor(r))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, f)
}

func (a *API) listFindings(w http.ResponseWriter, r *http.Request) {
	fs, err := a.store.ListFindings(r.Context(), "")
	if err != nil {
		a.fail(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, list(fs))
}

func (a *API) advanceFinding(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "finding")
	if !ok {
		return
	}
	var u domain.FindingUpdate
	if p := httpx.DecodeJSON(r, &u); p != nil {
		httpx.WriteProblem(w, r, *p)
		return
	}
	f, err := a.store.AdvanceFinding(r.Context(), id, u, actor(r))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, f)
}

// --- Audit ----------------------------------------------------------------------------

// AuditPage is a page of audit entries.
type AuditPage struct {
	Items      []auditlog.View `json:"items"`
	NextBefore int64           `json:"next_before,omitempty"`
}

func (a *API) listAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := auditlog.Filter{ResourceType: q.Get("resource_type"), ResourceID: q.Get("resource_id"), Limit: 50}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 500 {
			httpx.WriteProblem(w, r, httpx.Unprocessable("The request is not valid.", httpx.FieldError{Field: "limit", Code: "range", Message: "1 to 500."}))
			return
		}
		f.Limit = n
	}
	if v := q.Get("before"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 1 {
			httpx.WriteProblem(w, r, httpx.Unprocessable("The request is not valid.", httpx.FieldError{Field: "before", Code: "format", Message: "A sequence number."}))
			return
		}
		f.BeforeSeq = n
	}
	entries, err := a.store.ListAudit(r.Context(), f)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	page := AuditPage{Items: entries}
	if page.Items == nil {
		page.Items = []auditlog.View{}
	}
	if len(entries) == f.Limit && entries[len(entries)-1].Seq > 1 {
		page.NextBefore = entries[len(entries)-1].Seq
	}
	httpx.WriteJSON(w, http.StatusOK, page)
}

func (a *API) verifyAudit(w http.ResponseWriter, r *http.Request) {
	v, err := a.store.VerifyAudit(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, v)
}
