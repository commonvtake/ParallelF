package api

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/commonvtake/parallelf/pkg/authn"
	"github.com/commonvtake/parallelf/pkg/httpx"
	"github.com/commonvtake/parallelf/services/lab/internal/clients"
	"github.com/commonvtake/parallelf/services/lab/internal/domain"
	"github.com/commonvtake/parallelf/services/lab/internal/targets"
)

const (
	projectID = "01900000-0000-7000-8000-000000000001"
	envID     = "01900000-0000-7000-8000-0000000000e1"
)

type verifier struct{}

func (verifier) Verify(_ context.Context, token string) (*authn.Principal, error) {
	switch token {
	case "owner", "viewer", "analyst", "lab-researcher":
		return &authn.Principal{Subject: "sub-" + token, Username: token, Roles: []string{token}}, nil
	}
	return nil, authn.ErrInvalidToken
}

type fakeStore struct {
	Store
	created   domain.EnvironmentInput
	destroyed bool
	expSHA    string
}

func (f *fakeStore) CreateEnvironment(_ context.Context, in domain.EnvironmentInput, _ domain.Actor) (domain.Environment, error) {
	f.created = in
	return domain.Environment{ID: envID, Name: in.Name, State: domain.EnvRequested}, nil
}

func (f *fakeStore) GetEnvironment(_ context.Context, id string) (domain.Environment, error) {
	if id != envID {
		return domain.Environment{}, domain.ErrNotFound
	}
	return domain.Environment{ID: envID, Name: "probe-1", State: domain.EnvReady}, nil
}

func (f *fakeStore) RequestDestroy(context.Context, string, domain.Actor) (domain.Environment, error) {
	f.destroyed = true
	return domain.Environment{ID: envID, Name: "probe-1", State: domain.EnvDestroying}, nil
}

func (f *fakeStore) ListEnvironments(context.Context, bool) ([]domain.Environment, error) {
	return nil, nil
}

func (f *fakeStore) CreateExperiment(_ context.Context, in domain.ExperimentInput, sha string, _ domain.Actor) (domain.Experiment, error) {
	f.expSHA = sha
	return domain.Experiment{ID: "x", Title: in.Title, TargetSHA256: sha}, nil
}

type sensors struct{ healthy bool }

func (s sensors) Sensors(context.Context) ([]clients.Sensor, error) {
	if s.healthy {
		return []clients.Sensor{{Status: "reporting"}}, nil
	}
	return []clients.Sensor{{Status: "silent"}}, nil
}

func server(f *fakeStore, healthy bool) http.Handler {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	cat := []targets.Target{{ID: "vt-01-stack", VulnSHA256: strings.Repeat("a", 64)}}
	a := New(f, sensors{healthy}, cat, func(error) bool { return false }, logger)
	mux := http.NewServeMux()
	a.Register(mux, authn.Require(verifier{}, logger))
	return httpx.Chain(mux, httpx.RequestID())
}

func call(h http.Handler, method, path, token, body string) (*httptest.ResponseRecorder, map[string]any) {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec, out
}

func TestEnvironmentsNeedPermissionAndAHealthySensor(t *testing.T) {
	body := `{"name":"probe-1","project_id":"` + projectID + `","ttl_seconds":600}`
	f := &fakeStore{}
	h := server(f, true)
	if rec, _ := call(h, "POST", "/api/v1/lab/environments", "viewer", body); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer: %d", rec.Code)
	}
	if rec, _ := call(h, "POST", "/api/v1/lab/environments", "analyst", body); rec.Code != http.StatusForbidden {
		t.Fatalf("analyst: %d", rec.Code)
	}
	if rec, _ := call(h, "POST", "/api/v1/lab/environments", "lab-researcher", body); rec.Code != http.StatusAccepted || f.created.Profile != "isolated-vm" {
		t.Fatalf("researcher: %d %+v", rec.Code, f.created)
	}
	if rec, _ := call(h, "GET", "/api/v1/lab/environments", "viewer", ""); rec.Code != http.StatusOK {
		t.Fatalf("viewer reads: %d", rec.Code)
	}

	rec, out := call(server(&fakeStore{}, false), "POST", "/api/v1/lab/environments", "owner", body)
	if rec.Code != http.StatusConflict || !strings.HasSuffix(out["type"].(string), "/lab-sensor-unhealthy") {
		t.Fatalf("unhealthy sensor: %d %v", rec.Code, out)
	}
	if rec, _ := call(h, "POST", "/api/v1/lab/environments", "owner", `{"name":"x","project_id":"p","ttl_seconds":99999}`); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid: %d", rec.Code)
	}
}

func TestDestroyNeedsConfirmation(t *testing.T) {
	f := &fakeStore{}
	h := server(f, true)
	if rec, _ := call(h, "DELETE", "/api/v1/lab/environments/"+envID, "owner", ""); rec.Code != http.StatusPreconditionRequired || f.destroyed {
		t.Fatalf("unconfirmed: %d", rec.Code)
	}
	if rec, _ := call(h, "DELETE", "/api/v1/lab/environments/"+envID+"?confirm=probe-1", "owner", ""); rec.Code != http.StatusAccepted || !f.destroyed {
		t.Fatalf("confirmed: %d", rec.Code)
	}
}

func TestExperimentsPinTheTargetSources(t *testing.T) {
	f := &fakeStore{}
	h := server(f, true)
	body := `{"title":"Canary vs vt-01","target_id":"vt-01-stack","technique":"mitigation-test",
		"hypothesis":"A canary stops the overflow.","method":"Run the hardened build with the trigger."}`
	if rec, _ := call(h, "POST", "/api/v1/lab/experiments", "lab-researcher", body); rec.Code != http.StatusCreated || f.expSHA != strings.Repeat("a", 64) {
		t.Fatalf("%d %q", rec.Code, f.expSHA)
	}
	unknown := strings.Replace(body, "vt-01-stack", "vt-99-nope", 1)
	if rec, _ := call(h, "POST", "/api/v1/lab/experiments", "lab-researcher", unknown); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unknown target: %d", rec.Code)
	}
	if rec, _ := call(h, "GET", "/api/v1/lab/audit", "viewer", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer audit: %d", rec.Code)
	}
}
