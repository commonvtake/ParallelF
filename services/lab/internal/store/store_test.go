package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/commonvtake/parallelf/pkg/ids"
	"github.com/commonvtake/parallelf/services/lab/internal/domain"
	"github.com/commonvtake/parallelf/services/lab/internal/events"
	"github.com/commonvtake/parallelf/services/lab/internal/isolation"
)

var researcher = domain.Actor{Type: "user", ID: "sub-r", Name: "researcher"}

func open(t *testing.T) *Postgres {
	t.Helper()
	url := os.Getenv("PF_TEST_LAB_DATABASE_URL")
	if url == "" {
		t.Skip("PF_TEST_LAB_DATABASE_URL is not set; skipping PostgreSQL integration test")
	}
	s, err := Open(context.Background(), url, Options{Encoder: events.NewEncoder(ids.NewV7, time.Now), NewID: ids.NewV7, Now: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

func name() string { return fmt.Sprintf("t%d", time.Now().UnixNano()%1_000_000_000) }

func TestEnvironmentLifecycle(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	n := name()
	env, err := s.CreateEnvironment(ctx, domain.EnvironmentInput{Name: n, ProjectID: ids.NewV7(), Profile: "isolated-vm", TTLSeconds: 600}, researcher)
	if err != nil || env.State != domain.EnvRequested || env.ExpiresAt.Sub(env.CreatedAt) != 10*time.Minute {
		t.Fatalf("%+v %v", env, err)
	}
	if _, err := s.CreateEnvironment(ctx, domain.EnvironmentInput{Name: n, ProjectID: ids.NewV7(), Profile: "isolated-vm", TTLSeconds: 600}, researcher); !errors.Is(err, ErrNameTaken) {
		t.Fatalf("a live name is unique: %v", err)
	}

	active, err := s.ActiveEnvironments(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var cur Environment
	for _, e := range active {
		if e.ID == env.ID {
			cur = e
		}
	}
	cidr := fmt.Sprintf("10.67.%d.0/24", time.Now().UnixNano()%250)
	cur.NetworkID, cur.NetworkName, cur.CIDR = ids.NewV7(), "lab-"+n, cidr
	cur.State = domain.EnvProvisioning
	cur.Workloads = []domain.Workload{{ID: ids.NewV7(), Name: n + "-probe", Role: "probe", IP: "10.67.0.2", State: "PENDING"}}
	if _, err := s.Apply(ctx, Transition{ExpectState: domain.EnvRequested, Env: cur, Actor: researcher}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Apply(ctx, Transition{ExpectState: domain.EnvRequested, Env: cur, Actor: researcher}); !errors.Is(err, ErrStale) {
		t.Fatalf("a step on a changed environment must be stale: %v", err)
	}
	used, _ := s.UsedCIDRs(ctx)
	found := false
	for _, u := range used {
		found = found || u == cidr
	}
	if !found {
		t.Fatalf("%s not in %v", cidr, used)
	}

	cur.State = domain.EnvReady
	verified := time.Now().UTC()
	cur.Isolation = domain.Isolation{Status: "passed", VerifiedAt: &verified, Checks: []isolation.Check{{Probe: "icmp 1.1.1.1", Observed: 3, Passed: true}}}
	cur.StatusMessage = "isolation verified"
	ready, err := s.Apply(ctx, Transition{ExpectState: domain.EnvProvisioning, Env: cur, Actor: researcher})
	if err != nil || ready.Isolation.Status != "passed" || len(ready.Isolation.Checks) != 1 || ready.Workloads[0].Role != "probe" {
		t.Fatalf("%+v %v", ready, err)
	}

	if _, err := s.RequestDestroy(ctx, env.ID, researcher); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RequestDestroy(ctx, env.ID, researcher); !errors.Is(err, domain.ErrInvalidState) {
		t.Fatalf("destroying twice: %v", err)
	}
	got, _ := s.GetEnvironment(ctx, env.ID)
	cur.Environment = got
	cur.NetworkName = "lab-" + n
	cur.State = domain.EnvDestroyed
	done, err := s.Apply(ctx, Transition{ExpectState: domain.EnvDestroying, Env: cur, Actor: researcher})
	if err != nil || done.EndedAt == nil {
		t.Fatalf("%+v %v", done, err)
	}
	// The name and the range are free again.
	if _, err := s.CreateEnvironment(ctx, domain.EnvironmentInput{Name: n, ProjectID: ids.NewV7(), Profile: "isolated-vm", TTLSeconds: 600}, researcher); err != nil {
		t.Fatal(err)
	}
}

func TestExperimentsAndFindings(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	x, err := s.CreateExperiment(ctx, domain.ExperimentInput{Title: "Canary vs vt-01", TargetID: "vt-01-stack", Technique: "mitigation-test",
		Hypothesis: "A canary stops the overflow.", Method: "Run the hardened build."}, "abc", researcher)
	if err != nil || x.TargetSHA256 != "abc" {
		t.Fatalf("%+v %v", x, err)
	}
	obs, result := "FORTIFY aborted first.", "FORTIFY_SOURCE stops the strcpy before the canary is reached."
	if _, err := s.UpdateExperiment(ctx, x.ID, domain.ExperimentUpdate{Observations: &obs, Result: &result, Status: domain.ExperimentConcluded}, researcher); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateExperiment(ctx, x.ID, domain.ExperimentUpdate{Observations: &obs}, researcher); !errors.Is(err, domain.ErrInvalidState) {
		t.Fatalf("a concluded experiment is closed: %v", err)
	}
	f, err := s.CreateFinding(ctx, x.ID, domain.FindingInput{Title: "Unbounded strcpy", CWE: "CWE-121", Severity: "high", Description: "strcpy into a 32-byte field."}, researcher)
	if err != nil || f.Status != domain.FindingOpen {
		t.Fatalf("%+v %v", f, err)
	}
	if _, err := s.AdvanceFinding(ctx, f.ID, domain.FindingUpdate{Status: domain.FindingVerified, Verification: "skipping ahead"}, researcher); err == nil {
		t.Fatal("findings cannot skip mitigated")
	}
	if _, err := s.AdvanceFinding(ctx, f.ID, domain.FindingUpdate{Status: domain.FindingMitigated, Mitigation: "Length check before memcpy."}, researcher); err != nil {
		t.Fatal(err)
	}
	v, err := s.AdvanceFinding(ctx, f.ID, domain.FindingUpdate{Status: domain.FindingVerified, Verification: "make lab-targets: vt-01 fixed build rejects the trigger"}, researcher)
	if err != nil || v.Status != domain.FindingVerified || v.Mitigation == "" {
		t.Fatalf("%+v %v", v, err)
	}
	list, err := s.ListFindings(ctx, x.ID)
	if err != nil || len(list) != 1 {
		t.Fatalf("%v %v", list, err)
	}
	got, _ := s.GetExperiment(ctx, x.ID)
	if got.FindingCount != 1 || got.Status != domain.ExperimentConcluded {
		t.Fatalf("%+v", got)
	}
	if ver, err := s.VerifyAudit(ctx); err != nil || !ver.Valid {
		t.Fatalf("%+v %v", ver, err)
	}
}
