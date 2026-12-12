package controller

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/commonvtake/parallelf/services/lab/internal/clients"
	"github.com/commonvtake/parallelf/services/lab/internal/domain"
	"github.com/commonvtake/parallelf/services/lab/internal/isolation"
	"github.com/commonvtake/parallelf/services/lab/internal/store"
)

type fakeStore struct {
	env   store.Environment
	audit []string
	// interrupt runs once before the next Apply, as a concurrent API request would.
	interrupt func(*store.Environment)
}

func (f *fakeStore) ActiveEnvironments(context.Context) ([]store.Environment, error) {
	if !domain.Active(f.env.State) {
		return nil, nil
	}
	return []store.Environment{f.env}, nil
}
func (f *fakeStore) UsedCIDRs(context.Context) ([]string, error) {
	return []string{"10.66.0.0/24"}, nil
}
func (f *fakeStore) Apply(_ context.Context, t store.Transition) (domain.Environment, error) {
	if f.interrupt != nil {
		f.interrupt(&f.env)
		f.interrupt = nil
	}
	if f.env.State != t.ExpectState {
		return domain.Environment{}, store.ErrStale
	}
	if t.Env.State != f.env.State {
		f.audit = append(f.audit, t.Env.State)
		t.Env.StateSince = time.Now()
	}
	f.env = t.Env
	return f.env.Environment, nil
}

type fakeCloud struct {
	networks  map[string]string
	workload  clients.Workload
	deleted   []string
	createdVM string
	script    string
	overlap   string
}

func (f *fakeCloud) CreateLabNetwork(_ context.Context, _, name, cidr string) (clients.Network, error) {
	if cidr == f.overlap {
		return clients.Network{}, &clients.HTTPError{Status: 422, Fields: []string{"cidr: overlaps"}}
	}
	f.networks[name] = cidr
	return clients.Network{ID: "net-1", Name: name, CIDR: cidr, Kind: "lab"}, nil
}
func (f *fakeCloud) DeleteNetwork(_ context.Context, id, _ string) error {
	f.deleted = append(f.deleted, "network:"+id)
	return nil
}
func (f *fakeCloud) CreateVM(_ context.Context, _, name, _, _, script string, _ int) (clients.Workload, error) {
	f.createdVM, f.script = name, script
	f.workload = clients.Workload{ID: "wl-1", Name: name, IP: "10.66.2.2", State: "PENDING"}
	return f.workload, nil
}
func (f *fakeCloud) Workload(context.Context, string) (clients.Workload, error) {
	return f.workload, nil
}
func (f *fakeCloud) DeleteWorkload(context.Context, string, string) error {
	f.deleted = append(f.deleted, "workload")
	f.workload.State = "DELETING"
	return nil
}

type fakeNetGuard struct {
	healthy bool
	events  []clients.Event
	alerts  []clients.Alert
	closed  []string
}

func (f *fakeNetGuard) Sensors(context.Context) ([]clients.Sensor, error) {
	if f.healthy {
		return []clients.Sensor{{Name: "host", Status: "reporting"}}, nil
	}
	return []clients.Sensor{{Name: "host", Status: "silent"}}, nil
}
func (f *fakeNetGuard) Events(context.Context, string, time.Time) ([]clients.Event, error) {
	return f.events, nil
}
func (f *fakeNetGuard) OpenAlerts(context.Context, string, string) ([]clients.Alert, error) {
	return f.alerts, nil
}
func (f *fakeNetGuard) CloseAlert(_ context.Context, id, reason string) error {
	f.closed = append(f.closed, id+": "+reason)
	return nil
}

var probes = []isolation.Probe{{Proto: "icmp", Dst: "1.1.1.1"}, {Proto: "tcp", Dst: "10.255.0.1", Port: 8000}}

func setup(healthy bool) (*Controller, *fakeStore, *fakeCloud, *fakeNetGuard) {
	now := time.Now()
	st := &fakeStore{env: store.Environment{Environment: domain.Environment{
		ID: "env-1", Name: "probe-1", ProjectID: "p-1", State: domain.EnvRequested,
		ExpiresAt: now.Add(time.Hour), CreatedAt: now, StateSince: now,
	}}}
	cl := &fakeCloud{networks: map[string]string{}, overlap: "10.66.1.0/24"}
	ng := &fakeNetGuard{healthy: healthy}
	c := New(st, cl, ng, Options{Pool: netip.MustParsePrefix("10.66.0.0/16"), Probes: probes, Template: "ubuntu-24.04",
		ProvisionTimeout: time.Minute, VerifyTimeout: time.Minute}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	return c, st, cl, ng
}

func pass(c *Controller, n int) {
	for range n {
		c.Pass(context.Background())
	}
}

func TestHappyPathVerifiesIsolationBeforeReady(t *testing.T) {
	c, st, cl, ng := setup(true)
	pass(c, 2)
	if st.env.State != domain.EnvProvisioning || st.env.CIDR != "10.66.2.0/24" || cl.createdVM != "probe-1-probe" {
		t.Fatalf("after provisioning: %+v (networks %v)", st.env, cl.networks)
	}
	if !strings.Contains(cl.script, "via 10.66.2.1") {
		t.Fatal("the probe script routes through the unused first address")
	}
	cl.workload.State = "RUNNING"
	pass(c, 2)
	if st.env.State != domain.EnvVerifying || st.env.Isolation.Status != "pending" {
		t.Fatalf("nothing observed yet must keep verifying: %+v", st.env)
	}
	ng.events = []clients.Event{
		{Kind: "flow", SrcIP: "10.66.2.2", DstIP: "1.1.1.1", Proto: "ICMP", Details: map[string]string{"flow.pkts_toclient": "0"}},
		{Kind: "flow", SrcIP: "10.66.2.2", DstIP: "10.255.0.1", DstPort: 8000, Proto: "TCP", Details: map[string]string{"flow.pkts_toclient": "0"}},
	}
	ng.alerts = []clients.Alert{{ID: "al-1", Detector: "ng.lab_egress_attempt"}}
	pass(c, 1)
	if st.env.State != domain.EnvReady || st.env.Isolation.Status != "passed" || st.env.Isolation.VerifiedAt == nil {
		t.Fatalf("ready: %+v", st.env)
	}
	if len(ng.closed) != 1 || !strings.Contains(ng.closed[0], "isolation self-test of lab environment probe-1") {
		t.Fatalf("the probe's own alerts are closed with a reason: %v", ng.closed)
	}

	// The probe's later rounds raise a new alert: still the self-test.
	ng.alerts = []clients.Alert{{ID: "al-2", Detector: "ng.lab_egress_attempt"}}
	pass(c, 1)
	if len(ng.closed) != 2 || strings.Join(st.env.Isolation.Alerts, ",") != "al-1,al-2" {
		t.Fatalf("alerts in the self-test window: %v %v", ng.closed, st.env.Isolation.Alerts)
	}
	// After the window an egress attempt is a real alert and stays open.
	past := time.Now().Add(-SelfTestWindow - time.Second)
	st.env.Isolation.VerifiedAt = &past
	ng.alerts = []clients.Alert{{ID: "al-3", Detector: "ng.lab_egress_attempt"}}
	pass(c, 1)
	if len(ng.closed) != 2 {
		t.Fatalf("an attempt after the self-test must stay open: %v", ng.closed)
	}

	st.env.ExpiresAt = time.Now().Add(-time.Second)
	pass(c, 1)
	if st.env.State != domain.EnvDestroying {
		t.Fatalf("TTL: %s", st.env.State)
	}
	pass(c, 1) // deletes the workload
	cl.workload.State = "DELETED"
	pass(c, 1)
	if st.env.State != domain.EnvDestroyed || len(cl.deleted) != 2 {
		t.Fatalf("teardown: %s %v", st.env.State, cl.deleted)
	}
	want := []string{"PROVISIONING", "VERIFYING", "READY", "DESTROYING", "DESTROYED"}
	if strings.Join(st.audit, ",") != strings.Join(want, ",") {
		t.Fatalf("transitions %v", st.audit)
	}
}

func TestAReplyIsABreachAndTheEnvironmentEndsFailed(t *testing.T) {
	c, st, cl, ng := setup(true)
	pass(c, 2)
	cl.workload.State = "RUNNING"
	pass(c, 1)
	ng.events = []clients.Event{{Kind: "flow", SrcIP: "10.66.2.2", DstIP: "10.255.0.1", DstPort: 8000, Proto: "TCP",
		Details: map[string]string{"flow.pkts_toclient": "2"}}}
	pass(c, 1)
	if st.env.State != domain.EnvDestroying || !strings.Contains(st.env.Failure, "isolation breach") {
		t.Fatalf("%+v", st.env)
	}
	pass(c, 1)
	cl.workload.State = "DELETED"
	pass(c, 1)
	if st.env.State != domain.EnvFailed || st.env.Isolation.Status != "failed" {
		t.Fatalf("%+v", st.env)
	}
}

func TestUnobservedProbesFailClosed(t *testing.T) {
	c, st, cl, _ := setup(true)
	pass(c, 2)
	cl.workload.State = "RUNNING"
	pass(c, 1)
	st.env.StateSince = time.Now().Add(-2 * time.Minute)
	pass(c, 1)
	if st.env.State != domain.EnvDestroying || !strings.Contains(st.env.Failure, "cannot be trusted") {
		t.Fatalf("%+v", st.env)
	}
}

func TestNoHealthySensorRefusesToProvision(t *testing.T) {
	c, st, cl, _ := setup(false)
	pass(c, 1)
	if st.env.State != domain.EnvFailed || len(cl.networks) != 0 || !strings.Contains(st.env.Failure, "sensor") {
		t.Fatalf("%+v %v", st.env, cl.networks)
	}
}

func TestResourcesCreatedDuringADestroyRequestAreStillRemoved(t *testing.T) {
	destroy := func(e *store.Environment) { e.State = domain.EnvDestroying }

	// Destroy arrives while the network is being created.
	c, st, cl, _ := setup(true)
	st.interrupt = destroy
	pass(c, 1)
	if st.env.State != domain.EnvDestroying || st.env.NetworkID != "net-1" {
		t.Fatalf("the network must be recorded on the destroying environment: %+v", st.env)
	}
	pass(c, 1)
	if st.env.State != domain.EnvDestroyed || strings.Join(cl.deleted, ",") != "network:net-1" {
		t.Fatalf("teardown removes the network: %s %v", st.env.State, cl.deleted)
	}

	// Destroy arrives while the probe VM is being created.
	c, st, cl, _ = setup(true)
	pass(c, 1)
	st.interrupt = destroy
	pass(c, 1)
	if st.env.State != domain.EnvDestroying || len(st.env.Workloads) != 1 || st.env.Workloads[0].ID != "wl-1" {
		t.Fatalf("the VM must be recorded on the destroying environment: %+v", st.env)
	}
	pass(c, 1)
	cl.workload.State = "DELETED"
	pass(c, 1)
	if st.env.State != domain.EnvDestroyed || strings.Join(cl.deleted, ",") != "workload,network:net-1" {
		t.Fatalf("teardown removes the VM and the network: %s %v", st.env.State, cl.deleted)
	}
}
