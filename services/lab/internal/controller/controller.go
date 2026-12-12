// Package controller drives lab environments through their lifecycle:
//
//	REQUESTED → PROVISIONING → VERIFYING → READY → DESTROYING → DESTROYED
//
// and to FAILED (after tearing down) when the sensor is unhealthy, a VM
// fails, the isolation check fails, or a deadline passes. It is
// level-triggered: every pass reads the stored state and the Cloud
// workloads and takes the next step, so a restart loses nothing.
package controller

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/commonvtake/parallelf/services/lab/internal/clients"
	"github.com/commonvtake/parallelf/services/lab/internal/domain"
	"github.com/commonvtake/parallelf/services/lab/internal/isolation"
	"github.com/commonvtake/parallelf/services/lab/internal/store"
)

// Cloud is what the controller needs from pf-cloudd.
type Cloud interface {
	CreateLabNetwork(ctx context.Context, projectID, name, cidr string) (clients.Network, error)
	DeleteNetwork(ctx context.Context, id, name string) error
	CreateVM(ctx context.Context, projectID, name, template, networkID, bootScript string, lifetime int) (clients.Workload, error)
	Workload(ctx context.Context, id string) (clients.Workload, error)
	DeleteWorkload(ctx context.Context, id, name string) error
}

// NetGuard is what the controller needs from pf-netguardd.
type NetGuard interface {
	Sensors(ctx context.Context) ([]clients.Sensor, error)
	Events(ctx context.Context, ip string, since time.Time) ([]clients.Event, error)
	OpenAlerts(ctx context.Context, ip, detector string) ([]clients.Alert, error)
	CloseAlert(ctx context.Context, id, reason string) error
}

// Store is what the controller needs from the store.
type Store interface {
	ActiveEnvironments(ctx context.Context) ([]store.Environment, error)
	UsedCIDRs(ctx context.Context) ([]string, error)
	Apply(ctx context.Context, t store.Transition) (domain.Environment, error)
}

// Options tune the controller.
type Options struct {
	Pool             netip.Prefix // lab networks are /24s of this range
	Probes           []isolation.Probe
	Template         string
	ProvisionTimeout time.Duration
	VerifyTimeout    time.Duration
	Interval         time.Duration
}

// Controller runs the lifecycle.
type Controller struct {
	store    Store
	cloud    Cloud
	netguard NetGuard
	opts     Options
	logger   *slog.Logger
	now      func() time.Time
}

var system = domain.Actor{Type: "system", ID: "pf-labd", Name: "pf-labd"}

// New returns a controller.
func New(s Store, c Cloud, n NetGuard, opts Options, logger *slog.Logger) *Controller {
	if opts.Interval == 0 {
		opts.Interval = 3 * time.Second
	}
	return &Controller{store: s, cloud: c, netguard: n, opts: opts, logger: logger, now: time.Now}
}

// Run loops until ctx ends.
func (c *Controller) Run(ctx context.Context) {
	tick := time.NewTicker(c.opts.Interval)
	defer tick.Stop()
	for {
		c.Pass(ctx)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// Pass takes one step on every active environment.
func (c *Controller) Pass(ctx context.Context) {
	envs, err := c.store.ActiveEnvironments(ctx)
	if err != nil {
		c.logger.ErrorContext(ctx, "list environments", slog.String("error", err.Error()))
		return
	}
	for _, e := range envs {
		if err := c.Step(ctx, e); err != nil && !errors.Is(err, store.ErrStale) {
			c.logger.WarnContext(ctx, "environment step", slog.String("environment", e.Name), slog.String("state", e.State),
				slog.String("error", err.Error()))
		}
	}
}

func (c *Controller) save(ctx context.Context, from string, e store.Environment, details map[string]string) error {
	if e.State != from {
		c.logger.InfoContext(ctx, "environment "+strings.ToLower(e.State), slog.String("environment", e.Name),
			slog.String("from", from), slog.String("message", e.StatusMessage))
	}
	_, err := c.store.Apply(ctx, store.Transition{ExpectState: from, Env: e, Actor: system, Details: details})
	return err
}

// destroy starts the teardown, remembering why when it is a failure.
func (c *Controller) destroy(ctx context.Context, e store.Environment, failure string) error {
	from := e.State
	e.State = domain.EnvDestroying
	if failure != "" {
		e.Failure = failure
		e.StatusMessage = failure
	}
	return c.save(ctx, from, e, map[string]string{"failure": failure})
}

// Step takes the next step on one environment.
func (c *Controller) Step(ctx context.Context, e store.Environment) error {
	now := c.now()
	if e.State != domain.EnvDestroying && !now.Before(e.ExpiresAt) {
		e.StatusMessage = "time to live reached"
		from := e.State
		e.State = domain.EnvDestroying
		return c.save(ctx, from, e, map[string]string{"reason": "ttl"})
	}
	switch e.State {
	case domain.EnvRequested:
		return c.provision(ctx, e)
	case domain.EnvProvisioning:
		return c.waitRunning(ctx, e, now)
	case domain.EnvVerifying:
		return c.verify(ctx, e, now)
	case domain.EnvReady:
		return c.watch(ctx, e, now)
	case domain.EnvDestroying:
		return c.teardown(ctx, e)
	}
	return nil
}

func (c *Controller) provision(ctx context.Context, e store.Environment) error {
	if e.NetworkID == "" {
		sensors, err := c.netguard.Sensors(ctx)
		if err != nil {
			return fmt.Errorf("sensor health: %w", err)
		}
		if _, ok := clients.Healthy(sensors); !ok {
			from := e.State
			e.State, e.Failure = domain.EnvFailed, "no healthy NetGuard sensor: lab networks must be monitored"
			e.StatusMessage = e.Failure
			return c.save(ctx, from, e, nil)
		}
		n, err := c.network(ctx, e)
		if err != nil {
			return err
		}
		attach := func(x *store.Environment) { x.NetworkID, x.NetworkName, x.CIDR = n.ID, n.Name, n.CIDR }
		attach(&e)
		e.StatusMessage = "lab network " + n.CIDR + " created"
		return c.record(ctx, domain.EnvRequested, e, attach, nil)
	}
	script, err := isolation.Script(e.CIDR, c.opts.Probes)
	if err != nil {
		return err
	}
	lifetime := int(time.Until(e.ExpiresAt).Seconds()) + 600
	w, err := c.cloud.CreateVM(ctx, e.ProjectID, e.Name+"-probe", c.opts.Template, e.NetworkID, script, lifetime)
	if err != nil {
		return c.destroy(ctx, e, "creating the probe VM failed: "+err.Error())
	}
	attach := func(x *store.Environment) {
		x.Workloads = []domain.Workload{{ID: w.ID, Name: w.Name, Role: "probe", IP: w.IP, State: w.State}}
	}
	attach(&e)
	e.State, e.StatusMessage = domain.EnvProvisioning, "probe VM "+w.Name+" admitted at "+w.IP
	return c.record(ctx, domain.EnvRequested, e, attach, map[string]string{"workload_id": w.ID})
}

// record saves a resource the controller has just created. When the
// environment moved on meanwhile (someone asked to destroy it while the Cloud
// call was in flight) the resource is attached to its current state instead,
// so the teardown finds and removes it rather than leaking it.
func (c *Controller) record(ctx context.Context, from string, e store.Environment, attach func(*store.Environment),
	details map[string]string) error {
	err := c.save(ctx, from, e, details)
	if !errors.Is(err, store.ErrStale) {
		return err
	}
	envs, lerr := c.store.ActiveEnvironments(ctx)
	if lerr != nil {
		return errors.Join(err, lerr)
	}
	for _, cur := range envs {
		if cur.ID == e.ID {
			attach(&cur)
			return c.save(ctx, cur.State, cur, details)
		}
	}
	return err
}

// network creates the environment's lab network in the first free /24.
func (c *Controller) network(ctx context.Context, e store.Environment) (clients.Network, error) {
	used, err := c.store.UsedCIDRs(ctx)
	if err != nil {
		return clients.Network{}, err
	}
	tries := 0
	for p := netip.PrefixFrom(c.opts.Pool.Masked().Addr(), 24); c.opts.Pool.Contains(p.Addr()) && tries < 16; p = next24(p) {
		if slices.Contains(used, p.String()) {
			continue
		}
		tries++
		n, err := c.cloud.CreateLabNetwork(ctx, e.ProjectID, "lab-"+e.Name, p.String())
		var he *clients.HTTPError
		if errors.As(err, &he) && he.Status == 422 && strings.Contains(he.Error(), "cidr") {
			continue // overlaps a network pf-labd does not own
		}
		if err != nil {
			return clients.Network{}, fmt.Errorf("create lab network: %w", err)
		}
		return n, nil
	}
	return clients.Network{}, domain.ErrNoFreeNetwork
}

func next24(p netip.Prefix) netip.Prefix {
	a := p.Addr().As4()
	a[2]++
	if a[2] == 0 {
		a[1]++
	}
	return netip.PrefixFrom(netip.AddrFrom4(a), 24)
}

func (c *Controller) refresh(ctx context.Context, e *store.Environment) (clients.Workload, error) {
	if len(e.Workloads) == 0 {
		return clients.Workload{}, errors.New("no workload")
	}
	w, err := c.cloud.Workload(ctx, e.Workloads[0].ID)
	if err != nil {
		return w, err
	}
	e.Workloads[0].State, e.Workloads[0].IP = w.State, w.IP
	return w, nil
}

func (c *Controller) waitRunning(ctx context.Context, e store.Environment, now time.Time) error {
	w, err := c.refresh(ctx, &e)
	if errors.Is(err, clients.ErrNotFound) {
		return c.destroy(ctx, e, "the probe VM disappeared")
	}
	if err != nil {
		return err
	}
	switch {
	case w.State == "RUNNING":
		e.State, e.StatusMessage = domain.EnvVerifying, "probe VM running; waiting for the sensor to observe its attempts"
		e.Isolation = domain.Isolation{Status: "pending"}
		return c.save(ctx, domain.EnvProvisioning, e, nil)
	case w.State == "ERROR":
		return c.destroy(ctx, e, "the probe VM failed: "+w.StatusMessage)
	case now.Sub(e.StateSince) > c.opts.ProvisionTimeout:
		return c.destroy(ctx, e, fmt.Sprintf("the probe VM was not running after %s (state %s)", c.opts.ProvisionTimeout, w.State))
	}
	return c.save(ctx, e.State, e, nil)
}

func observations(events []clients.Event) []isolation.Observation {
	out := make([]isolation.Observation, 0, len(events))
	for _, ev := range events {
		out = append(out, isolation.Observation{Kind: ev.Kind, Proto: ev.Proto, DstIP: ev.DstIP, DstPort: ev.DstPort,
			SrcIP: ev.SrcIP, Details: ev.Details})
	}
	return out
}

func (c *Controller) verify(ctx context.Context, e store.Environment, now time.Time) error {
	vm := e.Workloads[0]
	events, err := c.netguard.Events(ctx, vm.IP, e.CreatedAt.Add(-time.Minute))
	if err != nil {
		return fmt.Errorf("telemetry: %w", err)
	}
	result, complete := isolation.Evaluate(vm.IP, c.opts.Probes, observations(events))
	e.Isolation.Checks = result.Checks
	switch {
	case result.Breached():
		e.Isolation.Status = "failed"
		return c.destroy(ctx, e, "isolation breach: a probe received a reply")
	case complete && result.Passed:
		e.Isolation.Alerts = nil
		if err := c.closeProbeAlerts(ctx, &e); err != nil {
			return err
		}
		t := now.UTC()
		e.Isolation.Status, e.Isolation.VerifiedAt = "passed", &t
		e.State = domain.EnvReady
		e.StatusMessage = fmt.Sprintf("isolation verified: the sensor observed all %d probes and no reply", len(result.Checks))
		return c.save(ctx, domain.EnvVerifying, e, map[string]string{"isolation": "passed", "probe_alerts_closed": fmt.Sprint(len(e.Isolation.Alerts))})
	case now.Sub(e.StateSince) > c.opts.VerifyTimeout:
		e.Isolation.Status = "failed"
		return c.destroy(ctx, e, fmt.Sprintf("the sensor did not observe every probe within %s: monitoring of this lab network cannot be trusted", c.opts.VerifyTimeout))
	}
	return c.save(ctx, e.State, e, nil)
}

// SelfTestWindow is how long after the verdict the probe may still be
// repeating its attempts (it makes three rounds; READY follows the first).
// Alerts it raises in that window are closed like the first ones; after it,
// an egress attempt from the environment stays open for an analyst.
const SelfTestWindow = 3 * time.Minute

// closeProbeAlerts closes the probe VM's open lab-egress alerts as the
// expected result of the self-test and records which ones they were.
func (c *Controller) closeProbeAlerts(ctx context.Context, e *store.Environment) error {
	alerts, err := c.netguard.OpenAlerts(ctx, e.Workloads[0].IP, "ng.lab_egress_attempt")
	if err != nil {
		return fmt.Errorf("probe alerts: %w", err)
	}
	for _, a := range alerts {
		if err := c.netguard.CloseAlert(ctx, a.ID, "expected: isolation self-test of lab environment "+e.Name); err != nil {
			return fmt.Errorf("close probe alert: %w", err)
		}
		if !slices.Contains(e.Isolation.Alerts, a.ID) {
			e.Isolation.Alerts = append(e.Isolation.Alerts, a.ID)
		}
	}
	return nil
}

func (c *Controller) watch(ctx context.Context, e store.Environment, now time.Time) error {
	w, err := c.refresh(ctx, &e)
	if errors.Is(err, clients.ErrNotFound) || (err == nil && (w.State == "ERROR" || w.State == "DELETED")) {
		return c.destroy(ctx, e, "the probe VM stopped being available")
	}
	if err != nil {
		return err
	}
	if v := e.Isolation.VerifiedAt; v != nil && now.Before(v.Add(SelfTestWindow)) {
		if err := c.closeProbeAlerts(ctx, &e); err != nil {
			return err
		}
	}
	return c.save(ctx, e.State, e, nil)
}

func (c *Controller) teardown(ctx context.Context, e store.Environment) error {
	pending := 0
	for i, wl := range e.Workloads {
		w, err := c.cloud.Workload(ctx, wl.ID)
		switch {
		case errors.Is(err, clients.ErrNotFound) || (err == nil && w.State == "DELETED"):
			e.Workloads[i].State = "DELETED"
			continue
		case err != nil:
			return err
		}
		e.Workloads[i].State = w.State
		pending++
		if w.State != "DELETING" {
			var he *clients.HTTPError
			if err := c.cloud.DeleteWorkload(ctx, wl.ID, wl.Name); err != nil && (!errors.As(err, &he) || he.Status != 409) {
				return fmt.Errorf("delete workload: %w", err)
			}
		}
	}
	if pending > 0 {
		return c.save(ctx, e.State, e, nil)
	}
	if e.NetworkID != "" {
		var he *clients.HTTPError
		err := c.cloud.DeleteNetwork(ctx, e.NetworkID, e.NetworkName)
		switch {
		case errors.As(err, &he) && he.Status == 409:
			return nil // the workloads are still being removed on the host
		case err != nil && !errors.Is(err, clients.ErrNotFound):
			return fmt.Errorf("delete network: %w", err)
		}
	}
	if e.Failure != "" {
		e.State, e.StatusMessage = domain.EnvFailed, e.Failure
	} else {
		e.State, e.StatusMessage = domain.EnvDestroyed, "workloads and lab network removed"
	}
	return c.save(ctx, domain.EnvDestroying, e, nil)
}
