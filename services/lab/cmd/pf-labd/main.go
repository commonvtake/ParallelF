// Command pf-labd is the ParallelF Security Lab service: it runs isolated
// lab environments on Cloud lab networks through a least-privilege service
// account, verifies their isolation from NetGuard telemetry before they
// are usable, destroys them at their time to live, and records
// experiments and findings.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/commonvtake/parallelf/pkg/authn/oidcverifier"
	"github.com/commonvtake/parallelf/pkg/config"
	"github.com/commonvtake/parallelf/pkg/httpx"
	"github.com/commonvtake/parallelf/pkg/ids"
	"github.com/commonvtake/parallelf/pkg/logging"
	"github.com/commonvtake/parallelf/pkg/metrics"
	"github.com/commonvtake/parallelf/pkg/version"
	"github.com/commonvtake/parallelf/services/lab/internal/api"
	"github.com/commonvtake/parallelf/services/lab/internal/app"
	"github.com/commonvtake/parallelf/services/lab/internal/clients"
	labconfig "github.com/commonvtake/parallelf/services/lab/internal/config"
	"github.com/commonvtake/parallelf/services/lab/internal/controller"
	"github.com/commonvtake/parallelf/services/lab/internal/events"
	"github.com/commonvtake/parallelf/services/lab/internal/store"
	"github.com/commonvtake/parallelf/services/lab/internal/targets"
)

func main() {
	healthcheck := flag.String("healthcheck", "", "probe the given URL and exit 0 when it answers 200 (container health check)")
	flag.Parse()
	if *healthcheck != "" {
		if err := httpx.Probe(context.Background(), *healthcheck); err != nil {
			fmt.Fprintln(os.Stderr, "unhealthy:", err)
			os.Exit(1)
		}
		return
	}
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, app.ServiceName+":", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := labconfig.Load(config.FromEnv())
	if err != nil {
		return err
	}
	logger := logging.New(os.Stdout, logging.Options{Service: app.ServiceName, Version: version.Version, Level: cfg.LogLevel})
	slog.SetDefault(logger)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	metrics.SetBuildInfo(app.ServiceName, version.Version)
	go metrics.Serve(ctx, logger)

	catalogue, err := targets.Load(cfg.TargetsDir)
	if err != nil {
		return fmt.Errorf("targets: %w", err)
	}
	db, err := store.Open(ctx, cfg.DatabaseURL, store.Options{Encoder: events.NewEncoder(ids.NewV7, time.Now), NewID: ids.NewV7, Now: time.Now})
	if err != nil {
		return err
	}
	registerGauge(ctx, db, "pf_lab_environments_active", "Lab environments that are neither destroyed nor failed.", `SELECT count(*)::float8 FROM lab.environments WHERE state NOT IN ('DESTROYED', 'FAILED')`)
	registerGauge(ctx, db, "pf_lab_environments_failed", "Lab environments that ended FAILED (breach, timeout or error).", `SELECT count(*)::float8 FROM lab.environments WHERE state = 'FAILED'`)
	defer db.Close()

	hc := &http.Client{Timeout: 30 * time.Second}
	tokens := &clients.Tokens{URL: cfg.TokenURL, ClientID: cfg.ClientID, Secret: cfg.ClientSecret, HTTP: hc}
	cloud := clients.Cloud{Client: &clients.Client{Base: cfg.CloudURL, Tokens: tokens, HTTP: hc}}
	netguard := clients.NetGuard{Client: &clients.Client{Base: cfg.NetGuardURL, Tokens: tokens, HTTP: hc}}

	ctrl := controller.New(db, cloud, netguard, controller.Options{
		Pool: cfg.Pool, Probes: cfg.Probes, Template: cfg.Template,
		ProvisionTimeout: cfg.ProvisionTimeout, VerifyTimeout: cfg.VerifyTimeout,
	}, logger)
	deps := app.Dependencies{
		Logger:   logger,
		Verifier: oidcverifier.New(ctx, cfg.OIDC),
		API:      api.New(db, netguard, catalogue, func(err error) bool { return errors.Is(err, store.ErrNameTaken) }, logger),
		ReadyChecks: map[string]httpx.Check{
			"postgres": db.Ping,
			"service-account": func(ctx context.Context) error {
				_, err := tokens.Token(ctx)
				return err
			},
		},
	}
	logger.Info("starting", slog.String("commit", version.Commit), slog.String("addr", cfg.HTTPAddr),
		slog.String("pool", cfg.Pool.String()), slog.Int("targets", len(catalogue)), slog.Int("probes", len(cfg.Probes)))

	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); ctrl.Run(ctx) }()
	err = httpx.Run(ctx, httpx.ServerOptions{Addr: cfg.HTTPAddr, Handler: app.NewHandler(deps), Logger: logger, ShutdownTimeout: cfg.ShutdownTimeout})
	stop()
	wg.Wait()
	return err
}

// registerGauge exposes the result of a constant query as a metrics gauge,
// read at scrape time; a failed query omits the sample.
func registerGauge(ctx context.Context, db *store.Postgres, name, help, query string) {
	metrics.Default.NewGaugeFunc(name, help, func() float64 {
		qctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		v, err := db.Gauge(qctx, query)
		if err != nil {
			return math.NaN()
		}
		return v
	})
}
