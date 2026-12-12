// Package config defines pf-labd's runtime configuration.
package config

import (
	"net/netip"
	"time"

	"github.com/commonvtake/parallelf/pkg/authn"
	"github.com/commonvtake/parallelf/pkg/config"
	"github.com/commonvtake/parallelf/services/lab/internal/isolation"
)

// Config holds every setting pf-labd reads from the environment.
type Config struct {
	HTTPAddr         string
	LogLevel         string
	DatabaseURL      string
	OIDC             authn.OIDCSettings
	TokenURL         string // the identity provider's token endpoint
	ClientID         string
	ClientSecret     string
	CloudURL         string
	NetGuardURL      string
	TargetsDir       string
	Pool             netip.Prefix
	Probes           []isolation.Probe
	Template         string
	ProvisionTimeout time.Duration
	VerifyTimeout    time.Duration
	ShutdownTimeout  time.Duration
}

// Load reads and validates the configuration.
func Load(l *config.Loader) (Config, error) {
	cfg := Config{
		HTTPAddr:         l.String("PF_HTTP_ADDR", ":9005"),
		LogLevel:         l.OneOf("PF_LOG_LEVEL", "info", "debug", "info", "warn", "error"),
		DatabaseURL:      l.Secret("PF_DATABASE_URL"),
		OIDC:             authn.LoadOIDCSettings(l),
		TokenURL:         l.URL("PF_LAB_TOKEN_URL").String(),
		ClientID:         l.String("PF_LAB_CLIENT_ID", "parallelf-labd"),
		ClientSecret:     l.Secret("PF_LAB_CLIENT_SECRET"),
		CloudURL:         l.URL("PF_LAB_CLOUD_URL").String(),
		NetGuardURL:      l.URL("PF_LAB_NETGUARD_URL").String(),
		TargetsDir:       l.String("PF_LAB_TARGETS_DIR", "/lab/targets"),
		Template:         l.String("PF_LAB_TEMPLATE", "ubuntu-24.04"),
		ProvisionTimeout: l.Duration("PF_LAB_PROVISION_TIMEOUT", 15*time.Minute),
		VerifyTimeout:    l.Duration("PF_LAB_VERIFY_TIMEOUT", 6*time.Minute),
		ShutdownTimeout:  l.Duration("PF_SHUTDOWN_TIMEOUT", 10*time.Second),
	}
	pool, err := netip.ParsePrefix(l.String("PF_LAB_CIDR_POOL", "10.66.0.0/16"))
	if err != nil || !pool.Addr().Is4() || !pool.Addr().IsPrivate() || pool.Bits() > 23 {
		l.Invalid("PF_LAB_CIDR_POOL", "must be a private IPv4 range of /23 or larger")
	} else {
		cfg.Pool = pool.Masked()
	}
	probes, err := isolation.ParseProbes(l.String("PF_LAB_PROBES", "1.1.1.1/icmp,1.1.1.1:443/tcp,8.8.8.8:53/udp,10.255.0.1:8000/tcp"))
	if err != nil {
		l.Invalid("PF_LAB_PROBES", "%s", err.Error())
	}
	cfg.Probes = probes
	if len(cfg.ClientSecret) < 16 {
		l.Invalid("PF_LAB_CLIENT_SECRET", "must be at least 16 characters")
	}
	return cfg, l.Err()
}
