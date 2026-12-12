package config

import (
	"strings"
	"testing"

	"github.com/commonvtake/parallelf/pkg/config"
)

func env(extra map[string]string) *config.Loader {
	m := map[string]string{
		"PF_DATABASE_URL":      "postgres://x",
		"PF_OIDC_ISSUER":       "http://localhost:8080/realms/parallelf",
		"PF_OIDC_JWKS_URL":     "http://keycloak:8080/realms/parallelf/protocol/openid-connect/certs",
		"PF_LAB_TOKEN_URL":     "http://keycloak:8080/realms/parallelf/protocol/openid-connect/token",
		"PF_LAB_CLIENT_SECRET": "a-long-enough-secret",
		"PF_LAB_CLOUD_URL":     "http://cloud:9002",
		"PF_LAB_NETGUARD_URL":  "http://netguard:9004",
	}
	for k, v := range extra {
		m[k] = v
	}
	return config.FromMap(m)
}

func TestDefaults(t *testing.T) {
	cfg, err := Load(env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Pool.String() != "10.66.0.0/16" || len(cfg.Probes) != 4 || cfg.Template != "ubuntu-24.04" || cfg.HTTPAddr != ":9005" {
		t.Fatalf("%+v", cfg)
	}
}

func TestInvalid(t *testing.T) {
	_, err := Load(env(map[string]string{"PF_LAB_CIDR_POOL": "8.8.0.0/16", "PF_LAB_PROBES": "nonsense", "PF_LAB_CLIENT_SECRET": "short"}))
	for _, k := range []string{"PF_LAB_CIDR_POOL", "PF_LAB_PROBES", "PF_LAB_CLIENT_SECRET"} {
		if err == nil || !strings.Contains(err.Error(), k) {
			t.Errorf("no error for %s: %v", k, err)
		}
	}
}
