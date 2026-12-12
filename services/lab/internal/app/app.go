// Package app assembles pf-labd's HTTP handler.
package app

import (
	"log/slog"
	"net/http"

	"github.com/commonvtake/parallelf/pkg/authn"
	"github.com/commonvtake/parallelf/pkg/httpx"
	"github.com/commonvtake/parallelf/pkg/version"
	"github.com/commonvtake/parallelf/services/lab/internal/api"
)

// ServiceName identifies this service in logs and health output.
const ServiceName = "pf-labd"

// Dependencies are the handler's collaborators.
type Dependencies struct {
	Logger      *slog.Logger
	Verifier    authn.Verifier
	API         *api.API
	ReadyChecks map[string]httpx.Check
}

// NewHandler serves /api/v1/lab and the health probes.
func NewHandler(deps Dependencies) http.Handler {
	mux := http.NewServeMux()
	h := httpx.NewHealth(ServiceName, version.Version, deps.Logger)
	for name, check := range deps.ReadyChecks {
		h.AddCheck(name, check)
	}
	h.Register(mux)
	deps.API.Register(mux, authn.Require(deps.Verifier, deps.Logger))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		httpx.WriteProblem(w, r, httpx.NotFound("No such route."))
	})
	return httpx.Chain(mux, httpx.RequestID(), httpx.AccessLog(deps.Logger), httpx.Recover(deps.Logger),
		httpx.SecurityHeaders(), httpx.MaxBody(1<<20))
}
