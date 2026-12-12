package metrics

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// Route reduces a request path to a low-cardinality route label: segments
// that are IDs (UUIDs, numbers, long hex, IP addresses) become "{id}".
// Requests that matched no route are labelled "unmatched" by Instrument.
func Route(path string) string {
	parts := strings.Split(path, "/")
	for i, p := range parts {
		if isID(p) {
			parts[i] = "{id}"
		}
	}
	return strings.Join(parts, "/")
}

func isID(s string) bool {
	if s == "" {
		return false
	}
	if _, err := strconv.ParseUint(s, 10, 64); err == nil {
		return true
	}
	if net.ParseIP(s) != nil {
		return true
	}
	if len(s) == 36 && strings.Count(s, "-") == 4 {
		return isHex(strings.ReplaceAll(s, "-", ""))
	}
	return len(s) >= 16 && isHex(s)
}

func isHex(s string) bool {
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return s != ""
}

type recorder struct {
	http.ResponseWriter
	status int
}

func (r *recorder) WriteHeader(code int) {
	if r.status == 0 {
		r.status = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *recorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(b)
}

func (r *recorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (r *recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// Instrument records pf_http_requests_total and
// pf_http_request_duration_seconds for every request to next. Health probes
// are recorded like any other route.
func Instrument(listener string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &recorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		status := rec.status
		if status == 0 {
			status = http.StatusOK
		}
		route := Route(r.URL.Path)
		if status == http.StatusNotFound || status == http.StatusMethodNotAllowed {
			route = "unmatched" // keeps arbitrary paths out of the label set
		}
		requests.Inc(listener, r.Method, route, strconv.Itoa(status))
		durations.Observe(time.Since(start).Seconds(), listener, r.Method, route)
	})
}

// Serve serves Default on PF_METRICS_ADDR (default ":9100"; "off" disables)
// until ctx ends. Failing to listen is logged, not fatal: metrics are never
// a reason for a service to stop.
func Serve(ctx context.Context, logger *slog.Logger) {
	addr := os.Getenv("PF_METRICS_ADDR")
	if addr == "" {
		addr = ":9100"
	}
	if addr == "off" {
		return
	}
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", Default.Handler())
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		logger.Warn("metrics listener unavailable", slog.String("addr", addr), slog.String("error", err.Error()))
		return
	}
	logger.Info("metrics listening", slog.String("addr", ln.Addr().String()))
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Warn("metrics listener stopped", slog.String("error", err.Error()))
	}
}
