package metrics

import (
	"context"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestExpositionFormat(t *testing.T) {
	r := NewRegistry()
	c := r.NewCounter("t_requests_total", "Requests.", "code")
	c.Inc("200")
	c.Add(2, "200")
	c.Inc("500")
	c.Add(-1, "500") // ignored
	g := r.NewGauge("t_temp", "Temperature.", "room")
	g.Set(21.5, `a"b\c`)
	r.NewGaugeFunc("t_up", "Up.", func() float64 { return 1 })
	r.NewGaugeFunc("t_broken", "Omitted when NaN.", func() float64 { return math.NaN() })
	h := r.NewHistogram("t_seconds", "Latency.", []float64{1, 0.1}, "route")
	h.Observe(0.05, "/x")
	h.Observe(0.5, "/x")
	h.Observe(5, "/x")

	var b strings.Builder
	if err := r.Write(&b); err != nil {
		t.Fatal(err)
	}
	want := `# HELP t_requests_total Requests.
# TYPE t_requests_total counter
t_requests_total{code="200"} 3
t_requests_total{code="500"} 1
# HELP t_temp Temperature.
# TYPE t_temp gauge
t_temp{room="a\"b\\c"} 21.5
# HELP t_up Up.
# TYPE t_up gauge
t_up 1
# HELP t_seconds Latency.
# TYPE t_seconds histogram
t_seconds_bucket{route="/x",le="0.1"} 1
t_seconds_bucket{route="/x",le="1"} 2
t_seconds_bucket{route="/x",le="+Inf"} 3
t_seconds_sum{route="/x"} 5.55
t_seconds_count{route="/x"} 3
`
	if b.String() != want {
		t.Fatalf("got:\n%s\nwant:\n%s", b.String(), want)
	}
}

func TestDuplicateAndWrongLabelsPanic(t *testing.T) {
	r := NewRegistry()
	r.NewCounter("x_total", "x")
	for name, f := range map[string]func(){
		"duplicate": func() { r.NewGauge("x_total", "again") },
		"labels":    func() { r.NewCounter("y_total", "y", "a").Inc() },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: expected a panic", name)
				}
			}()
			f()
		}()
	}
}

func TestRouteKeepsCardinalityLow(t *testing.T) {
	for path, want := range map[string]string{
		"/api/v1/cloud/workloads/0190a5a4-1b2c-7d3e-8f90-a1b2c3d4e5f6/metrics": "/api/v1/cloud/workloads/{id}/metrics",
		"/api/v1/network/events/12345":                                         "/api/v1/network/events/{id}",
		"/api/v1/network/assets/10.255.0.2":                                    "/api/v1/network/assets/{id}",
		"/api/v1/lab/targets/vt-01-stack":                                      "/api/v1/lab/targets/vt-01-stack",
		"/healthz":                                                             "/healthz",
		"/x/0123456789abcdef0123":                                              "/x/{id}",
	} {
		if got := Route(path); got != want {
			t.Errorf("Route(%q) = %q, want %q", path, got, want)
		}
	}
}

func TestInstrumentAndServe(t *testing.T) {
	SetBuildInfo("pf-test", "1.2.3")
	mux := http.NewServeMux()
	mux.HandleFunc("GET /things/{id}", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusCreated) })
	h := Instrument("api", mux)
	for _, p := range []string{"/things/42", "/things/43", "/random/path/" + strings.Repeat("z", 5)} {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, p, nil))
	}

	t.Setenv("PF_METRICS_ADDR", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { Serve(ctx, slog.New(slog.NewTextHandler(io.Discard, nil))); close(done) }()
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not stop with its context")
	}

	rec := httptest.NewRecorder()
	Default.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()
	for _, want := range []string{
		`pf_http_requests_total{listener="api",method="GET",route="/things/{id}",code="201"} 2`,
		`pf_http_requests_total{listener="api",method="GET",route="unmatched",code="404"} 1`,
		`pf_http_request_duration_seconds_count{listener="api",method="GET",route="/things/{id}"} 2`,
		`pf_build_info{service="pf-test",version="1.2.3"} 1`,
		"# TYPE go_goroutines gauge",
		"pf_process_start_time_seconds ",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q in:\n%s", want, body)
		}
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain; version=0.0.4") {
		t.Errorf("content type %q", ct)
	}
}
