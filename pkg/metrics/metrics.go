// Package metrics exposes Prometheus metrics in the text exposition format
// (version 0.0.4) with the standard library only.
//
// Every ParallelF Go service records the same HTTP metrics (requests by
// route and status, a latency histogram) plus build and process gauges, and
// may register its own gauges, read at scrape time. The metrics are served on
// a separate listener (PF_METRICS_ADDR, default ":9100") that is never
// published: only Prometheus on the internal network reaches it.
package metrics

import (
	"fmt"
	"io"
	"math"
	"net/http"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultBuckets are latency buckets in seconds, from 5 ms to 10 s.
var DefaultBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

type series struct {
	labels []string
	value  float64
	counts []uint64 // histograms: per bucket, cumulative at write time
	sum    float64
	count  uint64
}

type family struct {
	name, help, kind string // kind: counter, gauge, histogram
	labelNames       []string
	buckets          []float64
	mu               sync.Mutex
	series           map[string]*series
	read             func() float64 // gauge functions
}

func (f *family) get(values []string) *series {
	if len(values) != len(f.labelNames) {
		panic(fmt.Sprintf("metrics: %s takes %d labels, got %d", f.name, len(f.labelNames), len(values)))
	}
	key := strings.Join(values, "\xff")
	s, ok := f.series[key]
	if !ok {
		s = &series{labels: slices.Clone(values)}
		if f.kind == "histogram" {
			s.counts = make([]uint64, len(f.buckets))
		}
		f.series[key] = s
	}
	return s
}

// Registry holds metric families and writes them in exposition format.
type Registry struct {
	mu       sync.Mutex
	families []*family
	names    map[string]bool
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry { return &Registry{names: map[string]bool{}} }

func (r *Registry) add(f *family) *family {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.names[f.name] {
		panic("metrics: duplicate metric " + f.name)
	}
	r.names[f.name] = true
	f.series = map[string]*series{}
	r.families = append(r.families, f)
	return f
}

// Counter is a monotonically increasing value per label set.
type Counter struct{ f *family }

// NewCounter registers a counter.
func (r *Registry) NewCounter(name, help string, labels ...string) *Counter {
	return &Counter{r.add(&family{name: name, help: help, kind: "counter", labelNames: labels})}
}

// Add increases the counter for the label values by v (v >= 0).
func (c *Counter) Add(v float64, labels ...string) {
	if v < 0 {
		return
	}
	c.f.mu.Lock()
	c.f.get(labels).value += v
	c.f.mu.Unlock()
}

// Inc adds one.
func (c *Counter) Inc(labels ...string) { c.Add(1, labels...) }

// Gauge is a value that can go up and down.
type Gauge struct{ f *family }

// NewGauge registers a gauge.
func (r *Registry) NewGauge(name, help string, labels ...string) *Gauge {
	return &Gauge{r.add(&family{name: name, help: help, kind: "gauge", labelNames: labels})}
}

// Set sets the gauge for the label values.
func (g *Gauge) Set(v float64, labels ...string) {
	g.f.mu.Lock()
	g.f.get(labels).value = v
	g.f.mu.Unlock()
}

// NewGaugeFunc registers an unlabelled gauge whose value is read at scrape
// time. A NaN result omits the sample (for example when a query failed).
func (r *Registry) NewGaugeFunc(name, help string, read func() float64) {
	r.add(&family{name: name, help: help, kind: "gauge", read: read})
}

// Histogram counts observations into cumulative buckets.
type Histogram struct{ f *family }

// NewHistogram registers a histogram with ascending bucket upper bounds.
func (r *Registry) NewHistogram(name, help string, buckets []float64, labels ...string) *Histogram {
	b := slices.Clone(buckets)
	sort.Float64s(b)
	return &Histogram{r.add(&family{name: name, help: help, kind: "histogram", labelNames: labels, buckets: b})}
}

// Observe records one value for the label values.
func (h *Histogram) Observe(v float64, labels ...string) {
	h.f.mu.Lock()
	s := h.f.get(labels)
	for i, ub := range h.f.buckets {
		if v <= ub {
			s.counts[i]++
		}
	}
	s.sum += v
	s.count++
	h.f.mu.Unlock()
}

func escape(v string) string {
	return strings.NewReplacer(`\`, `\\`, "\n", `\n`, `"`, `\"`).Replace(v)
}

func labelText(names, values []string, extra ...string) string {
	if len(names) == 0 && len(extra) == 0 {
		return ""
	}
	parts := make([]string, 0, len(names)+1)
	for i, n := range names {
		parts = append(parts, n+`="`+escape(values[i])+`"`)
	}
	for i := 0; i+1 < len(extra); i += 2 {
		parts = append(parts, extra[i]+`="`+escape(extra[i+1])+`"`)
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func num(v float64) string {
	switch {
	case math.IsInf(v, 1):
		return "+Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}

// Write emits every family in the text exposition format, sorted by series.
func (r *Registry) Write(w io.Writer) error {
	r.mu.Lock()
	families := slices.Clone(r.families)
	r.mu.Unlock()
	var b strings.Builder
	for _, f := range families {
		if f.read != nil {
			v := f.read()
			if math.IsNaN(v) {
				continue
			}
			fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s gauge\n%s %s\n", f.name, f.help, f.name, f.name, num(v))
			continue
		}
		f.mu.Lock()
		keys := make([]string, 0, len(f.series))
		for k := range f.series {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s %s\n", f.name, f.help, f.name, f.kind)
		for _, k := range keys {
			s := f.series[k]
			if f.kind != "histogram" {
				fmt.Fprintf(&b, "%s%s %s\n", f.name, labelText(f.labelNames, s.labels), num(s.value))
				continue
			}
			for i, ub := range f.buckets {
				fmt.Fprintf(&b, "%s_bucket%s %d\n", f.name, labelText(f.labelNames, s.labels, "le", num(ub)), s.counts[i])
			}
			fmt.Fprintf(&b, "%s_bucket%s %d\n", f.name, labelText(f.labelNames, s.labels, "le", "+Inf"), s.count)
			fmt.Fprintf(&b, "%s_sum%s %s\n", f.name, labelText(f.labelNames, s.labels), num(s.sum))
			fmt.Fprintf(&b, "%s_count%s %d\n", f.name, labelText(f.labelNames, s.labels), s.count)
		}
		f.mu.Unlock()
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// Handler serves the registry.
func (r *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_ = r.Write(w)
	})
}

// --- The process-wide registry every service uses ------------------------------

// Default is the registry served on PF_METRICS_ADDR.
var Default = NewRegistry()

var (
	requests = Default.NewCounter("pf_http_requests_total",
		"HTTP requests handled, by listener, method, route and status code.", "listener", "method", "route", "code")
	durations = Default.NewHistogram("pf_http_request_duration_seconds",
		"HTTP request latency in seconds, by listener, method and route.", DefaultBuckets, "listener", "method", "route")
	buildInfo = Default.NewGauge("pf_build_info", "Always 1; labels name the service and its version.",
		"service", "version")
	startTime = float64(time.Now().Unix())
)

func init() {
	Default.NewGaugeFunc("pf_process_start_time_seconds", "Start time of the process, in Unix seconds.",
		func() float64 { return startTime })
	Default.NewGaugeFunc("go_goroutines", "Number of goroutines.", func() float64 { return float64(runtime.NumGoroutine()) })
	Default.NewGaugeFunc("go_memstats_heap_alloc_bytes", "Bytes of allocated heap objects.", func() float64 {
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return float64(m.HeapAlloc)
	})
}

// SetBuildInfo records the service name and version (pf_build_info).
func SetBuildInfo(service, version string) { buildInfo.Set(1, service, version) }
