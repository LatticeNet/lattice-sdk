// Package workload implements the Lattice Workload Protocol (LWP v1) native SDK.
//
// Platform-native workers, API services, and Pages servers wrap their HTTP
// handler (or mount the inspect endpoint on an dedicated loopback/Unix socket)
// with NewHandler or MountInspect so lattice-agent and the Sovereign Cloud
// Console automatically observe runtime readiness, build provenance, latency
// quantiles, error counters, and upstream health without custom glue.
package workload

import (
	"encoding/json"
	"math"
	"net"
	"net/http"
	"os"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
)

const (
	ProtocolVersion = "lwp.v1"
	InspectPath     = "/__lattice/v1/inspect"
	CorrelationHdr  = "X-Lattice-Correlation-Id"
)

// UpstreamProbe checks a downstream dependency (e.g. db_*, kv_*, or peer wl_*)
// and returns "healthy", "degraded", or "unreachable".
type UpstreamProbe func() string

// Options configures a native LWP v1 workload inspector.
type Options struct {
	Slug          string
	BuildVersion  string
	BuildCommit   string
	Meta          map[string]string
	Upstreams     map[string]UpstreamProbe
	CustomMetrics func() map[string]float64
	// AllowNonLoopback permits inspect reads from non-loopback TCP peers (for
	// example over an authenticated wg0 subnet). False (default) restricts TCP
	// inspect access to 127.0.0.1 / ::1 and Unix domain sockets.
	AllowNonLoopback bool
}

// Inspector tracks live request telemetry, lifecycle state, and serves LWP v1
// inspect reports.
type Inspector struct {
	opts      Options
	startedAt time.Time
	state     atomic.Value // string: "ready" | "degraded" | "draining"
	requests  atomic.Uint64
	errors    atomic.Uint64

	mu         sync.Mutex
	lastError  string
	latRing    [256]float64
	latCursor  int
	latSamples int
}

// NewInspector creates a ready LWP v1 Inspector.
func NewInspector(opts Options) *Inspector {
	ins := &Inspector{
		opts:      opts,
		startedAt: time.Now(),
	}
	ins.state.Store("ready")
	return ins
}

// SetState transitions the workload state ("ready", "degraded", "draining").
func (i *Inspector) SetState(state string) {
	switch state {
	case "ready", "degraded", "draining", "stopped":
		i.state.Store(state)
	}
}

// RecordError records the latest bounded diagnostic line surfaced in inspect.
func (i *Inspector) RecordError(msg string) {
	i.errors.Add(1)
	i.mu.Lock()
	if len(msg) > 256 {
		msg = msg[:256]
	}
	i.lastError = msg
	i.mu.Unlock()
}

// Snapshot builds a point-in-time WorkloadInspectReport.
func (i *Inspector) Snapshot() model.WorkloadInspectReport {
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)

	i.mu.Lock()
	lastErr := i.lastError
	n := i.latSamples
	samples := make([]float64, n)
	copy(samples, i.latRing[:n])
	i.mu.Unlock()

	var p95 float64
	if n > 0 {
		sort.Float64s(samples)
		idx := int(math.Ceil(float64(n)*0.95)) - 1
		if idx < 0 {
			idx = 0
		}
		if idx >= n {
			idx = n - 1
		}
		p95 = math.Round(samples[idx]*100) / 100
	}

	var upstreams map[string]string
	if len(i.opts.Upstreams) > 0 {
		upstreams = make(map[string]string, len(i.opts.Upstreams))
		for k, probe := range i.opts.Upstreams {
			if probe != nil {
				upstreams[k] = probe()
			}
		}
	}

	var custom map[string]float64
	if i.opts.CustomMetrics != nil {
		custom = i.opts.CustomMetrics()
	}

	state, _ := i.state.Load().(string)
	return model.WorkloadInspectReport{
		ProtocolVersion: ProtocolVersion,
		WorkloadSlug:    i.opts.Slug,
		NodeID:          os.Getenv("LATTICE_NODE_ID"),
		State:           state,
		BuildVersion:    i.opts.BuildVersion,
		BuildCommit:     i.opts.BuildCommit,
		PID:             os.Getpid(),
		UptimeSeconds:   int64(time.Since(i.startedAt).Seconds()),
		RSSBytes:        mem.Sys,
		Goroutines:      runtime.NumGoroutine(),
		RequestsTotal:   i.requests.Load(),
		ErrorsTotal:     i.errors.Load(),
		P95LatencyMs:    p95,
		Upstreams:       upstreams,
		Metrics:         custom,
		Meta:            i.opts.Meta,
		LastError:       lastErr,
		InspectedAt:     time.Now().UTC(),
	}
}

// InspectHandler serves `GET /__lattice/v1/inspect` with loopback-by-default
// access control.
func (i *Inspector) InspectHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !i.opts.AllowNonLoopback && !isLocalPeer(r.RemoteAddr) {
			http.Error(w, "forbidden: loopback or unix socket required", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(i.Snapshot())
	})
}

// Wrap instruments an application http.Handler with request counting, P95
// latency tracking, 5xx error accounting, correlation-header propagation, and
// built-in `/__lattice/v1/inspect` interception.
func (i *Inspector) Wrap(next http.Handler) http.Handler {
	inspect := i.InspectHandler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL != nil && r.URL.Path == InspectPath {
			inspect.ServeHTTP(w, r)
			return
		}
		if corr := strings.TrimSpace(r.Header.Get(CorrelationHdr)); corr != "" && len(corr) <= 96 {
			w.Header().Set(CorrelationHdr, corr)
		}
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, code: http.StatusOK}
		next.ServeHTTP(rec, r)
		durMs := float64(time.Since(start).Microseconds()) / 1000.0
		i.requests.Add(1)
		if rec.code >= 500 {
			i.errors.Add(1)
		}
		i.mu.Lock()
		i.latRing[i.latCursor] = durMs
		i.latCursor = (i.latCursor + 1) % len(i.latRing)
		if i.latSamples < len(i.latRing) {
			i.latSamples++
		}
		i.mu.Unlock()
	})
}

type statusRecorder struct {
	http.ResponseWriter
	code int
}

func (s *statusRecorder) WriteHeader(code int) {
	s.code = code
	s.ResponseWriter.WriteHeader(code)
}

func isLocalPeer(remoteAddr string) bool {
	if remoteAddr == "" || remoteAddr == "@" || strings.HasPrefix(remoteAddr, "/") {
		// Unix domain socket connections carry "@" or path in Go's net/http.
		return true
	}
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}
