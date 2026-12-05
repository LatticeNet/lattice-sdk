package workload

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/LatticeNet/lattice-sdk/model"
)

func TestInspectorWrapAndLoopbackFence(t *testing.T) {
	ins := NewInspector(Options{
		Slug:         "lichenfolio-worker",
		BuildVersion: "0.1.0",
		BuildCommit:  "abc1234",
		Upstreams: map[string]UpstreamProbe{
			"db_main": func() string { return "healthy" },
		},
	})
	app := ins.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/fail" {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))

	// Normal request + correlation header propagation
	req := httptest.NewRequest(http.MethodGet, "/hello", nil)
	req.RemoteAddr = "203.0.113.10:44210"
	req.Header.Set(CorrelationHdr, "corr_test123")
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get(CorrelationHdr) != "corr_test123" {
		t.Fatalf("unexpected app response: code=%d corr=%q", rec.Code, rec.Header().Get(CorrelationHdr))
	}

	// Non-loopback inspect request MUST be rejected by default
	extInspect := httptest.NewRequest(http.MethodGet, InspectPath, nil)
	extInspect.RemoteAddr = "203.0.113.10:44211"
	extRec := httptest.NewRecorder()
	app.ServeHTTP(extRec, extInspect)
	if extRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for remote inspect, got %d", extRec.Code)
	}

	// Loopback inspect request succeeds and reports telemetry
	locInspect := httptest.NewRequest(http.MethodGet, InspectPath, nil)
	locInspect.RemoteAddr = "127.0.0.1:50123"
	locRec := httptest.NewRecorder()
	app.ServeHTTP(locRec, locInspect)
	if locRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for loopback inspect, got %d", locRec.Code)
	}
	var report model.WorkloadInspectReport
	if err := json.Unmarshal(locRec.Body.Bytes(), &report); err != nil {
		t.Fatalf("decode inspect report: %v", err)
	}
	if report.ProtocolVersion != ProtocolVersion || report.WorkloadSlug != "lichenfolio-worker" || report.RequestsTotal != 1 || report.Upstreams["db_main"] != "healthy" {
		t.Fatalf("unexpected inspect report: %+v", report)
	}
}
