package apiclient

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
)

func environment(t *testing.T) {
	t.Helper()
	t.Setenv("LATTICE_TOKEN_FILE", "")
	t.Setenv("LATTICE_TOKEN", "fixture")
	t.Setenv("LATTICE_URL", "")
}

func TestServerURL(t *testing.T) {
	environment(t)
	for _, tc := range []struct {
		url          string
		insecure, ok bool
	}{
		{"", false, false}, {"https://example.org", false, true}, {"http://example.org", false, false},
		{"http://example.org", true, true}, {"ftp://example.org", true, false}, {"http://localhost:8080", false, true},
		{"http://[::1]", false, true}, {"http://127.0.1.2", false, true}, {"http://localhost.example.org", false, false},
		{"https://user@example.org", false, false}, {"https://example.org?foo=bar", false, false}, {"http://127.0.0.1@example.org", false, false},
		{"http://192.0.2.4", false, false}, {"https://:443", false, false},
	} {
		_, err := New(Config{Server: tc.url, AllowInsecureHTTP: tc.insecure})
		if (err == nil) != tc.ok {
			t.Errorf("%s insecure=%v: %v", tc.url, tc.insecure, err)
		}
	}
}

func TestTokenSources(t *testing.T) {
	environment(t)
	file := filepath.Join(t.TempDir(), "bearer")
	if err := os.WriteFile(file, []byte("from-file\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LATTICE_URL", "https://example.org")
	for _, tc := range []struct{ file, envFile, envToken, want string }{
		{file, "missing", "fixture", "from-file"}, {"", file, "fixture", "from-file"}, {"", "", "fixture", "fixture"},
		{"missing", "", "fixture", ""}, {"", "missing", "fixture", ""}, {"", "", "", ""}, {"", "", "invalid\nvalue", ""},
	} {
		t.Setenv("LATTICE_TOKEN_FILE", tc.envFile)
		t.Setenv("LATTICE_TOKEN", tc.envToken)
		c, err := New(Config{TokenFile: tc.file})
		if tc.want == "" {
			if err == nil {
				t.Error("invalid token source accepted")
			}
			continue
		}
		if err != nil || c.token != tc.want || c.http.Timeout != 15*time.Second {
			t.Errorf("unexpected token source or timeout: %v", err)
		}
	}
}

func TestReadEndpoints(t *testing.T) {
	environment(t)
	const raw = `{"counter":9007199254740993}`
	requests := make(chan string, 8)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer fixture" || r.UserAgent() != "lattice-cli/1.0" {
			t.Error("wrong method or headers")
		}
		requests <- r.URL.RequestURI()
		fmt.Fprint(w, raw)
	}))
	defer srv.Close()
	t.Setenv("LATTICE_URL", "http://example.org")
	c, err := New(Config{Server: srv.URL + "/root/"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	const id = "service:edge-01/systemd/example@1.service&x=1"
	check := func(path string) func(json.RawMessage, error) {
		return func(body json.RawMessage, err error) {
			t.Helper()
			if err != nil || string(body) != raw {
				t.Fatalf("%s: %s %v", path, body, err)
			}
			if got := <-requests; got != "/root/api/"+path {
				t.Errorf("got %s want %s", got, path)
			}
		}
	}
	check("services?q=edge+01")(c.Services(ctx, url.Values{"q": {"edge 01"}}))
	check("services/item?id=" + url.QueryEscape(id))(c.ServiceItem(ctx, id))
	check("services/usage?id=" + url.QueryEscape(id) + "&range=24h")(c.ServiceUsage(ctx, id, "24h"))
	check("names")(c.Names(ctx))
	check("nodes")(c.Nodes(ctx))
	check("placement?min_cpu_cores=1.5")(c.Placement(ctx, url.Values{"min_cpu_cores": {"1.5"}}))
	check("incidents?limit=3&state=open")(c.Incidents(ctx, "open", 3))
	check("incidents?node_id=edge-01")(c.IncidentsForNode(ctx, "edge-01", "", 0))
}

func TestRefuseWritesRedirectsAndBadResponses(t *testing.T) {
	environment(t)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		switch r.URL.Path {
		case "/api/nodes":
			http.Redirect(w, r, "/forbidden", http.StatusTemporaryRedirect)
		case "/api/names":
			http.Error(w, "untrusted body", 403)
		case "/api/services":
			fmt.Fprint(w, "{}{}")
		default:
			t.Error("followed redirect or write")
		}
	}))
	defer srv.Close()
	c, err := New(Config{Server: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "get"} {
		req, err := http.NewRequestWithContext(t.Context(), method, srv.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.do(req); err == nil || req.Header.Get("Authorization") != "" {
			t.Errorf("accepted %s", method)
		}
	}
	if calls.Load() != 0 {
		t.Fatal("sent a non-GET request")
	}
	if _, err := c.Nodes(t.Context()); err == nil || !strings.Contains(err.Error(), "307") {
		t.Errorf("redirect: %v", err)
	}
	if _, err := c.Names(t.Context()); err == nil || !strings.Contains(err.Error(), "403") || strings.Contains(err.Error(), "untrusted body") {
		t.Errorf("denied: %v", err)
	}
	if _, err := c.Services(t.Context(), nil); err == nil {
		t.Error("accepted trailing JSON")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := c.Nodes(ctx); err == nil {
		t.Error("ignored cancellation")
	}
	if calls.Load() != 3 {
		t.Fatalf("requests = %d", calls.Load())
	}
}

func TestProposalEndpoints(t *testing.T) {
	environment(t)
	requests := make(chan string, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "Bearer fixture" {
			t.Error("wrong proposal method or headers")
		}
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || payload["reason"] != "review" {
			t.Errorf("payload: %v, %v", payload, err)
		}
		requests <- r.URL.RequestURI()
		w.WriteHeader(http.StatusCreated)
		fmt.Fprint(w, `{"approval_id":"a1","trial_id":"t1","plan_sha256":"digest","summary":"plan","approval":{"id":"a1","status":"pending","token_id":"key-1","token_name":"automation"}}`)
	}))
	defer srv.Close()
	c, err := New(Config{Server: srv.URL + "/root/"})
	if err != nil {
		t.Fatal(err)
	}
	check := func(action string) func(model.ServiceProposalResult, error) {
		return func(result model.ServiceProposalResult, err error) {
			t.Helper()
			if err != nil || result.ApprovalID != "a1" || result.TrialID != "t1" || result.Status != "pending" || result.PlanSHA256 != "digest" || result.Summary != "plan" || result.Approval == nil || result.Approval.TokenID != "key-1" || result.Approval.TokenName != "automation" {
				t.Fatalf("%s: %+v, %v", action, result, err)
			}
			if got := <-requests; got != "/root/api/services/"+action {
				t.Errorf("%s sent to %s", action, got)
			}
		}
	}
	ctx := t.Context()
	check("trial")(c.ProposeServiceTrial(ctx, model.ServiceTrialProposalRequest{Reason: "review"}))
	check("promote")(c.ProposeServicePromote(ctx, model.ServicePromoteProposalRequest{Reason: "review"}))
	check("revert")(c.ProposeServiceRevert(ctx, model.ServiceRevertProposalRequest{Reason: "review"}))
	check("publish")(c.ProposeServicePublish(ctx, model.ServicePublishProposalRequest{Reason: "review"}))
}

func TestProposalAllowlistBeforeDial(t *testing.T) {
	environment(t)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	defer srv.Close()
	c, err := New(Config{Server: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/api/network/approvals/approve", "/api/network/approvals/decide", "/api/tasks", "/api/services/declare", "/api/services/trial/", "/api/services/trial?apply=true", "/api/services/../services/trial", "/api/services/%74rial", "/api/services/TRIAL", "//api/services/trial"} {
		if _, err := c.postProposal(t.Context(), path, struct{}{}); err == nil {
			t.Errorf("accepted %s", path)
		}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.do(req); err == nil || req.Header.Get("Authorization") != "" {
			t.Errorf("transport accepted %s", path)
		}
	}
	if calls.Load() != 0 {
		t.Errorf("sent %d forbidden requests", calls.Load())
	}
}

func TestProposalRequiresPendingApproval(t *testing.T) {
	environment(t)
	for _, body := range []string{
		`{"status":"pending"}`, `{"approval_id":" ","status":"pending"}`, `{"approval_id":"a1"}`,
		`{"approval_id":"a1","status":"approved"}`, `{"approval_id":"a1","approval":{"status":"rejected"}}`,
		`{"approval_id":"a1","status":"pending","approval":{"status":"applied"}}`,
		`{"approval_id":"a1","status":"queued","approval":{"status":"pending"}}`,
		`{"approval_id":"a1","status":"approved","status":"pending"}`,
		`{"approval_id":"a1","status":"approved","Status":"pending"}`,
		`{"approval_id":"a1","status":"","approval":{"status":"pending"}}`,
		`{"approval_id":"a1","status":"pending","approval":{"status":null}}`,
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, body) }))
		c, err := New(Config{Server: srv.URL})
		if err != nil {
			t.Fatal(err)
		}
		result, err := c.ProposeServiceRevert(t.Context(), model.ServiceRevertProposalRequest{})
		srv.Close()
		if err == nil || result.ApprovalID != "" {
			t.Errorf("accepted %s", body)
		}
	}
}

func TestSanitizeText(t *testing.T) {
	input := "edge-01\t\n你好"
	for r := rune(0); r < 32; r++ {
		if r != '\t' && r != '\n' {
			input += string(r)
		}
	}
	input += "\x7f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
	if got := SanitizeText(input); got != "edge-01\t\n你好" {
		t.Fatalf("sanitized: %q", got)
	}
}
