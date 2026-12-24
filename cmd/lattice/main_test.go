package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func setup(t *testing.T, h http.HandlerFunc) string {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	t.Setenv("LATTICE_URL", srv.URL)
	t.Setenv("LATTICE_TOKEN_FILE", "")
	t.Setenv("LATTICE_TOKEN", "fixture")
	return srv.URL
}

func cli(t *testing.T, in string, args ...string) (int, string, string) {
	t.Helper()
	var out, diag bytes.Buffer
	code := run(t.Context(), args, strings.NewReader(in), &out, &diag)
	return code, out.String(), diag.String()
}

func TestReadCommands(t *testing.T) {
	const id = "service:edge-01/systemd/example.service"
	const service = `{"id":"service:edge-01/systemd/example.service","node_id":"edge-01","health":"running","title":"Ex\u001b\u202eample","usage":{"cpu_percent":0.42,"mem_bytes":9007199254740993}}`
	for _, tc := range []struct{ args, paths, plain, raw string }{
		{"services --node edge-01 --health running --category dns --supervisor systemd --system -q example", "services?category=dns&health=running&node_id=edge-01&q=example&supervisor=systemd&system=1", "Example", "9007199254740993"},
		{"service " + id, "services/item?id=service%3Aedge-01%2Fsystemd%2Fexample.service", "Example", "\"service\":"},
		{"service " + id + " --range 24h", "services/item?id=service%3Aedge-01%2Fsystemd%2Fexample.service services/usage?id=service%3Aedge-01%2Fsystemd%2Fexample.service&range=24h", "LAST AVG", "\"series\":"},
		{"names --end service --zone example.org --node edge-01", "names", "api.example.org", "\"import\":"},
		{"nodes --status online -q EDGE", "nodes", "edge-01", "9007199254740993"},
		{"placement --min_mem_mb 64 --min-cpu-cores 1.5 --min_disk_gb 3 --min-traffic-gb 10 --arch arm64 --region west --reachability direct,public_v4 --window 7d", "placement?arch=arm64&min_cpu_cores=1.5&min_disk_gb=3&min_mem_mb=64&min_traffic_gb=10&reachability=direct%2Cpublic_v4&region=west&window=7d", "observe_level", "\"excluded\":true"},
		{"incidents --node edge-01 --state open --limit 2", "incidents?limit=2&node_id=edge-01&state=open", "Example", "\"windows\":[]"},
	} {
		t.Run(tc.args, func(t *testing.T) {
			calls := make(chan string, 6)
			setup(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer fixture" {
					t.Error("wrong method or auth")
				}
				calls <- r.URL.RequestURI()
				switch r.URL.Path {
				case "/api/services":
					fmt.Fprintf(w, `{"services":[%s]}`, service)
				case "/api/services/item":
					fmt.Fprintf(w, `{"service":%s}`, service)
				case "/api/services/usage":
					fmt.Fprint(w, `{"series":[{"name":"cpu","avg":[0,0.42]}]}`)
				case "/api/names":
					fmt.Fprint(w, `{"import":{},"names":[{"name":"api.example.org","end":"service","zone":"example.org","node_id":"edge-01"},{"name":"other.example.org","end":"nowhere","zone":"example.org","node_id":"edge-01"},{"name":"other.example.org","end":"service","zone":"example.org","node_id":"edge-02"}]}`)
				case "/api/nodes":
					fmt.Fprint(w, `[{"id":"edge-01","reachability":"online","counter":9007199254740993},{"id":"edge-02","reachability":"offline"},{"name":"other.example.org","reachability":"online"}]`)
				case "/api/placement":
					fmt.Fprint(w, `{"nodes":[{"node_id":"edge-01","excluded":true,"reason":"observe_level"}]}`)
				case "/api/incidents":
					fmt.Fprint(w, `{"incidents":[{"title":"Ex\u2067\u0007ample","node_id":"edge-01","state":"open"}],"windows":[]}`)
				default:
					t.Errorf("unexpected path: %s", r.URL.Path)
				}
			})
			for _, raw := range []bool{false, true} {
				args := strings.Fields(tc.args)
				if raw {
					args = append(args, "-json")
				}
				code, out, diag := cli(t, "", args...)
				if code != 0 || diag != "" || !strings.Contains(out, "edge-01") || strings.Contains(out, "edge-02") || strings.Contains(out, "other.example.org") {
					t.Fatalf("%d out=%q stderr=%q", code, out, diag)
				}
				if raw {
					if !json.Valid([]byte(out)) || !strings.Contains(out, tc.raw) {
						t.Errorf("raw: %s", out)
					}
				} else if !strings.Contains(out, tc.plain) || !strings.Contains(out, "  ") || strings.ContainsAny(out, "\u001b\u202e\u0007\u2067") {
					t.Errorf("table: %q", out)
				}
				for _, path := range strings.Fields(tc.paths) {
					select {
					case got := <-calls:
						if got != "/api/"+path {
							t.Errorf("got %s want /api/%s", got, path)
						}
					default:
						t.Fatalf("missing request %s", path)
					}
				}
				if len(calls) != 0 {
					t.Fatal("unexpected request")
				}
			}
		})
	}
}

func TestRefuseWritesAndTokenFlag(t *testing.T) {
	var calls atomic.Int32
	setup(t, func(http.ResponseWriter, *http.Request) { calls.Add(1) })
	for _, verb := range strings.Fields("declare retire undeclare baseline deploy approve apply exec") {
		code, out, diag := cli(t, "", verb, "edge-01")
		if code != 2 || out != "" || !strings.Contains(diag, "read-only") {
			t.Errorf("%s: %d %q %q", verb, code, out, diag)
		}
	}
	for _, args := range []string{"-token fixture nodes", "service", "service -json", "nodes --method POST", "mcp exec", "services --node"} {
		code, out, diag := cli(t, "", strings.Fields(args)...)
		if code != 2 || out != "" || strings.Contains(diag, "fixture") {
			t.Errorf("%s: %d %q %q", args, code, out, diag)
		}
	}
	if calls.Load() != 0 {
		t.Error("refused command contacted server")
	}
}

func TestGlobalFlagsAndMCP(t *testing.T) {
	url := setup(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer from-file" {
			t.Error("missing file token")
		}
		fmt.Fprint(w, `[{"id":"edge-01"}]`)
	})
	t.Setenv("LATTICE_URL", "http://example.org")
	file := filepath.Join(t.TempDir(), "bearer")
	if err := os.WriteFile(file, []byte("from-file\n"), 0600); err != nil {
		t.Fatal(err)
	}
	input := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lattice_list_nodes"}}`
	code, out, diag := cli(t, input, "-server", url, "-allow-insecure-http", "-token-file", file, "mcp")
	if code != 0 || !json.Valid([]byte(out)) || !strings.Contains(out, "edge-01") || strings.Contains(out, "from-file") || diag != "" {
		t.Fatalf("%d %q %q", code, out, diag)
	}
	code, out, diag = cli(t, "", "mcp")
	if code != 1 || out != "" || !strings.Contains(diag, "HTTPS") {
		t.Fatalf("%d %q %q", code, out, diag)
	}
}
