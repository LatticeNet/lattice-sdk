// Package apiclient reads fleet data through the control plane's scoped API.
package apiclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Server            string
	TokenFile         string
	AllowInsecureHTTP bool
}

type Client struct {
	base  *url.URL
	token string
	http  *http.Client
}

// New gives explicit settings precedence over LATTICE_URL and LATTICE_TOKEN_FILE.
// A configured file must be readable; LATTICE_TOKEN is only used without a file.
func New(cfg Config) (*Client, error) {
	if cfg.Server == "" {
		cfg.Server = os.Getenv("LATTICE_URL")
	}
	u, err := url.Parse(cfg.Server)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, errors.New("set -server or LATTICE_URL to an HTTP(S) server URL without credentials, query or fragment")
	}
	host := u.Hostname()
	loopback := strings.EqualFold(host, "localhost") || net.ParseIP(host).IsLoopback()
	if u.Scheme == "http" && !cfg.AllowInsecureHTTP && !loopback {
		return nil, errors.New("HTTPS is required off loopback unless -allow-insecure-http is set")
	}
	if cfg.TokenFile == "" {
		cfg.TokenFile = os.Getenv("LATTICE_TOKEN_FILE")
	}
	token := os.Getenv("LATTICE_TOKEN")
	if cfg.TokenFile != "" {
		data, err := os.ReadFile(cfg.TokenFile) // #nosec G703 -- local operator's config path, never a tool argument
		if err != nil {
			return nil, fmt.Errorf("read token file: %w", err)
		}
		token = string(data)
	}
	token = strings.TrimSpace(token)
	if token == "" || strings.ContainsAny(token, " \t\r\n") {
		return nil, errors.New("set a bearer token with -token-file, LATTICE_TOKEN_FILE or LATTICE_TOKEN")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if loopback {
		transport.Proxy = nil
	}
	return &Client{base: u, token: token, http: &http.Client{
		Timeout:       15 * time.Second,
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

const maxResponseBytes = 16 << 20

func (c *Client) get(ctx context.Context, path string, query url.Values) (json.RawMessage, error) {
	u := c.base.JoinPath(path)
	u.RawQuery = query.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	return c.do(req)
}

func (c *Client) do(req *http.Request) (json.RawMessage, error) {
	if req.Method != http.MethodGet {
		return nil, errors.New("read-only client permits GET only")
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("User-Agent", "lattice-cli/1.0")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		// Never echo an untrusted response body or a redirect location.
		return nil, fmt.Errorf("GET %s: HTTP %d %s", req.URL.Path, resp.StatusCode, http.StatusText(resp.StatusCode))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", req.URL.Path, err)
	}
	if len(body) > maxResponseBytes {
		return nil, fmt.Errorf("GET %s: response exceeds %d MiB", req.URL.Path, maxResponseBytes>>20)
	}
	if !json.Valid(body) {
		return nil, fmt.Errorf("GET %s: invalid JSON", req.URL.Path)
	}
	return body, nil
}

func (c *Client) Services(ctx context.Context, query url.Values) (json.RawMessage, error) {
	return c.get(ctx, "/api/services", query)
}

func (c *Client) ServiceItem(ctx context.Context, id string) (json.RawMessage, error) {
	return c.get(ctx, "/api/services/item", url.Values{"id": {id}})
}

func (c *Client) ServiceUsage(ctx context.Context, id, rangeStr string) (json.RawMessage, error) {
	return c.get(ctx, "/api/services/usage", url.Values{"id": {id}, "range": {rangeStr}})
}

func (c *Client) Names(ctx context.Context) (json.RawMessage, error) {
	return c.get(ctx, "/api/names", nil)
}

func (c *Client) Nodes(ctx context.Context) (json.RawMessage, error) {
	return c.get(ctx, "/api/nodes", nil)
}

func (c *Client) Placement(ctx context.Context, query url.Values) (json.RawMessage, error) {
	return c.get(ctx, "/api/placement", query)
}

func (c *Client) Incidents(ctx context.Context, state string, limit int) (json.RawMessage, error) {
	return c.IncidentsForNode(ctx, "", state, limit)
}

// IncidentsForNode lets the server apply the node filter before the limit.
func (c *Client) IncidentsForNode(ctx context.Context, nodeID, state string, limit int) (json.RawMessage, error) {
	q := url.Values{}
	if nodeID != "" {
		q.Set("node_id", nodeID)
	}
	if state != "" {
		q.Set("state", state)
	}
	if limit != 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	return c.get(ctx, "/api/incidents", q)
}

// SanitizeText removes terminal controls and directional overrides from telemetry.
func SanitizeText(s string) string {
	return strings.Map(func(r rune) rune {
		if (r < 0x20 && r != '\n' && r != '\t') || (r >= 0x7f && r <= 0x9f) || r == 0x061c || r == 0x200e || r == 0x200f || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || (r >= 0xe0000 && r <= 0xe007f) {
			return -1
		}
		return r
	}, s)
}
