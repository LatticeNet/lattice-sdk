// Package apiclient reads fleet data and submits service plans for human review.
package apiclient

import (
	"bytes"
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

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-sdk/strictjson"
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

func (c *Client) getJSON(ctx context.Context, path string, query url.Values) (json.RawMessage, error) {
	u := c.base.JoinPath(path)
	u.RawQuery = query.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	return c.do(req)
}

const (
	maxProposalBytes = 256 << 10

	trialPath   = "/api/services/trial"
	promotePath = "/api/services/promote"
	revertPath  = "/api/services/revert"
	publishPath = "/api/services/publish"
)

func proposalPath(path string) bool {
	switch path {
	case trialPath, promotePath, revertPath, publishPath:
		return true
	}
	return false
}

func (c *Client) postProposal(ctx context.Context, path string, payload any) (model.ServiceProposalResult, error) {
	var result model.ServiceProposalResult
	// Check the caller's literal path before JoinPath can clean it.
	if !proposalPath(path) {
		return result, errors.New("not a service proposal endpoint")
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return result, fmt.Errorf("encode proposal: %w", err)
	}
	if len(body) > maxProposalBytes {
		return result, fmt.Errorf("proposal request exceeds %d KiB", maxProposalBytes>>10)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base.JoinPath(path).String(), bytes.NewReader(body))
	if err != nil {
		return result, err
	}
	req.Header.Set("Content-Type", "application/json")
	data, err := c.do(req)
	if err != nil {
		return result, err
	}
	if !validProposalStatuses(data, true) || json.Unmarshal(data, &result) != nil {
		return model.ServiceProposalResult{}, errors.New("invalid or non-pending service proposal response")
	}
	if result.Status == "" && result.Approval != nil {
		result.Status = result.Approval.Status
	}
	cleanApprovalID := SanitizeText(result.ApprovalID)
	if result.Status != "pending" || strings.TrimSpace(cleanApprovalID) == "" || cleanApprovalID != result.ApprovalID {
		return model.ServiceProposalResult{}, errors.New("expected a pending service proposal with a valid approval_id")
	}
	result.ApprovalID = cleanApprovalID
	result.TrialID = SanitizeText(result.TrialID)
	result.PlanSHA256 = SanitizeText(result.PlanSHA256)
	result.Summary = SanitizeText(result.Summary)
	if a := result.Approval; a != nil {
		a.ID = SanitizeText(a.ID)
		a.NodeID = SanitizeText(a.NodeID)
		a.Plugin = SanitizeText(a.Plugin)
		a.Action = SanitizeText(a.Action)
		a.Plan = SanitizeText(a.Plan)
		a.Reason = SanitizeText(a.Reason)
		a.ActorID = SanitizeText(a.ActorID)
		a.TokenID = SanitizeText(a.TokenID)
		a.TokenName = SanitizeText(a.TokenName)
	}
	return result, nil
}

// Check every supplied status before encoding/json can merge case variants
// or turn an explicit null into an absent field. Either level may omit it.
func validProposalStatuses(data []byte, envelope bool) bool {
	fields, ok := strictjson.Fields(data)
	if !ok {
		return false
	}
	for _, field := range fields {
		switch {
		case strings.EqualFold(field.Key, "status"):
			var status string
			if json.Unmarshal(field.Value, &status) != nil || status != "pending" {
				return false
			}
		case envelope && strings.EqualFold(field.Key, "approval") && !bytes.Equal(field.Value, []byte("null")):
			if !validProposalStatuses(field.Value, false) {
				return false
			}
		}
	}
	return true
}

func (c *Client) ProposeServiceTrial(ctx context.Context, req model.ServiceTrialProposalRequest) (model.ServiceProposalResult, error) {
	return c.postProposal(ctx, trialPath, req)
}

func (c *Client) ProposeServicePromote(ctx context.Context, req model.ServicePromoteProposalRequest) (model.ServiceProposalResult, error) {
	return c.postProposal(ctx, promotePath, req)
}

func (c *Client) ProposeServiceRevert(ctx context.Context, req model.ServiceRevertProposalRequest) (model.ServiceProposalResult, error) {
	return c.postProposal(ctx, revertPath, req)
}

func (c *Client) ProposeServicePublish(ctx context.Context, req model.ServicePublishProposalRequest) (model.ServiceProposalResult, error) {
	return c.postProposal(ctx, publishPath, req)
}

// ProposalReceipt keeps the plan itself in the console and never follows a server-supplied link.
func ProposalReceipt(result model.ServiceProposalResult) map[string]string {
	data := map[string]string{
		"approval_id": SanitizeText(result.ApprovalID),
		"status":      result.Status,
		"plan_sha256": SanitizeText(result.PlanSHA256),
		"review_path": "/operations/approvals?open=" + url.QueryEscape(result.ApprovalID),
	}
	if result.TrialID != "" {
		data["trial_id"] = SanitizeText(result.TrialID)
	}
	if result.Summary != "" {
		data["summary"] = SanitizeText(result.Summary)
	}
	return data
}

func (c *Client) do(req *http.Request) (json.RawMessage, error) {
	if req.Method != http.MethodGet {
		path, ok := strings.CutPrefix(req.URL.String(), strings.TrimRight(c.base.String(), "/"))
		if req.Method != http.MethodPost || !ok || !proposalPath(path) {
			return nil, errors.New("only fleet reads and service proposals are permitted")
		}
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("User-Agent", "lattice-cli/1.0")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	created := req.Method == http.MethodPost && (resp.StatusCode == http.StatusCreated || resp.StatusCode == http.StatusAccepted)
	if resp.StatusCode != http.StatusOK && !created {
		// Never echo an untrusted response body or a redirect location.
		return nil, fmt.Errorf("%s %s: HTTP %d %s", req.Method, req.URL.Path, resp.StatusCode, http.StatusText(resp.StatusCode))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", req.URL.Path, err)
	}
	if len(body) > maxResponseBytes {
		return nil, fmt.Errorf("%s %s: response exceeds %d MiB", req.Method, req.URL.Path, maxResponseBytes>>20)
	}
	if !json.Valid(body) {
		return nil, fmt.Errorf("%s %s: invalid JSON", req.Method, req.URL.Path)
	}
	return body, nil
}

func (c *Client) Services(ctx context.Context, query url.Values) (json.RawMessage, error) {
	return c.getJSON(ctx, "/api/services", query)
}

func (c *Client) ServiceItem(ctx context.Context, id string) (json.RawMessage, error) {
	return c.getJSON(ctx, "/api/services/item", url.Values{"id": {id}})
}

func (c *Client) ServiceUsage(ctx context.Context, id, rangeStr string) (json.RawMessage, error) {
	return c.getJSON(ctx, "/api/services/usage", url.Values{"id": {id}, "range": {rangeStr}})
}

func (c *Client) Names(ctx context.Context) (json.RawMessage, error) {
	return c.getJSON(ctx, "/api/names", nil)
}

func (c *Client) Nodes(ctx context.Context) (json.RawMessage, error) {
	return c.getJSON(ctx, "/api/nodes", nil)
}

func (c *Client) Placement(ctx context.Context, query url.Values) (json.RawMessage, error) {
	return c.getJSON(ctx, "/api/placement", query)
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
	return c.getJSON(ctx, "/api/incidents", q)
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
