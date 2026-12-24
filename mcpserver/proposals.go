package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/LatticeNet/lattice-sdk/apiclient"
	"github.com/LatticeNet/lattice-sdk/model"
)

type proposalSchema struct {
	Type                 string                    `json:"type"`
	Description          string                    `json:"description,omitempty"`
	Enum                 []string                  `json:"enum,omitempty"`
	Properties           map[string]proposalSchema `json:"properties,omitempty"`
	Required             []string                  `json:"required,omitempty"`
	AdditionalProperties any                       `json:"additionalProperties,omitempty"`
}

type proposalTool struct {
	name, description string
	schema            proposalSchema
	submit            func(context.Context, *apiclient.Client, []byte) (model.ServiceProposalResult, error)
}

func proposal[T any](name, description string, required []string, fields map[string]proposalSchema, submit func(*apiclient.Client, context.Context, T) (model.ServiceProposalResult, error)) proposalTool {
	fields["reason"] = proposalSchema{Type: "string", Description: "Reason for the change"}
	return proposalTool{
		name: "lattice_propose_service_" + name, description: description,
		schema: proposalSchema{Type: "object", Properties: fields, Required: required, AdditionalProperties: false},
		submit: func(ctx context.Context, c *apiclient.Client, raw []byte) (model.ServiceProposalResult, error) {
			var request T
			if json.Unmarshal(raw, &request) != nil {
				return model.ServiceProposalResult{}, errors.New("invalid service proposal arguments")
			}
			return submit(c, ctx, request)
		},
	}
}

var proposalTools = []proposalTool{
	proposal("trial", "Propose a time-limited systemd trial for human review.", []string{"node_id", "unit", "mode"}, map[string]proposalSchema{
		"node_id":           {Type: "string", Description: "Node ID"},
		"unit":              {Type: "string", Description: "Systemd service unit name"},
		"mode":              {Type: "string", Description: "Trial file type", Enum: []string{"unit", "dropin"}},
		"unit_content":      {Type: "string", Description: "Systemd unit content"},
		"exec_start":        {Type: "string", Description: "Systemd ExecStart"},
		"working_directory": {Type: "string", Description: "Working directory"},
		"user":              {Type: "string", Description: "Service user"},
		"environment":       {Type: "object", Description: "Non-secret environment variables", AdditionalProperties: proposalSchema{Type: "string"}},
		"memory_max_mb":     {Type: "integer", Description: "Memory limit in MB"},
		"cpu_quota_pct":     {Type: "integer", Description: "CPU quota in percent"},
		"cpu_weight":        {Type: "integer", Description: "CPU weight"},
		"io_max_mbps":       {Type: "integer", Description: "I/O limit in MB/s"},
		"artifact_url":      {Type: "string", Description: "HTTPS artifact URL"},
		"artifact_sha256":   {Type: "string", Description: "SHA256 of the artifact"},
		"install_path":      {Type: "string", Description: "Artifact install path"},
		"enable":            {Type: "boolean", Description: "Enable the service on promotion"},
		"trial_sec":         {Type: "integer", Description: "Seconds until automatic revert (30 to 600, default 180)"},
		"local_check": {Type: "object", Description: "Loopback health check", Required: []string{"kind", "port"}, AdditionalProperties: false, Properties: map[string]proposalSchema{
			"kind":          {Type: "string", Description: "Check protocol", Enum: []string{"http", "tcp"}},
			"port":          {Type: "integer", Description: "Loopback port (1 to 65535)"},
			"path":          {Type: "string", Description: "HTTP check path"},
			"expect_status": {Type: "integer", Description: "Expected HTTP status"},
		}},
	}, (*apiclient.Client).ProposeServiceTrial),
	proposal("promote", "Propose keeping an active trial for human review.", []string{"id", "trial_id"}, map[string]proposalSchema{
		"id":       {Type: "string", Description: "Service ID"},
		"trial_id": {Type: "string", Description: "Active trial ID"},
		"name":     {Type: "string", Description: "Service name"},
		"note":     {Type: "string", Description: "Service note"},
	}, (*apiclient.Client).ProposeServicePromote),
	proposal("revert", "Propose reverting a trial for human review.", []string{"id", "trial_id"}, map[string]proposalSchema{
		"id":       {Type: "string", Description: "Service ID"},
		"trial_id": {Type: "string", Description: "Active trial ID"},
	}, (*apiclient.Client).ProposeServiceRevert),
	proposal("publish", "Propose publishing a service on a hostname for human review.", []string{"service_id", "hostname", "front", "access_mode"}, map[string]proposalSchema{
		"service_id":        {Type: "string", Description: "Service ID"},
		"hostname":          {Type: "string", Description: "Fully qualified domain name"},
		"front":             {Type: "string", Description: "Ingress front", Enum: []string{"nginx", "caddy", "cloudflared"}},
		"origin":            {Type: "string", Description: "Service origin"},
		"path_prefix":       {Type: "string", Description: "Public path prefix"},
		"access_mode":       {Type: "string", Description: "Access policy", Enum: []string{"public", "cloudflare_access", "bearer_header"}},
		"bearer_secret_ref": {Type: "string", Description: "Reference to the bearer secret"},
		"dns_mode":          {Type: "string", Description: "DNS update policy", Enum: []string{"auto", "manual_diff"}},
		"ddns_profile_id":   {Type: "string", Description: "DNS write profile ID"},
		"proxied":           {Type: "boolean", Description: "Proxy the DNS record"},
		"health_path":       {Type: "string", Description: "Health check path"},
		"declare":           {Type: "boolean", Description: "Record the service declaration on approval"},
	}, (*apiclient.Client).ProposeServicePublish),
}

func (schema proposalSchema) validate(args map[string]any) error {
	for _, key := range schema.Required {
		if args[key] == nil {
			return fmt.Errorf("missing %s", key)
		}
	}
	for key, value := range args {
		field, ok := schema.Properties[key]
		if !ok || value == nil {
			return errors.New("invalid tool argument")
		}
		if s, ok := value.(string); ok {
			if (slices.Contains(schema.Required, key) && strings.TrimSpace(s) == "") || (len(field.Enum) > 0 && !slices.Contains(field.Enum, s)) {
				return fmt.Errorf("invalid %s", key)
			}
		}
		if field.Properties != nil {
			obj, _ := value.(map[string]any)
			if err := field.validate(obj); err != nil {
				return err
			}
		}
	}
	return nil
}

func (tool proposalTool) call(ctx context.Context, c *apiclient.Client, args map[string]any) map[string]any {
	if err := tool.schema.validate(args); err != nil {
		return toolResult(nil, err)
	}
	raw, err := json.Marshal(args)
	if err != nil {
		return toolResult(nil, err)
	}
	result, err := tool.submit(ctx, c, raw)
	if err != nil {
		return toolResult(nil, err)
	}
	return toolResult(apiclient.ProposalReceipt(result), nil)
}
