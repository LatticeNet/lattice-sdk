package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/LatticeNet/lattice-sdk/apiclient"
	"github.com/LatticeNet/lattice-sdk/model"
)

func runProposal(ctx context.Context, cfg apiclient.Config, args []string, out, diag io.Writer) int {
	const usage = "Usage: lattice propose trial|promote|revert|publish [flags] [-json]"
	if len(args) == 0 {
		fmt.Fprintln(diag, usage)
		return 2
	}
	fs := flag.NewFlagSet("lattice propose "+args[0], flag.ContinueOnError)
	fs.SetOutput(diag)
	raw := fs.Bool("json", false, "Print the pending proposal as JSON")
	reason := fs.String("reason", "", "Reason for the change")
	var trial model.ServiceTrialProposalRequest
	var check model.ServiceLocalCheck
	var publish model.ServicePublishProposalRequest
	var id, trialID, name, note string
	switch args[0] {
	case "trial":
		fs.StringVar(&trial.NodeID, "node", "", "Node ID (required)")
		fs.StringVar(&trial.Unit, "unit", "", "Systemd unit name (required)")
		fs.StringVar(&trial.Mode, "mode", "unit", "unit or dropin")
		fs.StringVar(&trial.ExecStart, "exec-start", "", "Systemd ExecStart")
		fs.IntVar(&trial.MemoryMaxMB, "memory-max-mb", 0, "Memory limit in MB")
		fs.IntVar(&trial.CPUQuotaPct, "cpu-quota-pct", 0, "CPU quota in percent")
		fs.IntVar(&trial.TrialSec, "trial-sec", 180, "Seconds before automatic revert (30 to 600)")
		fs.StringVar(&check.Kind, "check-kind", "", "Loopback check: http or tcp")
		fs.IntVar(&check.Port, "check-port", 0, "Loopback port")
		fs.StringVar(&check.Path, "check-path", "", "HTTP check path (default /)")
	case "promote", "revert":
		fs.StringVar(&id, "id", "", "Service ID (required)")
		fs.StringVar(&trialID, "trial", "", "Trial ID (required)")
		if args[0] == "promote" {
			fs.StringVar(&name, "name", "", "Service name")
			fs.StringVar(&note, "note", "", "Service note")
		}
	case "publish":
		fs.StringVar(&publish.ServiceID, "service", "", "Service ID (required)")
		fs.StringVar(&publish.Hostname, "hostname", "", "Fully qualified domain name (required)")
		fs.StringVar(&publish.Front, "front", "", "nginx, caddy or cloudflared (required)")
		fs.StringVar(&publish.AccessMode, "access", "public", "public, cloudflare_access or bearer_header")
		fs.StringVar(&publish.BearerSecretRef, "bearer-secret-ref", "", "Secret reference for bearer_header access")
		fs.StringVar(&publish.DNSMode, "dns-mode", "auto", "auto or manual_diff")
		fs.StringVar(&publish.HealthPath, "health-path", "/", "HTTP health check path")
	default:
		fmt.Fprintln(diag, usage)
		return 2
	}
	if err := fs.Parse(args[1:]); err != nil {
		return flagExit(err)
	}
	if fs.NArg() != 0 {
		fs.Usage()
		return 2
	}
	switch args[0] {
	case "trial":
		if strings.TrimSpace(trial.NodeID) == "" || !strings.HasSuffix(trial.Unit, ".service") || (trial.Mode != "unit" && trial.Mode != "dropin") || trial.TrialSec < 30 || trial.TrialSec > 600 {
			fs.Usage()
			return 2
		}
		if check.Kind != "" || check.Port != 0 || check.Path != "" {
			if (check.Kind != "http" && check.Kind != "tcp") || check.Port < 1 || check.Port > 65535 || (check.Kind == "tcp" && check.Path != "") {
				fmt.Fprintln(diag, "set -check-kind http|tcp and -check-port 1..65535; -check-path is HTTP only")
				return 2
			}
			if check.Kind == "http" && check.Path == "" {
				check.Path = "/"
			}
			trial.LocalCheck = &check
		}
	case "promote", "revert":
		if strings.TrimSpace(id) == "" || strings.TrimSpace(trialID) == "" {
			fs.Usage()
			return 2
		}
	case "publish":
		if strings.TrimSpace(publish.ServiceID) == "" || strings.TrimSpace(publish.Hostname) == "" ||
			!slices.Contains([]string{"nginx", "caddy", "cloudflared"}, publish.Front) ||
			!slices.Contains([]string{"public", "cloudflare_access", "bearer_header"}, publish.AccessMode) ||
			(publish.DNSMode != "auto" && publish.DNSMode != "manual_diff") {
			fs.Usage()
			return 2
		}
	}
	client, err := apiclient.New(cfg)
	var result model.ServiceProposalResult
	if err == nil {
		switch args[0] {
		case "trial":
			trial.Reason = *reason
			result, err = client.ProposeServiceTrial(ctx, trial)
		case "promote":
			result, err = client.ProposeServicePromote(ctx, model.ServicePromoteProposalRequest{ID: id, TrialID: trialID, Name: name, Note: note, Reason: *reason})
		case "revert":
			result, err = client.ProposeServiceRevert(ctx, model.ServiceRevertProposalRequest{ID: id, TrialID: trialID, Reason: *reason})
		case "publish":
			publish.Reason = *reason
			result, err = client.ProposeServicePublish(ctx, publish)
		}
	}
	if err == nil {
		err = printProposal(out, *raw, result)
	}
	if err != nil {
		fmt.Fprintln(diag, apiclient.SanitizeText(err.Error()))
		return 1
	}
	return 0
}

func printProposal(out io.Writer, raw bool, result model.ServiceProposalResult) error {
	receipt := apiclient.ProposalReceipt(result)
	if raw {
		return json.NewEncoder(out).Encode(receipt)
	}
	oneLine := strings.NewReplacer("\n", " ", "\t", " ")
	for _, key := range []string{"approval_id", "trial_id", "status", "plan_sha256", "review_path"} {
		if value, ok := receipt[key]; ok {
			if _, err := fmt.Fprintf(out, "%s: %s\n", key, oneLine.Replace(value)); err != nil {
				return err
			}
		}
	}
	return nil
}
