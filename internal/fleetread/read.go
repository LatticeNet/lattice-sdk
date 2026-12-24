// Package fleetread defines the reads shared by the CLI and the stdio server.
package fleetread

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strconv"
	"strings"

	"github.com/LatticeNet/lattice-sdk/apiclient"
)

type Parameter struct {
	Type        string `json:"type"`
	Description string `json:"description"`
}

type Command struct {
	Name        string
	Tool        string
	Description string
	Params      map[string]Parameter
}

var Commands = []Command{
	{"services", "lattice_list_services", "List visible services and their health.", map[string]Parameter{
		"node_id": {"string", "Node ID"}, "health": {"string", "Service health"},
		"category": {"string", "Service category"}, "supervisor": {"string", "Service supervisor"},
		"system": {"boolean", "Include system services"}, "q": {"string", "Search services"},
	}},
	{"service", "lattice_get_service", "Read one service, its relations and optional usage history.", map[string]Parameter{
		"id": {"string", "Full service ID"}, "range": {"string", "Include usage over this range, e.g. 24h"},
	}},
	{"names", "lattice_list_names", "List DNS records and where each path ends.", map[string]Parameter{
		"node_id": {"string", "Destination node ID"}, "end": {"string", "Path endpoint kind"}, "zone": {"string", "DNS zone"},
	}},
	{"nodes", "lattice_list_nodes", "List visible nodes and their reachability.", map[string]Parameter{
		"status": {"string", "online, offline or never"}, "q": {"string", "Search node ID or name"},
	}},
	{"placement", "lattice_rank_placement", "Rank nodes by available capacity and explain exclusions.", map[string]Parameter{
		"min_mem_mb": {"integer", "Minimum free memory in MB"}, "min_cpu_cores": {"number", "Minimum free CPU cores"},
		"min_disk_gb": {"number", "Minimum free disk in GB"}, "min_traffic_gb": {"number", "Minimum traffic left in GB"},
		"arch": {"string", "CPU architecture"}, "region": {"string", "Region or country"},
		"reachability": {"string", "Comma-separated public_v4, public_v6, direct, port_forward, wireguard"},
		"window":       {"string", "Capacity window: 24h or 7d"},
	}},
	{"incidents", "lattice_list_incidents", "List visible incidents, active first.", map[string]Parameter{
		"node_id": {"string", "Node ID"}, "state": {"string", "Comma-separated pending, open, acknowledged, resolved"}, "limit": {"integer", "Maximum number of incidents"},
	}},
}

func (cmd Command) Read(ctx context.Context, c *apiclient.Client, q url.Values) (json.RawMessage, error) {
	switch cmd.Name {
	case "services":
		return c.Services(ctx, q)
	case "service":
		id := q.Get("id")
		if strings.TrimSpace(id) == "" {
			return nil, errors.New("service requires an id")
		}
		item, err := c.ServiceItem(ctx, id)
		if err != nil || q.Get("range") == "" {
			return item, err
		}
		var page map[string]json.RawMessage
		if err := json.Unmarshal(item, &page); err != nil || page == nil {
			return nil, errors.New("invalid service page")
		}
		usage, err := c.ServiceUsage(ctx, id, q.Get("range"))
		if err != nil {
			return nil, err
		}
		page["usage"] = usage
		return json.Marshal(page)
	case "names":
		body, err := c.Names(ctx)
		if err != nil || len(q) == 0 {
			return body, err
		}
		var response map[string]json.RawMessage
		if err := json.Unmarshal(body, &response); err != nil {
			return nil, err
		}
		names, err := filter(response["names"], q)
		if err != nil {
			return nil, err
		}
		response["names"] = names
		return json.Marshal(response)
	case "nodes":
		body, err := c.Nodes(ctx)
		if err != nil || len(q) == 0 {
			return body, err
		}
		return filter(body, q)
	case "placement":
		return c.Placement(ctx, q)
	case "incidents":
		var limit int
		if q.Has("limit") {
			n, err := strconv.Atoi(q.Get("limit"))
			if err != nil || n < 1 {
				return nil, errors.New("limit must be a positive integer")
			}
			limit = n
		}
		return c.IncidentsForNode(ctx, q.Get("node_id"), q.Get("state"), limit)
	default:
		return nil, errors.New("unknown read-only command")
	}
}

// The names and nodes endpoints return full lists. Keep each matching row
// intact, including future fields and counters too large for float64.
func filter(body json.RawMessage, q url.Values) (json.RawMessage, error) {
	var rows []json.RawMessage
	if err := json.Unmarshal(body, &rows); err != nil {
		return nil, err
	}
	out := rows[:0]
	text := strings.ToLower(q.Get("q"))
	for _, row := range rows {
		var r struct {
			ID, Name, Reachability, End, Zone string
			NodeID                            string `json:"node_id"`
			DisplayName                       string `json:"display_name"`
		}
		if err := json.Unmarshal(row, &r); err != nil {
			return nil, err
		}
		if (q.Has("end") && q.Get("end") != r.End) ||
			(q.Has("zone") && !strings.EqualFold(q.Get("zone"), r.Zone)) ||
			(q.Has("node_id") && q.Get("node_id") != r.NodeID) ||
			(q.Has("status") && q.Get("status") != r.Reachability) {
			continue
		}
		if text != "" && !strings.Contains(strings.ToLower(r.ID+" "+r.Name+" "+r.DisplayName), text) {
			continue
		}
		out = append(out, row)
	}
	return json.Marshal(out)
}
