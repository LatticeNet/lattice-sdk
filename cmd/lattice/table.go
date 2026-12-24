package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/LatticeNet/lattice-sdk/apiclient"
)

type serviceRow struct {
	ID, Title, Health, Supervisor string
	NodeID                        string `json:"node_id"`
	Usage                         *struct {
		CPU    json.Number `json:"cpu_percent"`
		Memory json.Number `json:"mem_bytes"`
	} `json:"usage"`
}

func render(out io.Writer, name string, body json.RawMessage) error {
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	row := func(fields ...string) {
		for i, s := range fields {
			// Keep an observed name from adding columns or forging a second row.
			s = strings.ReplaceAll(strings.ReplaceAll(apiclient.SanitizeText(s), "\t", " "), "\n", " ")
			if s == "" {
				s = "-"
			}
			fields[i] = s
		}
		fmt.Fprintln(w, strings.Join(fields, "\t"))
	}
	switch name {
	case "services", "service":
		var report struct {
			Services []serviceRow
			Service  serviceRow
			Usage    *struct {
				Series []struct {
					Name, Unit string
					Avg        []json.Number
				}
			}
		}
		if err := json.Unmarshal(body, &report); err != nil {
			return err
		}
		if name == "service" {
			report.Services = []serviceRow{report.Service}
		}
		row("SERVICE ID", "TITLE", "NODE", "HEALTH", "SUPERVISOR", "CPU %", "MEM BYTES")
		for _, s := range report.Services {
			var cpu, mem string
			if s.Usage != nil {
				cpu = s.Usage.CPU.String()
				mem = s.Usage.Memory.String()
			}
			row(s.ID, s.Title, s.NodeID, s.Health, s.Supervisor, cpu, mem)
		}
		if report.Usage != nil {
			row("SERIES", "UNIT", "BUCKETS", "LAST AVG")
			for _, s := range report.Usage.Series {
				last := ""
				if n := len(s.Avg); n > 0 {
					last = s.Avg[n-1].String()
				}
				row(s.Name, s.Unit, fmt.Sprint(len(s.Avg)), last)
			}
		}
	case "names":
		var report struct {
			Names []struct {
				Name, Type, Zone, End, Reason string
				NodeID                        string `json:"node_id"`
				ServiceID                     string `json:"service_id"`
			}
		}
		if err := json.Unmarshal(body, &report); err != nil {
			return err
		}
		row("NAME", "TYPE", "ZONE", "END", "NODE", "SERVICE ID", "REASON")
		for _, r := range report.Names {
			row(r.Name, r.Type, r.Zone, r.End, r.NodeID, r.ServiceID, r.Reason)
		}
	case "nodes":
		var nodes []struct {
			ID, Name, Reachability, Role string
			PublicIP                     string `json:"public_ip"`
		}
		if err := json.Unmarshal(body, &nodes); err != nil {
			return err
		}
		row("NODE ID", "NAME", "STATUS", "ROLE", "PUBLIC IP")
		for _, n := range nodes {
			row(n.ID, n.Name, n.Reachability, n.Role, n.PublicIP)
		}
	case "placement":
		var report struct {
			Nodes []struct {
				NodeID                            string `json:"node_id"`
				Name, Arch, Region, Basis, Reason string
				CPU                               json.Number `json:"free_cpu_cores"`
				Memory                            json.Number `json:"free_mem_bytes"`
				Disk                              json.Number `json:"free_disk_bytes"`
			}
		}
		if err := json.Unmarshal(body, &report); err != nil {
			return err
		}
		row("NODE ID", "NAME", "ARCH", "REGION", "BASIS", "FREE CORES", "FREE MEM B", "FREE DISK B", "EXCLUDED BY")
		for _, n := range report.Nodes {
			row(n.NodeID, n.Name, n.Arch, n.Region, n.Basis, n.CPU.String(), n.Memory.String(), n.Disk.String(), n.Reason)
		}
	case "incidents":
		var report struct {
			Incidents []struct {
				ID, State, Severity, Kind, Title string
				NodeID                           string `json:"node_id"`
			}
		}
		if err := json.Unmarshal(body, &report); err != nil {
			return err
		}
		row("INCIDENT ID", "NODE", "STATE", "SEVERITY", "KIND", "TITLE")
		for _, r := range report.Incidents {
			row(r.ID, r.NodeID, r.State, r.Severity, r.Kind, r.Title)
		}
	}
	return w.Flush()
}
