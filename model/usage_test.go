package model

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestUsageReportWire(t *testing.T) {
	const payload = `{"node_id":"edge-01","collected_at":"2026-12-24T09:30:00Z","window_sec":300,"kernel_net":{"udp_in_errors":0,"udp_rcvbuf_errors":12,"udp_sndbuf_errors":0,"tcp_retrans_segs":43,"listen_overflows":0,"listen_drops":0},"services":[{"local_key":"systemd/example.service","cpu_percent":0.42,"mem_bytes":28311552,"io_bps":1024.5}]}`
	var report UsageReport
	dec := json.NewDecoder(strings.NewReader(payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&report); err != nil {
		t.Fatal(err)
	}
	if report.WindowSec != 300 || report.KernelNet.UDPRcvbufErrors != 12 || report.Services[0].IOBps != 1024.5 {
		t.Fatalf("report = %+v", report)
	}
	out, err := json.Marshal(report)
	if err != nil || string(out) != payload {
		t.Fatalf("round trip: %s, %v", out, err)
	}
	report.KernelNet = nil
	report.Services[0].IOBps = 0
	out, err = json.Marshal(report)
	if err != nil || strings.Contains(string(out), "kernel_net") || strings.Contains(string(out), "io_bps") {
		t.Fatalf("optional fields: %s, %v", out, err)
	}
}

func TestUsageAndReplayFields(t *testing.T) {
	at := time.Date(2026, 12, 24, 9, 30, 0, 0, time.UTC)
	for key, value := range map[string]any{
		`"memory_anon_swap":2048`:          Metrics{MemoryAnonSwap: 2048},
		`"sent_at":"2026-12-24T09:30:00Z"`: FactBatch{SentAt: at},
	} {
		out, err := json.Marshal(value)
		if err != nil || !strings.Contains(string(out), key) {
			t.Errorf("want %s in %s, %v", key, out, err)
		}
	}
}
