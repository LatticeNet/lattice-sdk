package model

import "time"

// UsageReport carries five-minute samples to POST /api/agent/usage.
type UsageReport struct {
	NodeID      string               `json:"node_id"`
	CollectedAt time.Time            `json:"collected_at"`
	WindowSec   int                  `json:"window_sec"`
	KernelNet   *KernelNetUsage      `json:"kernel_net,omitempty"`
	Services    []ServiceUsageSample `json:"services,omitempty"`
}

// KernelNetUsage holds counter deltas over one window, not lifetime totals.
type KernelNetUsage struct {
	UDPInErrors     uint64 `json:"udp_in_errors"`
	UDPRcvbufErrors uint64 `json:"udp_rcvbuf_errors"`
	UDPSndbufErrors uint64 `json:"udp_sndbuf_errors"`
	TCPRetransSegs  uint64 `json:"tcp_retrans_segs"`
	ListenOverflows uint64 `json:"listen_overflows"`
	ListenDrops     uint64 `json:"listen_drops"`
}

// ServiceUsageSample identifies a service without its service:<node>/ prefix.
type ServiceUsageSample struct {
	LocalKey   string  `json:"local_key"`
	CPUPercent float64 `json:"cpu_percent"`      // 100 is one core.
	MemBytes   uint64  `json:"mem_bytes"`        // Anonymous memory plus swap.
	IOBps      float64 `json:"io_bps,omitempty"` // Read and write bytes per second.
}
