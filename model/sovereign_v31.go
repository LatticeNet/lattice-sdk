package model

import "time"

// DiskMount describes one real block-backed filesystem mounted on a node,
// allowing the console to separate the root/system disk from attached or
// external volumes (/opt, /data, /mnt/*, /Volumes/*).
type DiskMount struct {
	MountPoint string `json:"mount_point"`
	Device     string `json:"device,omitempty"`
	FSType     string `json:"fs_type,omitempty"`
	Role       string `json:"role"` // "system" | "attached"
	UsedBytes  uint64 `json:"used_bytes"`
	TotalBytes uint64 `json:"total_bytes"`
	ReadOnly   bool   `json:"read_only,omitempty"`
}

// HostUserSummary describes a local login-capable or privileged account on a
// node (read from /etc/passwd & group membership without ever touching shadow
// hashes).
type HostUserSummary struct {
	Username   string   `json:"username"`
	UID        int      `json:"uid"`
	Home       string   `json:"home,omitempty"`
	Shell      string   `json:"shell,omitempty"`
	Groups     []string `json:"groups,omitempty"`
	Privileged bool     `json:"privileged,omitempty"` // root (uid 0) or sudo/wheel/admin member
}

// NodeAssessmentCheck is one deterministic posture / environment check inside
// NodeEnvironmentAssessment.
type NodeAssessmentCheck struct {
	ID       string `json:"id"`       // e.g. "tcp_bbr", "qdisc_fq", "mptcp_disabled", "swap_headroom", "disk_headroom", "ssh_posture"
	Category string `json:"category"` // "network" | "compute" | "storage" | "security"
	Status   string `json:"status"`   // "pass" | "warn" | "info"
	Title    string `json:"title"`
	Detail   string `json:"detail,omitempty"`
}

// NodeEnvironmentAssessment captures a node's evaluated compute tier, kernel
// networking posture, and architecture readiness, refreshed on enrollment and
// every AssessmentIntervalHours (default 24h).
type NodeEnvironmentAssessment struct {
	Score            int                   `json:"score"`              // 0-100 composite posture score
	Grade            string                `json:"grade"`              // "S" | "A" | "B" | "C"
	CPUTier          string                `json:"cpu_tier,omitempty"` // "high-perf" | "standard" | "burstable" | "arm-efficient"
	CPUBogoMIPS      float64               `json:"cpu_bogomips,omitempty"`
	CPUMHz           float64               `json:"cpu_mhz,omitempty"`
	AESHardware      bool                  `json:"aes_hardware,omitempty"`
	TCPCongestion    string                `json:"tcp_congestion,omitempty"` // e.g. "bbr", "cubic"
	DefaultQdisc     string                `json:"default_qdisc,omitempty"`  // e.g. "fq", "fq_codel", "pfifo_fast"
	MPTCPDisabled    *bool                 `json:"mptcp_disabled,omitempty"`
	IPv4Forwarding   *bool                 `json:"ipv4_forwarding,omitempty"`
	IPv6Available    bool                  `json:"ipv6_available,omitempty"`
	Checks           []NodeAssessmentCheck `json:"checks,omitempty"`
	EvaluatedAt      time.Time             `json:"evaluated_at,omitzero"`
	NextEvaluationAt time.Time             `json:"next_evaluation_at,omitzero"`
	IntervalHours    int                   `json:"interval_hours,omitempty"` // default 24
}

// MachineProfile billing modes so free/sponsored/self-owned hardware is a
// valid, non-anomalous inventory state distinct from unconfigured nodes.
const (
	BillingModeRecurring = "recurring" // default when price_cents > 0 or renewal_cycle != ""
	BillingModeFree      = "free"      // explicitly $0 / sponsored / self-owned hardware; valid & non-anomalous
	BillingModeOneTime   = "one_time"  // lifetime / bought hardware with no recurring bill
)

// Workload kinds extending v3.0 WorkloadUnit into a unified platform + open
// protocol model (Lattice Workload Protocol v1).
const (
	WorkloadKindSystemd       = "systemd"
	WorkloadKindDockerCompose = "docker_compose"
	WorkloadKindCronJob       = "cron_job"
	WorkloadKindStaticSite    = "static_site"
	WorkloadKindNativeWorker  = "native_worker" // built with lattice-sdk/workload (auto-mounts /__lattice/v1/inspect)
	WorkloadKindNativePages   = "native_pages"  // multi-edge versioned static/SSR site bundle
	WorkloadKindCustomDriver  = "custom_driver" // managed by an installed plugin driver over LWP v1

	WorkloadOriginDeclared = "declared" // authored in Lattice Cloud Services
	WorkloadOriginAdopted  = "adopted"  // adopted non-disruptively from an existing live host service
)

// WorkloadInspectReport is the standardized payload returned by any service
// implementing `GET /__lattice/v1/inspect` (via Unix socket or loopback HTTP)
// or synthesized by the node-agent's LWP v1 adapter.
type WorkloadInspectReport struct {
	ProtocolVersion string             `json:"protocol_version"` // "lwp.v1"
	WorkloadSlug    string             `json:"workload_slug"`
	NodeID          string             `json:"node_id,omitempty"`
	State           string             `json:"state"` // "ready" | "degraded" | "draining" | "stopped"
	BuildVersion    string             `json:"build_version,omitempty"`
	BuildCommit     string             `json:"build_commit,omitempty"`
	PID             int                `json:"pid,omitempty"`
	UptimeSeconds   int64              `json:"uptime_seconds,omitempty"`
	RSSBytes        uint64             `json:"rss_bytes,omitempty"`
	Goroutines      int                `json:"goroutines,omitempty"`
	RequestsTotal   uint64             `json:"requests_total,omitempty"`
	ErrorsTotal     uint64             `json:"errors_total,omitempty"`
	P95LatencyMs    float64            `json:"p95_latency_ms,omitempty"`
	Upstreams       map[string]string  `json:"upstreams,omitempty"` // upstream_ref -> "healthy" | "degraded" | "unreachable"
	Metrics         map[string]float64 `json:"metrics,omitempty"`
	Meta            map[string]string  `json:"meta,omitempty"`
	LastError       string             `json:"last_error,omitempty"`
	InspectedAt     time.Time          `json:"inspected_at,omitzero"`
}
