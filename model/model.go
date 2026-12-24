package model

import "time"

const (
	TaskQueued   = "queued"
	TaskLeased   = "leased"
	TaskFinished = "finished"
	TaskFailed   = "failed"
	// TaskCancelled is an operator-cancelled task. Only a queued task can be
	// cancelled (a leased task is already running on the agent and cannot be
	// reliably stopped from the server); it is then never leased.
	TaskCancelled = "cancelled"

	TerminalPending = "pending"
	TerminalOpen    = "open"
	TerminalClosed  = "closed"
	TerminalFailed  = "failed"

	ApprovalPending  = "pending"
	ApprovalApproved = "approved"
	ApprovalRejected = "rejected"
	ApprovalApplied  = "applied"

	PluginStatusVerified  = "verified"
	PluginStatusInstalled = "installed"
	PluginStatusActive    = "active"
	PluginStatusDisabled  = "disabled"
)

type User struct {
	ID           string   `json:"id"`
	Username     string   `json:"username"`
	PasswordHash string   `json:"password_hash"`
	Scopes       []string `json:"scopes"`
	// ServerAllowlist confines this operator to a set of nodes, exactly as the
	// same field on Token confines an API caller. Empty means every node, which
	// is what every existing account has and so preserves their access across
	// the upgrade. "*" is accepted as an explicit spelling of the same thing.
	//
	// Without this a human account could only be narrowed by scope, never by
	// node: the confinement machinery existed and was enforced everywhere, but
	// only an API token could express it.
	ServerAllowlist    []string `json:"server_allowlist,omitempty"`
	TOTPEnabled        bool     `json:"totp_enabled"`
	TOTPSecret         string   `json:"totp_secret,omitempty"`
	RecoveryCodeHashes []string `json:"recovery_code_hashes,omitempty"`
	// LastTOTPStep is the highest RFC-6238 counter accepted for this user. A
	// successful verification must present a strictly greater step, which makes
	// each code single-use and prevents replay within the validity window.
	LastTOTPStep uint64 `json:"last_totp_step,omitempty"`
	// SecurityEpoch is bumped on password change, 2FA disable, or admin revoke.
	// Sessions carry the epoch at which they were minted; a session whose epoch
	// is older than the user's current epoch is rejected, so privilege-reducing
	// events invalidate all existing sessions.
	SecurityEpoch uint64    `json:"security_epoch,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
}

type Token struct {
	ID              string    `json:"id"`
	Name            string    `json:"name"`
	Tier            string    `json:"tier,omitempty"` // "" (legacy) | "automation" | "break_glass"
	TokenHash       string    `json:"token_hash"`
	ActorID         string    `json:"actor_id"`
	Scopes          []string  `json:"scopes"`
	ServerAllowlist []string  `json:"server_allowlist"`
	ExpiresAt       time.Time `json:"expires_at,omitzero"`
	LastUsedAt      time.Time `json:"last_used_at,omitzero"`
	RevokedAt       time.Time `json:"revoked_at,omitzero"`
	CreatedAt       time.Time `json:"created_at"`
}

type Node struct {
	ID                  string            `json:"id"`
	LatticeIdentityUUID string            `json:"lattice_identity_uuid,omitempty"`
	Name                string            `json:"name"`
	DisplayName         string            `json:"display_name,omitempty"`
	Slug                string            `json:"slug,omitempty"`
	Labels              map[string]string `json:"labels,omitempty"`
	PillarRoles         []string          `json:"pillar_roles,omitempty"`
	Lifecycle           string            `json:"lifecycle,omitempty"`            // enrolling | active | cordoned | draining | decommissioned
	ConnectivityProfile string            `json:"connectivity_profile,omitempty"` // always_on | intermittent | sleep_wake
	Reachability        *NodeReachability `json:"reachability,omitempty"`
	SealPublicKey       string            `json:"seal_public_key,omitempty"` // X25519 recipient public key for zero-plaintext SecretEnvelope
	Comment             string            `json:"comment,omitempty"`
	TokenHash           string            `json:"token_hash"`
	Tags                []string          `json:"tags"`
	Role                string            `json:"role"`
	// Inventory is operator-registered provenance/quality metadata (dashboard
	// fleet inventory). Operator-owned; agents never report or overwrite it.
	Inventory          *NodeInventory `json:"inventory,omitempty"`
	WireGuardIP        string         `json:"wireguard_ip"`
	WireGuardPublicKey string         `json:"wireguard_public_key,omitempty"`
	WireGuardEndpoint  string         `json:"wireguard_endpoint,omitempty"`
	WireGuardPort      int            `json:"wireguard_port,omitempty"`
	PublicIP           string         `json:"public_ip"`
	PublicIPv6         string         `json:"public_ipv6,omitempty"`
	// InternalIP / InternalIPv6 are the node's LAN/primary-interface addresses,
	// reported by the agent. Informational (not geocoded); private ranges allowed.
	InternalIP   string `json:"internal_ip,omitempty"`
	InternalIPv6 string `json:"internal_ipv6,omitempty"`
	AgentVersion string `json:"agent_version"`
	Online       bool   `json:"online"`
	// OnlineSince is when the current run of Online began. The heartbeat path
	// sets it on the beat that turns Online from false to true and leaves it
	// alone on every later beat, so the control plane can say how long a node
	// has been reporting rather than only that it is. Zero for records written
	// before the field existed and for nodes that have never reported; the
	// server omits a zero value from the wire rather than sending year 0001.
	OnlineSince time.Time `json:"online_since,omitzero"`
	Disabled    bool      `json:"disabled,omitempty"`
	// DisabledAt is when an operator disabled the node, zero while it is
	// enabled. It gives the disabled state a "since", the way LastSeen does for
	// offline and CreatedAt does for never reported.
	DisabledAt time.Time `json:"disabled_at,omitzero"`
	// AgentSourceAllowlist optionally restricts node-agent bearer-token use to
	// exact source IPs or CIDR prefixes as resolved by the server's client-IP
	// trust policy. Empty means no source-address restriction.
	AgentSourceAllowlist []string `json:"agent_source_allowlist,omitempty"`
	// TokenLastUsedAt is coarse lifecycle telemetry for the node credential. It
	// is updated only after successful bearer-token authentication and may be
	// write-throttled by the server to avoid heartbeat write amplification.
	TokenLastUsedAt time.Time `json:"token_last_used_at,omitzero"`
	// LastSeen is the node's last heartbeat. A node that has never reported
	// has none, and the field is absent rather than year 0001.
	LastSeen                time.Time                  `json:"last_seen,omitzero"`
	Metrics                 Metrics                    `json:"metrics"`
	HostFacts               HostFacts                  `json:"host_facts"`
	Assessment              *NodeEnvironmentAssessment `json:"assessment,omitempty"`
	AssessmentIntervalHours int                        `json:"assessment_interval_hours,omitempty"`
	Geo                     *NodeGeo                   `json:"geo,omitempty"`
	AgentDebug              AgentDebugPolicy           `json:"agent_debug"`
	// Trace is this node's sing-box trace collection policy. It sits beside
	// AgentDebug rather than in its own map because it is node behaviour, not a
	// separate resource: it is audited but never goes through the approval
	// chain, since it changes what the agent subscribes to and never touches
	// the node's own configuration.
	Trace TracePolicy `json:"trace"`
	// AgentLaunch is the last operator-authored installer/startup profile used
	// to generate an enrollment or reconfigure command. It is advisory desired
	// state, not proof of the currently running process flags.
	AgentLaunch *AgentLaunchConfig `json:"agent_launch,omitempty"`
	// TerminalTransport is the operator-owned per-node terminal transport: "poll"
	// (default) or "stream". Empty is treated as the deployment default. It is the
	// rollout lever for promoting the streaming terminal one node at a time; the
	// agent reads it from its polled AgentConfig and applies it to new sessions.
	TerminalTransport string `json:"terminal_transport,omitempty"`
	// IPConfig is the operator-owned, per-node override for how the agent
	// discovers its public IPs (mirrors the agent's -ip-mode/-ip-resolvers
	// flags). nil means "no override" — the agent keeps its startup flags. It is
	// pushed down through the polled AgentConfig.
	IPConfig *NodeIPConfig `json:"ip_config,omitempty"`
	// GroupIDs is the node's resolved group memberships. It is a server-computed,
	// read-only convenience field (the union of every group whose explicit
	// Members or display Selector resolves this node); it is never authored by a
	// client and is not persisted as node intent. Tags/Role remain the underlying
	// facts that selectors read.
	GroupIDs []string `json:"group_ids,omitempty"`
	// ProbeMethods are the monitor kinds this node's agent runs
	// (MonitorType* values), as its last hello or heartbeat reported them.
	// Empty means an agent older than design 29 M2a, which reports nothing
	// and runs exactly tcp and http (EffectiveProbeMethods). A source is
	// handed only the checks whose kind it runs.
	ProbeMethods []string `json:"probe_methods,omitempty"`
	// ProbeRefusals are kinds this agent implements but this host will not
	// let it run, each with a PathReason* code (icmp_not_permitted when the
	// kernel's ping_group_range excludes the agent's group). A refused kind
	// is not in ProbeMethods.
	ProbeRefusals map[string]string `json:"probe_refusals,omitempty"`
	// Beacon is what the agent last reported about its beacon responder
	// (design 29 D12), nil for an agent that reports nothing.
	Beacon *BeaconFacts `json:"beacon,omitempty"`
	// AgentLevel, AgentWithheld and AgentFrozen are the agent's last
	// AgentLevelReport: the level the node set for itself, what that level
	// withholds, and whether the operator froze it on the node. All three are
	// empty for an agent older than levels, which runs as an open one.
	AgentLevel    string    `json:"agent_level,omitempty"`
	AgentWithheld []string  `json:"agent_withheld,omitempty"`
	AgentFrozen   bool      `json:"agent_frozen,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
}

// AgentDebugPolicy is the operator-owned diagnostic mode for a node-agent. When
// Enabled is true the agent emits verbose non-secret diagnostics locally on the
// node. Collect controls whether those diagnostics are also shipped back to the
// server log store. Server-managed debug collection defaults to true when
// enabled, but operators may keep local node debug output without central
// collection by setting Collect=false.
type AgentDebugPolicy struct {
	Enabled   bool      `json:"enabled"`
	Collect   bool      `json:"collect"`
	UpdatedAt time.Time `json:"updated_at,omitzero"`
}

// AgentDebugConfig is the runtime policy an agent polls from the server. It is
// intentionally small and non-secret so older agents can ignore it safely.
type AgentDebugConfig struct {
	Enabled       bool `json:"enabled"`
	Collect       bool `json:"collect"`
	MaxLineBytes  int  `json:"max_line_bytes,omitempty"`
	MaxBatchLines int  `json:"max_batch_lines,omitempty"`
}

// AgentLaunchConfig mirrors lattice-agent startup flags/env vars used by the
// dashboard's enroll/reconfigure command generator. Runtime overrides that
// already-running agents poll remain in AgentConfig instead.
type AgentLaunchConfig struct {
	AllowExec             bool   `json:"allow_exec"`
	AllowRootExec         bool   `json:"allow_root_exec"`
	NoExec                bool   `json:"no_exec"`
	AllowTerminal         bool   `json:"allow_terminal"`
	TerminalTransport     string `json:"terminal_transport,omitempty"`
	SSHAlerts             bool   `json:"ssh_alerts"`
	SingBoxDiscover       bool   `json:"singbox_discover"`
	SingBoxBin            string `json:"singbox_bin,omitempty"`
	ProxyUsageFile        string `json:"proxy_usage_file,omitempty"`
	ProxyUsageURL         string `json:"proxy_usage_url,omitempty"`
	ProxyUsageXrayAPI     string `json:"proxy_usage_xray_api,omitempty"`
	ProxyUsageXrayBin     string `json:"proxy_usage_xray_bin,omitempty"`
	ProxyUsageXrayPattern string `json:"proxy_usage_xray_pattern,omitempty"`
	// SingBoxStatsAPI is the loopback host:port of the sing-box experimental
	// stats API (ADR-004); empty disables the singbox-stats collector.
	SingBoxStatsAPI string    `json:"singbox_stats_api,omitempty"`
	UpdatedAt       time.Time `json:"updated_at,omitzero"`
}

type AgentConfig struct {
	Debug AgentDebugConfig `json:"debug"`
	// LatticeIdentityUUID is the server-minted, stable node identity used by
	// line discovery metadata and cross-node line graph resolution. Empty means
	// the server has not minted one yet; old agents ignore this field.
	LatticeIdentityUUID string `json:"lattice_identity_uuid,omitempty"`
	// TerminalTransport is the server's per-node override for the agent terminal
	// transport: "poll" or "stream". Empty means "no override" — the agent keeps
	// its startup -terminal-transport / LATTICE_TERMINAL_TRANSPORT value. This is
	// the rollout lever for promoting streaming per node without a redeploy; it
	// affects only sessions opened after the change, never in-flight ones.
	TerminalTransport string `json:"terminal_transport,omitempty"`
	// IPConfig is the server's per-node override for public-IP discovery. nil
	// means "no override" — the agent keeps its startup -ip-mode/-ip-resolvers
	// flags. Old agents that do not know this field ignore it safely.
	IPConfig *NodeIPConfig `json:"ip_config,omitempty"`
	// Beacon carries this node's beacon source id, its path keys as a
	// source and its responder (design 29 D12). Absent when the node has
	// none of them; agents that do not know the field ignore it.
	Beacon *AgentBeaconConfig `json:"beacon,omitempty"`
	// AgentUpdate names the agent update binary to prefetch and the kept
	// downloads to keep (design 31, S4; see agent_prefetch.go). A server
	// that serves prefetch always sends it; nil means an older server.
	AgentUpdate *AgentUpdateConfig `json:"agent_update,omitempty"`
	// CanonicalNodeID is set when the control plane rekeys a legacy/malformed
	// node ID to a canonical node_<base32> ID; agents persist it and switch
	// subsequent calls to it seamlessly.
	CanonicalNodeID string `json:"canonical_node_id,omitempty"`
	// FallbackServers lists ordered backup control-plane base URLs (e.g. on a
	// second registrar domain) the agent dials if the primary server fails.
	FallbackServers []string `json:"fallback_servers,omitempty"`
}

const (
	NodeIPModeAuto     = "auto"     // static override if set, else resolver probe
	NodeIPModeStatic   = "static"   // use the operator-provided static IPs only
	NodeIPModeResolver = "resolver" // always probe the resolvers, ignore static
	NodeIPModeScript   = "script"   // run an operator-provided script on the agent
)

// NodeIPConfig is the operator-owned, per-node override for how the agent
// determines its public IPs. It mirrors the agent's -ip-mode / -ip-resolvers /
// -public-ip startup flags so the server can push a change without a redeploy.
// An empty Mode means "no override". Script discovery is high-trust node-local
// code: the server stores Script for the agent only, and read-facing node views
// should redact Script while keeping ScriptSHA256 for operator confirmation.
type NodeIPConfig struct {
	Mode         string    `json:"mode,omitempty"` // "" | auto | static | resolver | script
	StaticIPv4   string    `json:"static_ipv4,omitempty"`
	StaticIPv6   string    `json:"static_ipv6,omitempty"`
	Resolvers    []string  `json:"resolvers,omitempty"` // IP-echo URLs; empty = agent defaults
	Script       string    `json:"script,omitempty"`    // server->agent only; redact from node views
	ScriptSHA256 string    `json:"script_sha256,omitempty"`
	UpdatedAt    time.Time `json:"updated_at,omitzero"`
}

// AgentDebugBatch carries locally emitted agent diagnostics to the server log
// store when server-side collection is enabled for the node.
type AgentDebugBatch struct {
	NodeID     string    `json:"node_id"`
	Lines      []string  `json:"lines"`
	CapturedAt time.Time `json:"captured_at"`
}

// AgentUpdatePolicy is a server-owned node-agent update intent. It carries no
// secrets: operators provide a public HTTPS binary URL plus the expected SHA-256
// digest, and the server turns that into a reviewed, plan-hash-bound update
// task. AutoPlan never mutates a node directly; it only creates a pending
// approval when the node reports a different AgentVersion and no equivalent
// pending/approved update is already open.
type AgentUpdatePolicy struct {
	NodeID             string `json:"node_id"`
	Enabled            bool   `json:"enabled"`
	AutoPlan           bool   `json:"auto_plan"`
	TargetVersion      string `json:"target_version"`
	BinaryURL          string `json:"binary_url"`
	SHA256             string `json:"sha256"`
	InstallPath        string `json:"install_path"`
	ServiceName        string `json:"service_name"`
	LastPlannedVersion string `json:"last_planned_version,omitempty"`
	// LastPlannedAt and LastAppliedAt are absent until a plan or a confirmed
	// update sets them (omitzero: omitempty never omits a time.Time, and the
	// console reads any value it is sent as a real time).
	LastPlannedAt      time.Time `json:"last_planned_at,omitzero"`
	LastAppliedVersion string    `json:"last_applied_version,omitempty"`
	LastAppliedAt      time.Time `json:"last_applied_at,omitzero"`
	LastError          string    `json:"last_error,omitempty"`
	// LastFetch is what the node's last reported update download did, nil
	// until a task result carries a fetch summary. The control plane writes
	// it; a client that sends it has it ignored.
	LastFetch *AgentUpdateFetch `json:"last_fetch,omitempty"`
	CreatedAt time.Time         `json:"created_at"`
	UpdatedAt time.Time         `json:"updated_at"`
}

// Kinds of download source an AgentUpdateFetchAttempt names. A consumer must
// accept a kind it does not know.
const (
	// AgentFetchKindControlPlane is the binary from the control plane.
	AgentFetchKindControlPlane = "cp"
	// AgentFetchKindControlPlaneGzip is the gzip-compressed binary from the
	// control plane, decompressed on the node.
	AgentFetchKindControlPlaneGzip = "cp.gz"
	// AgentFetchKindUpstream is the uncompressed release asset, either the
	// plan's only source or the control plane's fallback.
	AgentFetchKindUpstream = "up"
	// A mirror's kind is AgentFetchKindMirrorPrefix followed by its id.
)

// Stages an update script can end in, as AgentUpdateFetch.Stage names them.
// A consumer must accept a stage it does not know.
const (
	AgentFetchStagePrepare = "prepare"
	AgentFetchStageFetch   = "fetch"
	AgentFetchStageVerify  = "verify"
	AgentFetchStageUnpack  = "unpack"
	AgentFetchStageInstall = "install"
	AgentFetchStageDone    = "done"
)

// AgentUpdateFetch is the parsed "lattice-agent-fetch v1" line an agent
// update script prints on every exit path (design 31): each fetch it made,
// and the status and stage it exited with. The control plane keeps the last
// one per node, for a success and a failure alike, so a slow download that
// finished is as visible as one that failed.
//
// A task result without the line (an approval planned before the source
// walk, or a script killed before it could print) leaves the previous record
// in place; At says when that one was recorded. The line comes from the
// node, so every value is low-trust telemetry for display, never input to a
// decision.
type AgentUpdateFetch struct {
	// ApprovalID is the approval whose task printed the line.
	ApprovalID string `json:"approval_id"`
	// TargetVersion is the version that approval installs.
	TargetVersion string `json:"target_version,omitempty"`
	// At is when the control plane received the task result.
	At time.Time `json:"at,omitzero"`
	// Fetches lists the fetches in the order the script made them. It is
	// empty when no fetch ran: the script stopped before downloading, or a
	// file kept from an earlier attempt already held the pinned bytes.
	Fetches []AgentUpdateFetchAttempt `json:"fetches,omitempty"`
	// ExitCode is the script's exit status; 0 with Stage "done" is an
	// installed binary whose restart is scheduled.
	ExitCode int `json:"exit_code"`
	// Stage is where the script stopped: prepare, fetch, verify, unpack,
	// install or done.
	Stage string `json:"stage"`
}

// AgentUpdateFetchAttempt is one fetch from one source.
type AgentUpdateFetchAttempt struct {
	// Source is the source's place in the plan's first pass, from 1. A
	// second-pass fetch has 0 here and SecondPass set; Kind names its source.
	Source int `json:"source,omitempty"`
	// SecondPass marks a fetch of the second pass, which gives what is left
	// of the budget to the source that delivered the largest part of its
	// file.
	SecondPass bool `json:"second_pass,omitempty"`
	// Kind is cp, cp.gz, up (the AgentFetchKind constants) or m.<mirror id>.
	Kind string `json:"kind"`
	// ExitCode is the fetcher's exit status: curl's, wget's, or 124 when
	// timeout stopped wget.
	ExitCode int `json:"exit_code"`
	// Bytes is what this fetch added to its file. On a plan with a chunk
	// manifest it counts what was left after the check that followed the
	// fetch.
	Bytes int64 `json:"bytes"`
	// Seconds is how long the fetch took, nil when the node's date gave no
	// epoch seconds.
	Seconds *int64 `json:"seconds,omitempty"`
	// BadChunks counts the chunks this fetch wrote that failed the plan's
	// chunk manifest; the download was cut back to the first of them. Every
	// chunk is written by one source, because the script cuts back the
	// unchecked tail one source left before another continues the file, so
	// the count blames exactly the source that sent the wrong bytes.
	BadChunks int `json:"bad_chunks,omitempty"`
}

type Metrics struct {
	CPUPercent     float64     `json:"cpu_percent"`
	Load1          float64     `json:"load1"`
	Load5          float64     `json:"load5"`
	Load15         float64     `json:"load15"`
	MemoryUsed     uint64      `json:"memory_used"`
	MemoryTotal    uint64      `json:"memory_total"`
	MemoryAnonSwap uint64      `json:"memory_anon_swap,omitempty"` // AnonPages + Shmem + swap not already cached in RAM.
	SwapUsed       uint64      `json:"swap_used,omitempty"`
	SwapTotal      uint64      `json:"swap_total,omitempty"`
	DiskUsed       uint64      `json:"disk_used"`
	DiskTotal      uint64      `json:"disk_total"`
	Disks          []DiskMount `json:"disks,omitempty"`
	NetRxBytes     uint64      `json:"net_rx_bytes"`
	NetTxBytes     uint64      `json:"net_tx_bytes"`
	// NetRxSpeed / NetTxSpeed are bytes-per-second rates the agent derives from
	// the delta of the cumulative byte counters between two metrics cycles. The
	// first cycle after agent start (no prior sample) and any counter reset both
	// report 0. Dashboards read these for live bandwidth; the cumulative
	// NetRxBytes/NetTxBytes remain the source of truth.
	NetRxSpeed    float64 `json:"net_rx_speed"`
	NetTxSpeed    float64 `json:"net_tx_speed"`
	UptimeSeconds uint64  `json:"uptime_seconds"`
	// CollectedAt is absent on the zero Metrics a never-reported node carries.
	CollectedAt time.Time `json:"collected_at,omitzero"`
}

// Work loop steps an agent names in AgentHealth.Step and AgentHealth.Steps.
// The agent owns the list; a consumer must accept a name it does not know.
const (
	AgentStepLinechainRecovery = "linechain_recovery"
	AgentStepHello             = "hello"
	AgentStepConfig            = "config"
	AgentStepIPRefresh         = "ip_refresh"
	AgentStepUsage             = "usage"
	AgentStepInventory         = "inventory"
	AgentStepTasks             = "tasks"
	AgentStepMonitors          = "monitors"
	AgentStepLogSources        = "log_sources"
	AgentStepTrace             = "trace"
	AgentStepDebug             = "debug"
	AgentStepGuardReality      = "guard_reality"
)

// AgentHealth is the agent's own account of whether its loops are moving. It
// rides on every metrics beat as "loop_health" (node-agent 0.3.10 and later);
// the heartbeat runs on its own goroutine, so a node can beat while its work
// loop is stuck, and this is how the control plane tells the two apart.
//
// Every instant is the agent's clock. A consumer compares them with each
// other or with Metrics.CollectedAt from the same beat, never with its own
// clock, so a skewed node still reads correctly. The payload is low-trust
// telemetry from the node: useful for status and alerts, never for
// authorization.
type AgentHealth struct {
	// StartedAt is when this agent process started.
	StartedAt time.Time `json:"started_at"`
	// CycleStartedAt and CycleCompletedAt bound the most recent work loop
	// cycle; CycleCompletedAt is the last cycle that ran every step, whatever
	// each step's outcome. Zero until the first cycle.
	CycleStartedAt   time.Time `json:"cycle_started_at,omitzero"`
	CycleCompletedAt time.Time `json:"cycle_completed_at,omitzero"`
	CycleDurationMs  int64     `json:"cycle_duration_ms,omitempty"`
	// Step is the step running now and StepSince when it started; empty while
	// the loop waits for its next tick.
	Step      string    `json:"step,omitempty"`
	StepSince time.Time `json:"step_since,omitzero"`
	// LinechainBlocked is why durable task recovery refuses to proceed, one
	// bounded line; empty when it is not blocked. While it is set the agent
	// skips the rest of every cycle and withholds its durable task capability.
	LinechainBlocked      string    `json:"linechain_blocked,omitempty"`
	LinechainBlockedSince time.Time `json:"linechain_blocked_since,omitzero"`
	// Steps is the outcome of each step the loop has run, by step name.
	Steps map[string]AgentLoopStep `json:"steps,omitempty"`
	// TaskBusySince is when the task worker took the task it runs now.
	TaskBusySince time.Time `json:"task_busy_since,omitzero"`
	// MonitorResultsQueued waits to be sent; MonitorResultsDropped counts,
	// since the process started, results the server never stored (queue
	// overflow, a refusal, or a send that gave up).
	MonitorResultsQueued  int    `json:"monitor_results_queued,omitempty"`
	MonitorResultsDropped uint64 `json:"monitor_results_dropped,omitempty"`
	// Watchdog is set when the agent armed the systemd watchdog.
	Watchdog bool `json:"watchdog,omitempty"`
}

// AgentLoopStep is the outcome history of one work loop step. LastError is a
// single bounded line the agent composed; it carries request paths and server
// diagnostics, never the node token.
type AgentLoopStep struct {
	LastOKAt          time.Time `json:"last_ok_at,omitzero"`
	LastErrorAt       time.Time `json:"last_error_at,omitzero"`
	LastError         string    `json:"last_error,omitempty"`
	ConsecutiveErrors int       `json:"consecutive_errors,omitempty"`
}

// HostFacts are auto-detected, slow-changing machine facts reported by the
// node-agent. They are advisory low-trust telemetry: useful for display,
// inventory and map planning, but never for authorization decisions.
type HostFacts struct {
	Hostname        string            `json:"hostname,omitempty"`
	OS              string            `json:"os,omitempty"`
	Platform        string            `json:"platform,omitempty"`
	PlatformVersion string            `json:"platform_version,omitempty"`
	KernelVersion   string            `json:"kernel_version,omitempty"`
	Arch            string            `json:"arch,omitempty"`
	CPUCores        int               `json:"cpu_cores,omitempty"`
	CPUModel        string            `json:"cpu_model,omitempty"`
	MemoryTotal     uint64            `json:"memory_total,omitempty"`
	SwapTotal       uint64            `json:"swap_total,omitempty"`
	Virtualization  string            `json:"virtualization,omitempty"`
	InitSystem      string            `json:"init_system,omitempty"` // systemd | procd | openrc | launchd | none
	FlashStorage    bool              `json:"flash_storage,omitempty"`
	CPUMHz          float64           `json:"cpu_mhz,omitempty"`
	CPUBogoMIPS     float64           `json:"cpu_bogomips,omitempty"`
	CPUFlags        []string          `json:"cpu_flags,omitempty"` // bounded capability subset: aes, avx2, sha_ni, neon, crc32
	TCPCongestion   string            `json:"tcp_congestion,omitempty"`
	DefaultQdisc    string            `json:"default_qdisc,omitempty"`
	MPTCPDisabled   *bool             `json:"mptcp_disabled,omitempty"`
	IPv4Forwarding  *bool             `json:"ipv4_forwarding,omitempty"`
	Users           []HostUserSummary `json:"users,omitempty"`
	BootTime        time.Time         `json:"boot_time,omitzero"`
	ReportedAt      time.Time         `json:"reported_at,omitzero"`
}

const (
	RenewalCycleMonthly    = "monthly"
	RenewalCycleQuarterly  = "quarterly"
	RenewalCycleSemiannual = "semiannual"
	RenewalCycleAnnual     = "annual"
	RenewalCycleCustomDays = "custom_days"
)

// MachineProfile is operator-authored inventory, cost, and renewal metadata for
// a node. It is server-only control-plane state: it must never be sent to an
// agent or used by an agent. ConsoleURL and DetailURL may carry account-specific
// or signed links and are encrypted at rest by lattice-server.
type MachineProfile struct {
	ID     string `json:"id"`
	NodeID string `json:"node_id"`
	Label  string `json:"label,omitempty"`

	Vendor     string `json:"vendor,omitempty"`
	ConsoleURL string `json:"console_url,omitempty"`
	DetailURL  string `json:"detail_url,omitempty"`
	Region     string `json:"region,omitempty"`
	Notes      string `json:"notes,omitempty"`

	BillingMode string `json:"billing_mode,omitempty"` // "" | "recurring" | "free" | "one_time"
	PriceCents  int64  `json:"price_cents,omitempty"`
	Currency    string `json:"currency,omitempty"`

	PurchasedAt  time.Time `json:"purchased_at,omitzero"`
	RenewalCycle string    `json:"renewal_cycle,omitempty"`
	CycleDays    int       `json:"cycle_days,omitempty"`
	NextRenewal  time.Time `json:"next_renewal,omitzero"`
	AutoRoll     bool      `json:"auto_roll"`

	RemindDaysBefore []int  `json:"remind_days_before,omitempty"`
	RemindersEnabled bool   `json:"reminders_enabled"`
	LastRemindedKey  string `json:"last_reminded_key,omitempty"`

	// TrafficLimitBytes and TrafficResetDay track monthly bandwidth quotas so
	// the substrate console can forecast quota exhaustion before cutoff.
	TrafficLimitBytes int64     `json:"traffic_limit_bytes,omitempty"`
	TrafficResetDay   int       `json:"traffic_reset_day,omitempty"` // 1-31
	LastVerifiedPaid  time.Time `json:"last_verified_paid,omitzero"`
	LastReceiptID     string    `json:"last_receipt_id,omitempty"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// MachineVendor is operator-authored metadata for a provider/vendor referenced
// by machine profiles. MachineProfile.Vendor remains the compatibility key; the
// server matches this record by Name so old profiles do not require migration.
type MachineVendor struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	URL         string    `json:"url,omitempty"`
	LogoURL     string    `json:"logo_url,omitempty"`
	Description string    `json:"description,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// NFTInputs are the authoritative, server-owned baseline nftables inputs for a
// single node. Other core providers (DNS, per-node ACL, proxy cores) compose
// their required ports/rules into this shape before rendering the one
// lattice_guard table; they must not create competing nft tables.
type NFTInputs struct {
	ID     string `json:"id"`
	NodeID string `json:"node_id"`

	InterfaceName string `json:"interface_name,omitempty"`
	WireGuardCIDR string `json:"wireguard_cidr,omitempty"`

	PublicTCP    []int `json:"public_tcp,omitempty"`
	PublicUDP    []int `json:"public_udp,omitempty"`
	WireGuardTCP []int `json:"wireguard_tcp,omitempty"`
	WireGuardUDP []int `json:"wireguard_udp,omitempty"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

const (
	DNSEngineCoreDNS = "coredns"
	// DNSEngineExternal marks a resolver Lattice observes and never deploys:
	// the operator runs it, Lattice records where it listens and watches it.
	DNSEngineExternal = "external"

	DNSExposureMesh   = "mesh"
	DNSExposurePublic = "public"

	DNSZoneForward = "forward"
	DNSZoneStatic  = "static"
	DNSZoneBlock   = "block"

	DNSStatusPending  = "pending"
	DNSStatusApplying = "applying"
	DNSStatusRunning  = "running"
	DNSStatusFailed   = "failed"
	DNSStatusDisabled = "disabled"
	// DNSStatusObserved is the only status an external engine ever holds.
	DNSStatusObserved = "observed"

	// DNSAllowedClientsMax bounds DNSDeployment.AllowedClients.
	DNSAllowedClientsMax = 64
)

// DNSZone is one served block in a self-hosted resolver configuration. It is
// server-owned intent; the agent only receives the rendered, approved artifact.
type DNSZone struct {
	Suffix    string      `json:"suffix"`
	Mode      string      `json:"mode"`
	Upstreams []string    `json:"upstreams,omitempty"`
	Records   []DNSRecord `json:"records,omitempty"`
}

// DNSRecord is a static authoritative record for a DNSZoneStatic zone.
type DNSRecord struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value"`
	TTL   int    `json:"ttl,omitempty"`
}

// DNSListener is one socket an external DNS engine is recorded to own on its
// node. Protocol and port are the operator's claim; Process is what the node's
// guard reality reported at the time the claim was recorded (empty when the
// listener was not observed then).
type DNSListener struct {
	Protocol string `json:"protocol"` // tcp | udp
	Port     int    `json:"port"`
	Process  string `json:"process,omitempty"`
}

// DNSDeployment is the control-plane intent for a self-hosted DNS service on a
// node. CFAPIToken is a server-side secret and must never appear in read views
// or agent payloads.
//
// With Engine external the record is an observation, not an intent: Listeners
// and CertNotAfter are filled, Zones may be empty, and nothing is ever
// rendered, applied or published for it.
type DNSDeployment struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	NodeID string `json:"node_id"`
	Engine string `json:"engine"`

	// Listeners is the socket set an external engine owns on the node,
	// compared with guard reality on every read. Empty for engines Lattice
	// deploys itself, which derive their listener from ListenPort.
	Listeners []DNSListener `json:"listeners,omitempty"`
	// CertNotAfter is the operator-entered expiry of the external engine's
	// TLS certificate (DoT/DoH). Zero when unknown or not applicable.
	CertNotAfter time.Time `json:"cert_not_after,omitzero"`
	// CertMonitorIDs are the tls checks that measure the external engine's
	// certificate, created or linked by "Measure this certificate" (design
	// 32 S5c). They are ordinary operator checks; this list is the link, and
	// the control plane owns it: a save keeps the stored list whatever the
	// request carries. An id whose check was deleted is skipped on read.
	CertMonitorIDs []string `json:"cert_monitor_ids,omitempty"`

	ListenPort int    `json:"listen_port"`
	EnableUDP  bool   `json:"enable_udp"`
	EnableTCP  bool   `json:"enable_tcp"`
	Exposure   string `json:"exposure"`
	// AllowedClients are the client networks a CoreDNS deployment answers
	// (design 32 S5b): at most DNSAllowedClientsMax CIDRs, IPv4 or IPv6, with
	// no host bits set. They render as the acl plugin in every server block,
	// one allow per network and then a block that answers REFUSED. They limit
	// who gets answers, not who reaches the port. Empty answers every client
	// that reaches it, and a public deployment with a forward zone needs at
	// least one. An external engine takes none.
	AllowedClients []string `json:"allowed_clients,omitempty"`

	Zones []DNSZone `json:"zones"`

	Hostname      string `json:"hostname,omitempty"`
	PublishIPv4   bool   `json:"publish_ipv4"`
	PublishIPv6   bool   `json:"publish_ipv6"`
	RecordTTL     int    `json:"record_ttl,omitempty"`
	CFAPIToken    string `json:"cf_api_token,omitempty"`
	DDNSProfileID string `json:"ddns_profile_id,omitempty"`

	Status           string    `json:"status"`
	EngineVersion    string    `json:"engine_version,omitempty"`
	LastIPv4         string    `json:"last_ipv4,omitempty"`
	LastIPv6         string    `json:"last_ipv6,omitempty"`
	LastAppliedAt    time.Time `json:"last_applied_at,omitzero"`
	LastError        string    `json:"last_error,omitempty"`
	LastPublishedAt  time.Time `json:"last_published_at,omitzero"`
	LastPublishError string    `json:"last_publish_error,omitempty"`
	Disabled         bool      `json:"disabled,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// GeoRouting answers one apex hostname (e.g. dns.example.org) with the nearest
// healthy participating node, served by Lattice's own DNS nodes (Design 06,
// Path B). It carries no secrets: the NS-delegation token is reused from the
// referenced DDNSProfile.
type GeoRouting struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Hostname    string   `json:"hostname"`     // the geo apex, e.g. dns.example.org
	NodeIDs     []string `json:"node_ids"`     // participating targets (need NodeGeo + IP)
	DNSNodeIDs  []string `json:"dns_node_ids"` // authoritative DNS nodes (run self-host DNS)
	TTL         int      `json:"ttl,omitempty"`
	Strategy    string   `json:"strategy"`                // "geoip" | "all-healthy"
	GeoIPDBPath string   `json:"geoip_db_path,omitempty"` // GeoLite2 path on the node

	// Parent-zone NS delegation reuses the referenced DDNSProfile's CF token.
	PublishNS     bool   `json:"publish_ns,omitempty"`
	DDNSProfileID string `json:"ddns_profile_id,omitempty"`

	LastRenderedSHA string    `json:"last_rendered_sha,omitempty"`
	Status          string    `json:"status,omitempty"`
	LastAppliedAt   time.Time `json:"last_applied_at,omitzero"`
	LastDelegatedAt time.Time `json:"last_delegated_at,omitzero"`
	LastError       string    `json:"last_error,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

const (
	GeoRoutingStrategyGeoIP      = "geoip"
	GeoRoutingStrategyAllHealthy = "all-healthy"
)

const (
	NetRuleAllow = "allow"
	NetRuleDeny  = "deny"

	NetDirEgress  = "egress"
	NetDirIngress = "ingress"

	NetProtoTCP = "tcp"
	NetProtoUDP = "udp"
	NetProtoAny = "any"

	NetRefNode   = "node"
	NetRefCIDR   = "cidr"
	NetRefDomain = "domain"
	NetRefAny    = "any"
	// NetRefGroup is a group-scoped remote. It is an authoring-layer kind only:
	// the server expands it to one concrete node ref per resolved group member
	// before compilation, so the per-node nft compiler never sees a group ref.
	NetRefGroup = "group"
)

// NetEndpoint describes the non-target side of a policy rule. Node refs are
// resolved by the server at validation/graph/compile time. Domain refs are
// egress-only and compile to named nft sets that the node refreshes through the
// agent's DNS updater; they are not accepted as ingress identity.
type NetEndpoint struct {
	Kind    string `json:"kind"`
	NodeID  string `json:"node_id,omitempty"`
	CIDR    string `json:"cidr,omitempty"`
	Domain  string `json:"domain,omitempty"`
	GroupID string `json:"group_id,omitempty"` // set when Kind == NetRefGroup; resolved to node refs before compile
	ZoneID  string `json:"zone_id,omitempty"`  // set when Kind == NetRefZone; resolved to iface/CIDR matches before compile
}

// NetRule is an ordered operator-authored L3/L4 policy rule evaluated on the
// target node. Empty Ports means all ports for the selected protocol.
type NetRule struct {
	ID        string      `json:"id"`
	Comment   string      `json:"comment,omitempty"`
	Action    string      `json:"action"`
	Direction string      `json:"direction"`
	Protocol  string      `json:"protocol"`
	Ports     []int       `json:"ports,omitempty"`
	Remote    NetEndpoint `json:"remote"`
	Disabled  bool        `json:"disabled,omitempty"`
}

// NetPolicy is the per-node network intent document. It is control-plane state
// only: the agent does not receive it directly. A later iteration compiles this
// policy into nft with dead-man rollback.
type NetPolicy struct {
	ID           string    `json:"id"`
	TargetNodeID string    `json:"target_node_id"`
	Rules        []NetRule `json:"rules"`
	Enabled      bool      `json:"enabled"`
	// GroupDerived marks a per-node policy materialized from one or more
	// GroupNetPolicy documents (server-side expansion). Manually-authored
	// per-node policies leave it false. Materialization refuses to overwrite a
	// manual policy, so the two authoring lanes never silently clobber.
	GroupDerived  bool      `json:"group_derived,omitempty"`
	LastPlanSHA   string    `json:"last_plan_sha,omitempty"`
	LastAppliedAt time.Time `json:"last_applied_at,omitzero"`
	LastError     string    `json:"last_error,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// Group is a first-class fleet organization entity. Members are explicit,
// operator-pinned node IDs; Selector is a dynamic smart-membership source used by
// dashboard grouping and group policy planning. Because selector matches can
// change when node tags, role, or geo facts change, group-policy plans must
// surface selector impact and require fresh approval. Color is a design-token
// name (e.g. "sky", "violet"), never a raw hex value, so the dashboard stays
// CSP-safe. Slug is url/nft-safe, unique, and treated as immutable once assigned.
// ParentID gives a single-parent hierarchy ("" = root); Order is the
// operator-controlled sort weight within a parent.
type Group struct {
	ID          string         `json:"id"`   // "grp_<ulid>"
	Name        string         `json:"name"` // unique, display
	Slug        string         `json:"slug"` // url/nft-safe, unique, immutable
	Description string         `json:"description,omitempty"`
	Color       string         `json:"color"`               // design-token name, never raw hex (CSP)
	Icon        string         `json:"icon,omitempty"`      // lucide icon name
	ParentID    string         `json:"parent_id,omitempty"` // single parent; "" = root
	Order       int            `json:"order"`               // sort weight within the parent
	Members     []string       `json:"members"`             // explicit operator-pinned node IDs
	Selector    *GroupSelector `json:"selector,omitempty"`  // dynamic smart-membership source
	// LeaderID is the operator-designated group leader. It must be an explicit
	// Member of the group (validated on upsert); empty means "no leader". This is
	// the real, first-class field that replaces the old role-name heuristic used
	// by the dashboard to mark a node as its group's leader.
	LeaderID  string    `json:"leader_id,omitempty"`
	System    bool      `json:"system,omitempty"` // built-in (e.g. "Ungrouped"); limited edits
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// GroupSelector is a dynamic "smart group" membership rule. Dashboard grouping
// uses it for previews, and group-policy planning uses the current match set
// when expanding policies into per-node nft plans. Each field is an OR-set (a
// node need only match one value within it), and the populated fields combine
// with AND: a node matches the selector only when it satisfies every populated
// criterion (tags-any, roles, country, continent). A selector with no populated
// criterion matches no node.
type GroupSelector struct {
	MatchTagsAny   []string          `json:"match_tags_any,omitempty"`
	MatchRoles     []string          `json:"match_roles,omitempty"`
	MatchLabels    map[string]string `json:"match_labels,omitempty"`
	MatchCountry   []string          `json:"match_country,omitempty"`   // ISO-3166 alpha-2 codes
	MatchContinent []string          `json:"match_continent,omitempty"` // AS/EU/NA/SA/AF/OC/AN
}

// GroupNetPolicy is the outbound policy authoring layer over the unchanged
// per-node NetPolicy engine. Its target is a selector: one node, several
// nodes, node groups or the whole fleet are all one GroupNetPolicy. The server
// expands it into one NetPolicy per resolved target node before compilation;
// the agent never receives it. When several policies reach one node their
// rules merge in Priority order (lower first), then by ID.
//
// Scope is the target. ScopeGroupID is the older form and stays an alias: a
// policy without Scope targets the members of ScopeGroupID, which is read as
// the one-group selector {groups: [ScopeGroupID]}. TargetScope applies that
// rule. The server sets ScopeGroupID as well when a stored Scope names exactly
// one group and nothing else, so a reader that knows only the older field
// still sees the right group.
type GroupNetPolicy struct {
	ID string `json:"id"` // "gnp_<ulid>"
	// Name is the operator's label for the policy, shown wherever the policy
	// is listed or named (a node group's Used by, a refused group delete).
	// Optional; a policy without one is named by its target.
	Name         string          `json:"name,omitempty"`
	ScopeGroupID string          `json:"scope_group_id"` // alias for Scope {groups: [id]}; see TargetScope
	Scope        *TargetSelector `json:"scope,omitempty"`
	Rules        []GroupNetRule  `json:"rules"`
	Enabled      bool            `json:"enabled"`
	Priority     int             `json:"priority"` // lower merges first when several policies reach a node
	// Version counts the policy's saves; the server sets it. A save that
	// names a version must name the stored one, so an editor working from a
	// copy that changed since it was read is refused instead of overwriting
	// the newer policy. A save that names none (zero) is not checked, which
	// is how a client that predates the field keeps working.
	Version   int64     `json:"version,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// TargetScope returns the policy's target selector: Scope when it is set,
// otherwise the one-group selector ScopeGroupID stands for, otherwise an
// empty selector, which targets no node.
func (p GroupNetPolicy) TargetScope() TargetSelector {
	if p.Scope != nil {
		return TargetSelector{
			Nodes:   append([]string(nil), p.Scope.Nodes...),
			Groups:  append([]string(nil), p.Scope.Groups...),
			All:     p.Scope.All,
			Exclude: append([]string(nil), p.Scope.Exclude...),
		}
	}
	if p.ScopeGroupID != "" {
		return TargetSelector{Groups: []string{p.ScopeGroupID}}
	}
	return TargetSelector{}
}

// GroupNetRule mirrors NetRule but its Remote may additionally be a group ref
// (Remote.Kind == NetRefGroup with Remote.GroupID set). The server fans a group
// remote out to one node-ref rule per resolved remote member during expansion,
// so the compiled per-node rule set only ever contains node/cidr/domain/any
// remotes.
type GroupNetRule struct {
	ID        string      `json:"id"`
	Comment   string      `json:"comment,omitempty"`
	Action    string      `json:"action"`
	Direction string      `json:"direction"`
	Protocol  string      `json:"protocol"`
	Ports     []int       `json:"ports,omitempty"`
	Remote    NetEndpoint `json:"remote"` // Kind may be NetRefGroup in addition to node|cidr|domain|any
	Disabled  bool        `json:"disabled,omitempty"`
}

const (
	// NetRefZone is a guard-zone-scoped remote (design-13). Like NetRefGroup it
	// is an authoring-layer kind: the server resolves the zone to concrete
	// interface/CIDR matches before the per-node nft compiler runs.
	NetRefZone = "zone"

	GuardProtoICMP   = "icmp"
	GuardProtoICMPv6 = "icmpv6"

	// Builtin guard-zone ids. "public" resolves to the node's public-facing
	// interface, "loopback" is the always-accepted lo scaffold, and overlay
	// zones ("wireguard", "tailscale") resolve to the node's discovered or
	// managed overlay interfaces/CIDRs.
	GuardZonePublic    = "public"
	GuardZoneLoopback  = "loopback"
	GuardZoneWireGuard = "wireguard"
	GuardZoneTailscale = "tailscale"
)

// GuardPortRange is an inclusive L4 port range; From == To expresses a single
// port. Security-group rules use ranges instead of bare port lists so
// "9009-9013" stays one reviewable entry (design-13 §4.2).
type GuardPortRange struct {
	From int `json:"from"`
	To   int `json:"to"`
}

// GuardZone is a named trust surface built from interface names and/or CIDRs.
// Builtin zones carry well-known ids (GuardZone* constants) and resolve
// per-node facts (public interface, overlay membership) at compile/view time;
// operator zones pin explicit interfaces/CIDRs. Zone references appear both as
// a rule remote (match scope) and as a node binding's trusted-zone list (full
// accept), reviewed like every other plan input. (design-13 §4.1)
type GuardZone struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Builtin     bool      `json:"builtin,omitempty"`
	Interfaces  []string  `json:"interfaces,omitempty"`
	CIDRs       []string  `json:"cidrs,omitempty"`
	Description string    `json:"description,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// GuardRule is one ordered security-group rule. Empty Ports means all ports
// for the selected protocol. Log is an L2 render surface (design-13 §4.6):
// the field is part of the authoring contract now, but the compiler rejects it
// until renderer support lands.
type GuardRule struct {
	ID        string           `json:"id"`
	Comment   string           `json:"comment,omitempty"`
	Action    string           `json:"action"`    // allow | deny
	Direction string           `json:"direction"` // ingress | egress
	Protocol  string           `json:"protocol"`  // tcp | udp | icmp | icmpv6 | any
	Ports     []GuardPortRange `json:"ports,omitempty"`
	// Remote may also be NetRefZone. NetRefGroup expands at compile time to
	// every member's own addresses; NetRefDomain is refused, since a name is
	// not a trustworthy source identity.
	Remote   NetEndpoint `json:"remote"`
	Log      bool        `json:"log,omitempty"`
	Disabled bool        `json:"disabled,omitempty"`
}

// SecurityGroup is a named, reusable, ordered rule set attachable to any
// number of nodes through NodeGuardBinding. Version implements optimistic
// concurrency on upserts so two operators cannot silently clobber each other
// (design-13 §4.2, closing the NFTInputs gap).
type SecurityGroup struct {
	ID          string      `json:"id"`
	Name        string      `json:"name"`
	Description string      `json:"description,omitempty"`
	Rules       []GuardRule `json:"rules"`
	Version     int64       `json:"version"`
	CreatedAt   time.Time   `json:"created_at"`
	UpdatedAt   time.Time   `json:"updated_at"`
}

// NodeGuardBinding composes a node's effective firewall: base scaffold, then
// trusted zones, then Overrides, then attached groups in GroupIDs order, then
// the groups its node groups bind (NodeGroupGuardBinding).
// Managed=false marks an observe-only node the compiler must refuse to plan.
// The Last*/AppliedTableSHA fields carry apply state and the drift anchor the
// legacy NFTInputs record never had (design-13 §4.2).
type NodeGuardBinding struct {
	NodeID          string      `json:"node_id"`
	GroupIDs        []string    `json:"group_ids"`
	Overrides       []GuardRule `json:"overrides,omitempty"`
	ZoneIDs         []string    `json:"zone_ids,omitempty"`
	Managed         bool        `json:"managed"`
	Version         int64       `json:"version"`
	LastPlanSHA     string      `json:"last_plan_sha,omitempty"`
	LastAppliedAt   time.Time   `json:"last_applied_at,omitzero"`
	LastError       string      `json:"last_error,omitempty"`
	AppliedTableSHA string      `json:"applied_table_sha,omitempty"`
	// AppliedDerived is the derived security groups the last successful
	// apply compiled, in compile order. The server writes it when an apply
	// succeeds and ignores it on upsert; the node-group batch plan compares
	// it with what the node derives now to find members that joined or left.
	AppliedDerived []DerivedSecurityGroup `json:"applied_derived,omitempty"`
	CreatedAt      time.Time              `json:"created_at"`
	UpdatedAt      time.Time              `json:"updated_at"`
}

// NodeGroupGuardBinding binds security groups to a node group (design 32 D3).
// Every member NetGuard manages compiles them after its own groups; a member
// NetGuard does not manage is never adopted by it, and the binding stays
// inactive there until the node is adopted. SecurityGroupIDs is compile
// order within the node group; across node groups, derived groups follow
// the node groups' names. A change reaches a node only through a NetGuard
// plan the operator approves. Version implements optimistic concurrency as
// on SecurityGroup.
type NodeGroupGuardBinding struct {
	GroupID          string    `json:"group_id"`
	SecurityGroupIDs []string  `json:"security_group_ids"`
	Version          int64     `json:"version"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// DerivedSecurityGroup is one security group a node receives through a
// node group's binding rather than its own.
type DerivedSecurityGroup struct {
	SecurityGroupID string `json:"security_group_id"`
	NodeGroupID     string `json:"node_group_id"`
}

// GuardListener is one listening socket from a node reality report.
type GuardListener struct {
	Protocol string `json:"protocol"` // tcp | udp
	Port     int    `json:"port"`
	Address  string `json:"address,omitempty"`
	Process  string `json:"process,omitempty"`
}

// GuardInterface is one network interface from a node reality report.
type GuardInterface struct {
	Name      string   `json:"name"`
	Addresses []string `json:"addresses,omitempty"`
	Up        bool     `json:"up,omitempty"`
}

// GuardSSHDFacts is the effective sshd configuration as `sshd -T` prints it,
// reported next to the listeners so SSH Guard can print password and port
// posture from evidence. The agent reads it only when it runs as root and
// sshd resolves in a trusted executable directory; anything else leaves the
// field nil with the reason in GuardNodeReality.SSHDNote, never a guess.
type GuardSSHDFacts struct {
	PasswordAuthentication bool `json:"password_authentication"`
	PubkeyAuthentication   bool `json:"pubkey_authentication"`
	// PermitRootLogin is the literal value sshd prints: yes, no,
	// prohibit-password, or forced-commands-only.
	PermitRootLogin string `json:"permit_root_login"`
	MaxAuthTries    int    `json:"max_auth_tries,omitempty"`
	// Ports is every `port` line, sorted and deduplicated. sshd always prints
	// at least one, so an empty list means the parse did not prove a port.
	Ports []int `json:"ports"`
	// ListenAddresses is every `listenaddress` line as printed (host:port),
	// including the wildcard entries sshd fills in when none is configured.
	ListenAddresses []string  `json:"listen_addresses,omitempty"`
	ObservedAt      time.Time `json:"observed_at"`
}

// GuardNodeReality is the agent-reported ground truth for reality-first
// authoring and drift detection (design-13 §4.3). It is low-trust input: it
// feeds suggestions, diffs, and display only — never silent policy.
type GuardNodeReality struct {
	NodeID        string           `json:"node_id"`
	Listeners     []GuardListener  `json:"listeners,omitempty"`
	Interfaces    []GuardInterface `json:"interfaces,omitempty"`
	ManagedSHA    string           `json:"managed_sha,omitempty"`
	ForeignTables []string         `json:"foreign_tables,omitempty"`
	NFTVersion    string           `json:"nft_version,omitempty"`
	// SSHD carries the sshd facts, or nil when the agent could not prove them
	// (or predates the field). SSHDNote says why when a current agent refused.
	SSHD        *GuardSSHDFacts `json:"sshd,omitempty"`
	SSHDNote    string          `json:"sshd_note,omitempty"`
	CollectedAt time.Time       `json:"collected_at"`
}

const (
	// WireGuard topology modes (design-13 §5.3). Mesh is today's implicit
	// behavior; hub-and-spoke and custom are additive.
	WGTopologyMesh     = "mesh"
	WGTopologyHubSpoke = "hub-and-spoke"
	WGTopologyCustom   = "custom"

	WGRoleHub   = "hub"
	WGRoleSpoke = "spoke"
	WGRolePeer  = "peer"

	WGDefaultListenPort = 51820
	WGDefaultKeepalive  = 25
)

// WGNetwork is a named WireGuard network. A fleet may run several; a node may
// belong to more than one (one interface per membership).
type WGNetwork struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	CIDR        string   `json:"cidr"`
	Topology    string   `json:"topology"` // mesh | hub-and-spoke | custom
	ListenPort  int      `json:"listen_port,omitempty"`
	Keepalive   int      `json:"keepalive,omitempty"`
	MTU         int      `json:"mtu,omitempty"`
	DNS         []string `json:"dns,omitempty"`
	Description string   `json:"description,omitempty"`
	Version     int64    `json:"version"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// WGMembership binds a node into a network. Address is server-allocated from
// the network CIDR and always pinned to a host route when it becomes a peer's
// AllowedIPs, so a member can never claim another member's address.
// ExtraAllowedIPs are additive routes a hub advertises (a LAN CIDR, or
// 0.0.0.0/0 for an exit node); they are reviewed in the plan like any other
// mutation and may never widen another member's pinned address.
type WGMembership struct {
	NetworkID     string `json:"network_id"`
	NodeID        string `json:"node_id"`
	Address       string `json:"address"`
	Role          string `json:"role"` // hub | spoke | peer
	InterfaceName string `json:"interface_name,omitempty"`
	ListenPort    int    `json:"listen_port,omitempty"`
	// Endpoint is the peer dial address rendered into WireGuard configs. It must
	// be host:port, with IPv6 hosts bracketed as in net.JoinHostPort.
	Endpoint        string   `json:"endpoint,omitempty"`
	Keepalive       int      `json:"keepalive,omitempty"`
	MTU             int      `json:"mtu,omitempty"`
	ExtraAllowedIPs []string `json:"extra_allowed_ips,omitempty"`
	Version         int64    `json:"version"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// WGExternalPeer is a non-node device (laptop, phone). Its private key is
// generated server-side, rendered once for the operator, and never persisted:
// only the public key and metadata survive. Regeneration mints a new key and
// invalidates the old config.
type WGExternalPeer struct {
	ID           string    `json:"id"`
	NetworkID    string    `json:"network_id"`
	Name         string    `json:"name"`
	Address      string    `json:"address"`
	PublicKey    string    `json:"public_key"`
	AllowedIPs   []string  `json:"allowed_ips,omitempty"`
	LastIssuedAt time.Time `json:"last_issued_at,omitzero"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

const (
	ProxyCoreSingbox = "sing-box"
	ProxyCoreXray    = "xray"

	ProxyProtocolVLESS       = "vless"
	ProxyProtocolVMess       = "vmess"
	ProxyProtocolTrojan      = "trojan"
	ProxyProtocolShadowsocks = "shadowsocks"
	ProxyProtocolHysteria2   = "hysteria2"

	ProxyTransportTCP   = "tcp"
	ProxyTransportWS    = "ws"
	ProxyTransportGRPC  = "grpc"
	ProxyTransportHTTP2 = "http2"
	ProxyTransportQUIC  = "quic"

	ProxySecurityNone    = "none"
	ProxySecurityTLS     = "tls"
	ProxySecurityReality = "reality"

	ProxyUserStatusActive    = "active"
	ProxyUserStatusExpired   = "expired"
	ProxyUserStatusOverQuota = "over_quota"
	ProxyUserStatusDisabled  = "disabled"

	ProxyUsageCollectorStatusOK    = "ok"
	ProxyUsageCollectorStatusError = "error"
)

// ProxyInbound is the central protocol/transport template that the server
// renders into node-local sing-box/xray config. RealityPrivateKey is a
// server-side secret and must never appear in API views or agent payloads.
type ProxyInbound struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Core     string `json:"core"`
	Protocol string `json:"protocol"`
	Listen   string `json:"listen,omitempty"`
	Port     int    `json:"port"`

	Transport string `json:"transport,omitempty"`
	Path      string `json:"path,omitempty"`
	Host      string `json:"host,omitempty"`

	Security    string   `json:"security,omitempty"`
	SNI         string   `json:"sni,omitempty"`
	ALPN        []string `json:"alpn,omitempty"`
	Fingerprint string   `json:"fingerprint,omitempty"`

	CertPath string `json:"cert_path,omitempty"`
	KeyPath  string `json:"key_path,omitempty"`

	RealityPrivateKey string   `json:"reality_private_key,omitempty"`
	RealityPublicKey  string   `json:"reality_public_key,omitempty"`
	RealityShortIDs   []string `json:"reality_short_ids,omitempty"`
	RealityDest       string   `json:"reality_dest,omitempty"`

	SSMethod string `json:"ss_method,omitempty"`

	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// ProxyUser is a central subscriber identity. UUID, Password and SubToken are
// bearer credential material; they are encrypted at rest and only surfaced
// through one-time/admin rotation flows, never through list/read views.
type ProxyUser struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`

	UUID     string `json:"uuid,omitempty"`
	Password string `json:"password,omitempty"`
	SubToken string `json:"sub_token,omitempty"`

	InboundIDs        []string  `json:"inbound_ids,omitempty"`
	TrafficLimitBytes int64     `json:"traffic_limit_bytes,omitempty"`
	ExpiresAt         time.Time `json:"expires_at,omitzero"`

	UsedBytes  int64     `json:"used_bytes"`
	LastSeenAt time.Time `json:"last_seen_at,omitzero"`
	Status     string    `json:"status"`

	// Server-managed notification cursors. They prevent repeated quota/expiry
	// alerts after the operator has already been notified for the current limit
	// or expiry date.
	LastQuotaNotifiedKey  string `json:"last_quota_notified_key,omitempty"`
	LastExpiryNotifiedKey string `json:"last_expiry_notified_key,omitempty"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// ProxyNodeProfile binds the central proxy model to a single node. One profile
// exists per node; it is the unit rendered into a reviewed plan/apply task.
type ProxyNodeProfile struct {
	ID         string   `json:"id"`
	NodeID     string   `json:"node_id"`
	Core       string   `json:"core"`
	InboundIDs []string `json:"inbound_ids"`
	Hostname   string   `json:"hostname,omitempty"`
	ListenIP   string   `json:"listen_ip,omitempty"`

	ConfigPath string `json:"config_path,omitempty"`
	StatsAPI   string `json:"stats_api,omitempty"`

	// LogLevel is the sing-box log.level rendered into this node's config. It
	// governs only what lands on disk. The trace subscription level is separate
	// and independent (model.TracePolicy): sing-box emits to Clash API
	// subscribers without applying log.level, which is what lets verbosity
	// change without a restart. Empty renders the default.
	LogLevel string `json:"log_level,omitempty"`

	// ClashAPI is the loopback address of this node's sing-box Clash API, for
	// example "127.0.0.1:9090". Empty means the API is not rendered. It must be
	// a loopback address: the renderer rejects anything else, because this
	// endpoint exposes live connection data and log lines.
	ClashAPI string `json:"clash_api,omitempty"`

	// ClashAPISecret is the bearer token for ClashAPI. It is rendered into the
	// node config, which already carries user UUIDs and REALITY private keys and
	// is handled as a node-scoped secret-bearing artifact. The agent reads it
	// back out of the applied config on the node; it is never shipped to the
	// agent by any other path.
	ClashAPISecret string `json:"clash_api_secret,omitempty"`

	AppliedSHA256 string    `json:"applied_sha256,omitempty"`
	LastApplyAt   time.Time `json:"last_apply_at,omitzero"`
	LastError     string    `json:"last_error,omitempty"`

	// Usage collector health is agent-reported and server persisted for
	// operator visibility. It is not client-editable policy and must not affect
	// the server's monotonic usage accounting.
	UsageCollectorSource      string    `json:"usage_collector_source,omitempty"`
	UsageCollectorStatus      string    `json:"usage_collector_status,omitempty"`
	UsageCollectorCheckedAt   time.Time `json:"usage_collector_checked_at,omitzero"`
	UsageCollectorLastOKAt    time.Time `json:"usage_collector_last_ok_at,omitzero"`
	UsageCollectorLastError   string    `json:"usage_collector_last_error,omitempty"`
	UsageCollectorLastErrorAt time.Time `json:"usage_collector_last_error_at,omitzero"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// ProxyUsageSnapshot is the last node-reported accounting snapshot. The server
// later diffs successive snapshots to advance ProxyUser.UsedBytes monotonically.
type ProxyUsageSnapshot struct {
	NodeID        string           `json:"node_id"`
	At            time.Time        `json:"at"`
	CoreUptimeSec uint64           `json:"core_uptime_sec"`
	UserBytes     map[string]int64 `json:"user_bytes"`
	// LineUserBytes optionally carries cumulative counters split by stable
	// line_hash_id and proxy user id. It is additive to UserBytes so old
	// collectors remain valid; if a collector sends only line_user_bytes, agents
	// and servers may derive user_bytes by summing per-user line counters.
	LineUserBytes map[string]map[string]int64 `json:"line_user_bytes,omitempty"`

	// InboundTraffic, UserTraffic and OutboundTraffic carry the cumulative
	// counters with the uplink/downlink split kept, keyed by the core's own
	// inbound tag, credential name (u_<hash> for Lattice-issued users) and
	// outbound tag. They are additive to UserBytes, which stays the per-user
	// sum of both directions so old servers keep working. Inbound counters
	// are the only usage signal for legacy inbounds whose users carry no
	// name; outbound counters feed the server's chain analysis.
	InboundTraffic  map[string]ProxyTrafficCounter `json:"inbound_traffic,omitempty"`
	UserTraffic     map[string]ProxyTrafficCounter `json:"user_traffic,omitempty"`
	OutboundTraffic map[string]ProxyTrafficCounter `json:"outbound_traffic,omitempty"`
	// IgnoredCounters counts the traffic map entries the agent dropped to stay
	// under its per-map cap, so a truncated snapshot is visible rather than
	// silently short.
	IgnoredCounters int `json:"ignored_counters,omitempty"`

	// Collector fields describe this collection attempt. They let the agent
	// report local collector errors without overwriting the previous accounting
	// baseline on the server.
	CollectorSource    string    `json:"collector_source,omitempty"` // file | http | future core transport
	CollectorStatus    string    `json:"collector_status,omitempty"` // ok | error
	CollectorError     string    `json:"collector_error,omitempty"`
	CollectorCheckedAt time.Time `json:"collector_checked_at,omitzero"`
}

// ProxyTrafficCounter is one cumulative traffic counter pair as the core
// reports it: bytes received from the client side (uplink) and bytes sent
// back (downlink). Both are monotonic until the core restarts; the server
// owns the diffing.
type ProxyTrafficCounter struct {
	Uplink   int64 `json:"uplink"`
	Downlink int64 `json:"downlink"`
}

// SingBoxNode is one inbound discovered on a node by reading its on-box sing-box
// management state (the 233boy `sb --json list` output). It is the adoption-model
// view of a proxy that exists on the machine but is NOT (necessarily) managed by
// Lattice's own proxy store — the bridge that lets the dashboard see proxies on
// machines provisioned out-of-band. Secret-free: share_url already encodes the
// connection without exposing additional server-side material.
type SingBoxNode struct {
	Name             string `json:"name"`
	LineID           string `json:"line_id,omitempty"`
	LineUUID         string `json:"line_uuid,omitempty"` // design-15 D1: control-plane line identity from the sidecar
	NodeIdentityUUID string `json:"node_identity_uuid,omitempty"`
	Protocol         string `json:"protocol,omitempty"`
	Network          string `json:"network,omitempty"`
	Address          string `json:"address,omitempty"`
	Port             string `json:"port,omitempty"`
	SNI              string `json:"sni,omitempty"`
	Host             string `json:"host,omitempty"`
	ListenHost       string `json:"listen_host,omitempty"`
	// PublicPort is the port the outside world reaches this inbound on, when it
	// differs from the port sing-box listens on. A NAT node behind a provider
	// edge is the case that needs it: the box listens on 488 while the world
	// dials 50100. Empty means the listen port is also the public one.
	//
	// It comes from a node-owned endpoints file rather than from the running
	// config, because no amount of reading sing-box can reveal a mapping that
	// lives in someone else's router.
	PublicPort     string `json:"public_port,omitempty"`
	OutboundRef    string `json:"outbound_ref,omitempty"`
	OutboundServer string `json:"outbound_server,omitempty"`
	OutboundPort   string `json:"outbound_port,omitempty"`
	OutboundType   string `json:"outbound_type,omitempty"`
	// DownstreamLineUUID is the declared chain edge target (design-15 §6), read
	// from the sidecar chain block; empty when the line is single-exit or the
	// edge is only inferable from outbound host/port.
	DownstreamLineUUID string            `json:"downstream_line_uuid,omitempty"`
	UserCount          int               `json:"user_count,omitempty"`
	UserKnown          bool              `json:"user_known,omitempty"`
	Metadata           map[string]string `json:"metadata,omitempty"`
	PublicKey          string            `json:"public_key,omitempty"`
	ShareURL           string            `json:"share_url,omitempty"`
	// PortBound reports whether a listener owned by the sing-box process is
	// actually bound on this line's listen port (design-19). A pointer so an
	// agent that did not probe decodes as unknown rather than as false: the
	// difference between "not listening" and "nobody checked" is exactly the
	// honesty this field exists to carry.
	PortBound   *bool  `json:"port_bound,omitempty"`
	PortBoundBy string `json:"port_bound_by,omitempty"`
}

// SingBoxRuntime is the service-liveness half of an inventory report
// (design-19): what the agent observed about the sing-box process and unit,
// as opposed to what the config files say. Collected read-only (trusted
// /proc scan plus systemctl show); a probe failure is reported in ProbeError
// rather than silently dropped, because "could not check" must never render
// as "running".
type SingBoxRuntime struct {
	Running bool `json:"running"`
	PID     int  `json:"pid,omitempty"`
	// StartedAt is best-effort (proc entry age); zero when unknown.
	StartedAt time.Time `json:"started_at,omitzero"`
	// ExeSHA256 is the hex sha256 of the executable the trusted process runs,
	// read through /proc/<pid>/exe so it hashes the inode the kernel loaded
	// rather than whatever the path holds now. It lets the control plane
	// compare a node against release digests; empty when no trusted process
	// runs or the reporting agent predates the field.
	ExeSHA256   string `json:"exe_sha256,omitempty"`
	ActiveState string `json:"active_state,omitempty"`
	SubState    string `json:"sub_state,omitempty"`
	// RestartCount is systemd NRestarts. A counter that rises between two
	// probes exposes a crash loop even when every probe lands while the
	// process happens to be alive.
	RestartCount int       `json:"restart_count,omitempty"`
	ProbedAt     time.Time `json:"probed_at,omitzero"`
	ProbeError   string    `json:"probe_error,omitempty"`
}

// SingBoxInventory is the latest snapshot of the sing-box nodes discovered on one
// machine. It is reported by the agent (read-only `sb --json list`) and held in
// memory on the server as a live mirror — it is re-reported each interval and is
// not persisted (a restart simply waits for the next report). Status/Error let a
// node report a discovery failure (e.g. sb not installed) without a stale list.
type SingBoxInventory struct {
	NodeID string `json:"node_id"`
	// Runtime carries the service-liveness probe (design-19). Nil means the
	// reporting agent predates the probe or has it disabled: unknown, not ok.
	Runtime     *SingBoxRuntime `json:"runtime,omitempty"`
	At          time.Time       `json:"at"`
	CoreVersion string          `json:"core_version,omitempty"`
	Nodes       []SingBoxNode   `json:"nodes"`
	// Network is how this node is reached: nat | direct. Declared by the node
	// itself, since whether a provider sits in front of it is not something the
	// control plane can infer from the outside.
	Network string `json:"network,omitempty"`
	// ProviderEdge is the hostname the outside world actually connects to when a
	// provider forwards into this node. It is not the node's own public host: a
	// relay elsewhere in the fleet points its outbound at the provider edge, so
	// without it a chain into a NAT node cannot be matched back to the line it
	// lands on. Declared by the node, for the same reason Network is.
	ProviderEdge string `json:"provider_edge,omitempty"`
	Status       string `json:"status,omitempty"` // ok | error
	Error        string `json:"error,omitempty"`
}

// NodeGeo is map metadata for a node. Operator-entered values are authoritative;
// automatic GeoIP values are advisory and should not overwrite operator values
// unless an operator explicitly asks for that replacement.
type NodeGeo struct {
	Country   string    `json:"country,omitempty"`
	Region    string    `json:"region,omitempty"`
	City      string    `json:"city,omitempty"`
	Lat       float64   `json:"lat,omitempty"`
	Lon       float64   `json:"lon,omitempty"`
	IP        string    `json:"ip,omitempty"`
	ASN       int       `json:"asn,omitempty"`
	ASOrg     string    `json:"as_org,omitempty"`
	Provider  string    `json:"provider,omitempty"`
	Source    string    `json:"source,omitempty"`
	UpdatedAt time.Time `json:"updated_at,omitzero"`
}

// NodeInventory carries the operator's own assessment of a node's provenance
// quality — e.g. "98% pure, high quality" residential/ISP purity notes kept in
// the fleet inventory. Purely informational; nothing in the control plane
// branches on it.
type NodeInventory struct {
	// PurityPercent is the operator-assessed IP purity score, 0-100.
	PurityPercent *int `json:"purity_percent,omitempty"`
	// Quality is a coarse grade such as "high", "medium", "low" (free-form, <=64 chars).
	Quality string `json:"quality,omitempty"`
	// Notes is free-form inventory context (<=2048 chars, matching MachineProfile.Notes).
	Notes string `json:"notes,omitempty"`
}

type Task struct {
	ID         string `json:"id"`
	ApprovalID string `json:"approval_id,omitempty"`
	// Capability is the admission scope this task was confined to at creation
	// (design 2026-08-31). It is persisted so the confinement survives the
	// task itself: a rerun must re-answer "may this still touch that node"
	// with the same capability the original was gated by, not with none.
	Capability    string               `json:"capability,omitempty"`
	CorrelationID string               `json:"correlation_id,omitempty"`
	Privilege     string               `json:"privilege,omitempty"` // "" | "non_root" | "root"
	SecretRefs    []SecretMountRef     `json:"secret_refs,omitempty"`
	ActorID       string               `json:"actor_id"`
	TokenID       string               `json:"token_id"`
	Targets       []string             `json:"targets"`
	Interpreter   string               `json:"interpreter"`
	Script        string               `json:"script"`
	TimeoutSec    int                  `json:"timeout_sec"`
	OutputLimit   int                  `json:"output_limit"`
	Status        string               `json:"status"`
	LeaseID       string               `json:"lease_id,omitempty"`
	LeasedBy      string               `json:"leased_by,omitempty"`
	TargetLeases  map[string]TaskLease `json:"target_leases,omitempty"`
	RerunOfTaskID string               `json:"rerun_of_task_id,omitempty"`
	RerunOfNodeID string               `json:"rerun_of_node_id,omitempty"`
	CreatedAt     time.Time            `json:"created_at"`
	// StartedAt and FinishedAt are absent until the task starts and finishes.
	StartedAt  time.Time `json:"started_at,omitzero"`
	FinishedAt time.Time `json:"finished_at,omitzero"`
}

type TaskLease struct {
	LeaseID   string    `json:"lease_id"`
	StartedAt time.Time `json:"started_at,omitzero"`
}

type TaskResult struct {
	TaskID        string    `json:"task_id"`
	LeaseID       string    `json:"lease_id,omitempty"`
	CorrelationID string    `json:"correlation_id,omitempty"`
	NodeID        string    `json:"node_id"`
	ExitCode      int       `json:"exit_code"`
	Stdout        string    `json:"stdout"`
	Stderr        string    `json:"stderr"`
	Error         string    `json:"error"`
	StartedAt     time.Time `json:"started_at"`
	FinishedAt    time.Time `json:"finished_at"`
}

type TerminalSession struct {
	ID        string    `json:"id"`
	NodeID    string    `json:"node_id"`
	ActorID   string    `json:"actor_id,omitempty"`
	TokenID   string    `json:"token_id,omitempty"`
	Shell     string    `json:"shell,omitempty"`
	Cols      int       `json:"cols,omitempty"`
	Rows      int       `json:"rows,omitempty"`
	Status    string    `json:"status"`
	Error     string    `json:"error,omitempty"`
	BytesIn   int64     `json:"bytes_in,omitempty"`
	BytesOut  int64     `json:"bytes_out,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	OpenedAt  time.Time `json:"opened_at,omitzero"`
	ClosedAt  time.Time `json:"closed_at,omitzero"`
	LastSeen  time.Time `json:"last_seen,omitzero"`
}

type TerminalEvent struct {
	Seq       int64     `json:"seq"`
	Kind      string    `json:"kind"`
	Data      string    `json:"data,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

type TerminalInput struct {
	Seq       int64     `json:"seq"`
	Kind      string    `json:"kind"`
	Data      string    `json:"data,omitempty"`
	Cols      int       `json:"cols,omitempty"`
	Rows      int       `json:"rows,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

type AuditEvent struct {
	ID            string            `json:"id"`
	At            time.Time         `json:"at"`
	ActorID       string            `json:"actor_id"`
	TokenID       string            `json:"token_id"`
	NodeID        string            `json:"node_id"`
	Action        string            `json:"action"`
	Scope         string            `json:"scope"`
	Decision      string            `json:"decision"`
	Reason        string            `json:"reason"`
	CorrelationID string            `json:"correlation_id"`
	Metadata      map[string]string `json:"metadata,omitempty"`
}

// APIError is the stable machine-readable error shape shared by server,
// dashboard, agents and plugins. Messages are user-facing; callers should make
// authorization and retry decisions from Code.
//
// Field names the part of the request a refused save is about, so an editor
// can focus and mark it (lattice docs design 32 R6). It is a path into the
// request's JSON body: object keys as they appear on the wire joined by dots,
// and an array element as its zero-based index in brackets, with no leading
// marker, for example "name", "targets.exclude[1]", "addresses[0]" or
// "rules[2].ports". It names the deepest part the server can point at, which
// may be a whole list or object. Empty when the refusal is not about one
// field.
type APIError struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	RequestID string `json:"request_id"`
	Field     string `json:"field,omitempty"`
}

type APIErrorResponse struct {
	Error APIError `json:"error"`
}

const (
	APIErrorBadRequest       = "bad_request"
	APIErrorUnauthorized     = "unauthorized"
	APIErrorForbidden        = "forbidden"
	APIErrorNotFound         = "not_found"
	APIErrorMethodNotAllowed = "method_not_allowed"
	APIErrorRateLimited      = "rate_limited"
	APIErrorBadGateway       = "bad_gateway"
	APIErrorInternal         = "internal_error"
	APIErrorRequestFailed    = "request_failed"

	APIErrorCapabilityDenied        = "capability_denied"
	APIErrorApprovalStale           = "approval_stale"
	APIErrorAgentUpdateNoop         = "agent_update_noop"
	APIErrorMFARequired             = "mfa_required"
	APIErrorInvalidNodeToken        = "invalid_node_token"
	APIErrorInvalidTaskLease        = "invalid_task_lease"
	APIErrorTaskOutputLimitExceeded = "task_output_limit_exceeded"
	// APIErrorVersionConflict answers a save (HTTP 409) that named a version
	// other than the stored one: someone saved in between. The editor reads
	// the object again, names what changed, and lets the operator keep their
	// draft by saving it over the new version (design 32 R6).
	APIErrorVersionConflict = "version_conflict"
	// APIErrorPathSetMigrated answers a write to the path set once it is
	// migrated into check definitions (design 32 R1); the message names
	// the definitions to edit instead.
	APIErrorPathSetMigrated = "path_set_migrated"
)

type KVEntry struct {
	Bucket    string    `json:"bucket"`
	Key       string    `json:"key"`
	Value     string    `json:"value"`
	UpdatedAt time.Time `json:"updated_at"`
}

type StaticObject struct {
	Bucket      string    `json:"bucket"`
	Path        string    `json:"path"`
	Content     string    `json:"content"`
	ContentType string    `json:"content_type"`
	Size        int       `json:"size"`
	UpdatedAt   time.Time `json:"updated_at"`
}

const (
	StorageKindKV     = "kv"
	StorageKindStatic = "static"

	StorageAccessAdmin = "admin"
	StorageAccessRead  = "read"
	StorageAccessWrite = "write"
)

type StorageBucket struct {
	ID               string    `json:"id"`
	Kind             string    `json:"kind"`
	Name             string    `json:"name"`
	DisplayName      string    `json:"display_name,omitempty"`
	Description      string    `json:"description,omitempty"`
	IndexDocument    string    `json:"index_document,omitempty"`
	NotFoundDocument string    `json:"not_found_document,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

type StorageBinding struct {
	ID         string    `json:"id"`
	Kind       string    `json:"kind"`
	Bucket     string    `json:"bucket"`
	Hostname   string    `json:"hostname"`
	PathPrefix string    `json:"path_prefix,omitempty"`
	Enabled    bool      `json:"enabled"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

type StorageAccessToken struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	TokenHash  string    `json:"token_hash,omitempty"`
	Kind       string    `json:"kind"`
	Access     string    `json:"access"`
	Buckets    []string  `json:"buckets,omitempty"`
	RevokedAt  time.Time `json:"revoked_at,omitzero"`
	LastUsedAt time.Time `json:"last_used_at,omitzero"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

type WorkerScript struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	Source       string    `json:"source"`
	Capabilities []string  `json:"capabilities"`
	Public       bool      `json:"public"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// PluginInstallation is the persisted lifecycle record for a verified plugin
// bundle. It is intentionally metadata-only: artifacts and runtime handles stay
// outside the shared API model.
type PluginInstallation struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	Type           string    `json:"type"`
	Version        string    `json:"version,omitempty"`
	Entrypoint     string    `json:"entrypoint,omitempty"`
	Publisher      string    `json:"publisher,omitempty"`
	Capabilities   []string  `json:"capabilities"`
	ArtifactSHA256 string    `json:"artifact_sha256,omitempty"`
	BundlePath     string    `json:"bundle_path,omitempty"`
	Status         string    `json:"status"`
	VerifiedAt     time.Time `json:"verified_at,omitzero"`
	InstalledAt    time.Time `json:"installed_at,omitzero"`
	ActivatedAt    time.Time `json:"activated_at,omitzero"`
	DisabledAt     time.Time `json:"disabled_at,omitzero"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

type Approval struct {
	ID         string    `json:"id"`
	NodeID     string    `json:"node_id"`
	Plugin     string    `json:"plugin"`
	Action     string    `json:"action"`
	Plan       string    `json:"plan"`
	Status     string    `json:"status"`
	Reason     string    `json:"reason,omitempty"`
	Stale      bool      `json:"stale,omitempty"`
	StaleCode  string    `json:"stale_code,omitempty"`
	ActorID    string    `json:"actor_id"`
	TokenID    string    `json:"token_id,omitempty"`
	TokenName  string    `json:"token_name,omitempty"`
	ApprovedBy string    `json:"approved_by,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`

	// Operation binding (spec §9.3). When a plugin's plan-effect method produces a
	// host-risk plan, the approval records the exact code and inputs that produced it,
	// so execution can refuse to run against anything that has since changed. These are
	// typed columns rather than values buried in Plan: each is compared to live state at
	// execute time, and each is what the operator's review is accountable for.
	//
	// All omitempty, so an approval that is not a plugin operation (nft, dns, agent
	// update) serializes exactly as before.
	PluginVersion  string `json:"plugin_version,omitempty"`
	ArtifactDigest string `json:"artifact_digest,omitempty"`
	Service        string `json:"service,omitempty"`
	Method         string `json:"method,omitempty"`
	// RequestSHA256 hashes the request that produced the plan. Re-planning with
	// different inputs yields a different approval; an approval cannot be replayed
	// against a request the operator never saw.
	RequestSHA256 string `json:"request_sha256,omitempty"`
	// Targets is the full node set the operation would touch. NodeID stays as the first
	// target so the existing per-node approval machinery keeps working unchanged.
	Targets       []string `json:"targets,omitempty"`
	CorrelationID string   `json:"correlation_id,omitempty"`
	ChangeSetID   string   `json:"change_set_id,omitempty"`
}

const (
	ApprovalStaleAgentUpdatePolicyChanged = "agent_update_policy_changed"
)

const (
	DDNSProviderCloudflare = "cloudflare"
	DDNSProviderWebhook    = "webhook"
)

// DDNSProfile.CommentMode values. An empty mode is the default mode, so a
// profile saved before comments existed keeps working unchanged.
const (
	DDNSCommentDefault = "default"
	DDNSCommentCustom  = "custom"
	DDNSCommentNone    = "none"
)

// DDNSProfile.RecordType values. An empty type is the address type, so a
// profile saved before record types existed keeps publishing A and AAAA
// records from its node's IP.
const (
	DDNSRecordAddress = "address"
	DDNSRecordCNAME   = "cname"
)

// DDNSProfile describes how a node's public IP should be published to DNS. It is
// bound to a node; when that node's observed public IP changes, the bound
// profiles' records are updated.
type DDNSProfile struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	NodeID     string   `json:"node_id"`
	Provider   string   `json:"provider"`
	Domains    []string `json:"domains"`
	EnableIPv4 bool     `json:"enable_ipv4"`
	EnableIPv6 bool     `json:"enable_ipv6"`
	MaxRetries int      `json:"max_retries"`
	TTL        int      `json:"ttl"`
	// IntervalSeconds is how long the server waits between attempts for this
	// profile. A residential address wants minutes; a datacenter one that has
	// held the same IP for a year does not, and the interval is also what
	// spaces out retries when a provider is rejecting the write. Zero means the
	// server default.
	IntervalSeconds int `json:"interval_seconds,omitempty"`
	// RecordType decides what each domain becomes. "" and "address" publish
	// A and AAAA records from the node's IP. "cname" publishes a CNAME to
	// CNAMETarget instead, for a node whose inbound traffic arrives through a
	// provider's hostname rather than at the address its traffic leaves from;
	// EnableIPv4 and EnableIPv6 do not apply to it.
	RecordType string `json:"record_type,omitempty"`
	// CNAMETarget is the hostname a "cname" profile's records point to,
	// stored without a trailing dot.
	CNAMETarget string `json:"cname_target,omitempty"`

	// Cloudflare provider
	CFAPIToken string `json:"cf_api_token,omitempty"`
	// CommentMode decides the comment Lattice writes on each Cloudflare
	// record, so an operator can tell Lattice-managed records apart in the
	// Cloudflare dashboard. "" and "default" render the built-in template,
	// "custom" renders RecordComment, and "none" means Lattice never sets or
	// changes the record's comment. The webhook provider ignores both fields.
	CommentMode string `json:"comment_mode,omitempty"`
	// RecordComment is the custom template, used only in "custom" mode. It
	// takes the same #name# placeholders as the webhook templates.
	RecordComment string `json:"record_comment,omitempty"`

	// Webhook provider. Body/URL support the templates #ip#, #domain#, #type#.
	WebhookURL     string `json:"webhook_url,omitempty"`
	WebhookMethod  string `json:"webhook_method,omitempty"`
	WebhookBody    string `json:"webhook_body,omitempty"`
	WebhookHeaders string `json:"webhook_headers,omitempty"`

	// Status (updated by the server after each run).
	LastIPv4  string    `json:"last_ipv4,omitempty"`
	LastIPv6  string    `json:"last_ipv6,omitempty"`
	LastRunAt time.Time `json:"last_run_at,omitzero"`
	LastError string    `json:"last_error,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`

	// LastTarget is the CNAME target a "cname" profile last confirmed in DNS,
	// set by the server like the other status fields. It differs from
	// CNAMETarget until a run after the target was edited.
	LastTarget string `json:"last_target,omitempty"`
}

const (
	MonitorTypeTCP  = "tcp"
	MonitorTypeHTTP = "http"
	MonitorTypeICMP = "icmp"
	// MonitorTypeTLS is evaluated by the server itself, not by agents: it
	// dials Target (host:port), reads the leaf certificate and fails when the
	// handshake fails or the certificate expires within ThresholdDays.
	MonitorTypeTLS = "tls"
	// MonitorTypeHeartbeat is a push-style dead-man check: backup jobs and cron
	// units POST a heartbeat within IntervalSec; silence triggers MonitorAlertDown.
	MonitorTypeHeartbeat = "heartbeat"
)

// Monitor is a periodic reachability/latency probe executed by assigned agents.
// Target is host:port for tcp, an IPv4 literal for icmp, an http or https
// URL for http and a resolver endpoint (ParseDNSResolver) for dns. A monitor runs on every node when AssignAll is set, otherwise
// on the nodes in NodeIDs. Design 29 M2a fields (TargetNode, Packets,
// ExpectStatus, Headers, SecretsOrigin) are omitted until set, so an agent
// that predates them decodes the monitor it always did.
type Monitor struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Type        string   `json:"type"`
	Target      string   `json:"target"`
	IntervalSec int      `json:"interval_sec"`
	TimeoutSec  int      `json:"timeout_sec"`
	AssignAll   bool     `json:"assign_all"`
	NodeIDs     []string `json:"node_ids,omitempty"`
	// ThresholdDays applies to tls monitors only: the probe fails when the
	// leaf certificate's not-after is closer than this many days.
	ThresholdDays int  `json:"threshold_days,omitempty"`
	Enabled       bool `json:"enabled"`
	// TargetNode names the node Target was resolved from, empty when Target
	// is an address or URL the operator wrote. The control plane resolves it
	// per kind each time it hands the monitor to an agent (icmp: the node's
	// public IPv4; tcp: the node's public line port; beacon: the endpoint its
	// applied node.beacon plan advertises), so a moved address follows
	// without an edit. icmp, tcp and beacon checks take it; a beacon check
	// always does. An agent dials Target, never TargetNode, and
	// skips the private-range refusal only when TargetNode is set.
	TargetNode string `json:"target_node,omitempty"`
	// Packets is how many packets one icmp or beacon run sends,
	// MonitorPacketSpacingMs apart, 1 to MonitorPacketsMax; zero reads as
	// MonitorPacketsDefault (MonitorKindSendsPackets). Other kinds send one
	// probe per run and leave it zero.
	Packets int `json:"packets,omitempty"`
	// ExpectStatus is an http check's passing statuses, a comma list of
	// codes and ranges ("200-299,301"); empty reads as
	// MonitorExpectStatusDefault. The control plane stores the canonical
	// form (MonitorStatusSet.String).
	ExpectStatus string `json:"expect_status,omitempty"`
	// Headers are an http check's request headers. A secret header's Value
	// reaches only the agents assigned the check; every read the control
	// plane answers carries its Name with Secret and Set and no Value.
	Headers []MonitorHeader `json:"headers,omitempty"`
	// SecretsOrigin is the origin (MonitorOrigin) the secret headers were
	// saved for, set by the control plane whenever any header is secret. An
	// agent sends secret headers only on a request to exactly this origin,
	// over https, without following redirects.
	SecretsOrigin string `json:"secrets_origin,omitempty"`
	// ManagedBy names the control-plane feature that generated this monitor
	// (MonitorManagedLatency), and is empty for a monitor an operator
	// created. The owner rewrites a managed monitor whenever its own
	// configuration or the fleet changes, so it is edited through that
	// configuration and never deleted on its own. Agents ignore the field.
	ManagedBy string `json:"managed_by,omitempty"`
	// CheckDefinitionID names the check definition that owns a monitor it
	// adopted from the path set (design 32 R1). Such a monitor keeps
	// ManagedBy MonitorManagedLatency, so a release before the migration,
	// which does not know this field, re-owns it as a path set monitor
	// after a rollback; every other definition monitor is marked by
	// ManagedBy alone. The owner is read from this field first. Agents
	// ignore it.
	CheckDefinitionID string `json:"check_definition_id,omitempty"`
	// PausedNodeIDs are sources that keep their assignment and their history
	// but do not run the monitor now: the control plane does not hand it to
	// them and refuses a result one sends anyway. Each is in NodeIDs, or any
	// node when AssignAll is set.
	PausedNodeIDs []string `json:"paused_node_ids,omitempty"`
	// Alert is the alert policy, a MonitorAlert* value. Empty reads as
	// MonitorAlertDown, what every monitor did before the field existed
	// (EffectiveMonitorAlert).
	Alert string `json:"alert,omitempty"`
	// AlertAfter is how many failed runs in a row a source must have before
	// MonitorAlertDown pages and the path reads down, 1 to
	// MonitorAlertAfterMax. Zero reads as MonitorAlertAfterDefault, and a
	// create and an edit both accept it to mean that default.
	AlertAfter int `json:"alert_after,omitempty"`
	// Degraded is the check's degraded thresholds (design 29 D13); nil
	// reads as every default. A tls check takes none. Generated checks
	// carry none of their own and read LatencyProbeConfig.Degraded.
	Degraded *MonitorDegradedRule `json:"degraded,omitempty"`
	// DNSName, DNSType, DNSExpect and DNSExpectRcode are a dns check's
	// question and judgement (design 32 S5a, model/monitor_dns.go): the
	// name asked (NormalizeDNSName), the type (a DNSTypes value; empty
	// reads as A), the values every one of which must be in the answer
	// (CanonicalDNSValue, at most MonitorDNSExpectMax; none means any
	// answer of the type passes), and the expected response code (empty
	// for NOERROR, or DNSRcodeNXDomain for a name that must not resolve,
	// which takes no expected values). Other kinds leave them empty.
	DNSName        string   `json:"dns_name,omitempty"`
	DNSType        string   `json:"dns_type,omitempty"`
	DNSExpect      []string `json:"dns_expect,omitempty"`
	DNSExpectRcode string   `json:"dns_expect_rcode,omitempty"`
	// Version counts edits. An edit names the version it was made from, so
	// two operators editing one monitor cannot overwrite each other. A
	// monitor created before edits existed reads as version zero.
	Version   int64     `json:"version,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Monitor alert policies (Monitor.Alert).
const (
	// MonitorAlertDown pages when a source fails AlertAfter times in a row
	// and announces the recovery.
	MonitorAlertDown = "down"
	// MonitorAlertOff never pages; the monitor's state and history are
	// kept as for any other.
	MonitorAlertOff = "off"
	// MonitorAlertDownAndDegraded pages as MonitorAlertDown does and also
	// sends path.degraded and path.recovered when a path of the check
	// degrades and recovers (design 29 D13). A tls check refuses it.
	MonitorAlertDownAndDegraded = "down_and_degraded"
)

// EffectiveMonitorAlert is the alert policy a check follows. An empty or
// unknown policy reads as MonitorAlertDown on an operator's check, what every
// check did before policies existed, and as MonitorAlertOff on the path set
// and its generated checks, which never paged before they had a policy.
func EffectiveMonitorAlert(alert string, generated bool) string {
	switch alert {
	case MonitorAlertOff, MonitorAlertDown, MonitorAlertDownAndDegraded:
		return alert
	}
	if generated {
		return MonitorAlertOff
	}
	return MonitorAlertDown
}

// Bounds of Monitor.AlertAfter.
const (
	MonitorAlertAfterDefault = 2
	MonitorAlertAfterMax     = 20
)

// Bounds of Monitor.IntervalSec and Monitor.TimeoutSec that every save of an
// operator's check enforces, a create and an edit alike: the interval is
// MonitorIntervalMinSec to MonitorIntervalMaxSec seconds, and the timeout 1
// to MonitorTimeoutMaxSec seconds and shorter than the interval. A console
// mirrors them to refuse in the editor what the control plane would refuse
// on save. The path set has its own bounds (LatencyProbeMinIntervalSec,
// LatencyProbeMaxTimeoutSec).
const (
	MonitorIntervalMinSec = 10
	MonitorIntervalMaxSec = 24 * 3600
	MonitorTimeoutMaxSec  = 60
)

// MonitorUpdate edits one monitor (POST /api/monitors/update). Version is
// the version the edit was made from. Every other field is optional: absent
// (or null) keeps the stored value, so an edit names only what it changes.
// Type and Target are accepted only when they equal the stored values; a
// different method or target is a new monitor, so one series never mixes
// two of them. Generated monitors (ManagedBy set) refuse edits.
//
// Degraded replaces the stored thresholds whole when present, so an empty
// object resets them to the defaults; absent or null keeps them.
//
// TargetNode follows the Type and Target rule. Headers is a list of
// per-header operations applied in order to the stored headers; a header it
// does not name is kept, so an edit that echoes a read (which carries no
// secret values) can neither wipe nor leak a secret. Absent or empty leaves
// the headers as they are.
type MonitorUpdate struct {
	ID            string              `json:"id"`
	Version       int64               `json:"version"`
	Name          *string             `json:"name,omitempty"`
	Type          *string             `json:"type,omitempty"`
	Target        *string             `json:"target,omitempty"`
	TargetNode    *string             `json:"target_node,omitempty"`
	IntervalSec   *int                `json:"interval_sec,omitempty"`
	TimeoutSec    *int                `json:"timeout_sec,omitempty"`
	ThresholdDays *int                `json:"threshold_days,omitempty"`
	Packets       *int                `json:"packets,omitempty"`
	ExpectStatus  *string             `json:"expect_status,omitempty"`
	Headers       []MonitorHeaderEdit `json:"headers,omitempty"`
	// The dns question and judgement; DNSExpect replaces the stored values
	// whole when present, so an empty list clears them.
	DNSName        *string              `json:"dns_name,omitempty"`
	DNSType        *string              `json:"dns_type,omitempty"`
	DNSExpect      *[]string            `json:"dns_expect,omitempty"`
	DNSExpectRcode *string              `json:"dns_expect_rcode,omitempty"`
	Alert          *string              `json:"alert,omitempty"`
	AlertAfter     *int                 `json:"alert_after,omitempty"`
	Degraded       *MonitorDegradedRule `json:"degraded,omitempty"`
	Enabled        *bool                `json:"enabled,omitempty"`
	AssignAll      *bool                `json:"assign_all,omitempty"`
	NodeIDs        *[]string            `json:"node_ids,omitempty"`
	PausedNodeIDs  *[]string            `json:"paused_node_ids,omitempty"`
}

// MonitorResult is a single probe outcome. Agents report them for tcp, http,
// icmp, beacon and dns monitors; the server records its own for tls
// monitors, with NodeID empty.
//
// A multi-packet run (icmp and beacon) reports Sent and Lost and the RTT of
// every reply that came back, in send order, at most MonitorPacketsMax;
// LatencyMs is their median and Success is true when at least one reply came
// back. A single-probe run leaves the three zero.
//
// Reason marks an outcome that is neither up nor down: the run could not
// measure the path (a PathReason* code such as icmp_not_permitted,
// destination_refused or agent_too_old). With Reason set, Success is false
// and the control plane stores the result for display but counts it as
// neither a success nor a failure: the path reads unknown with that reason.
type MonitorResult struct {
	MonitorID string    `json:"monitor_id"`
	NodeID    string    `json:"node_id"`
	At        time.Time `json:"at"`
	Success   bool      `json:"success"`
	LatencyMs float64   `json:"latency_ms"`
	Error     string    `json:"error,omitempty"`
	// CertNotAfter is the leaf certificate expiry a tls probe, or a dns
	// probe over DoH or DoT, read, set whenever the handshake completed,
	// whether or not the probe passed. It is absent from the wire otherwise
	// (omitzero: omitempty never omits a struct, so a tcp result used to
	// carry year 1).
	CertNotAfter time.Time `json:"cert_not_after,omitzero"`
	Sent         int       `json:"sent,omitempty"`
	Lost         int       `json:"lost,omitempty"`
	RTTsMs       []float64 `json:"rtts_ms,omitempty"`
	Reason       string    `json:"reason,omitempty"`
	// DNSRcode and DNSAnswers are what a dns run got back, so a failing
	// check shows it: the response code's mnemonic (NOERROR, SERVFAIL, or
	// RCODE<n> for a code without one) and the answers of the asked type
	// in canonical form (CanonicalDNSValue), at most MonitorDNSAnswersMax
	// of at most MonitorDNSValueMax bytes each. A run that got no response
	// leaves both empty. A failed run's Error starts with a DNSFailure*
	// code.
	DNSRcode   string   `json:"dns_rcode,omitempty"`
	DNSAnswers []string `json:"dns_answers,omitempty"`
}

// LogSource declares a file on a node whose appended lines are tailed by the
// assigned agent and shipped to the server. It is assignment-driven like
// Monitor: exactly one node owns a source (a path is node-local), identified by
// NodeID. LogSource carries no secrets.
type LogSource struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	NodeID        string    `json:"node_id"`
	Path          string    `json:"path"`
	Enabled       bool      `json:"enabled"`
	MaxLineBytes  int       `json:"max_line_bytes"`  // truncate longer lines (server default 16384)
	MaxBatchLines int       `json:"max_batch_lines"` // agent batch cap (server default 500)
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// LogLine is one ingested line as persisted/queried. Seq is the server-assigned
// monotonic per-source ingest sequence (the query cursor); Offset is the agent's
// byte offset after this line in the (rotation-scoped) source file.
type LogLine struct {
	SourceID      string    `json:"source_id"`
	NodeID        string    `json:"node_id"`
	Path          string    `json:"path"`
	Seq           uint64    `json:"seq"`
	Offset        uint64    `json:"offset"`
	At            time.Time `json:"at"`
	Line          string    `json:"line"`
	CorrelationID string    `json:"correlation_id,omitempty"`
	Truncated     bool      `json:"truncated,omitempty"`
}

// LogBatch is the agent -> server ingest envelope (one source per batch).
type LogBatch struct {
	SourceID   string    `json:"source_id"`
	Path       string    `json:"path"`      // echoed for server cross-check vs the source record
	RotID      string    `json:"rot_id"`    // opaque per-file-incarnation id (inode/ctime)
	FirstOff   uint64    `json:"first_off"` // offset before the first line in this batch
	LastOff    uint64    `json:"last_off"`  // offset after the last line (== agent checkpoint)
	Dropped    uint64    `json:"dropped"`   // lines the agent dropped (backpressure) since last batch
	Lines      []string  `json:"lines"`     // raw lines, ordered, no trailing newline
	CapturedAt time.Time `json:"captured_at"`
}

// NotifyChannel is a persisted notification destination. Config holds
// provider-specific fields (e.g. token, chat_id, webhook_url); its values are
// secret and never serialized back to clients.
type NotifyChannel struct {
	ID        string            `json:"id"`
	Name      string            `json:"name"`
	Kind      string            `json:"kind"`
	Config    map[string]string `json:"config,omitempty"`
	Enabled   bool              `json:"enabled"`
	CreatedAt time.Time         `json:"created_at"`
	UpdatedAt time.Time         `json:"updated_at"`
}

// NotifyRule routes notification events to one or more destinations. EventTypes
// uses stable server event ids such as monitor.down or ssh.login; "*" matches
// all notification events. Templates are intentionally small string templates
// expanded by the server with event_type, title, and body variables.
type NotifyRule struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	EventTypes    []string  `json:"event_types,omitempty"`
	ChannelIDs    []string  `json:"channel_ids,omitempty"`
	TitleTemplate string    `json:"title_template,omitempty"`
	BodyTemplate  string    `json:"body_template,omitempty"`
	Enabled       bool      `json:"enabled"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// TunnelIngress maps a public hostname to a node-local service for a Cloudflare
// Tunnel. Service is a cloudflared service URL, e.g. http://localhost:8088,
// ssh://localhost:22, or the literal http_status:404.
type TunnelIngress struct {
	Hostname string `json:"hostname"`
	Service  string `json:"service"`
	Path     string `json:"path,omitempty"`
}

// TunnelProfile describes a Cloudflare Tunnel deployed on a node. Credentials
// are node-local (CredentialsFile path); the server only stores the topology.
type TunnelProfile struct {
	ID              string          `json:"id"`
	Name            string          `json:"name"`
	NodeID          string          `json:"node_id"`
	TunnelID        string          `json:"tunnel_id"`
	CredentialsFile string          `json:"credentials_file,omitempty"`
	Ingress         []TunnelIngress `json:"ingress"`
	CreatedAt       time.Time       `json:"created_at"`
	UpdatedAt       time.Time       `json:"updated_at"`
}

// OIDCProvider is an admin-configured external identity provider for SSO login.
// ClientSecret is a secret-at-rest field (encrypted by the store boundary) and
// is never returned by the API.
//
// SkipLocalTOTP makes a successful sign-in through this provider the whole
// first and second factor: the server starts the session without asking for
// the account's local authenticator code, even when the account has TOTP
// enabled. It is false by default, and false keeps the local TOTP step. It
// only affects sign-in; a step-up for a sensitive action still asks for a
// fresh second factor.
type OIDCProvider struct {
	ID             string    `json:"id"`
	DisplayName    string    `json:"display_name"`
	Issuer         string    `json:"issuer"`
	ClientID       string    `json:"client_id"`
	ClientSecret   string    `json:"client_secret,omitempty"`
	Scopes         []string  `json:"scopes,omitempty"`
	AllowedDomains []string  `json:"allowed_domains,omitempty"`
	Enabled        bool      `json:"enabled"`
	SkipLocalTOTP  bool      `json:"skip_local_totp,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// OIDCIdentity is the durable link between an external subject and a local user.
// Keyed in the store by (ProviderID, Subject): the trust anchor is the
// admin-vetted provider record, not the bare issuer string, so a second
// provider that happens to share an issuer cannot reuse another provider's
// links. Subject is the stable identifier; Email/Issuer are reference only.
//
// SecondFactorAt is when the linked account last completed its local second
// factor in a sign-in that started at this provider subject, and
// SecondFactorEpoch is the account's security epoch at that moment. Both are
// unset until that happens. A provider with SkipLocalTOTP skips the local
// step only through a link confirmed this way in the account's current
// epoch, so a subject the account never confirmed (a first sign-in matched by
// email) still meets the local second factor once.
type OIDCIdentity struct {
	ProviderID        string    `json:"provider_id"`
	Issuer            string    `json:"issuer"`
	Subject           string    `json:"subject"`
	UserID            string    `json:"user_id"`
	Email             string    `json:"email,omitempty"`
	CreatedAt         time.Time `json:"created_at"`
	SecondFactorAt    time.Time `json:"second_factor_at,omitzero"`
	SecondFactorEpoch uint64    `json:"second_factor_epoch,omitempty"`
}
