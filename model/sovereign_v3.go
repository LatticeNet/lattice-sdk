package model

import (
	"encoding/json"
	"strings"
	"time"
)

// Token tiers enforced at the kernel RBAC boundary (v3 sovereign architecture).
// Empty Tier on legacy tokens defaults to TokenTierLegacy until demoted or
// rotated by the operator.
const (
	TokenTierLegacy     = ""
	TokenTierAutomation = "automation" // Plan-only MCP / CLI; server refuses apply, root exec, secret reveal, terminal
	TokenTierBreakGlass = "break_glass"
)

// Node lifecycle states (v3 substrate lifecycle). Empty reads as NodeLifecycleActive
// so nodes enrolled before v3 remain active without migration churn.
const (
	NodeLifecycleEnrolling      = "enrolling"
	NodeLifecycleActive         = "active"
	NodeLifecycleCordoned       = "cordoned"
	NodeLifecycleDraining       = "draining"
	NodeLifecycleDecommissioned = "decommissioned"
)

// Core Pillar roles assignable to substrate nodes for Layer-2 service affinity.
const (
	PillarRoleWGHub       = "pillar:wg-hub"
	PillarRoleAppIngress  = "pillar:app-ingress"
	PillarRoleProxyEntry  = "pillar:proxy-entry"
	PillarRoleStorageDB   = "pillar:storage-db"
	PillarRoleEdgeGateway = "pillar:edge-gateway"
)

// Node connectivity profiles and host init systems (Edge / Home / IoT readiness).
const (
	ConnectivityAlwaysOn     = "always_on"
	ConnectivityIntermittent = "intermittent"
	ConnectivitySleepWake    = "sleep_wake"

	InitSystemSystemd = "systemd"
	InitSystemProcd   = "procd"
	InitSystemOpenRC  = "openrc"
	InitSystemLaunchd = "launchd"
	InitSystemNone    = "none"
)

// WireGuard subnet-router role (extends WGRoleHub / WGRoleSpoke / WGRolePeer).
const (
	WGRoleSubnetRouter = "subnet-router"
)

// Reachability modes for direct, port-mapped NAT, and outbound-only / CGNAT nodes.
const (
	ReachabilityDirect          = "direct"
	ReachabilityNATPortMapped   = "nat_port_mapped"
	ReachabilityNATOutboundOnly = "nat_outbound_only"
	ReachabilityCGNATCellular   = "cgnat_cellular"

	PortForwardProtoTCP  = "tcp"
	PortForwardProtoUDP  = "udp"
	PortForwardProtoBoth = "both"

	PortForwardPurposeSSH       = "ssh"
	PortForwardPurposeProxy     = "proxy_inbound"
	PortForwardPurposeWireGuard = "wireguard"
	PortForwardPurposeApp       = "app"

	PortForwardSourceManual = "manual"
	PortForwardSourceDriver = "provider_driver"
)

// NodeReachability models how the outside world reaches a node, elevating NAT
// port-forwarding mappings to a first-class substrate contract consumed by
// Firewall, SSH Guard, WireGuard, DDNS, Proxy, and Publishing compilers.
type NodeReachability struct {
	Mode            string               `json:"mode,omitempty"` // direct | nat_port_mapped | nat_outbound_only | cgnat_cellular
	IngressHost     string               `json:"ingress_host,omitempty"`
	PortForwardings []PortForwardingRule `json:"port_forwardings,omitempty"`
	ProviderSync    *ProviderBinding     `json:"provider_sync,omitempty"`
	UpdatedAt       time.Time            `json:"updated_at,omitzero"`
}

// PortForwardingRule maps one provider-side external host:port to a node-local
// internal port.
type PortForwardingRule struct {
	ID           string    `json:"id"`
	Protocol     string    `json:"protocol"`                // tcp | udp | both
	ExternalHost string    `json:"external_host,omitempty"` // defaults to NodeReachability.IngressHost when empty
	ExternalPort int       `json:"external_port"`
	InternalPort int       `json:"internal_port"`
	Purpose      string    `json:"purpose,omitempty"` // ssh | proxy_inbound | wireguard | app
	Comment      string    `json:"comment,omitempty"`
	Source       string    `json:"source,omitempty"` // manual | provider_driver
	VerifiedAt   time.Time `json:"verified_at,omitzero"`
	LastVerifyOK *bool     `json:"last_verify_ok,omitempty"`
}

// ProviderBinding associates a node with an external cloud/VPS provider account
// and instance ID for automated inventory or NAT port-table synchronization.
type ProviderBinding struct {
	Driver     string `json:"driver"`
	AccountID  string `json:"account_id,omitempty"`
	InstanceID string `json:"instance_id"`
}

// EffectiveDisplayName returns the human-facing title for a node, falling back
// cleanly to Name and then ID.
func (n Node) EffectiveDisplayName() string {
	if s := strings.TrimSpace(n.DisplayName); s != "" {
		return s
	}
	if s := strings.TrimSpace(n.Name); s != "" {
		return s
	}
	return n.ID
}

// EffectiveLifecycle returns the node's lifecycle phase, defaulting to active
// (or cordoned when legacy Disabled is set).
func (n Node) EffectiveLifecycle() string {
	if n.Lifecycle != "" {
		return n.Lifecycle
	}
	if n.Disabled {
		return NodeLifecycleCordoned
	}
	return NodeLifecycleActive
}

// Placement modes for Layer-2 cloud services, routes, workloads, and databases.
const (
	PlacementPinned        = "pinned"
	PlacementGroupAffinity = "group_affinity"
	PlacementAllMatching   = "all_matching"

	IngressModeUnifiedEdge = "unified_edge"
	IngressModeDirect      = "direct"
)

// PlacementSpec binds a Layer-2 service, workload, database, or published route
// back to Layer-1 substrate machines.
type PlacementSpec struct {
	Mode          string            `json:"mode"` // pinned | group_affinity | all_matching
	NodeID        string            `json:"node_id,omitempty"`
	GroupID       string            `json:"group_id,omitempty"`
	PillarRole    string            `json:"pillar_role,omitempty"`
	MatchLabels   map[string]string `json:"match_labels,omitempty"`
	Replicas      int               `json:"replicas,omitempty"`
	AllowNATNodes bool              `json:"allow_nat_nodes,omitempty"`
}

// ChangeSet is a reviewed, hash-bound, wave-rolled fleet mutation plan with
// post-condition fact assertions that become declared facts in graph.db.
type ChangeSet struct {
	ID             string               `json:"id"` // chg_<base32>
	Name           string               `json:"name"`
	Description    string               `json:"description,omitempty"`
	CorrelationID  string               `json:"correlation_id,omitempty"`
	Kind           string               `json:"kind"` // script | artifact | capability_profile
	Targets        []string             `json:"targets"`
	Privilege      string               `json:"privilege"` // non_root | root
	Interpreter    string               `json:"interpreter,omitempty"`
	Script         string               `json:"script,omitempty"`
	ArtifactSHA256 string               `json:"artifact_sha256,omitempty"`
	ArtifactURL    string               `json:"artifact_url,omitempty"`
	InstallPath    string               `json:"install_path,omitempty"`
	SecretRefs     []SecretMountRef     `json:"secret_refs,omitempty"`
	RollbackMode   string               `json:"rollback_mode"` // exit_trap_watchdog | non_reversible
	RollbackScript string               `json:"rollback_script,omitempty"`
	TimeoutSec     int                  `json:"timeout_sec"`
	CanaryCount    int                  `json:"canary_count,omitempty"`
	WaveSize       int                  `json:"wave_size,omitempty"`
	PostConditions []FactAssertion      `json:"post_conditions,omitempty"`
	PlanSHA256     string               `json:"plan_sha256"`
	Status         string               `json:"status"` // draft | proposed | approved | running | halted | completed | failed
	CurrentWave    int                  `json:"current_wave,omitempty"`
	ApprovalID     string               `json:"approval_id,omitempty"`
	ActorID        string               `json:"actor_id"`
	ApprovedBy     string               `json:"approved_by,omitempty"`
	HaltReason     string               `json:"halt_reason,omitempty"`
	CreatedAt      time.Time            `json:"created_at"`
	UpdatedAt      time.Time            `json:"updated_at"`
	CompletedAt    time.Time            `json:"completed_at,omitzero"`
	TargetOutcomes map[string]WaveState `json:"target_outcomes,omitempty"`
}

// WaveState tracks per-node execution and post-condition verification in a ChangeSet.
type WaveState struct {
	Wave      int       `json:"wave"`
	TaskID    string    `json:"task_id,omitempty"`
	Status    string    `json:"status"` // pending | running | succeeded | failed | rolled_back | skipped
	Verified  bool      `json:"verified,omitempty"`
	Error     string    `json:"error,omitempty"`
	UpdatedAt time.Time `json:"updated_at,omitzero"`
}

// FactAssertion declares a required fact key/value after a ChangeSet succeeds.
type FactAssertion struct {
	Key      string          `json:"key"`
	Expected json.RawMessage `json:"expected"`
}

// SecretMountRef references an encrypted secret by opaque ID without embedding
// plaintext in plans, state.json, or agent task scripts.
type SecretMountRef struct {
	SecretID     string `json:"secret_id"` // sec_<base32>
	SHA256Prefix string `json:"sha256_prefix,omitempty"`
	TargetEnvKey string `json:"target_env_key,omitempty"`
	TargetFile   string `json:"target_file,omitempty"`
	FileMode     string `json:"file_mode,omitempty"` // default "0600"
}

// SecretEnvelope carries a ciphertext sealed to a target node's X25519
// SealPublicKey, claimable once by an active (TaskID, LeaseID).
type SecretEnvelope struct {
	SecretID        string    `json:"secret_id"`
	NodeID          string    `json:"node_id"`
	TaskID          string    `json:"task_id"`
	Algorithm       string    `json:"algorithm"` // "age-x25519-v1"
	RecipientPubKey string    `json:"recipient_pub_key"`
	Ciphertext      []byte    `json:"ciphertext"`
	ExpiresAt       time.Time `json:"expires_at,omitzero"`
}

// WitnessMaintenanceLease is a time-bounded, Ed25519-signed suppression window
// pushed to lattice-witness during planned control-plane maintenance so brief
// switches never page false-positive down alerts, while automatically resuming
// critical paging once ExpiresAt elapses.
type WitnessMaintenanceLease struct {
	ID               string    `json:"id"` // mnt_<base32>
	Reason           string    `json:"reason"`
	CorrelationID    string    `json:"correlation_id,omitempty"`
	IssuedAt         time.Time `json:"issued_at,omitzero"`
	ExpiresAt        time.Time `json:"expires_at,omitzero"` // hard-capped <= 30m from IssuedAt
	KeyID            string    `json:"key_id,omitempty"`
	SignatureEd25519 string    `json:"signature_ed25519"`
}

// WorkloadUnit is a declarative Layer-2 service or cron unit scheduled onto
// Layer-1 substrate nodes via PlacementSpec (without Kubernetes).
type WorkloadUnit struct {
	ID              string                 `json:"id"` // wl_<base32>
	Name            string                 `json:"name"`
	Slug            string                 `json:"slug"`
	Kind            string                 `json:"kind"`             // systemd | docker_compose | cron_job | static_site | native_worker | native_pages | custom_driver
	Origin          string                 `json:"origin,omitempty"` // declared | adopted
	DriverPluginID  string                 `json:"driver_plugin_id,omitempty"`
	ServiceUnitName string                 `json:"service_unit_name,omitempty"`
	InspectEndpoint string                 `json:"inspect_endpoint,omitempty"` // unix:///run/lattice-workload/<slug>.sock or http://127.0.0.1:<port>/__lattice/v1/inspect
	Upstreams       []string               `json:"upstreams,omitempty"`        // db_*, kv_*, or wl_* dependencies
	Placement       PlacementSpec          `json:"placement"`
	ArtifactURL     string                 `json:"artifact_url,omitempty"`
	Image           string                 `json:"image,omitempty"`
	DigestSHA256    string                 `json:"digest_sha256,omitempty"`
	Schedule        string                 `json:"schedule,omitempty"` // cron expression when Kind == cron_job
	RunUser         string                 `json:"run_user,omitempty"` // defaults to non-root service user
	MemoryMaxMB     int                    `json:"memory_max_mb,omitempty"`
	CPUQuotaPercent int                    `json:"cpu_quota_percent,omitempty"`
	ListenPort      int                    `json:"listen_port,omitempty"`
	ListenProto     string                 `json:"listen_proto,omitempty"`
	EnvVars         map[string]string      `json:"env_vars,omitempty"` // non-secret config only
	SecretRefs      []SecretMountRef       `json:"secret_refs,omitempty"`
	HealthCheckURL  string                 `json:"health_check_url,omitempty"`
	GraceSeconds    int                    `json:"grace_seconds,omitempty"`
	Enabled         bool                   `json:"enabled"`
	Version         int64                  `json:"version"`
	LastPlanSHA     string                 `json:"last_plan_sha,omitempty"`
	LastAppliedAt   time.Time              `json:"last_applied_at,omitzero"`
	LastError       string                 `json:"last_error,omitempty"`
	LastInspect     *WorkloadInspectReport `json:"last_inspect,omitempty"`
	CreatedAt       time.Time              `json:"created_at"`
	UpdatedAt       time.Time              `json:"updated_at"`
}

// ManagedDatabase is a single-primary managed database instance (SQLite +
// Litestream to R2, or PostgreSQL + scheduled age-encrypted dump to R2) pinned
// to a storage pillar node with mandatory backup heartbeat monitoring.
type ManagedDatabase struct {
	ID                    string           `json:"id"` // db_<base32>
	Name                  string           `json:"name"`
	Slug                  string           `json:"slug"`
	Engine                string           `json:"engine"` // sqlite_litestream | postgres_single
	NodeID                string           `json:"node_id"`
	WireGuardNetworkID    string           `json:"wire_guard_network_id,omitempty"`
	AllowedGroupIDs       []string         `json:"allowed_group_ids,omitempty"`
	ListenPort            int              `json:"listen_port,omitempty"`
	DataDir               string           `json:"data_dir"`
	BackupBucket          string           `json:"backup_bucket"`
	BackupPrefix          string           `json:"backup_prefix"`
	BackupIntervalMinutes int              `json:"backup_interval_minutes"`
	SecretRefs            []SecretMountRef `json:"secret_refs,omitempty"`
	LastBackupAt          time.Time        `json:"last_backup_at,omitzero"`
	LastBackupSHA256      string           `json:"last_backup_sha256,omitempty"`
	LastBackupBytes       int64            `json:"last_backup_bytes,omitempty"`
	Status                string           `json:"status"` // healthy | backup_stale | degraded | provisioning
	Version               int64            `json:"version"`
	CreatedAt             time.Time        `json:"created_at"`
	UpdatedAt             time.Time        `json:"updated_at"`
}

// PublishedRoute extends the Unified Publishing Plane with ingress mode,
// substrate placement, automatic DNS reconciliation, and TLS lifecycle.
type PublishedRoute struct {
	ID               string        `json:"id"` // rt_<base32>
	Name             string        `json:"name"`
	Hostname         string        `json:"hostname"`
	PathPrefix       string        `json:"path_prefix,omitempty"`
	OriginKind       string        `json:"origin_kind"` // static_dir | kv | r2_bucket | workload | substore_share
	OriginRef        string        `json:"origin_ref"`
	IngressMode      string        `json:"ingress_mode"` // unified_edge | direct
	Placement        PlacementSpec `json:"placement"`
	AuthPolicy       string        `json:"auth_policy,omitempty"` // public | bearer_token | passkey_session
	AutoReconcileDNS bool          `json:"auto_reconcile_dns"`
	AutoTLS          bool          `json:"auto_tls"`
	Enabled          bool          `json:"enabled"`
	LastSyncedDNS    string        `json:"last_synced_dns,omitempty"`
	CertNotAfter     time.Time     `json:"cert_not_after,omitzero"`
	Version          int64         `json:"version"`
	CreatedAt        time.Time     `json:"created_at"`
	UpdatedAt        time.Time     `json:"updated_at"`
}

// RenewalReceipt records verifiable proof of payment when a machine or domain
// renewal advances, closing blind auto_roll drift.
type RenewalReceipt struct {
	ID            string    `json:"id"`           // rcpt_<base32>
	SubjectKind   string    `json:"subject_kind"` // machine | domain | cloud_account
	SubjectID     string    `json:"subject_id"`
	PaidAt        time.Time `json:"paid_at,omitzero"`
	AmountCents   int64     `json:"amount_cents"`
	Currency      string    `json:"currency"` // ISO-4217 normalized (CNY, USD, EUR, ...)
	Reference     string    `json:"reference,omitempty"`
	ProofSHA256   string    `json:"proof_sha256,omitempty"`
	NewExpiryDate time.Time `json:"new_expiry_date,omitzero"`
	ActorID       string    `json:"actor_id"`
	CreatedAt     time.Time `json:"created_at"`
}

// DeclaredExpiryItem tracks domains, external API tokens, certificates, or
// contracts alongside machine renewals in /api/expiring before or beside
// automated cloud collectors.
type DeclaredExpiryItem struct {
	ID               string    `json:"id"` // exp_<base32>
	Name             string    `json:"name"`
	Category         string    `json:"category"` // domain | api_token | signing_key | certificate | contract
	Vendor           string    `json:"vendor,omitempty"`
	ExpiresAt        time.Time `json:"expires_at,omitzero"`
	AutoRenewEnabled bool      `json:"auto_renew_enabled,omitempty"`
	EvidenceURL      string    `json:"evidence_url,omitempty"`
	Notes            string    `json:"notes,omitempty"`
	RemindDaysBefore []int     `json:"remind_days_before,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// NormalizeCurrency canonicalizes common currency codes and repairs historical
// typos such as "CHY" -> "CNY".
func NormalizeCurrency(raw string) string {
	c := strings.ToUpper(strings.TrimSpace(raw))
	if c == "CHY" || c == "RMB" {
		return "CNY"
	}
	return c
}
