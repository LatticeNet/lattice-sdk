package model

// ServiceLocalCheck always targets loopback on the trial node.
type ServiceLocalCheck struct {
	Kind         string `json:"kind"`
	Port         int    `json:"port"`
	Path         string `json:"path,omitempty"`
	ExpectStatus int    `json:"expect_status,omitempty"`
}

type ServiceTrialProposalRequest struct {
	NodeID           string             `json:"node_id"`
	Unit             string             `json:"unit"`
	Mode             string             `json:"mode"`
	UnitContent      string             `json:"unit_content,omitempty"`
	ExecStart        string             `json:"exec_start,omitempty"`
	WorkingDirectory string             `json:"working_directory,omitempty"`
	User             string             `json:"user,omitempty"`
	Environment      map[string]string  `json:"environment,omitempty"`
	MemoryMaxMB      int                `json:"memory_max_mb,omitempty"`
	CPUQuotaPct      int                `json:"cpu_quota_pct,omitempty"`
	CPUWeight        int                `json:"cpu_weight,omitempty"`
	IOMaxMbps        int                `json:"io_max_mbps,omitempty"`
	ArtifactURL      string             `json:"artifact_url,omitempty"`
	ArtifactSHA256   string             `json:"artifact_sha256,omitempty"`
	InstallPath      string             `json:"install_path,omitempty"`
	Enable           bool               `json:"enable,omitempty"`
	LocalCheck       *ServiceLocalCheck `json:"local_check,omitempty"`
	TrialSec         int                `json:"trial_sec,omitempty"`
	Reason           string             `json:"reason,omitempty"`
}

type ServicePromoteProposalRequest struct {
	ID      string `json:"id"`
	TrialID string `json:"trial_id"`
	Name    string `json:"name,omitempty"`
	Note    string `json:"note,omitempty"`
	Reason  string `json:"reason,omitempty"`
}

type ServiceRevertProposalRequest struct {
	ID      string `json:"id"`
	TrialID string `json:"trial_id"`
	Reason  string `json:"reason,omitempty"`
}

type ServicePublishProposalRequest struct {
	ServiceID       string `json:"service_id"`
	Hostname        string `json:"hostname"`
	Front           string `json:"front"`
	Origin          string `json:"origin,omitempty"`
	PathPrefix      string `json:"path_prefix,omitempty"`
	AccessMode      string `json:"access_mode"`
	BearerSecretRef string `json:"bearer_secret_ref,omitempty"`
	DNSMode         string `json:"dns_mode,omitempty"`
	DDNSProfileID   string `json:"ddns_profile_id,omitempty"`
	Proxied         *bool  `json:"proxied,omitempty"`
	HealthPath      string `json:"health_path,omitempty"`
	Declare         *bool  `json:"declare,omitempty"`
	Reason          string `json:"reason,omitempty"`
}

type ServiceProposalResult struct {
	ApprovalID string    `json:"approval_id"`
	TrialID    string    `json:"trial_id,omitempty"`
	Status     string    `json:"status"`
	PlanSHA256 string    `json:"plan_sha256"`
	Summary    string    `json:"summary,omitempty"`
	Approval   *Approval `json:"approval,omitempty"`
}
