package model

import (
	"strings"
	"time"
)

// Severity represents the operational risk level of a single finding.
type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityWarn     Severity = "WARN"
	SeverityInfo     Severity = "INFO"
	SeverityPass     Severity = "PASS"
)

// SeverityRank returns a sortable numeric rank (higher = more severe).
func (s Severity) Rank() int {
	switch s {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityWarn:
		return 2
	case SeverityInfo:
		return 1
	case SeverityPass:
		return 0
	default:
		return 0
	}
}

// RiskPoints returns the default score contribution for a finding severity.
func (s Severity) RiskPoints() int {
	switch s {
	case SeverityCritical:
		return 45
	case SeverityHigh:
		return 25
	case SeverityWarn:
		return 10
	default:
		return 0
	}
}

// Category groups related pre-reboot checks.
type Category string

const (
	CategoryFstab    Category = "filesystem"
	CategoryBoot     Category = "boot"
	CategoryStorage  Category = "storage"
	CategoryServices Category = "services"
	CategoryDrift    Category = "drift"
	CategoryOrdering Category = "ordering"
	CategoryNetwork  Category = "network"
	CategoryVirt     Category = "virtualization"
	CategoryWorkload Category = "workload"
)

// Verdict summarizes whether a reboot is safe to proceed.
type Verdict string

const (
	VerdictSafe        Verdict = "SAFE"
	VerdictCaution     Verdict = "CAUTION"
	VerdictDoNotReboot Verdict = "DO_NOT_REBOOT"
)

// Finding is a single risk assessment item discovered during inspection.
type Finding struct {
	ID          string   `json:"id"`
	Category    Category `json:"category"`
	Severity    Severity `json:"severity"`
	Title       string   `json:"title"`
	Detail      string   `json:"detail"`
	Evidence    string   `json:"evidence,omitempty"`
	Remediation string   `json:"remediation,omitempty"`
}

// IsProxmoxScope reports whether a finding belongs to the cluster & hypervisor tier on Proxmox VE hosts
// (Proxmox, Corosync, Ceph, and staged interfaces.new), pinning them above generic Linux chassis checks.
func (f Finding) IsProxmoxScope() bool {
	return strings.HasPrefix(f.ID, "PVE-") ||
		strings.HasPrefix(f.ID, "CORO-") ||
		strings.HasPrefix(f.ID, "CEPH-") ||
		strings.HasPrefix(f.ID, "DRIFT-007") ||
		f.ID == "NET-004"
}

// HostInfo captures high-level metadata about the inspected Linux host.
type HostInfo struct {
	Hostname       string `json:"hostname"`
	Kernel         string `json:"kernel"`
	BootID         string `json:"boot_id,omitempty"`
	OSID           string `json:"os_id,omitempty"`
	DistroFamily   string `json:"distro_family,omitempty"`
	OSPrettyName   string `json:"os_pretty_name"`
	UptimeSeconds  int64  `json:"uptime_seconds"`
	IsProxmox      bool   `json:"is_proxmox"`
	ProxmoxVersion string `json:"proxmox_version,omitempty"`
	IsContainer    bool   `json:"is_container"`
	IsRoot         bool   `json:"is_root"`
}

// Summary aggregates finding counts and overall reboot risk score.
type Summary struct {
	CriticalCount int     `json:"critical"`
	HighCount     int     `json:"high"`
	WarnCount     int     `json:"warn"`
	InfoCount     int     `json:"info"`
	PassCount     int     `json:"pass"`
	SkippedCount  int     `json:"skipped,omitempty"`
	TotalChecks   int     `json:"total_checks"`
	RiskScore     int     `json:"risk_score"`
	Verdict       Verdict `json:"verdict"`
}

// Report is the complete pre-reboot risk assessment output.
type Report struct {
	SchemaVersion string        `json:"schema_version"`
	ToolVersion   string        `json:"tool_version"`
	GeneratedAt   time.Time     `json:"generated_at"`
	DurationMs    int64         `json:"duration_ms"`
	Host          HostInfo      `json:"host"`
	Summary       Summary       `json:"summary"`
	Findings      []Finding     `json:"findings"`
	SkippedChecks []SkippedItem `json:"skipped_checks,omitempty"`
}

// SkippedItem records checks skipped due to permissions or missing optional subsystems.
type SkippedItem struct {
	CheckID string `json:"check_id"`
	Reason  string `json:"reason"`
}

// Snapshot captures pre-reboot state for automated post-reboot verification.
type Snapshot struct {
	NonSystemdInit   string         `json:"non_systemd_init,omitempty"`
	CollectionErrors []string       `json:"collection_errors,omitempty"`
	SchemaVersion    string         `json:"schema_version"`
	CapturedAt       time.Time      `json:"captured_at"`
	Host             HostInfo       `json:"host"`
	Mounts           []MountRecord  `json:"mounts"`
	ConsumerBinds    []ConsumerBind `json:"consumer_binds,omitempty"`
	ActiveServices   []string       `json:"active_services"`
	ListeningPorts   []PortRecord   `json:"listening_ports"`
	RunningGuests    []GuestRecord  `json:"running_guests,omitempty"`
	RunningDocker    []string       `json:"running_docker,omitempty"`
	NetworkAddrs     []string       `json:"network_addrs"`
}

// MountRecord represents an active non-pseudo mountpoint using stable, non-secret identity.
// Never stores transient mount IDs, PIDs, or major/minor numbers across boots.
type MountRecord struct {
	Device            string `json:"device"`
	Mountpoint        string `json:"mountpoint"`
	MountRoot         string `json:"mount_root,omitempty"`
	FSType            string `json:"fstype"`
	ReadOnly          bool   `json:"read_only"`
	PersistentID      string `json:"persistent_id,omitempty"` // e.g. UUID=... or PARTUUID=... or network export source
	Stacked           bool   `json:"stacked,omitempty"`
	IdentityUncertain bool   `json:"identity_uncertain,omitempty"`
}

// ConsumerBind captures a local Docker or Proxmox LXC host-path bind mount and its effective backing.
type ConsumerBind struct {
	Kind                 string `json:"kind"` // "docker" or "lxc"
	Name                 string `json:"name"`
	Target               string `json:"target"` // container mountpoint or LXC mp<N>
	HostPath             string `json:"host_path"`
	ExpectedMountpoint   string `json:"expected_mountpoint"`
	ExpectedSource       string `json:"expected_source,omitempty"`
	ExpectedFSType       string `json:"expected_fstype,omitempty"`
	ExpectedPersistentID string `json:"expected_persistent_id,omitempty"`
	ContainerViewSource  string `json:"container_view_source,omitempty"`
	ContainerViewFSType  string `json:"container_view_fstype,omitempty"`
	ContainerViewRoot    string `json:"container_view_root,omitempty"`
	ViewVerified         bool   `json:"view_verified,omitempty"`
	ViewLimitation       string `json:"view_limitation,omitempty"`
}

// MountBackingDiff reports a mountpoint whose confirmed backing storage changed after reboot.
type MountBackingDiff struct {
	Mountpoint     string `json:"mountpoint"`
	ExpectedSource string `json:"expected_source"`
	ExpectedID     string `json:"expected_id,omitempty"`
	ExpectedFSType string `json:"expected_fstype"`
	ActualSource   string `json:"actual_source"`
	ActualID       string `json:"actual_id,omitempty"`
	ActualFSType   string `json:"actual_fstype"`
	Reason         string `json:"reason"`
}

// ConsumerMountIssue reports a running consumer whose host mount is missing or whose mount namespace diverges.
type ConsumerMountIssue struct {
	Kind           string `json:"kind"` // "docker" or "lxc"
	Name           string `json:"name"`
	HostPath       string `json:"host_path"`
	Target         string `json:"target"`
	ExpectedMount  string `json:"expected_mount"`
	ExpectedSource string `json:"expected_source,omitempty"`
	ObservedMount  string `json:"observed_mount"`
	ObservedSource string `json:"observed_source,omitempty"`
	IssueType      string `json:"issue_type"` // "missing_mount_local_fallback", "namespace_divergence", "visibility_gap"
	Detail         string `json:"detail"`
	Remediation    string `json:"remediation"`
}

// PortRecord represents a listening network socket.
type PortRecord struct {
	Proto   string `json:"proto"`
	Address string `json:"address"`
	Port    int    `json:"port"`
}

// GuestRecord represents a running Proxmox VM or LXC container.
type GuestRecord struct {
	Type string `json:"type"` // "qemu" or "lxc"
	ID   string `json:"id"`
	Name string `json:"name"`
}

// VerifyResult represents the diff between a pre-reboot snapshot and current post-reboot state.
type VerifyResult struct {
	Incomplete           bool                 `json:"incomplete,omitempty"`
	ComparedAt           time.Time            `json:"compared_at"`
	BaselineAt           time.Time            `json:"baseline_at"`
	Hostname             string               `json:"hostname"`
	KernelBefore         string               `json:"kernel_before"`
	KernelAfter          string               `json:"kernel_after"`
	BootIDBefore         string               `json:"boot_id_before,omitempty"`
	BootIDAfter          string               `json:"boot_id_after,omitempty"`
	RebootDetected       bool                 `json:"reboot_detected"`
	MissingMounts        []MountRecord        `json:"missing_mounts,omitempty"`
	ChangedBackingMounts []MountBackingDiff   `json:"changed_backing_mounts,omitempty"`
	ReadOnlyMounts       []MountRecord        `json:"read_only_mounts,omitempty"`
	ConsumerIssues       []ConsumerMountIssue `json:"consumer_issues,omitempty"`
	VerificationNotes    []string             `json:"verification_notes,omitempty"`
	StoppedServices      []string             `json:"stopped_services,omitempty"`
	MissingPorts         []PortRecord         `json:"missing_ports,omitempty"`
	MissingGuests        []GuestRecord        `json:"missing_guests,omitempty"`
	MissingDocker        []string             `json:"missing_docker,omitempty"`
	MissingIPs           []string             `json:"missing_ips,omitempty"`
	Passed               bool                 `json:"passed"`
}
