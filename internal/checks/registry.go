package checks

import (
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/canireboot/rebootcheck/internal/checks/ceph"
	"github.com/canireboot/rebootcheck/internal/checks/common"
	"github.com/canireboot/rebootcheck/internal/checks/corosync"
	"github.com/canireboot/rebootcheck/internal/checks/distros"
	"github.com/canireboot/rebootcheck/internal/checks/proxmox"
	"github.com/canireboot/rebootcheck/internal/checks/services"
	"github.com/canireboot/rebootcheck/internal/model"
	"github.com/canireboot/rebootcheck/internal/sys"
)

// Check defines a single modular pre-reboot audit unit.
type Check struct {
	ID          string
	Name        string
	Category    model.Category
	Description string
	Run         func(env sys.Env, host model.HostInfo) ([]model.Finding, []model.SkippedItem)
}

// Options configures which checks run.
type Options struct {
	Categories  map[model.Category]bool
	ToolVersion string
}

// AllChecks returns all built-in pre-reboot checks in execution order,
// orchestrated from common/ (generic Linux), services/ (per-service), and distros/ (per-distro).
func AllChecks() []Check {
	return []Check{
		{
			ID:          "fs.fstab",
			Name:        "fstab Syntax & Device Integrity",
			Category:    model.CategoryFstab,
			Description: "Validates /etc/fstab entries, device existence, duplicate mountpoints, and network mount options (_netdev/nofail).",
			Run:         CheckFstab,
		},
		{
			ID:          "fs.mounts",
			Name:        "Active Mount Persistence & Read-Only State",
			Category:    model.CategoryFstab,
			Description: "Detects manually mounted filesystems missing from /etc/fstab and filesystems remounted read-only.",
			Run:         CheckActiveMounts,
		},
		{
			ID:          "fs.space",
			Name:        "Critical Filesystem Disk & Inode Headroom",
			Category:    model.CategoryFstab,
			Description: "Checks /, /boot, /boot/efi, and /var for critical disk or inode exhaustion that blocks boot.",
			Run:         CheckDiskSpace,
		},
		{
			ID:          "boot.kernel",
			Name:        "Kernel, Initramfs & Bootloader Integrity",
			Category:    model.CategoryBoot,
			Description: "Verifies matching initramfs for installed kernels, /lib/modules integrity, distro bootloaders (GRUB/BLS/systemd-boot/proxmox-boot-tool), and pending reboot flags.",
			Run:         CheckBootIntegrity,
		},
		{
			ID:          "storage.raid_zfs",
			Name:        "RAID, ZFS & LUKS Boot Readiness",
			Category:    model.CategoryStorage,
			Description: "Checks mdadm arrays, ZFS pools for degraded/resilver/scrub states, and /etc/crypttab for interactive boot passphrase prompts.",
			Run:         CheckStorageHealth,
		},
		{
			ID:          "services.systemd",
			Name:        "Systemd Persistence Drift & Failed Units",
			Category:    model.CategoryServices,
			Description: "Finds failed units, running services not enabled on boot, pending daemon-reload, broken service configs, and package manager processes or lock files.",
			Run:         CheckSystemdAndLocks,
		},
		{
			ID:          "drift.config_runtime",
			Name:        "Running vs On-Disk Config Drift (Zero-Reload Traps)",
			Category:    model.CategoryDrift,
			Description: "Detects live-vs-disk config drift across sshd, nginx, haproxy, keepalived, dockerd, PostgreSQL/MySQL, distro network/firewall configs, Proxmox corosync, and deleted daemon binaries.",
			Run:         CheckConfigDrift,
		},
		{
			ID:          "ordering.boot_races",
			Name:        "Service Startup Ordering & Boot Race Conditions",
			Category:    model.CategoryOrdering,
			Description: "Detects Requires-without-After parallel races, ordering cycles, specific-IP bind races without network-online.target, mount/tmpfs races, and @reboot cron traps.",
			Run:         CheckBootOrdering,
		},
		{
			ID:          "network.access",
			Name:        "SSH Reachability & Network Config Safety",
			Category:    model.CategoryNetwork,
			Description: "Validates sshd config syntax and boot enablement, distro network configs (netplan, interfaces.new, duplicate iface), sysctl/iptables persistence, and cloud-init.",
			Run:         CheckNetworkAndSSH,
		},
		{
			ID:          "virt.proxmox_containers",
			Name:        "Corosync, Proxmox VE, Ceph & Container Cluster Readiness",
			Category:    model.CategoryVirt,
			Description: "Auto-loads independent Corosync (quorum, weights, QDevice, KNET links), Proxmox VE (VM/LXC, HA Manager), Ceph (MON quorum, OSD/PG, noout), Docker, and Kubernetes modules.",
			Run:         CheckVirtAndProxmox,
		},
		{
			ID:          "workload.live",
			Name:        "Active Sessions, Backups & Dirty Page Writeback",
			Category:    model.CategoryWorkload,
			Description: "Detects logged-in users, active backup/transfer jobs, critical databases, and high dirty memory pages.",
			Run:         CheckLiveWorkloads,
		},
	}
}

// --- Orchestrated Check Entrypoints (combining common/ + services/ + distros/) ---

func CheckFstab(env sys.Env, host model.HostInfo) ([]model.Finding, []model.SkippedItem) {
	return common.CheckFstab(env, host)
}

func CheckActiveMounts(env sys.Env, host model.HostInfo) ([]model.Finding, []model.SkippedItem) {
	return common.CheckActiveMounts(env, host)
}

func CheckDiskSpace(env sys.Env, host model.HostInfo) ([]model.Finding, []model.SkippedItem) {
	return common.CheckDiskSpace(env, host)
}

func CheckBootIntegrity(env sys.Env, host model.HostInfo) ([]model.Finding, []model.SkippedItem) {
	return common.CheckBootIntegrity(env, host)
}

func CheckStorageHealth(env sys.Env, host model.HostInfo) ([]model.Finding, []model.SkippedItem) {
	return common.CheckStorageHealth(env, host)
}

func CheckSystemdAndLocks(env sys.Env, host model.HostInfo) ([]model.Finding, []model.SkippedItem) {
	var svcSyntax []model.Finding
	svcSyntax = append(svcSyntax, services.CheckDockerConfigSyntax(env)...)
	svcSyntax = append(svcSyntax, services.CheckNginxConfigSyntax(env, host)...)
	svcSyntax = append(svcSyntax, services.CheckHAProxyConfigSyntax(env, host)...)
	return common.CheckSystemdAndLocks(env, host, svcSyntax...)
}

func CheckConfigDrift(env sys.Env, host model.HostInfo) ([]model.Finding, []model.SkippedItem) {
	var findings []model.Finding
	var skipped []model.SkippedItem

	procs, deletedDaemons := common.ScanProcTimingsAndDeleted(env)
	listeners, hasProcAttr := common.CollectListeningPortsByProcess(env)
	memTotalBytes := common.ReadMemTotalBytes(env)

	// Per-service drift rules (internal/checks/services/*.go)
	findings = append(findings, services.CheckSSHDDrift(env, host, procs, listeners, hasProcAttr)...)
	findings = append(findings, services.CheckNginxDrift(env, host, procs, listeners, hasProcAttr)...)
	findings = append(findings, services.CheckHAProxyDrift(env, procs, listeners, hasProcAttr)...)
	findings = append(findings, services.CheckKeepalivedDrift(env, procs)...)
	findings = append(findings, services.CheckDockerDrift(env, procs)...)
	findings = append(findings, services.CheckPostgreSQLDrift(env, host, procs, listeners, hasProcAttr, memTotalBytes)...)
	findings = append(findings, services.CheckMySQLDrift(env, host, procs, listeners, hasProcAttr, memTotalBytes)...)
	findings = append(findings, services.CheckDeletedBinaries(deletedDaemons)...)

	// Generic + distro-delegated network & firewall drift (internal/checks/common/ + distros/)
	findings = append(findings, common.CheckNetworkAndFirewallDrift(env, host)...)

	// Proxmox pmxcfs drift (internal/checks/proxmox) + Corosync reload drift (internal/checks/corosync)
	findings = append(findings, proxmox.CheckPmxcfsDrift(env, host)...)
	coroPT, coroRunning := procs["corosync"]
	var coroRef time.Time
	if coroRunning {
		coroRef = common.EffectiveServiceTime(env, []string{"corosync.service"}, coroPT.Master)
	}
	findings = append(findings, corosync.CheckConfigReloadDrift(env, host, coroRunning, coroRef)...)

	if !host.IsRoot && !hasProcAttr {
		skipped = append(skipped, model.SkippedItem{
			CheckID: "drift.config_runtime",
			Reason:  "non-root execution: process-attributed port diffs (ss -tlnp) and privileged config dumps (sshd -T, nginx -T) partially limited",
		})
	}

	if len(findings) == 0 && len(skipped) == 0 {
		findings = append(findings, model.Finding{
			ID:       "DRIFT-000",
			Category: model.CategoryDrift,
			Severity: model.SeverityPass,
			Title:    "No running-vs-disk service configuration drift detected",
			Detail:   "Live listeners, runtime daemon settings, TLS certificates, and on-disk configs are consistent across inspected services.",
		})
	}

	return findings, skipped
}

func CheckBootOrdering(env sys.Env, host model.HostInfo) ([]model.Finding, []model.SkippedItem) {
	return common.CheckBootOrdering(env, host, services.CheckDockerResolvRace(env)...)
}

func CheckNetworkAndSSH(env sys.Env, host model.HostInfo) ([]model.Finding, []model.SkippedItem) {
	sshFindings, sshSkipped := services.CheckSSHDSyntaxAndBoot(env, host)
	return common.CheckNetworkGeneric(env, host, sshFindings, sshSkipped)
}

// CheckVirtAndProxmox orchestrates the three independent cluster peer modules
// (corosync, proxmox, ceph) plus container runtimes (Docker, Kubernetes),
// automatically loading only the modules applicable to the detected host environment.
func CheckVirtAndProxmox(env sys.Env, host model.HostInfo) ([]model.Finding, []model.SkippedItem) {
	var findings []model.Finding
	var skipped []model.SkippedItem
	checkedAny := false
	checkedCluster := false

	// Peer Module 1: Corosync (Quorum, Voting Weight, QDevice, KNET Links, Service Health)
	// Shared across Proxmox VE and standalone/Pacemaker clusters.
	if coroFindings, ok := corosync.CheckAll(env, host); ok {
		checkedAny = true
		checkedCluster = true
		findings = append(findings, coroFindings...)
	}

	// Peer Module 2: Proxmox VE (VM/LXC Guests, HA Manager)
	if host.IsProxmox {
		pveFindings, gaps := proxmox.InspectHost(env, host)
		skipped = append(skipped, gaps...)
		checkedAny = true
		checkedCluster = true
		findings = append(findings, pveFindings...)
	}

	// Peer Module 3: Ceph (MON Quorum, OSD/PG Availability, HEALTH_ERR, noout)
	// Works on Proxmox+Ceph as well as standalone Ceph, OpenStack, and Rook-Ceph hosts.
	if cephFindings, ok := ceph.CheckAll(env, host); ok {
		checkedAny = true
		checkedCluster = true
		findings = append(findings, cephFindings...)
	}

	if dockerFindings, ok, gaps := services.CheckDockerRestartPolicies(env); ok {
		skipped = append(skipped, gaps...)
		checkedAny = true
		findings = append(findings, dockerFindings...)
	}
	if kubeFindings, ok := services.CheckKubernetesKubelet(env); ok {
		checkedAny = true
		findings = append(findings, kubeFindings...)
	}

	if len(findings) == 0 && len(skipped) == 0 {
		if host.IsProxmox {
			findings = append(findings, model.Finding{
				ID:       "VIRT-000",
				Category: model.CategoryVirt,
				Severity: model.SeverityPass,
				Title:    "Proxmox VE cluster, guests, and container checks passed",
				Detail:   "Corosync quorum, Ceph health, guest boot settings, HA Manager, and container restart policies look healthy.",
			})
		} else if checkedCluster {
			findings = append(findings, model.Finding{
				ID:       "VIRT-000",
				Category: model.CategoryVirt,
				Severity: model.SeverityPass,
				Title:    "Cluster and container workload checks passed",
				Detail:   "Corosync/Ceph cluster state and container runtime reboot checks passed.",
			})
		} else {
			msg := "Container runtime reboot checks passed."
			if !checkedAny {
				msg = "No Docker or Kubernetes workloads active on this host."
			}
			findings = append(findings, model.Finding{
				ID:       "VIRT-000",
				Category: model.CategoryVirt,
				Severity: model.SeverityPass,
				Title:    "Container workload checks passed",
				Detail:   msg,
			})
		}
	}

	return findings, skipped
}

func CheckLiveWorkloads(env sys.Env, host model.HostInfo) ([]model.Finding, []model.SkippedItem) {
	return common.CheckLiveWorkloads(env, host)
}

// InspectHost gathers metadata about the inspected Linux host, including distro family routing.
func InspectHost(env sys.Env) model.HostInfo {
	osID, family, prettyName, isProxmox := distros.Detect(env)
	info := model.HostInfo{
		Hostname:     env.Hostname(),
		Kernel:       env.KernelRelease(),
		OSID:         osID,
		DistroFamily: string(family),
		OSPrettyName: prettyName,
		IsProxmox:    isProxmox,
		IsRoot:       env.IsRoot(),
	}

	if data, err := env.ReadFile("/proc/sys/kernel/random/boot_id"); err == nil {
		info.BootID = strings.TrimSpace(string(data))
	}

	if data, err := env.ReadFile("/proc/uptime"); err == nil {
		fields := strings.Fields(string(data))
		if len(fields) > 0 {
			if f, err := strconv.ParseFloat(fields[0], 64); err == nil {
				info.UptimeSeconds = int64(f)
			}
		}
	}

	if env.FileExists("/.dockerenv") || env.FileExists("/run/.containerenv") {
		info.IsContainer = true
	}

	if isProxmox {
		if _, err := env.LookPath("pveversion"); err == nil {
			res := env.RunCmd(2*time.Second, "pveversion")
			if res.ExitCode == 0 {
				info.ProxmoxVersion = strings.TrimSpace(res.Stdout)
			}
		}
	}

	return info
}

// Some optional probes have command-specific exit conventions. A timeout or
// truncated stream is never a complete response under any such convention.
type boundedProbe struct {
	sys.Env
	gaps []model.SkippedItem
	id   string
}

func (p *boundedProbe) RunCmd(timeout time.Duration, name string, args ...string) sys.CmdResult {
	r := p.Env.RunCmd(timeout, name, args...)
	if r.Incomplete() {
		p.gaps = append(p.gaps, model.SkippedItem{CheckID: p.id, Reason: name + ": " + r.Err.Error()})
	}
	return r
}

// RunAll executes all selected checks and produces a scored Report.
func RunAll(env sys.Env, opts Options) model.Report {
	start := time.Now()
	host := InspectHost(env)

	var findings []model.Finding
	var skipped []model.SkippedItem

	all := AllChecks()
	for _, chk := range all {
		if len(opts.Categories) > 0 && !opts.Categories[chk.Category] {
			continue
		}
		probe := &boundedProbe{Env: env, id: chk.ID}
		f, s := chk.Run(probe, host)
		skipped = append(skipped, probe.gaps...)
		for _, finding := range f {
			if len(probe.gaps) == 0 || finding.Severity != model.SeverityPass {
				findings = append(findings, finding)
			}
		}
		skipped = append(skipped, s...)
	}

	// Sort findings:
	// - On Proxmox VE hosts: pin Proxmox cluster/hypervisor rules first, then Linux chassis rules,
	//   each tier ordered by severity descending, then category, then ID.
	// - On pure Linux hosts: flat ordering by severity descending, then category, then ID.
	sort.SliceStable(findings, func(i, j int) bool {
		if host.IsProxmox {
			pi := findings[i].IsProxmoxScope() || findings[i].ID == "VIRT-000"
			pj := findings[j].IsProxmoxScope() || findings[j].ID == "VIRT-000"
			if pi != pj {
				return pi
			}
		}
		ri, rj := findings[i].Severity.Rank(), findings[j].Severity.Rank()
		if ri != rj {
			return ri > rj
		}
		if findings[i].Category != findings[j].Category {
			return findings[i].Category < findings[j].Category
		}
		return findings[i].ID < findings[j].ID
	})

	summary := ComputeSummaryWithSkips(findings, skipped)

	toolVersion := opts.ToolVersion
	if toolVersion == "" {
		toolVersion = "0.1.1"
	}

	return model.Report{
		SchemaVersion: "1.0",
		ToolVersion:   toolVersion,
		GeneratedAt:   time.Now().UTC(),
		DurationMs:    time.Since(start).Milliseconds(),
		Host:          host,
		Summary:       summary,
		Findings:      findings,
		SkippedChecks: skipped,
	}
}

// ComputeSummary aggregates counts, bounded risk score (0-100), and operational verdict.
func ComputeSummary(findings []model.Finding) model.Summary {
	return ComputeSummaryWithSkips(findings, nil)
}

// ComputeSummaryWithSkips aggregates findings and skipped checks into a Summary.
// Whenever required checks could not complete (len(skipped) > 0), unconditional SAFE
// is prohibited and escalated to CAUTION so automation never treats incomplete evidence
// as a green light to reboot.
func ComputeSummaryWithSkips(findings []model.Finding, skipped []model.SkippedItem) model.Summary {
	var s model.Summary
	score := 0
	for _, f := range findings {
		s.TotalChecks++
		switch f.Severity {
		case model.SeverityCritical:
			s.CriticalCount++
		case model.SeverityHigh:
			s.HighCount++
		case model.SeverityWarn:
			s.WarnCount++
		case model.SeverityInfo:
			s.InfoCount++
		case model.SeverityPass:
			s.PassCount++
		}
		score += f.Severity.RiskPoints()
	}
	if score > 100 {
		score = 100
	}
	s.RiskScore = score
	s.SkippedCount = len(skipped)

	switch {
	case s.CriticalCount > 0 || score >= 60:
		s.Verdict = model.VerdictDoNotReboot
	case s.HighCount > 0 || s.WarnCount > 0 || score >= 15 || s.SkippedCount > 0:
		s.Verdict = model.VerdictCaution
	default:
		s.Verdict = model.VerdictSafe
	}
	return s
}
