package ceph

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/canireboot/rebootcheck/internal/model"
	"github.com/canireboot/rebootcheck/internal/sys"
)

// ClusterStatus summarizes read-only Ceph cluster metrics parsed from `ceph -s` / `ceph health detail`.
type ClusterStatus struct {
	HealthErr        bool
	HealthDetail     string
	NooutSet         bool
	NooutUnknown     bool
	MonTotal         int
	MonInQuorum      int
	MonQuorumNames   []string
	OSDTotal         int
	OSDUp            int
	OSDIn            int
	InactivePGStates []string
	DegradedPGStates []string
	OtherRoles       []string // e.g. mds, rgw, mgr (kept visible as unassessed roles)
}

// OSDStopAssessment captures the result of a single combined `ceph osd ok-to-stop <all-local-osds>` check.
type OSDStopAssessment struct {
	LocalOSDs     []string
	Checked       bool
	SafeToStop    bool
	ExplicitDeny  bool
	UncertainKind string // "timeout", "permission", "unsupported", "error"
	Message       string
}

var (
	reMonDaemons = regexp.MustCompile(`mon:\s+(\d+)\s+daemons?.*?quorum\s+([^\s(]+)`)
	reMonOutOf   = regexp.MustCompile(`(\d+)\s+out\s+of\s+(\d+)\s+mons?\s+in\s+quorum`)
	reOSDCounts  = regexp.MustCompile(`(\d+)\s+osds?:\s+(\d+)\s+up.*?(\d+)\s+in`)
	reCleanPG    = regexp.MustCompile(`(?m)^\s*(?:pgs:\s*)?[1-9][0-9]*\s+active\+clean\b`)
	rePGState    = regexp.MustCompile(`(\d+)\s+([a-z0-9_+]+)`)
)

// IsConfigured reports configuration independently of whether the CLI is installed.
func IsConfigured(env sys.Env) bool {
	return env.FileExists("/etc/ceph/ceph.conf") || env.FileExists("/etc/pve/ceph.conf")
}

// CheckAll runs independent, strictly read-only Ceph storage cluster pre-reboot checks:
// Cluster HEALTH_ERR, noout maintenance context, independent Ceph MON quorum prediction,
// combined local OSD `ceph osd ok-to-stop <all-target-osd-ids>` check, and OSD/PG availability.
func CheckAll(env sys.Env, host model.HostInfo) ([]model.Finding, bool) {
	if !IsConfigured(env) {
		return nil, false
	}

	if _, err := env.LookPath("ceph"); err != nil {
		return []model.Finding{incompleteStatus("ceph command unavailable")}, true
	}
	healthRes := env.RunCmd(4*time.Second, "ceph", "health", "detail")
	statusRes := env.RunCmd(4*time.Second, "ceph", "-s")
	if healthRes.ExitCode != 0 && statusRes.ExitCode != 0 {
		reason := classifyCephFailure("ceph -s / ceph health detail", statusRes, healthRes)
		return []model.Finding{incompleteStatus(reason)}, true
	}

	// Retain independently observed blockers even when the other command failed.
	healthOut, statusOut := healthRes.Stdout, statusRes.Stdout
	if healthRes.ExitCode != 0 {
		healthOut = ""
	}
	if statusRes.ExitCode != 0 {
		statusOut = ""
	}
	st := ParseClusterStatus(healthOut, statusOut)
	health := strings.Fields(healthOut)
	validHealth := len(health) > 0 && (health[0] == "HEALTH_OK" || health[0] == "HEALTH_WARN" || health[0] == "HEALTH_ERR")
	st.NooutUnknown = !validHealth
	localHasMon := isLocalMonHost(env, host, st.MonQuorumNames)
	osdStop := assessLocalOSDStop(env, host)
	findings := EvaluateClusterWithOSDStop(st, host, localHasMon, osdStop)

	validMon := st.MonTotal > 0 && st.MonInQuorum > 0 && st.MonInQuorum <= st.MonTotal
	validOSD := st.OSDTotal > 0 && st.OSDUp <= st.OSDTotal && st.OSDIn <= st.OSDTotal
	seenMons := make(map[string]bool)
	for _, name := range st.MonQuorumNames {
		if seenMons[name] {
			validMon = false
		}
		seenMons[name] = true
	}
	validPG := reCleanPG.MatchString(statusOut) || len(st.InactivePGStates)+len(st.DegradedPGStates) > 0
	if !validHealth || !validMon || !validOSD || !validPG {
		reason := fmt.Sprintf("ceph health detail exit %d, ceph -s exit %d, verify health, MON, OSD and PG state", healthRes.ExitCode, statusRes.ExitCode)
		for i := range findings {
			if findings[i].ID == "CEPH-006" {
				findings[i].Evidence += ". " + reason
				return findings, true
			}
		}
		findings = append(findings, incompleteStatus(reason))
	}
	return findings, true
}

func incompleteStatus(reason string) model.Finding {
	return model.Finding{ID: "CEPH-006", Category: model.CategoryVirt, Severity: model.SeverityWarn,
		Title:    "Ceph cluster status could not be verified (incomplete evidence)",
		Detail:   "Ceph is configured, but the available evidence cannot establish storage readiness.",
		Evidence: reason, Remediation: "Verify ceph health detail and ceph -s with the appropriate read-only permissions."}
}

// ParseClusterStatus parses both `ceph health detail` and `ceph -s` output into structured metrics.
func ParseClusterStatus(healthOut, statusOut string) ClusterStatus {
	combined := healthOut + "\n" + statusOut
	st := ClusterStatus{
		HealthErr:    strings.Contains(combined, "HEALTH_ERR"),
		HealthDetail: strings.TrimSpace(healthOut),
		NooutSet:     strings.Contains(strings.ToLower(combined), "noout"),
	}

	seenRoles := make(map[string]bool)
	for _, rawLine := range strings.Split(combined, "\n") {
		line := strings.TrimSpace(rawLine)
		low := strings.ToLower(line)

		if strings.HasPrefix(low, "mds:") && !seenRoles["mds"] {
			seenRoles["mds"] = true
			st.OtherRoles = append(st.OtherRoles, "MDS (CephFS)")
		}
		if strings.HasPrefix(low, "rgw:") && !seenRoles["rgw"] {
			seenRoles["rgw"] = true
			st.OtherRoles = append(st.OtherRoles, "RGW")
		}
		if strings.HasPrefix(low, "mgr:") && !seenRoles["mgr"] {
			seenRoles["mgr"] = true
			st.OtherRoles = append(st.OtherRoles, "MGR")
		}

		if m := reMonDaemons.FindStringSubmatch(line); len(m) == 3 {
			st.MonTotal, _ = strconv.Atoi(m[1])
			names := strings.Split(strings.TrimRight(m[2], ","), ",")
			for _, n := range names {
				n = strings.TrimSpace(n)
				if n != "" {
					st.MonQuorumNames = append(st.MonQuorumNames, n)
				}
			}
			st.MonInQuorum = len(st.MonQuorumNames)
		}
		if m := reMonOutOf.FindStringSubmatch(low); len(m) == 3 {
			inQ, _ := strconv.Atoi(m[1])
			tot, _ := strconv.Atoi(m[2])
			if tot > 0 {
				st.MonTotal = tot
				st.MonInQuorum = inQ
			}
		}
		if m := reOSDCounts.FindStringSubmatch(low); len(m) == 4 {
			st.OSDTotal, _ = strconv.Atoi(m[1])
			st.OSDUp, _ = strconv.Atoi(m[2])
			st.OSDIn, _ = strconv.Atoi(m[3])
		}

		if strings.HasPrefix(low, "pgs:") || (len(low) > 0 && low[0] >= '0' && low[0] <= '9') {
			pgLine := strings.TrimSpace(strings.TrimPrefix(low, "pgs:"))
			for _, m := range rePGState.FindAllStringSubmatch(pgLine, -1) {
				if len(m) != 3 {
					continue
				}
				state := m[2]
				switch {
				case strings.Contains(state, "incomplete") || strings.Contains(state, "inactive") ||
					strings.Contains(state, "down") || strings.Contains(state, "stale") ||
					strings.Contains(state, "peering") || strings.Contains(state, "unknown"):
					st.InactivePGStates = append(st.InactivePGStates, m[1]+" "+state)
				case strings.Contains(state, "degraded") || strings.Contains(state, "undersized") ||
					strings.Contains(state, "recovering") || strings.Contains(state, "backfill"):
					st.DegradedPGStates = append(st.DegradedPGStates, m[1]+" "+state)
				}
			}
		}
	}

	return st
}

// EvaluateCluster preserves the backward-compatible 3-argument entrypoint for pure unit tests.
func EvaluateCluster(st ClusterStatus, host model.HostInfo, localHasMon bool) []model.Finding {
	return EvaluateClusterWithOSDStop(st, host, localHasMon, OSDStopAssessment{})
}

// EvaluateClusterWithOSDStop turns parsed Ceph cluster metrics and combined local OSD stop checks
// into prioritized pre-reboot findings.
// Preserves PVE-005/PVE-006 IDs on Proxmox hosts for backward compatibility, while using
// CEPH-001..006 on standalone Linux/Ceph clusters with zero Proxmox references.
func EvaluateClusterWithOSDStop(st ClusterStatus, host model.HostInfo, localHasMon bool, osdStop OSDStopAssessment) []model.Finding {
	var findings []model.Finding

	healthErrID := "CEPH-001"
	nooutID := "CEPH-002"
	healthErrDetail := "Rebooting a Ceph cluster node during HEALTH_ERR can cause placement groups to go inactive or lose data availability."
	if host.IsProxmox {
		healthErrID = "PVE-005"
		nooutID = "PVE-006"
		healthErrDetail = "Rebooting a Proxmox+Ceph node during HEALTH_ERR can cause placement groups to go inactive or lose data availability."
	}

	// 1. Cluster HEALTH_ERR (PVE-005 on Proxmox / CEPH-001 on standalone Ceph)
	if st.HealthErr {
		findings = append(findings, model.Finding{
			ID:          healthErrID,
			Category:    model.CategoryVirt,
			Severity:    model.SeverityCritical,
			Title:       "Ceph cluster is in HEALTH_ERR state",
			Detail:      healthErrDetail,
			Evidence:    truncate(st.HealthDetail, 200),
			Remediation: "Resolve Ceph cluster errors (`ceph -s` and `ceph health detail`) before rebooting any OSD/MON host.",
		})
	}

	// 2. Combined local OSD `ok-to-stop` check (CEPH-005 blocker / CEPH-006 uncertainty)
	// Always evaluated independently of `noout` — setting `noout` NEVER proves data availability!
	if len(osdStop.LocalOSDs) == 0 && osdStop.UncertainKind != "" {
		findings = append(findings, incompleteStatus(osdStop.Message))
	}
	if len(osdStop.LocalOSDs) > 0 {
		osdList := strings.Join(osdStop.LocalOSDs, ",")
		if osdStop.ExplicitDeny {
			detail := fmt.Sprintf("Stopping all local Ceph OSDs on this host simultaneously (%s) was explicitly refused by `ceph osd ok-to-stop`: data availability or PG min_size would be compromised.", osdList)
			if st.NooutSet {
				detail += " Note: `noout` is set, which only prevents rebalance—it does NOT make stopping these OSDs safe."
			}
			findings = append(findings, model.Finding{
				ID:          "CEPH-005",
				Category:    model.CategoryVirt,
				Severity:    model.SeverityCritical,
				Title:       fmt.Sprintf("Ceph explicitly refused stopping all %d local OSD(s) on this host", len(osdStop.LocalOSDs)),
				Detail:      detail,
				Evidence:    fmt.Sprintf("ceph osd ok-to-stop %s -> %s", strings.Join(osdStop.LocalOSDs, " "), truncate(osdStop.Message, 180)),
				Remediation: "Wait for degraded PGs or peer OSD hosts to recover until `ceph osd ok-to-stop " + strings.Join(osdStop.LocalOSDs, " ") + "` exits 0 before rebooting.",
			})
		} else if osdStop.UncertainKind != "" {
			findings = append(findings, model.Finding{
				ID:          "CEPH-006",
				Category:    model.CategoryVirt,
				Severity:    model.SeverityWarn,
				Title:       fmt.Sprintf("Could not verify combined Ceph OSD stop safety (%s)", osdStop.UncertainKind),
				Detail:      fmt.Sprintf("Host manages local OSD(s) [%s], but `ceph osd ok-to-stop` did not complete cleanly (%s). Immediate data availability during reboot is unverified.", osdList, osdStop.UncertainKind),
				Evidence:    fmt.Sprintf("ceph osd ok-to-stop %s -> %s", strings.Join(osdStop.LocalOSDs, " "), truncate(osdStop.Message, 180)),
				Remediation: "Run `sudo ceph osd ok-to-stop " + strings.Join(osdStop.LocalOSDs, " ") + "` manually to verify data availability before rebooting.",
			})
		}
	}

	// 3. Ceph MON Quorum Prediction (CEPH-003) — evaluated independently from Corosync quorum and OSD ok-to-stop!
	if st.MonTotal > 0 && st.MonInQuorum > 0 {
		monQuorumNeeded := (st.MonTotal / 2) + 1
		if st.MonInQuorum < monQuorumNeeded {
			findings = append(findings, model.Finding{
				ID:          "CEPH-003",
				Category:    model.CategoryVirt,
				Severity:    model.SeverityCritical,
				Title:       "Ceph Monitor (MON) quorum is ALREADY lost",
				Detail:      "Ceph monitors lack majority quorum; cluster storage I/O and control operations are stalled.",
				Evidence:    fmt.Sprintf("MONs in quorum=%d/%d (quorum requires %d)", st.MonInQuorum, st.MonTotal, monQuorumNeeded),
				Remediation: "Restore offline Ceph Monitor daemons (`ceph mon stat`) before rebooting any node.",
			})
		} else if localHasMon && (st.MonInQuorum-1) < monQuorumNeeded {
			findings = append(findings, model.Finding{
				ID:          "CEPH-003",
				Category:    model.CategoryVirt,
				Severity:    model.SeverityCritical,
				Title:       "Rebooting this Ceph MON node will break Monitor quorum",
				Detail:      fmt.Sprintf("Ceph currently has %d/%d monitors in quorum (requires %d). Even if OSD stop checks pass, taking this MON offline drops active monitors to %d and stalls Ceph cluster operations.", st.MonInQuorum, st.MonTotal, monQuorumNeeded, st.MonInQuorum-1),
				Evidence:    fmt.Sprintf("MONs in quorum=%d/%d (%s) -> post-reboot=%d", st.MonInQuorum, st.MonTotal, strings.Join(st.MonQuorumNames, ","), st.MonInQuorum-1),
				Remediation: "Bring offline Ceph MON host(s) back into quorum (`ceph -s`) before rebooting this monitor node.",
			})
		}
	}

	// 4. OSD / PG Availability (CEPH-004)
	if len(st.InactivePGStates) > 0 {
		findings = append(findings, model.Finding{
			ID:          "CEPH-004",
			Category:    model.CategoryVirt,
			Severity:    model.SeverityCritical,
			Title:       "Ceph placement groups (PGs) are inactive or incomplete",
			Detail:      "One or more Ceph PGs cannot serve I/O right now. Rebooting another OSD host risks data unavailability.",
			Evidence:    "PG states: " + strings.Join(st.InactivePGStates, ", "),
			Remediation: "Investigate blocked PGs (`ceph pg dump_stuck inactive`) and restore OSD availability before rebooting.",
		})
	} else {
		var issues []string
		if st.OSDIn > 0 && st.OSDUp < st.OSDIn {
			issues = append(issues, fmt.Sprintf("%d of %d in-cluster OSDs are down (%d total)", st.OSDIn-st.OSDUp, st.OSDIn, st.OSDTotal))
		}
		if len(st.DegradedPGStates) > 0 {
			issues = append(issues, "PGs: "+strings.Join(st.DegradedPGStates, ", "))
		}
		if len(issues) > 0 {
			findings = append(findings, model.Finding{
				ID:          "CEPH-004",
				Category:    model.CategoryVirt,
				Severity:    model.SeverityHigh,
				Title:       "Ceph OSDs are down or PGs are degraded/recovering",
				Detail:      "Rebooting an OSD host while redundancy is already degraded risks dropping placement groups below min_size and pausing client I/O.",
				Evidence:    strings.Join(issues, "; "),
				Remediation: "Wait for PG recovery/backfill to finish (`ceph -s` -> all PGs `active+clean`) before rebooting.",
			})
		}
	}

	// 5. Maintenance Context: Missing `noout` flag (PVE-006 on Proxmox / CEPH-002 on standalone Ceph)
	// Treated strictly as maintenance/rebalance context: absence alone does NOT prove downtime,
	// and presence alone does NOT prove storage availability.
	if !st.NooutSet && !st.NooutUnknown {
		findings = append(findings, model.Finding{
			ID:          nooutID,
			Category:    model.CategoryVirt,
			Severity:    model.SeverityHigh,
			Title:       "Ceph 'noout' maintenance flag is not set before node reboot",
			Detail:      "Maintenance context: without `noout`, rebooting an OSD node does not cause immediate downtime by itself, but triggers unnecessary cluster-wide PG recovery/backfill traffic if the node exceeds mon_osd_down_out_interval. (Note: setting `noout` alone also does not certify availability.)",
			Evidence:    "ceph health detail does not report noout flag",
			Remediation: "Set `ceph osd set noout` during the planned reboot window, and run `ceph osd unset noout` once the node returns healthy.",
		})
	}

	return findings
}

type cephOSDTree struct {
	Nodes []struct {
		ID       int    `json:"id"`
		Name     string `json:"name"`
		Type     string `json:"type"`
		Children []int  `json:"children"`
	} `json:"nodes"`
}

// assessLocalOSDStop maps this host to its complete local OSD set and executes ONE bounded,
// read-only `ceph osd ok-to-stop <id1> <id2> ...` query covering all local OSDs simultaneously.
func assessLocalOSDStop(env sys.Env, host model.HostInfo) OSDStopAssessment {
	localOSDs, known := discoverLocalOSDs(env, host)
	if !known {
		return OSDStopAssessment{UncertainKind: "discovery", Message: "Could not determine local OSDs from the CRUSH tree or local directories"}
	}
	if len(localOSDs) == 0 {
		return OSDStopAssessment{}
	}

	args := append([]string{"osd", "ok-to-stop"}, localOSDs...)
	res := env.RunCmd(5*time.Second, "ceph", args...)
	combined := strings.TrimSpace(res.Stdout + " " + res.Stderr)
	low := strings.ToLower(combined)

	if res.ExitCode == 0 {
		return OSDStopAssessment{
			LocalOSDs:  localOSDs,
			Checked:    true,
			SafeToStop: true,
			Message:    combined,
		}
	}

	// Distinguish explicit refusal vs timeout / permission / unsupported command / generic failure
	if res.Err != nil && (strings.Contains(strings.ToLower(res.Err.Error()), "deadline") || strings.Contains(low, "timed out")) {
		return OSDStopAssessment{
			LocalOSDs:     localOSDs,
			Checked:       true,
			UncertainKind: "timeout",
			Message:       "command timed out after 5s",
		}
	}
	if strings.Contains(low, "permission denied") || strings.Contains(low, "eacces") || strings.Contains(low, "eperm") || strings.Contains(low, "auth") || strings.Contains(low, "keyring") {
		return OSDStopAssessment{
			LocalOSDs:     localOSDs,
			Checked:       true,
			UncertainKind: "permission",
			Message:       combined,
		}
	}
	if strings.Contains(low, "no valid command") || strings.Contains(low, "einval") || strings.Contains(low, "unrecognized") || strings.Contains(low, "not supported") {
		return OSDStopAssessment{
			LocalOSDs:     localOSDs,
			Checked:       true,
			UncertainKind: "unsupported",
			Message:       combined,
		}
	}
	if strings.Contains(low, "unsafe") || strings.Contains(low, "eagain") || strings.Contains(low, "ebusy") ||
		strings.Contains(low, "reduce availability") || strings.Contains(low, "not ok") ||
		strings.Contains(low, "cannot stop") || strings.Contains(low, "pgs") || strings.Contains(low, "degraded") ||
		strings.Contains(low, "inactive") {
		return OSDStopAssessment{
			LocalOSDs:    localOSDs,
			Checked:      true,
			ExplicitDeny: true,
			Message:      combined,
		}
	}

	return OSDStopAssessment{
		LocalOSDs:     localOSDs,
		Checked:       true,
		UncertainKind: "error",
		Message:       fmt.Sprintf("exit %d: %s", res.ExitCode, combined),
	}
}

func discoverLocalOSDs(env sys.Env, host model.HostInfo) ([]string, bool) {
	mapped := false
	seen := make(map[int]bool)
	shortHost := strings.SplitN(strings.ToLower(host.Hostname), ".", 2)[0]

	// 1. Prefer authoritative `ceph osd tree --format json` host bucket mapping
	if shortHost != "" {
		treeRes := env.RunCmd(4*time.Second, "ceph", "osd", "tree", "--format", "json")
		if treeRes.ExitCode == 0 && strings.TrimSpace(treeRes.Stdout) != "" {
			var tree cephOSDTree
			if err := json.Unmarshal([]byte(treeRes.Stdout), &tree); err == nil {
				for _, n := range tree.Nodes {
					if n.Type == "host" {
						nodeShort := strings.SplitN(strings.ToLower(n.Name), ".", 2)[0]
						if nodeShort == shortHost {
							mapped = n.Children != nil
							for _, cid := range n.Children {
								if cid < 0 {
									return nil, false
								}
								seen[cid] = true
							}
						}
					}
				}
			}
		}
	}

	// 2. Fallback: local /var/lib/ceph/osd/ceph-<id> directories
	if len(seen) == 0 {
		if entries, err := env.ReadDirNames("/var/lib/ceph/osd"); err == nil {
			for _, name := range entries {
				if idx := strings.LastIndex(name, "-"); idx >= 0 && idx+1 < len(name) {
					if id, err := strconv.Atoi(name[idx+1:]); err == nil && id >= 0 {
						seen[id] = true
					}
				}
			}
		}
	}

	if len(seen) == 0 {
		return nil, mapped
	}
	var ids []int
	for id := range seen {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		out = append(out, strconv.Itoa(id))
	}
	return out, true
}

func classifyCephFailure(cmd string, res1, res2 sys.CmdResult) string {
	for _, r := range []sys.CmdResult{res1, res2} {
		if r.Err != nil && strings.Contains(strings.ToLower(r.Err.Error()), "deadline") {
			return fmt.Sprintf("`%s` timed out", cmd)
		}
		msg := strings.TrimSpace(r.Stderr)
		if msg == "" {
			msg = strings.TrimSpace(r.Stdout)
		}
		if msg != "" {
			return fmt.Sprintf("`%s` failed (exit %d): %s", cmd, r.ExitCode, truncate(msg, 150))
		}
	}
	return fmt.Sprintf("`%s` returned non-zero exit code", cmd)
}

func isLocalMonHost(env sys.Env, host model.HostInfo, quorumNames []string) bool {
	shortHost := strings.SplitN(strings.ToLower(host.Hostname), ".", 2)[0]
	if shortHost != "" {
		for _, qn := range quorumNames {
			shortQ := strings.SplitN(strings.ToLower(qn), ".", 2)[0]
			if shortQ == shortHost {
				return true
			}
		}
	}
	entries, err := env.ReadDirNames("/proc")
	if err != nil {
		return false
	}
	for _, name := range entries {
		if len(name) == 0 || name[0] < '0' || name[0] > '9' {
			continue
		}
		if comm, err := env.ReadFile("/proc/" + name + "/comm"); err == nil {
			if strings.TrimSpace(string(comm)) == "ceph-mon" {
				return true
			}
		}
	}
	return false
}

func truncate(s string, max int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " | "))
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
