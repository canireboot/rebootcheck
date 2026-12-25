package corosync

import (
	"fmt"
	"strings"
	"time"

	"github.com/canireboot/rebootcheck/internal/model"
	"github.com/canireboot/rebootcheck/internal/sys"
)

// KNETLinkStatus summarizes a single Corosync KNET/UDPU link parsed from `corosync-cfgtool -s`.
type KNETLinkStatus struct {
	LinkID      string
	Addr        string
	Connected   int
	FaultyNodes []string
	Faulty      bool
}

// CheckKNETLinks inspects `corosync-cfgtool -s` for KNET link health and redundant link failures (CORO-005).
func CheckKNETLinks(env sys.Env, host model.HostInfo) ([]model.Finding, bool) {
	if !IsConfigured(env, host) {
		return nil, false
	}
	if _, err := env.LookPath("corosync-cfgtool"); err != nil {
		return nil, false
	}
	res := env.RunCmd(3*time.Second, "corosync-cfgtool", "-s")
	if res.ExitCode != 0 || strings.TrimSpace(res.Stdout) == "" {
		return nil, false
	}

	links := ParseCfgtoolStatus(res.Stdout)
	if len(links) == 0 {
		return nil, true
	}

	var faultyLinks []string
	healthyCount := 0
	for _, l := range links {
		if l.Faulty {
			desc := "LINK " + l.LinkID
			if l.Addr != "" {
				desc += " (" + l.Addr + ")"
			}
			if len(l.FaultyNodes) > 0 {
				desc += " [" + strings.Join(l.FaultyNodes, ", ") + "]"
			}
			faultyLinks = append(faultyLinks, desc)
		} else {
			healthyCount++
		}
	}

	if len(faultyLinks) == 0 {
		return nil, true
	}

	// Distinguish redundant link degradation (HIGH) vs total link loss (CRITICAL)
	if len(links) > 1 && healthyCount > 0 {
		return []model.Finding{{
			ID:          "CORO-005",
			Category:    model.CategoryVirt,
			Severity:    model.SeverityHigh,
			Title:       fmt.Sprintf("Redundant Corosync KNET link degraded (%d of %d links faulty)", len(faultyLinks), len(links)),
			Detail:      "Cluster heartbeat redundancy is lost on one or more KNET links. Rebooting while a redundant ring is down leaves zero failover margin if the remaining link flaps.",
			Evidence:    strings.Join(faultyLinks, "; "),
			Remediation: "Inspect `corosync-cfgtool -s` and restore the degraded ring/NIC/VLAN before rebooting.",
		}}, true
	}

	return []model.Finding{{
		ID:          "CORO-005",
		Category:    model.CategoryVirt,
		Severity:    model.SeverityCritical,
		Title:       "All Corosync KNET/ring links are degraded or faulty",
		Detail:      "Corosync has no healthy cluster transport links. Rebooting risks cluster isolation or HA fencing.",
		Evidence:    strings.Join(faultyLinks, "; "),
		Remediation: "Verify Corosync network interfaces and run `corosync-cfgtool -s` before rebooting.",
	}}, true
}

// ParseCfgtoolStatus parses both Corosync 3 (`LINK ID <n>` / `nodeid: X: disconnected`) and
// Corosync 2 (`RING ID <n>` / `status = ... FAULTY`) output from `corosync-cfgtool -s`.
func ParseCfgtoolStatus(out string) []KNETLinkStatus {
	var links []KNETLinkStatus
	var cur *KNETLinkStatus

	flush := func() {
		if cur != nil {
			links = append(links, *cur)
			cur = nil
		}
	}

	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		upper := strings.ToUpper(line)
		if strings.HasPrefix(upper, "LINK ID ") || strings.HasPrefix(upper, "RING ID ") {
			flush()
			fields := strings.Fields(line)
			id := "0"
			if len(fields) >= 3 {
				id = fields[2]
			}
			cur = &KNETLinkStatus{LinkID: id}
			continue
		}
		if cur == nil {
			continue
		}
		if strings.HasPrefix(line, "addr") {
			if idx := strings.Index(line, "="); idx >= 0 {
				cur.Addr = strings.TrimSpace(line[idx+1:])
			}
			continue
		}
		if strings.Contains(line, "nodeid:") {
			low := strings.ToLower(line)
			if strings.Contains(low, "disconnected") || strings.Contains(low, "faulty") || strings.Contains(low, "down") {
				cur.Faulty = true
				cur.FaultyNodes = append(cur.FaultyNodes, strings.TrimSpace(line))
			} else if strings.Contains(low, "connected") {
				cur.Connected++
			}
			continue
		}
		if strings.HasPrefix(line, "status") {
			low := strings.ToLower(line)
			if strings.Contains(low, "faulty") || strings.Contains(low, "down") || strings.Contains(low, "disconnected") {
				cur.Faulty = true
				cur.FaultyNodes = append(cur.FaultyNodes, line)
			} else if strings.Contains(low, "no faults") || strings.Contains(low, "connected") {
				cur.Connected++
			}
		}
	}
	flush()
	return links
}

// CheckServiceHealth verifies corosync.service (and corosync-qdevice.service if configured) are
// active and enabled on boot when Corosync is configured (CORO-006).
func CheckServiceHealth(env sys.Env, host model.HostInfo) ([]model.Finding, bool) {
	if !IsConfigured(env, host) {
		return nil, false
	}
	if _, err := env.LookPath("systemctl"); err != nil {
		return nil, false
	}

	var issues []string
	activeRes := env.RunCmd(2*time.Second, "systemctl", "is-active", "corosync.service")
	activeState := strings.TrimSpace(activeRes.Stdout)
	if activeState != "" && activeState != "active" {
		issues = append(issues, fmt.Sprintf("corosync.service is %s", activeState))
	}

	enabledRes := env.RunCmd(2*time.Second, "systemctl", "is-enabled", "corosync.service")
	enabledState := strings.TrimSpace(enabledRes.Stdout)
	if enabledState == "disabled" || enabledState == "masked" {
		issues = append(issues, fmt.Sprintf("corosync.service is %s on boot", enabledState))
	}

	if len(issues) == 0 {
		return nil, true
	}

	return []model.Finding{{
		ID:          "CORO-006",
		Category:    model.CategoryVirt,
		Severity:    model.SeverityHigh,
		Title:       "Corosync cluster service is unhealthy or disabled on boot",
		Detail:      "Corosync is configured on this host, but corosync.service is not active or enabled. After reboot this node will fail to rejoin the cluster automatically.",
		Evidence:    strings.Join(issues, "; "),
		Remediation: "Inspect `systemctl status corosync.service` and ensure it is active and enabled (`sudo systemctl enable --now corosync.service`).",
	}}, true
}

// CheckConfigReloadDrift detects unreloaded corosync.conf modifications compared against the
// running corosync daemon start/reload timestamp (DRIFT-007B).
func CheckConfigReloadDrift(env sys.Env, host model.HostInfo, corosyncRunning bool, corosyncRef time.Time) []model.Finding {
	if !corosyncRunning || corosyncRef.IsZero() {
		return nil
	}
	paths := []string{"/etc/corosync/corosync.conf"}
	if host.IsProxmox {
		paths = []string{"/etc/pve/corosync.conf", "/etc/corosync/corosync.conf"}
	}

	var newer []string
	cutoff := corosyncRef.Unix() + 60
	for _, p := range paths {
		if mt, err := env.ModTime(p); err == nil && mt.Unix() > cutoff {
			newer = append(newer, p)
		}
	}
	if len(newer) == 0 {
		return nil
	}

	detail := "Unreloaded corosync ring/quorum edits will activate on reboot and may isolate this node from the cluster."
	verifyCmd := "corosync-quorumtool -s"
	if host.IsProxmox {
		detail = "Unreloaded corosync ring/quorum edits will activate on reboot and may isolate this node from the Proxmox cluster."
		verifyCmd = "pvecm status"
	}

	return []model.Finding{{
		ID:          "DRIFT-007B",
		Category:    model.CategoryDrift,
		Severity:    model.SeverityHigh,
		Title:       "Corosync configuration modified without reloading running daemon",
		Detail:      detail,
		Evidence:    fmt.Sprintf("Modified after corosync start/reload (%s): %s", corosyncRef.UTC().Format(time.RFC3339), strings.Join(newer, ", ")),
		Remediation: fmt.Sprintf("Run `sudo corosync-cfgtool -R` and verify `%s` shows healthy quorum before rebooting.", verifyCmd),
	}}
}
