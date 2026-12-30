package output

import (
	"fmt"
	"io"
	"strings"

	"github.com/canireboot/rebootcheck/internal/model"
)

const (
	ansiReset  = "\033[0m"
	ansiBold   = "\033[1m"
	ansiDim    = "\033[2m"
	ansiRed    = "\033[31m"
	ansiGreen  = "\033[32m"
	ansiYellow = "\033[33m"
	ansiCyan   = "\033[36m"
	ansiBgRed  = "\033[41;97m"
	ansiBgYel  = "\033[43;30m"
	ansiBgGrn  = "\033[42;30m"
)

// TextOptions controls terminal output formatting.
type TextOptions struct {
	Color      bool
	OnlyIssues bool
}

// RenderText writes a clean, high-signal terminal report.
func RenderText(w io.Writer, rep model.Report, opts TextOptions) {
	c := func(code, s string) string {
		if !opts.Color {
			return s
		}
		return code + s + ansiReset
	}

	subtitle := "Linux Pre-Reboot Risk Assessment"
	if rep.Host.IsProxmox {
		subtitle = "Proxmox VE & Linux Pre-Reboot Risk Assessment"
	}
	fmt.Fprintf(w, "\n%s  %s\n", c(ansiBold, "REBOOTCHECK"), c(ansiDim, "v"+rep.ToolVersion+" — "+subtitle))
	fmt.Fprintf(w, "%s\n", c(ansiDim, strings.Repeat("─", 72)))

	hostLine := fmt.Sprintf("Host: %s   Kernel: %s   OS: %s", rep.Host.Hostname, rep.Host.Kernel, rep.Host.OSPrettyName)
	fmt.Fprintln(w, hostLine)
	if rep.Host.IsProxmox {
		pve := "Proxmox VE"
		if rep.Host.ProxmoxVersion != "" {
			pve = rep.Host.ProxmoxVersion
		}
		fmt.Fprintf(w, "Platform: %s   Uptime: %s\n", c(ansiCyan, pve), formatUptime(rep.Host.UptimeSeconds))
	} else {
		fmt.Fprintf(w, "Uptime: %s   Privileges: %s\n", formatUptime(rep.Host.UptimeSeconds), privilegeLabel(rep.Host.IsRoot))
	}
	fmt.Fprintf(w, "%s\n\n", c(ansiDim, strings.Repeat("─", 72)))

	// Verdict & Risk Score banner
	verdictBadge := string(rep.Summary.Verdict)
	switch rep.Summary.Verdict {
	case model.VerdictDoNotReboot:
		verdictBadge = c(ansiBgRed+ansiBold, " DO NOT REBOOT ")
	case model.VerdictCaution:
		verdictBadge = c(ansiBgYel+ansiBold, " CAUTION ")
	case model.VerdictSafe:
		verdictBadge = c(ansiBgGrn+ansiBold, " SAFE TO REBOOT ")
	}

	fmt.Fprintf(w, "Verdict: %s    Risk Score: %s/100    %s\n",
		verdictBadge,
		c(ansiBold, fmt.Sprintf("%d", rep.Summary.RiskScore)),
		renderRiskBar(rep.Summary.RiskScore, opts.Color),
	)
	summaryLine := fmt.Sprintf("Summary: %s critical · %s high · %s warn · %s info · %s pass",
		c(ansiRed+ansiBold, fmt.Sprintf("%d", rep.Summary.CriticalCount)),
		c(ansiRed, fmt.Sprintf("%d", rep.Summary.HighCount)),
		c(ansiYellow, fmt.Sprintf("%d", rep.Summary.WarnCount)),
		c(ansiCyan, fmt.Sprintf("%d", rep.Summary.InfoCount)),
		c(ansiGreen, fmt.Sprintf("%d", rep.Summary.PassCount)),
	)
	skippedCount := len(rep.SkippedChecks)
	if rep.Summary.SkippedCount > skippedCount {
		skippedCount = rep.Summary.SkippedCount
	}
	if skippedCount > 0 {
		summaryLine += fmt.Sprintf(" · %s skipped", c(ansiYellow+ansiBold, fmt.Sprintf("%d", skippedCount)))
	}
	fmt.Fprintf(w, "%s  (%dms)\n\n", summaryLine, rep.DurationMs)

	// Findings (stratified on Proxmox VE hosts: cluster/hypervisor rules pinned first, Linux chassis underneath)
	printFinding := func(f model.Finding) {
		tag := formatSeverityTag(f.Severity, opts.Color)
		fmt.Fprintf(w, "%s [%s] %s\n", tag, c(ansiDim, f.ID), c(ansiBold, f.Title))
		if f.Detail != "" && f.Severity != model.SeverityPass {
			fmt.Fprintf(w, "          %s\n", f.Detail)
		}
		if f.Evidence != "" {
			fmt.Fprintf(w, "          %s %s\n", c(ansiDim, "Evidence:"), f.Evidence)
		}
		if f.Remediation != "" {
			fmt.Fprintf(w, "          %s %s\n", c(ansiCyan, "Fix:     "), f.Remediation)
		}
		fmt.Fprintln(w)
	}

	var visible []model.Finding
	for _, f := range rep.Findings {
		if opts.OnlyIssues && (f.Severity == model.SeverityPass || f.Severity == model.SeverityInfo) {
			continue
		}
		visible = append(visible, f)
	}

	if len(visible) == 0 {
		if len(rep.SkippedChecks) > 0 {
			fmt.Fprintf(w, "%s\n\n", c(ansiYellow, fmt.Sprintf("No issues reported, but %d required check(s) could not complete — review skipped checks below before rebooting.", len(rep.SkippedChecks))))
		} else {
			fmt.Fprintf(w, "%s\n\n", c(ansiGreen, "No blocking issues or warnings detected."))
		}
	} else if rep.Host.IsProxmox {
		var pveLayer, linuxLayer []model.Finding
		for _, f := range visible {
			if f.IsProxmoxScope() || f.ID == "VIRT-000" {
				pveLayer = append(pveLayer, f)
			} else {
				linuxLayer = append(linuxLayer, f)
			}
		}
		if len(pveLayer) > 0 {
			fmt.Fprintf(w, "%s\n%s\n\n", c(ansiCyan+ansiBold, "▸ PROXMOX VE CLUSTER & HYPERVISOR"), c(ansiDim, strings.Repeat("─", 48)))
			for _, f := range pveLayer {
				printFinding(f)
			}
		}
		if len(linuxLayer) > 0 {
			fmt.Fprintf(w, "%s\n%s\n\n", c(ansiBold, "▸ LINUX CHASSIS"), c(ansiDim, strings.Repeat("─", 48)))
			for _, f := range linuxLayer {
				printFinding(f)
			}
		}
	} else {
		for _, f := range visible {
			printFinding(f)
		}
	}

	if len(rep.SkippedChecks) > 0 {
		fmt.Fprintf(w, "%s\n%s\n", c(ansiYellow+ansiBold, "▸ INCOMPLETE / SKIPPED CHECKS"), c(ansiDim, strings.Repeat("─", 48)))
		for _, s := range rep.SkippedChecks {
			fmt.Fprintf(w, "  %s [%s] %s\n", c(ansiYellow, "-"), c(ansiDim, s.CheckID), s.Reason)
		}
		fmt.Fprintln(w)
	}

	if !rep.Host.IsRoot {
		if rep.Host.IsProxmox {
			fmt.Fprintf(w, "%s Run with `sudo rebootcheck` for full coverage (pvecm/Ceph, sshd -t, crypttab/ZFS checks).\n", c(ansiDim, "Tip:"))
		} else {
			fmt.Fprintf(w, "%s Run with `sudo rebootcheck` for full coverage (sshd -t, ss -tlnp, crypttab/ZFS checks).\n", c(ansiDim, "Tip:"))
		}
	}
}

// RenderVerifyText prints post-reboot verification results.
func RenderVerifyText(w io.Writer, res model.VerifyResult, color bool) {
	c := func(code, s string) string {
		if !color {
			return s
		}
		return code + s + ansiReset
	}

	fmt.Fprintf(w, "\n%s  %s\n", c(ansiBold, "REBOOTCHECK VERIFY"), c(ansiDim, "Post-Reboot State Verification"))
	fmt.Fprintf(w, "%s\n", c(ansiDim, strings.Repeat("─", 72)))
	fmt.Fprintf(w, "Host: %s   Baseline: %s\n", res.Hostname, res.BaselineAt.Format("2006-01-02 15:04:05 UTC"))
	fmt.Fprintf(w, "Kernel: %s -> %s   Reboot Detected: %v\n", res.KernelBefore, res.KernelAfter, res.RebootDetected)
	if res.BootIDBefore != "" || res.BootIDAfter != "" {
		fmt.Fprintf(w, "Boot ID: %s -> %s\n", res.BootIDBefore, res.BootIDAfter)
	}
	fmt.Fprintf(w, "%s\n\n", c(ansiDim, strings.Repeat("─", 72)))

	if res.Passed {
		fmt.Fprintf(w, "Status: %s\n", c(ansiBgGrn+ansiBold, " VERIFIED — ALL BASELINE STATE RECOVERED "))
		fmt.Fprintln(w, "No regressions detected in the recorded inventories.")
		if len(res.VerificationNotes) > 0 {
			fmt.Fprintln(w)
			fmt.Fprintln(w, c(ansiCyan+ansiBold, "Verification Notes / Limitations:"))
			for _, note := range res.VerificationNotes {
				fmt.Fprintf(w, "  - %s\n", note)
			}
		}
		return
	}

	if res.Incomplete {
		fmt.Fprintln(w, "Status: INCOMPLETE VERIFICATION — confirm inventory before interpreting differences")
	} else {
		fmt.Fprintf(w, "Status: %s\n\n", c(ansiBgRed+ansiBold, " REGRESSION DETECTED AFTER REBOOT "))
	}

	if len(res.MissingMounts) > 0 {
		fmt.Fprintln(w, c(ansiRed+ansiBold, "Missing Mounts (absent at verification time — not proven permanent):"))
		for _, m := range res.MissingMounts {
			fmt.Fprintf(w, "  - %s (%s, %s)\n", m.Mountpoint, m.Device, m.FSType)
		}
	}
	if len(res.ChangedBackingMounts) > 0 {
		fmt.Fprintln(w, c(ansiRed+ansiBold, "Confirmed Backing Storage Changed:"))
		for _, d := range res.ChangedBackingMounts {
			fmt.Fprintf(w, "  - %s: %s (expected %s [%s], actual %s [%s])\n", d.Mountpoint, d.Reason, d.ExpectedSource, d.ExpectedFSType, d.ActualSource, d.ActualFSType)
		}
	}
	if len(res.ReadOnlyMounts) > 0 {
		fmt.Fprintln(w, c(ansiRed+ansiBold, "Degraded to Read-Only:"))
		for _, m := range res.ReadOnlyMounts {
			fmt.Fprintf(w, "  - %s (%s)\n", m.Mountpoint, m.Device)
		}
	}
	if len(res.ConsumerIssues) > 0 {
		fmt.Fprintln(w, c(ansiRed+ansiBold, "Affected Running Consumers (Mount Missing / Divergence Risk):"))
		for _, ci := range res.ConsumerIssues {
			fmt.Fprintf(w, "  - [%s] %s:%s (%s -> %s)\n", ci.IssueType, ci.Kind, ci.Name, ci.HostPath, ci.Target)
			fmt.Fprintf(w, "      Detail: %s\n", ci.Detail)
			fmt.Fprintf(w, "      Fix:    %s\n", ci.Remediation)
		}
	}
	if len(res.StoppedServices) > 0 {
		fmt.Fprintln(w, c(ansiRed+ansiBold, "Services Not Running:"))
		for _, s := range res.StoppedServices {
			fmt.Fprintf(w, "  - %s\n", s)
		}
	}
	if len(res.MissingPorts) > 0 {
		fmt.Fprintln(w, c(ansiYellow+ansiBold, "Listening Ports Missing:"))
		for _, p := range res.MissingPorts {
			fmt.Fprintf(w, "  - %s://%s:%d\n", p.Proto, p.Address, p.Port)
		}
	}
	if len(res.MissingGuests) > 0 {
		fmt.Fprintln(w, c(ansiRed+ansiBold, "Proxmox Guests Not Running:"))
		for _, g := range res.MissingGuests {
			fmt.Fprintf(w, "  - %s %s (%s)\n", g.Type, g.ID, g.Name)
		}
	}
	if len(res.MissingDocker) > 0 {
		fmt.Fprintln(w, c(ansiYellow+ansiBold, "Docker Containers Not Running:"))
		for _, d := range res.MissingDocker {
			fmt.Fprintf(w, "  - %s\n", d)
		}
	}
	if len(res.MissingIPs) > 0 {
		fmt.Fprintln(w, c(ansiRed+ansiBold, "Missing IP Addresses:"))
		for _, ip := range res.MissingIPs {
			fmt.Fprintf(w, "  - %s\n", ip)
		}
	}
	if len(res.VerificationNotes) > 0 {
		fmt.Fprintln(w, c(ansiCyan+ansiBold, "Verification Notes / Limitations:"))
		for _, note := range res.VerificationNotes {
			fmt.Fprintf(w, "  - %s\n", note)
		}
	}
}

func formatSeverityTag(sev model.Severity, color bool) string {
	label := fmt.Sprintf("[%-8s]", sev)
	if !color {
		return label
	}
	switch sev {
	case model.SeverityCritical:
		return ansiRed + ansiBold + label + ansiReset
	case model.SeverityHigh:
		return ansiRed + label + ansiReset
	case model.SeverityWarn:
		return ansiYellow + label + ansiReset
	case model.SeverityInfo:
		return ansiCyan + label + ansiReset
	case model.SeverityPass:
		return ansiGreen + label + ansiReset
	default:
		return label
	}
}

func renderRiskBar(score int, color bool) string {
	filled := score / 5
	if filled > 20 {
		filled = 20
	}
	bar := strings.Repeat("█", filled) + strings.Repeat("░", 20-filled)
	if !color {
		return "[" + bar + "]"
	}
	col := ansiGreen
	if score >= 60 {
		col = ansiRed
	} else if score >= 20 {
		col = ansiYellow
	}
	return "[" + col + bar + ansiReset + "]"
}

func formatUptime(sec int64) string {
	if sec <= 0 {
		return "unknown"
	}
	days := sec / 86400
	hours := (sec % 86400) / 3600
	mins := (sec % 3600) / 60
	if days > 0 {
		return fmt.Sprintf("%dd %dh %dm", days, hours, mins)
	}
	if hours > 0 {
		return fmt.Sprintf("%dh %dm", hours, mins)
	}
	return fmt.Sprintf("%dm", mins)
}

func privilegeLabel(root bool) string {
	if root {
		return "root"
	}
	return "non-root (limited)"
}
