package output

import (
	"fmt"
	"io"

	"github.com/canireboot/rebootcheck/internal/model"
)

// RenderMarkdown outputs a structured Markdown report suitable for change tickets, GitHub issues, or Slack.
func RenderMarkdown(w io.Writer, rep model.Report, onlyIssues bool) {
	fmt.Fprintf(w, "# Pre-Reboot Risk Report: `%s`\n\n", rep.Host.Hostname)
	fmt.Fprintf(w, "- **Verdict:** `%s` (**Risk Score:** %d/100)\n", rep.Summary.Verdict, rep.Summary.RiskScore)
	fmt.Fprintf(w, "- **Kernel:** `%s` | **OS:** %s\n", rep.Host.Kernel, rep.Host.OSPrettyName)
	if rep.Host.IsProxmox {
		pve := "Proxmox VE"
		if rep.Host.ProxmoxVersion != "" {
			pve = rep.Host.ProxmoxVersion
		}
		fmt.Fprintf(w, "- **Platform:** `%s`\n", pve)
	}
	skippedCount := len(rep.SkippedChecks)
	if rep.Summary.SkippedCount > skippedCount {
		skippedCount = rep.Summary.SkippedCount
	}
	if skippedCount > 0 {
		fmt.Fprintf(w, "- **Findings:** %d Critical, %d High, %d Warn, %d Info, %d Pass, %d Skipped\n\n",
			rep.Summary.CriticalCount, rep.Summary.HighCount, rep.Summary.WarnCount, rep.Summary.InfoCount, rep.Summary.PassCount, skippedCount)
	} else {
		fmt.Fprintf(w, "- **Findings:** %d Critical, %d High, %d Warn, %d Info, %d Pass\n\n",
			rep.Summary.CriticalCount, rep.Summary.HighCount, rep.Summary.WarnCount, rep.Summary.InfoCount, rep.Summary.PassCount)
	}

	var visible []model.Finding
	for _, f := range rep.Findings {
		if onlyIssues && (f.Severity == model.SeverityPass || f.Severity == model.SeverityInfo) {
			continue
		}
		visible = append(visible, f)
	}

	writeTable := func(rows []model.Finding) {
		fmt.Fprintln(w, "| Severity | ID | Category | Finding | Evidence / Remediation |")
		fmt.Fprintln(w, "| :--- | :--- | :--- | :--- | :--- |")
		for _, f := range rows {
			note := f.Detail
			if f.Evidence != "" {
				note = fmt.Sprintf("**Evidence:** `%s`", f.Evidence)
			}
			if f.Remediation != "" {
				note += fmt.Sprintf("<br>**Fix:** %s", f.Remediation)
			}
			fmt.Fprintf(w, "| **%s** | `%s` | `%s` | %s | %s |\n", f.Severity, f.ID, f.Category, f.Title, note)
		}
		fmt.Fprintln(w)
	}

	if rep.Host.IsProxmox {
		var pveLayer, linuxLayer []model.Finding
		for _, f := range visible {
			if f.IsProxmoxScope() || f.ID == "VIRT-000" {
				pveLayer = append(pveLayer, f)
			} else {
				linuxLayer = append(linuxLayer, f)
			}
		}
		if len(pveLayer) > 0 {
			fmt.Fprintln(w, "## Proxmox VE Cluster & Hypervisor")
			fmt.Fprintln(w)
			writeTable(pveLayer)
		}
		if len(linuxLayer) > 0 {
			fmt.Fprintln(w, "## Linux Chassis")
			fmt.Fprintln(w)
			writeTable(linuxLayer)
		}
	} else if len(visible) > 0 {
		writeTable(visible)
	}

	if len(rep.SkippedChecks) > 0 {
		fmt.Fprintln(w, "## Incomplete / Skipped Checks")
		fmt.Fprintln(w)
		fmt.Fprintln(w, "| Check ID | Reason |")
		fmt.Fprintln(w, "| :--- | :--- |")
		for _, s := range rep.SkippedChecks {
			fmt.Fprintf(w, "| `%s` | %s |\n", s.CheckID, s.Reason)
		}
		fmt.Fprintln(w)
	}
}
