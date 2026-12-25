package services

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/reload2027/rebootcheck/internal/checks/common"
	"github.com/reload2027/rebootcheck/internal/model"
	"github.com/reload2027/rebootcheck/internal/sys"
)

// CheckKeepalivedDrift detects unreloaded keepalived.conf edits (DRIFT-004)
// and missing vrrp_script binaries/scripts on disk (DRIFT-004B).
func CheckKeepalivedDrift(env sys.Env, procs map[string]common.ProcTiming) []model.Finding {
	pt, running := procs["keepalived"]
	if !running || !env.FileExists("/etc/keepalived/keepalived.conf") {
		return nil
	}

	var findings []model.Finding

	if raw, err := env.ReadFile("/etc/keepalived/keepalived.conf"); err == nil {
		missingScripts := findMissingKeepalivedScripts(env, string(raw))
		if len(missingScripts) > 0 {
			findings = append(findings, model.Finding{
				ID:          "DRIFT-004B",
				Category:    model.CategoryDrift,
				Severity:    model.SeverityHigh,
				Title:       "Keepalived vrrp_script references missing health-check binary/script",
				Detail:      "A missing vrrp_script target can put Keepalived into FAULT state after reboot and drop virtual IP (VIP) ownership.",
				Evidence:    "Missing script(s): " + strings.Join(missingScripts, ", "),
				Remediation: "Restore or fix the script path in /etc/keepalived/keepalived.conf before rebooting.",
			})
		}
	}

	refTime := common.EffectiveServiceTime(env, []string{"keepalived.service"}, pt.Latest)
	if !refTime.IsZero() {
		newer := common.FilesModifiedAfter(env, []string{"/etc/keepalived/keepalived.conf"}, refTime)
		if len(newer) > 0 {
			findings = append(findings, model.Finding{
				ID:          "DRIFT-004",
				Category:    model.CategoryDrift,
				Severity:    model.SeverityHigh,
				Title:       "keepalived.conf modified on disk without reloading daemon (VIP failover risk)",
				Detail:      "Unreloaded VRRP priority, interface, or VIP changes will activate on reboot and can cause unexpected failover or split-brain.",
				Evidence:    fmt.Sprintf("/etc/keepalived/keepalived.conf modified after last start/reload (%s)", refTime.UTC().Format(time.RFC3339)),
				Remediation: "Validate syntax with `sudo keepalived -t -f /etc/keepalived/keepalived.conf` and reload during a maintenance window.",
			})
		}
	}

	return findings
}

func findMissingKeepalivedScripts(env sys.Env, content string) []string {
	seen := make(map[string]bool)
	var missing []string
	inScriptBlock := false
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "!") {
			continue
		}
		if strings.HasPrefix(trimmed, "vrrp_script ") {
			inScriptBlock = true
			continue
		}
		if inScriptBlock && strings.HasPrefix(trimmed, "}") {
			inScriptBlock = false
			continue
		}
		if inScriptBlock && strings.HasPrefix(trimmed, "script ") {
			rest := strings.TrimSpace(strings.TrimPrefix(trimmed, "script"))
			rest = strings.Trim(rest, `"'`)
			parts := strings.Fields(rest)
			if len(parts) > 0 && strings.HasPrefix(parts[0], "/") {
				bin := parts[0]
				if !seen[bin] {
					seen[bin] = true
					if !env.FileExists(bin) {
						missing = append(missing, bin)
					}
				}
			}
		}
	}
	sort.Strings(missing)
	return missing
}
