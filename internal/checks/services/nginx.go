package services

import (
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/canireboot/rebootcheck/internal/checks/common"
	"github.com/canireboot/rebootcheck/internal/model"
	"github.com/canireboot/rebootcheck/internal/sys"
)

// CheckNginxConfigSyntax runs `nginx -t` on root hosts to catch broken on-disk configs (SVC-007B).
func CheckNginxConfigSyntax(env sys.Env, host model.HostInfo) []model.Finding {
	if !host.IsRoot {
		return nil
	}
	if _, err := env.LookPath("nginx"); err != nil || !env.FileExists("/etc/nginx/nginx.conf") {
		return nil
	}
	res := env.RunCmd(3*time.Second, "nginx", "-t")
	if res.ExitCode != 0 {
		return []model.Finding{{
			ID:          "SVC-007B",
			Category:    model.CategoryServices,
			Severity:    model.SeverityHigh,
			Title:       "Nginx configuration on disk failed syntax test (`nginx -t`)",
			Detail:      "Existing nginx workers continue serving traffic today, but nginx will refuse to start after reboot.",
			Evidence:    common.TruncateEvidence(res.Stderr+" "+res.Stdout, 200),
			Remediation: "Fix /etc/nginx/ until `sudo nginx -t` succeeds.",
		}}
	}
	return nil
}

// CheckNginxDrift checks missing SSL certificate files on disk (DRIFT-003), live-vs-disk listen port drift
// (DRIFT-003B), and worker-reload-aware mtime drift (DRIFT-003C).
func CheckNginxDrift(env sys.Env, host model.HostInfo, procs map[string]common.ProcTiming, listeners map[string]map[int]bool, hasProcAttr bool) []model.Finding {
	pt, running := procs["nginx"]
	if !running {
		return nil
	}

	var findings []model.Finding
	semanticFired := false

	// Prefer `nginx -T` when exit 0; fall back to reading /etc/nginx files directly
	// because a missing SSL cert causes `nginx -T` itself to exit 1 without dumping config.
	nginxConfigText := ""
	if host.IsRoot {
		if _, err := env.LookPath("nginx"); err == nil {
			res := env.RunCmd(3*time.Second, "nginx", "-T")
			if res.ExitCode == 0 {
				nginxConfigText = res.Stdout
			}
		}
	}
	if nginxConfigText == "" {
		var sb strings.Builder
		var files []string
		if env.FileExists("/etc/nginx/nginx.conf") {
			files = append(files, "/etc/nginx/nginx.conf")
		}
		for _, pat := range []string{"/etc/nginx/conf.d/*.conf", "/etc/nginx/sites-enabled/*"} {
			if m, err := env.Glob(pat); err == nil {
				files = append(files, m...)
			}
		}
		for _, f := range files {
			if b, err := env.ReadFile(f); err == nil {
				sb.Write(b)
				sb.WriteByte('\n')
			}
		}
		nginxConfigText = sb.String()
	}

	if nginxConfigText != "" {
		missingCerts := findMissingNginxCerts(env, nginxConfigText)
		if len(missingCerts) > 0 {
			semanticFired = true
			findings = append(findings, model.Finding{
				ID:          "DRIFT-003",
				Category:    model.CategoryDrift,
				Severity:    model.SeverityCritical,
				Title:       fmt.Sprintf("Nginx config references %d missing SSL certificate/key file(s)", len(missingCerts)),
				Detail:      "Running nginx workers keep TLS certificates cached in memory, so traffic works today—but nginx will refuse to start after reboot when the file is missing.",
				Evidence:    "Missing on disk: " + strings.Join(missingCerts, ", "),
				Remediation: "Restore or renew the missing certificate files and verify with `sudo nginx -t && sudo systemctl reload nginx`.",
			})
		}

		if hasProcAttr {
			livePorts := listeners["nginx"]
			diskPorts := parseNginxListenPorts(nginxConfigText)
			if len(livePorts) > 0 && len(diskPorts) > 0 && !common.IntSetsEqual(livePorts, diskPorts) {
				semanticFired = true
				findings = append(findings, model.Finding{
					ID:          "DRIFT-003B",
					Category:    model.CategoryDrift,
					Severity:    model.SeverityHigh,
					Title:       "Live nginx listening ports differ from on-disk configuration",
					Detail:      "On-disk nginx virtual hosts declare different listen ports than the currently running workers. Rebooting will activate untested listener bindings.",
					Evidence:    fmt.Sprintf("live nginx ports=%s vs on-disk ports=%s", common.FormatIntSet(livePorts), common.FormatIntSet(diskPorts)),
					Remediation: "Verify `sudo nginx -t` and reload with `sudo systemctl reload nginx` before rebooting.",
				})
			}
		}
	}

	// Reload-aware mtime check: nginx spawns fresh workers on `nginx -s reload`, so use pt.Latest
	if !semanticFired {
		refTime := common.EffectiveServiceTime(env, []string{"nginx.service"}, pt.Latest)
		if !refTime.IsZero() {
			var cfgFiles []string
			if env.FileExists("/etc/nginx/nginx.conf") {
				cfgFiles = append(cfgFiles, "/etc/nginx/nginx.conf")
			}
			for _, pat := range []string{"/etc/nginx/conf.d/*.conf", "/etc/nginx/sites-enabled/*"} {
				if m, err := env.Glob(pat); err == nil {
					cfgFiles = append(cfgFiles, m...)
				}
			}
			newer := common.FilesModifiedAfter(env, cfgFiles, refTime)
			if len(newer) > 0 {
				findings = append(findings, model.Finding{
					ID:          "DRIFT-003C",
					Category:    model.CategoryDrift,
					Severity:    model.SeverityWarn,
					Title:       "Nginx configuration modified on disk without reloading workers",
					Detail:      "Unreloaded edits in /etc/nginx/ will take effect for the first time after reboot and may alter routing or break startup.",
					Evidence:    fmt.Sprintf("Modified after latest nginx worker/reload (%s): %s", refTime.UTC().Format(time.RFC3339), strings.Join(newer, ", ")),
					Remediation: "Test with `sudo nginx -t` and apply safely via `sudo systemctl reload nginx` before rebooting.",
				})
			}
		}
	}

	return findings
}

func findMissingNginxCerts(env sys.Env, nginxDump string) []string {
	seen := make(map[string]bool)
	var missing []string
	for _, line := range strings.Split(nginxDump, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		trimmed = strings.TrimSuffix(trimmed, ";")
		fields := strings.Fields(trimmed)
		if len(fields) < 2 {
			continue
		}
		if fields[0] == "ssl_certificate" || fields[0] == "ssl_certificate_key" {
			p := strings.Trim(fields[1], `"'`)
			if p == "" || strings.Contains(p, "$") || strings.HasPrefix(p, "data:") || strings.HasPrefix(p, "engine:") {
				continue
			}
			if !strings.HasPrefix(p, "/") {
				p = filepath.Join("/etc/nginx", p)
			}
			if !seen[p] {
				seen[p] = true
				if !env.FileExists(p) {
					missing = append(missing, p)
				}
			}
		}
	}
	sort.Strings(missing)
	return missing
}

func parseNginxListenPorts(nginxDump string) map[int]bool {
	ports := make(map[int]bool)
	for _, line := range strings.Split(nginxDump, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		trimmed = strings.TrimSuffix(trimmed, ";")
		fields := strings.Fields(trimmed)
		if len(fields) < 2 || fields[0] != "listen" {
			continue
		}
		target := fields[1]
		if strings.HasPrefix(target, "unix:") {
			continue
		}
		if idx := strings.LastIndex(target, ":"); idx != -1 {
			if p, err := strconv.Atoi(target[idx+1:]); err == nil && p > 0 {
				ports[p] = true
			}
		} else if p, err := strconv.Atoi(target); err == nil && p > 0 {
			ports[p] = true
		}
	}
	return ports
}
