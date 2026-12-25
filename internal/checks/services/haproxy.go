package services

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/reload2027/rebootcheck/internal/checks/common"
	"github.com/reload2027/rebootcheck/internal/model"
	"github.com/reload2027/rebootcheck/internal/sys"
)

// CheckHAProxyConfigSyntax runs `haproxy -c` on root hosts (SVC-007C).
func CheckHAProxyConfigSyntax(env sys.Env, host model.HostInfo) []model.Finding {
	if !host.IsRoot {
		return nil
	}
	if _, err := env.LookPath("haproxy"); err != nil || !env.FileExists("/etc/haproxy/haproxy.cfg") {
		return nil
	}
	res := env.RunCmd(3*time.Second, "haproxy", "-c", "-f", "/etc/haproxy/haproxy.cfg")
	if res.ExitCode != 0 {
		return []model.Finding{{
			ID:          "SVC-007C",
			Category:    model.CategoryServices,
			Severity:    model.SeverityHigh,
			Title:       "HAProxy configuration on disk failed syntax test (`haproxy -c`)",
			Detail:      "Running HAProxy will fail to start cleanly after reboot due to an untested config error on disk.",
			Evidence:    common.TruncateEvidence(res.Stderr+" "+res.Stdout, 200),
			Remediation: "Fix /etc/haproxy/haproxy.cfg until `sudo haproxy -c -f /etc/haproxy/haproxy.cfg` succeeds.",
		}}
	}
	return nil
}

// CheckHAProxyDrift detects missing TLS crt paths (DRIFT-003D), live-vs-disk bind port drift (DRIFT-003E),
// and worker-reload-aware mtime drift (DRIFT-003F).
func CheckHAProxyDrift(env sys.Env, procs map[string]common.ProcTiming, listeners map[string]map[int]bool, hasProcAttr bool) []model.Finding {
	pt, running := procs["haproxy"]
	if !running || !env.FileExists("/etc/haproxy/haproxy.cfg") {
		return nil
	}
	raw, err := env.ReadFile("/etc/haproxy/haproxy.cfg")
	if err != nil {
		return nil
	}

	var findings []model.Finding
	semanticFired := false
	content := string(raw)

	missingCerts := findMissingHAProxyCerts(env, content)
	if len(missingCerts) > 0 {
		semanticFired = true
		findings = append(findings, model.Finding{
			ID:          "DRIFT-003D",
			Category:    model.CategoryDrift,
			Severity:    model.SeverityCritical,
			Title:       fmt.Sprintf("HAProxy config references %d missing TLS certificate path(s)", len(missingCerts)),
			Detail:      "HAProxy keeps loaded certificates in memory until restart; missing crt files on disk will prevent haproxy.service from starting after reboot.",
			Evidence:    "Missing on disk: " + strings.Join(missingCerts, ", "),
			Remediation: "Restore the missing TLS PEM file(s) and verify with `sudo haproxy -c -f /etc/haproxy/haproxy.cfg`.",
		})
	}

	if hasProcAttr {
		livePorts := listeners["haproxy"]
		diskPorts := parseHAProxyBindPorts(content)
		if len(livePorts) > 0 && len(diskPorts) > 0 && !common.IntSetsEqual(livePorts, diskPorts) {
			semanticFired = true
			findings = append(findings, model.Finding{
				ID:          "DRIFT-003E",
				Category:    model.CategoryDrift,
				Severity:    model.SeverityHigh,
				Title:       "Live HAProxy listening ports differ from /etc/haproxy/haproxy.cfg",
				Detail:      "On-disk bind ports do not match running HAProxy listeners; untested port changes will activate on reboot.",
				Evidence:    fmt.Sprintf("live haproxy ports=%s vs on-disk bind ports=%s", common.FormatIntSet(livePorts), common.FormatIntSet(diskPorts)),
				Remediation: "Validate with `sudo haproxy -c -f /etc/haproxy/haproxy.cfg` and run `sudo systemctl reload haproxy`.",
			})
		}
	}

	if !semanticFired {
		refTime := common.EffectiveServiceTime(env, []string{"haproxy.service"}, pt.Latest)
		if !refTime.IsZero() {
			newer := common.FilesModifiedAfter(env, []string{"/etc/haproxy/haproxy.cfg"}, refTime)
			if len(newer) > 0 {
				findings = append(findings, model.Finding{
					ID:          "DRIFT-003F",
					Category:    model.CategoryDrift,
					Severity:    model.SeverityWarn,
					Title:       "HAProxy config modified on disk without reloading running daemon",
					Detail:      "/etc/haproxy/haproxy.cfg is newer than the running HAProxy worker; untested changes will apply on reboot.",
					Evidence:    fmt.Sprintf("Modified after latest haproxy worker/reload (%s): /etc/haproxy/haproxy.cfg", refTime.UTC().Format(time.RFC3339)),
					Remediation: "Run `sudo haproxy -c -f /etc/haproxy/haproxy.cfg && sudo systemctl reload haproxy` before rebooting.",
				})
			}
		}
	}

	return findings
}

func findMissingHAProxyCerts(env sys.Env, content string) []string {
	seen := make(map[string]bool)
	var missing []string
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 3 || fields[0] != "bind" {
			continue
		}
		for i := 1; i < len(fields)-1; i++ {
			if fields[i] == "crt" {
				p := strings.Trim(fields[i+1], `"'`)
				if strings.HasPrefix(p, "/") && !seen[p] {
					seen[p] = true
					if !env.FileExists(p) {
						missing = append(missing, p)
					}
				}
			}
		}
	}
	sort.Strings(missing)
	return missing
}

func parseHAProxyBindPorts(content string) map[int]bool {
	ports := make(map[int]bool)
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 2 || fields[0] != "bind" {
			continue
		}
		for _, target := range strings.Split(fields[1], ",") {
			if strings.HasPrefix(target, "/") || strings.HasPrefix(target, "unix@") {
				continue
			}
			if idx := strings.LastIndex(target, ":"); idx != -1 {
				if p, err := strconv.Atoi(target[idx+1:]); err == nil && p > 0 {
					ports[p] = true
				}
			}
		}
	}
	return ports
}
