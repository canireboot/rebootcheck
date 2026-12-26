package services

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/canireboot/rebootcheck/internal/checks/common"
	"github.com/canireboot/rebootcheck/internal/checks/distros"
	"github.com/canireboot/rebootcheck/internal/model"
	"github.com/canireboot/rebootcheck/internal/sys"
)

// CheckSSHDSyntaxAndBoot validates `sshd -t` syntax (NET-001/002) and ensures active ssh/sshd
// is enabled for boot (NET-003). Records skipped items when required SSH checks cannot complete.
func CheckSSHDSyntaxAndBoot(env sys.Env, host model.HostInfo) ([]model.Finding, []model.SkippedItem) {
	var findings []model.Finding
	var skipped []model.SkippedItem

	if _, err := env.LookPath("sshd"); err == nil {
		if host.IsRoot {
			res := env.RunCmd(3*time.Second, "sshd", "-t")
			if res.ExitCode != 0 {
				errMsg := strings.TrimSpace(res.Stderr)
				if errMsg == "" {
					errMsg = strings.TrimSpace(res.Stdout)
				}
				findings = append(findings, model.Finding{
					ID:          "NET-001",
					Category:    model.CategoryNetwork,
					Severity:    model.SeverityCritical,
					Title:       "SSH daemon configuration failed syntax validation (`sshd -t`)",
					Detail:      "sshd will fail to start after reboot, locking you out of remote SSH access.",
					Evidence:    common.TruncateEvidence(errMsg, 220),
					Remediation: "Fix /etc/ssh/sshd_config (or /etc/ssh/sshd_config.d/*) until `sudo sshd -t` exits 0.",
				})
			}
		} else {
			findings = append(findings, model.Finding{
				ID:       "NET-002",
				Category: model.CategoryNetwork,
				Severity: model.SeverityInfo,
				Title:    "Skipped `sshd -t` validation (requires root privileges)",
				Detail:   "Run rebootcheck with sudo to validate SSH host keys and sshd_config syntax.",
			})
			skipped = append(skipped, model.SkippedItem{
				CheckID: "network.sshd",
				Reason:  "non-root execution: skipped `sshd -t` syntax validation",
			})
		}
	}

	if _, err := env.LookPath("systemctl"); err == nil {
		for _, svc := range collectSSHUnits(host) {
			act := env.RunCmd(2*time.Second, "systemctl", "is-active", svc)
			if strings.TrimSpace(act.Stdout) == "active" {
				en := env.RunCmd(2*time.Second, "systemctl", "is-enabled", svc)
				state := strings.TrimSpace(en.Stdout)
				if state == "disabled" || state == "masked" {
					findings = append(findings, model.Finding{
						ID:          "NET-003",
						Category:    model.CategoryNetwork,
						Severity:    model.SeverityCritical,
						Title:       fmt.Sprintf("%s is running now but %s for boot", svc, state),
						Detail:      "SSH will NOT start automatically after reboot, resulting in complete remote lockout.",
						Evidence:    fmt.Sprintf("systemctl is-active %s = active; is-enabled = %s", svc, state),
						Remediation: fmt.Sprintf("Enable SSH before rebooting: `sudo systemctl enable %s`", svc),
					})
				}
				break
			}
			lowerErr := strings.ToLower(act.Stderr)
			if strings.Contains(lowerErr, "failed to connect to bus") || strings.Contains(lowerErr, "system has not been booted with systemd") {
				skipped = append(skipped, model.SkippedItem{
					CheckID: "network.sshd_unit",
					Reason:  "systemd D-Bus unavailable: could not verify SSH unit enablement",
				})
				break
			}
		}
	}

	return findings, skipped
}

// CheckSSHDDrift compares live sshd listening ports vs on-disk `sshd -T` (DRIFT-001)
// and checks reload-aware mtime against the master listener PID (DRIFT-001B).
func CheckSSHDDrift(env sys.Env, host model.HostInfo, procs map[string]common.ProcTiming, listeners map[string]map[int]bool, hasProcAttr bool) []model.Finding {
	pt, running := procs["sshd"]
	if !running {
		return nil
	}

	var findings []model.Finding
	semanticFired := false

	if host.IsRoot && hasProcAttr {
		livePorts := listeners["sshd"]
		if len(livePorts) > 0 {
			if _, err := env.LookPath("sshd"); err == nil {
				res := env.RunCmd(3*time.Second, "sshd", "-T")
				if res.ExitCode == 0 {
					diskPorts := make(map[int]bool)
					for _, line := range strings.Split(res.Stdout, "\n") {
						fields := strings.Fields(strings.ToLower(strings.TrimSpace(line)))
						if len(fields) >= 2 && fields[0] == "port" {
							if p, err := strconv.Atoi(fields[1]); err == nil && p > 0 {
								diskPorts[p] = true
							}
						}
					}
					if len(diskPorts) > 0 && !common.IntSetsEqual(livePorts, diskPorts) {
						semanticFired = true
						findings = append(findings, model.Finding{
							ID:          "DRIFT-001",
							Category:    model.CategoryDrift,
							Severity:    model.SeverityCritical,
							Title:       "Live sshd listening port(s) differ from on-disk sshd_config (lockout risk)",
							Detail:      "sshd_config was edited without reloading sshd. After reboot, SSH will bind to the on-disk port(s) instead of the current port, which may be blocked by your firewall.",
							Evidence:    fmt.Sprintf("live sshd ports=%s vs on-disk sshd -T ports=%s", common.FormatIntSet(livePorts), common.FormatIntSet(diskPorts)),
							Remediation: "Verify firewall rules allow the new port, run `sudo sshd -t && sudo systemctl reload ssh`, and test a second SSH login before rebooting.",
						})
					}
				}
			}
		}
	}

	// Reload-aware mtime check using master PID start + systemd StateChangeTimestamp (never per-login child PIDs!)
	if !semanticFired {
		refTime := common.EffectiveServiceTime(env, collectSSHUnits(host), pt.Master)
		if !refTime.IsZero() {
			cfgFiles := []string{"/etc/ssh/sshd_config"}
			if dropins, err := env.Glob("/etc/ssh/sshd_config.d/*.conf"); err == nil {
				cfgFiles = append(cfgFiles, dropins...)
			}
			newer := common.FilesModifiedAfter(env, cfgFiles, refTime)
			if len(newer) > 0 {
				findings = append(findings, model.Finding{
					ID:          "DRIFT-001B",
					Category:    model.CategoryDrift,
					Severity:    model.SeverityWarn,
					Title:       "SSH configuration edited on disk after sshd last started/reloaded",
					Detail:      "Unreloaded edits to sshd_config (such as AllowUsers, PermitRootLogin, or ListenAddress) will activate on reboot and could lock out remote access.",
					Evidence:    fmt.Sprintf("Modified after sshd start/reload (%s): %s", refTime.UTC().Format(time.RFC3339), strings.Join(newer, ", ")),
					Remediation: "Validate with `sudo sshd -t`, reload with `sudo systemctl reload ssh`, and verify a fresh SSH login in a separate terminal before rebooting.",
				})
			}
		}
	}

	return findings
}

func collectSSHUnits(host model.HostInfo) []string {
	seen := make(map[string]bool)
	var units []string
	for _, p := range distros.ProfilesFor(host) {
		for _, u := range p.SSHServiceUnits() {
			if !seen[u] {
				seen[u] = true
				units = append(units, u)
			}
		}
	}
	if len(units) == 0 {
		return []string{"ssh.service", "sshd.service"}
	}
	return units
}
