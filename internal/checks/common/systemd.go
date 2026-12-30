package common

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/canireboot/rebootcheck/internal/checks/distros"
	"github.com/canireboot/rebootcheck/internal/model"
	"github.com/canireboot/rebootcheck/internal/sys"
)

// CheckSystemdAndLocks checks generic package manager activity/locks (via active distro profiles),
// failed units, disabled running services, competing web servers, pending daemon-reload,
// and custom units missing [Install] WantedBy=.
// Service-specific syntax validators (docker/nginx/haproxy) are run from the services/ package.
func CheckSystemdAndLocks(env sys.Env, host model.HostInfo, extraServiceFindings ...model.Finding) ([]model.Finding, []model.SkippedItem) {
	var findings []model.Finding
	var skipped []model.SkippedItem
	profiles := distros.ProfilesFor(host)

	// 1. Check active package manager processes & stale lock files from active distro profiles
	var pkgProcs []string
	var pkgLocks []string
	seenProc := make(map[string]bool)
	seenLock := make(map[string]bool)
	for _, p := range profiles {
		for _, proc := range p.PkgManagerProcesses() {
			if !seenProc[proc] {
				seenProc[proc] = true
				pkgProcs = append(pkgProcs, proc)
			}
		}
		for _, lck := range p.PkgManagerLockFiles() {
			if !seenLock[lck] {
				seenLock[lck] = true
				pkgLocks = append(pkgLocks, lck)
			}
		}
	}

	activePkgMgrs, complete := FindProcessesByComm(env, pkgProcs)
	if !complete {
		skipped = append(skipped, model.SkippedItem{CheckID: "services.packages", Reason: "Cannot fully inspect package manager processes in /proc"})
	}
	if len(activePkgMgrs) > 0 {
		findings = append(findings, model.Finding{
			ID:          "SVC-001",
			Category:    model.CategoryServices,
			Severity:    model.SeverityCritical,
			Title:       "Package manager process detected",
			Detail:      "The process may be waiting or checking packages. If an update is in progress, rebooting can interrupt package configuration or initramfs generation.",
			Evidence:    "Running processes: " + strings.Join(activePkgMgrs, ", "),
			Remediation: "Wait for package operations to complete before rebooting.",
		})
	} else {
		var foundLocks []string
		for _, lck := range pkgLocks {
			if env.FileExists(lck) {
				foundLocks = append(foundLocks, lck)
			}
		}
		if len(foundLocks) > 0 {
			findings = append(findings, model.Finding{
				ID:          "SVC-002",
				Category:    model.CategoryServices,
				Severity:    model.SeverityWarn,
				Title:       "Package manager lock file exists on disk",
				Detail:      "A lock file exists. Confirm the package manager is idle and the last upgrade completed.",
				Evidence:    "Found " + strings.Join(foundLocks, ", "),
				Remediation: "Verify package database health before rebooting.",
			})
		}
	}

	findings = append(findings, extraServiceFindings...)

	// SVC-008: Custom /etc/systemd/system/*.service units missing [Install] / WantedBy=
	findings = append(findings, checkCustomUnitsInstallSection(env)...)

	// 2. Check systemd units if systemctl is present
	if _, err := env.LookPath("systemctl"); err != nil {
		skipped = append(skipped, model.SkippedItem{CheckID: "services.systemd", Reason: "systemctl not available"})
		return findings, skipped
	}

	// SVC-003: Failed systemd units
	failedSet := make(map[string]bool)
	failedRes := env.RunCmd(3*time.Second, "systemctl", "--failed", "--no-legend", "--plain", "--no-pager")
	if failedRes.ExitCode != 0 {
		reason := fmt.Sprintf("`systemctl --failed` returned exit %d", failedRes.ExitCode)
		if msg := strings.TrimSpace(failedRes.Stderr); msg != "" {
			reason += ": " + msg
		} else if failedRes.Err != nil {
			reason += ": " + failedRes.Err.Error()
		}
		skipped = append(skipped, model.SkippedItem{
			CheckID: "services.systemd.failed",
			Reason:  reason,
		})
	} else {
		var failedUnits []string
		for _, line := range strings.Split(failedRes.Stdout, "\n") {
			fields := strings.Fields(line)
			if len(fields) > 0 && strings.Contains(fields[0], ".") {
				failedUnits = append(failedUnits, fields[0])
				failedSet[fields[0]] = true
			}
		}
		if len(failedUnits) > 0 {
			preview := failedUnits
			if len(preview) > 8 {
				preview = append(preview[:8], fmt.Sprintf("+%d more", len(failedUnits)-8))
			}
			findings = append(findings, model.Finding{
				ID:          "SVC-003",
				Category:    model.CategoryServices,
				Severity:    model.SeverityWarn,
				Title:       fmt.Sprintf("%d systemd unit(s) are currently in failed state", len(failedUnits)),
				Detail:      "Pre-existing failed units complicate post-reboot verification and may indicate broken configs that will fail again on boot.",
				Evidence:    strings.Join(preview, ", "),
				Remediation: "Inspect with `systemctl --failed` and `journalctl -u <unit> -n 30` before rebooting.",
			})
		}
	}

	// SVC-004 (running but disabled), SVC-006 (competing web servers enabled),
	// and SVC-009 (stopped persistent daemons that remain enabled and may start on boot)
	activeRes := env.RunCmd(4*time.Second, "systemctl", "list-units", "--type=service", "--state=running", "--no-legend", "--plain", "--no-pager")
	unitFilesRes := env.RunCmd(4*time.Second, "systemctl", "list-unit-files", "--type=service", "--no-legend", "--plain", "--no-pager")
	if activeRes.ExitCode != 0 || unitFilesRes.ExitCode != 0 {
		var parts []string
		if activeRes.ExitCode != 0 {
			parts = append(parts, fmt.Sprintf("list-units exit %d", activeRes.ExitCode))
		}
		if unitFilesRes.ExitCode != 0 {
			parts = append(parts, fmt.Sprintf("list-unit-files exit %d", unitFilesRes.ExitCode))
		}
		skipped = append(skipped, model.SkippedItem{
			CheckID: "services.systemd.units",
			Reason:  "systemd unit persistence inspection incomplete (" + strings.Join(parts, ", ") + ")",
		})
	} else {
		invalidUnit := false
		unitState := make(map[string]string)
		for _, line := range strings.Split(unitFilesRes.Stdout, "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 2 && strings.HasSuffix(fields[0], ".service") {
				unitState[fields[0]] = fields[1]
			} else if len(fields) > 0 {
				invalidUnit = true
			}
		}
		runningSet := make(map[string]bool)
		var running []string
		var disabledRunning []string
		for _, line := range strings.Split(activeRes.Stdout, "\n") {
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			unit := fields[0]
			if !strings.HasSuffix(unit, ".service") || runningSet[unit] {
				invalidUnit = true
				continue
			}
			runningSet[unit] = true
			running = append(running, unit)
			if strings.Contains(unit, "@") {
				continue
			}
			st, ok := unitState[unit]
			if ok && st == "masked" {
				disabledRunning = append(disabledRunning, fmt.Sprintf("%s (%s)", unit, st))
			} else if ok && st == "disabled" {
				if !isExternallyActivatedOnBoot(env, unit) {
					disabledRunning = append(disabledRunning, fmt.Sprintf("%s (%s)", unit, st))
				}
			}
		}
		if invalidUnit || len(unitState) == 0 {
			skipped = append(skipped, model.SkippedItem{CheckID: "services.systemd.units", Reason: "Unrecognized or missing systemd service inventory"})
		}
		if len(disabledRunning) > 0 {
			preview := disabledRunning
			if len(preview) > 8 {
				preview = append(preview[:8], fmt.Sprintf("+%d more", len(disabledRunning)-8))
			}
			findings = append(findings, model.Finding{
				ID:          "SVC-004",
				Category:    model.CategoryServices,
				Severity:    model.SeverityHigh,
				Title:       fmt.Sprintf("%d running service(s) are disabled and will NOT auto-start after reboot", len(disabledRunning)),
				Detail:      "Manually started services that are disabled in systemd will remain stopped after reboot, causing silent service outages.",
				Evidence:    strings.Join(preview, ", "),
				Remediation: "Enable services that must survive reboot: `sudo systemctl enable <service>`.",
			})
		}

		webServers := []string{"nginx.service", "apache2.service", "httpd.service", "caddy.service", "traefik.service", "lighttpd.service"}
		var enabledWeb []string
		for _, ws := range webServers {
			if unitState[ws] == "enabled" {
				enabledWeb = append(enabledWeb, ws)
			}
		}
		if len(enabledWeb) > 1 {
			findings = append(findings, model.Finding{
				ID:          "SVC-006",
				Category:    model.CategoryServices,
				Severity:    model.SeverityHigh,
				Title:       "Multiple web servers are enabled for boot (port 80/443 collision risk)",
				Detail:      "When two web servers are both enabled, one will grab port 80/443 first after reboot and cause the intended reverse proxy to fail with 'Address already in use'.",
				Evidence:    "Both enabled: " + strings.Join(enabledWeb, ", "),
				Remediation: "Disable the unused server (`sudo systemctl disable <unused-service>`) unless intentionally bound to distinct ports.",
			})
		}

		// SVC-009: Inactive persistent daemons that remain enabled and may start on boot
		var enabledStopped, unverified []string
		for unit, st := range unitState {
			if st != "enabled" || runningSet[unit] || failedSet[unit] {
				continue
			}
			if !strings.HasSuffix(unit, ".service") || strings.Contains(unit, "@") {
				continue
			}
			if !isCandidatePersistentDaemon(env, unit) {
				continue
			}
			stopped, err := isPersistentStoppedUnit(env, unit)
			if err != nil {
				unverified = append(unverified, fmt.Sprintf("%s (%v)", unit, err))
			} else if stopped {
				enabledStopped = append(enabledStopped, fmt.Sprintf("%s (enabled, inactive)", unit))
			}
		}
		if len(unverified) > 0 {
			sort.Strings(unverified)
			skipped = append(skipped, model.SkippedItem{
				CheckID: "services.systemd.persistence",
				Reason:  "Could not verify enabled services via systemctl show: " + strings.Join(unverified, ", "),
			})
		}
		if len(enabledStopped) > 0 {
			sort.Strings(enabledStopped)
			preview := enabledStopped
			if len(preview) > 8 {
				preview = append(preview[:8], fmt.Sprintf("+%d more", len(enabledStopped)-8))
			}
			findings = append(findings, model.Finding{
				ID:          "SVC-009",
				Category:    model.CategoryServices,
				Severity:    model.SeverityWarn,
				Title:       fmt.Sprintf("%d stopped service(s) are still enabled and may start after reboot", len(enabledStopped)),
				Detail:      "Inactive services that remain enabled in systemd may start after reboot, potentially reclaiming ports or resuming paused workloads.",
				Evidence:    strings.Join(preview, ", "),
				Remediation: "Review the unit and its dependencies with `systemctl cat <service>` and `systemctl list-dependencies --reverse <service>` before changing its boot policy.",
			})
		}
		// Without unit arguments systemctl show queries the manager, not the
		// running services. Require exactly one property per requested unit.
		if len(running) > 0 {
			args := append([]string{"show", "--property=NeedDaemonReload", "--value", "--"}, running...)
			reloadRes := env.RunCmd(4*time.Second, "systemctl", args...)
			values := strings.Fields(reloadRes.Stdout)
			reloadKnown := reloadRes.ExitCode == 0 && len(values) == len(running)
			needsReload := false
			for _, value := range values {
				switch value {
				case "yes":
					needsReload = true
				case "no":
				default:
					reloadKnown = false
				}
			}
			if !reloadKnown {
				skipped = append(skipped, model.SkippedItem{CheckID: "services.systemd.reload", Reason: "Could not determine NeedDaemonReload for every running service"})
			}
			if needsReload && reloadRes.ExitCode == 0 {
				findings = append(findings, model.Finding{
					ID:          "SVC-005",
					Category:    model.CategoryServices,
					Severity:    model.SeverityWarn,
					Title:       "Modified systemd unit files on disk have not been reloaded",
					Detail:      "One or more unit files changed on disk since systemd last loaded them; untested unit changes will take effect on reboot.",
					Evidence:    "NeedDaemonReload=yes reported by systemd",
					Remediation: "Run `sudo systemctl daemon-reload` and verify modified unit files with `systemd-analyze verify`.",
				})
			}
		}
	}

	if len(findings) == 0 && len(skipped) == 0 {
		findings = append(findings, model.Finding{
			ID:       "SVC-000",
			Category: model.CategoryServices,
			Severity: model.SeverityPass,
			Title:    "Systemd services and package state look clean",
			Detail:   "No active upgrades, failed units, config syntax errors, or persistence drift found.",
		})
	}

	return findings, skipped
}

func checkCustomUnitsInstallSection(env sys.Env) []model.Finding {
	files, err := env.Glob("/etc/systemd/system/*.service")
	if err != nil || len(files) == 0 {
		return nil
	}

	var missingInstall []string
	for _, p := range files {
		// Skip systemd Alias=/mask symlinks (e.g. dbus.service -> /usr/lib/systemd/system/dbus-broker.service)
		if target, err := env.Readlink(p); err == nil && target != "" {
			continue
		}
		raw, err := env.ReadFile(p)
		if err != nil {
			continue
		}
		text := string(raw)
		base := filepath.Base(p)
		if strings.Contains(base, "@.service") ||
			strings.HasPrefix(base, "snap.") ||
			strings.Contains(text, "X-Snapd-") ||
			strings.Contains(text, "Type=oneshot") {
			continue
		}
		if !strings.Contains(text, "WantedBy=") && !strings.Contains(text, "RequiredBy=") {
			stem := strings.TrimSuffix(p, ".service")
			if env.FileExists(stem+".timer") || env.FileExists(stem+".socket") || env.FileExists(stem+".path") {
				continue
			}
			if sockMatches, err := env.Glob(stem + ".*.socket"); err == nil && len(sockMatches) > 0 {
				continue
			}
			missingInstall = append(missingInstall, base)
		}
	}

	if len(missingInstall) == 0 {
		return nil
	}

	return []model.Finding{{
		ID:          "SVC-008",
		Category:    model.CategoryServices,
		Severity:    model.SeverityWarn,
		Title:       "Custom systemd service(s) lack [Install] WantedBy=/RequiredBy= target",
		Detail:      "A unit without WantedBy= can be started manually with `systemctl start` but cannot be properly enabled to auto-start on reboot.",
		Evidence:    strings.Join(missingInstall, ", "),
		Remediation: "Add `[Install]\\nWantedBy=multi-user.target` to the unit file, then run `sudo systemctl daemon-reload && sudo systemctl enable <unit>`.",
	}}
}

// isExternallyActivatedOnBoot returns true if a disabled service unit is D-Bus
// on-demand activated (Type=dbus or BusName= set) or pulled in / triggered on boot
// by an enabled/static socket, timer, path, or parent target/service
// (e.g. gssproxy.service via nfs-client.target on Fedora/RHEL, upower.service via D-Bus,
// or socket-activated ssh.service).
func isExternallyActivatedOnBoot(env sys.Env, unit string) bool {
	res := env.RunCmd(
		2*time.Second,
		"systemctl",
		"show",
		"-p", "Type",
		"-p", "BusName",
		"-p", "TriggeredBy",
		"-p", "WantedBy",
		"-p", "RequiredBy",
		"-p", "PartOf",
		"-p", "BoundBy",
		unit,
	)
	if res.ExitCode != 0 || strings.TrimSpace(res.Stdout) == "" {
		return false
	}
	var parents []string
	for _, line := range strings.Split(res.Stdout, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		switch k {
		case "Type":
			if v == "dbus" {
				return true
			}
		case "BusName":
			return true
		case "TriggeredBy", "WantedBy", "RequiredBy", "PartOf", "BoundBy":
			parents = append(parents, strings.Fields(v)...)
		}
	}
	seen := make(map[string]bool)
	for _, parent := range parents {
		if parent == "" || seen[parent] {
			continue
		}
		seen[parent] = true
		pRes := env.RunCmd(2*time.Second, "systemctl", "is-enabled", parent)
		pState := strings.TrimSpace(pRes.Stdout)
		if pState == "enabled" || pState == "enabled-runtime" || pState == "static" || pState == "indirect" {
			return true
		}
	}
	return false
}

// knownPersistentDaemons lists long-running server/infrastructure daemons whose
// enabled-but-inactive state is almost always an intentional manual `systemctl stop`
// (or forgotten `disable`), avoiding cloud-init and OS boot-once noise.
var knownPersistentDaemons = map[string]bool{
	"nginx.service":          true,
	"apache2.service":        true,
	"httpd.service":          true,
	"haproxy.service":        true,
	"caddy.service":          true,
	"traefik.service":        true,
	"lighttpd.service":       true,
	"docker.service":         true,
	"containerd.service":     true,
	"podman.service":         true,
	"postgresql.service":     true,
	"mariadb.service":        true,
	"mysql.service":          true,
	"mysqld.service":         true,
	"redis.service":          true,
	"redis-server.service":   true,
	"valkey.service":         true,
	"memcached.service":      true,
	"mongod.service":         true,
	"keepalived.service":     true,
	"sshd.service":           true,
	"ssh.service":            true,
	"smbd.service":           true,
	"nfs-server.service":     true,
	"named.service":          true,
	"bind9.service":          true,
	"unbound.service":        true,
	"postfix.service":        true,
	"dovecot.service":        true,
	"prometheus.service":     true,
	"grafana-server.service": true,
	"kubelet.service":        true,
	"corosync.service":       true,
	"pve-cluster.service":    true,
}

func isCandidatePersistentDaemon(env sys.Env, unit string) bool {
	if knownPersistentDaemons[unit] {
		return true
	}
	// Also inspect admin-authored custom units under /etc/systemd/system/*.service
	// while excluding cloud-provider, systemd, and snapd plumbing units.
	for _, prefix := range []string{"snap.", "systemd-", "cloud-", "google-", "amazon-", "waagent", "azure", "oracle-"} {
		if strings.HasPrefix(unit, prefix) {
			return false
		}
	}
	customPath := filepath.Join("/etc/systemd/system", unit)
	if !env.FileExists(customPath) {
		return false
	}
	if target, err := env.Readlink(customPath); err == nil && target != "" {
		return false
	}
	return true
}

// isPersistentStoppedUnit confirms via `systemctl show` that an enabled unit is
// genuinely a long-running daemon currently in ActiveState=inactive, excluding
// oneshot/dbus units, active(exited) umbrellas (e.g. Debian postgresql.service),
// socket/timer-triggered units, and units skipped by Condition*= directives.
func isPersistentStoppedUnit(env sys.Env, unit string) (bool, error) {
	res := env.RunCmd(
		2*time.Second,
		"systemctl",
		"show", "--all", // Include empty TriggeredBy so omitted properties are detectable.
		"-p", "Type",
		"-p", "ActiveState",
		"-p", "TriggeredBy",
		"-p", "ConditionResult",
		"-p", "LoadState",
		unit,
	)
	if res.ExitCode != 0 {
		return false, fmt.Errorf("exit %d", res.ExitCode)
	}
	props := make(map[string]string)
	for _, line := range strings.Split(res.Stdout, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok {
			props[k] = strings.TrimSpace(v)
		}
	}
	if props["LoadState"] != "loaded" {
		return false, fmt.Errorf("unexpected LoadState %q", props["LoadState"])
	}
	_, hasTriggers := props["TriggeredBy"]
	if !hasTriggers || props["ActiveState"] == "" || props["Type"] == "" ||
		(props["ConditionResult"] != "yes" && props["ConditionResult"] != "no") {
		return false, fmt.Errorf("incomplete service properties")
	}
	return props["ActiveState"] == "inactive" && props["TriggeredBy"] == "" &&
		props["ConditionResult"] == "yes" && props["Type"] != "oneshot" && props["Type"] != "dbus", nil
}
