package common

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/canireboot/rebootcheck/internal/model"
	"github.com/canireboot/rebootcheck/internal/sys"
)

type parsedUnit struct {
	Name             string
	Path             string
	Description      string
	After            []string
	Before           []string
	Requires         []string
	Wants            []string
	BindsTo          []string
	RequiresMounts   []string
	ExecStart        []string
	WorkingDirectory string
	PIDFile          string
	RuntimeDirectory string
	Environments     []string
	Raw              string
}

// CheckBootOrdering catches veteran Linux reboot failures caused by systemd startup order races,
// Requires-without-After parallel boot bugs, network-online gaps, tmpfs /run directories, mount races, and @reboot cron races.
func CheckBootOrdering(env sys.Env, host model.HostInfo, extraFindings ...model.Finding) ([]model.Finding, []model.SkippedItem) {
	var findings []model.Finding

	units := loadCustomServiceUnits(env)

	// ORD-001: Specific IP binding without network-online.target / ip_nonlocal_bind,
	// or network-online.target used while wait-online helper is disabled.
	findings = append(findings, checkNetworkOnlineOrdering(env, units)...)

	// ORD-002: Systemd ordering cycles & missing ExecStart binaries in custom units.
	findings = append(findings, checkUnitCyclesAndVerify(env, units)...)

	// ORD-003: Custom services referencing NFS/CIFS/secondary mounts without RequiresMountsFor / After=remote-fs.target.
	findings = append(findings, checkServiceMountOrdering(env, host, units)...)

	// ORD-004: Custom services writing sockets/PIDs to /run/<subdir> (tmpfs) without RuntimeDirectory or tmpfiles.d.
	findings = append(findings, checkTmpfsRuntimeDirs(env, units)...)

	// ORD-005: Requires/Wants without After (parallel boot race!) & co-located DB/Docker dependency ordering gaps.
	findings = append(findings, checkServiceDependencyOrder(env, units)...)

	// ORD-006: @reboot cron jobs racing network/mounts without delay.
	findings = append(findings, checkCronAtReboot(env)...)

	findings = append(findings, extraFindings...)

	if len(findings) == 0 {
		findings = append(findings, model.Finding{
			ID:       "ORD-000",
			Category: model.CategoryOrdering,
			Severity: model.SeverityPass,
			Title:    "Service startup ordering and boot-race checks passed",
			Detail:   "No systemd ordering cycles, Requires-without-After races, mount races, or risky @reboot cron jobs detected.",
		})
	}

	return findings, nil
}

func loadCustomServiceUnits(env sys.Env) []parsedUnit {
	files, err := env.Glob("/etc/systemd/system/*.service")
	if err != nil || len(files) == 0 {
		return nil
	}

	var units []parsedUnit
	for _, p := range files {
		// Skip systemd Alias=/mask symlinks (e.g. dbus.service -> /usr/lib/systemd/system/dbus-broker.service)
		if target, err := env.Readlink(p); err == nil && target != "" {
			continue
		}
		rawBytes, err := env.ReadFile(p)
		if err != nil {
			continue
		}
		name := filepath.Base(p)
		u := parseUnitContent(name, p, string(rawBytes))

		// Merge any drop-in overrides under /etc/systemd/system/<name>.d/*.conf
		dropins, _ := env.Glob(filepath.Join("/etc/systemd/system", name+".d", "*.conf"))
		for _, dp := range dropins {
			if db, err := env.ReadFile(dp); err == nil {
				mergeUnitContent(&u, string(db))
			}
		}
		units = append(units, u)
	}
	return units
}

func parseUnitContent(name, path, content string) parsedUnit {
	u := parsedUnit{Name: name, Path: path, Raw: content}
	mergeUnitContent(&u, content)
	return u
}

func mergeUnitContent(u *parsedUnit, content string) {
	u.Raw += "\n" + content
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") || strings.HasPrefix(trimmed, "[") {
			continue
		}
		parts := strings.SplitN(trimmed, "=", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		val := strings.TrimSpace(parts[1])
		switch key {
		case "Description":
			u.Description = val
		case "After":
			u.After = append(u.After, strings.Fields(val)...)
		case "Before":
			u.Before = append(u.Before, strings.Fields(val)...)
		case "Requires":
			u.Requires = append(u.Requires, strings.Fields(val)...)
		case "Wants":
			u.Wants = append(u.Wants, strings.Fields(val)...)
		case "BindsTo":
			u.BindsTo = append(u.BindsTo, strings.Fields(val)...)
		case "RequiresMountsFor":
			u.RequiresMounts = append(u.RequiresMounts, strings.Fields(val)...)
		case "ExecStart":
			if val != "" {
				u.ExecStart = append(u.ExecStart, val)
			}
		case "WorkingDirectory":
			u.WorkingDirectory = val
		case "PIDFile":
			u.PIDFile = val
		case "RuntimeDirectory":
			u.RuntimeDirectory = val
		case "Environment", "EnvironmentFile":
			u.Environments = append(u.Environments, val)
		}
	}
}

func containsItem(list []string, target string) bool {
	for _, x := range list {
		if x == target {
			return true
		}
	}
	return false
}

// ORD-001: Specific IP bind race (Cannot assign requested address on boot) & disabled wait-online helpers.
func checkNetworkOnlineOrdering(env sys.Env, units []parsedUnit) []model.Finding {
	var findings []model.Finding

	nonLocalBind := false
	if b, err := env.ReadFile("/proc/sys/net/ipv4/ip_nonlocal_bind"); err == nil && strings.TrimSpace(string(b)) == "1" {
		nonLocalBind = true
	}

	// Check sshd_config (+ drop-ins) for explicit non-wildcard ListenAddress
	var sshBindIPs []string
	sshConfigs := []string{"/etc/ssh/sshd_config"}
	if dropins, err := env.Glob("/etc/ssh/sshd_config.d/*.conf"); err == nil {
		sshConfigs = append(sshConfigs, dropins...)
	}
	for _, cfg := range sshConfigs {
		data, err := env.ReadFile(cfg)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			fields := strings.Fields(trimmed)
			if len(fields) >= 2 && strings.EqualFold(fields[0], "ListenAddress") {
				addr := fields[1]
				if addr != "0.0.0.0" && addr != "::" && addr != "127.0.0.1" && addr != "::1" && !strings.HasPrefix(addr, "0.0.0.0:") && !strings.HasPrefix(addr, "[::]:") {
					sshBindIPs = append(sshBindIPs, addr)
				}
			}
		}
	}

	if len(sshBindIPs) > 0 && !nonLocalBind {
		hasNetOnline := false
		if _, err := env.LookPath("systemctl"); err == nil {
			for _, svc := range []string{"ssh.service", "sshd.service"} {
				res := env.RunCmd(2*time.Second, "systemctl", "show", "-p", "After", "--value", svc)
				if res.ExitCode == 0 && strings.Contains(res.Stdout, "network-online.target") {
					hasNetOnline = true
					break
				}
			}
		}
		// Also check override files directly (works in MockEnv & offline checks)
		for _, p := range []string{"/etc/systemd/system/ssh.service.d/override.conf", "/etc/systemd/system/sshd.service.d/override.conf"} {
			if data, err := env.ReadFile(p); err == nil && strings.Contains(string(data), "network-online.target") {
				hasNetOnline = true
			}
		}
		if !hasNetOnline {
			findings = append(findings, model.Finding{
				ID:          "ORD-001",
				Category:    model.CategoryOrdering,
				Severity:    model.SeverityHigh,
				Title:       "sshd binds a specific IP without After=network-online.target or ip_nonlocal_bind",
				Detail:      "On reboot, network.target finishes before DHCP/VLAN/bond/IPv6 DAD assigns the IP. sshd can fail with 'Cannot assign requested address' and lock you out remotely.",
				Evidence:    "sshd ListenAddress=" + strings.Join(sshBindIPs, ", ") + "; ip_nonlocal_bind=0; no network-online.target ordering",
				Remediation: "Add `Wants=network-online.target` and `After=network-online.target` via `sudo systemctl edit ssh`, or enable `net.ipv4.ip_nonlocal_bind=1` in /etc/sysctl.d/.",
			})
		}
	}

	// Check if custom services rely on network-online.target while ALL wait-online providers are disabled
	var usesNetOnline []string
	for _, u := range units {
		if containsItem(u.After, "network-online.target") || containsItem(u.Wants, "network-online.target") {
			usesNetOnline = append(usesNetOnline, u.Name)
		}
	}
	if len(usesNetOnline) > 0 {
		if _, err := env.LookPath("systemctl"); err == nil {
			waitHelpers := []string{
				"systemd-networkd-wait-online.service",
				"NetworkManager-wait-online.service",
				"ifupdown-wait-online.service",
				"wicked.service",
				"network.service",
			}
			anyEnabled := false
			anyChecked := false
			for _, h := range waitHelpers {
				res := env.RunCmd(2*time.Second, "systemctl", "is-enabled", h)
				st := strings.TrimSpace(res.Stdout)
				if st == "enabled" || st == "static" || st == "enabled-runtime" {
					anyEnabled = true
					anyChecked = true
					break
				}
				if st == "disabled" || st == "masked" {
					anyChecked = true
				}
			}
			// On Debian / Proxmox VE hosts using ifupdown or ifupdown2, networking.service
			// itself brings interfaces up synchronously before network-online.target
			// (WantedBy=network-online.target), so systemd-networkd-wait-online.service
			// being disabled is normal and not a boot ordering hazard.
			if anyChecked && !anyEnabled && env.FileExists("/etc/network/interfaces") {
				netRes := env.RunCmd(2*time.Second, "systemctl", "is-enabled", "networking.service")
				netState := strings.TrimSpace(netRes.Stdout)
				if netState == "enabled" || netState == "enabled-runtime" {
					anyEnabled = true
				}
			}
			// Also recognize any provider explicitly linked into network-online.target.wants
			if anyChecked && !anyEnabled {
				if wants, err := env.Glob("/etc/systemd/system/network-online.target.wants/*.service"); err == nil && len(wants) > 0 {
					anyEnabled = true
				}
			}
			if anyChecked && !anyEnabled {
				findings = append(findings, model.Finding{
					ID:          "ORD-001B",
					Category:    model.CategoryOrdering,
					Severity:    model.SeverityHigh,
					Title:       "Services wait on network-online.target, but no wait-online service is enabled",
					Detail:      "Without an enabled wait-online helper (systemd-networkd-wait-online, NetworkManager-wait-online, ifupdown-wait-online, wicked, or Debian networking.service), network-online.target is a silent no-op and dependent services race boot networking.",
					Evidence:    "Units waiting on network-online.target: " + strings.Join(usesNetOnline, ", "),
					Remediation: "Enable the wait-online service matching your network manager (e.g., `sudo systemctl enable systemd-networkd-wait-online.service` or `NetworkManager-wait-online.service`).",
				})
			}
		}
	}

	return findings
}

// ORD-002: Detect systemd ordering cycles in custom units (and run systemd-analyze verify when available).
func checkUnitCyclesAndVerify(env sys.Env, units []parsedUnit) []model.Finding {
	if len(units) == 0 {
		return nil
	}

	// Build directed graph: edge A -> B means A must start BEFORE B.
	// If unit U has After=X, then X -> U. If unit U has Before=Y, then U -> Y.
	adj := make(map[string][]string)
	for _, u := range units {
		for _, dep := range u.After {
			adj[dep] = append(adj[dep], u.Name)
		}
		for _, dep := range u.Before {
			adj[u.Name] = append(adj[u.Name], dep)
		}
	}

	// Detect cycle via 3-color DFS
	const (
		white = 0
		gray  = 1
		black = 2
	)
	color := make(map[string]int)
	var cycle []string
	var stack []string

	var dfs func(node string) bool
	dfs = func(node string) bool {
		color[node] = gray
		stack = append(stack, node)
		for _, nxt := range adj[node] {
			if color[nxt] == gray {
				// Found cycle: extract slice from nxt
				for i, s := range stack {
					if s == nxt {
						cycle = append([]string{}, stack[i:]...)
						cycle = append(cycle, nxt)
						return true
					}
				}
			}
			if color[nxt] == white && dfs(nxt) {
				return true
			}
		}
		stack = stack[:len(stack)-1]
		color[node] = black
		return false
	}

	for _, u := range units {
		if color[u.Name] == white {
			if dfs(u.Name) {
				break
			}
		}
	}

	var findings []model.Finding
	if len(cycle) > 0 {
		findings = append(findings, model.Finding{
			ID:          "ORD-002",
			Category:    model.CategoryOrdering,
			Severity:    model.SeverityCritical,
			Title:       "Systemd startup ordering cycle detected across custom service units",
			Detail:      "When an ordering cycle exists, systemd breaks it at boot by silently deleting one of the startup jobs—meaning a service will randomly fail to start after reboot.",
			Evidence:    "Cycle: " + strings.Join(cycle, " -> "),
			Remediation: "Remove conflicting Before=/After= directives between these units, run `sudo systemctl daemon-reload`, and validate with `systemd-analyze verify`.",
		})
	}

	// Check missing ExecStart binaries in custom units
	var missingBins []string
	activeEnabledMissing := false
	hasSystemctl := false
	if _, err := env.LookPath("systemctl"); err == nil {
		hasSystemctl = true
	}
	for _, u := range units {
		unitMissing := false
		for _, cmd := range u.ExecStart {
			fields := strings.Fields(cmd)
			if len(fields) == 0 {
				continue
			}
			bin := strings.TrimLeft(fields[0], "-@:+!")
			if strings.HasPrefix(bin, "/") && !env.FileExists(bin) {
				missingBins = append(missingBins, fmt.Sprintf("%s -> %s", u.Name, bin))
				unitMissing = true
			}
		}
		if unitMissing && hasSystemctl && !activeEnabledMissing {
			actRes := env.RunCmd(2*time.Second, "systemctl", "is-active", u.Name)
			enRes := env.RunCmd(2*time.Second, "systemctl", "is-enabled", u.Name)
			actState := strings.TrimSpace(actRes.Stdout)
			enState := strings.TrimSpace(enRes.Stdout)
			if actRes.ExitCode == 0 && actState == "active" && enRes.ExitCode == 0 && strings.HasPrefix(enState, "enabled") {
				activeEnabledMissing = true
			}
		}
	}
	if len(missingBins) > 0 {
		sev := model.SeverityHigh
		if activeEnabledMissing {
			sev = model.SeverityCritical
		}
		findings = append(findings, model.Finding{
			ID:          "ORD-002B",
			Category:    model.CategoryOrdering,
			Severity:    sev,
			Title:       "Custom systemd unit references a missing ExecStart binary",
			Detail:      "The service may still be running in memory from before a path move or upgrade, but will fail immediately with status=203/EXEC after reboot.",
			Evidence:    strings.Join(missingBins, "; "),
			Remediation: "Fix ExecStart= in the unit file, run `sudo systemctl daemon-reload`, and verify with `systemd-analyze verify`.",
		})
	}

	return findings
}

// ORD-003: Custom services referencing NFS/CIFS/secondary mount paths without RequiresMountsFor= or After=remote-fs.target.
func checkServiceMountOrdering(env sys.Env, host model.HostInfo, units []parsedUnit) []model.Finding {
	if len(units) == 0 || host.IsContainer {
		return nil
	}
	mountEntries, _, err := ReadEffectiveMounts(env)
	if err != nil {
		return nil
	}
	effective := EffectiveMountsByPath(mountEntries)

	type mountInfo struct {
		path      string
		isNetwork bool
	}
	var nonRootMounts []mountInfo
	for _, m := range effective {
		if m.Mountpoint == "/" || pseudoFSTypes[m.FSType] {
			continue
		}
		if strings.HasPrefix(m.Mountpoint, "/boot") || strings.HasPrefix(m.Mountpoint, "/snap") || strings.HasPrefix(m.Mountpoint, "/run") || strings.HasPrefix(m.Mountpoint, "/sys") || strings.HasPrefix(m.Mountpoint, "/proc") || strings.HasPrefix(m.Mountpoint, "/dev") {
			continue
		}
		nonRootMounts = append(nonRootMounts, mountInfo{
			path:      m.Mountpoint,
			isNetwork: networkFSTypes[m.FSType],
		})
	}
	if len(nonRootMounts) == 0 {
		return nil
	}

	var races []string
	for _, u := range units {
		// Extract absolute paths referenced by this unit (token-boundary safe)
		var refPaths []string
		if u.WorkingDirectory != "" {
			refPaths = append(refPaths, u.WorkingDirectory)
		}
		for _, raw := range append(append([]string{}, u.ExecStart...), u.Environments...) {
			for _, tok := range strings.Fields(raw) {
				if idx := strings.Index(tok, "=/"); idx >= 0 {
					refPaths = append(refPaths, strings.Trim(tok[idx+1:], `"'`))
				} else if strings.HasPrefix(tok, "/") {
					refPaths = append(refPaths, strings.Trim(tok, `"'`))
				}
			}
		}

		// Map each referenced path to its single MOST SPECIFIC mount (prevents /srv/db2 colliding with /srv/db or /srv/db/wal colliding with /srv/db)
		matchedMounts := make(map[string]mountInfo)
		for _, rp := range refPaths {
			var best mountInfo
			bestLen := -1
			for _, m := range nonRootMounts {
				if PathWithin(rp, m.path) && len(m.path) > bestLen {
					best = m
					bestLen = len(m.path)
				}
			}
			if bestLen >= 0 {
				matchedMounts[best.path] = best
			}
		}

		for _, m := range matchedMounts {
			protected := false
			for _, rm := range u.RequiresMounts {
				if PathWithin(m.path, rm) || PathWithin(rm, m.path) {
					protected = true
					break
				}
			}
			if m.isNetwork && containsItem(u.After, "remote-fs.target") {
				protected = true
			}
			mountUnit := strings.TrimLeft(strings.ReplaceAll(m.path, "/", "-"), "-") + ".mount"
			if containsItem(u.After, mountUnit) {
				protected = true
			}

			if !protected {
				kind := "secondary mount"
				if m.isNetwork {
					kind = "network mount"
				}
				races = append(races, fmt.Sprintf("%s uses %s (%s) without RequiresMountsFor=%s", u.Name, m.path, kind, m.path))
			}
		}
	}

	if len(races) == 0 {
		return nil
	}

	return []model.Finding{{
		ID:          "ORD-003",
		Category:    model.CategoryOrdering,
		Severity:    model.SeverityHigh,
		Title:       "Service depends on a mounted path without RequiresMountsFor= ordering",
		Detail:      "On boot, this service can start before the NFS/CIFS or secondary storage mount finishes—causing crashes or silently writing data into the empty rootfs directory.",
		Evidence:    strings.Join(races, "; "),
		Remediation: "Add `RequiresMountsFor=<mountpath>` (and `After=remote-fs.target` for NFS/CIFS) to the unit's [Unit] section.",
	}}
}

// ORD-004: Custom services using /run/<subdir> (tmpfs) without RuntimeDirectory= or tmpfiles.d.
func checkTmpfsRuntimeDirs(env sys.Env, units []parsedUnit) []model.Finding {
	if len(units) == 0 {
		return nil
	}

	// Collect all directories created by tmpfiles.d
	tmpfilesContent := ""
	for _, pattern := range []string{"/etc/tmpfiles.d/*.conf", "/usr/lib/tmpfiles.d/*.conf"} {
		files, _ := env.Glob(pattern)
		for _, f := range files {
			if b, err := env.ReadFile(f); err == nil {
				tmpfilesContent += "\n" + string(b)
			}
		}
	}

	ignoreSubdirs := map[string]bool{
		"systemd": true, "dbus": true, "udev": true, "lock": true, "user": true, "sshd": true,
	}

	var missing []string
	for _, u := range units {
		if u.RuntimeDirectory != "" {
			continue
		}
		candidates := append([]string{u.PIDFile, u.WorkingDirectory}, u.ExecStart...)
		seenSubdir := make(map[string]bool)
		for _, cand := range candidates {
			for _, token := range strings.Fields(cand) {
				token = strings.Trim(token, `"'=,`)
				var sub string
				if strings.HasPrefix(token, "/run/") {
					parts := strings.Split(strings.TrimPrefix(token, "/run/"), "/")
					if len(parts) >= 2 {
						sub = parts[0]
					}
				} else if strings.HasPrefix(token, "/var/run/") {
					parts := strings.Split(strings.TrimPrefix(token, "/var/run/"), "/")
					if len(parts) >= 2 {
						sub = parts[0]
					}
				}
				if sub == "" || ignoreSubdirs[sub] || seenSubdir[sub] {
					continue
				}
				seenSubdir[sub] = true
				if !strings.Contains(tmpfilesContent, "/run/"+sub) && !strings.Contains(tmpfilesContent, "/var/run/"+sub) {
					missing = append(missing, fmt.Sprintf("%s uses /run/%s", u.Name, sub))
				}
			}
		}
	}

	if len(missing) == 0 {
		return nil
	}

	return []model.Finding{{
		ID:          "ORD-004",
		Category:    model.CategoryOrdering,
		Severity:    model.SeverityWarn,
		Title:       "Service uses /run/<subdir> (tmpfs) without RuntimeDirectory= or tmpfiles.d",
		Detail:      "/run (/var/run) is a memory-backed tmpfs wiped on every reboot. Manually created directories vanish on boot and cause socket/PID creation failures.",
		Evidence:    strings.Join(missing, "; "),
		Remediation: "Add `RuntimeDirectory=<subdir>` under [Service] in the unit file, or create a persistent `/etc/tmpfiles.d/<app>.conf` rule.",
	}}
}

// ORD-005: Classic systemd misconception (Requires=/Wants= without After= -> parallel boot race!)
// plus custom services referencing co-located running DB/Docker without After= ordering.
func checkServiceDependencyOrder(env sys.Env, units []parsedUnit) []model.Finding {
	if len(units) == 0 {
		return nil
	}

	var findings []model.Finding
	var parallelDeps []string

	for _, u := range units {
		deps := append([]string{}, u.Requires...)
		deps = append(deps, u.BindsTo...)
		deps = append(deps, u.Wants...)
		for _, dep := range deps {
			// Check service-to-service dependencies only
			if !strings.HasSuffix(dep, ".service") {
				continue
			}
			if !containsItem(u.After, dep) && !containsItem(u.Before, dep) {
				parallelDeps = append(parallelDeps, fmt.Sprintf("%s declares Requires/Wants=%s without After=%s", u.Name, dep, dep))
			}
		}
	}

	if len(parallelDeps) > 0 {
		findings = append(findings, model.Finding{
			ID:          "ORD-005",
			Category:    model.CategoryOrdering,
			Severity:    model.SeverityHigh,
			Title:       "Service declares Requires=/Wants= without After= (parallel startup race)",
			Detail:      "In systemd, Requires= and Wants= only pull in a unit—they do NOT control startup order. Without After=, both services launch in parallel on reboot and race each other.",
			Evidence:    strings.Join(parallelDeps, "; "),
			Remediation: "Add matching `After=<dependency>.service` lines in [Unit] and run `sudo systemctl daemon-reload`.",
		})
	}

	// Detect co-located running DB / cache / Docker services referenced by custom app units without After=
	activeLocalServices := map[string]string{} // unitName -> keyword group
	if _, err := env.LookPath("systemctl"); err == nil {
		res := env.RunCmd(3*time.Second, "systemctl", "list-units", "--type=service", "--state=running", "--no-legend", "--plain", "--no-pager")
		if res.ExitCode == 0 {
			out := res.Stdout
			for svc, kw := range map[string]string{
				"postgresql.service":   "postgres",
				"mysql.service":        "mysql",
				"mariadb.service":      "mariadb",
				"redis-server.service": "redis",
				"redis.service":        "redis",
				"mongod.service":       "mongo",
				"docker.service":       "docker",
			} {
				if strings.Contains(out, svc) {
					activeLocalServices[svc] = kw
				}
			}
		}
	}

	if len(activeLocalServices) > 0 {
		var missingOrder []string
		for _, u := range units {
			lowerBody := strings.ToLower(u.Description + " " + strings.Join(u.ExecStart, " ") + " " + strings.Join(u.Environments, " "))
			for svc, kw := range activeLocalServices {
				if u.Name == svc {
					continue
				}
				// Only flag when unit clearly references a local dependency (localhost/127.0.0.1/socket or docker CLI)
				looksLocalDep := false
				if kw == "docker" && (strings.Contains(lowerBody, "docker ") || strings.Contains(lowerBody, "/usr/bin/docker")) {
					looksLocalDep = true
				} else if strings.Contains(lowerBody, kw) && (strings.Contains(lowerBody, "localhost") || strings.Contains(lowerBody, "127.0.0.1") || strings.Contains(lowerBody, "/var/run/") || strings.Contains(lowerBody, "/run/")) {
					looksLocalDep = true
				}
				if looksLocalDep && !containsItem(u.After, svc) {
					missingOrder = append(missingOrder, fmt.Sprintf("%s references local %s without After=%s", u.Name, kw, svc))
				}
			}
		}
		if len(missingOrder) > 0 {
			findings = append(findings, model.Finding{
				ID:          "ORD-005B",
				Category:    model.CategoryOrdering,
				Severity:    model.SeverityWarn,
				Title:       "Custom service appears to depend on a co-located DB/Docker without After= ordering",
				Detail:      "On reboot, this application may launch before its local database or Docker daemon is ready and crash if Restart= is not configured.",
				Evidence:    strings.Join(missingOrder, "; "),
				Remediation: "Add `After=<service>` and `Wants=<service>` (plus `Restart=on-failure`) to the dependent unit file.",
			})
		}
	}

	return findings
}

// ORD-006: @reboot cron jobs running network/mount/container commands without boot delay.
func checkCronAtReboot(env sys.Env) []model.Finding {
	cronPaths := []string{"/etc/crontab", "/var/spool/cron/crontabs/root"}
	if dFiles, err := env.Glob("/etc/cron.d/*"); err == nil {
		cronPaths = append(cronPaths, dFiles...)
	}

	sensitiveCmds := []string{"ssh ", "autossh", "curl ", "wget ", "mount ", "docker ", "rclone ", "rsync "}
	var riskyJobs []string

	for _, p := range cronPaths {
		data, err := env.ReadFile(p)
		if err != nil {
			continue
		}
		for idx, line := range strings.Split(string(data), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			if !strings.HasPrefix(trimmed, "@reboot") {
				continue
			}
			lower := strings.ToLower(trimmed)
			if strings.Contains(lower, "sleep ") {
				continue
			}
			for _, kw := range sensitiveCmds {
				if strings.Contains(lower, kw) {
					riskyJobs = append(riskyJobs, fmt.Sprintf("%s:%d (%s)", p, idx+1, TruncateEvidence(trimmed, 80)))
					break
				}
			}
		}
	}

	if len(riskyJobs) == 0 {
		return nil
	}

	return []model.Finding{{
		ID:          "ORD-006",
		Category:    model.CategoryOrdering,
		Severity:    model.SeverityWarn,
		Title:       "@reboot cron job invokes network/mount/Docker commands without boot ordering",
		Detail:      "Cron executes @reboot tasks as soon as cron.service starts—often before DHCP, DNS, NFS mounts, or Docker are initialized.",
		Evidence:    strings.Join(riskyJobs, "; "),
		Remediation: "Convert critical @reboot jobs into systemd services with `After=network-online.target` (or add a retry/sleep guard).",
	}}
}
