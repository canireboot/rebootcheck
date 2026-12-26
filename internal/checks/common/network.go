package common

import (
	"fmt"
	"strings"
	"time"

	"github.com/canireboot/rebootcheck/internal/checks/distros"
	"github.com/canireboot/rebootcheck/internal/model"
	"github.com/canireboot/rebootcheck/internal/sys"
)

// CheckNetworkGeneric runs distro-delegated network checks (NET-004/005/006) plus
// generic Linux sysctl persistence (NET-007), iptables persistence (NET-008), and cloud-init (NET-009).
func CheckNetworkGeneric(env sys.Env, host model.HostInfo, sshFindings []model.Finding, sshSkipped []model.SkippedItem) ([]model.Finding, []model.SkippedItem) {
	var findings []model.Finding
	var skipped []model.SkippedItem
	findings = append(findings, sshFindings...)
	skipped = append(skipped, sshSkipped...)

	// Distro-specific network rules (interfaces.new, duplicate iface, netplan get, etc.)
	seen := make(map[string]bool)
	for _, p := range distros.ProfilesFor(host) {
		for _, f := range p.CheckDistroNetwork(env, host) {
			key := f.ID + "|" + f.Evidence
			if !seen[key] {
				seen[key] = true
				findings = append(findings, f)
			}
		}
	}

	// Generic Linux network persistence checks
	findings = append(findings, checkSysctlPersistence(env, host)...)
	findings = append(findings, checkFirewallPersistence(env, host)...)
	findings = append(findings, checkCloudInitOverwrite(env)...)

	if len(findings) == 0 && len(skipped) == 0 {
		findings = append(findings, model.Finding{
			ID:       "NET-000",
			Category: model.CategoryNetwork,
			Severity: model.SeverityPass,
			Title:    "SSH reachability and network configuration checks passed",
			Detail:   "SSH config is valid/enabled and no pending unapplied network staging files or persistence drift were found.",
		})
	}

	return findings, skipped
}

// CheckNetworkAndFirewallDrift compares distro static IPv4 declarations against live interfaces (DRIFT-002),
// persisted firewall rules mtime against service load (DRIFT-002B), and distro firewalld semantic diffs (DRIFT-002C).
func CheckNetworkAndFirewallDrift(env sys.Env, host model.HostInfo) []model.Finding {
	if host.IsContainer {
		return nil
	}
	var findings []model.Finding
	profiles := distros.ProfilesFor(host)

	// 1. Live IPv4 addresses (prefer `ip -4 -o addr show`, fallback to pure-Go net.InterfaceAddrs)
	liveIPs := make(map[string]bool)
	if _, err := env.LookPath("ip"); err == nil {
		res := env.RunCmd(2*time.Second, "ip", "-4", "-o", "addr", "show")
		if res.ExitCode == 0 {
			liveIPs = ParseLiveIPv4Addrs(res.Stdout)
		}
	}
	if len(liveIPs) == 0 {
		if addrs, err := env.LocalIPv4s(); err == nil {
			for _, a := range addrs {
				liveIPs[a] = true
			}
		}
	}
	if len(liveIPs) > 0 {
		var missing []string
		seenMissing := make(map[string]bool)
		for _, p := range profiles {
			for _, entry := range p.StaticIPv4s(env) {
				if !liveIPs[entry.IP] {
					label := fmt.Sprintf("%s (in %s)", entry.IP, entry.Source)
					if !seenMissing[label] {
						seenMissing[label] = true
						missing = append(missing, label)
					}
				}
			}
		}
		if len(missing) > 0 {
			findings = append(findings, model.Finding{
				ID:          "DRIFT-002",
				Category:    model.CategoryDrift,
				Severity:    model.SeverityHigh,
				Title:       "On-disk static IP address(es) do not match live host interfaces",
				Detail:      "Static network configuration on disk was edited without being applied (or live IPs were changed manually). On reboot, the host will switch to the on-disk IP(s) and may become unreachable.",
				Evidence:    "Configured on disk but absent on live interfaces: " + strings.Join(missing, "; "),
				Remediation: "Diff on-disk network config against `ip -4 addr` and test safely (`netplan try`, `ifreload -a`, `nmcli con reload`, or `networkctl reload`) before rebooting.",
			})
		}
	}

	// 2. Persisted firewall rules file mtime drift (DRIFT-002B)
	bootTime := ReadBootTime(env)
	seenFW := make(map[string]bool)
	var driftedFW []string
	for _, p := range profiles {
		for _, fw := range p.FirewallConfigFiles() {
			if seenFW[fw.File] || !env.FileExists(fw.File) {
				continue
			}
			seenFW[fw.File] = true
			mt, err := env.ModTime(fw.File)
			if err != nil {
				continue
			}
			ref := EffectiveServiceTime(env, fw.Units, bootTime)
			if !ref.IsZero() && mt.Unix() > ref.Unix()+120 {
				driftedFW = append(driftedFW, fmt.Sprintf("%s (edited %s, service loaded %s)", fw.File, mt.UTC().Format(time.RFC3339), ref.UTC().Format(time.RFC3339)))
			}
		}
	}
	if len(driftedFW) > 0 {
		findings = append(findings, model.Finding{
			ID:          "DRIFT-002B",
			Category:    model.CategoryDrift,
			Severity:    model.SeverityWarn,
			Title:       "Persisted firewall rules file modified on disk after last service load",
			Detail:      "Unapplied firewall rules in nftables/iptables files will be enforced on reboot, potentially dropping SSH or application traffic.",
			Evidence:    strings.Join(driftedFW, "; "),
			Remediation: "Validate syntax (`sudo nft -c -f /etc/nftables.conf`) and verify SSH allow rules before rebooting.",
		})
	}

	// 3. Distro firewall semantic drift (e.g. RHEL/SUSE firewalld runtime vs --permanent)
	seenFWD := make(map[string]bool)
	for _, p := range profiles {
		for _, f := range p.CheckDistroFirewallDrift(env, host) {
			key := f.ID + "|" + f.Evidence
			if !seenFWD[key] {
				seenFWD[key] = true
				findings = append(findings, f)
			}
		}
	}

	return findings
}

func checkSysctlPersistence(env sys.Env, host model.HostInfo) []model.Finding {
	if host.IsContainer {
		return nil
	}
	watched := []struct {
		key      string
		procPath string
		defVal   string
	}{
		{"net.ipv4.ip_forward", "/proc/sys/net/ipv4/ip_forward", "0"},
		{"net.ipv6.conf.all.forwarding", "/proc/sys/net/ipv6/conf/all/forwarding", "0"},
		{"net.ipv4.ip_nonlocal_bind", "/proc/sys/net/ipv4/ip_nonlocal_bind", "0"},
		{"vm.max_map_count", "/proc/sys/vm/max_map_count", "65530"},
		{"vm.overcommit_memory", "/proc/sys/vm/overcommit_memory", "0"},
	}

	persisted := ""
	sysctlFiles := []string{"/etc/sysctl.conf"}
	for _, pat := range []string{"/etc/sysctl.d/*.conf", "/usr/lib/sysctl.d/*.conf", "/lib/sysctl.d/*.conf"} {
		if list, err := env.Glob(pat); err == nil {
			sysctlFiles = append(sysctlFiles, list...)
		}
	}
	for _, f := range sysctlFiles {
		if b, err := env.ReadFile(f); err == nil {
			persisted += "\n" + string(b)
		}
	}

	var unpersisted []string
	for _, w := range watched {
		raw, err := env.ReadFile(w.procPath)
		if err != nil {
			continue
		}
		liveVal := strings.TrimSpace(string(raw))
		if liveVal == "" || liveVal == w.defVal {
			continue
		}
		if w.key == "net.ipv4.ip_forward" && (host.IsProxmox || env.FileExists("/var/run/docker.sock")) {
			continue
		}
		if !sysctlKeyPersisted(persisted, w.key) {
			unpersisted = append(unpersisted, fmt.Sprintf("%s=%s (default %s)", w.key, liveVal, w.defVal))
		}
	}

	if len(unpersisted) == 0 {
		return nil
	}

	return []model.Finding{{
		ID:          "NET-007",
		Category:    model.CategoryNetwork,
		Severity:    model.SeverityWarn,
		Title:       "Non-default runtime sysctl tuning is not persisted on disk",
		Detail:      "Parameters changed live with `sysctl -w` revert to kernel defaults on reboot, breaking routers, WireGuard, HAProxy, Redis, or Elasticsearch.",
		Evidence:    strings.Join(unpersisted, "; "),
		Remediation: "Persist settings in `/etc/sysctl.d/99-custom.conf` (use a `99-` prefix so `/usr/lib/sysctl.d/50-*.conf` does not override it) and run `sudo sysctl --system`.",
	}}
}

func sysctlKeyPersisted(content, key string) bool {
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		parts := strings.SplitN(trimmed, "=", 2)
		if len(parts) == 2 && strings.TrimSpace(parts[0]) == key {
			return true
		}
	}
	return false
}

func checkFirewallPersistence(env sys.Env, host model.HostInfo) []model.Finding {
	if !host.IsRoot || host.IsContainer {
		return nil
	}
	if _, err := env.LookPath("iptables-save"); err != nil {
		return nil
	}
	res := env.RunCmd(3*time.Second, "iptables-save")
	if res.ExitCode != 0 {
		return nil
	}
	managedIndicators := []string{"ufw-", "f2b-", "DOCKER", "KUBE-", "PVEFW-", "IN_public"}
	for _, ind := range managedIndicators {
		if strings.Contains(res.Stdout, ind) {
			return nil
		}
	}
	customRules := 0
	for _, line := range strings.Split(res.Stdout, "\n") {
		if strings.HasPrefix(line, "-A INPUT ") || strings.HasPrefix(line, "-A FORWARD ") || strings.HasPrefix(line, "-A OUTPUT ") {
			customRules++
		}
	}
	if customRules == 0 {
		return nil
	}

	for _, p := range []string{"/etc/iptables/rules.v4", "/etc/sysconfig/iptables", "/etc/nftables.conf", "/etc/iptables/iptables.rules"} {
		if env.FileExists(p) {
			return nil
		}
	}

	return []model.Finding{{
		ID:          "NET-008",
		Category:    model.CategoryNetwork,
		Severity:    model.SeverityWarn,
		Title:       fmt.Sprintf("%d active iptables rule(s) have no persistence file on disk", customRules),
		Detail:      "Manual `iptables` rules live only in kernel memory and vanish on reboot—either exposing ports or locking out custom firewall rules.",
		Evidence:    fmt.Sprintf("%d rules in iptables-save; none of /etc/iptables/rules.v4, /etc/sysconfig/iptables, or /etc/nftables.conf found", customRules),
		Remediation: "Install `iptables-persistent` and save rules (`sudo netfilter-persistent save`), or migrate to ufw/firewalld/nftables.",
	}}
}

func checkCloudInitOverwrite(env sys.Env) []model.Finding {
	if !env.IsDir("/etc/cloud") || env.FileExists("/etc/cloud/cloud-init.disabled") {
		return nil
	}
	var risks []string

	if env.FileExists("/etc/netplan/50-cloud-init.yaml") {
		disabled := false
		if cfgs, err := env.Glob("/etc/cloud/cloud.cfg.d/*.cfg"); err == nil {
			for _, c := range cfgs {
				if b, err := env.ReadFile(c); err == nil && strings.Contains(string(b), "network: {config: disabled}") {
					disabled = true
					break
				}
			}
		}
		if !disabled {
			netMT, err1 := env.ModTime("/etc/netplan/50-cloud-init.yaml")
			ciMT, err2 := env.ModTime("/run/cloud-init/result.json")
			if err1 == nil && err2 == nil && netMT.Unix() > ciMT.Unix()+120 {
				risks = append(risks, "/etc/netplan/50-cloud-init.yaml edited after boot while cloud-init network management is still enabled")
			}
		}
	}

	if cfg, err := env.ReadFile("/etc/cloud/cloud.cfg"); err == nil && strings.Contains(string(cfg), "manage_etc_hosts: true") {
		hostsMT, err1 := env.ModTime("/etc/hosts")
		ciMT, err2 := env.ModTime("/run/cloud-init/result.json")
		if err1 == nil && err2 == nil && hostsMT.Unix() > ciMT.Unix()+120 {
			risks = append(risks, "/etc/hosts edited after boot while cloud-init manage_etc_hosts: true is active")
		}
	}

	if len(risks) == 0 {
		return nil
	}

	return []model.Finding{{
		ID:          "NET-009",
		Category:    model.CategoryNetwork,
		Severity:    model.SeverityHigh,
		Title:       "cloud-init may overwrite manual network or /etc/hosts edits on reboot",
		Detail:      "Cloud images regenerate 50-cloud-init.yaml and /etc/hosts on reboot unless cloud-init management is disabled or templates are edited instead.",
		Evidence:    strings.Join(risks, "; "),
		Remediation: "Disable cloud-init network overwrites with `echo 'network: {config: disabled}' | sudo tee /etc/cloud/cloud.cfg.d/99-disable-network-config.cfg` (or edit `/etc/cloud/templates/hosts.*.tmpl`).",
	}}
}
