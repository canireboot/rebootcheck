package distros

import (
	"fmt"
	"net"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/reload2027/rebootcheck/internal/model"
	"github.com/reload2027/rebootcheck/internal/sys"
)

// DebianProfile encapsulates Debian & Ubuntu specific pre-reboot rules
// (apt/dpkg, update-initramfs, /var/run/reboot-required, /etc/network/interfaces, netplan).
type DebianProfile struct {
	BaseProfile
}

func (DebianProfile) Family() Family { return FamilyDebian }
func (DebianProfile) Name() string   { return "Debian / Ubuntu" }

func (DebianProfile) GrubConfigPaths() []string {
	return []string{
		"/boot/grub/grub.cfg",
		"/boot/efi/EFI/debian/grub.cfg",
		"/boot/efi/EFI/ubuntu/grub.cfg",
	}
}

func (DebianProfile) InitramfsPrefixes() []string {
	return []string{"initrd.img-"}
}

func (DebianProfile) InitramfsTriggerConfigs(env sys.Env) []string {
	paths := []string{"/etc/crypttab", "/etc/mdadm/mdadm.conf"}
	if m, err := env.Glob("/etc/modprobe.d/*.conf"); err == nil {
		paths = append(paths, m...)
	}
	return paths
}

func (DebianProfile) InitramfsRebuildHint() string {
	return "`sudo update-initramfs -u -k all`"
}

func (DebianProfile) GrubRebuildHint(_ string) string {
	return "`sudo update-grub`"
}

func (DebianProfile) HasCustomBootloader(env sys.Env) bool {
	return env.IsDir("/boot/efi/loader/entries")
}

func (DebianProfile) CheckDistroBoot(env sys.Env, _ model.HostInfo) []model.Finding {
	var findings []model.Finding

	// BOOT-005: Debian/Ubuntu /var/run/reboot-required
	if env.FileExists("/var/run/reboot-required") {
		pkgs := ""
		if b, err := env.ReadFile("/var/run/reboot-required.pkgs"); err == nil {
			list := strings.Fields(strings.TrimSpace(string(b)))
			if len(list) > 6 {
				pkgs = strings.Join(list[:6], ", ") + fmt.Sprintf(" (+%d more)", len(list)-6)
			} else {
				pkgs = strings.Join(list, ", ")
			}
		}
		ev := "/var/run/reboot-required exists"
		if pkgs != "" {
			ev += " (" + pkgs + ")"
		}
		findings = append(findings, model.Finding{
			ID:       "BOOT-005",
			Category: model.CategoryBoot,
			Severity: model.SeverityInfo,
			Title:    "System reboot is officially requested by package updates",
			Detail:   "Pending security or kernel updates require a reboot to take effect.",
			Evidence: ev,
		})
	}

	return findings
}

func (DebianProfile) PkgManagerProcesses() []string {
	return []string{"dpkg", "apt", "apt-get", "aptitude", "unattended-upgr"}
}

func (DebianProfile) StaticIPv4s(env sys.Env) []StaticIPEntry {
	var out []StaticIPEntry
	if npFiles, err := env.Glob("/etc/netplan/*.yaml"); err == nil {
		for _, f := range npFiles {
			raw, err := env.ReadFile(f)
			if err != nil {
				continue
			}
			for _, ipStr := range parseNetplanStaticIPv4s(string(raw)) {
				out = append(out, StaticIPEntry{IP: ipStr, Source: filepath.Base(f)})
			}
		}
	}
	if raw, err := env.ReadFile("/etc/network/interfaces"); err == nil {
		for _, ipStr := range parseInterfacesStaticIPv4s(string(raw)) {
			out = append(out, StaticIPEntry{IP: ipStr, Source: "/etc/network/interfaces"})
		}
	}
	out = append(out, parseSystemdNetworkStaticIPv4s(env)...)
	return out
}

func (DebianProfile) FirewallConfigFiles() []FirewallWatch {
	return []FirewallWatch{
		{File: "/etc/nftables.conf", Units: []string{"nftables.service"}},
		{File: "/etc/iptables/rules.v4", Units: []string{"netfilter-persistent.service", "iptables.service"}},
	}
}

func (DebianProfile) CheckDistroNetwork(env sys.Env, host model.HostInfo) []model.Finding {
	var findings []model.Finding

	// NET-004: Pending Debian/Proxmox ifupdown2 staged /etc/network/interfaces.new
	if env.FileExists("/etc/network/interfaces.new") {
		detail := "Pending Debian ifupdown2 network edits will be automatically applied on next reboot. An untested bridge/VLAN/IP typo can sever management connectivity."
		remediation := "Diff with `diff -u /etc/network/interfaces /etc/network/interfaces.new` and test with `ifreload -a` while console access is available."
		if host.IsProxmox {
			detail = "Pending Proxmox VE network edits will be automatically applied on next reboot. An untested vmbr/VLAN/IP typo can sever management or corosync connectivity."
			remediation = "Diff with `diff -u /etc/network/interfaces /etc/network/interfaces.new` and test with `ifreload -a` (or Proxmox UI 'Apply Configuration') while console access is available."
		}
		findings = append(findings, model.Finding{
			ID:          "NET-004",
			Category:    model.CategoryNetwork,
			Severity:    model.SeverityHigh,
			Title:       "Unapplied network configuration staged in /etc/network/interfaces.new",
			Detail:      detail,
			Evidence:    "/etc/network/interfaces.new exists",
			Remediation: remediation,
		})
	}

	// NET-005: Duplicate iface stanzas in /etc/network/interfaces
	if ifaceRaw, err := env.ReadFile("/etc/network/interfaces"); err == nil {
		seen := make(map[string]int)
		var dupes []string
		for idx, line := range strings.Split(string(ifaceRaw), "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "iface ") {
				fields := strings.Fields(trimmed)
				if len(fields) >= 3 {
					key := fields[1] + "/" + fields[2]
					if prev, ok := seen[key]; ok {
						dupes = append(dupes, fmt.Sprintf("%s (lines %d and %d)", key, prev, idx+1))
					} else {
						seen[key] = idx + 1
					}
				}
			}
		}
		if len(dupes) > 0 {
			findings = append(findings, model.Finding{
				ID:          "NET-005",
				Category:    model.CategoryNetwork,
				Severity:    model.SeverityHigh,
				Title:       "Duplicate interface definitions in /etc/network/interfaces",
				Detail:      "Conflicting iface definitions can cause networking.service to fail on boot.",
				Evidence:    strings.Join(dupes, "; "),
				Remediation: "Clean up duplicate stanzas in /etc/network/interfaces and validate with `ifquery --all`.",
			})
		}
	}

	// NET-006: Netplan YAML validation strictly read-only via `netplan get`
	if netplanFiles, err := env.Glob("/etc/netplan/*.yaml"); err == nil && len(netplanFiles) > 0 {
		if _, err := env.LookPath("netplan"); err == nil && host.IsRoot {
			res := env.RunCmd(3*time.Second, "netplan", "get")
			if res.ExitCode != 0 {
				evidence := extractNetplanError(res.Stderr)
				if evidence == "" {
					evidence = truncate(res.Stderr+" "+res.Stdout, 200)
				}
				findings = append(findings, model.Finding{
					ID:          "NET-006",
					Category:    model.CategoryNetwork,
					Severity:    model.SeverityHigh,
					Title:       "Netplan YAML configuration failed validation (`netplan get`)",
					Detail:      "Invalid netplan YAML can leave network interfaces unconfigured after reboot.",
					Evidence:    evidence,
					Remediation: "Fix the offending YAML file, validate with `sudo netplan get`, and test safely using `sudo netplan try`.",
				})
			}
		}
	}

	return findings
}

func (DebianProfile) SSHServiceUnits() []string {
	return []string{"ssh.service", "sshd.service"}
}

func (DebianProfile) PostgresConfigGlobs() []string {
	return []string{
		"/etc/postgresql/*/*/postgresql.conf",
		"/etc/postgresql/*/*/conf.d/*.conf",
		"/var/lib/postgresql/*/*/postgresql.auto.conf",
	}
}

func (DebianProfile) MySQLConfigPaths() ([]string, []string) {
	return []string{"/etc/mysql/my.cnf"}, []string{"/etc/mysql/mysql.conf.d/*.cnf", "/etc/mysql/mariadb.conf.d/*.cnf"}
}

var ipv4CIDRRe = regexp.MustCompile(`\b(\d{1,3}(?:\.\d{1,3}){3})/\d{1,2}\b`)

// parseNetplanStaticIPv4s extracts static interface IPv4s under `addresses:` blocks
// while deliberately ignoring `nameservers:` blocks to prevent false positives.
func parseNetplanStaticIPv4s(yamlText string) []string {
	var found []string
	seen := make(map[string]bool)

	inAddresses := false
	addrIndent := -1
	inNameservers := false
	nsIndent := -1

	for _, rawLine := range strings.Split(yamlText, "\n") {
		line := rawLine
		if idx := strings.Index(line, "#"); idx != -1 {
			line = line[:idx]
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " \t"))

		if inNameservers && indent <= nsIndent {
			inNameservers = false
			nsIndent = -1
		}
		if inAddresses && indent <= addrIndent && !strings.HasPrefix(trimmed, "-") {
			inAddresses = false
			addrIndent = -1
		}
		if strings.HasPrefix(trimmed, "nameservers:") {
			inNameservers = true
			nsIndent = indent
			inAddresses = false
			continue
		}
		if strings.HasPrefix(trimmed, "addresses:") && !inNameservers {
			rest := strings.TrimSpace(strings.TrimPrefix(trimmed, "addresses:"))
			if rest != "" {
				for _, m := range ipv4CIDRRe.FindAllStringSubmatch(rest, -1) {
					ip := net.ParseIP(m[1])
					if ip != nil && ip.To4() != nil && !ip.IsLoopback() && !seen[ip.String()] {
						seen[ip.String()] = true
						found = append(found, ip.String())
					}
				}
				continue
			}
			inAddresses = true
			addrIndent = indent
			continue
		}
		if inAddresses && !inNameservers {
			for _, m := range ipv4CIDRRe.FindAllStringSubmatch(trimmed, -1) {
				ip := net.ParseIP(m[1])
				if ip != nil && ip.To4() != nil && !ip.IsLoopback() && !seen[ip.String()] {
					seen[ip.String()] = true
					found = append(found, ip.String())
				}
			}
		}
	}
	return found
}

func parseInterfacesStaticIPv4s(text string) []string {
	var found []string
	seen := make(map[string]bool)
	inStatic := false
	for _, rawLine := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) == 0 {
			continue
		}
		if fields[0] == "iface" {
			inStatic = len(fields) >= 4 && fields[2] == "inet" && fields[3] == "static"
			continue
		}
		if inStatic && fields[0] == "address" && len(fields) >= 2 {
			addr := strings.SplitN(fields[1], "/", 2)[0]
			if ip := net.ParseIP(addr); ip != nil && ip.To4() != nil && !ip.IsLoopback() && !seen[ip.String()] {
				seen[ip.String()] = true
				found = append(found, ip.String())
			}
		}
	}
	return found
}

func extractNetplanError(stderr string) string {
	for _, line := range strings.Split(stderr, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.Contains(trimmed, "LibNetplanException:") {
			idx := strings.Index(trimmed, "LibNetplanException:")
			return truncate(strings.TrimSpace(trimmed[idx+len("LibNetplanException:"):]), 200)
		}
		if strings.Contains(trimmed, "Error in network definition") || strings.Contains(trimmed, "Invalid YAML") {
			return truncate(trimmed, 200)
		}
	}
	return ""
}
