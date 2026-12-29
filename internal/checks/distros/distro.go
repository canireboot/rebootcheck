package distros

import (
	"fmt"
	"net"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/canireboot/rebootcheck/internal/model"
	"github.com/canireboot/rebootcheck/internal/sys"
)

// Family identifies a Linux distribution family for routing distro-specific rule files.
type Family string

const (
	FamilyDebian  Family = "debian"  // Debian, Ubuntu, Mint, Pop!_OS
	FamilyProxmox Family = "proxmox" // Proxmox VE (Debian base + PVE overlay)
	FamilyRHEL    Family = "rhel"    // RHEL, Rocky, Alma, Oracle, CentOS, Fedora, Amazon Linux
	FamilySUSE    Family = "suse"    // openSUSE, SLES
	FamilyArch    Family = "arch"    // Arch, Manjaro, EndeavourOS
	FamilyUnknown Family = "unknown" // Derivative/unknown: fall back to probing all profiles
)

// StaticIPEntry represents a static IPv4 address declared in a distro network config file.
type StaticIPEntry struct {
	IP     string
	Source string
}

// FirewallWatch pairs a persisted firewall rules file with the systemd unit(s) that load it.
type FirewallWatch struct {
	File  string
	Units []string
}

// Profile encapsulates all distribution-specific paths, parsers, and pre-reboot rules.
// Every Linux family implements its own dedicated file in this package.
type Profile interface {
	Family() Family
	Name() string

	// Boot & Kernel conventions + distro-specific boot checks
	GrubConfigPaths() []string
	InitramfsPrefixes() []string
	InitramfsTriggerConfigs(env sys.Env) []string
	InitramfsRebuildHint() string
	GrubRebuildHint(grubCfgPath string) string
	IsNonVersionedKernel(kernelSuffix string) bool
	HasCustomBootloader(env sys.Env) bool
	CheckDistroBoot(env sys.Env, host model.HostInfo) []model.Finding

	// Package manager processes & stale lock files
	PkgManagerProcesses() []string
	PkgManagerLockFiles() []string

	// Network & Firewall distro-specific checks
	StaticIPv4s(env sys.Env) []StaticIPEntry
	FirewallConfigFiles() []FirewallWatch
	CheckDistroNetwork(env sys.Env, host model.HostInfo) []model.Finding
	CheckDistroFirewallDrift(env sys.Env, host model.HostInfo) []model.Finding

	// Service path & unit conventions
	SSHServiceUnits() []string
	PostgresConfigGlobs() []string
	MySQLConfigPaths() ([]string, []string) // exact files, glob patterns
}

// BaseProfile provides safe empty defaults so individual distro files only declare what belongs to them.
type BaseProfile struct{}

func (BaseProfile) GrubConfigPaths() []string                                        { return nil }
func (BaseProfile) InitramfsPrefixes() []string                                      { return nil }
func (BaseProfile) InitramfsTriggerConfigs(sys.Env) []string                         { return nil }
func (BaseProfile) InitramfsRebuildHint() string                                     { return "" }
func (BaseProfile) GrubRebuildHint(string) string                                    { return "" }
func (BaseProfile) IsNonVersionedKernel(string) bool                                 { return false }
func (BaseProfile) HasCustomBootloader(sys.Env) bool                                 { return false }
func (BaseProfile) CheckDistroBoot(sys.Env, model.HostInfo) []model.Finding          { return nil }
func (BaseProfile) PkgManagerProcesses() []string                                    { return nil }
func (BaseProfile) PkgManagerLockFiles() []string                                    { return nil }
func (BaseProfile) StaticIPv4s(sys.Env) []StaticIPEntry                              { return nil }
func (BaseProfile) FirewallConfigFiles() []FirewallWatch                             { return nil }
func (BaseProfile) CheckDistroNetwork(sys.Env, model.HostInfo) []model.Finding       { return nil }
func (BaseProfile) CheckDistroFirewallDrift(sys.Env, model.HostInfo) []model.Finding { return nil }
func (BaseProfile) SSHServiceUnits() []string                                        { return nil }
func (BaseProfile) PostgresConfigGlobs() []string                                    { return nil }
func (BaseProfile) MySQLConfigPaths() ([]string, []string)                           { return nil, nil }

// Detect inspects /etc/os-release (and Proxmox markers) to classify the host OS.
func Detect(env sys.Env) (osID string, family Family, prettyName string, isProxmox bool) {
	var idLike string
	if data, err := env.ReadFile("/etc/os-release"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			trimmed := strings.TrimSpace(line)
			switch {
			case strings.HasPrefix(trimmed, "ID="):
				osID = strings.ToLower(strings.Trim(strings.TrimPrefix(trimmed, "ID="), `"'`))
			case strings.HasPrefix(trimmed, "ID_LIKE="):
				idLike = strings.ToLower(strings.Trim(strings.TrimPrefix(trimmed, "ID_LIKE="), `"'`))
			case strings.HasPrefix(trimmed, "PRETTY_NAME="):
				prettyName = strings.Trim(strings.TrimPrefix(trimmed, "PRETTY_NAME="), `"'`)
			}
		}
	}
	if prettyName == "" {
		prettyName = "Linux"
	}

	if env.IsDir("/etc/pve") || env.FileExists("/usr/bin/pveversion") {
		isProxmox = true
		return osID, FamilyProxmox, prettyName, true
	}

	family = classifyFamily(osID, idLike)
	return osID, family, prettyName, false
}

func classifyFamily(id, idLike string) Family {
	tokens := strings.Fields(id + " " + idLike)
	for _, t := range tokens {
		switch t {
		case "debian", "ubuntu", "linuxmint", "pop", "kali", "raspbian", "devuan":
			return FamilyDebian
		case "rhel", "rocky", "almalinux", "alma", "centos", "fedora", "ol", "oracle", "amzn", "scientific":
			return FamilyRHEL
		case "suse", "opensuse", "opensuse-leap", "opensuse-tumbleweed", "sles", "sled":
			return FamilySUSE
		case "arch", "archlinux", "manjaro", "endeavouros", "cachyos", "garuda":
			return FamilyArch
		}
	}
	return FamilyUnknown
}

// ProfilesFor returns the active distro profile(s) for a host.
// Known families only run their dedicated rule file(s); unknown/unmocked hosts
// probe all profiles to remain universally compatible.
func ProfilesFor(host model.HostInfo) []Profile {
	switch Family(host.DistroFamily) {
	case FamilyProxmox:
		return []Profile{DebianProfile{}, ProxmoxProfile{}}
	case FamilyDebian:
		return []Profile{DebianProfile{}}
	case FamilyRHEL:
		return []Profile{RHELProfile{}}
	case FamilySUSE:
		return []Profile{SUSEProfile{}}
	case FamilyArch:
		return []Profile{ArchProfile{}}
	default:
		if host.IsProxmox {
			return []Profile{DebianProfile{}, ProxmoxProfile{}}
		}
		return []Profile{
			DebianProfile{},
			ProxmoxProfile{},
			RHELProfile{},
			SUSEProfile{},
			ArchProfile{},
		}
	}
}

// --- Shared Distro-Layer Helpers (Pure Stdlib, Read-Only) ---

func checkLoaderEntries(env sys.Env, espRoot, entriesDir string) []model.Finding {
	if !env.IsDir(entriesDir) {
		return nil
	}
	entryFiles, err := env.Glob(filepath.Join(entriesDir, "*.conf"))
	if err != nil || len(entryFiles) == 0 {
		return nil
	}
	var broken []string
	for _, ef := range entryFiles {
		raw, err := env.ReadFile(ef)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(strings.TrimSpace(line))
			if len(fields) < 2 {
				continue
			}
			key := strings.ToLower(fields[0])
			if key != "linux" && key != "initrd" {
				continue
			}
			rel := strings.TrimPrefix(fields[1], "/")
			targetInESP := filepath.Join(espRoot, rel)
			targetInBoot := filepath.Join("/boot", rel)
			directPath := filepath.Clean(fields[1])
			directExists := (strings.HasPrefix(directPath, "/boot/") || strings.HasPrefix(directPath, filepath.Clean(espRoot)+"/")) && env.FileExists(directPath)
			if !directExists && !env.FileExists(targetInESP) && !env.FileExists(targetInBoot) {
				broken = append(broken, fmt.Sprintf("%s -> missing %s (%s)", filepath.Base(ef), fields[1], key))
			}
		}
	}
	if len(broken) == 0 {
		return nil
	}
	return []model.Finding{{
		ID:          "BOOT-004B",
		Category:    model.CategoryBoot,
		Severity:    model.SeverityCritical,
		Title:       "Boot loader entry references missing kernel or initramfs file",
		Detail:      "A systemd-boot or RHEL/Fedora BLS entry in loader/entries/*.conf points to a linux or initrd file that does not exist on disk.",
		Evidence:    strings.Join(broken, "; "),
		Remediation: "Regenerate boot entries (`sudo kernel-install`, `sudo bootctl update`, or `sudo mkinitcpio -P`) before rebooting.",
	}}
}

// checkFirewalldDrift compares live firewalld runtime vs --permanent rules (shared by RHEL & SUSE).
func checkFirewalldDrift(env sys.Env, host model.HostInfo) []model.Finding {
	if !host.IsRoot {
		return nil
	}
	if _, err := env.LookPath("firewall-cmd"); err != nil {
		return nil
	}
	runRes := env.RunCmd(3*time.Second, "firewall-cmd", "--list-all")
	if runRes.ExitCode != 0 {
		return nil
	}
	permRes := env.RunCmd(3*time.Second, "firewall-cmd", "--permanent", "--list-all")
	if permRes.ExitCode != 0 {
		return nil
	}

	runSvc, runPorts := parseFirewalldZone(runRes.Stdout)
	permSvc, permPorts := parseFirewalldZone(permRes.Stdout)
	if strSetsEqual(runSvc, permSvc) && strSetsEqual(runPorts, permPorts) {
		return nil
	}

	sshRuntime := runSvc["ssh"] || runPorts["22/tcp"]
	sshPermanent := permSvc["ssh"] || permPorts["22/tcp"]
	if sshRuntime && !sshPermanent {
		return []model.Finding{{
			ID:          "DRIFT-002C",
			Category:    model.CategoryDrift,
			Severity:    model.SeverityCritical,
			Title:       "firewalld allows SSH in runtime but NOT in --permanent rules (lockout risk)",
			Detail:      "Rebooting loads --permanent firewalld rules, which will drop SSH access immediately after restart.",
			Evidence:    fmt.Sprintf("runtime services=%s ports=%s vs permanent services=%s ports=%s", formatStrSet(runSvc), formatStrSet(runPorts), formatStrSet(permSvc), formatStrSet(permPorts)),
			Remediation: "Persist SSH access before rebooting: `sudo firewall-cmd --permanent --add-service=ssh` or `sudo firewall-cmd --runtime-to-permanent`.",
		}}
	}

	return []model.Finding{{
		ID:          "DRIFT-002C",
		Category:    model.CategoryDrift,
		Severity:    model.SeverityHigh,
		Title:       "firewalld runtime rules differ from --permanent rules on disk",
		Detail:      "Runtime-only rules added without `--permanent` will vanish on reboot, while unapplied `--permanent` edits will silently activate on reboot.",
		Evidence:    fmt.Sprintf("runtime services=%s ports=%s vs permanent services=%s ports=%s", formatStrSet(runSvc), formatStrSet(runPorts), formatStrSet(permSvc), formatStrSet(permPorts)),
		Remediation: "Review `sudo firewall-cmd --list-all` vs `sudo firewall-cmd --permanent --list-all` and sync via `--runtime-to-permanent` or `--reload`.",
	}}
}

func parseFirewalldZone(out string) (map[string]bool, map[string]bool) {
	svcs := make(map[string]bool)
	ports := make(map[string]bool)
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "services:") {
			for _, s := range strings.Fields(strings.TrimPrefix(trimmed, "services:")) {
				svcs[s] = true
			}
		} else if strings.HasPrefix(trimmed, "ports:") {
			for _, p := range strings.Fields(strings.TrimPrefix(trimmed, "ports:")) {
				ports[p] = true
			}
		}
	}
	return svcs, ports
}

func parseNMConnectionStaticIPv4s(env sys.Env) []StaticIPEntry {
	var out []StaticIPEntry
	files, err := env.Glob("/etc/NetworkManager/system-connections/*.nmconnection")
	if err != nil {
		return nil
	}
	for _, f := range files {
		raw, err := env.ReadFile(f)
		if err != nil {
			continue
		}
		inIPv4 := false
		isManual := false
		var cands []string
		for _, rawLine := range strings.Split(string(raw), "\n") {
			trimmed := strings.TrimSpace(rawLine)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
				continue
			}
			if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
				inIPv4 = strings.EqualFold(strings.Trim(trimmed, "[]"), "ipv4")
				continue
			}
			if !inIPv4 {
				continue
			}
			k, v, ok := parseKV(trimmed)
			if !ok {
				continue
			}
			lk := strings.ToLower(k)
			if lk == "method" && strings.EqualFold(v, "manual") {
				isManual = true
			}
			if strings.HasPrefix(lk, "address") {
				firstPart := strings.SplitN(v, ",", 2)[0]
				addr := strings.SplitN(strings.TrimSpace(firstPart), "/", 2)[0]
				if ip := net.ParseIP(addr); ip != nil && ip.To4() != nil && !ip.IsLoopback() {
					cands = append(cands, ip.String())
				}
			}
		}
		if isManual {
			seen := make(map[string]bool)
			for _, c := range cands {
				if !seen[c] {
					seen[c] = true
					out = append(out, StaticIPEntry{IP: c, Source: filepath.Base(f)})
				}
			}
		}
	}
	return out
}

func parseSystemdNetworkStaticIPv4s(env sys.Env) []StaticIPEntry {
	var out []StaticIPEntry
	files, err := env.Glob("/etc/systemd/network/*.network")
	if err != nil {
		return nil
	}
	for _, f := range files {
		raw, err := env.ReadFile(f)
		if err != nil {
			continue
		}
		inSec := false
		seen := make(map[string]bool)
		for _, rawLine := range strings.Split(string(raw), "\n") {
			trimmed := strings.TrimSpace(rawLine)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
				continue
			}
			if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
				sec := strings.ToLower(strings.Trim(trimmed, "[]"))
				inSec = (sec == "network" || sec == "address")
				continue
			}
			if !inSec {
				continue
			}
			k, v, ok := parseKV(trimmed)
			if !ok || !strings.EqualFold(k, "Address") {
				continue
			}
			addr := strings.SplitN(strings.TrimSpace(v), "/", 2)[0]
			if ip := net.ParseIP(addr); ip != nil && ip.To4() != nil && !ip.IsLoopback() && !seen[ip.String()] {
				seen[ip.String()] = true
				out = append(out, StaticIPEntry{IP: ip.String(), Source: filepath.Base(f)})
			}
		}
	}
	return out
}

func parseIfcfgStaticIPv4s(env sys.Env, pattern string) []StaticIPEntry {
	var out []StaticIPEntry
	files, err := env.Glob(pattern)
	if err != nil {
		return nil
	}
	for _, f := range files {
		base := filepath.Base(f)
		if base == "ifcfg-lo" || strings.HasSuffix(base, ".bak") {
			continue
		}
		raw, err := env.ReadFile(f)
		if err != nil {
			continue
		}
		bootproto := ""
		onboot := "yes"
		var cands []string
		for _, rawLine := range strings.Split(string(raw), "\n") {
			k, v, ok := parseKV(rawLine)
			if !ok {
				continue
			}
			uk := strings.ToUpper(k)
			switch {
			case uk == "BOOTPROTO":
				bootproto = strings.ToLower(v)
			case uk == "ONBOOT":
				onboot = strings.ToLower(v)
			case uk == "STARTMODE":
				if strings.EqualFold(v, "off") || strings.EqualFold(v, "manual") {
					onboot = "no"
				}
			case uk == "IPADDR" || strings.HasPrefix(uk, "IPADDR"):
				addr := strings.SplitN(strings.TrimSpace(v), "/", 2)[0]
				if ip := net.ParseIP(addr); ip != nil && ip.To4() != nil && !ip.IsLoopback() {
					cands = append(cands, ip.String())
				}
			}
		}
		if onboot == "no" || (bootproto != "" && bootproto != "none" && bootproto != "static") {
			continue
		}
		seen := make(map[string]bool)
		for _, c := range cands {
			if !seen[c] {
				seen[c] = true
				out = append(out, StaticIPEntry{IP: c, Source: base})
			}
		}
	}
	return out
}

func parseKV(line string) (string, string, bool) {
	if idx := strings.Index(line, "#"); idx != -1 {
		line = line[:idx]
	}
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return "", "", false
	}
	parts := strings.SplitN(trimmed, "=", 2)
	if len(parts) != 2 {
		return "", "", false
	}
	k := strings.TrimSpace(parts[0])
	v := strings.Trim(strings.TrimSpace(parts[1]), `"'`)
	return k, v, k != "" && v != ""
}

func truncate(s string, maxLen int) string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " | "))
	if len(s) > maxLen {
		return s[:maxLen-3] + "..."
	}
	return s
}

func strSetsEqual(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}

func formatStrSet(m map[string]bool) string {
	if len(m) == 0 {
		return "[]"
	}
	vals := make([]string, 0, len(m))
	for k := range m {
		vals = append(vals, k)
	}
	sort.Strings(vals)
	return "[" + strings.Join(vals, ",") + "]"
}
