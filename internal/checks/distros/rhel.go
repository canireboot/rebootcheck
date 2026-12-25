package distros

import (
	"strings"
	"time"

	"github.com/canireboot/rebootcheck/internal/model"
	"github.com/canireboot/rebootcheck/internal/sys"
)

// RHELProfile encapsulates RHEL, Rocky Linux, AlmaLinux, Oracle Linux, CentOS, and Fedora rules
// (dnf/dnf5/yum, dracut, grub2, BLS entries, SELinux /.autorelabel, NetworkManager, firewalld, needs-restarting).
type RHELProfile struct {
	BaseProfile
}

func (RHELProfile) Family() Family { return FamilyRHEL }
func (RHELProfile) Name() string   { return "RHEL / Rocky / Alma / Fedora" }

func (RHELProfile) GrubConfigPaths() []string {
	return []string{
		"/boot/grub2/grub.cfg",
		"/boot/efi/EFI/redhat/grub.cfg",
		"/boot/efi/EFI/rocky/grub.cfg",
		"/boot/efi/EFI/almalinux/grub.cfg",
		"/boot/efi/EFI/centos/grub.cfg",
		"/boot/efi/EFI/fedora/grub.cfg",
	}
}

func (RHELProfile) InitramfsPrefixes() []string {
	return []string{"initramfs-"}
}

func (RHELProfile) InitramfsTriggerConfigs(env sys.Env) []string {
	paths := []string{"/etc/crypttab", "/etc/mdadm.conf", "/etc/dracut.conf"}
	for _, pat := range []string{"/etc/modprobe.d/*.conf", "/etc/dracut.conf.d/*.conf"} {
		if m, err := env.Glob(pat); err == nil {
			paths = append(paths, m...)
		}
	}
	return paths
}

func (RHELProfile) InitramfsRebuildHint() string {
	return "`sudo dracut --regenerate-all --force`"
}

func (RHELProfile) GrubRebuildHint(gp string) string {
	return "`sudo grub2-mkconfig -o " + gp + "`"
}

func (RHELProfile) IsNonVersionedKernel(k string) bool {
	return strings.HasPrefix(k, "0-rescue-")
}

func (RHELProfile) HasCustomBootloader(env sys.Env) bool {
	return env.IsDir("/boot/loader/entries") || env.IsDir("/boot/efi/loader/entries")
}

func (RHELProfile) CheckDistroBoot(env sys.Env, _ model.HostInfo) []model.Finding {
	var findings []model.Finding

	// BOOT-004B: Validate RHEL/Fedora BLS entries in /boot/loader/entries/*.conf
	findings = append(findings, checkLoaderEntries(env, "/boot", "/boot/loader/entries")...)

	// BOOT-005: `needs-restarting -r` exits 1 when kernel or core libs require a reboot
	if _, err := env.LookPath("needs-restarting"); err == nil {
		res := env.RunCmd(3*time.Second, "needs-restarting", "-r")
		if res.ExitCode == 1 {
			findings = append(findings, model.Finding{
				ID:       "BOOT-005",
				Category: model.CategoryBoot,
				Severity: model.SeverityInfo,
				Title:    "System reboot is officially requested by RHEL/DNF core updates",
				Detail:   "`needs-restarting -r` reports core libraries or kernel updates requiring a reboot.",
				Evidence: truncate(res.Stdout, 180),
			})
		}
	}

	// BOOT-009: Pending SELinux full filesystem relabel (/.autorelabel)
	if env.FileExists("/.autorelabel") {
		findings = append(findings, model.Finding{
			ID:          "BOOT-009",
			Category:    model.CategoryBoot,
			Severity:    model.SeverityHigh,
			Title:       "Pending SELinux full filesystem relabel (`/.autorelabel`) scheduled for next boot",
			Detail:      "Next reboot will pause early in boot to relabel every file on disk—taking 15 to 60+ minutes on large filesystems while SSH remains unreachable.",
			Evidence:    "/.autorelabel exists",
			Remediation: "Plan an extended maintenance window (with console/IPMI visibility) or remove `/.autorelabel` if unintentional.",
		})
	}

	return findings
}

func (RHELProfile) PkgManagerProcesses() []string {
	return []string{"yum", "dnf", "dnf5", "rpm"}
}

func (RHELProfile) PkgManagerLockFiles() []string {
	return []string{"/var/run/yum.pid"}
}

func (RHELProfile) StaticIPv4s(env sys.Env) []StaticIPEntry {
	out := parseNMConnectionStaticIPv4s(env)
	out = append(out, parseIfcfgStaticIPv4s(env, "/etc/sysconfig/network-scripts/ifcfg-*")...)
	return out
}

func (RHELProfile) FirewallConfigFiles() []FirewallWatch {
	return []FirewallWatch{
		{File: "/etc/sysconfig/iptables", Units: []string{"iptables.service"}},
		{File: "/etc/nftables.conf", Units: []string{"nftables.service"}},
	}
}

func (RHELProfile) CheckDistroFirewallDrift(env sys.Env, host model.HostInfo) []model.Finding {
	return checkFirewalldDrift(env, host)
}

func (RHELProfile) SSHServiceUnits() []string {
	return []string{"sshd.service"}
}

func (RHELProfile) PostgresConfigGlobs() []string {
	return []string{
		"/var/lib/pgsql/*/data/postgresql.conf",
		"/var/lib/pgsql/*/data/postgresql.auto.conf",
		"/var/lib/pgsql/data/postgresql.conf",
		"/var/lib/pgsql/data/postgresql.auto.conf",
	}
}

func (RHELProfile) MySQLConfigPaths() ([]string, []string) {
	return []string{"/etc/my.cnf"}, []string{"/etc/my.cnf.d/*.cnf"}
}
