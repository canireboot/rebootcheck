package distros

import (
	"github.com/reload2027/rebootcheck/internal/model"
	"github.com/reload2027/rebootcheck/internal/sys"
)

// SUSEProfile encapsulates openSUSE & SLES specific pre-reboot rules
// (zypper/zypp.pid, /run/reboot-needed, wicked ifcfg-*, initrd-*, dracut, firewalld).
type SUSEProfile struct {
	BaseProfile
}

func (SUSEProfile) Family() Family { return FamilySUSE }
func (SUSEProfile) Name() string   { return "openSUSE / SLES" }

func (SUSEProfile) GrubConfigPaths() []string {
	return []string{
		"/boot/grub2/grub.cfg",
		"/boot/efi/EFI/opensuse/grub.cfg",
		"/boot/efi/EFI/sles/grub.cfg",
	}
}

func (SUSEProfile) InitramfsPrefixes() []string {
	return []string{"initrd-"}
}

func (SUSEProfile) InitramfsTriggerConfigs(env sys.Env) []string {
	paths := []string{"/etc/crypttab", "/etc/mdadm.conf", "/etc/dracut.conf"}
	for _, pat := range []string{"/etc/modprobe.d/*.conf", "/etc/dracut.conf.d/*.conf"} {
		if m, err := env.Glob(pat); err == nil {
			paths = append(paths, m...)
		}
	}
	return paths
}

func (SUSEProfile) InitramfsRebuildHint() string {
	return "`sudo dracut --regenerate-all --force`"
}

func (SUSEProfile) GrubRebuildHint(gp string) string {
	return "`sudo grub2-mkconfig -o " + gp + "`"
}

func (SUSEProfile) CheckDistroBoot(env sys.Env, _ model.HostInfo) []model.Finding {
	if env.FileExists("/run/reboot-needed") {
		return []model.Finding{{
			ID:       "BOOT-005",
			Category: model.CategoryBoot,
			Severity: model.SeverityInfo,
			Title:    "System reboot is officially requested by openSUSE/SLES updates",
			Detail:   "Pending kernel or core library patches require a reboot (`zypper ps -s`).",
			Evidence: "/run/reboot-needed exists",
		}}
	}
	return nil
}

func (SUSEProfile) PkgManagerProcesses() []string {
	return []string{"zypper", "rpm"}
}

func (SUSEProfile) PkgManagerLockFiles() []string {
	return []string{"/var/run/zypp.pid"}
}

func (SUSEProfile) StaticIPv4s(env sys.Env) []StaticIPEntry {
	out := parseIfcfgStaticIPv4s(env, "/etc/sysconfig/network/ifcfg-*")
	out = append(out, parseNMConnectionStaticIPv4s(env)...)
	out = append(out, parseSystemdNetworkStaticIPv4s(env)...)
	return out
}

func (SUSEProfile) FirewallConfigFiles() []FirewallWatch {
	return []FirewallWatch{
		{File: "/etc/nftables.conf", Units: []string{"nftables.service"}},
	}
}

func (SUSEProfile) CheckDistroFirewallDrift(env sys.Env, host model.HostInfo) []model.Finding {
	return checkFirewalldDrift(env, host)
}

func (SUSEProfile) SSHServiceUnits() []string {
	return []string{"sshd.service"}
}

func (SUSEProfile) PostgresConfigGlobs() []string {
	return []string{
		"/var/lib/pgsql/data/postgresql.conf",
		"/var/lib/pgsql/data/postgresql.auto.conf",
	}
}

func (SUSEProfile) MySQLConfigPaths() ([]string, []string) {
	return []string{"/etc/my.cnf"}, []string{"/etc/my.cnf.d/*.cnf"}
}
