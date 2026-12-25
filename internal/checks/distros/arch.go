package distros

import (
	"github.com/canireboot/rebootcheck/internal/model"
	"github.com/canireboot/rebootcheck/internal/sys"
)

// ArchProfile encapsulates Arch Linux / Manjaro / EndeavourOS specific pre-reboot rules
// (pacman/db.lck, mkinitcpio, systemd-boot, non-versioned vmlinuz-linux, systemd-networkd).
type ArchProfile struct {
	BaseProfile
}

func (ArchProfile) Family() Family { return FamilyArch }
func (ArchProfile) Name() string   { return "Arch Linux" }

func (ArchProfile) GrubConfigPaths() []string {
	return []string{"/boot/grub/grub.cfg"}
}

func (ArchProfile) InitramfsPrefixes() []string {
	return []string{"initramfs-"}
}

func (ArchProfile) InitramfsTriggerConfigs(env sys.Env) []string {
	paths := []string{"/etc/mkinitcpio.conf", "/etc/crypttab", "/etc/mdadm.conf"}
	for _, pat := range []string{"/etc/mkinitcpio.conf.d/*.conf", "/etc/modprobe.d/*.conf"} {
		if m, err := env.Glob(pat); err == nil {
			paths = append(paths, m...)
		}
	}
	return paths
}

func (ArchProfile) InitramfsRebuildHint() string {
	return "`sudo mkinitcpio -P`"
}

func (ArchProfile) GrubRebuildHint(gp string) string {
	return "`sudo grub-mkconfig -o " + gp + "`"
}

func (ArchProfile) IsNonVersionedKernel(k string) bool {
	// Arch kernels are named `vmlinuz-linux`, `vmlinuz-linux-lts`, `vmlinuz-linux-zen`, etc.
	return len(k) == 0 || k[0] < '1' || k[0] > '9'
}

func (ArchProfile) HasCustomBootloader(env sys.Env) bool {
	return env.IsDir("/boot/loader/entries") || env.IsDir("/boot/efi/loader/entries") || env.IsDir("/efi/loader/entries")
}

func (ArchProfile) CheckDistroBoot(env sys.Env, _ model.HostInfo) []model.Finding {
	var findings []model.Finding
	for _, cand := range []struct{ root, dir string }{
		{"/boot", "/boot/loader/entries"},
		{"/boot/efi", "/boot/efi/loader/entries"},
		{"/efi", "/efi/loader/entries"},
	} {
		findings = append(findings, checkLoaderEntries(env, cand.root, cand.dir)...)
	}
	return findings
}

func (ArchProfile) PkgManagerProcesses() []string {
	return []string{"pacman"}
}

func (ArchProfile) PkgManagerLockFiles() []string {
	return []string{"/var/lib/pacman/db.lck"}
}

func (ArchProfile) StaticIPv4s(env sys.Env) []StaticIPEntry {
	out := parseSystemdNetworkStaticIPv4s(env)
	out = append(out, parseNMConnectionStaticIPv4s(env)...)
	return out
}

func (ArchProfile) FirewallConfigFiles() []FirewallWatch {
	return []FirewallWatch{
		{File: "/etc/nftables.conf", Units: []string{"nftables.service"}},
		{File: "/etc/iptables/iptables.rules", Units: []string{"iptables.service"}},
	}
}

func (ArchProfile) SSHServiceUnits() []string {
	return []string{"sshd.service"}
}

func (ArchProfile) PostgresConfigGlobs() []string {
	return []string{
		"/var/lib/postgres/data/postgresql.conf",
		"/var/lib/postgres/data/postgresql.auto.conf",
	}
}

func (ArchProfile) MySQLConfigPaths() ([]string, []string) {
	return []string{"/etc/my.cnf"}, []string{"/etc/my.cnf.d/*.cnf"}
}
