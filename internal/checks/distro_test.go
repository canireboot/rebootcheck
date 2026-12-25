package checks

import (
	"testing"
	"time"

	"github.com/canireboot/rebootcheck/internal/model"
	"github.com/canireboot/rebootcheck/internal/sys"
)

func TestRHELRockyAlmaFullSupport(t *testing.T) {
	tOld := time.Unix(1700000000, 0)
	tNew := time.Unix(1700005000, 0)

	env := sys.NewMockEnv()
	env.Kernel = "5.14.0-427.el9.x86_64"
	env.Dirs["/boot"] = []string{"vmlinuz-5.14.0-427.el9.x86_64", "initramfs-5.14.0-427.el9.x86_64.img"}
	env.Files["/boot/vmlinuz-5.14.0-427.el9.x86_64"] = "bin"
	env.Files["/boot/initramfs-5.14.0-427.el9.x86_64.img"] = "img"
	env.ModTimes["/boot/initramfs-5.14.0-427.el9.x86_64.img"] = tOld

	// Empty Rocky EFI grub.cfg + broken BLS entry + stale dracut config + needs-restarting
	env.Files["/boot/efi/EFI/rocky/grub.cfg"] = ""
	env.Dirs["/boot/loader/entries"] = []string{"rocky-9.conf"}
	env.Files["/boot/loader/entries/rocky-9.conf"] = "title Rocky Linux 9\nlinux /vmlinuz-5.14.0-427.el9.x86_64\ninitrd /initramfs-5.14.0-999-missing.img\n"
	env.Files["/etc/dracut.conf.d/99-vfio.conf"] = "add_drivers+=\" vfio \"\n"
	env.ModTimes["/etc/dracut.conf.d/99-vfio.conf"] = tNew
	env.Binaries["needs-restarting"] = "/usr/bin/needs-restarting"
	env.Commands["needs-restarting -r"] = sys.CmdResult{
		ExitCode: 1,
		Stdout:   "Core libraries or services have been updated since boot-up:\n  * kernel\nReboot is required.\n",
	}

	bootFindings, _ := CheckBootIntegrity(env, InspectHost(env))
	for _, id := range []string{"BOOT-004", "BOOT-004B", "BOOT-005", "BOOT-008"} {
		if !hasFindingID(bootFindings, id) {
			t.Errorf("RHEL/Rocky boot: expected %s, got: %+v", id, bootFindings)
		}
	}

	// NetworkManager .nmconnection + firewalld SSH lockout drift
	env.Binaries["ip"] = "/usr/sbin/ip"
	env.Commands["ip -4 -o addr show"] = sys.CmdResult{
		Stdout: "2: ens192 inet 10.10.0.5/24 brd 10.10.0.255 scope global ens192\n",
	}
	env.Files["/etc/NetworkManager/system-connections/ens192.nmconnection"] = `[connection]
id=ens192
type=ethernet

[ipv4]
method=manual
address1=10.10.0.99/24,10.10.0.1
`
	env.Binaries["firewall-cmd"] = "/usr/bin/firewall-cmd"
	env.Commands["firewall-cmd --list-all"] = sys.CmdResult{
		Stdout: "public (active)\n  services: cockpit dhcpv6-client ssh\n  ports: 8080/tcp\n",
	}
	env.Commands["firewall-cmd --permanent --list-all"] = sys.CmdResult{
		Stdout: "public\n  services: cockpit dhcpv6-client\n  ports: \n",
	}

	driftFindings, _ := CheckConfigDrift(env, InspectHost(env))
	if !hasFindingID(driftFindings, "DRIFT-002") {
		t.Errorf("expected DRIFT-002 for NetworkManager .nmconnection static IP drift, got: %+v", driftFindings)
	}
	if !hasFindingID(driftFindings, "DRIFT-002C") {
		t.Errorf("expected DRIFT-002C for firewalld SSH permanent lockout drift, got: %+v", driftFindings)
	}
	for _, f := range driftFindings {
		if f.ID == "DRIFT-002C" && f.Severity != model.SeverityCritical {
			t.Errorf("expected DRIFT-002C CRITICAL when permanent drops ssh, got %s", f.Severity)
		}
	}
}

func TestOpenSUSEAndArchLinuxFullSupport(t *testing.T) {
	tOld := time.Unix(1700000000, 0)
	tNew := time.Unix(1700005000, 0)

	// 1. Arch Linux: vmlinuz-linux + initramfs-linux.img MUST NOT trigger false-positive BOOT-002!
	arch := sys.NewMockEnv()
	arch.Kernel = "6.12.6-arch1-1"
	arch.Dirs["/boot"] = []string{"vmlinuz-linux", "initramfs-linux.img"}
	arch.Files["/boot/vmlinuz-linux"] = "kernel"
	arch.Files["/boot/initramfs-linux.img"] = "initrd"
	arch.ModTimes["/boot/initramfs-linux.img"] = tOld
	arch.Dirs["/boot/loader/entries"] = []string{"arch.conf"}
	arch.Files["/boot/loader/entries/arch.conf"] = "title Arch Linux\nlinux /vmlinuz-linux\ninitrd /initramfs-linux.img\n"
	arch.Files["/etc/mkinitcpio.conf"] = "HOOKS=(base udev autodetect block encrypt filesystems)\n"
	arch.ModTimes["/etc/mkinitcpio.conf"] = tNew

	archBoot, _ := CheckBootIntegrity(arch, InspectHost(arch))
	if hasFindingID(archBoot, "BOOT-002") {
		t.Errorf("Arch vmlinuz-linux should NOT trigger false-positive BOOT-002, got: %+v", archBoot)
	}
	if !hasFindingID(archBoot, "BOOT-008") {
		t.Errorf("Arch edited mkinitcpio.conf should trigger BOOT-008, got: %+v", archBoot)
	}

	// Arch systemd-networkd static IP drift
	arch.Binaries["ip"] = "/usr/bin/ip"
	arch.Commands["ip -4 -o addr show"] = sys.CmdResult{
		Stdout: "2: enp1s0 inet 192.168.50.10/24 scope global enp1s0\n",
	}
	arch.Files["/etc/systemd/network/20-wired.network"] = "[Match]\nName=enp1s0\n\n[Network]\nAddress=192.168.50.99/24\n"
	archDrift, _ := CheckConfigDrift(arch, InspectHost(arch))
	if !hasFindingID(archDrift, "DRIFT-002") {
		t.Errorf("Arch systemd-networkd static IP drift should trigger DRIFT-002, got: %+v", archDrift)
	}

	// 2. openSUSE / SLES: /run/reboot-needed, /boot/initrd-* stale check, /var/run/zypp.pid, wicked ifcfg
	suse := sys.NewMockEnv()
	suse.Kernel = "6.4.0-150600-default"
	suse.Dirs["/boot"] = []string{"vmlinuz-6.4.0-150600-default", "initrd-6.4.0-150600-default"}
	suse.Files["/boot/vmlinuz-6.4.0-150600-default"] = "k"
	suse.Files["/boot/initrd-6.4.0-150600-default"] = "i"
	suse.ModTimes["/boot/initrd-6.4.0-150600-default"] = tOld
	suse.Files["/run/reboot-needed"] = "1\n"
	suse.Files["/etc/dracut.conf"] = "omit_dracutmodules+=\"\"\n"
	suse.ModTimes["/etc/dracut.conf"] = tNew
	suse.Files["/var/run/zypp.pid"] = "1234\n"
	suse.Binaries["ip"] = "/usr/sbin/ip"
	suse.Commands["ip -4 -o addr show"] = sys.CmdResult{
		Stdout: "2: eth0 inet 172.16.0.5/24 scope global eth0\n",
	}
	suse.Files["/etc/sysconfig/network/ifcfg-eth0"] = "BOOTPROTO='static'\nSTARTMODE='auto'\nIPADDR='172.16.0.88/24'\n"

	suseBoot, _ := CheckBootIntegrity(suse, InspectHost(suse))
	if !hasFindingID(suseBoot, "BOOT-005") || !hasFindingID(suseBoot, "BOOT-008") {
		t.Errorf("openSUSE boot: expected BOOT-005 and BOOT-008, got: %+v", suseBoot)
	}
	suseSvc, _ := CheckSystemdAndLocks(suse, InspectHost(suse))
	if !hasFindingID(suseSvc, "SVC-002") {
		t.Errorf("openSUSE zypp.pid should trigger SVC-002, got: %+v", suseSvc)
	}
	suseDrift, _ := CheckConfigDrift(suse, InspectHost(suse))
	if !hasFindingID(suseDrift, "DRIFT-002") {
		t.Errorf("openSUSE ifcfg-eth0 static IP drift should trigger DRIFT-002, got: %+v", suseDrift)
	}
}

func TestDistroRoutingIsolation(t *testing.T) {
	cases := []struct {
		name       string
		osRelease  string
		isProxmox  bool
		wantFamily string
	}{
		{"Ubuntu", "ID=ubuntu\nID_LIKE=debian\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\n", false, "debian"},
		{"Proxmox", "ID=debian\nPRETTY_NAME=\"Debian GNU/Linux 12\"\n", true, "proxmox"},
		{"Rocky9", "ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nPRETTY_NAME=\"Rocky Linux 9.9\"\n", false, "rhel"},
		{"openSUSE", "ID=\"opensuse-leap\"\nID_LIKE=\"suse opensuse\"\nPRETTY_NAME=\"openSUSE Leap 15.6\"\n", false, "suse"},
		{"Arch", "ID=arch\nPRETTY_NAME=\"Arch Linux\"\n", false, "arch"},
		{"Unknown", "", false, "unknown"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := sys.NewMockEnv()
			if tc.osRelease != "" {
				env.Files["/etc/os-release"] = tc.osRelease
			}
			if tc.isProxmox {
				env.Dirs["/etc/pve"] = []string{"corosync.conf"}
			}
			host := InspectHost(env)
			if host.DistroFamily != tc.wantFamily {
				t.Fatalf("got DistroFamily=%q, want %q", host.DistroFamily, tc.wantFamily)
			}
		})
	}
}
