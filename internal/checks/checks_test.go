package checks

import (
	"strings"
	"testing"

	"github.com/canireboot/rebootcheck/internal/model"
	"github.com/canireboot/rebootcheck/internal/sys"
)

func hasFindingID(findings []model.Finding, id string) bool {
	for _, f := range findings {
		if f.ID == id {
			return true
		}
	}
	return false
}

func TestCheckFstabDetectsMissingDeviceAndRiskyNFS(t *testing.T) {
	env := sys.NewMockEnv()
	env.Dirs["/dev/disk/by-uuid"] = []string{"1111-aaaa"}
	env.Files["/dev/disk/by-uuid/1111-aaaa"] = ""
	env.Files["/etc/fstab"] = `
# Root mount
UUID=1111-aaaa / ext4 errors=remount-ro 0 1
# Stale removed backup disk without nofail
UUID=9999-dead /mnt/backup ext4 defaults 0 2
# NFS mount without nofail or _netdev
10.0.0.5:/export/data /mnt/nas nfs defaults 0 0
`
	findings, _ := CheckFstab(env, model.HostInfo{})
	if !hasFindingID(findings, "FS-003") {
		t.Fatalf("expected FS-003 critical missing device, got %+v", findings)
	}
	if !hasFindingID(findings, "FS-005") {
		t.Fatalf("expected FS-005 high risky NFS mount, got %+v", findings)
	}
}

func TestCheckActiveMountsDetectsReadOnlyAndUnpersisted(t *testing.T) {
	env := sys.NewMockEnv()
	env.Files["/etc/fstab"] = "UUID=abc / ext4 defaults 0 1\n"
	env.Files["/proc/mounts"] = `
/dev/nvme0n1p2 / ext4 ro,relatime 0 0
/dev/sdb1 /mnt/tempdata ext4 rw,relatime 0 0
`
	findings, _ := CheckActiveMounts(env, model.HostInfo{})
	if !hasFindingID(findings, "FS-006") {
		t.Fatalf("expected FS-006 read-only filesystem, got %+v", findings)
	}
	if !hasFindingID(findings, "FS-007") {
		t.Fatalf("expected FS-007 unpersisted manual mount, got %+v", findings)
	}
}

func TestCheckBootIntegrityMissingInitramfsAndEmptyGrub(t *testing.T) {
	env := sys.NewMockEnv()
	env.Kernel = "6.8.12-2-pve"
	env.Dirs["/boot"] = []string{"vmlinuz-6.8.12-2-pve", "initrd.img-6.8.12-2-pve", "vmlinuz-6.8.12-4-pve"}
	env.Files["/boot/grub/grub.cfg"] = "   \n"
	env.Dirs["/lib/modules"] = []string{"6.8.12-4-pve"}

	findings, _ := CheckBootIntegrity(env, model.HostInfo{Kernel: env.Kernel})
	if !hasFindingID(findings, "BOOT-001") {
		t.Fatalf("expected BOOT-001 missing initramfs, got %+v", findings)
	}
	if !hasFindingID(findings, "BOOT-003") {
		t.Fatalf("expected BOOT-003 missing running kernel modules dir, got %+v", findings)
	}
	if !hasFindingID(findings, "BOOT-004") {
		t.Fatalf("expected BOOT-004 empty grub.cfg, got %+v", findings)
	}
}

func TestCheckStorageRAIDZFSAndLUKS(t *testing.T) {
	env := sys.NewMockEnv()
	env.Files["/proc/mdstat"] = `Personalities : [raid1]
md0 : active raid1 sda1[0] sdb1[2](F)
      1048576 blocks super 1.2 [2/1] [U_]
      [==>..................]  recovery = 12.4% (130048/1048576) finish=2.1min speed=45000K/sec
`
	env.Binaries["zpool"] = "/usr/sbin/zpool"
	env.Commands["zpool status"] = sys.CmdResult{
		ExitCode: 0,
		Stdout: `  pool: rpool
 state: DEGRADED
  scan: resilver in progress since Tue Dec 22 21:00:00 2026
`,
	}
	env.Files["/etc/crypttab"] = "nvme0n1p3_crypt UUID=dead-beef none luks,discard\n"

	findings, _ := CheckStorageHealth(env, model.HostInfo{})
	for _, want := range []string{"STOR-001", "STOR-002", "STOR-003", "STOR-004", "STOR-005"} {
		if !hasFindingID(findings, want) {
			t.Fatalf("expected finding %s, got %+v", want, findings)
		}
	}
}

func TestCheckProxmoxQuorumLossGuestsAndCeph(t *testing.T) {
	env := sys.NewMockEnv()
	env.Dirs["/etc/pve"] = []string{"corosync.conf"}
	env.Files["/etc/ceph/ceph.conf"] = "[global]\n"
	env.Binaries["pvecm"] = "/usr/bin/pvecm"
	env.Binaries["qm"] = "/usr/sbin/qm"
	env.Binaries["pct"] = "/usr/sbin/pct"
	env.Binaries["ceph"] = "/usr/bin/ceph"

	env.Commands["pvecm status"] = sys.CmdResult{
		ExitCode: 0,
		Stdout: `Cluster information
Quorum information
Expected votes:   3
Total votes:      2
Quorum:           2
Quorate:          Yes
`,
	}
	env.Commands["qm list"] = sys.CmdResult{
		ExitCode: 0,
		Stdout: `      VMID NAME                 STATUS     MEM(MB)    BOOTDISK(GB) PID
       100 postgres-prod        running    16384            120.00 1234
       101 dev-sandbox          running     4096             32.00 2345
`,
	}
	env.Files["/etc/pve/qemu-server/100.conf"] = "cores: 4\nonboot: 1\n"
	env.Files["/etc/pve/qemu-server/101.conf"] = "cores: 2\n"
	env.Commands["pct list"] = sys.CmdResult{
		ExitCode: 0,
		Stdout: `VMID       Status     Lock         Name
200        running                 reverse-proxy
`,
	}
	env.Files["/etc/pve/lxc/200.conf"] = "hostname: reverse-proxy\n"
	env.Commands["ceph health detail"] = sys.CmdResult{
		ExitCode: 0,
		Stdout:   "HEALTH_OK\n",
	}

	findings, _ := CheckVirtAndProxmox(env, model.HostInfo{IsProxmox: true})
	for _, want := range []string{"PVE-002", "PVE-003", "PVE-004", "PVE-006"} {
		if !hasFindingID(findings, want) {
			t.Fatalf("expected Proxmox finding %s, got %+v", want, findings)
		}
	}
}

func TestCheckNetworkSSHAndProxmoxPendingInterfaces(t *testing.T) {
	env := sys.NewMockEnv()
	env.Root = true
	env.Binaries["sshd"] = "/usr/sbin/sshd"
	env.Binaries["systemctl"] = "/usr/bin/systemctl"
	env.Commands["sshd -t"] = sys.CmdResult{ExitCode: 255, Stderr: "/etc/ssh/sshd_config line 42: Bad configuration option: PermitRootLoginn"}
	env.Commands["systemctl is-active ssh.service"] = sys.CmdResult{ExitCode: 0, Stdout: "active\n"}
	env.Commands["systemctl is-enabled ssh.service"] = sys.CmdResult{ExitCode: 1, Stdout: "disabled\n"}
	env.Files["/etc/network/interfaces.new"] = "auto vmbr0\n"

	findings, _ := CheckNetworkAndSSH(env, model.HostInfo{IsRoot: true})
	for _, want := range []string{"NET-001", "NET-003", "NET-004"} {
		if !hasFindingID(findings, want) {
			t.Fatalf("expected network finding %s, got %+v", want, findings)
		}
	}
}

func TestCheckSystemdAndActivePackageManager(t *testing.T) {
	env := sys.NewMockEnv()
	env.Dirs["/proc"] = []string{"1", "4412"}
	env.Files["/proc/1/comm"] = "systemd\n"
	env.Files["/proc/4412/comm"] = "dpkg\n"
	env.Binaries["systemctl"] = "/usr/bin/systemctl"
	env.Commands["systemctl --failed --no-legend --plain --no-pager"] = sys.CmdResult{
		ExitCode: 0,
		Stdout:   "backup-sync.service loaded failed failed Nightly Sync\n",
	}
	env.Commands["systemctl list-units --type=service --state=running --no-legend --plain --no-pager"] = sys.CmdResult{
		ExitCode: 0,
		Stdout:   "nginx.service loaded active running A high performance web server\n",
	}
	env.Commands["systemctl list-unit-files --type=service --no-legend --plain --no-pager"] = sys.CmdResult{
		ExitCode: 0,
		Stdout:   "nginx.service disabled enabled\n",
	}
	env.Commands["systemctl show --property=NeedDaemonReload --value -- nginx.service"] = sys.CmdResult{
		ExitCode: 0,
		Stdout:   "yes\n",
	}

	findings, _ := CheckSystemdAndLocks(env, model.HostInfo{})
	for _, want := range []string{"SVC-001", "SVC-003", "SVC-004", "SVC-005"} {
		if !hasFindingID(findings, want) {
			t.Fatalf("expected service finding %s, got %+v", want, findings)
		}
	}
}

func TestRunAllVerdictDoNotReboot(t *testing.T) {
	env := sys.NewMockEnv()
	env.Files["/etc/os-release"] = `PRETTY_NAME="Proxmox VE 8.3"`
	env.Files["/proc/uptime"] = "864000.00 10000.00"
	env.Dirs["/dev/disk/by-uuid"] = []string{"ok-root"}
	env.Files["/dev/disk/by-uuid/ok-root"] = ""
	env.Files["/etc/fstab"] = "UUID=missing-disk /data ext4 defaults 0 2\n"

	rep := RunAll(env, Options{ToolVersion: "0.1.0"})
	if rep.Summary.Verdict != model.VerdictDoNotReboot {
		t.Fatalf("expected DO_NOT_REBOOT, got %s (score=%d)", rep.Summary.Verdict, rep.Summary.RiskScore)
	}
	if rep.Summary.CriticalCount < 1 {
		t.Fatalf("expected at least 1 critical finding, got %d", rep.Summary.CriticalCount)
	}
}

func TestSVC001IgnoresIdleUnattendedUpgradeShutdownDaemon(t *testing.T) {
	// Idle Debian/Ubuntu unattended-upgrades.service daemon must NOT trigger SVC-001.
	env := sys.NewMockEnv()
	env.Dirs["/proc"] = []string{"1", "712"}
	env.Files["/proc/1/comm"] = "systemd\n"
	env.Files["/proc/712/comm"] = "unattended-upgr\n"
	env.Files["/proc/712/cmdline"] = "/usr/bin/python3\x00/usr/share/unattended-upgrades/unattended-upgrade-shutdown\x00--wait-for-signal\x00"

	findings, _ := CheckSystemdAndLocks(env, model.HostInfo{OSID: "debian", DistroFamily: "debian"})
	if hasFindingID(findings, "SVC-001") {
		t.Fatalf("expected NO SVC-001 for idle unattended-upgrade-shutdown daemon, got %+v", findings)
	}

	// Real active unattended-upgrade run MUST still trigger SVC-001.
	env.Dirs["/proc"] = []string{"1", "712", "845"}
	env.Files["/proc/845/comm"] = "unattended-upgr\n"
	env.Files["/proc/845/cmdline"] = "/usr/bin/python3\x00/usr/bin/unattended-upgrade\x00"

	activeFindings, _ := CheckSystemdAndLocks(env, model.HostInfo{OSID: "debian", DistroFamily: "debian"})
	if !hasFindingID(activeFindings, "SVC-001") {
		t.Fatalf("expected SVC-001 for active unattended-upgrade process, got %+v", activeFindings)
	}
}

func TestSVC001WaitingAptCheckReportsProcessWithoutClaimingUpgrade(t *testing.T) {
	env := sys.NewMockEnv()
	env.Dirs["/proc"] = []string{"4412"}
	env.Files["/proc/4412/comm"] = "apt-get\n"
	env.Files["/proc/4412/cmdline"] = "apt-get\x00-o\x00DPkg::Lock::Timeout=180\x00check\x00"

	findings, _ := CheckSystemdAndLocks(env, model.HostInfo{OSID: "debian", DistroFamily: "debian"})
	for _, f := range findings {
		if f.ID == "SVC-001" {
			if f.Severity != model.SeverityCritical || !strings.Contains(f.Evidence, "apt-get") {
				t.Fatalf("expected critical package process evidence, got %+v", f)
			}
			if !strings.Contains(strings.ToLower(f.Title), "process") || strings.Contains(strings.ToLower(f.Title), "upgrade") {
				t.Fatalf("a waiting apt-get check does not establish an upgrade: %q", f.Title)
			}
			return
		}
	}
	t.Fatal("missing SVC-001 for a waiting apt-get process")
}

func TestSVC001OnlyExcludesConfirmedZombies(t *testing.T) {
	env := sys.NewMockEnv()
	env.Dirs["/proc"] = []string{"4412"}
	env.Files["/proc/4412/comm"] = "apt-get\n"
	for _, tc := range []struct {
		status string
		want   bool
	}{
		{"Name:\tapt-get\nState:\tZ (zombie)\n", false},
		{"Name:\tapt-get\nState:\tS (sleeping)\n", true},
		{"State:\tZZ\n", true},
		{"Name:\tZ\n", true},
	} {
		env.Files["/proc/4412/status"] = tc.status
		findings, _ := CheckSystemdAndLocks(env, model.HostInfo{OSID: "debian", DistroFamily: "debian"})
		if hasFindingID(findings, "SVC-001") != tc.want {
			t.Errorf("unexpected package activity for %q: %+v", tc.status, findings)
		}
	}
}
