package checks

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/canireboot/rebootcheck/internal/model"
	"github.com/canireboot/rebootcheck/internal/output"
	"github.com/canireboot/rebootcheck/internal/sys"
)

// readErrEnv wraps MockEnv to simulate permission-denied errors on specific files
// that exist on disk (e.g. /etc/crypttab readable only by root).
type readErrEnv struct {
	*sys.MockEnv
	readErrors map[string]error
}

func (e *readErrEnv) ReadFile(path string) ([]byte, error) {
	if err, ok := e.readErrors[path]; ok {
		return nil, err
	}
	return e.MockEnv.ReadFile(path)
}

func (e *readErrEnv) FileExists(path string) bool {
	if _, ok := e.readErrors[path]; ok {
		return true
	}
	return e.MockEnv.FileExists(path)
}

// newHealthyLinuxEnv creates a realistic, clean Linux host fixture (Debian 12, Ubuntu 24.04, or Rocky 9)
// where every required check runs to completion and returns zero issues and zero skipped checks.
func newHealthyLinuxEnv(osID, prettyName, kernel string) *sys.MockEnv {
	bootUnix := int64(1700000000)
	env := sys.NewMockEnv()
	env.Host = osID + "-clean-01"
	env.Kernel = kernel
	env.Root = true

	env.Files["/etc/os-release"] = fmt.Sprintf("ID=%s\nPRETTY_NAME=%q\n", osID, prettyName)
	env.Files["/proc/uptime"] = "86400.00 172800.00\n"
	env.Files["/proc/sys/kernel/random/boot_id"] = "11111111-2222-3333-4444-555555555555\n"
	env.Files["/proc/stat"] = fmt.Sprintf("cpu 0 0 0\nbtime %d\n", bootUnix)
	env.Files["/proc/meminfo"] = "MemTotal:       16777216 kB\nDirty:               128 kB\nWriteback:             0 kB\n"

	// Healthy /etc/fstab, device inventory, active mounts, and disk headroom
	env.Dirs["/dev/disk/by-uuid"] = []string{"root-uuid-1111"}
	env.Files["/dev/disk/by-uuid/root-uuid-1111"] = ""
	env.Files["/etc/fstab"] = "UUID=root-uuid-1111 / ext4 errors=remount-ro 0 1\n"
	env.Files["/proc/self/mountinfo"] = "24 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n"
	env.Stats["/"] = sys.FSStat{TotalBytes: 100 << 30, FreeBytes: 60 << 30, AvailBytes: 55 << 30, TotalInodes: 1000000, FreeInodes: 800000}
	env.Stats["/boot"] = sys.FSStat{TotalBytes: 1 << 30, FreeBytes: 600 << 20, AvailBytes: 550 << 20, TotalInodes: 65536, FreeInodes: 60000}
	env.Stats["/var"] = sys.FSStat{TotalBytes: 50 << 30, FreeBytes: 35 << 30, AvailBytes: 32 << 30, TotalInodes: 500000, FreeInodes: 450000}

	// Healthy /boot and /lib/modules
	initrdName := "initrd.img-" + kernel
	if osID == "rocky" {
		initrdName = "initramfs-" + kernel + ".img"
	}
	env.Dirs["/boot"] = []string{"vmlinuz-" + kernel, initrdName}
	env.Files["/boot/"+initrdName] = "initramfs-bytes"
	env.ModTimes["/boot/"+initrdName] = time.Unix(bootUnix-100, 0)
	env.Files["/boot/grub/grub.cfg"] = "menuentry 'Linux' { linux /vmlinuz }\n"
	env.ModTimes["/boot/grub/grub.cfg"] = time.Unix(bootUnix-100, 0)
	env.Dirs["/lib/modules"] = []string{kernel}
	env.Dirs["/lib/modules/"+kernel] = []string{"modules.dep"}

	// Healthy systemd, sshd, ss, ip
	sshUnit := "ssh.service"
	if osID == "rocky" {
		sshUnit = "sshd.service"
	}
	env.Binaries["systemctl"] = "/usr/bin/systemctl"
	env.Binaries["sshd"] = "/usr/sbin/sshd"
	env.Binaries["ss"] = "/usr/sbin/ss"
	env.Binaries["ip"] = "/usr/sbin/ip"

	env.Binaries["who"] = "/usr/bin/who"
	env.Commands["who"] = sys.CmdResult{}
	env.Dirs["/proc"] = []string{"100"}
	env.Files["/proc/100/comm"] = "sshd\n"
	env.Files["/proc/100/stat"] = makeProcStat(100, "sshd", 1, 500)
	env.Files["/etc/ssh/sshd_config"] = "Port 22\nPermitRootLogin prohibit-password\n"
	env.ModTimes["/etc/ssh/sshd_config"] = time.Unix(bootUnix-500, 0)

	env.Commands["sshd -t"] = sys.CmdResult{ExitCode: 0}
	env.Commands["sshd -T"] = sys.CmdResult{ExitCode: 0, Stdout: "port 22\nlistenaddress 0.0.0.0:22\n"}
	env.Commands["ss -tlnp"] = sys.CmdResult{
		ExitCode: 0,
		Stdout:   "State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\nLISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=100,fd=3))\n",
	}
	env.Commands["ip -4 -o addr show"] = sys.CmdResult{
		ExitCode: 0,
		Stdout:   "1: lo    inet 127.0.0.1/8 scope host lo\n2: eth0  inet 10.0.1.50/24 brd 10.0.1.255 scope global eth0\n",
	}
	env.Commands["systemctl is-active "+sshUnit] = sys.CmdResult{ExitCode: 0, Stdout: "active\n"}
	env.Commands["systemctl is-enabled "+sshUnit] = sys.CmdResult{ExitCode: 0, Stdout: "enabled\n"}
	env.Commands["systemctl --failed --no-legend --plain --no-pager"] = sys.CmdResult{ExitCode: 0, Stdout: ""}
	env.Commands["systemctl list-units --type=service --state=running --no-legend --plain --no-pager"] = sys.CmdResult{
		ExitCode: 0,
		Stdout:   sshUnit + " loaded active running OpenBSD Secure Shell server\n",
	}
	env.Commands["systemctl list-unit-files --type=service --no-legend --plain --no-pager"] = sys.CmdResult{
		ExitCode: 0,
		Stdout:   sshUnit + " enabled enabled\n",
	}
	env.Commands["systemctl show --property=NeedDaemonReload --value -- "+sshUnit] = sys.CmdResult{
		ExitCode: 0,
		Stdout:   "no\n",
	}
	env.Commands["systemctl show -p StateChangeTimestamp --value "+sshUnit] = sys.CmdResult{
		ExitCode: 0,
		Stdout:   fmt.Sprintf("@%d\n", bootUnix+5),
	}

	return env
}

// newHealthyProxmoxCephEnv constructs a clean 3-node Proxmox VE 8.2 + Ceph host
// where Corosync quorum (3/3), Ceph MON quorum (3/3), noout flag, combined OSD ok-to-stop,
// and HA manager are all healthy and zero guests remain on the node.
func newHealthyProxmoxCephEnv() *sys.MockEnv {
	env := newHealthyLinuxEnv("debian", "Debian GNU/Linux 12 (bookworm)", "6.8.12-4-pve")
	env.Host = "pve-02"

	env.Dirs["/etc/pve"] = []string{"corosync.conf", "datacenter.cfg"}
	env.Files["/etc/pve/corosync.conf"] = "totem { cluster_name: prod }\n"
	env.Files["/etc/pve/datacenter.cfg"] = "ha: shutdown_policy=migrate\n"
	env.Files["/etc/ceph/ceph.conf"] = "[global]\n"

	env.Binaries["pveversion"] = "/usr/bin/pveversion"
	env.Binaries["pvecm"] = "/usr/bin/pvecm"
	env.Binaries["qm"] = "/usr/sbin/qm"
	env.Binaries["pct"] = "/usr/sbin/pct"
	env.Binaries["ha-manager"] = "/usr/sbin/ha-manager"
	env.Binaries["ceph"] = "/usr/bin/ceph"

	env.Commands["pveversion"] = sys.CmdResult{Stdout: "pve-manager/8.2.4/faa83925c9641325 (running kernel: 6.8.12-4-pve)\n"}
	env.Commands["pvecm status"] = sys.CmdResult{
		Stdout: "Nodes: 3\nExpected votes: 3\nTotal votes: 3\nQuorum: 2\nQuorate: Yes\n0x00000001 1 10.0.0.1\n0x00000002 1 10.0.0.2 (local)\n0x00000003 1 10.0.0.3\n",
	}
	env.Commands["qm list"] = sys.CmdResult{Stdout: "      VMID NAME STATUS MEM(MB)\n"}
	env.Commands["pct list"] = sys.CmdResult{Stdout: "VMID Status Lock Name\n"}
	env.Commands["ha-manager status"] = sys.CmdResult{
		Stdout: "quorum OK\nmaster pve-01 (active, Thu)\nlrm pve-01 (active, Thu)\nlrm pve-02 (active, Thu)\nlrm pve-03 (active, Thu)\n",
	}
	env.Commands["ceph health detail"] = sys.CmdResult{Stdout: "HEALTH_WARN noout flag(s) set\n"}
	env.Commands["ceph -s"] = sys.CmdResult{
		Stdout: "  services:\n    mon: 3 daemons, quorum pve-01,pve-02,pve-03\n    osd: 9 osds: 9 up, 9 in\n  data:\n    pgs: 128 active+clean\n",
	}
	env.Commands["ceph osd tree --format json"] = sys.CmdResult{
		Stdout: `{"nodes":[{"id":-2,"name":"pve-02","type":"host","children":[3,4,5]}]}`,
	}
	env.Commands["ceph osd ok-to-stop 3 4 5"] = sys.CmdResult{
		ExitCode: 0,
		Stdout:   "OSD(s) 3, 4, 5 are ok to stop without reducing availability\n",
	}

	return env
}

func findByID(findings []model.Finding, id string) *model.Finding {
	for i := range findings {
		if findings[i].ID == id {
			return &findings[i]
		}
	}
	return nil
}

func hasSkippedID(skipped []model.SkippedItem, checkID string) bool {
	for _, s := range skipped {
		if s.CheckID == checkID {
			return true
		}
	}
	return false
}

func assertFindingContract(t *testing.T, findings []model.Finding, id string, wantSev model.Severity, evidenceSubstr string) {
	t.Helper()
	f := findByID(findings, id)
	if f == nil {
		t.Fatalf("expected finding %s (%s), got findings=%+v", id, wantSev, findings)
	}
	if f.Severity != wantSev {
		t.Errorf("finding %s severity = %s, want %s", id, f.Severity, wantSev)
	}
	if strings.TrimSpace(f.Evidence) == "" {
		t.Errorf("finding %s must include non-empty Evidence", id)
	}
	if evidenceSubstr != "" && !strings.Contains(strings.ToLower(f.Evidence), strings.ToLower(evidenceSubstr)) {
		t.Errorf("finding %s evidence %q does not contain %q", id, f.Evidence, evidenceSubstr)
	}
	if strings.TrimSpace(f.Remediation) == "" {
		t.Errorf("finding %s must include non-empty Remediation", id)
	}
}

// P1: Clean healthy host false-positive regression suite.
// Healthy hosts must produce SAFE, score 0, zero issues, zero skipped checks.
func TestCleanHealthyHostsNoFalsePositives(t *testing.T) {
	cases := []struct {
		name string
		env  func() *sys.MockEnv
	}{
		{
			name: "Debian12_Clean",
			env: func() *sys.MockEnv {
				return newHealthyLinuxEnv("debian", "Debian GNU/Linux 12 (bookworm)", "6.1.0-28-amd64")
			},
		},
		{
			name: "Ubuntu2404_Clean",
			env:  func() *sys.MockEnv { return newHealthyLinuxEnv("ubuntu", "Ubuntu 24.04.2 LTS", "6.8.0-51-generic") },
		},
		{
			name: "Rocky9_Clean",
			env: func() *sys.MockEnv {
				return newHealthyLinuxEnv("rocky", "Rocky Linux 9.5 (Blue Onyx)", "5.14.0-503.el9.x86_64")
			},
		},
		{
			name: "ProxmoxVE_Ceph_3Node_Clean",
			env:  newHealthyProxmoxCephEnv,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rep := RunAll(tc.env(), Options{ToolVersion: "0.1.0"})
			if rep.Summary.Verdict != model.VerdictSafe {
				t.Fatalf("clean host %s produced false positive verdict=%s score=%d findings=%+v skipped=%+v",
					tc.name, rep.Summary.Verdict, rep.Summary.RiskScore, rep.Findings, rep.SkippedChecks)
			}
			if rep.Summary.RiskScore != 0 {
				t.Errorf("clean host %s risk score = %d, want 0", tc.name, rep.Summary.RiskScore)
			}
			if rep.Summary.CriticalCount != 0 || rep.Summary.HighCount != 0 || rep.Summary.WarnCount != 0 {
				t.Errorf("clean host %s has unexpected issues: crit=%d high=%d warn=%d findings=%+v",
					tc.name, rep.Summary.CriticalCount, rep.Summary.HighCount, rep.Summary.WarnCount, rep.Findings)
			}
			if rep.Summary.SkippedCount != 0 || len(rep.SkippedChecks) != 0 {
				t.Errorf("clean host %s has unexpected skipped checks: count=%d items=%+v",
					tc.name, rep.Summary.SkippedCount, rep.SkippedChecks)
			}
			if rep.Summary.PassCount == 0 {
				t.Errorf("clean host %s expected positive PassCount, got 0", tc.name)
			}
		})
	}
}

// P0: Whenever any required check cannot complete, unconditional SAFE is strictly prohibited.
func TestIncompleteRequiredChecksProhibitSafe(t *testing.T) {
	t.Run("NonRoot_SkipsSSHDAndDrift", func(t *testing.T) {
		env := newHealthyLinuxEnv("ubuntu", "Ubuntu 24.04.2 LTS", "6.8.0-51-generic")
		env.Root = false
		env.Commands["ss -tlnp"] = sys.CmdResult{
			ExitCode: 0,
			Stdout:   "State Recv-Q Send-Q Local Address:Port Peer Address:Port\nLISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n",
		}

		rep := RunAll(env, Options{ToolVersion: "0.1.0"})
		if rep.Summary.Verdict == model.VerdictSafe {
			t.Fatalf("non-root run with skipped sshd -t and drift MUST NOT return SAFE: %+v", rep.Summary)
		}
		if rep.Summary.Verdict != model.VerdictCaution {
			t.Errorf("expected VerdictCaution for non-root incomplete run, got %s", rep.Summary.Verdict)
		}
		if !hasSkippedID(rep.SkippedChecks, "network.sshd") || !hasSkippedID(rep.SkippedChecks, "drift.config_runtime") {
			t.Fatalf("expected skipped checks network.sshd and drift.config_runtime, got %+v", rep.SkippedChecks)
		}
		if rep.Summary.SkippedCount != len(rep.SkippedChecks) {
			t.Errorf("Summary.SkippedCount=%d != len(SkippedChecks)=%d", rep.Summary.SkippedCount, len(rep.SkippedChecks))
		}
		if hasFindingID(rep.Findings, "NET-000") || hasFindingID(rep.Findings, "DRIFT-000") {
			t.Errorf("PASS findings NET-000/DRIFT-000 must be withheld when checks are skipped")
		}

		var txt, md bytes.Buffer
		output.RenderText(&txt, rep, output.TextOptions{Color: false, OnlyIssues: true})
		output.RenderMarkdown(&md, rep, true)
		if !strings.Contains(txt.String(), "INCOMPLETE / SKIPPED CHECKS") || !strings.Contains(txt.String(), "network.sshd") {
			t.Errorf("RenderText must surface skipped checks:\n%s", txt.String())
		}
		if !strings.Contains(md.String(), "## Incomplete / Skipped Checks") || !strings.Contains(md.String(), "network.sshd") {
			t.Errorf("RenderMarkdown must surface skipped checks:\n%s", md.String())
		}
	})

	t.Run("Unreadable_Fstab", func(t *testing.T) {
		env := newHealthyLinuxEnv("debian", "Debian GNU/Linux 12 (bookworm)", "6.1.0-28-amd64")
		delete(env.Files, "/etc/fstab")

		rep := RunAll(env, Options{ToolVersion: "0.1.0"})
		if rep.Summary.Verdict != model.VerdictCaution {
			t.Fatalf("unreadable /etc/fstab must escalate SAFE to CAUTION, got %s", rep.Summary.Verdict)
		}
		if !hasSkippedID(rep.SkippedChecks, "fs.fstab") {
			t.Fatalf("expected fs.fstab in SkippedChecks, got %+v", rep.SkippedChecks)
		}
		if hasFindingID(rep.Findings, "FS-000") {
			t.Errorf("FS-000 PASS must be withheld when /etc/fstab is unreadable")
		}
	})

	t.Run("Unreadable_Mountinfo", func(t *testing.T) {
		env := newHealthyLinuxEnv("debian", "Debian GNU/Linux 12 (bookworm)", "6.1.0-28-amd64")
		delete(env.Files, "/proc/self/mountinfo")
		delete(env.Files, "/proc/mounts")

		rep := RunAll(env, Options{ToolVersion: "0.1.0"})
		if rep.Summary.Verdict != model.VerdictCaution {
			t.Fatalf("unreadable mountinfo must escalate SAFE to CAUTION, got %s", rep.Summary.Verdict)
		}
		if !hasSkippedID(rep.SkippedChecks, "fs.mounts") {
			t.Fatalf("expected fs.mounts in SkippedChecks, got %+v", rep.SkippedChecks)
		}
	})

	t.Run("Unavailable_DeviceInventory", func(t *testing.T) {
		env := newHealthyLinuxEnv("ubuntu", "Ubuntu 24.04.2 LTS", "6.8.0-51-generic")
		delete(env.Dirs, "/dev/disk/by-uuid")
		delete(env.Files, "/dev/disk/by-uuid/root-uuid-1111")

		rep := RunAll(env, Options{ToolVersion: "0.1.0"})
		if rep.Summary.Verdict != model.VerdictCaution {
			t.Fatalf("missing /dev/disk/by-* inventory must escalate SAFE to CAUTION, got %s", rep.Summary.Verdict)
		}
		if !hasSkippedID(rep.SkippedChecks, "fs.fstab.device_inventory") {
			t.Fatalf("expected fs.fstab.device_inventory in SkippedChecks, got %+v", rep.SkippedChecks)
		}
		if hasFindingID(rep.Findings, "FS-000") {
			t.Errorf("FS-000 PASS must be withheld when device inventory is unavailable")
		}
	})

	t.Run("Missing_Systemctl", func(t *testing.T) {
		env := newHealthyLinuxEnv("debian", "Debian GNU/Linux 12 (bookworm)", "6.1.0-28-amd64")
		delete(env.Binaries, "systemctl")

		rep := RunAll(env, Options{ToolVersion: "0.1.0"})
		if rep.Summary.Verdict != model.VerdictCaution {
			t.Fatalf("missing systemctl must escalate SAFE to CAUTION, got %s", rep.Summary.Verdict)
		}
		if !hasSkippedID(rep.SkippedChecks, "services.systemd") {
			t.Fatalf("expected services.systemd in SkippedChecks, got %+v", rep.SkippedChecks)
		}
		if hasFindingID(rep.Findings, "SVC-000") {
			t.Errorf("SVC-000 PASS must be withheld when systemctl is unavailable")
		}
	})

	t.Run("Failing_Systemctl_DBus", func(t *testing.T) {
		env := newHealthyLinuxEnv("ubuntu", "Ubuntu 24.04.2 LTS", "6.8.0-51-generic")
		dbusErr := sys.CmdResult{ExitCode: 1, Stderr: "System has not been booted with systemd as init system (PID 1). Can't operate.\nFailed to connect to bus: Host is down\n"}
		env.Commands["systemctl is-active ssh.service"] = dbusErr
		env.Commands["systemctl --failed --no-legend --plain --no-pager"] = dbusErr
		env.Commands["systemctl list-units --type=service --state=running --no-legend --plain --no-pager"] = dbusErr
		env.Commands["systemctl list-unit-files --type=service --no-legend --plain --no-pager"] = dbusErr

		rep := RunAll(env, Options{ToolVersion: "0.1.0"})
		if rep.Summary.Verdict != model.VerdictCaution {
			t.Fatalf("systemd D-Bus failure must escalate SAFE to CAUTION, got %s", rep.Summary.Verdict)
		}
		for _, wantSkip := range []string{"services.systemd.failed", "services.systemd.units", "network.sshd_unit"} {
			if !hasSkippedID(rep.SkippedChecks, wantSkip) {
				t.Errorf("expected skipped check %s, got %+v", wantSkip, rep.SkippedChecks)
			}
		}
		if hasFindingID(rep.Findings, "SVC-000") || hasFindingID(rep.Findings, "NET-000") {
			t.Errorf("PASS findings SVC-000/NET-000 must be withheld when systemctl fails")
		}
	})

	t.Run("Failing_Zpool_Status", func(t *testing.T) {
		env := newHealthyLinuxEnv("debian", "Debian GNU/Linux 12 (bookworm)", "6.1.0-28-amd64")
		env.Binaries["zpool"] = "/usr/sbin/zpool"
		env.Commands["zpool status"] = sys.CmdResult{ExitCode: 1, Stderr: "Failed to initialize ZFS library: permission denied\n"}

		rep := RunAll(env, Options{ToolVersion: "0.1.0"})
		if rep.Summary.Verdict != model.VerdictCaution {
			t.Fatalf("failing zpool status must escalate SAFE to CAUTION, got %s", rep.Summary.Verdict)
		}
		if !hasSkippedID(rep.SkippedChecks, "storage.zfs") {
			t.Fatalf("expected storage.zfs in SkippedChecks, got %+v", rep.SkippedChecks)
		}
		if hasFindingID(rep.Findings, "STOR-000") {
			t.Errorf("STOR-000 PASS must be withheld when zpool status fails")
		}
	})

	t.Run("Unreadable_Crypttab", func(t *testing.T) {
		base := newHealthyLinuxEnv("debian", "Debian GNU/Linux 12 (bookworm)", "6.1.0-28-amd64")
		env := &readErrEnv{
			MockEnv:    base,
			readErrors: map[string]error{"/etc/crypttab": os.ErrPermission},
		}

		rep := RunAll(env, Options{ToolVersion: "0.1.0"})
		if rep.Summary.Verdict != model.VerdictCaution {
			t.Fatalf("unreadable /etc/crypttab must escalate SAFE to CAUTION, got %s", rep.Summary.Verdict)
		}
		if !hasSkippedID(rep.SkippedChecks, "storage.crypttab") {
			t.Fatalf("expected storage.crypttab in SkippedChecks, got %+v", rep.SkippedChecks)
		}
		if hasFindingID(rep.Findings, "STOR-000") {
			t.Errorf("STOR-000 PASS must be withheld when /etc/crypttab is unreadable")
		}
	})
}

// P0 + P1: False SAFE prevention across all 4 high-impact outage classes
// (SSH lockout, filesystem mount failure, database startup failure, Ceph I/O unavailability)
// with strict Severity, Evidence, and Remediation assertions.
func TestFalseSafePreventionByOutageClass(t *testing.T) {
	t.Run("SSH_Lockout_BrokenSyntax", func(t *testing.T) {
		env := newHealthyLinuxEnv("ubuntu", "Ubuntu 24.04.2 LTS", "6.8.0-51-generic")
		env.Commands["sshd -t"] = sys.CmdResult{ExitCode: 255, Stderr: "/etc/ssh/sshd_config line 14: Bad configuration option: InvalidDirective\n"}

		rep := RunAll(env, Options{ToolVersion: "0.1.0"})
		if rep.Summary.Verdict != model.VerdictDoNotReboot {
			t.Fatalf("expected DO_NOT_REBOOT, got %s", rep.Summary.Verdict)
		}
		assertFindingContract(t, rep.Findings, "NET-001", model.SeverityCritical, "InvalidDirective")
	})

	t.Run("SSH_Lockout_ServiceDisabledOnBoot", func(t *testing.T) {
		env := newHealthyLinuxEnv("debian", "Debian GNU/Linux 12 (bookworm)", "6.1.0-28-amd64")
		env.Commands["systemctl is-enabled ssh.service"] = sys.CmdResult{ExitCode: 1, Stdout: "disabled\n"}

		rep := RunAll(env, Options{ToolVersion: "0.1.0"})
		if rep.Summary.Verdict != model.VerdictDoNotReboot {
			t.Fatalf("expected DO_NOT_REBOOT, got %s", rep.Summary.Verdict)
		}
		assertFindingContract(t, rep.Findings, "NET-003", model.SeverityCritical, "is-enabled = disabled")
	})

	t.Run("SSH_Lockout_PortDriftUnreloaded", func(t *testing.T) {
		env := newHealthyLinuxEnv("ubuntu", "Ubuntu 24.04.2 LTS", "6.8.0-51-generic")
		env.Commands["sshd -T"] = sys.CmdResult{ExitCode: 0, Stdout: "port 2222\nlistenaddress 0.0.0.0:2222\n"}

		rep := RunAll(env, Options{ToolVersion: "0.1.0"})
		if rep.Summary.Verdict != model.VerdictDoNotReboot {
			t.Fatalf("expected DO_NOT_REBOOT for sshd port drift, got %s", rep.Summary.Verdict)
		}
		assertFindingContract(t, rep.Findings, "DRIFT-001", model.SeverityCritical, "2222")
	})

	t.Run("SSH_Lockout_SpecificIPBindRace", func(t *testing.T) {
		env := newHealthyLinuxEnv("debian", "Debian GNU/Linux 12 (bookworm)", "6.1.0-28-amd64")
		env.Files["/proc/sys/net/ipv4/ip_nonlocal_bind"] = "0\n"
		env.Files["/etc/ssh/sshd_config"] = "Port 22\nListenAddress 10.0.1.50\n"
		env.Commands["systemctl show -p After --value ssh.service"] = sys.CmdResult{ExitCode: 0, Stdout: "network.target auditd.service\n"}

		rep := RunAll(env, Options{ToolVersion: "0.1.0"})
		if rep.Summary.Verdict == model.VerdictSafe {
			t.Fatalf("specific-IP sshd bind race MUST NOT return SAFE")
		}
		assertFindingContract(t, rep.Findings, "ORD-001", model.SeverityHigh, "10.0.1.50")
	})

	t.Run("FS_MountFailure_MalformedFstab", func(t *testing.T) {
		env := newHealthyLinuxEnv("ubuntu", "Ubuntu 24.04.2 LTS", "6.8.0-51-generic")
		env.Files["/etc/fstab"] += "UUID=broken-line-only-two-cols /mnt/bad\n"

		rep := RunAll(env, Options{ToolVersion: "0.1.0"})
		if rep.Summary.Verdict != model.VerdictDoNotReboot {
			t.Fatalf("expected DO_NOT_REBOOT for malformed fstab, got %s", rep.Summary.Verdict)
		}
		assertFindingContract(t, rep.Findings, "FS-001", model.SeverityCritical, "broken-line-only-two-cols")
	})

	t.Run("FS_MountFailure_MissingUUIDWithoutNofail", func(t *testing.T) {
		env := newHealthyLinuxEnv("debian", "Debian GNU/Linux 12 (bookworm)", "6.1.0-28-amd64")
		env.Files["/etc/fstab"] += "UUID=dead-beef-9999 /srv/pgdata ext4 defaults 0 2\n"

		rep := RunAll(env, Options{ToolVersion: "0.1.0"})
		if rep.Summary.Verdict != model.VerdictDoNotReboot {
			t.Fatalf("expected DO_NOT_REBOOT for missing fstab UUID, got %s", rep.Summary.Verdict)
		}
		assertFindingContract(t, rep.Findings, "FS-003", model.SeverityCritical, "dead-beef-9999")
	})

	t.Run("FS_MountFailure_NFSMissingNetdev", func(t *testing.T) {
		env := newHealthyLinuxEnv("ubuntu", "Ubuntu 24.04.2 LTS", "6.8.0-51-generic")
		env.Files["/etc/fstab"] += "10.0.1.20:/exports/db /srv/db nfs4 defaults 0 0\n"

		rep := RunAll(env, Options{ToolVersion: "0.1.0"})
		if rep.Summary.Verdict == model.VerdictSafe {
			t.Fatalf("NFS mount missing _netdev MUST NOT return SAFE")
		}
		assertFindingContract(t, rep.Findings, "FS-005", model.SeverityHigh, "/srv/db")
	})

	t.Run("FS_MountFailure_ReadOnlyDegraded", func(t *testing.T) {
		env := newHealthyLinuxEnv("debian", "Debian GNU/Linux 12 (bookworm)", "6.1.0-28-amd64")
		env.Files["/proc/self/mountinfo"] = "24 1 8:1 / / ro,relatime shared:1 - ext4 /dev/sda1 ro\n"

		rep := RunAll(env, Options{ToolVersion: "0.1.0"})
		if rep.Summary.Verdict != model.VerdictDoNotReboot {
			t.Fatalf("expected DO_NOT_REBOOT for read-only rootfs, got %s", rep.Summary.Verdict)
		}
		assertFindingContract(t, rep.Findings, "FS-006", model.SeverityCritical, "/")
	})

	t.Run("FS_MountFailure_UnpersistedActiveMount", func(t *testing.T) {
		env := newHealthyLinuxEnv("ubuntu", "Ubuntu 24.04.2 LTS", "6.8.0-51-generic")
		env.Files["/proc/self/mountinfo"] += "31 24 8:17 / /srv/pgdata rw,relatime shared:2 - ext4 /dev/sdb1 rw\n"

		rep := RunAll(env, Options{ToolVersion: "0.1.0"})
		if rep.Summary.Verdict == model.VerdictSafe {
			t.Fatalf("unpersisted active mount MUST NOT return SAFE")
		}
		assertFindingContract(t, rep.Findings, "FS-007", model.SeverityWarn, "/srv/pgdata")
	})

	t.Run("DB_Failure_PostgreSQLDisabledOnBoot", func(t *testing.T) {
		env := newHealthyLinuxEnv("debian", "Debian GNU/Linux 12 (bookworm)", "6.1.0-28-amd64")
		env.Commands["systemctl list-units --type=service --state=running --no-legend --plain --no-pager"] = sys.CmdResult{
			Stdout: "ssh.service loaded active running OpenBSD Secure Shell\npostgresql.service loaded active running PostgreSQL RDBMS\n",
		}
		env.Commands["systemctl list-unit-files --type=service --no-legend --plain --no-pager"] = sys.CmdResult{
			Stdout: "ssh.service enabled enabled\npostgresql.service disabled enabled\n",
		}

		rep := RunAll(env, Options{ToolVersion: "0.1.0"})
		if rep.Summary.Verdict == model.VerdictSafe {
			t.Fatalf("disabled running postgresql.service MUST NOT return SAFE")
		}
		assertFindingContract(t, rep.Findings, "SVC-004", model.SeverityHigh, "postgresql.service (disabled)")
	})

	t.Run("DB_Failure_PostgreSQLSharedBuffersExceedsRAM", func(t *testing.T) {
		bootUnix := int64(1700000000)
		env := newHealthyLinuxEnv("ubuntu", "Ubuntu 24.04.2 LTS", "6.8.0-51-generic")
		env.Dirs["/proc"] = []string{"100", "300"}
		env.Files["/proc/300/comm"] = "postgres\n"
		env.Files["/proc/300/stat"] = makeProcStat(300, "postgres", 1, 1000)
		env.Files["/etc/postgresql/16/main/postgresql.conf"] = "port = 5432\nshared_buffers = 14GB\n"
		env.ModTimes["/etc/postgresql/16/main/postgresql.conf"] = time.Unix(bootUnix-200, 0)
		env.Commands["ss -tlnp"] = sys.CmdResult{
			Stdout: "LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=100,fd=3))\nLISTEN 0 128 127.0.0.1:5432 0.0.0.0:* users:((\"postgres\",pid=300,fd=5))\n",
		}

		rep := RunAll(env, Options{ToolVersion: "0.1.0"})
		if rep.Summary.Verdict != model.VerdictDoNotReboot {
			t.Fatalf("expected DO_NOT_REBOOT for oversized PostgreSQL shared_buffers, got %s", rep.Summary.Verdict)
		}
		assertFindingContract(t, rep.Findings, "DRIFT-006C", model.SeverityCritical, "14GB")
	})

	t.Run("DB_Failure_MySQLInnoDBPoolExceedsRAM", func(t *testing.T) {
		bootUnix := int64(1700000000)
		env := newHealthyLinuxEnv("debian", "Debian GNU/Linux 12 (bookworm)", "6.1.0-28-amd64")
		env.Dirs["/proc"] = []string{"100", "400"}
		env.Files["/proc/400/comm"] = "mariadbd\n"
		env.Files["/proc/400/stat"] = makeProcStat(400, "mariadbd", 1, 1000)
		env.Files["/etc/mysql/mariadb.conf.d/50-server.cnf"] = "[mysqld]\nport = 3306\ninnodb_buffer_pool_size = 15G\n"
		env.ModTimes["/etc/mysql/mariadb.conf.d/50-server.cnf"] = time.Unix(bootUnix-200, 0)
		env.Commands["ss -tlnp"] = sys.CmdResult{
			Stdout: "LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=100,fd=3))\nLISTEN 0 128 127.0.0.1:3306 0.0.0.0:* users:((\"mariadbd\",pid=400,fd=5))\n",
		}

		rep := RunAll(env, Options{ToolVersion: "0.1.0"})
		if rep.Summary.Verdict != model.VerdictDoNotReboot {
			t.Fatalf("expected DO_NOT_REBOOT for oversized InnoDB buffer pool, got %s", rep.Summary.Verdict)
		}
		assertFindingContract(t, rep.Findings, "DRIFT-006D", model.SeverityCritical, "15G")
	})

	t.Run("DB_Failure_PostgreSQLPortDrift", func(t *testing.T) {
		bootUnix := int64(1700000000)
		env := newHealthyLinuxEnv("ubuntu", "Ubuntu 24.04.2 LTS", "6.8.0-51-generic")
		env.Dirs["/proc"] = []string{"100", "300"}
		env.Files["/proc/300/comm"] = "postgres\n"
		env.Files["/proc/300/stat"] = makeProcStat(300, "postgres", 1, 1000)
		env.Files["/etc/postgresql/16/main/postgresql.conf"] = "port = 5433\nshared_buffers = 2GB\n"
		env.ModTimes["/etc/postgresql/16/main/postgresql.conf"] = time.Unix(bootUnix-200, 0)
		env.Commands["ss -tlnp"] = sys.CmdResult{
			Stdout: "LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=100,fd=3))\nLISTEN 0 128 127.0.0.1:5432 0.0.0.0:* users:((\"postgres\",pid=300,fd=5))\n",
		}

		rep := RunAll(env, Options{ToolVersion: "0.1.0"})
		if rep.Summary.Verdict == model.VerdictSafe {
			t.Fatalf("PostgreSQL port drift MUST NOT return SAFE")
		}
		assertFindingContract(t, rep.Findings, "DRIFT-006", model.SeverityHigh, "5433")
	})

	t.Run("Ceph_IOUnavailable_HealthErrAndInactivePGs", func(t *testing.T) {
		env := newHealthyProxmoxCephEnv()
		env.Commands["ceph health detail"] = sys.CmdResult{Stdout: "HEALTH_ERR 2 pgs inconsistent; noout flag(s) set\n"}
		env.Commands["ceph -s"] = sys.CmdResult{
			Stdout: "  services:\n    mon: 3 daemons, quorum pve-01,pve-02,pve-03\n    osd: 9 osds: 9 up, 9 in\n  data:\n    pgs: 126 active+clean, 2 stale+inactive\n",
		}

		rep := RunAll(env, Options{ToolVersion: "0.1.0"})
		if rep.Summary.Verdict != model.VerdictDoNotReboot {
			t.Fatalf("expected DO_NOT_REBOOT for Ceph HEALTH_ERR + inactive PGs, got %s", rep.Summary.Verdict)
		}
		assertFindingContract(t, rep.Findings, "PVE-005", model.SeverityCritical, "HEALTH_ERR")
		assertFindingContract(t, rep.Findings, "CEPH-004", model.SeverityCritical, "inactive")
	})
}

// P0: Combined PVE Corosync Quorum + Ceph MON + Ceph OSD verification matrix.
// Ensures passing any subset of cluster checks can NEVER mask a blocker or uncertainty in another.
func TestCombinedPVEQuorumCephMONAndOSD(t *testing.T) {
	t.Run("PVEQuorumOK_NooutSet_CombinedOSDStopRefused", func(t *testing.T) {
		env := newHealthyProxmoxCephEnv()
		env.Commands["ceph osd ok-to-stop 3 4 5"] = sys.CmdResult{
			ExitCode: 16,
			Stderr:   "Error EBUSY: unsafe to stop osd(s) at this time (42 PGs are or would become offline)\n",
		}

		rep := RunAll(env, Options{ToolVersion: "0.1.0"})
		if rep.Summary.Verdict != model.VerdictDoNotReboot {
			t.Fatalf("expected DO_NOT_REBOOT when combined OSD ok-to-stop fails despite healthy PVE quorum & noout, got %s", rep.Summary.Verdict)
		}
		assertFindingContract(t, rep.Findings, "CEPH-005", model.SeverityCritical, "42 PGs")
		if hasFindingID(rep.Findings, "PVE-002") || hasFindingID(rep.Findings, "CEPH-003") {
			t.Errorf("unexpected quorum false findings when Corosync 3/3 and MON 3/3 are healthy: %+v", rep.Findings)
		}
	})

	t.Run("PVEQuorumOK_NooutSet_OSDPass_MONQuorumLost", func(t *testing.T) {
		env := newHealthyProxmoxCephEnv()
		// 2 of 3 Ceph MONs online, local host pve-02 IS one of them -> 1/3 remains -> MON quorum loss!
		env.Commands["ceph -s"] = sys.CmdResult{
			Stdout: "  services:\n    mon: 3 daemons, quorum pve-01,pve-02\n    osd: 9 osds: 9 up, 9 in\n  data:\n    pgs: 128 active+clean\n",
		}

		rep := RunAll(env, Options{ToolVersion: "0.1.0"})
		if rep.Summary.Verdict != model.VerdictDoNotReboot {
			t.Fatalf("expected DO_NOT_REBOOT when Ceph MON quorum fails despite healthy PVE quorum & passing ok-to-stop, got %s", rep.Summary.Verdict)
		}
		assertFindingContract(t, rep.Findings, "CEPH-003", model.SeverityCritical, "post-reboot=1")
		if hasFindingID(rep.Findings, "PVE-002") || hasFindingID(rep.Findings, "CEPH-005") {
			t.Errorf("did not expect PVE-002 or CEPH-005 in MON-only quorum failure: %+v", rep.Findings)
		}
	})

	t.Run("PVEQuorumDegraded_CephCompletelyHealthy", func(t *testing.T) {
		env := newHealthyProxmoxCephEnv()
		env.Commands["pvecm status"] = sys.CmdResult{
			Stdout: "Nodes: 2\nExpected votes: 3\nTotal votes: 2\nQuorum: 2\nQuorate: Yes\n0x00000001 1 10.0.0.1\n0x00000002 1 10.0.0.2 (local)\n",
		}

		rep := RunAll(env, Options{ToolVersion: "0.1.0"})
		if rep.Summary.Verdict != model.VerdictDoNotReboot {
			t.Fatalf("expected DO_NOT_REBOOT when PVE quorum fails despite healthy Ceph, got %s", rep.Summary.Verdict)
		}
		assertFindingContract(t, rep.Findings, "PVE-002", model.SeverityCritical, "Total votes=2")
		if hasFindingID(rep.Findings, "CEPH-003") || hasFindingID(rep.Findings, "CEPH-005") {
			t.Errorf("did not expect Ceph findings when Ceph is healthy: %+v", rep.Findings)
		}
	})

	t.Run("PVE_2Node_DecidingQDevice_CephHealthy_NeverSafe", func(t *testing.T) {
		env := newHealthyProxmoxCephEnv()
		env.Files["/etc/pve/corosync.conf"] = "quorum { device { model: net } }\n"
		env.Commands["pvecm status"] = sys.CmdResult{
			Stdout: "Nodes: 2\nExpected votes: 3\nTotal votes: 3\nQuorum: 2\nFlags: Qdevice\nQuorate: Yes\n0x00000001 1 10.0.0.1\n0x00000002 1 10.0.0.2 (local)\n0x00000000 1 Qdevice (A,V,NMW)\n",
		}

		rep := RunAll(env, Options{ToolVersion: "0.1.0"})
		if rep.Summary.Verdict == model.VerdictSafe {
			t.Fatalf("2-node cluster depending on QDevice deciding vote MUST NOT return SAFE")
		}
		if rep.Summary.Verdict != model.VerdictCaution {
			t.Errorf("expected VerdictCaution for active deciding QDevice, got %s", rep.Summary.Verdict)
		}
		assertFindingContract(t, rep.Findings, "CORO-004B", model.SeverityWarn, "WITH QDevice")
	})

	t.Run("PVEQuorumOK_CephTimeout_NeverSafe", func(t *testing.T) {
		env := newHealthyProxmoxCephEnv()
		env.Commands["ceph osd ok-to-stop 3 4 5"] = sys.CmdResult{
			ExitCode: -1,
			Err:      context.DeadlineExceeded,
		}

		rep := RunAll(env, Options{ToolVersion: "0.1.0"})
		if rep.Summary.Verdict == model.VerdictSafe {
			t.Fatalf("Ceph ok-to-stop timeout MUST NOT return SAFE")
		}
		if rep.Summary.Verdict != model.VerdictCaution {
			t.Errorf("expected VerdictCaution on Ceph ok-to-stop timeout, got %s", rep.Summary.Verdict)
		}
		assertFindingContract(t, rep.Findings, "CEPH-006", model.SeverityWarn, "ok-to-stop")
	})

	t.Run("PVE_CompoundBlockers_CorosyncAndMONAndOSDAndNoout", func(t *testing.T) {
		env := newHealthyProxmoxCephEnv()
		env.Commands["pvecm status"] = sys.CmdResult{
			Stdout: "Nodes: 2\nExpected votes: 3\nTotal votes: 2\nQuorum: 2\nQuorate: Yes\n0x00000001 1 10.0.0.1\n0x00000002 1 10.0.0.2 (local)\n",
		}
		env.Commands["ceph health detail"] = sys.CmdResult{Stdout: "HEALTH_OK\n"}
		env.Commands["ceph -s"] = sys.CmdResult{
			Stdout: "  services:\n    mon: 3 daemons, quorum pve-01,pve-02\n    osd: 9 osds: 9 up, 9 in\n  data:\n    pgs: 128 active+clean\n",
		}
		env.Commands["ceph osd ok-to-stop 3 4 5"] = sys.CmdResult{
			ExitCode: 16,
			Stderr:   "Error EBUSY: unsafe to stop osd(s) at this time (42 PGs are or would become offline)\n",
		}

		rep := RunAll(env, Options{ToolVersion: "0.1.0"})
		if rep.Summary.Verdict != model.VerdictDoNotReboot {
			t.Fatalf("expected DO_NOT_REBOOT for compound PVE+Ceph blockers, got %s", rep.Summary.Verdict)
		}
		if rep.Summary.RiskScore != 100 {
			t.Errorf("expected bounded RiskScore=100 for 3 CRITICAL + 1 HIGH findings, got %d", rep.Summary.RiskScore)
		}
		assertFindingContract(t, rep.Findings, "PVE-002", model.SeverityCritical, "Total votes=2")
		assertFindingContract(t, rep.Findings, "CEPH-003", model.SeverityCritical, "post-reboot=1")
		assertFindingContract(t, rep.Findings, "CEPH-005", model.SeverityCritical, "42 PGs")
		assertFindingContract(t, rep.Findings, "PVE-006", model.SeverityHigh, "noout")
	})
}
