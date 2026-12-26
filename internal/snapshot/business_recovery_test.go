package snapshot

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/canireboot/rebootcheck/internal/model"
	"github.com/canireboot/rebootcheck/internal/output"
	"github.com/canireboot/rebootcheck/internal/sys"
)

// newBusinessHostEnv builds a full pre/post-reboot host fixture exercising real Capture()
// across mounts, systemd services, /proc/net/tcp listening ports, Docker, Proxmox guests, and IPs.
func newBusinessHostEnv(bootID, kernel string) *sys.MockEnv {
	env := sys.NewMockEnv()
	env.Host = "prod-app-01"
	env.Kernel = kernel
	env.Root = true

	env.Files["/etc/os-release"] = "ID=ubuntu\nPRETTY_NAME=\"Ubuntu 24.04.2 LTS\"\n"
	env.Files["/proc/sys/kernel/random/boot_id"] = bootID + "\n"
	env.Files["/proc/uptime"] = "86400.00 172800.00\n"
	env.Files["/proc/self/mountinfo"] = strings.Join([]string{
		"24 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw",
		"31 24 8:17 / /var/lib/postgresql rw,relatime shared:2 - ext4 /dev/sdb1 rw",
	}, "\n") + "\n"

	// /proc/net/tcp:
	// 00000000:0016 -> 0.0.0.0:22 (SSH)
	// 0100007F:1538 -> 127.0.0.1:5432 (PostgreSQL)
	// 00000000:1A90 -> 0.0.0.0:6800 (Ceph OSD)
	env.Files["/proc/net/tcp"] = strings.Join([]string{
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
		"   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 10001",
		"   1: 0100007F:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000   105        0 10002",
		"   2: 00000000:1A90 00000000:0000 0A 00000000:00000000 00:00000000 00000000   167        0 10003",
	}, "\n") + "\n"

	env.Dirs["/etc/pve"] = []string{"corosync.conf"}
	env.Binaries["systemctl"] = "/usr/bin/systemctl"
	env.Binaries["docker"] = "/usr/bin/docker"
	env.Binaries["qm"] = "/usr/sbin/qm"
	env.Binaries["pct"] = "/usr/sbin/pct"
	env.Binaries["ip"] = "/usr/sbin/ip"

	env.Commands["systemctl list-units --type=service --state=running --no-legend --plain --no-pager"] = sys.CmdResult{
		Stdout: strings.Join([]string{
			"ssh.service loaded active running OpenBSD Secure Shell server",
			"postgresql.service loaded active running PostgreSQL RDBMS",
			"ceph-osd@3.service loaded active running Ceph object storage daemon osd.3",
		}, "\n") + "\n",
	}
	env.Commands["docker context show"] = sys.CmdResult{Stdout: "default\n"}
	env.Commands["docker ps --format {{.Names}}"] = sys.CmdResult{Stdout: "api-gw\n"}
	env.Commands["docker ps -q"] = sys.CmdResult{Stdout: "cid-api\n"}
	env.Commands["docker inspect --format {{json .}} cid-api"] = sys.CmdResult{
		Stdout: `{"Id":"cid-api","Name":"/api-gw","State":{"Running":true,"Pid":1001},"Mounts":[]}` + "\n",
	}
	env.Commands["qm list"] = sys.CmdResult{
		Stdout: "      VMID NAME      STATUS   MEM(MB)\n       100 prod-db   running  8192\n",
	}
	env.Commands["pct list"] = sys.CmdResult{
		Stdout: "VMID Status Lock Name\n200 running ingress-proxy\n",
	}
	env.Commands["ip -o addr show scope global"] = sys.CmdResult{
		Stdout: "2: eth0    inet 10.0.1.50/24 brd 10.0.1.255 scope global eth0\n",
	}

	return env
}

func TestPostRebootBusinessRecovery(t *testing.T) {
	t.Run("CleanReboot_AllBusinessServicesRecovered", func(t *testing.T) {
		beforeEnv := newBusinessHostEnv("boot-pre-1111", "6.8.0-45-generic")
		baseline := Capture(beforeEnv)

		// Round-trip through Save/Load to verify JSON persistence of all baseline fields.
		snapPath := filepath.Join(t.TempDir(), "pre.json")
		if err := Save(snapPath, baseline); err != nil {
			t.Fatalf("Save snapshot failed: %v", err)
		}
		loaded, err := Load(snapPath)
		if err != nil {
			t.Fatalf("Load snapshot failed: %v", err)
		}

		afterEnv := newBusinessHostEnv("boot-post-2222", "6.8.0-51-generic")
		afterEnv.Files["/proc/uptime"] = "95.00 180.00\n"
		current := Capture(afterEnv)

		diff := Compare(loaded, current)
		if !diff.Passed {
			t.Fatalf("expected clean reboot recovery to pass, got diff=%+v", diff)
		}
		if !diff.RebootDetected {
			t.Errorf("expected RebootDetected=true on boot_id and kernel change")
		}
		if diff.KernelBefore != "6.8.0-45-generic" || diff.KernelAfter != "6.8.0-51-generic" {
			t.Errorf("unexpected kernel transition: %s -> %s", diff.KernelBefore, diff.KernelAfter)
		}

		var out bytes.Buffer
		output.RenderVerifyText(&out, diff, false)
		if !strings.Contains(out.String(), "VERIFIED — ALL BASELINE STATE RECOVERED") {
			t.Errorf("expected success banner in RenderVerifyText:\n%s", out.String())
		}
	})

	t.Run("SSH_Lockout_ServiceAndPortMissing", func(t *testing.T) {
		baseline := Capture(newBusinessHostEnv("boot-pre-1111", "6.8.0-45-generic"))

		afterEnv := newBusinessHostEnv("boot-post-2222", "6.8.0-51-generic")
		afterEnv.Commands["systemctl list-units --type=service --state=running --no-legend --plain --no-pager"] = sys.CmdResult{
			Stdout: "postgresql.service loaded active running PostgreSQL\nceph-osd@3.service loaded active running Ceph OSD\n",
		}
		afterEnv.Files["/proc/net/tcp"] = strings.Join([]string{
			"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
			"   1: 0100007F:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000   105        0 10002",
			"   2: 00000000:1A90 00000000:0000 0A 00000000:00000000 00:00000000 00000000   167        0 10003",
		}, "\n") + "\n"

		diff := Compare(baseline, Capture(afterEnv))
		if diff.Passed {
			t.Fatalf("expected verify failure when ssh.service and port 22 did not recover")
		}
		if !containsString(diff.StoppedServices, "ssh.service") {
			t.Errorf("expected ssh.service in StoppedServices, got %+v", diff.StoppedServices)
		}
		if !containsPort(diff.MissingPorts, 22) {
			t.Errorf("expected port 22 in MissingPorts, got %+v", diff.MissingPorts)
		}
	})

	t.Run("Database_RecoveryFailure_MountServiceAndPort", func(t *testing.T) {
		baseline := Capture(newBusinessHostEnv("boot-pre-1111", "6.8.0-45-generic"))

		afterEnv := newBusinessHostEnv("boot-post-2222", "6.8.0-51-generic")
		// /var/lib/postgresql failed to mount -> postgresql.service stopped -> port 5432 missing
		afterEnv.Files["/proc/self/mountinfo"] = "24 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n"
		afterEnv.Commands["systemctl list-units --type=service --state=running --no-legend --plain --no-pager"] = sys.CmdResult{
			Stdout: "ssh.service loaded active running OpenBSD Secure Shell\nceph-osd@3.service loaded active running Ceph OSD\n",
		}
		afterEnv.Files["/proc/net/tcp"] = strings.Join([]string{
			"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
			"   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 10001",
			"   2: 00000000:1A90 00000000:0000 0A 00000000:00000000 00:00000000 00000000   167        0 10003",
		}, "\n") + "\n"

		diff := Compare(baseline, Capture(afterEnv))
		if diff.Passed {
			t.Fatalf("expected verify failure for database mount/service/port loss")
		}
		if len(diff.MissingMounts) != 1 || diff.MissingMounts[0].Mountpoint != "/var/lib/postgresql" {
			t.Errorf("expected /var/lib/postgresql in MissingMounts, got %+v", diff.MissingMounts)
		}
		if !containsString(diff.StoppedServices, "postgresql.service") {
			t.Errorf("expected postgresql.service in StoppedServices, got %+v", diff.StoppedServices)
		}
		if !containsPort(diff.MissingPorts, 5432) {
			t.Errorf("expected port 5432 in MissingPorts, got %+v", diff.MissingPorts)
		}
	})

	t.Run("Ceph_OSD_And_Proxmox_Guests_And_IP_Regression", func(t *testing.T) {
		baseline := Capture(newBusinessHostEnv("boot-pre-1111", "6.8.0-45-generic"))

		afterEnv := newBusinessHostEnv("boot-post-2222", "6.8.0-51-generic")
		afterEnv.Commands["systemctl list-units --type=service --state=running --no-legend --plain --no-pager"] = sys.CmdResult{
			Stdout: "ssh.service loaded active running OpenBSD Secure Shell\npostgresql.service loaded active running PostgreSQL\n",
		}
		afterEnv.Files["/proc/net/tcp"] = strings.Join([]string{
			"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
			"   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 10001",
			"   1: 0100007F:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000   105        0 10002",
		}, "\n") + "\n"
		afterEnv.Commands["qm list"] = sys.CmdResult{
			Stdout: "      VMID NAME      STATUS   MEM(MB)\n       100 prod-db   stopped  8192\n",
		}
		afterEnv.Commands["docker ps --format {{.Names}}"] = sys.CmdResult{Stdout: ""}
		afterEnv.Commands["docker ps -q"] = sys.CmdResult{Stdout: ""}
		afterEnv.Commands["ip -o addr show scope global"] = sys.CmdResult{Stdout: ""}

		diff := Compare(baseline, Capture(afterEnv))
		if diff.Passed {
			t.Fatalf("expected verify failure for Ceph OSD, Proxmox VM, Docker container, and IP loss")
		}
		if !containsString(diff.StoppedServices, "ceph-osd@3.service") {
			t.Errorf("expected ceph-osd@3.service in StoppedServices, got %+v", diff.StoppedServices)
		}
		if !containsPort(diff.MissingPorts, 6800) {
			t.Errorf("expected Ceph OSD port 6800 in MissingPorts, got %+v", diff.MissingPorts)
		}
		if len(diff.MissingGuests) != 1 || diff.MissingGuests[0].ID != "100" {
			t.Errorf("expected Proxmox VM 100 in MissingGuests, got %+v", diff.MissingGuests)
		}
		if !containsString(diff.MissingDocker, "api-gw") {
			t.Errorf("expected Docker container api-gw in MissingDocker, got %+v", diff.MissingDocker)
		}
		if !containsString(diff.MissingIPs, "10.0.1.50/24") {
			t.Errorf("expected 10.0.1.50/24 in MissingIPs, got %+v", diff.MissingIPs)
		}
	})
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

func containsPort(ports []model.PortRecord, port int) bool {
	for _, p := range ports {
		if p.Port == port {
			return true
		}
	}
	return false
}
