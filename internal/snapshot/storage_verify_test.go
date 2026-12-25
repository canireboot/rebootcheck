package snapshot

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/canireboot/rebootcheck/internal/model"
	"github.com/canireboot/rebootcheck/internal/output"
	"github.com/canireboot/rebootcheck/internal/sys"
)

func TestVerifySyntheticOrdersDBMissingMountLocalFallback(t *testing.T) {
	// Pre-reboot baseline: nas:/db mounted at /srv/db, Docker container orders-db binds /srv/db/pgdata
	beforeEnv := sys.NewMockEnv()
	beforeEnv.Host = "app-db-01"
	beforeEnv.Kernel = "6.8.0-45-generic"
	beforeEnv.Files["/proc/sys/kernel/random/boot_id"] = "boot-aaaa-1111\n"
	beforeEnv.Files["/proc/uptime"] = "864000.00 800000.00\n"
	beforeEnv.Files["/etc/os-release"] = "ID=ubuntu\nPRETTY_NAME=\"Ubuntu 24.04.2 LTS\"\n"
	beforeEnv.Files["/proc/self/mountinfo"] = strings.Join([]string{
		"24 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw",
		"31 24 0:51 / /srv/db rw,relatime shared:2 - nfs4 nas:/db rw",
	}, "\n") + "\n"
	beforeEnv.Binaries["docker"] = "/usr/bin/docker"
	beforeEnv.Commands["docker context show"] = sys.CmdResult{Stdout: "default\n"}
	beforeEnv.Commands["docker ps --format {{.Names}}"] = sys.CmdResult{Stdout: "orders-db\n"}
	beforeEnv.Commands["docker ps -q"] = sys.CmdResult{Stdout: "cid1\n"}
	beforeEnv.Commands["docker inspect --format {{json .}} cid1"] = sys.CmdResult{
		Stdout: `{"Id":"cid1","Name":"/orders-db","State":{"Running":true,"Pid":1001},"Mounts":[{"Type":"bind","Source":"/srv/db/pgdata","Destination":"/var/lib/postgresql/data","RW":true}]}` + "\n",
	}
	beforeEnv.Files["/proc/1001/mountinfo"] = "99 24 0:51 /pgdata /var/lib/postgresql/data rw,relatime - nfs4 nas:/db rw\n"

	baseline := Capture(beforeEnv)

	// Post-reboot: boot_id changed, orders-db is running, /srv/db mount is ABSENT, /srv/db/pgdata resolves to rootfs!
	afterEnv := sys.NewMockEnv()
	afterEnv.Host = "app-db-01"
	afterEnv.Kernel = "6.8.0-51-generic"
	afterEnv.Files["/proc/sys/kernel/random/boot_id"] = "boot-bbbb-2222\n"
	afterEnv.Files["/proc/uptime"] = "120.00 100.00\n"
	afterEnv.Files["/etc/os-release"] = "ID=ubuntu\nPRETTY_NAME=\"Ubuntu 24.04.2 LTS\"\n"
	afterEnv.Files["/proc/self/mountinfo"] = "24 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n"
	afterEnv.Binaries["docker"] = "/usr/bin/docker"
	afterEnv.Commands["docker context show"] = sys.CmdResult{Stdout: "default\n"}
	afterEnv.Commands["docker ps --format {{.Names}}"] = sys.CmdResult{Stdout: "orders-db\n"}
	afterEnv.Commands["docker ps -q"] = sys.CmdResult{Stdout: "cid1\n"}
	afterEnv.Commands["docker inspect --format {{json .}} cid1"] = sys.CmdResult{
		Stdout: `{"Id":"cid1","Name":"/orders-db","State":{"Running":true,"Pid":2002},"Mounts":[{"Type":"bind","Source":"/srv/db/pgdata","Destination":"/var/lib/postgresql/data","RW":true}]}` + "\n",
	}
	afterEnv.Files["/proc/2002/mountinfo"] = "105 24 8:1 /srv/db/pgdata /var/lib/postgresql/data rw,relatime - ext4 /dev/sda1 rw\n"

	current := Capture(afterEnv)
	diff := Compare(baseline, current)

	if diff.Passed {
		t.Fatalf("expected verify to fail when /srv/db is missing and orders-db fell back to rootfs")
	}
	if !diff.RebootDetected || diff.BootIDBefore == diff.BootIDAfter {
		t.Errorf("expected boot_id change to detect reboot: before=%q after=%q detected=%v", diff.BootIDBefore, diff.BootIDAfter, diff.RebootDetected)
	}
	if len(diff.MissingMounts) != 1 || diff.MissingMounts[0].Mountpoint != "/srv/db" {
		t.Fatalf("expected missing mount /srv/db, got %+v", diff.MissingMounts)
	}
	if len(diff.ConsumerIssues) != 1 {
		t.Fatalf("expected 1 ConsumerIssue for orders-db, got %+v", diff.ConsumerIssues)
	}
	ci := diff.ConsumerIssues[0]
	if ci.Name != "orders-db" || ci.IssueType != "missing_mount_local_fallback" {
		t.Errorf("unexpected consumer issue: %+v", ci)
	}
	if !strings.Contains(strings.ToLower(ci.Detail), "local writes") || !strings.Contains(strings.ToLower(ci.Remediation), "remount") {
		t.Errorf("expected local-writes risk & check-before-remount advice, got detail=%q rem=%q", ci.Detail, ci.Remediation)
	}

	var textBuf, jsonBuf bytes.Buffer
	output.RenderVerifyText(&textBuf, diff, false)
	if err := output.RenderJSON(&jsonBuf, diff); err != nil {
		t.Fatalf("RenderJSON failed: %v", err)
	}
	renderedText := textBuf.String()
	for _, want := range []string{"orders-db", "/srv/db", "absent at verification time", "local writes", "BEFORE any remount"} {
		if !strings.Contains(renderedText, want) {
			t.Errorf("expected rendered CLI text to contain %q:\n%s", want, renderedText)
		}
	}
	t.Logf("=== REAL CLI VERIFY TEXT OUTPUT (exit code 2) ===\n%s", renderedText)
}

func TestVerifyReplacementDiskAndReadOnlyTransition(t *testing.T) {
	before := model.Snapshot{
		CapturedAt: time.Now().Add(-10 * time.Minute),
		Host:       model.HostInfo{Hostname: "stor-01", Kernel: "6.8.0", BootID: "boot-1"},
		Mounts: []model.MountRecord{
			{Device: "/dev/sdb1", Mountpoint: "/srv/data", FSType: "ext4", ReadOnly: false, PersistentID: "UUID=aaa-111"},
			{Device: "/dev/sdc1", Mountpoint: "/srv/renamed", FSType: "ext4", ReadOnly: false, PersistentID: "UUID=same-999"},
			{Device: "/dev/sdd1", Mountpoint: "/srv/ro-test", FSType: "ext4", ReadOnly: false, PersistentID: "UUID=ro-777"},
		},
	}
	after := model.Snapshot{
		CapturedAt: time.Now(),
		Host:       model.HostInfo{Hostname: "stor-01", Kernel: "6.8.0", BootID: "boot-2"},
		Mounts: []model.MountRecord{
			// Confirmed different UUID on /srv/data -> MUST fail!
			{Device: "/dev/sdb1", Mountpoint: "/srv/data", FSType: "ext4", ReadOnly: false, PersistentID: "UUID=bbb-222"},
			// Kernel renamed /dev/sdc1 -> /dev/sde1, SAME UUID=same-999 -> MUST NOT false-fail!
			{Device: "/dev/sde1", Mountpoint: "/srv/renamed", FSType: "ext4", ReadOnly: false, PersistentID: "UUID=same-999"},
			// Writable mount transitioned to read-only -> MUST fail!
			{Device: "/dev/sdd1", Mountpoint: "/srv/ro-test", FSType: "ext4", ReadOnly: true, PersistentID: "UUID=ro-777"},
		},
	}

	diff := Compare(before, after)
	if diff.Passed {
		t.Fatalf("expected verify failure for replacement disk and read-only transition")
	}
	if len(diff.ChangedBackingMounts) != 1 || diff.ChangedBackingMounts[0].Mountpoint != "/srv/data" {
		t.Fatalf("expected exactly 1 ChangedBackingMount for /srv/data (not /srv/renamed), got %+v", diff.ChangedBackingMounts)
	}
	if len(diff.ReadOnlyMounts) != 1 || diff.ReadOnlyMounts[0].Mountpoint != "/srv/ro-test" {
		t.Fatalf("expected 1 ReadOnlyMount for /srv/ro-test, got %+v", diff.ReadOnlyMounts)
	}
}

func TestVerifyLateNFSRecoveryNamespaceDivergenceAndVisibilityGap(t *testing.T) {
	// Case 1: Host mounted nas:/db late, but container still holds local ext4 rootfs bind -> PROVEN divergence!
	before := model.Snapshot{
		Host: model.HostInfo{Hostname: "app-01", BootID: "boot-1"},
		Mounts: []model.MountRecord{
			{Device: "/dev/sda1", Mountpoint: "/", FSType: "ext4"},
			{Device: "nas:/db", Mountpoint: "/srv/db", FSType: "nfs4", PersistentID: "nas:/db"},
		},
		ConsumerBinds: []model.ConsumerBind{
			{
				Kind: "docker", Name: "orders-db", Target: "/var/lib/postgresql/data",
				HostPath: "/srv/db/pgdata", ExpectedMountpoint: "/srv/db",
				ExpectedSource: "nas:/db", ExpectedFSType: "nfs4", ExpectedPersistentID: "nas:/db",
				ContainerViewSource: "nas:/db", ContainerViewFSType: "nfs4", ViewVerified: true,
			},
		},
	}
	afterDivergent := model.Snapshot{
		Host: model.HostInfo{Hostname: "app-01", BootID: "boot-2"},
		Mounts: []model.MountRecord{
			{Device: "/dev/sda1", Mountpoint: "/", FSType: "ext4"},
			{Device: "nas:/db", Mountpoint: "/srv/db", FSType: "nfs4", PersistentID: "nas:/db"},
		},
		ConsumerBinds: []model.ConsumerBind{
			{
				Kind: "docker", Name: "orders-db", Target: "/var/lib/postgresql/data",
				HostPath: "/srv/db/pgdata", ExpectedMountpoint: "/srv/db",
				ExpectedSource: "nas:/db", ExpectedFSType: "nfs4", ExpectedPersistentID: "nas:/db",
				// Inside container namespace, mount is STILL local ext4!
				ContainerViewSource: "/dev/sda1", ContainerViewFSType: "ext4", ViewVerified: true,
			},
		},
	}

	diff1 := Compare(before, afterDivergent)
	if diff1.Passed {
		t.Fatalf("expected verify failure when container namespace still points to local ext4 after late NFS mount")
	}
	if len(diff1.ConsumerIssues) != 1 || diff1.ConsumerIssues[0].IssueType != "namespace_divergence" {
		t.Fatalf("expected namespace_divergence issue, got %+v", diff1.ConsumerIssues)
	}

	// Case 2: Host mounted nas:/db, but container mount namespace unreadable -> label visibility gap explicitly
	afterUnreadable := model.Snapshot{
		Host: model.HostInfo{Hostname: "app-01", BootID: "boot-2"},
		Mounts: []model.MountRecord{
			{Device: "/dev/sda1", Mountpoint: "/", FSType: "ext4"},
			{Device: "nas:/db", Mountpoint: "/srv/db", FSType: "nfs4", PersistentID: "nas:/db"},
		},
		ConsumerBinds: []model.ConsumerBind{
			{
				Kind: "docker", Name: "orders-db", Target: "/var/lib/postgresql/data",
				HostPath: "/srv/db/pgdata", ExpectedMountpoint: "/srv/db",
				ExpectedSource: "nas:/db", ExpectedFSType: "nfs4", ExpectedPersistentID: "nas:/db",
				ViewVerified: false, ViewLimitation: "container mount namespace (/proc/2002/mountinfo) not readable",
			},
		},
	}

	diff2 := Compare(before, afterUnreadable)
	if len(diff2.VerificationNotes) == 0 {
		t.Fatalf("expected explicit visibility gap note when container namespace cannot be verified")
	}
}

func TestVerifyLegacySnapshotLoadsSafely(t *testing.T) {
	legacy := model.Snapshot{
		SchemaVersion: "1.0",
		Host:          model.HostInfo{Hostname: "old-host", Kernel: "6.1.0", UptimeSeconds: 50000},
		Mounts: []model.MountRecord{
			{Device: "/dev/sda1", Mountpoint: "/", FSType: "ext4", ReadOnly: false},
		},
	}
	current := model.Snapshot{
		SchemaVersion: "1.0",
		Host:          model.HostInfo{Hostname: "old-host", Kernel: "6.1.0", BootID: "boot-new", UptimeSeconds: 120},
		Mounts: []model.MountRecord{
			{Device: "/dev/sda1", Mountpoint: "/", FSType: "ext4", ReadOnly: false, PersistentID: "UUID=1111"},
		},
	}

	diff := Compare(legacy, current)
	if !diff.Passed {
		t.Fatalf("expected legacy snapshot with matching mount to pass cleanly, got %+v", diff)
	}
	if !diff.RebootDetected {
		t.Errorf("expected uptime fallback reboot detection on legacy snapshot without boot_id")
	}
	if len(diff.VerificationNotes) == 0 {
		t.Errorf("expected informational note explaining legacy snapshot lacks boot_id/persistent_id")
	}
}
