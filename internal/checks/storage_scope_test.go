package checks

import (
	"strings"
	"testing"

	"github.com/reload2027/rebootcheck/internal/model"
	"github.com/reload2027/rebootcheck/internal/sys"
)

func TestStorageScopeRequiredLocalUUIDAbsent(t *testing.T) {
	env := sys.NewMockEnv()
	env.Host = "app-01"
	env.Files["/etc/os-release"] = "ID=ubuntu\nPRETTY_NAME=\"Ubuntu 24.04.2 LTS\"\n"
	env.Dirs["/dev/disk/by-uuid"] = []string{"1111-aaaa"}
	env.Files["/dev/disk/by-uuid/1111-aaaa"] = ""
	env.Links["/dev/disk/by-uuid/1111-aaaa"] = "../../nvme0n1p2"
	env.Files["/etc/fstab"] = "UUID=1111-aaaa / ext4 defaults 0 1\nUUID=dead-9999 /srv/data ext4 defaults 0 2\n"
	env.Files["/proc/self/mountinfo"] = "24 1 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw\n"

	findings, _ := CheckFstab(env, model.HostInfo{})
	var found *model.Finding
	for i := range findings {
		if findings[i].ID == "FS-003" {
			found = &findings[i]
			break
		}
	}
	if found == nil || found.Severity != model.SeverityCritical {
		t.Fatalf("expected CRITICAL FS-003 for provably absent required UUID, got %+v", findings)
	}
	if !strings.Contains(found.Evidence, "/etc/fstab:2") && !strings.Contains(found.Evidence, "line 2") {
		t.Errorf("expected line number in FS-003 evidence, got %q", found.Evidence)
	}
}

func TestStorageScopeAliasesEscapedSpacesNestedAndPrefixBoundaries(t *testing.T) {
	env := sys.NewMockEnv()
	env.Host = "db-01"
	env.Files["/etc/os-release"] = "ID=debian\nPRETTY_NAME=\"Debian GNU/Linux 12\"\n"
	env.Dirs["/dev/disk/by-uuid"] = []string{"root-1111", "db-2222", "wal-3333", "space-4444", "db2-5555"}
	for id, target := range map[string]string{
		"root-1111":  "../../sda1",
		"db-2222":    "../../sdb1",
		"wal-3333":   "../../sdc1",
		"space-4444": "../../sdd1",
		"db2-5555":   "../../sde1",
	} {
		env.Files["/dev/disk/by-uuid/"+id] = ""
		env.Links["/dev/disk/by-uuid/"+id] = target
	}

	env.Files["/etc/fstab"] = strings.Join([]string{
		"UUID=root-1111 / ext4 defaults 0 1",
		"UUID=db-2222 /srv/db ext4 defaults 0 2",
		"UUID=wal-3333 /srv/db/wal ext4 defaults 0 2",
		`UUID=space-4444 /mnt/data\040archive ext4 defaults 0 2`,
		"UUID=db2-5555 /srv/db2 ext4 defaults 0 2",
	}, "\n") + "\n"

	// /proc/self/mountinfo uses raw /dev/sd* aliases and escaped space \040, plus variable optional fields!
	env.Files["/proc/self/mountinfo"] = strings.Join([]string{
		"24 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw",
		"25 24 8:17 / /srv/db rw,relatime shared:2 master:1 - ext4 /dev/sdb1 rw",
		"26 25 8:33 / /srv/db/wal rw,relatime - ext4 /dev/sdc1 rw",
		`27 24 8:49 / /mnt/data\040archive rw,relatime shared:3 - ext4 /dev/sdd1 rw`,
		"28 24 8:65 / /srv/db2 rw,relatime shared:4 - ext4 /dev/sde1 rw",
	}, "\n") + "\n"

	// Custom service referencing /srv/db2 with RequiresMountsFor=/srv/db2 must NOT collide with /srv/db
	env.Files["/etc/systemd/system/db2-worker.service"] = "[Unit]\nRequiresMountsFor=/srv/db2\n[Service]\nExecStart=/usr/bin/app --dir=/srv/db2/data\n"
	env.Files["/usr/bin/app"] = ""

	fstabF, _ := CheckFstab(env, model.HostInfo{})
	mountsF, _ := CheckActiveMounts(env, model.HostInfo{})
	ordF, _ := CheckBootOrdering(env, model.HostInfo{})

	for _, group := range [][]model.Finding{fstabF, mountsF, ordF} {
		for _, f := range group {
			if f.Severity != model.SeverityPass && f.Severity != model.SeverityInfo {
				t.Errorf("unexpected non-pass finding on clean aliased/escaped/nested fixture: %+v", f)
			}
		}
	}
}

func TestStorageScopeOptionalUnusedDiskAutomountAndValidNFSWithoutNetdev(t *testing.T) {
	env := sys.NewMockEnv()
	env.Host = "app-02"
	env.Dirs["/dev/disk/by-uuid"] = []string{"root-1111"}
	env.Files["/dev/disk/by-uuid/root-1111"] = ""
	env.Links["/dev/disk/by-uuid/root-1111"] = "../../sda1"

	// 1. Optional unused disk (noauto) with missing UUID -> must NOT block
	// 2. Inactive automount (x-systemd.automount) -> must NOT block or probe path
	// 3. Valid NFS with nofail (no explicit _netdev) -> must NOT trigger FS-005 blanket blocker
	env.Files["/etc/fstab"] = strings.Join([]string{
		"UUID=root-1111 / ext4 defaults 0 1",
		"UUID=unused-usb-0000 /mnt/usb ext4 noauto,nofail 0 0",
		"nas:/cold /mnt/cold nfs4 noauto,x-systemd.automount 0 0",
		"nas:/shared /mnt/shared nfs4 nofail,soft 0 0",
	}, "\n") + "\n"
	env.Files["/proc/self/mountinfo"] = strings.Join([]string{
		"24 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw",
		"29 24 0:45 / /mnt/cold rw,relatime - autofs systemd-1 rw,fd=45,direct",
		"30 24 0:46 / /mnt/shared rw,relatime - nfs4 nas:/shared rw",
	}, "\n") + "\n"

	fstabF, _ := CheckFstab(env, model.HostInfo{})
	for _, f := range fstabF {
		if f.ID == "FS-003" || f.ID == "FS-005" {
			t.Errorf("expected no blanket blocker (FS-003/FS-005) for noauto/automount/nofail-NFS, got %+v", f)
		}
	}
}

func TestStorageScopeNofailNFSGroupsDockerBindAndLXCMP2(t *testing.T) {
	env := sys.NewMockEnv()
	env.Host = "pve-01"
	env.Dirs["/etc/pve"] = []string{"lxc"}
	env.Dirs["/etc/pve/lxc"] = []string{"205.conf"}
	env.Dirs["/dev/disk/by-uuid"] = []string{"root-1111"}
	env.Files["/dev/disk/by-uuid/root-1111"] = ""
	env.Links["/dev/disk/by-uuid/root-1111"] = "../../sda1"

	env.Files["/etc/fstab"] = strings.Join([]string{
		"UUID=root-1111 / ext4 defaults 0 1",
		"nas:/db /srv/db nfs4 nofail 0 0",
	}, "\n") + "\n"
	env.Files["/proc/self/mountinfo"] = strings.Join([]string{
		"24 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw",
		"31 24 0:51 / /srv/db rw,relatime shared:2 - nfs4 nas:/db rw",
	}, "\n") + "\n"

	// Local Docker container `orders-db` binds /srv/db/pgdata + has an unrelated named volume
	env.Binaries["docker"] = "/usr/bin/docker"
	env.Commands["docker context show"] = sys.CmdResult{Stdout: "default\n"}
	env.Commands["docker ps -q"] = sys.CmdResult{Stdout: "cid1\n"}
	env.Commands["docker inspect --format {{json .}} cid1"] = sys.CmdResult{
		Stdout: `{"Id":"cid1","Name":"/orders-db","State":{"Running":true,"Pid":4200},"Mounts":[{"Type":"bind","Source":"/srv/db/pgdata","Destination":"/var/lib/postgresql/data","RW":true},{"Type":"volume","Source":"/var/lib/docker/volumes/pg_wal/_data","Destination":"/wal","RW":true}]}` + "\n",
	}
	env.Files["/proc/4200/mountinfo"] = "99 24 0:51 /pgdata /var/lib/postgresql/data rw,relatime - nfs4 nas:/db rw\n"

	// Proxmox LXC CT 205 binds mp2 -> /srv/db/exports and also has PVE storage volume mp0 (excluded!)
	env.Binaries["pct"] = "/usr/sbin/pct"
	env.Commands["pct list"] = sys.CmdResult{Stdout: "VMID Status Lock Name\n205 running analytics\n"}
	env.Files["/etc/pve/lxc/205.conf"] = "hostname: analytics\nonboot: 1\nmp0: local-zfs:subvol-205-disk-0,mp=/var/lib/app\nmp2: /srv/db/exports,mp=/exports\n"

	host := model.HostInfo{Hostname: "pve-01", IsProxmox: true}
	findings, _ := CheckActiveMounts(env, host)

	var grouped *model.Finding
	for i := range findings {
		if findings[i].ID == "FS-015" {
			grouped = &findings[i]
			break
		}
	}
	if grouped == nil {
		t.Fatalf("expected grouped FS-015 finding for nofail NFS backing Docker + LXC mp2, got %+v", findings)
	}
	if grouped.Severity != model.SeverityWarn {
		t.Errorf("expected WARN conditional workload risk for nofail NFS dependents, got %s", grouped.Severity)
	}
	combined := grouped.Title + " " + grouped.Detail + " " + grouped.Evidence
	if !strings.Contains(combined, "orders-db") || !strings.Contains(combined, "CT 205(analytics)") || !strings.Contains(combined, "mp2") {
		t.Errorf("expected grouped finding to list both docker orders-db and LXC CT 205(analytics) mp2, got:\n%s", combined)
	}
	if strings.Contains(combined, "pg_wal") || strings.Contains(combined, "local-zfs") {
		t.Errorf("named Docker volume or PVE storage volume ID should be excluded from host-path mapping:\n%s", combined)
	}
}

func TestStorageScopeConflictsSystemdOverrideAndCrypttabUncertainty(t *testing.T) {
	env := sys.NewMockEnv()
	env.Host = "edge-01"
	env.Dirs["/dev/disk/by-uuid"] = []string{"root-1111"}
	env.Files["/dev/disk/by-uuid/root-1111"] = ""
	env.Links["/dev/disk/by-uuid/root-1111"] = "../../sda1"

	// Encrypted mapping in /etc/crypttab opens later during boot -> should NOT trigger FS-003 missing local device blocker
	env.Files["/etc/crypttab"] = "vault_crypt UUID=luks-raw-0000 /etc/keys/vault.key luks\n"
	env.Files["/etc/fstab"] = strings.Join([]string{
		"UUID=root-1111 / ext4 defaults 0 1",
		"/dev/mapper/vault_crypt /srv/vault ext4 defaults 0 2",
		"nas:/old /srv/shared nfs4 nofail 0 0",
	}, "\n") + "\n"
	// Conflicting systemd .mount override for /srv/shared!
	env.Files["/etc/systemd/system/srv-shared.mount"] = "[Mount]\nWhat=nas:/new\nWhere=/srv/shared\nType=nfs4\nOptions=defaults\n"
	env.Files["/proc/self/mountinfo"] = "24 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n"

	findings, _ := CheckFstab(env, model.HostInfo{})
	if hasFindingID(findings, "FS-003") {
		t.Errorf("did not expect FS-003 for /dev/mapper/vault_crypt defined in /etc/crypttab, got %+v", findings)
	}
	if !hasFindingID(findings, "FS-002") {
		t.Errorf("expected FS-002 conflict when systemd .mount overrides /etc/fstab with different What=, got %+v", findings)
	}
}

func TestStorageScopeHealthyControlUnrelatedHostNoSpuriousFindings(t *testing.T) {
	env := sys.NewMockEnv()
	env.Host = "plain-linux-01"
	env.Files["/etc/os-release"] = "ID=ubuntu\nPRETTY_NAME=\"Ubuntu 24.04.2 LTS\"\n"
	env.Dirs["/dev/disk/by-uuid"] = []string{"root-1111"}
	env.Files["/dev/disk/by-uuid/root-1111"] = ""
	env.Links["/dev/disk/by-uuid/root-1111"] = "../../vda1"
	env.Files["/etc/fstab"] = "UUID=root-1111 / ext4 defaults 0 1\n"
	env.Files["/proc/self/mountinfo"] = "24 1 253:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw\n"

	fstabF, _ := CheckFstab(env, model.HostInfo{Hostname: "plain-linux-01"})
	mountsF, _ := CheckActiveMounts(env, model.HostInfo{Hostname: "plain-linux-01"})

	for _, group := range [][]model.Finding{fstabF, mountsF} {
		for _, f := range group {
			if f.Severity != model.SeverityPass {
				t.Errorf("expected only PASS findings on healthy control host, got %+v", f)
			}
		}
	}
}
