package proxmox

import (
	"testing"

	"github.com/canireboot/rebootcheck/internal/model"
	"github.com/canireboot/rebootcheck/internal/sys"
)

func TestProxmoxPmxcfsDrift(t *testing.T) {
	env := sys.NewMockEnv()
	env.Files["/etc/pve/corosync.conf"] = "totem { config_version: 8 }\n"
	env.Files["/etc/corosync/corosync.conf"] = "totem { config_version: 7 }\n"

	findings := CheckPmxcfsDrift(env, model.HostInfo{IsProxmox: true})
	if !hasFinding(findings, "DRIFT-007") {
		t.Fatalf("expected DRIFT-007 for /etc/pve vs /etc/corosync divergence, got %+v", findings)
	}
}

func TestProxmoxHAManagerHazards(t *testing.T) {
	// Case 1: HA service in error / fenced state -> CRITICAL PVE-009
	env := sys.NewMockEnv()
	env.Host = "pve-node-02"
	env.Binaries["ha-manager"] = "/usr/sbin/ha-manager"
	env.Commands["ha-manager status"] = sys.CmdResult{
		Stdout: `quorum OK
master pve-node-01 (active, Thu Dec 24 12:00:00 2026)
lrm pve-node-01 (active, Thu Dec 24 12:00:00 2026)
lrm pve-node-02 (active, Thu Dec 24 12:00:00 2026)
service vm:101 (pve-node-02, error)
`,
	}

	findings := CheckHAManager(env, model.HostInfo{Hostname: "pve-node-02", IsProxmox: true})
	if !hasFinding(findings, "PVE-009") || findings[0].Severity != model.SeverityCritical {
		t.Fatalf("expected CRITICAL PVE-009 for errored HA service, got %+v", findings)
	}

	// Case 2: Local HA service running with NO active peer LRM -> HIGH PVE-009
	envNoPeer := sys.NewMockEnv()
	envNoPeer.Host = "pve-node-02"
	envNoPeer.Binaries["ha-manager"] = "/usr/sbin/ha-manager"
	envNoPeer.Commands["ha-manager status"] = sys.CmdResult{
		Stdout: `quorum OK
master pve-node-02 (active, Thu Dec 24 12:00:00 2026)
lrm pve-node-02 (active, Thu Dec 24 12:00:00 2026)
lrm pve-node-01 (maintenance mode, Thu Dec 24 12:00:00 2026)
service vm:100 (pve-node-02, started)
`,
	}

	findings2 := CheckHAManager(envNoPeer, model.HostInfo{Hostname: "pve-node-02", IsProxmox: true})
	if !hasFinding(findings2, "PVE-009") || findings2[0].Severity != model.SeverityHigh {
		t.Fatalf("expected HIGH PVE-009 when no peer LRM is active, got %+v", findings2)
	}
}

func TestProxmoxGuestsOnbootOrderAndLXCBind(t *testing.T) {
	env := sys.NewMockEnv()
	env.Files["/proc/mounts"] = "10.0.0.5:/srv/media /mnt/nfs nfs4 rw 0 0\n"
	env.Binaries["qm"] = "/usr/sbin/qm"
	env.Commands["qm list"] = sys.CmdResult{
		Stdout: "      VMID NAME                 STATUS     MEM(MB)\n       100 truenas              running    8192\n       101 app-server           running    4096\n",
	}
	env.Files["/etc/pve/qemu-server/100.conf"] = "onboot: 1\nhostpci0: 0000:01:00.0\n"
	env.Files["/etc/pve/qemu-server/101.conf"] = "memory: 4096\n"
	env.Binaries["pct"] = "/usr/sbin/pct"
	env.Commands["pct list"] = sys.CmdResult{
		Stdout: "VMID       Status     Lock         Name\n200        running                 jellyfin\n",
	}
	env.Files["/etc/pve/lxc/200.conf"] = "onboot: 1\nmp0: /mnt/nfs/movies,mp=/media\n"

	findings := CheckGuests(env)
	for _, want := range []string{"PVE-003", "PVE-004", "PVE-007", "PVE-008"} {
		if !hasFinding(findings, want) {
			t.Fatalf("expected Proxmox guest finding %s, got %+v", want, findings)
		}
	}
}

func hasFinding(findings []model.Finding, id string) bool {
	for _, f := range findings {
		if f.ID == id {
			return true
		}
	}
	return false
}

func TestHAResourceWhitespace(t *testing.T) {
	e := sys.NewMockEnv()
	e.Files["/etc/pve/ha/resources.cfg"] = "vm: 101\n state started\nct: 102\n state stopped\n"
	ha := InspectHAStatus(e, model.HostInfo{IsProxmox: true})
	if !ha.ManagedStarted["vm:101"] || ha.ManagedStarted["ct:102"] {
		t.Fatalf("incorrect HA ownership: %v", ha.ManagedStarted)
	}
}
