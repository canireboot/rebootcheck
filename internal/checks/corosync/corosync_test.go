package corosync

import (
	"strings"
	"testing"
	"time"

	"github.com/canireboot/rebootcheck/internal/model"
	"github.com/canireboot/rebootcheck/internal/sys"
)

func TestQuorumLossPredictionAndVotingWeights(t *testing.T) {
	// 1. Standalone Corosync (non-Proxmox, e.g. Pacemaker): 3 nodes, 1 offline -> CORO-002 (zero Proxmox text)
	env := sys.NewMockEnv()
	env.Host = "ha-node-02"
	env.Files["/etc/corosync/corosync.conf"] = "totem { cluster_name: ha-prod }\n"
	env.Binaries["corosync-quorumtool"] = "/usr/sbin/corosync-quorumtool"
	env.Commands["corosync-quorumtool -s"] = sys.CmdResult{
		Stdout: `Quorum information
------------------
Nodes:            2
Expected votes:   3
Total votes:      2
Node votes:       1
Quorum:           2
Quorate:          Yes
`,
	}

	findings, ok := CheckQuorum(env, model.HostInfo{Hostname: "ha-node-02", IsProxmox: false}, DefaultRuleIDs(model.HostInfo{}))
	if !ok {
		t.Fatalf("expected CheckQuorum to run")
	}
	if !hasFinding(findings, "CORO-002") {
		t.Fatalf("expected CORO-002 for standalone Corosync quorum loss, got %+v", findings)
	}
	for _, f := range findings {
		if strings.Contains(strings.ToLower(f.Title+f.Detail+f.Remediation), "proxmox") {
			t.Errorf("standalone Corosync finding leaked Proxmox text: %+v", f)
		}
	}

	// 2. Asymmetric voting weight: 4 total votes, quorum 3, local node holds weight 2 -> 4-2 = 2 < 3 -> CRITICAL!
	envWeight := sys.NewMockEnv()
	envWeight.Host = "pve-primary"
	envWeight.Files["/etc/pve/corosync.conf"] = `nodelist {
  node {
    name: pve-primary
    quorum_votes: 2
  }
}`
	envWeight.Binaries["pvecm"] = "/usr/bin/pvecm"
	envWeight.Commands["pvecm status"] = sys.CmdResult{
		Stdout: "Total votes: 4\nQuorum: 3\nQuorate: Yes\n",
	}

	pveHost := model.HostInfo{Hostname: "pve-primary", IsProxmox: true}
	wFindings, ok := CheckQuorum(envWeight, pveHost, DefaultRuleIDs(pveHost))
	if !ok || !hasFinding(wFindings, "PVE-002") {
		t.Fatalf("expected PVE-002 when local voting weight 2 breaks quorum (4-2<3), got %+v", wFindings)
	}
}

func TestQDeviceUnhealthyDetection(t *testing.T) {
	env := sys.NewMockEnv()
	env.Host = "pve-01"
	env.Files["/etc/corosync/corosync.conf"] = "quorum { provider: corosync_votequorum\n device { model: net } }\n"
	env.Binaries["corosync-quorumtool"] = "/usr/sbin/corosync-quorumtool"
	env.Commands["corosync-quorumtool -s"] = sys.CmdResult{
		Stdout: `Nodes:            2
Expected votes:   3
Total votes:      2
Quorum:           2
Flags:            Qdevice
Quorate:          Yes
0x00000001          1 10.0.0.1 (local)
0x00000002          1 10.0.0.2
0x00000000          0 Qdevice (NA,NV,NMW)
`,
	}

	findings, ok := CheckQuorum(env, model.HostInfo{Hostname: "pve-01", IsProxmox: false}, DefaultRuleIDs(model.HostInfo{}))
	if !ok {
		t.Fatalf("expected CheckQuorum to run")
	}
	if !hasFinding(findings, "CORO-004") {
		t.Fatalf("expected CORO-004 for dead QDevice, got %+v", findings)
	}
}

func TestKNETRedundantLinkFailureAndServiceHealth(t *testing.T) {
	env := sys.NewMockEnv()
	env.Files["/etc/corosync/corosync.conf"] = "totem { transport: knet }\n"
	env.Binaries["corosync-cfgtool"] = "/usr/sbin/corosync-cfgtool"
	env.Commands["corosync-cfgtool -s"] = sys.CmdResult{
		Stdout: `Local node ID 1, transport knet
LINK ID 0 udp
	addr	= 10.10.0.1
	status:
		nodeid:          1:	localhost
		nodeid:          2:	connected
		nodeid:          3:	connected
LINK ID 1 udp
	addr	= 10.20.0.1
	status:
		nodeid:          1:	localhost
		nodeid:          2:	disconnected
		nodeid:          3:	disconnected
`,
	}
	env.Binaries["systemctl"] = "/usr/bin/systemctl"
	env.Commands["systemctl is-active corosync.service"] = sys.CmdResult{Stdout: "active\n"}
	env.Commands["systemctl is-enabled corosync.service"] = sys.CmdResult{Stdout: "disabled\n", ExitCode: 1}

	linkFindings, ok := CheckKNETLinks(env, model.HostInfo{})
	if !ok || !hasFinding(linkFindings, "CORO-005") {
		t.Fatalf("expected CORO-005 for redundant KNET link failure, got %+v", linkFindings)
	}
	if linkFindings[0].Severity != model.SeverityHigh {
		t.Errorf("expected HIGH severity when 1 of 2 KNET links is faulty, got %s", linkFindings[0].Severity)
	}

	svcFindings, ok := CheckServiceHealth(env, model.HostInfo{})
	if !ok || !hasFinding(svcFindings, "CORO-006") {
		t.Fatalf("expected CORO-006 when corosync.service is disabled, got %+v", svcFindings)
	}
}

func TestCorosyncConfigReloadDrift(t *testing.T) {
	env := sys.NewMockEnv()
	base := time.Now().Add(-2 * time.Hour)
	env.Files["/etc/corosync/corosync.conf"] = "totem { config_version: 5 }\n"
	env.ModTimes["/etc/corosync/corosync.conf"] = base.Add(30 * time.Minute)

	findings := CheckConfigReloadDrift(env, model.HostInfo{IsProxmox: false}, true, base)
	if !hasFinding(findings, "DRIFT-007B") {
		t.Fatalf("expected DRIFT-007B for unreloaded corosync.conf, got %+v", findings)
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

func TestQuorumtoolExitStatus(t *testing.T) {
	for _, tc := range []struct {
		code      int
		state, id string
	}{
		{2, "No", "CORO-001"}, {1, "Yes", "CORO-007"}, {2, "Yes", "CORO-007"},
	} {
		e := sys.NewMockEnv()
		e.Files["/etc/corosync/corosync.conf"] = "quorum { provider: corosync_votequorum }"
		e.Binaries["corosync-quorumtool"] = "quorumtool"
		e.Commands["corosync-quorumtool -s"] = sys.CmdResult{ExitCode: tc.code, Stdout: "Nodes: 3\nQuorum: 2\nTotal votes: 3\nQuorate: " + tc.state + "\n"}
		f, _ := CheckQuorum(e, model.HostInfo{}, DefaultRuleIDs(model.HostInfo{}))
		if !hasFinding(f, tc.id) {
			t.Errorf("status %d %s: want %s, got %+v", tc.code, tc.state, tc.id, f)
		}
	}
}
