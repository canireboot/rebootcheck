package checks

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/canireboot/rebootcheck/internal/checks/ceph"
	"github.com/canireboot/rebootcheck/internal/checks/corosync"
	"github.com/canireboot/rebootcheck/internal/checks/proxmox"
	"github.com/canireboot/rebootcheck/internal/model"
	"github.com/canireboot/rebootcheck/internal/sys"
)

// recordingEnv wraps MockEnv and fails the test immediately if any mutating command is ever attempted.
type recordingEnv struct {
	*sys.MockEnv
	invoked [][]string
}

func (r *recordingEnv) RunCmd(timeout time.Duration, name string, args ...string) sys.CmdResult {
	full := append([]string{name}, args...)
	r.invoked = append(r.invoked, full)
	return r.MockEnv.RunCmd(timeout, name, args...)
}

func assertNoMutatingCommands(t *testing.T, invoked [][]string) {
	t.Helper()
	forbidden := []string{
		"reboot", "shutdown", "poweroff", "mount", "umount",
		"ceph osd set", "ceph osd unset", "pvecm expected",
		"qm migrate", "qm stop", "pct stop", "systemctl restart", "systemctl reload", "systemctl start",
	}
	for _, cmd := range invoked {
		joined := strings.ToLower(strings.Join(cmd, " "))
		for _, bad := range forbidden {
			if strings.Contains(joined, bad) {
				t.Errorf("forbidden mutating command invoked: %q", joined)
			}
		}
	}
}

func TestClusterScopeCorosyncFixtures(t *testing.T) {
	// 1. Healthy 3/3 cluster -> zero quorum blocker
	t.Run("Healthy_3_of_3", func(t *testing.T) {
		env := &recordingEnv{MockEnv: sys.NewMockEnv()}
		env.Host = "pve-01"
		env.Files["/etc/pve/corosync.conf"] = "totem { cluster_name: prod }\n"
		env.Binaries["pvecm"] = "/usr/bin/pvecm"
		env.Commands["pvecm status"] = sys.CmdResult{
			Stdout: "Nodes: 3\nExpected votes: 3\nTotal votes: 3\nQuorum: 2\nQuorate: Yes\n0x00000001 1 10.0.0.1 (local)\n0x00000002 1 10.0.0.2\n0x00000003 1 10.0.0.3\n",
		}
		host := model.HostInfo{Hostname: "pve-01", IsProxmox: true}
		findings, ok := corosync.CheckQuorum(env, host, corosync.DefaultRuleIDs(host))
		if !ok || len(findings) != 0 {
			t.Fatalf("expected 0 findings on healthy 3/3 cluster, got ok=%v findings=%+v", ok, findings)
		}
		assertNoMutatingCommands(t, env.invoked)
	})

	// 2. Degraded 2/3 with quorum 2 -> CRITICAL PVE-002
	t.Run("Degraded_2_of_3_Quorum_2", func(t *testing.T) {
		env := &recordingEnv{MockEnv: sys.NewMockEnv()}
		env.Host = "pve-02"
		env.Files["/etc/pve/corosync.conf"] = "totem { cluster_name: prod }\n"
		env.Binaries["pvecm"] = "/usr/bin/pvecm"
		env.Commands["pvecm status"] = sys.CmdResult{
			Stdout: "Nodes: 2\nExpected votes: 3\nTotal votes: 2\nQuorum: 2\nQuorate: Yes\n0x00000001 1 10.0.0.1\n0x00000002 1 10.0.0.2 (local)\n",
		}
		host := model.HostInfo{Hostname: "pve-02", IsProxmox: true}
		findings, _ := corosync.CheckQuorum(env, host, corosync.DefaultRuleIDs(host))
		if !hasFindingID(findings, "PVE-002") {
			t.Fatalf("expected CRITICAL PVE-002 for 2/3 quorum=2, got %+v", findings)
		}
		assertNoMutatingCommands(t, env.invoked)
	})

	// 3. Two-vote target -> 4 - 2 = 2 < 3 -> CRITICAL PVE-002
	t.Run("TwoVote_Target", func(t *testing.T) {
		env := &recordingEnv{MockEnv: sys.NewMockEnv()}
		env.Host = "pve-lead"
		env.Files["/etc/pve/corosync.conf"] = "nodelist {\n node {\n name: pve-lead\n quorum_votes: 2\n }\n}\n"
		env.Binaries["pvecm"] = "/usr/bin/pvecm"
		env.Commands["pvecm status"] = sys.CmdResult{
			Stdout: "Nodes: 3\nExpected votes: 4\nTotal votes: 4\nQuorum: 3\nQuorate: Yes\n0x00000001 2 10.0.0.1 (local)\n0x00000002 1 10.0.0.2\n0x00000003 1 10.0.0.3\n",
		}
		host := model.HostInfo{Hostname: "pve-lead", IsProxmox: true}
		findings, _ := corosync.CheckQuorum(env, host, corosync.DefaultRuleIDs(host))
		if !hasFindingID(findings, "PVE-002") {
			t.Fatalf("expected CRITICAL PVE-002 for two-vote target (4-2<3), got %+v", findings)
		}
	})

	// 4. Zero-vote QDevice -> 2 nodes + 0-vote QDevice (quorum 2) -> PVE-002 + CORO-004 (never double-counted!)
	t.Run("ZeroVote_QDevice", func(t *testing.T) {
		env := &recordingEnv{MockEnv: sys.NewMockEnv()}
		env.Host = "pve-01"
		env.Files["/etc/pve/corosync.conf"] = "quorum { device { model: net } }\n"
		env.Binaries["pvecm"] = "/usr/bin/pvecm"
		env.Commands["pvecm status"] = sys.CmdResult{
			Stdout: "Nodes: 2\nExpected votes: 3\nTotal votes: 2\nQuorum: 2\nFlags: Qdevice\nQuorate: Yes\n0x00000001 1 10.0.0.1 (local)\n0x00000002 1 10.0.0.2\n0x00000000 0 Qdevice (A,NV,NMW)\n",
		}
		host := model.HostInfo{Hostname: "pve-01", IsProxmox: true}
		findings, _ := corosync.CheckQuorum(env, host, corosync.DefaultRuleIDs(host))
		if !hasFindingID(findings, "PVE-002") || !hasFindingID(findings, "CORO-004") {
			t.Fatalf("expected PVE-002 + CORO-004 for zero-vote QDevice, got %+v", findings)
		}
	})

	// 5. Deciding QDevice vote (2 nodes + 1 active voting QDevice = 3 votes, quorum 2) -> CORO-004B showing BOTH outcomes!
	t.Run("Uncertain_Deciding_QDevice_Vote", func(t *testing.T) {
		env := &recordingEnv{MockEnv: sys.NewMockEnv()}
		env.Host = "pve-01"
		env.Files["/etc/pve/corosync.conf"] = "quorum { device { model: net } }\n"
		env.Binaries["pvecm"] = "/usr/bin/pvecm"
		env.Commands["pvecm status"] = sys.CmdResult{
			Stdout: "Nodes: 2\nExpected votes: 3\nTotal votes: 3\nQuorum: 2\nFlags: Qdevice\nQuorate: Yes\n0x00000001 1 10.0.0.1 (local)\n0x00000002 1 10.0.0.2\n0x00000000 1 Qdevice (A,V,NMW)\n",
		}
		host := model.HostInfo{Hostname: "pve-01", IsProxmox: true}
		findings, _ := corosync.CheckQuorum(env, host, corosync.DefaultRuleIDs(host))
		if !hasFindingID(findings, "CORO-004B") {
			t.Fatalf("expected CORO-004B showing both QDevice outcomes, got %+v", findings)
		}
		if hasFindingID(findings, "PVE-002") {
			t.Errorf("did not expect hard PVE-002 blocker when QDevice is actively voting (3-1=2>=2)")
		}
		ev := findings[0].Detail + " " + findings[0].Evidence
		if !strings.Contains(ev, "WITH QDevice") || !strings.Contains(ev, "WITHOUT QDevice") {
			t.Errorf("expected both outcomes explicitly stated in CORO-004B, got %q", ev)
		}
	})

	// 6. Genuine standalone PVE host -> skipped cleanly (zero findings)
	t.Run("Standalone_PVE_Host", func(t *testing.T) {
		env := &recordingEnv{MockEnv: sys.NewMockEnv()}
		env.Host = "pve-solo"
		env.Binaries["pvecm"] = "/usr/bin/pvecm"
		env.Commands["pvecm status"] = sys.CmdResult{
			ExitCode: 2,
			Stderr:   "Error: Corosync config '/etc/pve/corosync.conf' does not exist - is this node part of a cluster?\n",
		}
		host := model.HostInfo{Hostname: "pve-solo", IsProxmox: true}
		findings, ok := corosync.CheckQuorum(env, host, corosync.DefaultRuleIDs(host))
		if ok || len(findings) != 0 {
			t.Fatalf("expected standalone PVE host to skip quorum check cleanly, got ok=%v findings=%+v", ok, findings)
		}
	})

	// 7. Unrecognized membership format -> CORO-007 uncertainty (never silent pass!)
	t.Run("Unrecognized_Membership_Format", func(t *testing.T) {
		env := &recordingEnv{MockEnv: sys.NewMockEnv()}
		env.Host = "pve-01"
		env.Files["/etc/pve/corosync.conf"] = "totem { cluster_name: prod }\n"
		env.Binaries["pvecm"] = "/usr/bin/pvecm"
		env.Commands["pvecm status"] = sys.CmdResult{Stdout: "Cluster: strange-v9-output-without-quorum-fields\n"}
		host := model.HostInfo{Hostname: "pve-01", IsProxmox: true}
		findings, ok := corosync.CheckQuorum(env, host, corosync.DefaultRuleIDs(host))
		if !ok || !hasFindingID(findings, "CORO-007") {
			t.Fatalf("expected CORO-007 uncertainty for unrecognized format, got ok=%v findings=%+v", ok, findings)
		}
	})

	// 8. Inaccessible evidence (permission denied / failed command) -> CORO-007 uncertainty
	t.Run("Inaccessible_Evidence", func(t *testing.T) {
		env := &recordingEnv{MockEnv: sys.NewMockEnv()}
		env.Host = "pve-01"
		env.Files["/etc/corosync/corosync.conf"] = "totem { cluster_name: prod }\n"
		env.Binaries["corosync-quorumtool"] = "/usr/sbin/corosync-quorumtool"
		env.Commands["corosync-quorumtool -s"] = sys.CmdResult{ExitCode: 2, Stderr: "Cannot initialize QUORUM service: permission denied\n"}
		host := model.HostInfo{Hostname: "pve-01", IsProxmox: false}
		findings, ok := corosync.CheckQuorum(env, host, corosync.DefaultRuleIDs(host))
		if !ok || !hasFindingID(findings, "CORO-007") {
			t.Fatalf("expected CORO-007 uncertainty for inaccessible quorum evidence, got ok=%v findings=%+v", ok, findings)
		}
	})

	// 9. Dynamic voting (AutoTieBreaker / LastManStanding) -> CORO-007 uncertainty
	t.Run("Dynamic_Voting_Flags", func(t *testing.T) {
		env := &recordingEnv{MockEnv: sys.NewMockEnv()}
		env.Host = "ha-01"
		env.Files["/etc/corosync/corosync.conf"] = "quorum { auto_tie_breaker: 1 }\n"
		env.Binaries["corosync-quorumtool"] = "/usr/sbin/corosync-quorumtool"
		env.Commands["corosync-quorumtool -s"] = sys.CmdResult{
			Stdout: "Nodes: 3\nExpected votes: 3\nTotal votes: 3\nQuorum: 2\nFlags: AutoTieBreaker\nQuorate: Yes\n",
		}
		host := model.HostInfo{Hostname: "ha-01", IsProxmox: false}
		findings, _ := corosync.CheckQuorum(env, host, corosync.DefaultRuleIDs(host))
		if !hasFindingID(findings, "CORO-007") {
			t.Fatalf("expected CORO-007 uncertainty for dynamic voting flags, got %+v", findings)
		}
	})
}

func TestClusterScopeCephFixtures(t *testing.T) {
	// 1. Combined OSD stop fails even though individual OSD checks would pass + noout IS SET -> CRITICAL CEPH-005!
	t.Run("Combined_OSD_Stop_Refused_Even_With_Noout", func(t *testing.T) {
		env := &recordingEnv{MockEnv: sys.NewMockEnv()}
		env.Host = "pve-osd-02"
		env.Files["/etc/ceph/ceph.conf"] = "[global]\n"
		env.Binaries["ceph"] = "/usr/bin/ceph"
		env.Commands["ceph health detail"] = sys.CmdResult{Stdout: "HEALTH_WARN noout flag(s) set\n"}
		env.Commands["ceph -s"] = sys.CmdResult{
			Stdout: "  services:\n    mon: 3 daemons, quorum pve-osd-01,pve-osd-02,pve-osd-03\n    osd: 9 osds: 9 up, 9 in\n  data:\n    pgs: 128 active+clean\n",
		}
		env.Commands["ceph osd tree --format json"] = sys.CmdResult{
			Stdout: `{"nodes":[{"id":-3,"name":"pve-osd-02","type":"host","children":[3,4,5]}]}`,
		}
		// Combined stop of ALL 3 local OSDs fails!
		env.Commands["ceph osd ok-to-stop 3 4 5"] = sys.CmdResult{
			ExitCode: 16,
			Stderr:   "Error EBUSY: unsafe to stop osd(s) at this time (42 PGs are or would become offline)\n",
		}

		findings, ok := ceph.CheckAll(env, model.HostInfo{Hostname: "pve-osd-02", IsProxmox: true})
		if !ok || !hasFindingID(findings, "CEPH-005") {
			t.Fatalf("expected CRITICAL CEPH-005 when combined ok-to-stop fails even with noout set, got %+v", findings)
		}
		assertNoMutatingCommands(t, env.invoked)
	})

	// 2. MON quorum fails despite combined OSD ok-to-stop PASSING -> CRITICAL CEPH-003!
	t.Run("MON_Quorum_Fails_Despite_OSD_Pass", func(t *testing.T) {
		env := &recordingEnv{MockEnv: sys.NewMockEnv()}
		env.Host = "ceph-02"
		env.Files["/etc/ceph/ceph.conf"] = "[global]\n"
		env.Binaries["ceph"] = "/usr/bin/ceph"
		env.Commands["ceph health detail"] = sys.CmdResult{Stdout: "HEALTH_WARN noout flag(s) set\n"}
		env.Commands["ceph -s"] = sys.CmdResult{
			Stdout: "  services:\n    mon: 3 daemons, quorum ceph-01,ceph-02\n    osd: 6 osds: 6 up, 6 in\n  data:\n    pgs: 64 active+clean\n",
		}
		env.Commands["ceph osd tree --format json"] = sys.CmdResult{
			Stdout: `{"nodes":[{"id":-2,"name":"ceph-02","type":"host","children":[2,3]}]}`,
		}
		env.Commands["ceph osd ok-to-stop 2 3"] = sys.CmdResult{
			ExitCode: 0,
			Stdout:   "OSD(s) 2, 3 are ok to stop without reducing availability\n",
		}

		findings, ok := ceph.CheckAll(env, model.HostInfo{Hostname: "ceph-02", IsProxmox: false})
		if !ok || !hasFindingID(findings, "CEPH-003") {
			t.Fatalf("expected CRITICAL CEPH-003 when MON quorum fails despite OSD ok-to-stop passing, got %+v", findings)
		}
		assertNoMutatingCommands(t, env.invoked)
	})

	// 3. Ceph ok-to-stop command times out -> WARN CEPH-006 (incomplete evidence, not silent pass!)
	t.Run("OSD_Stop_Command_Timeout", func(t *testing.T) {
		env := &recordingEnv{MockEnv: sys.NewMockEnv()}
		env.Host = "ceph-03"
		env.Files["/etc/ceph/ceph.conf"] = "[global]\n"
		env.Binaries["ceph"] = "/usr/bin/ceph"
		env.Commands["ceph health detail"] = sys.CmdResult{Stdout: "HEALTH_WARN noout flag(s) set\n"}
		env.Commands["ceph -s"] = sys.CmdResult{
			Stdout: "  services:\n    mon: 3 daemons, quorum ceph-01,ceph-02,ceph-03\n    osd: 6 osds: 6 up, 6 in\n  data:\n    pgs: 64 active+clean\n",
		}
		env.Dirs["/var/lib/ceph/osd"] = []string{"ceph-6", "ceph-7"}
		env.Commands["ceph osd ok-to-stop 6 7"] = sys.CmdResult{
			ExitCode: -1,
			Err:      context.DeadlineExceeded,
		}

		findings, ok := ceph.CheckAll(env, model.HostInfo{Hostname: "ceph-03", IsProxmox: false})
		if !ok || !hasFindingID(findings, "CEPH-006") {
			t.Fatalf("expected WARN CEPH-006 on ok-to-stop timeout, got %+v", findings)
		}
		assertNoMutatingCommands(t, env.invoked)
	})
}

func TestClusterScopeProxmoxHAGuestSemantics(t *testing.T) {
	env := &recordingEnv{MockEnv: sys.NewMockEnv()}
	env.Host = "pve-node-02"
	env.Files["/etc/pve/datacenter.cfg"] = "ha: shutdown_policy=migrate\n"
	env.Files["/etc/pve/ha/resources.cfg"] = "vm:100\n\tstate started\n"
	env.Binaries["ha-manager"] = "/usr/sbin/ha-manager"
	env.Commands["ha-manager status"] = sys.CmdResult{
		Stdout: "quorum OK\nmaster pve-node-01 (active, Thu)\nlrm pve-node-01 (active, Thu)\nlrm pve-node-02 (active, Thu)\nservice vm:100 (pve-node-02, started)\n",
	}
	env.Binaries["qm"] = "/usr/sbin/qm"
	env.Commands["qm list"] = sys.CmdResult{
		Stdout: "      VMID NAME      STATUS   MEM(MB)\n       100 ha-db     running  8192\n       101 manual-vm running  2048\n",
	}
	// VM 100 is HA-managed with onboot: 0 -> must NOT trigger PVE-004!
	env.Files["/etc/pve/qemu-server/100.conf"] = "onboot: 0\nmemory: 8192\n"
	// VM 101 is unmanaged with onboot: 0 -> MUST trigger PVE-004!
	env.Files["/etc/pve/qemu-server/101.conf"] = "onboot: 0\nmemory: 2048\n"

	findings, ok := proxmox.CheckHost(env, model.HostInfo{Hostname: "pve-node-02", IsProxmox: true})
	if !ok {
		t.Fatalf("expected proxmox.CheckHost to run")
	}

	var pve3, pve4 *model.Finding
	for i := range findings {
		switch findings[i].ID {
		case "PVE-003":
			pve3 = &findings[i]
		case "PVE-004":
			pve4 = &findings[i]
		}
	}
	if pve3 == nil || !strings.Contains(pve3.Detail, "shutdown_policy=migrate") || !strings.Contains(pve3.Detail, "not guaranteed") {
		t.Fatalf("expected PVE-003 to report HA shutdown_policy without promising seamless migration, got %+v", pve3)
	}
	if pve4 == nil {
		t.Fatalf("expected PVE-004 for unmanaged VM 101, got %+v", findings)
	}
	if strings.Contains(pve4.Evidence, "100") {
		t.Errorf("HA-managed guest VM 100 with onboot=0 should NOT be flagged in PVE-004: %+v", pve4)
	}
	if !strings.Contains(pve4.Evidence, "101") {
		t.Errorf("expected unmanaged guest VM 101 in PVE-004 evidence, got %+v", pve4)
	}
	assertNoMutatingCommands(t, env.invoked)
}
