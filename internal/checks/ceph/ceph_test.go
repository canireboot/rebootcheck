package ceph

import (
	"strings"
	"testing"

	"github.com/canireboot/rebootcheck/internal/model"
	"github.com/canireboot/rebootcheck/internal/sys"
)

func TestStandaloneCephMonQuorumAndDegradedPGs(t *testing.T) {
	env := sys.NewMockEnv()
	env.Host = "ceph-mon-02"
	env.Files["/etc/ceph/ceph.conf"] = "[global]\nfsid = 1234\n"
	env.Binaries["ceph"] = "/usr/bin/ceph"
	env.Commands["ceph health detail"] = sys.CmdResult{
		Stdout: "HEALTH_WARN 1 osds down; Degraded data redundancy: 12/300 objects degraded\n",
	}
	env.Commands["ceph -s"] = sys.CmdResult{
		Stdout: `  cluster:
    id:     1234
    health: HEALTH_WARN

  services:
    mon: 3 daemons, quorum ceph-mon-01,ceph-mon-02 (age 4m)
    mgr: ceph-mon-01(active)
    osd: 12 osds: 11 up (since 4m), 12 in (since 2d)

  data:
    pools:   3 pools, 128 pgs
    pgs:     116 active+clean
             12 active+undersized+degraded
`,
	}

	findings, ok := CheckAll(env, model.HostInfo{Hostname: "ceph-mon-02", IsProxmox: false})
	if !ok {
		t.Fatalf("expected standalone Ceph CheckAll to run")
	}

	for _, want := range []string{"CEPH-002", "CEPH-003", "CEPH-004"} {
		if !hasFinding(findings, want) {
			t.Fatalf("expected finding %s, got %+v", want, findings)
		}
	}

	// Ensure standalone Linux+Ceph host never leaks Proxmox wording
	for _, f := range findings {
		if strings.Contains(strings.ToLower(f.Title+f.Detail+f.Remediation), "proxmox") {
			t.Errorf("standalone Ceph finding leaked Proxmox reference: %+v", f)
		}
	}
}

func TestProxmoxCephPreservesLegacyRuleIDs(t *testing.T) {
	env := sys.NewMockEnv()
	env.Host = "pve-node-02"
	env.Files["/etc/ceph/ceph.conf"] = "[global]\n"
	env.Binaries["ceph"] = "/usr/bin/ceph"
	env.Commands["ceph health detail"] = sys.CmdResult{
		Stdout: "HEALTH_ERR 2 pgs are inactive\n",
	}
	env.Commands["ceph -s"] = sys.CmdResult{
		Stdout: `  services:
    mon: 3 daemons, quorum pve-node-01,pve-node-02,pve-node-03
    osd: 6 osds: 6 up, 6 in
  data:
    pgs:     126 active+clean
             2 incomplete
`,
	}

	findings, ok := CheckAll(env, model.HostInfo{Hostname: "pve-node-02", IsProxmox: true})
	if !ok {
		t.Fatalf("expected Proxmox+Ceph CheckAll to run")
	}

	for _, want := range []string{"PVE-005", "PVE-006", "CEPH-004"} {
		if !hasFinding(findings, want) {
			t.Fatalf("expected finding %s, got %+v", want, findings)
		}
	}
	if hasFinding(findings, "CEPH-003") {
		t.Errorf("did not expect CEPH-003 when 3/3 MONs are healthy (3-1=2 >= 2)")
	}
}

func TestHealthyCephWithNooutReturnsZeroIssues(t *testing.T) {
	env := sys.NewMockEnv()
	env.Host = "ceph-node-01"
	env.Files["/etc/ceph/ceph.conf"] = "[global]\n"
	env.Binaries["ceph"] = "/usr/bin/ceph"
	env.Commands["ceph health detail"] = sys.CmdResult{
		Stdout: "HEALTH_WARN noout flag(s) set\n",
	}
	env.Commands["ceph -s"] = sys.CmdResult{
		Stdout: `  services:
    mon: 3 daemons, quorum ceph-node-01,ceph-node-02,ceph-node-03
    osd: 9 osds: 9 up, 9 in
  data:
    pgs:     128 active+clean
`,
	}

	// A noout flag alone cannot establish the safety of the local OSD set.
	env.Commands["ceph osd tree --format json"] = sys.CmdResult{Stdout: `{"nodes":[{"type":"host","name":"ceph-node-01","children":[0,1,2]}]}`}
	env.Commands["ceph osd ok-to-stop 0 1 2"] = sys.CmdResult{Stdout: "OSDs 0,1,2 are ok to stop"}
	findings, ok := CheckAll(env, model.HostInfo{Hostname: "ceph-node-01", IsProxmox: false})
	if !ok {
		t.Fatalf("expected CheckAll to run")
	}
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings on healthy Ceph cluster with noout set, got %+v", findings)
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

// TestParseClusterStatusPGFormats prevents regression of RC-03 (single-line `pgs:` output
// silently skipped or truncated after the first PG state).
func TestParseClusterStatusPGFormats(t *testing.T) {
	cases := []struct {
		name         string
		statusOut    string
		wantInactive int
		wantDegraded int
	}{
		{
			name:         "single-line pgs with clean and stale+inactive",
			statusOut:    "  data:\n    pgs: 126 active+clean, 2 stale+inactive\n",
			wantInactive: 1,
			wantDegraded: 0,
		},
		{
			name:         "single-line pgs with clean, degraded, and down+peering",
			statusOut:    "  data:\n    pgs: 120 active+clean, 6 active+undersized+degraded, 2 down+peering\n",
			wantInactive: 1,
			wantDegraded: 1,
		},
		{
			name:         "single-line pgs with only degraded state",
			statusOut:    "  data:\n    pgs: 4 active+recovery_wait+degraded\n",
			wantInactive: 0,
			wantDegraded: 1,
		},
		{
			name:         "single-line pgs all active+clean (no false positive)",
			statusOut:    "  data:\n    pgs: 128 active+clean\n",
			wantInactive: 0,
			wantDegraded: 0,
		},
		{
			name: "multi-line pgs with mixed states",
			statusOut: `  data:
    pgs:     116 active+clean
             10 active+undersized+degraded
             2 incomplete
`,
			wantInactive: 1,
			wantDegraded: 1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := ParseClusterStatus("HEALTH_WARN noout flag(s) set", tc.statusOut)
			if len(st.InactivePGStates) != tc.wantInactive {
				t.Errorf("InactivePGStates=%v (len %d), want len %d", st.InactivePGStates, len(st.InactivePGStates), tc.wantInactive)
			}
			if len(st.DegradedPGStates) != tc.wantDegraded {
				t.Errorf("DegradedPGStates=%v (len %d), want len %d", st.DegradedPGStates, len(st.DegradedPGStates), tc.wantDegraded)
			}
		})
	}
}

func FuzzParseClusterStatus(f *testing.F) {
	f.Add("HEALTH_OK", "  data:\n    pgs: 128 active+clean\n")
	f.Add("HEALTH_WARN noout", "  data:\n    pgs: 126 active+clean, 2 stale+inactive\n")
	f.Add("HEALTH_ERR 1 pgs down", "  services:\n    mon: 3 daemons, quorum a,b,c\n    osd: 6 osds: 5 up, 6 in\n  data:\n    pgs: 100 active+clean, 4 active+degraded, 1 down\n")

	f.Fuzz(func(t *testing.T, healthOut, statusOut string) {
		st := ParseClusterStatus(healthOut, statusOut)
		// Invariant: evaluation must never panic for arbitrary Ceph CLI output.
		_ = EvaluateCluster(st, model.HostInfo{Hostname: "ceph-fuzz"}, true)
	})
}

func TestStandalonePGStatesAndSingleMonitor(t *testing.T) {
	for _, state := range []string{"inactive", "unknown", "undersized", "backfill_wait"} {
		st := ParseClusterStatus("HEALTH_WARN noout flag(s) set", "pgs: 1 "+state)
		if !hasFinding(EvaluateCluster(st, model.HostInfo{}, false), "CEPH-004") {
			t.Errorf("missed standalone PG state %s", state)
		}
	}
	st := ParseClusterStatus("HEALTH_OK", "mon: 1 daemons, quorum a")
	if !hasFinding(EvaluateCluster(st, model.HostInfo{Hostname: "a"}, true), "CEPH-003") {
		t.Error("only monitor will stop")
	}
}
