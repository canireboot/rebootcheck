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
