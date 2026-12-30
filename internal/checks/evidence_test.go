package checks

import (
	"context"
	"testing"

	"github.com/canireboot/rebootcheck/internal/model"
	"github.com/canireboot/rebootcheck/internal/sys"
)

// Break one probe at a time on a host whose other checks pass.
func TestIncompleteEvidenceCannotCertifyHost(t *testing.T) {
	for name, change := range map[string]func(*sys.MockEnv){
		"non-kernel boot directory": func(e *sys.MockEnv) { e.Dirs["/boot"] = []string{"lost+found"} },
		"conflicting quorum": func(e *sys.MockEnv) {
			e.Commands["pvecm status"] = sys.CmdResult{Stdout: "Total votes: 3\nQuorum: 2\nQuorate: No\nQuorate: Yes\n"}
		},
		"missing PG state": func(e *sys.MockEnv) {
			e.Commands["ceph -s"] = sys.CmdResult{Stdout: "mon: 3 daemons, quorum pve-01,pve-02,pve-03\nosd: 9 osds: 9 up, 9 in\n"}
		},
		"unrecognized HA": func(e *sys.MockEnv) {
			e.Files["/etc/pve/ha/resources.cfg"] = "vm: 100"
			e.Commands["ha-manager status"] = sys.CmdResult{Stdout: "unexpected"}
		},
		"partial daemon reload": func(e *sys.MockEnv) {
			e.Commands["systemctl show --property=NeedDaemonReload --value -- ssh.service"] = sys.CmdResult{Stdout: "no\nno\n"}
		},
		"command deadline": func(e *sys.MockEnv) {
			e.Commands["ha-manager status"] = sys.CmdResult{ExitCode: -1, Err: context.DeadlineExceeded}
		},
		"boot":          func(e *sys.MockEnv) { e.Dirs["/boot"] = nil },
		"root capacity": func(e *sys.MockEnv) { delete(e.Stats, "/") },
		"mount table":   func(e *sys.MockEnv) { e.Files["/proc/self/mountinfo"] = "unparseable" },
		"pool status":   func(e *sys.MockEnv) { e.Binaries["zpool"] = "zpool"; e.Commands["zpool status"] = sys.CmdResult{} },
		"reload state": func(e *sys.MockEnv) {
			delete(e.Commands, "systemctl show --property=NeedDaemonReload --value -- ssh.service")
		},
		"ceph binary":         func(e *sys.MockEnv) { delete(e.Binaries, "ceph") },
		"ceph status":         func(e *sys.MockEnv) { delete(e.Commands, "ceph -s") },
		"ceph malformed":      func(e *sys.MockEnv) { e.Commands["ceph -s"] = sys.CmdResult{Stdout: "unknown version"} },
		"ceph OSD mapping":    func(e *sys.MockEnv) { delete(e.Commands, "ceph osd tree --format json") },
		"vm command":          func(e *sys.MockEnv) { delete(e.Binaries, "qm") },
		"container inventory": func(e *sys.MockEnv) { delete(e.Commands, "pct list") },
		"malformed VM list":   func(e *sys.MockEnv) { e.Commands["qm list"] = sys.CmdResult{Stdout: "unexpected format"} },
		"quorum threshold": func(e *sys.MockEnv) {
			e.Commands["pvecm status"] = sys.CmdResult{Stdout: "Total votes: 3\nQuorum: n/a\nQuorate: Yes\n"}
		},
		"quorum status": func(e *sys.MockEnv) {
			e.Commands["pvecm status"] = sys.CmdResult{Stdout: "Total votes: 3\nQuorum: 2\n"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newHealthyProxmoxCephEnv()
			if r := RunAll(e, Options{}); r.Summary.Verdict != model.VerdictSafe {
				t.Fatalf("invalid control: %+v %+v", r.Findings, r.SkippedChecks)
			}
			change(e)
			r := RunAll(e, Options{})
			if r.Summary.Verdict != model.VerdictCaution {
				t.Fatalf("want CAUTION, got %s", r.Summary.Verdict)
			}
		})
	}
}

func TestDockerRestartEvidence(t *testing.T) {
	for _, tc := range []struct {
		policy string
		want   model.Verdict
	}{
		{"always", model.VerdictSafe}, {"on-failure", model.VerdictCaution}, {"invalid", model.VerdictCaution}, {"unavailable", model.VerdictCaution},
	} {
		e := newHealthyProxmoxCephEnv()
		e.Binaries["docker"] = "docker"
		e.Commands["docker ps -q"] = sys.CmdResult{Stdout: "one"}
		if tc.policy != "unavailable" {
			e.Commands["docker inspect --format {{.Name}}={{.HostConfig.RestartPolicy.Name}} one"] = sys.CmdResult{Stdout: "/app=" + tc.policy}
		}
		f, s := CheckVirtAndProxmox(e, InspectHost(e))
		if v := ComputeSummaryWithSkips(f, s).Verdict; v != tc.want {
			t.Errorf("%s: got %s", tc.policy, v)
		}
	}
}

func TestFailedHealthDoesNotMaskCephBlocker(t *testing.T) {
	e := newHealthyProxmoxCephEnv()
	e.Commands["ceph health detail"] = sys.CmdResult{ExitCode: 1, Stdout: "HEALTH_OK"}
	e.Commands["ceph osd ok-to-stop 3 4 5"] = sys.CmdResult{ExitCode: 16, Stderr: "Error EBUSY: unsafe to stop osd(s) at this time"}
	r := RunAll(e, Options{})
	if !hasFindingID(r.Findings, "CEPH-005") || !hasFindingID(r.Findings, "CEPH-006") || hasFindingID(r.Findings, "PVE-006") || r.Summary.Verdict != model.VerdictDoNotReboot {
		t.Fatalf("incorrect treatment of mixed evidence: %+v", r.Findings)
	}
}

func TestUnobservedWorkloadAndVotes(t *testing.T) {
	for name, change := range map[string]func(*sys.MockEnv){
		"missing process inventory": func(e *sys.MockEnv) { e.Dirs["/proc"] = nil },
		"missing dirty pages":       func(e *sys.MockEnv) { delete(e.Files, "/proc/meminfo") },
		"invalid writeback":         func(e *sys.MockEnv) { e.Files["/proc/meminfo"] = "Dirty: 0 kB\nWriteback: ??? kB" },
		"missing session command":   func(e *sys.MockEnv) { delete(e.Binaries, "who") },
		"failed session lookup":     func(e *sys.MockEnv) { e.Binaries["who"] = "who"; e.Commands["who"] = sys.CmdResult{ExitCode: 1} },
		"missing membership": func(e *sys.MockEnv) {
			e.Commands["pvecm status"] = sys.CmdResult{Stdout: "Total votes: 3\nQuorum: 2\nQuorate: Yes\n"}
		},
		"last known voter": func(e *sys.MockEnv) {
			e.Commands["pvecm status"] = sys.CmdResult{Stdout: "Total votes: 1\nNode votes: 1\nQuorum: 1\nQuorate: Yes\n"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newHealthyProxmoxCephEnv()
			change(e)
			r := RunAll(e, Options{})
			if r.Summary.Verdict == model.VerdictSafe {
				t.Fatal("unproven SAFE")
			}
		})
	}
}
