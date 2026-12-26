package checks

import (
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/canireboot/rebootcheck/internal/model"
	"github.com/canireboot/rebootcheck/internal/sys"
)

// ExpectedFindingSpec defines the strict contract for a single non-PASS finding.
type ExpectedFindingSpec struct {
	ID             string
	Severity       model.Severity
	EvidenceSubstr string
}

// ReportContract defines an exact, mutation-proof assertion contract for a model.Report.
// It catches all 8 mutation classes:
//  1. Missing expected rule
//  2. Wrong final verdict
//  3. Wrong risk score (or summary count mismatch)
//  4. Duplicate finding IDs
//  5. Empty Evidence (or missing expected evidence content)
//  6. Altered Severity
//  7. Extra unexpected findings (false positives)
//  8. Unexpectedly skipped required checks
type ReportContract struct {
	Verdict         model.Verdict
	RiskScore       int
	ExpectedIssues  []ExpectedFindingSpec // exact set of non-PASS findings (CRITICAL/HIGH/WARN/INFO)
	ExpectedSkipped []string              // exact set of SkippedItem.CheckID values (empty = zero skips allowed)
}

// ValidateReportContract returns a list of every contract violation found in rep.
// Returning errors (rather than calling t.Errorf directly) allows mutation self-tests
// to prove that 100% of injected mutations are detected.
func ValidateReportContract(rep model.Report, want ReportContract) []string {
	var errs []string

	// 1. Verdict & Risk Score & Summary consistency
	if rep.Summary.Verdict != want.Verdict {
		errs = append(errs, fmt.Sprintf("verdict=%s, want %s", rep.Summary.Verdict, want.Verdict))
	}
	if rep.Summary.RiskScore != want.RiskScore {
		errs = append(errs, fmt.Sprintf("risk_score=%d, want %d", rep.Summary.RiskScore, want.RiskScore))
	}
	recomputed := ComputeSummaryWithSkips(rep.Findings, rep.SkippedChecks)
	if rep.Summary != recomputed {
		errs = append(errs, fmt.Sprintf("summary %+v inconsistent with recomputed %+v", rep.Summary, recomputed))
	}

	// 2. Skipped checks exact match (catches unexpected skipped required checks)
	if rep.Summary.SkippedCount != len(rep.SkippedChecks) {
		errs = append(errs, fmt.Sprintf("summary.skipped=%d != len(skipped_checks)=%d", rep.Summary.SkippedCount, len(rep.SkippedChecks)))
	}
	gotSkips := make([]string, 0, len(rep.SkippedChecks))
	for _, s := range rep.SkippedChecks {
		gotSkips = append(gotSkips, s.CheckID)
		if strings.TrimSpace(s.Reason) == "" {
			errs = append(errs, fmt.Sprintf("skipped check %q has empty reason", s.CheckID))
		}
	}
	wantSkips := append([]string(nil), want.ExpectedSkipped...)
	sort.Strings(gotSkips)
	sort.Strings(wantSkips)
	if strings.Join(gotSkips, ",") != strings.Join(wantSkips, ",") {
		errs = append(errs, fmt.Sprintf("skipped_checks=%v, want %v", gotSkips, wantSkips))
	}

	// 3. Duplicate detection, Evidence non-empty check, Severity check, and exact set matching
	seenIDs := make(map[string]int, len(rep.Findings))
	actualNonPass := make(map[string]model.Finding)
	for _, f := range rep.Findings {
		seenIDs[f.ID]++
		if seenIDs[f.ID] > 1 {
			errs = append(errs, fmt.Sprintf("duplicate finding ID %s (count=%d)", f.ID, seenIDs[f.ID]))
		}
		if f.Severity == model.SeverityPass {
			continue
		}
		actualNonPass[f.ID] = f
		if strings.TrimSpace(f.Evidence) == "" {
			errs = append(errs, fmt.Sprintf("finding %s (%s) has empty Evidence", f.ID, f.Severity))
		}
		if f.Severity != model.SeverityInfo && strings.TrimSpace(f.Remediation) == "" {
			errs = append(errs, fmt.Sprintf("finding %s (%s) has empty Remediation", f.ID, f.Severity))
		}
	}

	wantByID := make(map[string]ExpectedFindingSpec, len(want.ExpectedIssues))
	for _, exp := range want.ExpectedIssues {
		wantByID[exp.ID] = exp
		got, ok := actualNonPass[exp.ID]
		if !ok {
			errs = append(errs, fmt.Sprintf("missing expected finding %s (%s)", exp.ID, exp.Severity))
			continue
		}
		if got.Severity != exp.Severity {
			errs = append(errs, fmt.Sprintf("finding %s severity=%s, want %s", exp.ID, got.Severity, exp.Severity))
		}
		if exp.EvidenceSubstr != "" && !strings.Contains(strings.ToLower(got.Evidence), strings.ToLower(exp.EvidenceSubstr)) {
			errs = append(errs, fmt.Sprintf("finding %s evidence %q missing substring %q", exp.ID, got.Evidence, exp.EvidenceSubstr))
		}
	}

	// 4. Extra unexpected findings (false positives)
	for id, got := range actualNonPass {
		if _, expected := wantByID[id]; !expected {
			errs = append(errs, fmt.Sprintf("unexpected extra finding %s (%s): %s", id, got.Severity, got.Title))
		}
	}

	return errs
}

func assertStrictReportContract(t *testing.T, rep model.Report, want ReportContract) {
	t.Helper()
	if errs := ValidateReportContract(rep, want); len(errs) > 0 {
		t.Fatalf("strict report contract failed (%d violations):\n  - %s", len(errs), strings.Join(errs, "\n  - "))
	}
}

type auditScenarioFixture struct {
	name     string
	build    func() *sys.MockEnv
	contract ReportContract
}

func buildStrictAuditScenarios() []auditScenarioFixture {
	return []auditScenarioFixture{
		{
			name: "Scenario1_ProxmoxCephCompoundClusterBlocker",
			build: func() *sys.MockEnv {
				env := newHealthyProxmoxCephEnv()
				// PVE-002 (CRITICAL, 40): 2/3 votes, quorum 2
				env.Commands["pvecm status"] = sys.CmdResult{
					Stdout: "Nodes: 2\nExpected votes: 3\nTotal votes: 2\nQuorum: 2\nQuorate: Yes\n0x00000001 1 10.0.0.1\n0x00000002 1 10.0.0.2 (local)\n",
				}
				// PVE-006 (HIGH, 25): noout NOT set
				env.Commands["ceph health detail"] = sys.CmdResult{Stdout: "HEALTH_OK\n"}
				// CEPH-003 (CRITICAL, 40): 2/3 MONs online including local pve-02
				env.Commands["ceph -s"] = sys.CmdResult{
					Stdout: "  services:\n    mon: 3 daemons, quorum pve-01,pve-02\n    osd: 9 osds: 9 up, 9 in\n  data:\n    pgs: 128 active+clean\n",
				}
				// CEPH-005 (CRITICAL, 40): combined ok-to-stop refused
				env.Commands["ceph osd ok-to-stop 3 4 5"] = sys.CmdResult{
					ExitCode: 16,
					Stderr:   "Error EBUSY: unsafe to stop osd(s) at this time (42 PGs are or would become offline)\n",
				}
				// PVE-003 (HIGH, 25) + PVE-004 (WARN, 10): 1 unmanaged VM running with onboot=0
				env.Commands["qm list"] = sys.CmdResult{
					Stdout: "      VMID NAME      STATUS   MEM(MB)\n       101 web-app   running  2048\n",
				}
				env.Files["/etc/pve/qemu-server/101.conf"] = "onboot: 0\nmemory: 2048\n"
				return env
			},
			contract: ReportContract{
				Verdict:   model.VerdictDoNotReboot,
				RiskScore: 100, // 40+40+40+25+25+10 capped at 100
				ExpectedIssues: []ExpectedFindingSpec{
					{ID: "PVE-002", Severity: model.SeverityCritical, EvidenceSubstr: "Total votes=2"},
					{ID: "CEPH-003", Severity: model.SeverityCritical, EvidenceSubstr: "post-reboot=1"},
					{ID: "CEPH-005", Severity: model.SeverityCritical, EvidenceSubstr: "42 PGs"},
					{ID: "PVE-003", Severity: model.SeverityHigh, EvidenceSubstr: "101(web-app)"},
					{ID: "PVE-006", Severity: model.SeverityHigh, EvidenceSubstr: "noout"},
					{ID: "PVE-004", Severity: model.SeverityWarn, EvidenceSubstr: "101"},
				},
				ExpectedSkipped: nil,
			},
		},
		{
			name: "Scenario2_DebianUbuntuSSHFstabAndPostgresOutage",
			build: func() *sys.MockEnv {
				bootUnix := int64(1700000000)
				env := newHealthyLinuxEnv("ubuntu", "Ubuntu 24.04.2 LTS", "6.8.0-51-generic")
				// NET-001 (CRITICAL, 40): broken sshd -t
				env.Commands["sshd -t"] = sys.CmdResult{ExitCode: 255, Stderr: "/etc/ssh/sshd_config line 8: Bad configuration option: BrokenKey\n"}
				// FS-003 (CRITICAL, 40): missing UUID without nofail
				env.Files["/etc/fstab"] += "UUID=dead-9999 /srv/pgdata ext4 defaults 0 2\n"
				// FS-005 (HIGH, 25): NFS missing _netdev/nofail
				env.Files["/etc/fstab"] += "10.0.1.20:/exports/db /srv/nfs nfs4 defaults 0 0\n"
				// DRIFT-006C (CRITICAL, 40) + DRIFT-006 (HIGH, 25): PostgreSQL oversized shared_buffers + port drift
				env.Dirs["/proc"] = []string{"100", "300"}
				env.Files["/proc/300/comm"] = "postgres\n"
				env.Files["/proc/300/stat"] = makeProcStat(300, "postgres", 1, 1000)
				env.Files["/etc/postgresql/16/main/postgresql.conf"] = "port = 5433\nshared_buffers = 14GB\n"
				env.ModTimes["/etc/postgresql/16/main/postgresql.conf"] = time.Unix(bootUnix-200, 0)
				env.Commands["ss -tlnp"] = sys.CmdResult{
					Stdout: "LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=100,fd=3))\nLISTEN 0 128 127.0.0.1:5432 0.0.0.0:* users:((\"postgres\",pid=300,fd=5))\n",
				}
				return env
			},
			contract: ReportContract{
				Verdict:   model.VerdictDoNotReboot,
				RiskScore: 100, // 40+40+40+25+25 capped at 100
				ExpectedIssues: []ExpectedFindingSpec{
					{ID: "NET-001", Severity: model.SeverityCritical, EvidenceSubstr: "BrokenKey"},
					{ID: "FS-003", Severity: model.SeverityCritical, EvidenceSubstr: "dead-9999"},
					{ID: "FS-005", Severity: model.SeverityHigh, EvidenceSubstr: "/srv/nfs"},
					{ID: "DRIFT-006C", Severity: model.SeverityCritical, EvidenceSubstr: "14GB"},
					{ID: "DRIFT-006", Severity: model.SeverityHigh, EvidenceSubstr: "5433"},
					{ID: "WORK-002", Severity: model.SeverityInfo, EvidenceSubstr: "postgres"},
				},
				ExpectedSkipped: nil,
			},
		},
		{
			name: "Scenario3_Proxmox2NodeQDeviceAndStagedNetworkCaution",
			build: func() *sys.MockEnv {
				env := newHealthyProxmoxCephEnv()
				// CORO-004B (WARN, 10): 2-node + active deciding QDevice
				env.Files["/etc/pve/corosync.conf"] = "quorum { device { model: net } }\n"
				env.Commands["pvecm status"] = sys.CmdResult{
					Stdout: "Nodes: 2\nExpected votes: 3\nTotal votes: 3\nQuorum: 2\nFlags: Qdevice\nQuorate: Yes\n0x00000001 1 10.0.0.1\n0x00000002 1 10.0.0.2 (local)\n0x00000000 1 Qdevice (A,V,NMW)\n",
				}
				// NET-004 (HIGH, 25): pending /etc/network/interfaces.new
				env.Files["/etc/network/interfaces.new"] = "auto vmbr0\niface vmbr0 inet static\n"
				// CEPH-006 (WARN, 10): ok-to-stop timeout
				env.Commands["ceph osd ok-to-stop 3 4 5"] = sys.CmdResult{
					ExitCode: 124,
					Stderr:   "timed out",
				}
				return env
			},
			contract: ReportContract{
				Verdict:   model.VerdictCaution,
				RiskScore: 45, // 25 + 10 + 10
				ExpectedIssues: []ExpectedFindingSpec{
					{ID: "NET-004", Severity: model.SeverityHigh, EvidenceSubstr: "interfaces.new"},
					{ID: "CORO-004B", Severity: model.SeverityWarn, EvidenceSubstr: "WITH QDevice"},
					{ID: "CEPH-006", Severity: model.SeverityWarn, EvidenceSubstr: "ok-to-stop"},
				},
				ExpectedSkipped: nil,
			},
		},
	}
}

func cloneReport(rep model.Report) model.Report {
	cp := rep
	cp.Findings = append([]model.Finding(nil), rep.Findings...)
	cp.SkippedChecks = append([]model.SkippedItem(nil), rep.SkippedChecks...)
	return cp
}

// TestStrictReportContractsAndMutationKillRate runs all 3 multi-rule scenarios (14 expected findings total)
// against ValidateReportContract, then programmatically injects all 8 mutation classes (68 total mutations)
// and verifies a 100% (68/68) mutation kill rate with zero escaped mutations.
func TestStrictReportContractsAndMutationKillRate(t *testing.T) {
	scenarios := buildStrictAuditScenarios()

	totalMutations := 0
	killedMutations := 0

	assertKilled := func(label string, mutated model.Report, contract ReportContract) {
		t.Helper()
		totalMutations++
		errs := ValidateReportContract(mutated, contract)
		if len(errs) == 0 {
			t.Errorf("ESCAPED MUTATION [%s]: ValidateReportContract failed to detect injected fault", label)
			return
		}
		killedMutations++
	}

	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			rep := RunAll(sc.build(), Options{ToolVersion: "0.1.0"})
			// Baseline must pass strict contract with 0 violations
			assertStrictReportContract(t, rep, sc.contract)

			// Mutation 1: Missing each expected finding (14 mutations across 3 scenarios)
			for _, exp := range sc.contract.ExpectedIssues {
				mut := cloneReport(rep)
				filtered := mut.Findings[:0]
				for _, f := range mut.Findings {
					if f.ID != exp.ID {
						filtered = append(filtered, f)
					}
				}
				mut.Findings = filtered
				assertKilled(sc.name+"/missing_"+exp.ID, mut, sc.contract)
			}

			// Mutation 2: Wrong final verdict (3 mutations)
			{
				mut := cloneReport(rep)
				if mut.Summary.Verdict == model.VerdictSafe {
					mut.Summary.Verdict = model.VerdictCaution
				} else {
					mut.Summary.Verdict = model.VerdictSafe
				}
				assertKilled(sc.name+"/wrong_verdict", mut, sc.contract)
			}

			// Mutation 3: Wrong risk score (3 mutations)
			{
				mut := cloneReport(rep)
				mut.Summary.RiskScore = (mut.Summary.RiskScore + 15) % 100
				assertKilled(sc.name+"/wrong_risk_score", mut, sc.contract)
			}

			// Mutation 4: Duplicate finding ID for each expected finding (14 mutations)
			for _, exp := range sc.contract.ExpectedIssues {
				mut := cloneReport(rep)
				for _, f := range mut.Findings {
					if f.ID == exp.ID {
						mut.Findings = append(mut.Findings, f)
						break
					}
				}
				assertKilled(sc.name+"/duplicate_"+exp.ID, mut, sc.contract)
			}

			// Mutation 5: Empty Evidence for each expected finding (14 mutations)
			for _, exp := range sc.contract.ExpectedIssues {
				mut := cloneReport(rep)
				for i := range mut.Findings {
					if mut.Findings[i].ID == exp.ID {
						mut.Findings[i].Evidence = "   "
					}
				}
				assertKilled(sc.name+"/empty_evidence_"+exp.ID, mut, sc.contract)
			}

			// Mutation 6: Altered Severity for each expected finding (14 mutations)
			for _, exp := range sc.contract.ExpectedIssues {
				mut := cloneReport(rep)
				for i := range mut.Findings {
					if mut.Findings[i].ID == exp.ID {
						if mut.Findings[i].Severity == model.SeverityWarn {
							mut.Findings[i].Severity = model.SeverityInfo
						} else {
							mut.Findings[i].Severity = model.SeverityWarn
						}
					}
				}
				assertKilled(sc.name+"/altered_severity_"+exp.ID, mut, sc.contract)
			}

			// Mutation 7: Extra unexpected finding / false positive (3 mutations)
			{
				mut := cloneReport(rep)
				mut.Findings = append(mut.Findings, model.Finding{
					ID:          "EXTRA-999",
					Category:    model.CategoryServices,
					Severity:    model.SeverityWarn,
					Title:       "Injected false positive",
					Evidence:    "synthetic-extra-evidence",
					Remediation: "none",
				})
				assertKilled(sc.name+"/extra_false_positive", mut, sc.contract)
			}

			// Mutation 8: Required check unexpectedly skipped (3 mutations)
			{
				mut := cloneReport(rep)
				mut.SkippedChecks = append(mut.SkippedChecks, model.SkippedItem{
					CheckID: "network.sshd",
					Reason:  "injected unexpected skip",
				})
				mut.Summary.SkippedCount = len(mut.SkippedChecks)
				assertKilled(sc.name+"/unexpected_skipped_check", mut, sc.contract)
			}
		})
	}

	if totalMutations != 72 || killedMutations != 72 {
		t.Fatalf("mutation kill rate = %d/%d, want 72/72 (100%%)", killedMutations, totalMutations)
	}
	t.Logf("Mutation self-test passed: %d/%d (100%%) injected mutations killed across all 8 fault classes", killedMutations, totalMutations)
}
