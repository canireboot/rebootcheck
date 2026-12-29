package checks

import (
	"bytes"
	"fmt"
	"math/rand"
	"strings"
	"testing"
	"time"

	"github.com/canireboot/rebootcheck/internal/model"
	"github.com/canireboot/rebootcheck/internal/output"
	"github.com/canireboot/rebootcheck/internal/sys"
)

// TestComputeSummaryWithSkipsInvariants is a generalized property test verifying that
// incomplete evidence (skipped > 0) NEVER yields SAFE, scores remain bounded [0,100],
// and Text/Markdown renderers always surface skipped checks without printing a green-light banner.
func TestComputeSummaryWithSkipsInvariants(t *testing.T) {
	rng := rand.New(rand.NewSource(20261229))
	severities := []model.Severity{
		model.SeverityPass,
		model.SeverityInfo,
		model.SeverityWarn,
		model.SeverityHigh,
		model.SeverityCritical,
	}

	for trial := 0; trial < 300; trial++ {
		numFindings := rng.Intn(8)
		findings := make([]model.Finding, 0, numFindings)
		for i := 0; i < numFindings; i++ {
			sev := severities[rng.Intn(len(severities))]
			findings = append(findings, model.Finding{
				ID:       fmt.Sprintf("TEST-%03d", i+1),
				Category: model.CategoryServices,
				Severity: sev,
				Title:    "Synthetic finding",
			})
		}

		numSkipped := rng.Intn(4)
		skipped := make([]model.SkippedItem, 0, numSkipped)
		for i := 0; i < numSkipped; i++ {
			skipped = append(skipped, model.SkippedItem{
				CheckID: fmt.Sprintf("check.skip_%d", i+1),
				Reason:  "required command unavailable",
			})
		}

		sum := ComputeSummaryWithSkips(findings, skipped)

		if sum.RiskScore < 0 || sum.RiskScore > 100 {
			t.Fatalf("trial %d: RiskScore=%d out of [0,100] bounds", trial, sum.RiskScore)
		}
		if sum.SkippedCount != len(skipped) {
			t.Fatalf("trial %d: SkippedCount=%d != len(skipped)=%d", trial, sum.SkippedCount, len(skipped))
		}
		if sum.TotalChecks != len(findings) {
			t.Fatalf("trial %d: TotalChecks=%d != len(findings)=%d", trial, sum.TotalChecks, len(findings))
		}
		if len(skipped) > 0 && sum.Verdict == model.VerdictSafe {
			t.Fatalf("trial %d: incomplete checks (%d skipped) returned SAFE (findings=%+v)", trial, len(skipped), findings)
		}
		if (sum.CriticalCount > 0 || sum.RiskScore >= 60) && sum.Verdict != model.VerdictDoNotReboot {
			t.Fatalf("trial %d: critical=%d score=%d must yield DO_NOT_REBOOT, got %s", trial, sum.CriticalCount, sum.RiskScore, sum.Verdict)
		}

		// Verify Text & Markdown renderers surface skipped checks whenever present
		if len(skipped) > 0 && trial < 30 {
			rep := model.Report{
				SchemaVersion: "1.0",
				ToolVersion:   "0.1.1",
				Host: model.HostInfo{
					Hostname:  "prop-host",
					Kernel:    "6.8.0",
					IsProxmox: trial%2 == 0,
					IsRoot:    true,
				},
				Summary:       sum,
				Findings:      findings,
				SkippedChecks: skipped,
			}

			var txt bytes.Buffer
			output.RenderText(&txt, rep, output.TextOptions{Color: false, OnlyIssues: true})
			txtStr := txt.String()
			if !strings.Contains(txtStr, "INCOMPLETE / SKIPPED CHECKS") {
				t.Fatalf("trial %d: RenderText omitted skipped checks section:\n%s", trial, txtStr)
			}
			if !strings.Contains(txtStr, skipped[0].CheckID) {
				t.Fatalf("trial %d: RenderText omitted skipped check ID %q:\n%s", trial, skipped[0].CheckID, txtStr)
			}
			if strings.Contains(txtStr, "No blocking issues or warnings detected.") {
				t.Fatalf("trial %d: RenderText printed false green banner with skipped checks:\n%s", trial, txtStr)
			}

			var md bytes.Buffer
			output.RenderMarkdown(&md, rep, true)
			mdStr := md.String()
			if !strings.Contains(mdStr, "## Incomplete / Skipped Checks") {
				t.Fatalf("trial %d: RenderMarkdown omitted skipped checks section (isProxmox=%v):\n%s", trial, rep.Host.IsProxmox, mdStr)
			}
			if !strings.Contains(mdStr, skipped[0].CheckID) {
				t.Fatalf("trial %d: RenderMarkdown omitted skipped check ID %q:\n%s", trial, skipped[0].CheckID, mdStr)
			}
		}
	}
}

// TestAllChecksSuppressPassWhenSkipped verifies structurally across every registered check module
// that returning any SkippedItem prohibits emitting a SeverityPass (*-000) finding in that module.
func TestAllChecksSuppressPassWhenSkipped(t *testing.T) {
	scenarios := []struct {
		name  string
		setup func() *sys.MockEnv
	}{
		{
			name: "empty unreadable host as non-root",
			setup: func() *sys.MockEnv {
				env := sys.NewMockEnv()
				env.Root = false
				env.Binaries["sshd"] = "/usr/sbin/sshd"
				env.Binaries["zpool"] = "/usr/sbin/zpool"
				env.Commands["zpool status"] = sys.CmdResult{ExitCode: 1, Stderr: "permission denied"}
				return env
			},
		},
		{
			name: "host with failing systemd D-Bus",
			setup: func() *sys.MockEnv {
				env := sys.NewMockEnv()
				env.Binaries["systemctl"] = "/usr/bin/systemctl"
				env.Commands["systemctl --failed --no-legend --plain --no-pager"] = sys.CmdResult{
					ExitCode: 1,
					Stderr:   "Failed to connect to bus: No such file or directory",
				}
				env.Commands["systemctl list-units --type=service --state=running --no-legend --plain --no-pager"] = sys.CmdResult{
					ExitCode: 1,
					Stderr:   "Failed to connect to bus: No such file or directory",
				}
				env.Commands["systemctl list-unit-files --type=service --no-legend --plain --no-pager"] = sys.CmdResult{
					ExitCode: 1,
					Stderr:   "Failed to connect to bus: No such file or directory",
				}
				env.Commands["systemctl is-active ssh.service"] = sys.CmdResult{
					ExitCode: 1,
					Stderr:   "Failed to connect to bus",
				}
				return env
			},
		},
	}

	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			env := sc.setup()
			host := InspectHost(env)
			for _, chk := range AllChecks() {
				findings, skipped := chk.Run(env, host)
				if len(skipped) == 0 {
					continue
				}
				for _, f := range findings {
					if f.Severity == model.SeverityPass {
						t.Errorf("check %q emitted PASS finding %s despite %d skipped check(s): %+v", chk.ID, f.ID, len(skipped), skipped)
					}
				}
			}
		})
	}
}

// TestNginxConfigFallbackWhenNginxTExitsNonZero prevents regression of ADR-004 bug #1 (RC-06):
// when an SSL cert referenced in nginx config is deleted from disk, `nginx -T` itself exits 1
// without dumping config; CheckConfigDrift must fall back to reading /etc/nginx files directly.
func TestNginxConfigFallbackWhenNginxTExitsNonZero(t *testing.T) {
	bootUnix := int64(1700000000)
	env := sys.NewMockEnv()
	env.Files["/proc/stat"] = fmt.Sprintf("btime %d\n", bootUnix)
	env.Dirs["/proc"] = []string{"200", "201"}
	env.Files["/proc/200/comm"] = "nginx\n"
	env.Files["/proc/200/stat"] = makeProcStat(200, "nginx", 1, 1000)
	env.Files["/proc/201/comm"] = "nginx\n"
	env.Files["/proc/201/stat"] = makeProcStat(201, "nginx", 200, 1000)
	env.Binaries["nginx"] = "/usr/sbin/nginx"
	env.Commands["nginx -T"] = sys.CmdResult{
		ExitCode: 1,
		Stderr:   `nginx: [emerg] cannot load certificate "/etc/letsencrypt/live/api.example.com/fullchain.pem": BIO_new_file() failed`,
	}
	env.Files["/etc/nginx/nginx.conf"] = "events {}\nhttp { include /etc/nginx/conf.d/*.conf; }\n"
	env.Files["/etc/nginx/conf.d/api.conf"] = `server {
    listen 443 ssl;
    ssl_certificate /etc/letsencrypt/live/api.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/api.example.com/privkey.pem;
}`

	findings, _ := CheckConfigDrift(env, InspectHost(env))
	if !hasFindingID(findings, "DRIFT-003") {
		t.Fatalf("expected DRIFT-003 via direct /etc/nginx fallback when `nginx -T` exits 1, got: %+v", findings)
	}

	// Legitimate case: when cert files exist on disk and nginx -T succeeds, DRIFT-003 must not fire.
	env.Files["/etc/letsencrypt/live/api.example.com/fullchain.pem"] = "-----BEGIN CERTIFICATE-----\n"
	env.Files["/etc/letsencrypt/live/api.example.com/privkey.pem"] = "-----BEGIN PRIVATE KEY-----\n"
	env.Commands["nginx -T"] = sys.CmdResult{
		ExitCode: 0,
		Stdout:   env.Files["/etc/nginx/conf.d/api.conf"],
	}
	env.ModTimes["/etc/nginx/nginx.conf"] = time.Unix(bootUnix-100, 0)
	env.ModTimes["/etc/nginx/conf.d/api.conf"] = time.Unix(bootUnix-100, 0)

	cleanFindings, _ := CheckConfigDrift(env, InspectHost(env))
	if hasFindingID(cleanFindings, "DRIFT-003") {
		t.Fatalf("valid nginx certs on disk must not trigger DRIFT-003, got: %+v", cleanFindings)
	}
}

// TestNetplanReadOnlyValidationViaNetplanGet prevents regression of ADR-004 bug #2 (RC-07):
// broken netplan YAML must be caught strictly via read-only `netplan get` (never `netplan status` or `apply`).
func TestNetplanReadOnlyValidationViaNetplanGet(t *testing.T) {
	env := sys.NewMockEnv()
	env.Files["/etc/os-release"] = "ID=ubuntu\nID_LIKE=debian\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\n"
	env.Files["/etc/netplan/01-netcfg.yaml"] = "network:\n  version: 2\n  ethernets:\n    eth0:\n      bad_key: [unclosed\n"
	env.Binaries["netplan"] = "/usr/sbin/netplan"
	env.Commands["netplan get"] = sys.CmdResult{
		ExitCode: 1,
		Stderr:   "Error in network definition: /etc/netplan/01-netcfg.yaml:5:16: Invalid YAML",
	}

	findings, _ := CheckNetworkAndSSH(env, InspectHost(env))
	if !hasFindingID(findings, "NET-006") {
		t.Fatalf("expected NET-006 for invalid netplan YAML via `netplan get`, got: %+v", findings)
	}

	// Legitimate case: clean `netplan get` exit 0 must not trigger NET-006.
	env.Commands["netplan get"] = sys.CmdResult{ExitCode: 0, Stdout: "network:\n  version: 2\n"}
	cleanFindings, _ := CheckNetworkAndSSH(env, InspectHost(env))
	if hasFindingID(cleanFindings, "NET-006") {
		t.Fatalf("valid netplan YAML must not trigger NET-006, got: %+v", cleanFindings)
	}
}

// TestNetworkDriftFallbackWithoutIproute2 prevents regression of ADR-004 bug #4 (RC-09):
// minimal Linux images lacking the `ip` binary must still detect DRIFT-002 via pure-Go LocalIPv4s().
func TestNetworkDriftFallbackWithoutIproute2(t *testing.T) {
	bootUnix := int64(1700000000)
	env := sys.NewMockEnv()
	env.Files["/etc/os-release"] = "ID=rocky\nID_LIKE=\"rhel centos fedora\"\nPRETTY_NAME=\"Rocky Linux 9.4\"\n"
	env.Files["/proc/stat"] = fmt.Sprintf("btime %d\n", bootUnix)
	// Deliberately do NOT register "ip" in env.Binaries (minimal container/image without iproute2).
	env.LocalIPs = []string{"127.0.0.1", "10.20.0.50"}
	env.Files["/etc/NetworkManager/system-connections/eth0.nmconnection"] = `[connection]
id=eth0
type=ethernet

[ipv4]
method=manual
address1=10.20.0.99/24,10.20.0.1
`

	findings, _ := CheckConfigDrift(env, InspectHost(env))
	if !hasFindingID(findings, "DRIFT-002") {
		t.Fatalf("expected DRIFT-002 via LocalIPv4s() fallback when iproute2 is absent, got: %+v", findings)
	}

	// Legitimate case: matching live IP via LocalIPv4s() must not trigger DRIFT-002.
	env.LocalIPs = []string{"127.0.0.1", "10.20.0.99"}
	cleanFindings, _ := CheckConfigDrift(env, InspectHost(env))
	if hasFindingID(cleanFindings, "DRIFT-002") {
		t.Fatalf("matching LocalIPv4s() must not trigger DRIFT-002, got: %+v", cleanFindings)
	}
}
