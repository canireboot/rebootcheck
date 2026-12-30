package corosync

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/canireboot/rebootcheck/internal/model"
	"github.com/canireboot/rebootcheck/internal/sys"
)

// QuorumState captures parsed Corosync votequorum metrics from `corosync-quorumtool -s`
// or Proxmox's `pvecm status` wrapper. Shared across Proxmox VE and Pacemaker/RHEL HA clusters.
type QuorumState struct {
	Source               string // "pvecm" or "corosync-quorumtool"
	Recognized           bool   // true only when Quorum:/Total votes: structure was parsed
	Nodes                int
	ExpectedVotes        int
	HighestExpected      int
	TotalVotes           int
	Quorum               int
	LocalVotes           int // active voting weight of the local node (defaults to 1 when uniform)
	LocalIdentityKnown   bool
	HasAsymmetricWeights bool
	MembershipVoteSum    int
	MembershipRows       int
	Quorate              bool
	TwoNodeMode          bool
	DynamicVotingFlags   []string // e.g. AutoTieBreaker, LastManStanding, AllowDownscale
	QDeviceConfigured    bool
	QDeviceAlive         bool
	QDeviceVoting        bool
	QDeviceVotes         int
	QDeviceFlags         string
	InaccessibleReason   string
}

// QuorumRuleIDs lets callers preserve platform-specific Rule IDs (e.g. PVE-001/PVE-002 on Proxmox)
// while reusing the exact same Corosync quorum prediction engine across platforms.
type QuorumRuleIDs struct {
	AlreadyLostID string // default "CORO-001", Proxmox "PVE-001"
	WillLoseID    string // default "CORO-002", Proxmox "PVE-002"
	Category      model.Category
	PlatformLabel string // e.g. "Proxmox VE" or "Corosync"
	StatusCmd     string // e.g. "pvecm status" or "corosync-quorumtool -s"
}

// DefaultRuleIDs returns the platform-neutral Corosync rule IDs for standalone/Pacemaker clusters,
// or Proxmox-compatible IDs when host.IsProxmox is true.
func DefaultRuleIDs(host model.HostInfo) QuorumRuleIDs {
	if host.IsProxmox {
		return QuorumRuleIDs{
			AlreadyLostID: "PVE-001",
			WillLoseID:    "PVE-002",
			Category:      model.CategoryVirt,
			PlatformLabel: "Proxmox VE",
			StatusCmd:     "pvecm status",
		}
	}
	return QuorumRuleIDs{
		AlreadyLostID: "CORO-001",
		WillLoseID:    "CORO-002",
		Category:      model.CategoryVirt,
		PlatformLabel: "Corosync",
		StatusCmd:     "corosync-quorumtool -s",
	}
}

// IsConfigured reports whether this host participates in a Corosync cluster.
// Genuine standalone Proxmox VE hosts lack both /etc/corosync/corosync.conf and /etc/pve/corosync.conf.
func IsConfigured(env sys.Env, host model.HostInfo) bool {
	if env.FileExists("/etc/corosync/corosync.conf") {
		return true
	}
	if host.IsProxmox && env.FileExists("/etc/pve/corosync.conf") {
		return true
	}
	return false
}

// CheckAll runs all Corosync cluster readiness checks:
// Quorum Loss Prediction, Voting Weight, QDevice Health (showing both outcomes if deciding),
// Dynamic/Conflicting/Inaccessible uncertainty, KNET Link Health, Redundant Link Failure, and Service Health.
func CheckAll(env sys.Env, host model.HostInfo) ([]model.Finding, bool) {
	configured := IsConfigured(env, host)
	hasQuorumTool := false
	if _, err := env.LookPath("corosync-quorumtool"); err == nil {
		hasQuorumTool = true
	}
	hasPVECM := false
	if host.IsProxmox {
		if _, err := env.LookPath("pvecm"); err == nil {
			hasPVECM = true
		}
	}
	if !configured && !hasQuorumTool && !hasPVECM {
		return nil, false
	}

	var findings []model.Finding
	checked := false

	if qFindings, ok := CheckQuorum(env, host, DefaultRuleIDs(host)); ok {
		checked = true
		findings = append(findings, qFindings...)
	}
	if linkFindings, ok := CheckKNETLinks(env, host); ok {
		checked = true
		findings = append(findings, linkFindings...)
	}
	if svcFindings, ok := CheckServiceHealth(env, host); ok {
		checked = true
		findings = append(findings, svcFindings...)
	}

	return findings, checked || configured
}

// CheckQuorum inspects live Corosync votequorum state (via `pvecm status` on Proxmox or
// `corosync-quorumtool -s` universally) and evaluates quorum loss, voting weight, QDevice health,
// and uncertainty conditions.
func CheckQuorum(env sys.Env, host model.HostInfo, ids QuorumRuleIDs) ([]model.Finding, bool) {
	state, applicable := InspectQuorumState(env, host)
	if !applicable {
		return nil, false
	}
	return EvaluateQuorum(state, host, ids), true
}

// InspectQuorumState reads live quorum state from `pvecm status` (when on Proxmox) or
// `corosync-quorumtool -s`, enriched with local voting weight and QDevice configuration from corosync.conf.
// Returns (state, applicable). Genuine standalone hosts return (zero, false).
func InspectQuorumState(env sys.Env, host model.HostInfo) (QuorumState, bool) {
	configured := IsConfigured(env, host)
	var raw string
	var source string
	var lastErr string
	toolNotQuorate := false

	if host.IsProxmox {
		if _, err := env.LookPath("pvecm"); err == nil {
			res := env.RunCmd(3*time.Second, "pvecm", "status")
			combined := strings.TrimSpace(res.Stdout + " " + res.Stderr)
			// Standalone Proxmox node reports "Corosync config '/etc/pve/corosync.conf' does not exist"
			if !configured && strings.Contains(strings.ToLower(combined), "does not exist") {
				return QuorumState{}, false
			}
			if res.ExitCode == 0 && strings.TrimSpace(res.Stdout) != "" {
				raw = res.Stdout
				source = "pvecm"
			} else if configured {
				lastErr = describeCmdFailure("pvecm status", res)
			}
		}
	}
	if raw == "" {
		if _, err := env.LookPath("corosync-quorumtool"); err == nil {
			res := env.RunCmd(3*time.Second, "corosync-quorumtool", "-s")
			// corosync-quorumtool -s uses 2 for not quorate and 1 for a generic error.
			if (res.ExitCode == 0 || res.ExitCode == 2) && strings.TrimSpace(res.Stdout) != "" {
				raw = res.Stdout
				source = "corosync-quorumtool"
				toolNotQuorate = res.ExitCode == 2
			} else if configured {
				lastErr = describeCmdFailure("corosync-quorumtool -s", res)
			}
		}
	}

	if raw == "" {
		if !configured {
			return QuorumState{}, false
		}
		reason := lastErr
		if reason == "" {
			reason = "neither `pvecm` nor `corosync-quorumtool` returned usable quorum output"
		}
		return QuorumState{
			Source:             "unavailable",
			Recognized:         false,
			InaccessibleReason: reason,
		}, true
	}

	st := ParseQuorumOutput(raw, source)
	if toolNotQuorate && st.Quorate {
		st.Recognized = false
		st.InaccessibleReason = "corosync-quorumtool exit status 2 conflicts with Quorate: Yes"
	}

	// Genuine standalone single-node without corosync.conf
	if !configured && st.Recognized && st.Nodes <= 1 && st.ExpectedVotes <= 1 && st.TotalVotes <= 1 && !st.QDeviceConfigured {
		return QuorumState{}, false
	}

	cfgText := readCorosyncConf(env, host)
	if cfgText != "" {
		enrichFromCorosyncConf(&st, cfgText, host.Hostname)
	}
	if st.LocalVotes <= 0 {
		st.LocalVotes = 1
	}

	return st, true
}

// ParseQuorumOutput parses the shared votequorum format produced by both `pvecm status` and `corosync-quorumtool -s`.
func ParseQuorumOutput(out, source string) QuorumState {
	st := QuorumState{
		Source: source,

		LocalVotes: 1,
	}

	sawStatus := false
	duplicate := false
	sawQuorum := false
	sawTotal := false
	var memberNodeVotes []int

	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "Nodes:"):
			st.Nodes = parseLeadingInt(strings.TrimPrefix(trimmed, "Nodes:"))
		case strings.HasPrefix(trimmed, "Expected votes:"):
			st.ExpectedVotes = parseLeadingInt(strings.TrimPrefix(trimmed, "Expected votes:"))
		case strings.HasPrefix(trimmed, "Highest expected:"):
			st.HighestExpected = parseLeadingInt(strings.TrimPrefix(trimmed, "Highest expected:"))
		case strings.HasPrefix(trimmed, "Total votes:"):
			duplicate = duplicate || sawTotal
			st.TotalVotes = parseLeadingInt(strings.TrimPrefix(trimmed, "Total votes:"))
			sawTotal = true
		case strings.HasPrefix(trimmed, "Node votes:"):
			if v := parseLeadingInt(strings.TrimPrefix(trimmed, "Node votes:")); v > 0 {
				st.LocalVotes = v
				st.LocalIdentityKnown = true
			}
		case strings.HasPrefix(trimmed, "Quorum:"):
			duplicate = duplicate || sawQuorum
			st.Quorum = parseLeadingInt(strings.TrimPrefix(trimmed, "Quorum:"))
			sawQuorum = true
		case strings.HasPrefix(trimmed, "Quorate:"):
			duplicate = duplicate || sawStatus
			val := strings.TrimSpace(strings.TrimPrefix(trimmed, "Quorate:"))
			st.Quorate = strings.EqualFold(val, "Yes")
			sawStatus = st.Quorate || strings.EqualFold(val, "No")
		case strings.HasPrefix(trimmed, "Flags:"):
			flagsText := strings.TrimSpace(strings.TrimPrefix(trimmed, "Flags:"))
			if strings.Contains(flagsText, "2Node") {
				st.TwoNodeMode = true
			}
			if strings.Contains(flagsText, "Qdevice") {
				st.QDeviceConfigured = true
			}
			for _, dyn := range []string{"AutoTieBreaker", "LastManStanding", "AllowDownscale"} {
				if strings.Contains(flagsText, dyn) {
					st.DynamicVotingFlags = append(st.DynamicVotingFlags, dyn)
				}
			}
		}

		// Membership rows in corosync-quorumtool -l / pvecm status:
		//   0x00000001          2 10.0.0.1 (local)
		//   0x00000000          1 Qdevice (A,V,NMW)
		fields := strings.Fields(trimmed)
		if len(fields) >= 3 && strings.HasPrefix(fields[0], "0x") {
			if v, err := strconv.Atoi(fields[1]); err == nil && v >= 0 {
				st.MembershipRows++
				st.MembershipVoteSum += v
				rest := strings.Join(fields[2:], " ")
				if strings.Contains(strings.ToLower(rest), "qdevice") {
					st.QDeviceConfigured = true
					st.QDeviceVotes = v
					st.QDeviceFlags = rest
					upper := strings.ToUpper(rest)
					if strings.Contains(upper, "(") {
						st.QDeviceAlive = (strings.Contains(upper, "(A,") || strings.Contains(upper, ",A,") || strings.Contains(upper, ",A)")) && !strings.Contains(upper, "NA")
						st.QDeviceVoting = (strings.Contains(upper, "(V,") || strings.Contains(upper, ",V,") || strings.Contains(upper, ",V)")) && !strings.Contains(upper, "NV")
						if v == 0 {
							st.QDeviceVoting = false
						}
					} else if strings.Contains(upper, "NR") || v == 0 {
						st.QDeviceAlive = false
						st.QDeviceVoting = false
					} else if v > 0 {
						st.QDeviceAlive = true
						st.QDeviceVoting = true
					}
				} else {
					memberNodeVotes = append(memberNodeVotes, v)
					if strings.Contains(rest, "(local)") && v > 0 {
						st.LocalVotes = v
						st.LocalIdentityKnown = true
					}
				}
			}
		}
	}

	if len(memberNodeVotes) > 1 {
		first := memberNodeVotes[0]
		for _, mv := range memberNodeVotes[1:] {
			if mv != first {
				st.HasAsymmetricWeights = true
				break
			}
		}
	}

	st.Recognized = !duplicate && sawStatus && sawQuorum && sawTotal && st.Quorum > 0 && st.TotalVotes > 0
	return st
}

// EvaluateQuorum applies pure deterministic Corosync quorum, voting weight, QDevice, and uncertainty rules.
func EvaluateQuorum(st QuorumState, host model.HostInfo, ids QuorumRuleIDs) []model.Finding {
	if ids.AlreadyLostID == "" {
		ids = DefaultRuleIDs(host)
	}
	var findings []model.Finding

	// 0. Inaccessible or unrecognized quorum evidence -> explicit uncertainty (never silent pass!)
	if !st.Recognized {
		reason := st.InaccessibleReason
		if reason == "" {
			reason = fmt.Sprintf("unrecognized membership/quorum format from `%s` (missing or invalid Quorate, Quorum or Total votes)", st.Source)
		}
		findings = append(findings, model.Finding{
			ID:          "CORO-007",
			Category:    ids.Category,
			Severity:    model.SeverityWarn,
			Title:       "Corosync quorum state could not be reliably verified (incomplete evidence)",
			Detail:      "Corosync is configured on this host, but live quorum membership could not be parsed or accessed. Do not treat this as a safe-to-reboot pass.",
			Evidence:    reason,
			Remediation: fmt.Sprintf("Run `sudo %s` directly and confirm Total votes, local vote weight, and Quorum before rebooting.", ids.StatusCmd),
		})
		return findings
	}

	// 1. Cluster is ALREADY not quorate (PVE-001 / CORO-001) — always a proven blocker
	if !st.Quorate {
		detail := "Cluster quorum is currently lost. Rebooting this node risks further cluster split or HA fencing."
		if host.IsProxmox {
			detail = "Cluster quorum is currently lost (/etc/pve is read-only). Rebooting this node risks further cluster split or HA fencing."
		}
		findings = append(findings, model.Finding{
			ID:          ids.AlreadyLostID,
			Category:    ids.Category,
			Severity:    model.SeverityCritical,
			Title:       fmt.Sprintf("%s cluster is ALREADY not quorate", ids.PlatformLabel),
			Detail:      detail,
			Evidence:    fmt.Sprintf("Total votes=%d, Quorum=%d, Quorate=No", st.TotalVotes, st.Quorum),
			Remediation: fmt.Sprintf("Restore offline cluster nodes or QDevice before rebooting (`%s`).", ids.StatusCmd),
		})
		return findings
	}

	// 2. Conflicting snapshot checks -> explicit uncertainty
	if st.TotalVotes < st.Quorum {
		findings = append(findings, model.Finding{
			ID:          "CORO-007",
			Category:    ids.Category,
			Severity:    model.SeverityWarn,
			Title:       "Conflicting Corosync quorum snapshot (Quorate=Yes while Total votes < Quorum)",
			Detail:      "Observed quorum header is internally inconsistent; fixed vote subtraction is unreliable.",
			Evidence:    fmt.Sprintf("Total votes=%d, Quorum=%d, Quorate=Yes", st.TotalVotes, st.Quorum),
			Remediation: fmt.Sprintf("Re-run `sudo %s` and inspect `journalctl -u corosync` before rebooting.", ids.StatusCmd),
		})
		return findings
	}
	if st.MembershipRows > 0 && st.MembershipVoteSum != st.TotalVotes {
		findings = append(findings, model.Finding{
			ID:          "CORO-007",
			Category:    ids.Category,
			Severity:    model.SeverityWarn,
			Title:       "Conflicting Corosync membership vote sum vs header Total votes",
			Detail:      "Sum of membership table votes disagrees with header Total votes (cluster may be mid-transition). Reboot safety is uncertain.",
			Evidence:    fmt.Sprintf("Header Total votes=%d vs membership row sum=%d (%d rows)", st.TotalVotes, st.MembershipVoteSum, st.MembershipRows),
			Remediation: fmt.Sprintf("Wait for Corosync membership to stabilize and re-run `sudo %s`.", ids.StatusCmd),
		})
		return findings
	}

	// 3. Unsupported dynamic voting flags or missing local identity with asymmetric weights -> explicit uncertainty
	if len(st.DynamicVotingFlags) > 0 {
		findings = append(findings, model.Finding{
			ID:          "CORO-007",
			Category:    ids.Category,
			Severity:    model.SeverityWarn,
			Title:       fmt.Sprintf("Dynamic Corosync voting mode active (%s) — quorum outcome uncertain", strings.Join(st.DynamicVotingFlags, ", ")),
			Detail:      "Dynamic votequorum options alter quorum thresholds or tie-breaking dynamically during membership changes; fixed vote subtraction alone cannot certify survival.",
			Evidence:    fmt.Sprintf("Flags=%s, Total votes=%d, Quorum=%d", strings.Join(st.DynamicVotingFlags, ","), st.TotalVotes, st.Quorum),
			Remediation: fmt.Sprintf("Review Corosync dynamic quorum settings (`corosync.conf` + `%s`) before rebooting.", ids.StatusCmd),
		})
	}
	if !st.LocalIdentityKnown && (st.HasAsymmetricWeights || st.MembershipRows == 0) {
		findings = append(findings, model.Finding{
			ID:          "CORO-007",
			Category:    ids.Category,
			Severity:    model.SeverityWarn,
			Title:       "Local Corosync node voting weight could not be uniquely identified",
			Detail:      "Membership weights are missing or asymmetric and no `(local)` marker or hostname match confirmed this node's exact weight.",
			Evidence:    fmt.Sprintf("Total votes=%d, Quorum=%d, membership rows=%d", st.TotalVotes, st.Quorum, st.MembershipRows),
			Remediation: fmt.Sprintf("Confirm local node weight in `corosync.conf` and `%s` before rebooting.", ids.StatusCmd),
		})
	}

	// 4. Fixed-vote Quorum Loss Prediction accounting for LocalVotes weight (never double-counting QDevice!)
	localVotes := st.LocalVotes
	if localVotes <= 0 {
		localVotes = 1
	}
	postVotes := st.TotalVotes - localVotes
	if st.TotalVotes >= localVotes && st.Quorum > 0 && postVotes < st.Quorum {
		title := fmt.Sprintf("Rebooting this %s node will break cluster quorum", ids.PlatformLabel)
		detail := fmt.Sprintf("Cluster currently has %d votes (quorum requires %d; this node holds %d vote(s)). Subtracting this node's active votes leaves %d vote(s), breaking quorum across surviving nodes.", st.TotalVotes, st.Quorum, localVotes, postVotes)
		if host.IsProxmox {
			title = "Rebooting this Proxmox node will break cluster quorum"
			detail = fmt.Sprintf("Cluster currently has %d votes (quorum requires %d; this node holds %d vote(s)). Taking this node offline drops votes to %d, locking /etc/pve read-only across all surviving nodes and blocking VM starts.", st.TotalVotes, st.Quorum, localVotes, postVotes)
		}
		evidence := fmt.Sprintf("Total votes=%d, Quorum=%d -> post-reboot votes=%d", st.TotalVotes, st.Quorum, postVotes)
		if localVotes > 1 {
			evidence = fmt.Sprintf("Total votes=%d, Local weight=%d, Quorum=%d -> post-reboot votes=%d", st.TotalVotes, localVotes, st.Quorum, postVotes)
		}
		findings = append(findings, model.Finding{
			ID:          ids.WillLoseID,
			Category:    ids.Category,
			Severity:    model.SeverityCritical,
			Title:       title,
			Detail:      detail,
			Evidence:    evidence,
			Remediation: "Bring offline cluster members online or configure a healthy corosync QDevice before rebooting this host.",
		})
	} else if st.QDeviceConfigured && st.QDeviceVoting && st.QDeviceVotes > 0 && st.Quorum > 0 {
		// 5. Deciding QDevice vote: do NOT assume QDevice keeps voting after membership change -> show BOTH outcomes!
		withoutQDevice := postVotes - st.QDeviceVotes
		if postVotes >= st.Quorum && withoutQDevice < st.Quorum {
			findings = append(findings, model.Finding{
				ID:          "CORO-004B",
				Category:    ids.Category,
				Severity:    model.SeverityWarn,
				Title:       "Post-reboot quorum depends on Corosync QDevice tie-breaker vote",
				Detail:      fmt.Sprintf("Surviving cluster quorum is conditional on the QDevice continuing to cast its %d vote(s) after this node leaves. Outcome WITH QDevice vote: %d >= %d (quorate). Outcome WITHOUT QDevice vote (e.g., QNetd unreachable or ffsplit/lms refusal): %d < %d (QUORUM LOST).", st.QDeviceVotes, postVotes, st.Quorum, withoutQDevice, st.Quorum),
				Evidence:    fmt.Sprintf("Total=%d, Local=%d, QDevice=%d, Quorum=%d -> with QDevice=%d (quorate) | without QDevice=%d (quorum lost)", st.TotalVotes, localVotes, st.QDeviceVotes, st.Quorum, postVotes, withoutQDevice),
				Remediation: "Verify QDevice algorithm & QNetd health (`corosync-qdevice-tool -s`) before rebooting, or wait until additional cluster nodes are online.",
			})
		}
	}

	// 6. Voting Weight Warning (CORO-003): Asymmetric local voting weight > 1 (when still quorate)
	if localVotes > 1 && st.Quorum > 0 && postVotes >= st.Quorum {
		findings = append(findings, model.Finding{
			ID:          "CORO-003",
			Category:    ids.Category,
			Severity:    model.SeverityWarn,
			Title:       fmt.Sprintf("Local Corosync node carries asymmetric voting weight (%d votes)", localVotes),
			Detail:      "Non-uniform quorum_votes weights shrink surviving cluster margin faster than node count implies. Verify remaining nodes still hold quorum under any concurrent failure.",
			Evidence:    fmt.Sprintf("Local votes=%d, Total votes=%d, Quorum=%d -> post-reboot votes=%d", localVotes, st.TotalVotes, st.Quorum, postVotes),
			Remediation: fmt.Sprintf("Review `quorum_votes` in corosync.conf and confirm cluster margin (`%s`).", ids.StatusCmd),
		})
	}

	// 7. QDevice Health (CORO-004): QDevice configured but not alive or not voting (including 0-vote QDevice)
	if st.QDeviceConfigured && (!st.QDeviceAlive || !st.QDeviceVoting) {
		sev := model.SeverityHigh
		if postVotes <= st.Quorum {
			sev = model.SeverityCritical
		}
		ev := fmt.Sprintf("QDevice configured in Corosync, but not actively voting (votes=%d)", st.QDeviceVotes)
		if st.QDeviceFlags != "" {
			ev = fmt.Sprintf("QDevice status: %s (votes=%d, alive=%v, voting=%v)", st.QDeviceFlags, st.QDeviceVotes, st.QDeviceAlive, st.QDeviceVoting)
		}
		findings = append(findings, model.Finding{
			ID:          "CORO-004",
			Category:    ids.Category,
			Severity:    sev,
			Title:       "Corosync QDevice tie-breaker is unhealthy or casting 0 votes",
			Detail:      "Cluster has a configured QDevice, but it is unreachable or currently casting 0 votes. Do not assume it will preserve quorum when this node leaves.",
			Evidence:    ev,
			Remediation: "Check `systemctl status corosync-qdevice` and `corosync-qdevice-tool -s` on this node and the QNetd host before rebooting.",
		})
	}

	return findings
}

func describeCmdFailure(cmd string, res sys.CmdResult) string {
	msg := strings.TrimSpace(res.Stderr)
	if msg == "" {
		msg = strings.TrimSpace(res.Stdout)
	}
	if res.Err != nil && strings.Contains(strings.ToLower(res.Err.Error()), "deadline") {
		return fmt.Sprintf("`%s` timed out", cmd)
	}
	if msg != "" {
		if len(msg) > 140 {
			msg = msg[:140] + "..."
		}
		return fmt.Sprintf("`%s` failed (exit %d): %s", cmd, res.ExitCode, msg)
	}
	return fmt.Sprintf("`%s` failed with exit code %d", cmd, res.ExitCode)
}

func readCorosyncConf(env sys.Env, host model.HostInfo) string {
	paths := []string{"/etc/corosync/corosync.conf"}
	if host.IsProxmox {
		paths = []string{"/etc/pve/corosync.conf", "/etc/corosync/corosync.conf"}
	}
	for _, p := range paths {
		if b, err := env.ReadFile(p); err == nil {
			return string(b)
		}
	}
	return ""
}

// enrichFromCorosyncConf parses two_node, quorum.device, and local node quorum_votes from corosync.conf.
func enrichFromCorosyncConf(st *QuorumState, cfg, hostname string) {
	lines := strings.Split(cfg, "\n")
	inDevice := false
	inNode := false
	nodeName := ""
	nodeVotes := 0
	shortHost := strings.SplitN(strings.ToLower(hostname), ".", 2)[0]
	var confWeights []int

	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if idx := strings.Index(line, "#"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "two_node:") && strings.Contains(line, "1") {
			st.TwoNodeMode = true
		}
		for _, dyn := range []string{"auto_tie_breaker", "last_man_standing", "allow_downscale"} {
			if strings.HasPrefix(line, dyn+":") && strings.Contains(line, "1") {
				already := false
				for _, f := range st.DynamicVotingFlags {
					if strings.EqualFold(f, strings.ReplaceAll(dyn, "_", "")) {
						already = true
						break
					}
				}
				if !already {
					st.DynamicVotingFlags = append(st.DynamicVotingFlags, dyn)
				}
			}
		}
		if strings.HasPrefix(line, "device") && strings.Contains(line, "{") {
			inDevice = true
			st.QDeviceConfigured = true
			continue
		}
		if inDevice && strings.Contains(line, "}") {
			inDevice = false
			continue
		}
		if strings.HasPrefix(line, "node") && strings.Contains(line, "{") {
			inNode = true
			nodeName = ""
			nodeVotes = 0
			continue
		}
		if inNode {
			if strings.Contains(line, "}") {
				w := nodeVotes
				if w <= 0 {
					w = 1
				}
				confWeights = append(confWeights, w)
				if nodeName != "" && shortHost != "" {
					shortNode := strings.SplitN(strings.ToLower(nodeName), ".", 2)[0]
					if shortNode == shortHost {
						if nodeVotes > 0 && !st.LocalIdentityKnown {
							st.LocalVotes = nodeVotes
						}
						st.LocalIdentityKnown = true
					}
				}
				inNode = false
				continue
			}
			if strings.HasPrefix(line, "name:") {
				nodeName = strings.TrimSpace(strings.TrimPrefix(line, "name:"))
			} else if strings.HasPrefix(line, "quorum_votes:") {
				nodeVotes = parseLeadingInt(strings.TrimPrefix(line, "quorum_votes:"))
			}
		}
	}

	if len(confWeights) > 1 {
		first := confWeights[0]
		for _, w := range confWeights[1:] {
			if w != first {
				st.HasAsymmetricWeights = true
				break
			}
		}
	}
}

func parseLeadingInt(s string) int {
	fields := strings.Fields(strings.TrimSpace(s))
	if len(fields) == 0 {
		return 0
	}
	v, err := strconv.ParseUint(fields[0], 10, 32)
	if err != nil {
		return 0
	}
	return int(v)
}
