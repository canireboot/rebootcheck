package proxmox

import (
	"fmt"
	"strings"
	"time"

	"github.com/canireboot/rebootcheck/internal/model"
	"github.com/canireboot/rebootcheck/internal/sys"
)

// HAStatus summarizes Proxmox HA Manager state and shutdown policy.
type HAStatus struct {
	Available       bool
	ShutdownPolicy  string          // conditional, migrate, freeze, failover (from node/datacenter config)
	ManagedStarted  map[string]bool // "vm:100" or "ct:200" managed by HA with state=started
	LocalHAServices []string
	OtherActiveLRMs int
	ErrorLines      []string
}

// CheckHost runs Proxmox VE specific hypervisor checks (VM/LXC guests and HA Manager).
// Corosync quorum/KNET/QDevice and Ceph MON/OSD/noout are handled by their respective peer modules
// (internal/checks/corosync and internal/checks/ceph).
func CheckHost(env sys.Env, host model.HostInfo) ([]model.Finding, bool) {
	findings, _ := InspectHost(env, host)
	return findings, host.IsProxmox
}

// InspectHost reports inventory gaps separately from confirmed guest risks.
func InspectHost(env sys.Env, host model.HostInfo) ([]model.Finding, []model.SkippedItem) {
	if !host.IsProxmox {
		return nil, nil
	}
	ha := InspectHAStatus(env, host)
	findings, skips := checkGuestsWithHA(env, ha)
	if !ha.Available && env.FileExists("/etc/pve/ha/resources.cfg") {
		skips = append(skips, model.SkippedItem{CheckID: "virt.ha", Reason: "HA resources configured but ha-manager status unavailable"})
	}
	return append(findings, evaluateHAManager(ha)...), skips
}

// CheckPmxcfsDrift checks whether Proxmox's cluster filesystem (/etc/pve/corosync.conf)
// diverges from the local /etc/corosync/corosync.conf (DRIFT-007).
func CheckPmxcfsDrift(env sys.Env, host model.HostInfo) []model.Finding {
	if !host.IsProxmox && !env.FileExists("/etc/pve/corosync.conf") {
		return nil
	}
	pveCfg, err1 := env.ReadFile("/etc/pve/corosync.conf")
	etcCfg, err2 := env.ReadFile("/etc/corosync/corosync.conf")
	if err1 != nil || err2 != nil {
		return nil
	}
	if strings.TrimSpace(string(pveCfg)) == strings.TrimSpace(string(etcCfg)) {
		return nil
	}
	return []model.Finding{{
		ID:          "DRIFT-007",
		Category:    model.CategoryDrift,
		Severity:    model.SeverityHigh,
		Title:       "/etc/pve/corosync.conf differs from /etc/corosync/corosync.conf",
		Detail:      "Local corosync configuration is out of sync with the Proxmox cluster filesystem (pmxcfs). Rebooting can cause quorum failure or HA fencing.",
		Evidence:    "Contents of /etc/pve/corosync.conf and /etc/corosync/corosync.conf diverge",
		Remediation: "Inspect `diff -u /etc/corosync/corosync.conf /etc/pve/corosync.conf` and ensure config_version matches across cluster nodes.",
	}}
}

// CheckGuests inspects running Proxmox VMs and LXCs without external HA context (backward-compatible helper).
func CheckGuests(env sys.Env) []model.Finding {
	findings, _ := checkGuestsWithHA(env, HAStatus{ManagedStarted: make(map[string]bool)})
	return findings
}

// CheckHAManager inspects `ha-manager status` directly (backward-compatible helper).
func CheckHAManager(env sys.Env, host model.HostInfo) []model.Finding {
	return evaluateHAManager(InspectHAStatus(env, host))
}

// InspectHAStatus collects read-only HA Manager state, HA-managed guest inventory, and configured shutdown_policy.
func InspectHAStatus(env sys.Env, host model.HostInfo) HAStatus {
	ha := HAStatus{
		ManagedStarted: make(map[string]bool),
		ShutdownPolicy: readHAShutdownPolicy(env, host),
	}

	// Read /etc/pve/ha/resources.cfg to identify HA-managed guests even if ha-manager output omits details
	if raw, err := env.ReadFile("/etc/pve/ha/resources.cfg"); err == nil {
		var curSID string
		curState := "started"
		flushRes := func() {
			if curSID != "" && (curState == "started" || curState == "") {
				ha.ManagedStarted[curSID] = true
			}
		}
		for _, line := range strings.Split(string(raw), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			if strings.HasPrefix(trimmed, "vm:") || strings.HasPrefix(trimmed, "ct:") {
				flushRes()
				fields := strings.Fields(trimmed)
				curSID = strings.ToLower(fields[0])
				if strings.HasSuffix(curSID, ":") && len(fields) > 1 {
					curSID += fields[1]
				}
				curState = "started"
				continue
			}
			if curSID != "" && strings.HasPrefix(trimmed, "state ") {
				curState = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(trimmed, "state ")))
			}
		}
		flushRes()
	}

	if _, err := env.LookPath("ha-manager"); err != nil {
		return ha
	}
	res := env.RunCmd(3*time.Second, "ha-manager", "status")
	if res.ExitCode != 0 || strings.TrimSpace(res.Stdout) == "" {
		return ha
	}

	shortHost := strings.SplitN(strings.ToLower(host.Hostname), ".", 2)[0]
	for _, rawLine := range strings.Split(res.Stdout, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		low := strings.ToLower(line)

		if low == "quorum ok" {
			ha.Available = true
		}
		if strings.HasPrefix(low, "lrm ") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				node := strings.SplitN(strings.ToLower(fields[1]), ".", 2)[0]
				if strings.Contains(low, "fence") || strings.Contains(low, "error") || strings.Contains(low, "lost") {
					ha.ErrorLines = append(ha.ErrorLines, line)
				} else if node != shortHost && (strings.Contains(low, "(active") || strings.Contains(low, "(idle")) {
					ha.OtherActiveLRMs++
				}
			}
			continue
		}
		if strings.HasPrefix(low, "service ") {
			fields := strings.Fields(line)
			sid := ""
			if len(fields) >= 2 {
				sid = strings.ToLower(fields[1])
			}
			if strings.Contains(low, "error") || strings.Contains(low, "fence") || strings.Contains(low, "freeze") {
				ha.ErrorLines = append(ha.ErrorLines, line)
			}
			if sid != "" && strings.Contains(low, "started") {
				ha.ManagedStarted[sid] = true
			}
			if shortHost != "" && strings.Contains(low, "("+shortHost+",") && strings.Contains(low, "started") && sid != "" {
				ha.LocalHAServices = append(ha.LocalHAServices, sid)
			}
		}
	}

	return ha
}

func readHAShutdownPolicy(env sys.Env, host model.HostInfo) string {
	shortHost := strings.SplitN(host.Hostname, ".", 2)[0]
	if shortHost != "" {
		if raw, err := env.ReadFile(fmt.Sprintf("/etc/pve/nodes/%s/config", shortHost)); err == nil {
			for _, line := range strings.Split(string(raw), "\n") {
				trimmed := strings.TrimSpace(line)
				if strings.HasPrefix(trimmed, "ha-shutdown-policy:") {
					return strings.TrimSpace(strings.TrimPrefix(trimmed, "ha-shutdown-policy:"))
				}
			}
		}
	}
	if raw, err := env.ReadFile("/etc/pve/datacenter.cfg"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "ha:") {
				for _, part := range strings.Split(strings.TrimPrefix(trimmed, "ha:"), ",") {
					part = strings.TrimSpace(part)
					if strings.HasPrefix(part, "shutdown_policy=") {
						return strings.TrimPrefix(part, "shutdown_policy=")
					}
				}
			}
		}
	}
	return "conditional"
}

// RunningGuests shares the same inventory validation between preflight and verification.
func RunningGuests(env sys.Env) ([]model.GuestRecord, []model.SkippedItem) {
	var skipped []model.SkippedItem
	skip := func(reason string) {
		skipped = append(skipped, model.SkippedItem{CheckID: "virt.guests", Reason: reason})
	}
	list := func(tool string, statusIndex int) []model.GuestRecord {
		if _, err := env.LookPath(tool); err != nil {
			skip(tool + " not available")
			return nil
		}
		res := env.RunCmd(4*time.Second, tool, "list")
		lines := strings.Split(strings.TrimSpace(res.Stdout), "\n")
		header := strings.Fields(lines[0])
		if res.ExitCode != 0 || len(header) <= statusIndex || header[0] != "VMID" || !strings.EqualFold(header[statusIndex], "status") {
			skip(tool + " list failed or returned an unrecognized header")
			return nil
		}
		var running []model.GuestRecord
		for _, line := range lines[1:] {
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			if len(fields) <= statusIndex || strings.Trim(fields[0], "0123456789") != "" {
				skip(tool + " list returned an invalid guest row")
				continue
			}
			switch fields[statusIndex] {
			case "running":
				guest := model.GuestRecord{ID: fields[0], Type: "qemu", Name: fields[1]}
				if tool == "pct" {
					guest.Type = "lxc"
					guest.Name = guest.ID
					if len(fields) > 2 {
						guest.Name = fields[len(fields)-1]
					}
				}
				running = append(running, guest)
			case "stopped":
			default:
				skip(tool + " list returned an unsupported guest state")
			}
		}
		return running
	}
	vms := list("qm", 2)
	return append(vms, list("pct", 1)...), skipped
}

func checkGuestsWithHA(env sys.Env, ha HAStatus) ([]model.Finding, []model.SkippedItem) {
	guests, skipped := RunningGuests(env)
	skip := func(reason string) {
		skipped = append(skipped, model.SkippedItem{CheckID: "virt.guests", Reason: reason})
	}
	var findings []model.Finding
	var runningVMs, unmanagedNoAutoVMs, haManagedRunning, infraNoOrder []string
	onBootCount := 0

	infraKeywords := []string{"truenas", "freenas", "nas", "nfs", "opnsense", "pfsense", "router", "firewall", "pihole", "pi-hole", "adguard", "dns", "freeipa", "pbs"}
	isInfraGuest := func(name, cfg string) bool {
		lowName := strings.ToLower(name)
		for _, kw := range infraKeywords {
			if strings.Contains(lowName, kw) {
				return true
			}
		}
		return strings.Contains(cfg, "hostpci")
	}

	for _, guest := range guests {
		if guest.Type != "qemu" {
			continue
		}
		vmid, name := guest.ID, guest.Name
		sid := "vm:" + vmid
		isHA := ha.ManagedStarted[sid]
		if isHA {
			haManagedRunning = append(haManagedRunning, fmt.Sprintf("VM %s(%s)[HA]", vmid, name))
		}
		runningVMs = append(runningVMs, fmt.Sprintf("%s(%s)", vmid, name))
		cfgPath := fmt.Sprintf("/etc/pve/qemu-server/%s.conf", vmid)
		if cfgBytes, err := env.ReadFile(cfgPath); err == nil {
			cfg := string(cfgBytes)
			if strings.Contains(cfg, "onboot: 1") {
				onBootCount++
			} else if !isHA {
				// A running HA-managed guest with onboot=0 is governed by HA Manager, not pve-guests onboot
				unmanagedNoAutoVMs = append(unmanagedNoAutoVMs, fmt.Sprintf("VM %s(%s)", vmid, name))
			}
			if isInfraGuest(name, cfg) && !strings.Contains(cfg, "startup:") {
				infraNoOrder = append(infraNoOrder, fmt.Sprintf("VM %s(%s)", vmid, name))
			}
		} else {
			skip("Cannot read " + cfgPath)
		}
	}

	var runningCTs, unmanagedNoAutoCTs, riskyLXCBinds []string
	netMounts := collectNetworkMountPrefixes(env)

	for _, guest := range guests {
		if guest.Type != "lxc" {
			continue
		}
		ctid, name := guest.ID, guest.Name
		sid := "ct:" + ctid
		isHA := ha.ManagedStarted[sid]
		if isHA {
			haManagedRunning = append(haManagedRunning, fmt.Sprintf("CT %s(%s)[HA]", ctid, name))
		}
		runningCTs = append(runningCTs, fmt.Sprintf("%s(%s)", ctid, name))
		cfgPath := fmt.Sprintf("/etc/pve/lxc/%s.conf", ctid)
		if cfgBytes, err := env.ReadFile(cfgPath); err == nil {
			cfg := string(cfgBytes)
			if strings.Contains(cfg, "onboot: 1") {
				onBootCount++
			} else if !isHA {
				unmanagedNoAutoCTs = append(unmanagedNoAutoCTs, fmt.Sprintf("CT %s(%s)", ctid, name))
			}
			if isInfraGuest(name, cfg) && !strings.Contains(cfg, "startup:") {
				infraNoOrder = append(infraNoOrder, fmt.Sprintf("CT %s(%s)", ctid, name))
			}
			for _, cfgLine := range strings.Split(cfg, "\n") {
				t := strings.TrimSpace(cfgLine)
				if strings.HasPrefix(t, "mp") && strings.Contains(t, ": /") {
					parts := strings.SplitN(t, ":", 2)
					if len(parts) == 2 {
						hostPath := strings.TrimSpace(strings.SplitN(parts[1], ",", 2)[0])
						for _, nmp := range netMounts {
							if hostPath == nmp || strings.HasPrefix(hostPath, nmp+"/") {
								riskyLXCBinds = append(riskyLXCBinds, fmt.Sprintf("CT %s(%s) %s -> %s", ctid, name, parts[0], hostPath))
								break
							}
						}
					}
				}
			}
		} else {
			skip("Cannot read " + cfgPath)
		}
	}

	totalRunning := len(runningVMs) + len(runningCTs)
	if totalRunning > 0 {
		allGuests := append(runningVMs, runningCTs...)
		if len(allGuests) > 8 {
			allGuests = append(allGuests[:8], fmt.Sprintf("+%d more", totalRunning-8))
		}
		detail := "Rebooting will stop unmanaged guests on this Proxmox node."
		if len(haManagedRunning) > 0 {
			policy := ha.ShutdownPolicy
			if policy == "" {
				policy = "conditional"
			}
			detail = fmt.Sprintf("Host runs %d HA-managed guest(s) (configured ha shutdown_policy=%s; actual migration/recovery depends on target capacity, shared storage, and quorum—seamless migration is not guaranteed) and %d unmanaged guest(s) that will be shut down.", len(haManagedRunning), policy, totalRunning-len(haManagedRunning))
		}
		ev := strings.Join(allGuests, ", ")
		if len(haManagedRunning) > 0 {
			ev += " | HA-managed: " + strings.Join(haManagedRunning, ", ")
		}
		findings = append(findings, model.Finding{
			ID:          "PVE-003",
			Category:    model.CategoryVirt,
			Severity:    model.SeverityHigh,
			Title:       fmt.Sprintf("%d active Proxmox guest(s) running on this host (%d VMs, %d LXCs)", totalRunning, len(runningVMs), len(runningCTs)),
			Detail:      detail,
			Evidence:    ev,
			Remediation: "Live-migrate critical VMs (`qm migrate <vmid> <target> --online`) or verify HA policy and maintenance window before rebooting.",
		})
	}

	noAuto := append(unmanagedNoAutoVMs, unmanagedNoAutoCTs...)
	if len(noAuto) > 0 {
		preview := noAuto
		if len(preview) > 8 {
			preview = append(preview[:8], fmt.Sprintf("+%d more", len(noAuto)-8))
		}
		findings = append(findings, model.Finding{
			ID:          "PVE-004",
			Category:    model.CategoryVirt,
			Severity:    model.SeverityWarn,
			Title:       fmt.Sprintf("%d running unmanaged Proxmox guest(s) lack 'onboot: 1'", len(noAuto)),
			Detail:      "These unmanaged VMs/LXCs are not governed by HA Manager and lack `onboot: 1`, so they will remain powered off after reboot.",
			Evidence:    strings.Join(preview, ", "),
			Remediation: "Set `onboot: 1` via `qm set <id> --onboot 1` or `pct set <id> --onboot 1` for unmanaged workloads that must recover automatically.",
		})
	}

	if len(infraNoOrder) > 0 && totalRunning > 1 {
		findings = append(findings, model.Finding{
			ID:          "PVE-007",
			Category:    model.CategoryVirt,
			Severity:    model.SeverityHigh,
			Title:       "Core Proxmox infrastructure guest(s) lack boot startup order & delay",
			Detail:      "Firewall, DNS, or NAS/TrueNAS guests without `startup: order=1,up=<sec>` race dependent VMs/LXCs on reboot—causing missing NFS shares, broken DHCP/DNS, or shutdown unmount hangs.",
			Evidence:    strings.Join(infraNoOrder, ", ") + fmt.Sprintf(" (running alongside %d total guests; %d onboot)", totalRunning, onBootCount),
			Remediation: "Configure tiered boot order: `qm set <id> --startup order=1,up=60` and assign dependent guests `order=2` or higher.",
		})
	}

	if len(riskyLXCBinds) > 0 {
		findings = append(findings, model.Finding{
			ID:          "PVE-008",
			Category:    model.CategoryVirt,
			Severity:    model.SeverityWarn,
			Title:       "Proxmox LXC bind mount(s) depend on host network filesystems",
			Detail:      "If pve-guests.service starts before host NFS/CIFS shares finish mounting, these LXCs risk starting against empty host directories or failing to start (conditional race).",
			Evidence:    strings.Join(riskyLXCBinds, "; "),
			Remediation: "Set a startup delay (`pct set <id> --startup order=3,up=30`) or ensure `pve-guests.service` waits on `remote-fs.target`.",
		})
	}

	return findings, skipped
}

func evaluateHAManager(ha HAStatus) []model.Finding {
	if !ha.Available {
		return nil
	}
	var findings []model.Finding
	if len(ha.ErrorLines) > 0 {
		findings = append(findings, model.Finding{
			ID:          "PVE-009",
			Category:    model.CategoryVirt,
			Severity:    model.SeverityCritical,
			Title:       "Proxmox HA Manager reports fenced, frozen, or errored resources",
			Detail:      "Rebooting a node while HA LRM/CRM or managed services are in fence/error/freeze state risks watchdog resets or orphaned HA workloads.",
			Evidence:    strings.Join(ha.ErrorLines, "; "),
			Remediation: "Resolve HA resource errors (`ha-manager status` and `journalctl -u pve-ha-lrm -u pve-ha-crm`) before rebooting.",
		})
	} else if len(ha.LocalHAServices) > 0 && ha.OtherActiveLRMs == 0 {
		findings = append(findings, model.Finding{
			ID:          "PVE-009",
			Category:    model.CategoryVirt,
			Severity:    model.SeverityHigh,
			Title:       fmt.Sprintf("%d HA-managed guest(s) on this node have no active peer LRM for failover", len(ha.LocalHAServices)),
			Detail:      fmt.Sprintf("Proxmox HA Manager (shutdown_policy=%s) has no other active LRM node available to migrate or recover these HA guests during reboot.", ha.ShutdownPolicy),
			Evidence:    "Local HA services: " + strings.Join(ha.LocalHAServices, ", "),
			Remediation: "Ensure at least one peer node's `pve-ha-lrm` is active (`ha-manager status`) before rebooting.",
		})
	}
	return findings
}

func collectNetworkMountPrefixes(env sys.Env) []string {
	netTypes := map[string]bool{
		"nfs": true, "nfs4": true, "cifs": true, "smb3": true, "glusterfs": true, "ceph": true, "sshfs": true,
	}
	raw, err := env.ReadFile("/proc/self/mountinfo")
	if err == nil && strings.TrimSpace(string(raw)) != "" {
		var out []string
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 10 {
				continue
			}
			sep := -1
			for i := 6; i < len(fields); i++ {
				if fields[i] == "-" {
					sep = i
					break
				}
			}
			if sep >= 6 && sep+1 < len(fields) && netTypes[fields[sep+1]] {
				out = append(out, fields[4])
			}
		}
		return out
	}
	raw, err = env.ReadFile("/proc/mounts")
	if err != nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 3 && netTypes[fields[2]] {
			out = append(out, fields[1])
		}
	}
	return out
}
