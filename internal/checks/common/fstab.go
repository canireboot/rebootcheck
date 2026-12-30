package common

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/canireboot/rebootcheck/internal/model"
	"github.com/canireboot/rebootcheck/internal/sys"
)

type fstabEntry struct {
	LineNo     int
	Raw        string
	Spec       string
	Mountpoint string
	FSType     string
	Options    string
}

var networkFSTypes = map[string]bool{
	"nfs":        true,
	"nfs4":       true,
	"cifs":       true,
	"smb3":       true,
	"smbfs":      true,
	"glusterfs":  true,
	"ceph":       true,
	"sshfs":      true,
	"fuse.sshfs": true,
	"9p":         true,
}

var pseudoFSTypes = map[string]bool{
	"proc":            true,
	"sysfs":           true,
	"devtmpfs":        true,
	"devpts":          true,
	"tmpfs":           true,
	"securityfs":      true,
	"cgroup":          true,
	"cgroup2":         true,
	"pstore":          true,
	"efivarfs":        true,
	"bpf":             true,
	"autofs":          true,
	"mqueue":          true,
	"hugetlbfs":       true,
	"debugfs":         true,
	"tracefs":         true,
	"fusectl":         true,
	"configfs":        true,
	"ramfs":           true,
	"rpc_pipefs":      true,
	"nfsd":            true,
	"overlay":         true,
	"squashfs":        true,
	"nsfs":            true,
	"binfmt_misc":     true,
	"fuse.lxcfs":      true,
	"fuse.gvfsd-fuse": true,
	"fuse.portal":     true,
	"zfs":             true, // ZFS uses zfs-mount.service rather than /etc/fstab
}

func parseFstab(content string) ([]fstabEntry, []string) {
	var entries []fstabEntry
	var malformed []string
	lines := strings.Split(content, "\n")
	for idx, raw := range lines {
		lineNo := idx + 1
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 4 || len(fields) > 6 {
			malformed = append(malformed, fmt.Sprintf("/etc/fstab:%d: %s", lineNo, trimmed))
			continue
		}
		mp := UnescapeMountField(fields[1])
		if mp != "none" && mp != "swap" {
			mp = CleanMountPath(mp)
		}
		entries = append(entries, fstabEntry{
			LineNo:     lineNo,
			Raw:        trimmed,
			Spec:       UnescapeMountField(fields[0]),
			Mountpoint: mp,
			FSType:     UnescapeMountField(fields[2]),
			Options:    fields[3],
		})
	}
	return entries, malformed
}

func hasOpt(opts, target string) bool {
	for _, o := range strings.Split(opts, ",") {
		o = strings.TrimSpace(o)
		if o == target || strings.HasPrefix(o, target+"=") {
			return true
		}
	}
	return false
}

func fstabDeviceExists(env sys.Env, inv DeviceInventory, spec string) (bool, string) {
	switch {
	case strings.HasPrefix(spec, "UUID="):
		id := strings.Trim(strings.TrimPrefix(spec, "UUID="), `"'`)
		p := filepath.Join("/dev/disk/by-uuid", id)
		_, _, ok := inv.ResolveSpec(env, spec)
		return ok, p
	case strings.HasPrefix(spec, "PARTUUID="):
		id := strings.Trim(strings.TrimPrefix(spec, "PARTUUID="), `"'`)
		p := filepath.Join("/dev/disk/by-partuuid", id)
		_, _, ok := inv.ResolveSpec(env, spec)
		return ok, p
	case strings.HasPrefix(spec, "LABEL="):
		id := strings.Trim(strings.TrimPrefix(spec, "LABEL="), `"'`)
		p := filepath.Join("/dev/disk/by-label", id)
		_, _, ok := inv.ResolveSpec(env, spec)
		return ok, p
	case strings.HasPrefix(spec, "PARTLABEL="):
		id := strings.Trim(strings.TrimPrefix(spec, "PARTLABEL="), `"'`)
		p := filepath.Join("/dev/disk/by-partlabel", id)
		_, _, ok := inv.ResolveSpec(env, spec)
		return ok, p
	case strings.HasPrefix(spec, "/dev/"):
		_, _, ok := inv.ResolveSpec(env, spec)
		return ok, spec
	default:
		return true, ""
	}
}

// CheckFstab validates /etc/fstab and native systemd mount overrides for boot-blocking syntax errors,
// missing required devices, mount target conflicts, and network-mount boot policies.
func CheckFstab(env sys.Env, _ model.HostInfo) ([]model.Finding, []model.SkippedItem) {
	raw, err := env.ReadFile("/etc/fstab")
	if err != nil {
		return nil, []model.SkippedItem{{CheckID: "fs.fstab", Reason: "/etc/fstab not readable"}}
	}

	entries, malformed := parseFstab(string(raw))
	inv := ResolveDeviceAliases(env)
	systemdUnits, automountTargets := LoadSystemdMountUnits(env)
	systemdByWhere := make(map[string]SystemdMountUnit)
	for _, u := range systemdUnits {
		if !u.IsAuto {
			systemdByWhere[u.Where] = u
		}
	}

	var findings []model.Finding
	var skipped []model.SkippedItem

	if len(malformed) > 0 {
		findings = append(findings, model.Finding{
			ID:          "FS-001",
			Category:    model.CategoryFstab,
			Severity:    model.SeverityCritical,
			Title:       "Malformed entries in /etc/fstab",
			Detail:      "Invalid lines in /etc/fstab can cause systemd-fstab-generator to fail and drop the host into emergency mode on boot.",
			Evidence:    strings.Join(malformed, "; "),
			Remediation: "Fix the malformed lines in /etc/fstab and validate with: sudo findmnt --verify --verbose",
		})
	}

	seenMounts := make(map[string]fstabEntry)
	var duplicateMounts []string
	var missingCritical []string
	var missingOptional []string
	var riskyNetMounts []string
	var volatileDevNames []string
	var checkedLocalDevs int

	for _, e := range entries {
		if e.Mountpoint != "none" && e.Mountpoint != "swap" {
			if prev, exists := seenMounts[e.Mountpoint]; exists {
				duplicateMounts = append(duplicateMounts, fmt.Sprintf("%s (/etc/fstab:%d and /etc/fstab:%d)", e.Mountpoint, prev.LineNo, e.LineNo))
			} else {
				seenMounts[e.Mountpoint] = e
			}
			// Check conflict between /etc/fstab and a native systemd .mount override
			if su, hasUnit := systemdByWhere[e.Mountpoint]; hasUnit && su.What != "" {
				equiv, uncertain := inv.SourcesEquivalent(env, e.Spec, su.What, e.FSType)
				if !equiv && !uncertain {
					duplicateMounts = append(duplicateMounts, fmt.Sprintf("%s conflicts between /etc/fstab:%d (%s) and %s (%s)", e.Mountpoint, e.LineNo, e.Spec, su.Path, su.What))
				}
			}
		}

		noauto := hasOpt(e.Options, "noauto")
		nofail := hasOpt(e.Options, "nofail")

		if networkFSTypes[e.FSType] && !noauto {
			hasAutomount := hasOpt(e.Options, "x-systemd.automount") || automountTargets[e.Mountpoint]
			// Recognized network filesystems (nfs/nfs4/cifs/etc.) are treated as remote by systemd
			// even without explicit _netdev; only flag boot-blocking policy when neither nofail nor automount is set.
			if !nofail && !hasAutomount {
				riskyNetMounts = append(riskyNetMounts, fmt.Sprintf("/etc/fstab:%d (%s -> %s, %s without nofail or x-systemd.automount)", e.LineNo, e.Spec, e.Mountpoint, e.FSType))
			}
			continue
		}

		if pseudoFSTypes[e.FSType] || e.FSType == "ignore" || strings.Contains(e.Spec, ":") || strings.HasPrefix(e.Spec, "//") {
			continue
		}

		// FS-014: Detect volatile /dev/sd*, /dev/hd*, /dev/vd*, /dev/nvme*, /dev/mdN paths instead of UUID/PARTUUID/LABEL/by-id
		if !noauto && isVolatileBlockDev(e.Spec) {
			volatileDevNames = append(volatileDevNames, fmt.Sprintf("/etc/fstab:%d: %s -> %s", e.LineNo, e.Spec, e.Mountpoint))
		}

		if !noauto {
			// Encrypted mapping defined in /etc/crypttab opens dynamically during early boot; do not misclassify as missing disk
			if inv.CrypttabTargets[e.Spec] {
				continue
			}
			checkedLocalDevs++
			if inv.Available {
				exists, resolved := fstabDeviceExists(env, inv, e.Spec)
				if !exists && resolved != "" {
					item := fmt.Sprintf("/etc/fstab:%d: %s -> %s (missing %s)", e.LineNo, e.Spec, e.Mountpoint, resolved)
					if nofail {
						missingOptional = append(missingOptional, item)
					} else {
						missingCritical = append(missingCritical, item)
					}
				}
			}
		}
	}

	if checkedLocalDevs > 0 && !inv.Available {
		skipped = append(skipped, model.SkippedItem{
			CheckID: "fs.fstab.device_inventory",
			Reason:  "/dev/disk/by-* inventory unavailable; could not verify whether local /etc/fstab block device identifiers exist on disk",
		})
	}

	if len(duplicateMounts) > 0 {
		findings = append(findings, model.Finding{
			ID:          "FS-002",
			Category:    model.CategoryFstab,
			Severity:    model.SeverityHigh,
			Title:       "Conflicting or duplicate mount definitions found",
			Detail:      "Duplicate /etc/fstab mountpoints or conflicting systemd .mount overrides cause undefined mount precedence or systemd-fstab-generator collisions during boot.",
			Evidence:    strings.Join(duplicateMounts, "; "),
			Remediation: "Reconcile the conflicting entries in /etc/fstab and /etc/systemd/system/*.mount, then verify with `sudo findmnt --verify`.",
		})
	}

	if len(missingCritical) > 0 {
		findings = append(findings, model.Finding{
			ID:          "FS-003",
			Category:    model.CategoryFstab,
			Severity:    model.SeverityCritical,
			Title:       "Non-existent device in /etc/fstab without 'nofail'",
			Detail:      "Boot will time out (90s) and drop to an interactive emergency shell because a required /etc/fstab block device is absent from /dev/disk.",
			Evidence:    strings.Join(missingCritical, "; "),
			Remediation: "Verify disk identifiers with `blkid` and remove or correct the stale /etc/fstab entry (only add `nofail` if no critical workload depends on this mount).",
		})
	}

	if len(missingOptional) > 0 {
		findings = append(findings, model.Finding{
			ID:          "FS-004",
			Category:    model.CategoryFstab,
			Severity:    model.SeverityWarn,
			Title:       "Missing optional device in /etc/fstab (marked nofail)",
			Detail:      "A device in /etc/fstab is currently absent. Because 'nofail' is set, host boot will continue, but dependent services may start without expected data.",
			Evidence:    strings.Join(missingOptional, "; "),
			Remediation: "Confirm the device is intentionally disconnected or clean up the stale /etc/fstab entry.",
		})
	}

	if len(riskyNetMounts) > 0 {
		findings = append(findings, model.Finding{
			ID:          "FS-005",
			Category:    model.CategoryFstab,
			Severity:    model.SeverityHigh,
			Title:       "Network filesystem in /etc/fstab lacks 'nofail' or automount",
			Detail:      "If the remote NFS/CIFS server is unreachable during reboot, remote-fs.target can hang or block boot. Note: host boot policy is separate from application readiness—essential data shares need explicit unit dependencies (`RequiresMountsFor=`) rather than blindly adding `nofail`.",
			Evidence:    strings.Join(riskyNetMounts, "; "),
			Remediation: "For non-essential shares, use `x-systemd.automount` or bounded `x-systemd.mount-timeout=15` (with `nofail` only if workloads tolerate absence); for essential shares, confirm remote server availability and explicit `RequiresMountsFor=` ordering.",
		})
	}

	if len(volatileDevNames) > 0 {
		findings = append(findings, model.Finding{
			ID:          "FS-014",
			Category:    model.CategoryFstab,
			Severity:    model.SeverityWarn,
			Title:       "Volatile block device names (/dev/sd*, /dev/mdN) used in /etc/fstab",
			Detail:      "Kernel enumeration order can shift /dev/sdb1 -> /dev/sdc1 or rename /dev/md0 -> /dev/md127 after reboot, mounting the wrong disk or dropping to emergency mode.",
			Evidence:    strings.Join(volatileDevNames, "; "),
			Remediation: "Replace raw /dev/sd* or /dev/md* paths in /etc/fstab with stable `UUID=` or `PARTUUID=` values from `blkid`.",
		})
	}

	if len(findings) == 0 && len(skipped) == 0 {
		findings = append(findings, model.Finding{
			ID:       "FS-000",
			Category: model.CategoryFstab,
			Severity: model.SeverityPass,
			Title:    "/etc/fstab passed syntax, device, and network-mount checks",
			Detail:   fmt.Sprintf("Verified %d active entries in /etc/fstab.", len(entries)),
		})
	}

	return findings, skipped
}

func isVolatileBlockDev(spec string) bool {
	if strings.HasPrefix(spec, "/dev/disk/by-") || strings.HasPrefix(spec, "/dev/mapper/") || strings.HasPrefix(spec, "/dev/md/") {
		return false
	}
	for _, p := range []string{"/dev/sd", "/dev/hd", "/dev/vd", "/dev/xvd", "/dev/nvme", "/dev/md"} {
		if strings.HasPrefix(spec, p) {
			return true
		}
	}
	return false
}

// CheckActiveMounts compares /proc/self/mountinfo (falling back to /proc/mounts) against
// /etc/fstab, native systemd .mount units, and local Docker/LXC host bind consumers.
func CheckActiveMounts(env sys.Env, host model.HostInfo) ([]model.Finding, []model.SkippedItem) {
	mountEntries, _, err := ReadEffectiveMounts(env)
	if err != nil {
		return nil, []model.SkippedItem{{CheckID: "fs.mounts", Reason: "/proc/self/mountinfo and /proc/mounts unreadable or invalid"}}
	}

	inv := ResolveDeviceAliases(env)
	systemdUnits, automountTargets := LoadSystemdMountUnits(env)

	configuredByPath := make(map[string]fstabEntry)
	if fstabRaw, err := env.ReadFile("/etc/fstab"); err == nil {
		entries, _ := parseFstab(string(fstabRaw))
		for _, e := range entries {
			if e.Mountpoint != "none" && e.Mountpoint != "swap" {
				configuredByPath[e.Mountpoint] = e
			}
		}
	}
	systemdMountByPath := make(map[string]SystemdMountUnit)
	for _, u := range systemdUnits {
		if !u.IsAuto {
			systemdMountByPath[u.Where] = u
		}
	}

	effective := EffectiveMountsByPath(mountEntries)
	// Sort mountpoints for deterministic output
	var mps []string
	for mp := range effective {
		mps = append(mps, mp)
	}
	sort.Strings(mps)

	var roMounts []string
	var unpersisted []string
	var stackedMounts []string
	var sourceMismatches []string

	for _, mp := range mps {
		m := effective[mp]
		if pseudoFSTypes[m.FSType] {
			continue
		}
		if strings.HasPrefix(mp, "/snap/") || strings.HasPrefix(mp, "/run/") || strings.HasPrefix(mp, "/sys/") || strings.HasPrefix(mp, "/proc/") || strings.HasPrefix(mp, "/dev/") || strings.HasPrefix(mp, "/var/lib/docker/") || strings.HasPrefix(mp, "/var/lib/kubelet/") || strings.HasPrefix(mp, "/var/lib/containerd/") {
			continue
		}
		if host.IsContainer && mp != "/" {
			continue
		}

		// Stacked non-autofs mounts on the same mountpoint introduce ambiguity on reboot
		if m.StackedCount > 1 {
			stackedMounts = append(stackedMounts, fmt.Sprintf("%s (%d stacked mounts; top=%s %s)", mp, m.StackedCount, m.Source, m.FSType))
		}

		cfgEntry, inFstab := configuredByPath[mp]
		su, inSystemd := systemdMountByPath[mp]
		intentionallyRO := (inFstab && hasOpt(cfgEntry.Options, "ro")) || (inSystemd && hasOpt(su.Options, "ro"))

		// Detect read-only degraded real filesystems (unless configured read-only)
		if (m.FSType == "ext4" || m.FSType == "ext3" || m.FSType == "xfs" || m.FSType == "btrfs") && m.ReadOnly && !intentionallyRO {
			roMounts = append(roMounts, fmt.Sprintf("%s on %s (%s, ro)", m.Source, mp, m.FSType))
		}

		// Compare expected vs observed source when configured in /etc/fstab
		if inFstab && mp != "/" && cfgEntry.Spec != "" && m.Source != "" {
			equiv, uncertain := inv.SourcesEquivalent(env, cfgEntry.Spec, m.Source, m.FSType)
			if !equiv && !uncertain {
				sourceMismatches = append(sourceMismatches, fmt.Sprintf("%s: /etc/fstab:%d expects %s, mounted %s (%s)", mp, cfgEntry.LineNo, cfgEntry.Spec, m.Source, m.FSType))
			}
		}

		// Detect real block/network mounts missing from both /etc/fstab and native systemd .mount units
		if mp != "/" && (len(configuredByPath) > 0 || len(systemdMountByPath) > 0) && !inFstab && !inSystemd {
			if mp == "/etc/pve" || strings.HasPrefix(mp, "/mnt/pve/") {
				continue
			}
			if strings.HasPrefix(m.Source, "/dev/") || networkFSTypes[m.FSType] {
				unpersisted = append(unpersisted, fmt.Sprintf("%s -> %s (%s)", m.Source, mp, m.FSType))
			}
		}
	}

	var findings []model.Finding
	var skipped []model.SkippedItem

	if len(roMounts) > 0 {
		findings = append(findings, model.Finding{
			ID:          "FS-006",
			Category:    model.CategoryFstab,
			Severity:    model.SeverityCritical,
			Title:       "Writable filesystem is currently mounted read-only",
			Detail:      "A filesystem remounted read-only usually indicates kernel I/O errors or corruption; rebooting may trigger fsck failure or unbootable root.",
			Evidence:    strings.Join(roMounts, "; "),
			Remediation: "Inspect `dmesg -T | grep -iE 'ext4|xfs|i/o error|read-only'` and back up critical data before rebooting.",
		})
	}

	if len(sourceMismatches) > 0 {
		findings = append(findings, model.Finding{
			ID:          "FS-007B",
			Category:    model.CategoryFstab,
			Severity:    model.SeverityHigh,
			Title:       "Active mount backing differs from /etc/fstab boot intent",
			Detail:      "The currently mounted source does not match the persistent identifier or remote export configured in /etc/fstab; after reboot the mountpoint will switch to the /etc/fstab target.",
			Evidence:    strings.Join(sourceMismatches, "; "),
			Remediation: "Compare `findmnt -o TARGET,SOURCE,FSTYPE,UUID` against `/etc/fstab` and align boot intent before rebooting.",
		})
	}

	if len(unpersisted) > 0 {
		findings = append(findings, model.Finding{
			ID:          "FS-007",
			Category:    model.CategoryFstab,
			Severity:    model.SeverityWarn,
			Title:       "Active mountpoints not persisted in /etc/fstab or systemd .mount units",
			Detail:      "These filesystems are mounted right now but have no matching /etc/fstab entry or native systemd .mount unit, so they will not return automatically after reboot.",
			Evidence:    strings.Join(unpersisted, "; "),
			Remediation: "Add persistent entries to /etc/fstab (using stable UUIDs) or a native systemd .mount unit, and verify with `findmnt --verify`.",
		})
	}

	if len(stackedMounts) > 0 {
		findings = append(findings, model.Finding{
			ID:          "FS-016",
			Category:    model.CategoryFstab,
			Severity:    model.SeverityWarn,
			Title:       "Stacked mounts detected on the same mountpoint (backing uncertain)",
			Detail:      "Multiple active mounts share the exact same target path; the upper mount masks lower files and boot mount ordering may yield a different effective view after reboot.",
			Evidence:    strings.Join(stackedMounts, "; "),
			Remediation: "Inspect `findmnt -R <mountpoint>` and remove unintended over-mounts before rebooting.",
		})
	}

	// FS-015: Map local Docker bind mounts & Proxmox LXC mp<N> host paths to their most specific mount,
	// grouping consumers by underlying mount cause and separating host boot from workload data readiness.
	if !host.IsContainer {
		consumers, consumerNotes := CollectStorageConsumers(env, host)
		for _, note := range consumerNotes {
			skipped = append(skipped, model.SkippedItem{CheckID: "fs.mounts.consumers", Reason: note})
		}
		findings = append(findings, evaluateConsumerMountRisks(consumers, mountEntries, configuredByPath, systemdMountByPath, automountTargets)...)
	}

	// FS-013: Active swapfiles / swap partitions in /proc/swaps missing from /etc/fstab
	if swapsRaw, err := env.ReadFile("/proc/swaps"); err == nil && !host.IsContainer {
		fstabText := ""
		if fb, err := env.ReadFile("/etc/fstab"); err == nil {
			fstabText = string(fb)
		}
		var unpersistedSwaps []string
		for idx, line := range strings.Split(string(swapsRaw), "\n") {
			if idx == 0 {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			swapPath, swapType := fields[0], fields[1]
			if strings.Contains(swapPath, "zram") {
				continue
			}
			if swapType == "file" && !strings.Contains(fstabText, swapPath) {
				unpersistedSwaps = append(unpersistedSwaps, swapPath)
			}
		}
		if len(unpersistedSwaps) > 0 {
			findings = append(findings, model.Finding{
				ID:          "FS-013",
				Category:    model.CategoryFstab,
				Severity:    model.SeverityWarn,
				Title:       "Active swap file(s) are not persisted in /etc/fstab",
				Detail:      "Emergency swap enabled via `swapon` will vanish on reboot, risking OOM killer terminations under memory pressure.",
				Evidence:    strings.Join(unpersistedSwaps, ", "),
				Remediation: "Add `<swapfile> none swap sw 0 0` to /etc/fstab.",
			})
		}
	}

	if len(findings) == 0 && len(skipped) == 0 {
		findings = append(findings, model.Finding{
			ID:       "FS-008",
			Category: model.CategoryFstab,
			Severity: model.SeverityPass,
			Title:    "Active filesystems are writable and persisted",
			Detail:   "No read-only degraded mounts, unpersisted manual mounts, or at-risk consumer bind mounts detected.",
		})
	}

	return findings, skipped
}

func evaluateConsumerMountRisks(
	consumers []StorageConsumer,
	mountEntries []MountInfoEntry,
	configuredByPath map[string]fstabEntry,
	systemdByPath map[string]SystemdMountUnit,
	automountTargets map[string]bool,
) []model.Finding {
	if len(consumers) == 0 {
		return nil
	}

	type riskGroup struct {
		mountpoint string
		sourceDesc string
		reason     string
		severity   model.Severity
		remedy     string
		consumers  []string
	}
	groups := make(map[string]*riskGroup)
	var groupKeys []string

	addConsumer := func(key, mp, srcDesc, reason string, sev model.Severity, remedy, consumerDesc string) {
		g, ok := groups[key]
		if !ok {
			g = &riskGroup{
				mountpoint: mp,
				sourceDesc: srcDesc,
				reason:     reason,
				severity:   sev,
				remedy:     remedy,
			}
			groups[key] = g
			groupKeys = append(groupKeys, key)
		}
		if sev.Rank() > g.severity.Rank() {
			g.severity = sev
		}
		g.consumers = append(g.consumers, consumerDesc)
	}

	for _, c := range consumers {
		actualMount, hasActual := MatchMostSpecificMount(c.HostPath, mountEntries)

		// Find most specific configured mount in /etc/fstab (or systemd .mount)
		var cfgMatch fstabEntry
		hasCfg := false
		for mp, e := range configuredByPath {
			if PathWithin(c.HostPath, mp) && (!hasCfg || len(mp) > len(cfgMatch.Mountpoint)) {
				cfgMatch = e
				hasCfg = true
			}
		}

		cLabel := fmt.Sprintf("%s:%s (%s -> %s)", c.Kind, c.Name, c.HostPath, c.Target)

		// Case 1: Configured non-root mount exists in /etc/fstab, but is NOT mounted right now
		// so consumer's host path currently resolves to root "/" (or a parent mount)!
		if hasCfg && cfgMatch.Mountpoint != "/" && (!hasActual || actualMount.Mountpoint != cfgMatch.Mountpoint) {
			obsMP := "unmounted"
			if hasActual {
				obsMP = actualMount.Mountpoint + " (" + actualMount.FSType + ")"
			}
			key := "unmounted:" + cfgMatch.Mountpoint
			addConsumer(
				key,
				cfgMatch.Mountpoint,
				fmt.Sprintf("%s (/etc/fstab:%d)", cfgMatch.Spec, cfgMatch.LineNo),
				fmt.Sprintf("Configured mount %s is not currently active; host paths currently resolve to %s. Running workloads may be using local rootfs directories instead of intended storage.", cfgMatch.Mountpoint, obsMP),
				model.SeverityHigh,
				fmt.Sprintf("Inspect %s for unexpected local files before mounting %s, then verify workload mount ordering.", cfgMatch.Mountpoint, cfgMatch.Spec),
				cLabel,
			)
			continue
		}

		// Case 2: Consumer relies on a `nofail` or `x-systemd.automount` network/remote mount
		// Separate host boot (continues due to nofail/automount) from workload data readiness (conditional race!)
		if hasCfg && cfgMatch.Mountpoint != "/" {
			isNet := networkFSTypes[cfgMatch.FSType] || (hasActual && networkFSTypes[actualMount.FSType])
			isNofail := hasOpt(cfgMatch.Options, "nofail")
			isAuto := hasOpt(cfgMatch.Options, "x-systemd.automount") || automountTargets[cfgMatch.Mountpoint]
			if isNet && (isNofail || isAuto) {
				policy := "nofail"
				if isAuto && !isNofail {
					policy = "x-systemd.automount"
				} else if isAuto && isNofail {
					policy = "nofail,x-systemd.automount"
				}
				key := "remote-nofail:" + cfgMatch.Mountpoint
				addConsumer(
					key,
					cfgMatch.Mountpoint,
					fmt.Sprintf("%s (%s, /etc/fstab:%d, %s)", cfgMatch.Spec, cfgMatch.FSType, cfgMatch.LineNo, policy),
					fmt.Sprintf("Host boot will continue because %s is set on %s, but dependent workloads face a conditional startup race: if the remote share mounts late or is unavailable during boot, containers/guests can bind an empty local directory on the underlying filesystem.", policy, cfgMatch.Mountpoint),
					model.SeverityWarn,
					fmt.Sprintf("Add `RequiresMountsFor=%s` to docker.service (or `After=remote-fs.target` / guest startup delay for LXC) and verify post-reboot recovery with `rebootcheck verify`.", cfgMatch.Mountpoint),
					cLabel,
				)
				continue
			}
		}

		// Case 3: Active network mount with consumers, NOT in /etc/fstab and NOT in systemd .mount
		if hasActual && actualMount.Mountpoint != "/" && networkFSTypes[actualMount.FSType] && !hasCfg {
			if _, hasSU := systemdByPath[actualMount.Mountpoint]; !hasSU {
				key := "unpersisted-net:" + actualMount.Mountpoint
				addConsumer(
					key,
					actualMount.Mountpoint,
					fmt.Sprintf("%s (%s, unpersisted)", actualMount.Source, actualMount.FSType),
					fmt.Sprintf("Active network mount %s is not persisted in /etc/fstab or systemd .mount units; after reboot dependent workloads will lose this backing mount.", actualMount.Mountpoint),
					model.SeverityHigh,
					fmt.Sprintf("Persist %s in /etc/fstab or a native systemd .mount unit and configure `RequiresMountsFor=%s` for dependent services.", actualMount.Mountpoint, actualMount.Mountpoint),
					cLabel,
				)
			}
		}
	}

	sort.Strings(groupKeys)
	var findings []model.Finding
	for _, k := range groupKeys {
		g := groups[k]
		sort.Strings(g.consumers)
		findings = append(findings, model.Finding{
			ID:          "FS-015",
			Category:    model.CategoryFstab,
			Severity:    g.severity,
			Title:       fmt.Sprintf("Workload data readiness risk on mount %s (%d consumer(s))", g.mountpoint, len(g.consumers)),
			Detail:      g.reason,
			Evidence:    fmt.Sprintf("Mount: %s -> %s | Consumers: %s", g.sourceDesc, g.mountpoint, strings.Join(g.consumers, "; ")),
			Remediation: g.remedy,
		})
	}
	return findings
}

// CheckDiskSpace verifies critical boot and system partitions have free blocks and inodes.
func CheckDiskSpace(env sys.Env, _ model.HostInfo) ([]model.Finding, []model.SkippedItem) {
	targets := []string{"/", "/boot", "/boot/efi", "/var"}
	var skipped []model.SkippedItem
	var criticalSpace []string
	var warnSpace []string
	var criticalInodes []string

	for _, p := range targets {
		if p != "/" && !env.IsDir(p) {
			continue
		}
		st, err := env.Statfs(p)
		if err != nil || st.TotalBytes == 0 || st.AvailBytes > st.TotalBytes || st.FreeInodes > st.TotalInodes {
			skipped = append(skipped, model.SkippedItem{CheckID: "fs.space", Reason: "Cannot determine filesystem capacity for " + p})
			continue
		}
		usedPct := float64(st.TotalBytes-st.AvailBytes) / float64(st.TotalBytes) * 100
		if usedPct >= 95.0 {
			criticalSpace = append(criticalSpace, fmt.Sprintf("%s (%.1f%% full)", p, usedPct))
		} else if usedPct >= 90.0 {
			warnSpace = append(warnSpace, fmt.Sprintf("%s (%.1f%% full)", p, usedPct))
		}
		if st.TotalInodes > 0 {
			inodeUsed := float64(st.TotalInodes-st.FreeInodes) / float64(st.TotalInodes) * 100
			if inodeUsed >= 95.0 {
				criticalInodes = append(criticalInodes, fmt.Sprintf("%s (%.1f%% inodes used)", p, inodeUsed))
			}
		}
	}

	var findings []model.Finding
	if len(criticalSpace) > 0 {
		findings = append(findings, model.Finding{
			ID:          "FS-009",
			Category:    model.CategoryFstab,
			Severity:    model.SeverityHigh,
			Title:       "Critical filesystem near 100% disk capacity",
			Detail:      "Full /, /boot, or /var partitions prevent systemd journals, PID files, initramfs, or databases from starting cleanly after reboot.",
			Evidence:    strings.Join(criticalSpace, "; "),
			Remediation: "Free space immediately (e.g., `journalctl --vacuum-time=7d`, remove old kernels, or clean /var/log) before rebooting.",
		})
	} else if len(warnSpace) > 0 {
		findings = append(findings, model.Finding{
			ID:          "FS-010",
			Category:    model.CategoryFstab,
			Severity:    model.SeverityWarn,
			Title:       "Critical filesystem above 90% disk capacity",
			Detail:      "Low free disk headroom on system partitions may disrupt boot logging or service startup.",
			Evidence:    strings.Join(warnSpace, "; "),
			Remediation: "Inspect disk usage with `df -h` and reclaim space before maintenance.",
		})
	}

	if len(criticalInodes) > 0 {
		findings = append(findings, model.Finding{
			ID:          "FS-011",
			Category:    model.CategoryFstab,
			Severity:    model.SeverityHigh,
			Title:       "Critical filesystem near inode exhaustion",
			Detail:      "Running out of inodes causes 'No space left on device' errors during boot even when free bytes remain.",
			Evidence:    strings.Join(criticalInodes, "; "),
			Remediation: "Check `df -i` and clean up directories with excessive small files.",
		})
	}

	if len(findings) == 0 && len(skipped) == 0 {
		findings = append(findings, model.Finding{
			ID:       "FS-012",
			Category: model.CategoryFstab,
			Severity: model.SeverityPass,
			Title:    "Critical filesystems have healthy disk and inode headroom",
			Detail:   "Checked root and available boot and variable-data filesystems.",
		})
	}
	return findings, skipped
}
