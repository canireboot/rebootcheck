package snapshot

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/canireboot/rebootcheck/internal/checks"
	"github.com/canireboot/rebootcheck/internal/checks/common"
	"github.com/canireboot/rebootcheck/internal/checks/proxmox"
	"github.com/canireboot/rebootcheck/internal/model"
	"github.com/canireboot/rebootcheck/internal/sys"
)

// Capture collects a pre-reboot baseline snapshot of mounts, consumer binds, services, ports, guests, and IPs.
func Capture(env sys.Env) model.Snapshot {
	host := checks.InspectHost(env)
	entries, _, err := common.ReadEffectiveMounts(env)
	inv := common.ResolveDeviceAliases(env)
	snap := model.Snapshot{SchemaVersion: "1.1", CapturedAt: time.Now().UTC(), Host: host, Mounts: collectMounts(env, entries, inv)}
	gap := func(reason string) { snap.CollectionErrors = append(snap.CollectionErrors, reason) }
	if err != nil {
		gap("mount inventory unavailable")
	}
	if host.BootID == "" {
		gap("boot ID unavailable")
	}
	snap.ConsumerBinds = collectConsumerBinds(env, host, entries, inv, gap)
	// A service inventory is inapplicable when another process is
	// positively identified as PID 1 and no systemd runtime exists.
	pid1, _ := env.ReadFile("/proc/1/comm")
	if init := strings.TrimSpace(string(pid1)); init != "" && init != "systemd" && !env.IsDir("/run/systemd/system") {
		snap.NonSystemdInit = init
	} else {
		snap.ActiveServices = collectActiveServices(env, gap)
	}
	snap.ListeningPorts = collectListeningPorts(env, gap)
	if host.IsProxmox {
		var skipped []model.SkippedItem
		snap.RunningGuests, skipped = proxmox.RunningGuests(env)
		for _, item := range skipped {
			gap(item.Reason)
		}
	}
	snap.RunningDocker = collectRunningDocker(env, gap)
	snap.NetworkAddrs = collectIPs(env, gap)
	return snap
}

// Save writes a Snapshot as pretty-printed JSON.
func Save(path string, snap model.Snapshot) error {
	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

// Load reads a Snapshot from JSON (safely supports older 1.0 snapshots).
func Load(path string) (model.Snapshot, error) {
	var snap model.Snapshot
	data, err := os.ReadFile(path)
	if err != nil {
		return snap, err
	}
	if err := json.Unmarshal(data, &snap); err != nil {
		return snap, err
	}
	if snap.SchemaVersion != "1.0" && snap.SchemaVersion != "1.1" {
		return snap, fmt.Errorf("unsupported or missing snapshot schema %q", snap.SchemaVersion)
	}
	if strings.TrimSpace(snap.Host.Hostname) == "" || snap.CapturedAt.IsZero() {
		return snap, fmt.Errorf("missing snapshot hostname or capture time")
	}
	// Empty inventories may be encoded as null. Absent fields indicate the wrong document type.
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return snap, err
	}
	required := []string{"mounts"}
	if snap.SchemaVersion == "1.1" {
		required = append(required, "active_services", "listening_ports", "network_addrs")
	}
	for _, name := range required {
		if _, ok := fields[name]; !ok {
			return snap, fmt.Errorf("missing snapshot field %s", name)
		}
	}
	if len(snap.Mounts)+len(snap.ActiveServices)+len(snap.ListeningPorts)+len(snap.RunningGuests)+len(snap.RunningDocker)+len(snap.NetworkAddrs) == 0 && len(snap.CollectionErrors) == 0 {
		return snap, fmt.Errorf("snapshot has no usable inventories")
	}
	if snap.SchemaVersion == "1.1" && snap.Host.BootID == "" && len(snap.CollectionErrors) == 0 {
		snap.CollectionErrors = append(snap.CollectionErrors, "Missing boot ID in schema 1.1 baseline")
	}
	return snap, nil
}

// Compare diffs a pre-reboot baseline snapshot against the current host state.
func Compare(baseline, current model.Snapshot) model.VerifyResult {
	rebootDetected := current.Host.UptimeSeconds < baseline.Host.UptimeSeconds || baseline.Host.Kernel != current.Host.Kernel
	var notes []string

	if baseline.Host.BootID != "" && current.Host.BootID != "" {
		rebootDetected = baseline.Host.BootID != current.Host.BootID
		if !rebootDetected {
			notes = append(notes, fmt.Sprintf("Same boot_id (%s) detected: verification is comparing state within the same boot rather than after a reboot.", current.Host.BootID))
		}
	} else if baseline.Host.BootID == "" {
		notes = append(notes, "Baseline snapshot lacks boot_id (legacy schema); reboot detection fell back to uptime/kernel comparison and persistent backing IDs may be incomplete.")
	}

	res := model.VerifyResult{
		ComparedAt:     current.CapturedAt,
		BaselineAt:     baseline.CapturedAt,
		Hostname:       current.Host.Hostname,
		KernelBefore:   baseline.Host.Kernel,
		KernelAfter:    current.Host.Kernel,
		BootIDBefore:   baseline.Host.BootID,
		BootIDAfter:    current.Host.BootID,
		RebootDetected: rebootDetected,
	}

	// Compare mounts: missing, read-only transition, and confirmed wrong backing storage
	curMounts := make(map[string]model.MountRecord, len(current.Mounts))
	for _, m := range current.Mounts {
		curMounts[m.Mountpoint] = m
	}
	missingSet := make(map[string]model.MountRecord)
	for _, bm := range baseline.Mounts {
		cm, ok := curMounts[bm.Mountpoint]
		if !ok {
			res.MissingMounts = append(res.MissingMounts, bm)
			missingSet[bm.Mountpoint] = bm
			continue
		}
		if !bm.ReadOnly && cm.ReadOnly {
			res.ReadOnlyMounts = append(res.ReadOnlyMounts, cm)
		}
		if diff, changed := compareMountBacking(bm, cm); changed {
			res.ChangedBackingMounts = append(res.ChangedBackingMounts, diff)
		}
	}

	// Compare consumer bind mounts (Docker local binds & Proxmox LXC mp<N>)
	curBindByKey := make(map[string]model.ConsumerBind, len(current.ConsumerBinds))
	for _, cb := range current.ConsumerBinds {
		curBindByKey[consumerBindKey(cb)] = cb
	}
	curDockerSet := make(map[string]bool, len(current.RunningDocker))
	for _, d := range current.RunningDocker {
		curDockerSet[d] = true
	}

	for _, bc := range baseline.ConsumerBinds {
		if bc.ExpectedMountpoint == "" || bc.ExpectedMountpoint == "/" {
			continue
		}

		cc, hasCurrentBind := curBindByKey[consumerBindKey(bc)]
		isRunningNow := hasCurrentBind || (bc.Kind == "docker" && curDockerSet[bc.Name])
		if !isRunningNow {
			continue
		}

		// Case 1: Expected host mount is missing at verification time while consumer is running!
		if _, missing := missingSet[bc.ExpectedMountpoint]; missing {
			obsMP := "/"
			obsSrc := "root filesystem"
			if fallback, ok := matchMostSpecificMountRecord(bc.HostPath, current.Mounts); ok {
				obsMP = fallback.Mountpoint
				obsSrc = fmt.Sprintf("%s (%s)", fallback.Device, fallback.FSType)
			}
			res.ConsumerIssues = append(res.ConsumerIssues, model.ConsumerMountIssue{
				Kind:           bc.Kind,
				Name:           bc.Name,
				HostPath:       bc.HostPath,
				Target:         bc.Target,
				ExpectedMount:  bc.ExpectedMountpoint,
				ExpectedSource: bc.ExpectedSource,
				ObservedMount:  obsMP,
				ObservedSource: obsSrc,
				IssueType:      "missing_mount_local_fallback",
				Detail:         fmt.Sprintf("Running %s consumer %q binds %s (-> %s), but expected mount %s (%s) is missing at verification time (not proven permanent). The host path currently resolves to %s (%s), creating a high risk of local writes landing on the underlying filesystem (no I/O claimed without direct evidence).", bc.Kind, bc.Name, bc.HostPath, bc.Target, bc.ExpectedMountpoint, bc.ExpectedSource, obsMP, obsSrc),
				Remediation:    fmt.Sprintf("Pause or stop %s %q and inspect %s for divergent local data BEFORE any remount of %s, because mounting over a non-empty directory hides local files.", bc.Kind, bc.Name, bc.HostPath, bc.ExpectedMountpoint),
			})
			continue
		}

		// Case 2: Expected host mount IS present now, verify container mount namespace didn't bind local dir before late mount!
		if hasCurrentBind {
			if cc.ViewVerified {
				if isNamespaceDivergent(bc, cc) {
					res.ConsumerIssues = append(res.ConsumerIssues, model.ConsumerMountIssue{
						Kind:           bc.Kind,
						Name:           bc.Name,
						HostPath:       bc.HostPath,
						Target:         bc.Target,
						ExpectedMount:  bc.ExpectedMountpoint,
						ExpectedSource: bc.ExpectedSource,
						ObservedMount:  cc.Target,
						ObservedSource: fmt.Sprintf("%s (%s)", cc.ContainerViewSource, cc.ContainerViewFSType),
						IssueType:      "namespace_divergence",
						Detail:         fmt.Sprintf("Host mount %s (%s) is now present, but %s consumer %q mount namespace still sees %s (%s) at %s—proving the workload started before the mount recovered and is bound to a different backing filesystem (risk of divergent local writes).", bc.ExpectedMountpoint, bc.ExpectedSource, bc.Kind, bc.Name, cc.ContainerViewSource, cc.ContainerViewFSType, cc.Target),
						Remediation:    fmt.Sprintf("Stop %s %q, inspect underlying local files at %s for divergent data before restarting, then restart the workload so it binds the recovered %s mount.", bc.Kind, bc.Name, bc.HostPath, bc.ExpectedMountpoint),
					})
				}
			} else if cc.ViewLimitation != "" {
				notes = append(notes, fmt.Sprintf("Visibility gap for %s:%s (%s -> %s): %s. Host mount %s is present, but in-container mount view could not be independently verified.", bc.Kind, bc.Name, bc.HostPath, bc.Target, cc.ViewLimitation, bc.ExpectedMountpoint))
			}
		}
	}

	// Compare active systemd services
	curSvc := make(map[string]bool, len(current.ActiveServices))
	for _, s := range current.ActiveServices {
		curSvc[s] = true
	}
	for _, bs := range baseline.ActiveServices {
		if !curSvc[bs] {
			res.StoppedServices = append(res.StoppedServices, bs)
		}
	}

	// Compare listening ports
	curPorts := make(map[string]bool, len(current.ListeningPorts))
	for _, p := range current.ListeningPorts {
		curPorts[fmt.Sprintf("%s:%d", p.Proto, p.Port)] = true
	}
	seenMissingPort := make(map[string]bool)
	for _, bp := range baseline.ListeningPorts {
		key := fmt.Sprintf("%s:%d", bp.Proto, bp.Port)
		if !curPorts[key] && !seenMissingPort[key] {
			seenMissingPort[key] = true
			res.MissingPorts = append(res.MissingPorts, bp)
		}
	}

	// Compare Proxmox guests
	curGuests := make(map[string]bool, len(current.RunningGuests))
	for _, g := range current.RunningGuests {
		curGuests[g.Type+":"+g.ID] = true
	}
	for _, bg := range baseline.RunningGuests {
		if !curGuests[bg.Type+":"+bg.ID] {
			res.MissingGuests = append(res.MissingGuests, bg)
		}
	}

	// Compare Docker containers
	for _, bd := range baseline.RunningDocker {
		if !curDockerSet[bd] {
			res.MissingDocker = append(res.MissingDocker, bd)
		}
	}

	// Compare IP addresses
	curIPs := make(map[string]bool, len(current.NetworkAddrs))
	for _, ip := range current.NetworkAddrs {
		curIPs[ip] = true
	}
	for _, bip := range baseline.NetworkAddrs {
		if !curIPs[bip] {
			res.MissingIPs = append(res.MissingIPs, bip)
		}
	}

	for _, reason := range baseline.CollectionErrors {
		notes = append(notes, "Baseline: "+reason)
	}
	for _, reason := range current.CollectionErrors {
		notes = append(notes, "Current: "+reason)
	}
	res.Incomplete = len(baseline.CollectionErrors) > 0 || len(current.CollectionErrors) > 0
	if baseline.NonSystemdInit != current.NonSystemdInit {
		res.Incomplete = true
		notes = append(notes, "Service manager changed or cannot be matched to the baseline.")
	} else if current.NonSystemdInit != "" {
		notes = append(notes, fmt.Sprintf("PID 1 is %q. Systemd service verification is not applicable. Verify services managed by other supervisors separately.", current.NonSystemdInit))
	}
	if baseline.Host.Hostname != current.Host.Hostname {
		res.Incomplete = true
		notes = append(notes, "Hostname differs from the baseline. Confirm that both snapshots describe the same host.")
	}
	res.VerificationNotes = notes

	blockingConsumerIssues := 0
	for _, ci := range res.ConsumerIssues {
		if ci.IssueType == "missing_mount_local_fallback" || ci.IssueType == "namespace_divergence" {
			blockingConsumerIssues++
		}
	}

	res.Passed = !res.Incomplete && len(res.MissingMounts) == 0 &&
		len(res.ChangedBackingMounts) == 0 &&
		len(res.ReadOnlyMounts) == 0 &&
		blockingConsumerIssues == 0 &&
		len(res.StoppedServices) == 0 &&
		len(res.MissingPorts) == 0 &&
		len(res.MissingGuests) == 0 &&
		len(res.MissingDocker) == 0 &&
		len(res.MissingIPs) == 0

	return res
}

func compareMountBacking(before, after model.MountRecord) (model.MountBackingDiff, bool) {
	if before.FSType != "" && after.FSType != "" && before.FSType != after.FSType {
		return model.MountBackingDiff{
			Mountpoint:     before.Mountpoint,
			ExpectedSource: before.Device,
			ExpectedID:     before.PersistentID,
			ExpectedFSType: before.FSType,
			ActualSource:   after.Device,
			ActualID:       after.PersistentID,
			ActualFSType:   after.FSType,
			Reason:         fmt.Sprintf("filesystem type changed (%s -> %s)", before.FSType, after.FSType),
		}, true
	}
	if before.PersistentID != "" && after.PersistentID != "" && before.PersistentID != after.PersistentID {
		return model.MountBackingDiff{
			Mountpoint:     before.Mountpoint,
			ExpectedSource: before.Device,
			ExpectedID:     before.PersistentID,
			ExpectedFSType: before.FSType,
			ActualSource:   after.Device,
			ActualID:       after.PersistentID,
			ActualFSType:   after.FSType,
			Reason:         fmt.Sprintf("confirmed backing storage changed (%s -> %s)", before.PersistentID, after.PersistentID),
		}, true
	}
	if before.MountRoot != "" && after.MountRoot != "" && before.MountRoot != after.MountRoot {
		return model.MountBackingDiff{
			Mountpoint:     before.Mountpoint,
			ExpectedSource: before.Device,
			ExpectedID:     before.PersistentID,
			ExpectedFSType: before.FSType,
			ActualSource:   after.Device,
			ActualID:       after.PersistentID,
			ActualFSType:   after.FSType,
			Reason:         fmt.Sprintf("mount root path changed (%s -> %s)", before.MountRoot, after.MountRoot),
		}, true
	}
	return model.MountBackingDiff{}, false
}

func isNamespaceDivergent(before, after model.ConsumerBind) bool {
	if before.ExpectedFSType != "" && after.ContainerViewFSType != "" && before.ExpectedFSType != after.ContainerViewFSType {
		return true
	}
	// For remote exports (e.g. nas:/db), compare normalized export source directly
	expSrc := strings.TrimRight(strings.TrimSpace(before.ExpectedSource), "/")
	obsSrc := strings.TrimRight(strings.TrimSpace(after.ContainerViewSource), "/")
	if (strings.Contains(expSrc, ":") || strings.HasPrefix(expSrc, "//")) && obsSrc != "" && expSrc != obsSrc {
		return true
	}
	return false
}

func consumerBindKey(b model.ConsumerBind) string {
	return b.Kind + "|" + b.Name + "|" + b.Target
}

func matchMostSpecificMountRecord(targetPath string, mounts []model.MountRecord) (model.MountRecord, bool) {
	var best model.MountRecord
	bestLen := -1
	found := false
	for _, m := range mounts {
		if common.PathWithin(targetPath, m.Mountpoint) {
			if !found || len(m.Mountpoint) > bestLen {
				best = m
				bestLen = len(m.Mountpoint)
				found = true
			}
		}
	}
	return best, found
}

func collectMounts(env sys.Env, entries []common.MountInfoEntry, inv common.DeviceInventory) []model.MountRecord {
	skip := map[string]bool{
		"proc": true, "sysfs": true, "devtmpfs": true, "devpts": true,
		"tmpfs": true, "cgroup": true, "cgroup2": true, "securityfs": true,
		"pstore": true, "efivarfs": true, "bpf": true, "autofs": true,
		"mqueue": true, "hugetlbfs": true, "debugfs": true, "tracefs": true,
		"fusectl": true, "configfs": true, "overlay": true, "nsfs": true,
		"squashfs": true, "binfmt_misc": true,
	}

	effective := common.EffectiveMountsByPath(entries)
	var out []model.MountRecord
	for mp, e := range effective {
		if skip[e.FSType] {
			continue
		}
		if strings.HasPrefix(mp, "/snap/") || strings.HasPrefix(mp, "/run/") || strings.HasPrefix(mp, "/proc/") || strings.HasPrefix(mp, "/sys/") {
			continue
		}
		pid := inv.PersistentIDForSource(env, e.Source, e.FSType)
		uncertain := strings.HasPrefix(e.Source, "/dev/") && pid == ""
		out = append(out, model.MountRecord{
			Device:            e.Source,
			Mountpoint:        mp,
			MountRoot:         e.Root,
			FSType:            e.FSType,
			ReadOnly:          e.ReadOnly,
			PersistentID:      pid,
			Stacked:           e.StackedCount > 1,
			IdentityUncertain: uncertain,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Mountpoint < out[j].Mountpoint })
	return out
}

func collectConsumerBinds(env sys.Env, host model.HostInfo, entries []common.MountInfoEntry, inv common.DeviceInventory, gap func(string)) []model.ConsumerBind {
	consumers, notes := common.CollectStorageConsumers(env, host)
	for _, note := range notes {
		gap(note)
	}
	if len(consumers) == 0 {
		return nil
	}
	var out []model.ConsumerBind
	for _, c := range consumers {
		b := model.ConsumerBind{
			Kind:                c.Kind,
			Name:                c.Name,
			Target:              c.Target,
			HostPath:            c.HostPath,
			ContainerViewSource: c.ViewSource,
			ContainerViewFSType: c.ViewFSType,
			ContainerViewRoot:   c.ViewRoot,
			ViewVerified:        c.ViewVerified,
			ViewLimitation:      c.ViewLimitation,
		}
		if matched, ok := common.MatchMostSpecificMount(c.HostPath, entries); ok {
			b.ExpectedMountpoint = matched.Mountpoint
			b.ExpectedSource = matched.Source
			b.ExpectedFSType = matched.FSType
			b.ExpectedPersistentID = inv.PersistentIDForSource(env, matched.Source, matched.FSType)
		}
		out = append(out, b)
	}
	return out
}

func collectActiveServices(env sys.Env, gap func(string)) []string {
	if _, err := env.LookPath("systemctl"); err != nil {
		gap("systemctl unavailable")
		return nil
	}
	res := env.RunCmd(4*time.Second, "systemctl", "list-units", "--type=service", "--state=running", "--no-legend", "--plain", "--no-pager")
	if res.ExitCode != 0 {
		gap("systemctl inventory failed")
		return nil
	}
	var out []string
	for _, line := range strings.Split(res.Stdout, "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && strings.HasSuffix(fields[0], ".service") {
			out = append(out, fields[0])
		} else if len(fields) > 0 {
			gap("unrecognized systemctl service record")
			break
		}
	}
	sort.Strings(out)
	return out
}

func collectListeningPorts(env sys.Env, gap func(string)) []model.PortRecord {
	var out []model.PortRecord
	seen := make(map[string]bool)

	parseProcNet := func(path, proto string) {
		raw, err := env.ReadFile(path)
		if err != nil || len(raw) == 0 {
			if path != "/proc/net/tcp6" || !os.IsNotExist(err) {
				gap("Cannot read " + path)
			}
			return
		}
		for idx, line := range strings.Split(string(raw), "\n") {
			if idx == 0 {
				if !strings.Contains(line, "local_address") {
					gap("unrecognized header in " + path)
					return
				}
				continue
			}
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			if len(fields) < 4 {
				gap("incomplete record in " + path)
				continue
			}
			// State 0A == LISTEN
			if fields[3] != "0A" {
				continue
			}
			addrPort := strings.Split(fields[1], ":")
			if len(addrPort) != 2 {
				gap("unrecognized socket address in " + path)
				continue
			}
			portVal, err := strconv.ParseUint(addrPort[1], 16, 16)
			if err != nil || portVal == 0 {
				gap("invalid socket port in " + path)
				continue
			}
			ipStr := decodeProcHexIP(addrPort[0])
			key := fmt.Sprintf("%s:%s:%d", proto, ipStr, portVal)
			if !seen[key] {
				seen[key] = true
				out = append(out, model.PortRecord{Proto: proto, Address: ipStr, Port: int(portVal)})
			}
		}
	}

	parseProcNet("/proc/net/tcp", "tcp")
	parseProcNet("/proc/net/tcp6", "tcp6")

	sort.Slice(out, func(i, j int) bool {
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		return out[i].Proto < out[j].Proto
	})
	return out
}

func decodeProcHexIP(h string) string {
	b, err := hex.DecodeString(h)
	if err != nil {
		return h
	}
	if len(b) == 4 {
		return net.IPv4(b[3], b[2], b[1], b[0]).String()
	}
	if len(b) == 16 {
		ip := make(net.IP, 16)
		for i := 0; i < 16; i += 4 {
			ip[i] = b[i+3]
			ip[i+1] = b[i+2]
			ip[i+2] = b[i+1]
			ip[i+3] = b[i]
		}
		return ip.String()
	}
	return h
}

func collectRunningDocker(env sys.Env, gap func(string)) []string {
	if _, err := env.LookPath("docker"); err != nil {
		return nil
	}
	res := env.RunCmd(4*time.Second, "docker", "ps", "--format", "{{.Names}}")
	if res.ExitCode != 0 {
		gap("docker inventory failed")
		return nil
	}
	var out []string
	for _, line := range strings.Split(res.Stdout, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, line)
		}
	}
	sort.Strings(out)
	return out
}

func collectIPs(env sys.Env, gap func(string)) []string {
	if _, err := env.LookPath("ip"); err != nil {
		gap("ip unavailable")
		return nil
	}
	res := env.RunCmd(2*time.Second, "ip", "-o", "addr", "show", "scope", "global")
	if res.ExitCode != 0 {
		gap("ip inventory failed")
		return nil
	}
	var ips []string
	seen := make(map[string]bool)
	for _, line := range strings.Split(res.Stdout, "\n") {
		fields := strings.Fields(line)
		valid := false
		for i := 0; i < len(fields)-1; i++ {
			if fields[i] == "inet" || fields[i] == "inet6" {
				ip := fields[i+1]
				if _, _, err := net.ParseCIDR(ip); err != nil {
					continue
				}
				valid = true
				if !seen[ip] {
					seen[ip] = true
					ips = append(ips, ip)
				}
			}
		}
		if len(fields) > 0 && !valid {
			gap("unrecognized IP address record")
		}
	}
	sort.Strings(ips)
	return ips
}
