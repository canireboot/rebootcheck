package common

import (
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/canireboot/rebootcheck/internal/model"
	"github.com/canireboot/rebootcheck/internal/sys"
)

// MountInfoEntry represents one parsed line from /proc/self/mountinfo (or /proc/mounts fallback).
type MountInfoEntry struct {
	Order          int
	MountID        string
	ParentID       string
	MajorMinor     string
	Root           string
	Mountpoint     string
	MountOpts      string
	OptionalFields []string
	FSType         string
	Source         string
	SuperOpts      string
	ReadOnly       bool
	StackedCount   int
}

// DeviceInventory maps persistent block identifiers (UUID=, PARTUUID=, LABEL=, PARTLABEL=)
// to canonical /dev/... targets using strictly read-only symlink inspection under /dev/disk/by-*.
type DeviceInventory struct {
	Available       bool
	ByUUID          map[string]string // uuid -> canonical /dev/...
	ByPartUUID      map[string]string
	ByLabel         map[string]string
	ByPartLabel     map[string]string
	DevToPersistent map[string]string // canonical /dev/... -> preferred persistent ID (UUID=... > PARTUUID=... > LABEL=...)
	CrypttabTargets map[string]bool   // /dev/mapper/<name> entries defined in /etc/crypttab
}

// SystemdMountUnit represents a native systemd .mount or .automount unit on disk.
type SystemdMountUnit struct {
	Name    string
	Path    string
	What    string
	Where   string
	Type    string
	Options string
	IsAuto  bool
}

// StorageConsumer represents a local workload (Docker container or Proxmox LXC) binding a host path.
type StorageConsumer struct {
	Kind           string // "docker" or "lxc"
	ID             string
	Name           string
	Target         string // container mount destination or "mp2"
	HostPath       string
	Running        bool
	PID            int
	ViewSource     string
	ViewFSType     string
	ViewRoot       string
	ViewVerified   bool
	ViewLimitation string
}

var (
	reOctalEscape = regexp.MustCompile(`\\([0-7]{3})`)
	reLXCMPKey    = regexp.MustCompile(`^mp([0-9]+)$`)
)

// UnescapeMountField decodes octal escape sequences (\040, \011, \012, \134, etc.)
// used in /etc/fstab, /proc/mounts, and /proc/<pid>/mountinfo.
func UnescapeMountField(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	return reOctalEscape.ReplaceAllStringFunc(s, func(match string) string {
		val, err := strconv.ParseUint(match[1:], 8, 8)
		if err != nil {
			return match
		}
		return string([]byte{byte(val)})
	})
}

// CleanMountPath performs lexical path normalization without touching the filesystem
// (never invokes os.Stat / filepath.EvalSymlinks on data paths).
func CleanMountPath(p string) string {
	p = UnescapeMountField(strings.TrimSpace(p))
	if p == "" {
		return ""
	}
	cleaned := path.Clean(p)
	if !strings.HasPrefix(cleaned, "/") {
		return cleaned
	}
	return cleaned
}

// PathWithin reports whether targetPath is equal to or lexically beneath mountpoint,
// respecting strict path-component boundaries (/srv/db2 never matches /srv/db).
func PathWithin(targetPath, mountpoint string) bool {
	tp := CleanMountPath(targetPath)
	mp := CleanMountPath(mountpoint)
	if tp == "" || mp == "" {
		return false
	}
	if mp == "/" {
		return strings.HasPrefix(tp, "/")
	}
	if tp == mp {
		return true
	}
	return strings.HasPrefix(tp, mp+"/")
}

// ParseMountInfo parses /proc/self/mountinfo or /proc/<pid>/mountinfo content,
// correctly handling escaped fields, variable optional fields before "-", mount root,
// effective read-only state (mount or superblock options), and stacked mounts.
func ParseMountInfo(content string) []MountInfoEntry {
	var raw []MountInfoEntry
	counts := make(map[string]int)

	for idx, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		// Minimum mountinfo line has 10 fields:
		// 0:id 1:parent 2:maj:min 3:root 4:mountpoint 5:mountOpts [optional...] sep(-) fsType source superOpts
		if len(fields) < 10 {
			continue
		}
		sepIdx := -1
		for i := 6; i < len(fields); i++ {
			if fields[i] == "-" {
				sepIdx = i
				break
			}
		}
		if sepIdx < 6 || sepIdx+3 >= len(fields) {
			continue
		}

		mp := CleanMountPath(fields[4])
		fsType := UnescapeMountField(fields[sepIdx+1])
		source := UnescapeMountField(fields[sepIdx+2])
		mountOpts := fields[5]
		superOpts := fields[sepIdx+3]
		var optFields []string
		if sepIdx > 6 {
			optFields = append(optFields, fields[6:sepIdx]...)
		}

		entry := MountInfoEntry{
			Order:          idx,
			MountID:        fields[0],
			ParentID:       fields[1],
			MajorMinor:     fields[2],
			Root:           CleanMountPath(fields[3]),
			Mountpoint:     mp,
			MountOpts:      mountOpts,
			OptionalFields: optFields,
			FSType:         fsType,
			Source:         source,
			SuperOpts:      superOpts,
			ReadOnly:       hasOpt(mountOpts, "ro") || hasOpt(superOpts, "ro"),
		}
		raw = append(raw, entry)
		if fsType != "autofs" {
			counts[mp]++
		}
	}

	for i := range raw {
		if raw[i].FSType != "autofs" {
			raw[i].StackedCount = counts[raw[i].Mountpoint]
		}
	}
	return raw
}

// ParseProcMountsFallback parses /proc/mounts when /proc/self/mountinfo is unavailable.
func ParseProcMountsFallback(content string) []MountInfoEntry {
	var raw []MountInfoEntry
	counts := make(map[string]int)

	for idx, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		source := UnescapeMountField(fields[0])
		mp := CleanMountPath(fields[1])
		fsType := UnescapeMountField(fields[2])
		opts := fields[3]
		entry := MountInfoEntry{
			Order:      idx,
			Root:       "/",
			Mountpoint: mp,
			MountOpts:  opts,
			FSType:     fsType,
			Source:     source,
			SuperOpts:  opts,
			ReadOnly:   hasOpt(opts, "ro"),
		}
		raw = append(raw, entry)
		if fsType != "autofs" {
			counts[mp]++
		}
	}

	for i := range raw {
		if raw[i].FSType != "autofs" {
			raw[i].StackedCount = counts[raw[i].Mountpoint]
		}
	}
	return raw
}

// ReadEffectiveMounts reads the host mount table preferring /proc/self/mountinfo,
// falling back to /proc/mounts if mountinfo is unavailable.
func ReadEffectiveMounts(env sys.Env) ([]MountInfoEntry, string, error) {
	if raw, err := env.ReadFile("/proc/self/mountinfo"); err == nil && strings.TrimSpace(string(raw)) != "" {
		if entries := ParseMountInfo(string(raw)); len(entries) > 0 {
			return entries, "/proc/self/mountinfo", nil
		}
	}
	raw, err := env.ReadFile("/proc/mounts")
	if err != nil {
		return nil, "", err
	}
	entries := ParseProcMountsFallback(string(raw))
	if len(entries) == 0 {
		return nil, "", fmt.Errorf("no usable mount entries")
	}
	return entries, "/proc/mounts", nil
}

// EffectiveMountsByPath collapses stacked entries to the active top-most mount per mountpoint
// (ignoring autofs trigger entries when a real mount is stacked over them).
func EffectiveMountsByPath(entries []MountInfoEntry) map[string]MountInfoEntry {
	out := make(map[string]MountInfoEntry)
	for _, e := range entries {
		prev, exists := out[e.Mountpoint]
		if !exists {
			out[e.Mountpoint] = e
			continue
		}
		// Never let an autofs entry hide a real filesystem mount
		if e.FSType == "autofs" && prev.FSType != "autofs" {
			continue
		}
		if prev.FSType == "autofs" && e.FSType != "autofs" {
			out[e.Mountpoint] = e
			continue
		}
		if e.Order >= prev.Order {
			out[e.Mountpoint] = e
		}
	}
	return out
}

// MatchMostSpecificMount finds the most specific effective mount covering targetPath
// using strict lexical component boundaries (never matching /srv/db2 against /srv/db).
func MatchMostSpecificMount(targetPath string, entries []MountInfoEntry) (MountInfoEntry, bool) {
	effective := EffectiveMountsByPath(entries)
	var best MountInfoEntry
	bestLen := -1
	found := false

	for _, e := range effective {
		if e.FSType == "autofs" {
			continue
		}
		if !PathWithin(targetPath, e.Mountpoint) {
			continue
		}
		mpLen := len(e.Mountpoint)
		if !found || mpLen > bestLen {
			best = e
			bestLen = mpLen
			found = true
		}
	}
	return best, found
}

// ResolveDeviceAliases builds a strictly read-only inventory of /dev/disk/by-* symlinks
// and /etc/crypttab mappings without probing data directories or running external commands.
func ResolveDeviceAliases(env sys.Env) DeviceInventory {
	inv := DeviceInventory{
		ByUUID:          make(map[string]string),
		ByPartUUID:      make(map[string]string),
		ByLabel:         make(map[string]string),
		ByPartLabel:     make(map[string]string),
		DevToPersistent: make(map[string]string),
		CrypttabTargets: make(map[string]bool),
	}

	if env.IsDir("/dev/disk") || env.IsDir("/dev/disk/by-uuid") || env.IsDir("/dev/disk/by-partuuid") || env.IsDir("/dev/disk/by-label") {
		inv.Available = true
	}

	scanDir := func(dir, prefix string, targetMap map[string]string, priority int, devPriority map[string]int) {
		names, err := env.ReadDirNames(dir)
		if err != nil {
			return
		}
		inv.Available = true
		for _, name := range names {
			full := filepath.Join(dir, name)
			resolved := canonicalLinkTarget(env, full)
			targetMap[name] = resolved
			if resolved != "" {
				if prevPrio, ok := devPriority[resolved]; !ok || priority < prevPrio {
					devPriority[resolved] = priority
					inv.DevToPersistent[resolved] = prefix + name
				}
			}
		}
	}

	devPrio := make(map[string]int)
	scanDir("/dev/disk/by-uuid", "UUID=", inv.ByUUID, 1, devPrio)
	scanDir("/dev/disk/by-partuuid", "PARTUUID=", inv.ByPartUUID, 2, devPrio)
	scanDir("/dev/disk/by-label", "LABEL=", inv.ByLabel, 3, devPrio)
	scanDir("/dev/disk/by-partlabel", "PARTLABEL=", inv.ByPartLabel, 4, devPrio)

	if raw, err := env.ReadFile("/etc/crypttab"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			fields := strings.Fields(trimmed)
			if len(fields) >= 2 {
				inv.CrypttabTargets["/dev/mapper/"+fields[0]] = true
			}
		}
	}

	return inv
}

func canonicalLinkTarget(env sys.Env, linkPath string) string {
	target, err := env.Readlink(linkPath)
	if err != nil || target == "" {
		return ""
	}
	if !strings.HasPrefix(target, "/") {
		target = path.Clean(path.Join(path.Dir(linkPath), target))
	} else {
		target = path.Clean(target)
	}
	return target
}

// ResolveSpec resolves an fstab/mount source spec (UUID=, PARTUUID=, LABEL=, /dev/...)
// into (canonicalDevice, persistentID, existsInInventory).
func (inv DeviceInventory) ResolveSpec(env sys.Env, spec string) (string, string, bool) {
	spec = UnescapeMountField(strings.TrimSpace(spec))
	switch {
	case strings.HasPrefix(spec, "UUID="):
		id := strings.Trim(strings.TrimPrefix(spec, "UUID="), `"'`)
		if dev, ok := inv.ByUUID[id]; ok {
			return dev, "UUID=" + id, true
		}
		p := filepath.Join("/dev/disk/by-uuid", id)
		if env.FileExists(p) {
			return canonicalLinkTarget(env, p), "UUID=" + id, true
		}
		return "", "UUID=" + id, false
	case strings.HasPrefix(spec, "PARTUUID="):
		id := strings.Trim(strings.TrimPrefix(spec, "PARTUUID="), `"'`)
		if dev, ok := inv.ByPartUUID[id]; ok {
			return dev, "PARTUUID=" + id, true
		}
		p := filepath.Join("/dev/disk/by-partuuid", id)
		if env.FileExists(p) {
			return canonicalLinkTarget(env, p), "PARTUUID=" + id, true
		}
		return "", "PARTUUID=" + id, false
	case strings.HasPrefix(spec, "LABEL="):
		id := strings.Trim(strings.TrimPrefix(spec, "LABEL="), `"'`)
		if dev, ok := inv.ByLabel[id]; ok {
			return dev, "LABEL=" + id, true
		}
		p := filepath.Join("/dev/disk/by-label", id)
		if env.FileExists(p) {
			return canonicalLinkTarget(env, p), "LABEL=" + id, true
		}
		return "", "LABEL=" + id, false
	case strings.HasPrefix(spec, "PARTLABEL="):
		id := strings.Trim(strings.TrimPrefix(spec, "PARTLABEL="), `"'`)
		if dev, ok := inv.ByPartLabel[id]; ok {
			return dev, "PARTLABEL=" + id, true
		}
		p := filepath.Join("/dev/disk/by-partlabel", id)
		if env.FileExists(p) {
			return canonicalLinkTarget(env, p), "PARTLABEL=" + id, true
		}
		return "", "PARTLABEL=" + id, false
	case strings.HasPrefix(spec, "/dev/"):
		canon := CleanMountPath(spec)
		if link := canonicalLinkTarget(env, canon); link != "" {
			canon = link
		}
		pid := inv.DevToPersistent[canon]
		return canon, pid, env.FileExists(spec) || pid != ""
	default:
		// Network export or pseudo spec
		return spec, spec, true
	}
}

// SourcesEquivalent reports whether an expected fstab/unit source and an observed mount source
// refer to the same backing device/export (handling UUID <-> /dev/sdX aliases conservatively).
// Returns (equivalent, uncertain).
func (inv DeviceInventory) SourcesEquivalent(env sys.Env, expectedSpec, observedSource, fsType string) (bool, bool) {
	expClean := UnescapeMountField(strings.TrimSpace(expectedSpec))
	obsClean := UnescapeMountField(strings.TrimSpace(observedSource))
	if expClean == "" || obsClean == "" {
		return false, true
	}
	if expClean == obsClean {
		return true, false
	}
	// Normalize trailing slash on NFS exports (nas:/db/ vs nas:/db)
	if networkFSTypes[fsType] || strings.Contains(expClean, ":") || strings.HasPrefix(expClean, "//") {
		if strings.TrimRight(expClean, "/") == strings.TrimRight(obsClean, "/") {
			return true, false
		}
		return false, false
	}

	expDev, expPID, expOK := inv.ResolveSpec(env, expClean)
	obsDev, obsPID, _ := inv.ResolveSpec(env, obsClean)

	if expPID != "" && obsPID != "" {
		return expPID == obsPID, false
	}
	if expDev != "" && obsDev != "" && expDev == obsDev {
		return true, false
	}
	// If expected is UUID= and inventory had no symlink target (e.g. minimal mock or unreadable symlink), mark uncertain
	if strings.HasPrefix(expClean, "UUID=") || strings.HasPrefix(expClean, "PARTUUID=") || strings.HasPrefix(expClean, "LABEL=") {
		if !expOK || expDev == "" {
			return false, true
		}
	}
	// Two different raw /dev/ names without persistent IDs cannot prove disk identity changed
	if strings.HasPrefix(expClean, "/dev/") && strings.HasPrefix(obsClean, "/dev/") && expPID == "" && obsPID == "" {
		return false, true
	}
	return false, false
}

// PersistentIDForSource computes a stable, non-secret identity for a live mount source
// (UUID/PARTUUID/LABEL for local block devices if resolvable, normalized remote export for network mounts).
func (inv DeviceInventory) PersistentIDForSource(env sys.Env, source, fsType string) string {
	source = UnescapeMountField(strings.TrimSpace(source))
	if networkFSTypes[fsType] || strings.Contains(source, ":") || strings.HasPrefix(source, "//") {
		return strings.TrimRight(source, "/")
	}
	if strings.HasPrefix(source, "/dev/") {
		canon := CleanMountPath(source)
		if link := canonicalLinkTarget(env, canon); link != "" {
			canon = link
		}
		if pid := inv.DevToPersistent[canon]; pid != "" {
			return pid
		}
	}
	return ""
}

// LoadSystemdMountUnits reads native .mount and .automount units (plus drop-ins) under /etc/systemd/system.
func LoadSystemdMountUnits(env sys.Env) ([]SystemdMountUnit, map[string]bool) {
	var units []SystemdMountUnit
	automounts := make(map[string]bool)

	mountFiles, _ := env.Glob("/etc/systemd/system/*.mount")
	sort.Strings(mountFiles)
	for _, p := range mountFiles {
		raw, err := env.ReadFile(p)
		if err != nil {
			continue
		}
		u := SystemdMountUnit{Name: filepath.Base(p), Path: p}
		parseSystemdMountContent(&u, string(raw))
		dropins, _ := env.Glob(filepath.Join("/etc/systemd/system", u.Name+".d", "*.conf"))
		sort.Strings(dropins)
		for _, dp := range dropins {
			if db, err := env.ReadFile(dp); err == nil {
				parseSystemdMountContent(&u, string(db))
			}
		}
		if u.Where != "" {
			u.Where = CleanMountPath(u.Where)
			units = append(units, u)
		}
	}

	autoFiles, _ := env.Glob("/etc/systemd/system/*.automount")
	sort.Strings(autoFiles)
	for _, p := range autoFiles {
		raw, err := env.ReadFile(p)
		if err != nil {
			continue
		}
		u := SystemdMountUnit{Name: filepath.Base(p), Path: p, IsAuto: true}
		parseSystemdMountContent(&u, string(raw))
		if u.Where != "" {
			u.Where = CleanMountPath(u.Where)
			automounts[u.Where] = true
			units = append(units, u)
		}
	}

	return units, automounts
}

func parseSystemdMountContent(u *SystemdMountUnit, content string) {
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") || strings.HasPrefix(trimmed, "[") {
			continue
		}
		parts := strings.SplitN(trimmed, "=", 2)
		if len(parts) != 2 {
			continue
		}
		k := strings.TrimSpace(parts[0])
		v := strings.TrimSpace(parts[1])
		switch k {
		case "What":
			u.What = UnescapeMountField(v)
		case "Where":
			u.Where = CleanMountPath(v)
		case "Type":
			u.Type = v
		case "Options":
			u.Options = v
		}
	}
}

type dockerInspectEntry struct {
	ID    string `json:"Id"`
	Name  string `json:"Name"`
	State struct {
		Running bool `json:"Running"`
		Pid     int  `json:"Pid"`
	} `json:"State"`
	Mounts []struct {
		Type        string `json:"Type"`
		Source      string `json:"Source"`
		Destination string `json:"Destination"`
		RW          bool   `json:"RW"`
	} `json:"Mounts"`
}

// CollectStorageConsumers collects local Docker bind mounts (excluding named volumes and
// refusing to silently follow remote Docker contexts) and Proxmox LXC mp<N> host bind mounts
// (excluding PVE storage volume IDs). Returns (consumers, warnings/limitations).
func CollectStorageConsumers(env sys.Env, host model.HostInfo) ([]StorageConsumer, []string) {
	var consumers []StorageConsumer
	var notes []string

	// 1. Local Docker bind mounts
	dockerConsumers, dockerNotes := collectDockerBindConsumers(env)
	consumers = append(consumers, dockerConsumers...)
	notes = append(notes, dockerNotes...)

	// 2. Proxmox LXC mp<N> host bind mounts
	if host.IsProxmox || env.IsDir("/etc/pve/lxc") {
		lxcConsumers := collectProxmoxLXCBindConsumers(env)
		consumers = append(consumers, lxcConsumers...)
	}

	sort.Slice(consumers, func(i, j int) bool {
		if consumers[i].Kind != consumers[j].Kind {
			return consumers[i].Kind < consumers[j].Kind
		}
		if consumers[i].Name != consumers[j].Name {
			return consumers[i].Name < consumers[j].Name
		}
		if consumers[i].HostPath != consumers[j].HostPath {
			return consumers[i].HostPath < consumers[j].HostPath
		}
		return consumers[i].Target < consumers[j].Target
	})
	return consumers, notes
}

func isRemoteDockerHost() bool {
	dh := strings.TrimSpace(os.Getenv("DOCKER_HOST"))
	if dh == "" {
		return false
	}
	return !strings.HasPrefix(dh, "unix://")
}

func collectDockerBindConsumers(env sys.Env) ([]StorageConsumer, []string) {
	if _, err := env.LookPath("docker"); err != nil {
		return nil, nil
	}
	if isRemoteDockerHost() {
		return nil, []string{"DOCKER_HOST points to a remote endpoint; skipped local Docker bind-mount inspection to avoid following remote contexts."}
	}

	// Check active Docker context if available (avoid silently querying a remote context)
	ctxRes := env.RunCmd(2*time.Second, "docker", "context", "show")
	if ctxRes.ExitCode == 0 {
		ctxName := strings.TrimSpace(ctxRes.Stdout)
		if ctxName != "" && ctxName != "default" && ctxName != "desktop-linux" {
			return nil, []string{fmt.Sprintf("Active Docker context is %q (non-default); skipped local bind-mount inspection to avoid following a remote context.", ctxName)}
		}
	}

	psRes := env.RunCmd(4*time.Second, "docker", "ps", "-q")
	if psRes.ExitCode != 0 {
		return nil, nil
	}
	ids := strings.Fields(strings.TrimSpace(psRes.Stdout))
	if len(ids) == 0 {
		return nil, nil
	}

	args := append([]string{"inspect", "--format", "{{json .}}"}, ids...)
	insp := env.RunCmd(5*time.Second, "docker", args...)
	if insp.ExitCode != 0 {
		// Fallback to plain `docker inspect <ids...>` JSON array if mock uses it
		insp = env.RunCmd(5*time.Second, "docker", append([]string{"inspect"}, ids...)...)
		if insp.ExitCode != 0 {
			return nil, []string{"Unable to inspect running Docker container mounts (docker inspect failed)."}
		}
	}

	entries := parseDockerInspectEntries(insp.Stdout)
	var out []StorageConsumer
	for _, c := range entries {
		cname := strings.TrimPrefix(strings.TrimSpace(c.Name), "/")
		if cname == "" {
			cname = c.ID
		}
		var nsMounts []MountInfoEntry
		var nsLimitation string
		nsLoaded := false

		for _, m := range c.Mounts {
			// Strictly include bind mounts only; exclude Docker named volumes & tmpfs
			if !strings.EqualFold(m.Type, "bind") {
				continue
			}
			hostPath := CleanMountPath(m.Source)
			destPath := CleanMountPath(m.Destination)
			if !strings.HasPrefix(hostPath, "/") || destPath == "" {
				continue
			}

			sc := StorageConsumer{
				Kind:     "docker",
				ID:       c.ID,
				Name:     cname,
				Target:   destPath,
				HostPath: hostPath,
				Running:  c.State.Running,
				PID:      c.State.Pid,
			}

			if c.State.Running && c.State.Pid > 0 {
				if !nsLoaded {
					nsLoaded = true
					nsPath := fmt.Sprintf("/proc/%d/mountinfo", c.State.Pid)
					if raw, err := env.ReadFile(nsPath); err == nil && strings.TrimSpace(string(raw)) != "" {
						nsMounts = ParseMountInfo(string(raw))
					} else {
						nsLimitation = fmt.Sprintf("container mount namespace (%s) not readable; cannot independently verify in-container mount view", nsPath)
					}
				}
				if len(nsMounts) > 0 {
					if matched, ok := MatchMostSpecificMount(destPath, nsMounts); ok {
						sc.ViewSource = matched.Source
						sc.ViewFSType = matched.FSType
						sc.ViewRoot = matched.Root
						sc.ViewVerified = true
					} else {
						sc.ViewLimitation = fmt.Sprintf("destination %s not found in container mountinfo", destPath)
					}
				} else if nsLimitation != "" {
					sc.ViewLimitation = nsLimitation
				}
			} else if c.State.Running {
				sc.ViewLimitation = "container PID unavailable; cannot independently verify in-container mount namespace"
			}

			out = append(out, sc)
		}
	}
	return out, nil
}

func parseDockerInspectEntries(stdout string) []dockerInspectEntry {
	trimmed := strings.TrimSpace(stdout)
	if trimmed == "" {
		return nil
	}
	if strings.HasPrefix(trimmed, "[") {
		var arr []dockerInspectEntry
		if err := json.Unmarshal([]byte(trimmed), &arr); err == nil {
			return arr
		}
	}
	var out []dockerInspectEntry
	for _, line := range strings.Split(trimmed, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var one dockerInspectEntry
		if err := json.Unmarshal([]byte(line), &one); err == nil {
			out = append(out, one)
		}
	}
	return out
}

func collectProxmoxLXCBindConsumers(env sys.Env) []StorageConsumer {
	// Map running state & names from `pct list` when available
	runningMap := make(map[string]string) // ctid -> name
	if _, err := env.LookPath("pct"); err == nil {
		res := env.RunCmd(4*time.Second, "pct", "list")
		if res.ExitCode == 0 {
			for idx, line := range strings.Split(res.Stdout, "\n") {
				if idx == 0 {
					continue
				}
				fields := strings.Fields(line)
				if len(fields) >= 2 && fields[1] == "running" {
					ctid := fields[0]
					name := ctid
					if len(fields) >= 3 {
						name = fields[len(fields)-1]
					}
					runningMap[ctid] = name
				}
			}
		}
	}

	var cfgFiles []string
	if files, err := env.Glob("/etc/pve/lxc/*.conf"); err == nil && len(files) > 0 {
		cfgFiles = files
	} else if names, err := env.ReadDirNames("/etc/pve/lxc"); err == nil {
		for _, n := range names {
			if strings.HasSuffix(n, ".conf") {
				cfgFiles = append(cfgFiles, filepath.Join("/etc/pve/lxc", n))
			}
		}
	}
	// Also include running CT configs directly in case Glob/ReadDirNames wasn't populated in minimal mocks
	seenCfg := make(map[string]bool)
	for _, f := range cfgFiles {
		seenCfg[f] = true
	}
	for ctid := range runningMap {
		p := fmt.Sprintf("/etc/pve/lxc/%s.conf", ctid)
		if !seenCfg[p] && env.FileExists(p) {
			seenCfg[p] = true
			cfgFiles = append(cfgFiles, p)
		}
	}
	sort.Strings(cfgFiles)

	var out []StorageConsumer
	for _, cfgPath := range cfgFiles {
		raw, err := env.ReadFile(cfgPath)
		if err != nil {
			continue
		}
		ctid := strings.TrimSuffix(filepath.Base(cfgPath), ".conf")
		name, isRunning := runningMap[ctid]
		if name == "" {
			name = parseLXCHostname(string(raw))
		}
		if name == "" {
			name = ctid
		}
		label := fmt.Sprintf("CT %s(%s)", ctid, name)

		for _, line := range strings.Split(string(raw), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			parts := strings.SplitN(trimmed, ":", 2)
			if len(parts) != 2 {
				continue
			}
			key := strings.TrimSpace(parts[0])
			if !reLXCMPKey.MatchString(key) {
				continue
			}
			val := strings.TrimSpace(parts[1])
			// Host path binds begin with "/"; PVE storage volume IDs (e.g. local-zfs:subvol-100-disk-0) do NOT
			firstField := strings.TrimSpace(strings.SplitN(val, ",", 2)[0])
			if !strings.HasPrefix(firstField, "/") {
				continue
			}

			out = append(out, StorageConsumer{
				Kind:     "lxc",
				ID:       ctid,
				Name:     label,
				Target:   key,
				HostPath: CleanMountPath(firstField),
				Running:  isRunning,
			})
		}
	}
	return out
}

func parseLXCHostname(cfg string) string {
	for _, line := range strings.Split(cfg, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "hostname:") {
			return strings.TrimSpace(strings.TrimPrefix(trimmed, "hostname:"))
		}
	}
	return ""
}
