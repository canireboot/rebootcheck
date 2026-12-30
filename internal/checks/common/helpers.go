package common

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/canireboot/rebootcheck/internal/sys"
)

// DriftGraceSeconds avoids false positives for files touched within seconds of process start.
const DriftGraceSeconds = 60

// ProcTiming holds earliest, latest (worker/child), and master (ppid==1) process start times.
type ProcTiming struct {
	Earliest time.Time
	Latest   time.Time
	Master   time.Time
	Count    int
}

// CriticalBinaryDaemons is the set of critical infrastructure daemons inspected for `(deleted)` binaries.
var CriticalBinaryDaemons = map[string]bool{
	"sshd":       true,
	"nginx":      true,
	"haproxy":    true,
	"keepalived": true,
	"dockerd":    true,
	"containerd": true,
	"postgres":   true,
	"mysqld":     true,
	"mariadbd":   true,
	"corosync":   true,
	"pvedaemon":  true,
	"pveproxy":   true,
	"kubelet":    true,
}

// ReadBootTime reads Unix boot time (`btime`) from /proc/stat.
func ReadBootTime(env sys.Env) time.Time {
	raw, err := env.ReadFile("/proc/stat")
	if err != nil {
		return time.Time{}
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "btime ") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if sec, err := strconv.ParseInt(fields[1], 10, 64); err == nil && sec > 0 {
					return time.Unix(sec, 0)
				}
			}
		}
	}
	return time.Time{}
}

// ReadMemTotalBytes reads host MemTotal in bytes from /proc/meminfo.
func ReadMemTotalBytes(env sys.Env) uint64 {
	raw, err := env.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "MemTotal:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if kb, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
					return kb * 1024
				}
			}
		}
	}
	return 0
}

// ScanProcTimingsAndDeleted scans /proc once (read-only) to compute process start times
// and collect critical daemons running deleted/upgraded binaries.
func ScanProcTimingsAndDeleted(env sys.Env) (map[string]ProcTiming, []string) {
	timings := make(map[string]ProcTiming)
	deletedSet := make(map[string]bool)

	bootTime := ReadBootTime(env)
	entries, err := env.ReadDirNames("/proc")
	if err != nil {
		return timings, nil
	}

	for _, entry := range entries {
		if _, err := strconv.Atoi(entry); err != nil {
			continue
		}
		commBytes, err := env.ReadFile(filepath.Join("/proc", entry, "comm"))
		if err != nil {
			continue
		}
		comm := strings.TrimSpace(string(commBytes))
		if comm == "" {
			continue
		}

		if CriticalBinaryDaemons[comm] {
			if target, err := env.Readlink(filepath.Join("/proc", entry, "exe")); err == nil {
				if strings.HasSuffix(target, " (deleted)") {
					deletedSet[fmt.Sprintf("%s (%s)", comm, strings.TrimSuffix(target, " (deleted)"))] = true
				}
			}
		}

		var startT time.Time
		ppid := -1
		if statBytes, err := env.ReadFile(filepath.Join("/proc", entry, "stat")); err == nil {
			statStr := string(statBytes)
			if idx := strings.LastIndex(statStr, ")"); idx != -1 && idx+2 < len(statStr) {
				fields := strings.Fields(statStr[idx+2:])
				if len(fields) > 19 {
					if p, err := strconv.Atoi(fields[1]); err == nil {
						ppid = p
					}
					if ticks, err := strconv.ParseInt(fields[19], 10, 64); err == nil && !bootTime.IsZero() {
						startT = time.Unix(bootTime.Unix()+ticks/100, 0)
					}
				}
			}
		}

		pt := timings[comm]
		pt.Count++
		if !startT.IsZero() {
			if pt.Earliest.IsZero() || startT.Before(pt.Earliest) {
				pt.Earliest = startT
			}
			if pt.Latest.IsZero() || startT.After(pt.Latest) {
				pt.Latest = startT
			}
			if ppid == 1 && (pt.Master.IsZero() || startT.Before(pt.Master)) {
				pt.Master = startT
			}
		}
		timings[comm] = pt
	}

	for k, pt := range timings {
		if pt.Master.IsZero() {
			pt.Master = pt.Earliest
			timings[k] = pt
		}
	}

	var deletedList []string
	for d := range deletedSet {
		deletedList = append(deletedList, d)
	}
	sort.Strings(deletedList)

	return timings, deletedList
}

// EffectiveServiceTime returns the newer of procTime and systemd StateChangeTimestamp
// (which updates on `systemctl reload`), preventing false positives after clean reloads.
func EffectiveServiceTime(env sys.Env, units []string, procTime time.Time) time.Time {
	best := procTime
	if _, err := env.LookPath("systemctl"); err != nil {
		return best
	}
	for _, u := range units {
		res := env.RunCmd(2*time.Second, "systemctl", "show", "-p", "StateChangeTimestamp", "--value", u)
		if res.ExitCode == 0 {
			if t, ok := parseSystemdTimestamp(strings.TrimSpace(res.Stdout)); ok {
				if best.IsZero() || t.After(best) {
					best = t
				}
			}
		}
	}
	return best
}

func parseSystemdTimestamp(s string) (time.Time, bool) {
	if s == "" || s == "n/a" || s == "0" {
		return time.Time{}, false
	}
	if strings.HasPrefix(s, "@") {
		if sec, err := strconv.ParseInt(strings.TrimPrefix(s, "@"), 10, 64); err == nil && sec > 0 {
			return time.Unix(sec, 0), true
		}
	}
	layouts := []string{
		"Mon 2006-01-02 15:04:05 MST",
		"Mon 2006-01-02 15:04:05 -0700",
		time.RFC3339,
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// FilesModifiedAfter returns sorted paths whose mtime is newer than ref + DriftGraceSeconds.
func FilesModifiedAfter(env sys.Env, paths []string, ref time.Time) []string {
	var newer []string
	seen := make(map[string]bool)
	cutoff := ref.Unix() + DriftGraceSeconds
	for _, p := range paths {
		if seen[p] {
			continue
		}
		seen[p] = true
		mt, err := env.ModTime(p)
		if err != nil {
			continue
		}
		if mt.Unix() > cutoff {
			newer = append(newer, p)
		}
	}
	sort.Strings(newer)
	return newer
}

var ssProcNameRe = regexp.MustCompile(`"([^"]+)"`)

// CollectListeningPortsByProcess parses `ss -tlnp` to map process comm -> set of live TCP listening ports.
func CollectListeningPortsByProcess(env sys.Env) (map[string]map[int]bool, bool) {
	result := make(map[string]map[int]bool)
	if _, err := env.LookPath("ss"); err != nil {
		return result, false
	}
	res := env.RunCmd(2*time.Second, "ss", "-tlnp")
	if res.ExitCode != 0 {
		return result, false
	}
	hasAttr := false
	for _, line := range strings.Split(res.Stdout, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 || fields[0] != "LISTEN" {
			continue
		}
		localAddr := fields[3]
		colonIdx := strings.LastIndex(localAddr, ":")
		if colonIdx == -1 || colonIdx+1 >= len(localAddr) {
			continue
		}
		port, err := strconv.Atoi(localAddr[colonIdx+1:])
		if err != nil || port <= 0 {
			continue
		}
		rest := strings.Join(fields[5:], " ")
		if !strings.Contains(rest, "users:((") {
			continue
		}
		hasAttr = true
		matches := ssProcNameRe.FindAllStringSubmatch(rest, -1)
		for _, m := range matches {
			if len(m) >= 2 {
				pname := m[1]
				if result[pname] == nil {
					result[pname] = make(map[int]bool)
				}
				result[pname][port] = true
			}
		}
	}
	return result, hasAttr
}

// ParseLiveIPv4Addrs extracts IPv4 addresses from `ip -4 -o addr show` output.
func ParseLiveIPv4Addrs(out string) map[string]bool {
	ips := make(map[string]bool)
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		for i, f := range fields {
			if f == "inet" && i+1 < len(fields) {
				addr := strings.SplitN(fields[i+1], "/", 2)[0]
				if ip := net.ParseIP(addr); ip != nil && ip.To4() != nil {
					ips[ip.String()] = true
				}
			}
		}
	}
	return ips
}

func isZombie(status []byte) bool {
	for _, line := range strings.Split(string(status), "\n") {
		if state, ok := strings.CutPrefix(line, "State:"); ok {
			fields := strings.Fields(state)
			return len(fields) > 0 && fields[0] == "Z"
		}
	}
	return false
}

// FindProcessesByComm scans /proc/<pid>/comm for matching process names. The boolean reports whether the inventory was readable.
func FindProcessesByComm(env sys.Env, targets []string) ([]string, bool) {
	targetSet := make(map[string]bool, len(targets))
	for _, t := range targets {
		targetSet[t] = true
	}

	entries, err := env.ReadDirNames("/proc")
	if err != nil {
		return nil, false
	}

	readable, complete := false, true
	found := make(map[string]int)
	for _, entry := range entries {
		if _, err := strconv.Atoi(entry); err != nil {
			continue
		}
		commBytes, err := env.ReadFile(filepath.Join("/proc", entry, "comm"))
		if err != nil {
			// Processes can exit between listing /proc and reading comm.
			if !errors.Is(err, fs.ErrNotExist) {
				complete = false
			}
			continue
		}
		readable = true
		comm := strings.TrimSpace(string(commBytes))
		if targetSet[comm] {
			// A zombie retains its name until reaped, but has already closed its
			// files. Keep the match if the kernel state cannot be confirmed.
			if status, err := env.ReadFile(filepath.Join("/proc", entry, "status")); err == nil && isZombie(status) {
				continue
			}
			// On Debian/Ubuntu, unattended-upgrades.service keeps a permanent idle daemon
			// running: `/usr/share/unattended-upgrades/unattended-upgrade-shutdown --wait-for-signal`.
			// Its 15-byte /proc/<pid>/comm truncates to "unattended-upgr", matching active
			// `/usr/bin/unattended-upgrade`. Skip the idle shutdown-coordinator daemon.
			if comm == "unattended-upgr" {
				if cmdBytes, err := env.ReadFile(filepath.Join("/proc", entry, "cmdline")); err == nil {
					cmdline := strings.ReplaceAll(string(cmdBytes), "\x00", " ")
					if strings.Contains(cmdline, "unattended-upgrade-shutdown") || strings.Contains(cmdline, "--wait-for-signal") {
						continue
					}
				}
			}
			found[comm]++
		}
	}

	var result []string
	seen := make(map[string]bool)
	for _, t := range targets {
		if seen[t] {
			continue
		}
		seen[t] = true
		if count, ok := found[t]; ok {
			if count > 1 {
				result = append(result, fmt.Sprintf("%s (x%d)", t, count))
			} else {
				result = append(result, t)
			}
		}
	}
	return result, readable && complete
}

// ParseKVLine parses `key = value` config lines stripping comments and quotes.
func ParseKVLine(line string) (string, string, bool) {
	if idx := strings.Index(line, "#"); idx != -1 {
		line = line[:idx]
	}
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return "", "", false
	}
	parts := strings.SplitN(trimmed, "=", 2)
	if len(parts) != 2 {
		return "", "", false
	}
	k := strings.TrimSpace(parts[0])
	v := strings.Trim(strings.TrimSpace(parts[1]), `"'`)
	return k, v, k != "" && v != ""
}

// ParseMemorySize parses human-readable byte sizes such as `14GB`, `512MB`, `256M`.
func ParseMemorySize(raw string) (uint64, bool) {
	s := strings.TrimSpace(strings.ToUpper(raw))
	if s == "" {
		return 0, false
	}
	mult := uint64(1)
	switch {
	case strings.HasSuffix(s, "TB"):
		mult = 1024 * 1024 * 1024 * 1024
		s = strings.TrimSuffix(s, "TB")
	case strings.HasSuffix(s, "T"):
		mult = 1024 * 1024 * 1024 * 1024
		s = strings.TrimSuffix(s, "T")
	case strings.HasSuffix(s, "GB"):
		mult = 1024 * 1024 * 1024
		s = strings.TrimSuffix(s, "GB")
	case strings.HasSuffix(s, "G"):
		mult = 1024 * 1024 * 1024
		s = strings.TrimSuffix(s, "G")
	case strings.HasSuffix(s, "MB"):
		mult = 1024 * 1024
		s = strings.TrimSuffix(s, "MB")
	case strings.HasSuffix(s, "M"):
		mult = 1024 * 1024
		s = strings.TrimSuffix(s, "M")
	case strings.HasSuffix(s, "KB"):
		mult = 1024
		s = strings.TrimSuffix(s, "KB")
	case strings.HasSuffix(s, "K"):
		mult = 1024
		s = strings.TrimSuffix(s, "K")
	case strings.HasSuffix(s, "B"):
		s = strings.TrimSuffix(s, "B")
	}
	val, err := strconv.ParseUint(strings.TrimSpace(s), 10, 64)
	if err != nil {
		return 0, false
	}
	return val * mult, true
}

// TruncateEvidence strips CR/LF and truncates long command outputs cleanly.
func TruncateEvidence(s string, maxLen int) string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " | "))
	if len(s) > maxLen {
		return s[:maxLen-3] + "..."
	}
	return s
}

func IntSetsEqual(a, b map[int]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}

func FormatIntSet(m map[int]bool) string {
	vals := make([]int, 0, len(m))
	for k := range m {
		vals = append(vals, k)
	}
	sort.Ints(vals)
	strs := make([]string, len(vals))
	for i, v := range vals {
		strs[i] = strconv.Itoa(v)
	}
	return "[" + strings.Join(strs, ",") + "]"
}
