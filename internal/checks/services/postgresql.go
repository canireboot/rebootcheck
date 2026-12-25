package services

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/reload2027/rebootcheck/internal/checks/common"
	"github.com/reload2027/rebootcheck/internal/checks/distros"
	"github.com/reload2027/rebootcheck/internal/model"
	"github.com/reload2027/rebootcheck/internal/sys"
)

// CheckPostgreSQLDrift detects PostgreSQL postmaster-level config drift (DRIFT-006B),
// live-vs-disk port mismatch (DRIFT-006), and oversized shared_buffers > 80% host RAM (DRIFT-006C).
func CheckPostgreSQLDrift(env sys.Env, host model.HostInfo, procs map[string]common.ProcTiming, listeners map[string]map[int]bool, hasProcAttr bool, memTotalBytes uint64) []model.Finding {
	pt, running := procs["postgres"]
	if !running {
		return nil
	}

	var pgFiles []string
	seen := make(map[string]bool)
	for _, p := range distros.ProfilesFor(host) {
		for _, pat := range p.PostgresConfigGlobs() {
			if matches, err := env.Glob(pat); err == nil {
				for _, m := range matches {
					if !seen[m] {
						seen[m] = true
						pgFiles = append(pgFiles, m)
					}
				}
			}
		}
	}
	if len(pgFiles) == 0 {
		return nil
	}

	var findings []model.Finding
	var cfgPort int
	var sharedBufBytes uint64
	var sharedBufRaw string
	var sharedBufFile string

	for _, f := range pgFiles {
		raw, err := env.ReadFile(f)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(raw), "\n") {
			k, v, ok := common.ParseKVLine(line)
			if !ok {
				continue
			}
			switch strings.ToLower(k) {
			case "port":
				if p, err := strconv.Atoi(v); err == nil && p > 0 {
					cfgPort = p
				}
			case "shared_buffers":
				if sz, ok := common.ParseMemorySize(v); ok {
					sharedBufBytes = sz
					sharedBufRaw = v
					sharedBufFile = f
				}
			}
		}
	}

	if memTotalBytes > 0 && sharedBufBytes > (memTotalBytes*80)/100 {
		findings = append(findings, model.Finding{
			ID:          "DRIFT-006C",
			Category:    model.CategoryDrift,
			Severity:    model.SeverityCritical,
			Title:       "PostgreSQL shared_buffers on disk exceeds 80% of host RAM",
			Detail:      "shared_buffers is a postmaster-level parameter that only applies on restart/reboot. Oversized shared_buffers will cause PostgreSQL to fail startup or trigger OOM after reboot.",
			Evidence:    fmt.Sprintf("shared_buffers=%s (in %s) vs host MemTotal=%.1f GiB", sharedBufRaw, sharedBufFile, float64(memTotalBytes)/(1024*1024*1024)),
			Remediation: "Lower shared_buffers (typically 25%-40% of host RAM) before rebooting.",
		})
	}

	if hasProcAttr && cfgPort > 0 {
		livePorts := listeners["postgres"]
		if len(livePorts) > 0 && !livePorts[cfgPort] {
			findings = append(findings, model.Finding{
				ID:          "DRIFT-006",
				Category:    model.CategoryDrift,
				Severity:    model.SeverityHigh,
				Title:       "PostgreSQL on-disk port differs from live listening port",
				Detail:      "port is a postmaster-level setting that ignored previous reloads and will switch ports on reboot, breaking application connections.",
				Evidence:    fmt.Sprintf("live postgres port(s)=%s vs on-disk port=%d", common.FormatIntSet(livePorts), cfgPort),
				Remediation: "Align `port` in postgresql.conf/postgresql.auto.conf with application configs before rebooting.",
			})
		}
	}

	// Compare mtime strictly against postmaster start time (never per-connection backend children!)
	if !pt.Master.IsZero() {
		newer := common.FilesModifiedAfter(env, pgFiles, pt.Master)
		if len(newer) > 0 {
			findings = append(findings, model.Finding{
				ID:          "DRIFT-006B",
				Category:    model.CategoryDrift,
				Severity:    model.SeverityWarn,
				Title:       "PostgreSQL config modified since postmaster started (pending restart risk)",
				Detail:      "Postmaster-level parameters (shared_buffers, max_connections, wal_level, listen_addresses) ignore `pg_reload_conf()` and will activate for the first time on reboot.",
				Evidence:    fmt.Sprintf("Modified after postmaster start (%s): %s", pt.Master.UTC().Format(time.RFC3339), strings.Join(newer, ", ")),
				Remediation: "Query `SELECT name, setting, pending_restart FROM pg_settings WHERE pending_restart;` to inspect pending changes before rebooting.",
			})
		}
	}

	return findings
}
