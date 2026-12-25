package services

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/canireboot/rebootcheck/internal/checks/common"
	"github.com/canireboot/rebootcheck/internal/checks/distros"
	"github.com/canireboot/rebootcheck/internal/model"
	"github.com/canireboot/rebootcheck/internal/sys"
)

// CheckMySQLDrift detects MySQL/MariaDB static config drift (DRIFT-006F), live-vs-disk port mismatch
// (DRIFT-006E), and oversized innodb_buffer_pool_size > 85% host RAM (DRIFT-006D).
func CheckMySQLDrift(env sys.Env, host model.HostInfo, procs map[string]common.ProcTiming, listeners map[string]map[int]bool, hasProcAttr bool, memTotalBytes uint64) []model.Finding {
	var dbProcName string
	var dbPT common.ProcTiming
	if pt, ok := procs["mysqld"]; ok {
		dbProcName = "mysqld"
		dbPT = pt
	} else if pt, ok := procs["mariadbd"]; ok {
		dbProcName = "mariadbd"
		dbPT = pt
	}
	if dbProcName == "" {
		return nil
	}

	var myFiles []string
	seen := make(map[string]bool)
	for _, p := range distros.ProfilesFor(host) {
		exact, globs := p.MySQLConfigPaths()
		for _, f := range exact {
			if !seen[f] && env.FileExists(f) {
				seen[f] = true
				myFiles = append(myFiles, f)
			}
		}
		for _, pat := range globs {
			if matches, err := env.Glob(pat); err == nil {
				for _, m := range matches {
					if !seen[m] {
						seen[m] = true
						myFiles = append(myFiles, m)
					}
				}
			}
		}
	}
	if len(myFiles) == 0 {
		return nil
	}

	var findings []model.Finding
	var cfgPort int
	var poolBytes uint64
	var poolRaw string
	var poolFile string

	for _, f := range myFiles {
		raw, err := env.ReadFile(f)
		if err != nil {
			continue
		}
		inServerSec := false
		for _, line := range strings.Split(string(raw), "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
				sec := strings.ToLower(strings.Trim(trimmed, "[]"))
				inServerSec = (sec == "mysqld" || sec == "mariadb" || sec == "server")
				continue
			}
			if !inServerSec {
				continue
			}
			k, v, ok := common.ParseKVLine(trimmed)
			if !ok {
				continue
			}
			switch strings.ToLower(k) {
			case "port":
				if p, err := strconv.Atoi(v); err == nil && p > 0 {
					cfgPort = p
				}
			case "innodb_buffer_pool_size":
				if sz, ok := common.ParseMemorySize(v); ok {
					poolBytes = sz
					poolRaw = v
					poolFile = f
				}
			}
		}
	}

	if memTotalBytes > 0 && poolBytes > (memTotalBytes*85)/100 {
		findings = append(findings, model.Finding{
			ID:          "DRIFT-006D",
			Category:    model.CategoryDrift,
			Severity:    model.SeverityCritical,
			Title:       "MySQL/MariaDB innodb_buffer_pool_size exceeds 85% of host RAM",
			Detail:      "An oversized InnoDB buffer pool on disk can trigger OOM kills or prevent the database from starting after reboot.",
			Evidence:    fmt.Sprintf("innodb_buffer_pool_size=%s (in %s) vs host MemTotal=%.1f GiB", poolRaw, poolFile, float64(memTotalBytes)/(1024*1024*1024)),
			Remediation: "Adjust innodb_buffer_pool_size to <= 70-75% of available host RAM before rebooting.",
		})
	}

	if hasProcAttr && cfgPort > 0 {
		livePorts := listeners[dbProcName]
		if len(livePorts) > 0 && !livePorts[cfgPort] {
			findings = append(findings, model.Finding{
				ID:          "DRIFT-006E",
				Category:    model.CategoryDrift,
				Severity:    model.SeverityHigh,
				Title:       fmt.Sprintf("%s on-disk port differs from live listening port", dbProcName),
				Detail:      "Port edits in my.cnf take effect only on restart/reboot and will break client connections.",
				Evidence:    fmt.Sprintf("live %s port(s)=%s vs on-disk port=%d", dbProcName, common.FormatIntSet(livePorts), cfgPort),
				Remediation: "Verify `port` in my.cnf matches your intended service port before rebooting.",
			})
		}
	}

	if !dbPT.Master.IsZero() {
		newer := common.FilesModifiedAfter(env, myFiles, dbPT.Master)
		if len(newer) > 0 {
			findings = append(findings, model.Finding{
				ID:          "DRIFT-006F",
				Category:    model.CategoryDrift,
				Severity:    model.SeverityWarn,
				Title:       fmt.Sprintf("%s config modified on disk since daemon started", dbProcName),
				Detail:      "Static MySQL/MariaDB options in my.cnf only take effect after restart/reboot; untested typos or invalid options can prevent database startup.",
				Evidence:    fmt.Sprintf("Modified after %s start (%s): %s", dbProcName, dbPT.Master.UTC().Format(time.RFC3339), strings.Join(newer, ", ")),
				Remediation: "Test config syntax with `mysqld --validate-config` (or `mariadbd --help --verbose >/dev/null`) before rebooting.",
			})
		}
	}

	return findings
}
