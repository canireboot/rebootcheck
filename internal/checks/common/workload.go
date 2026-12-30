package common

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/canireboot/rebootcheck/internal/model"
	"github.com/canireboot/rebootcheck/internal/sys"
)

// CheckLiveWorkloads detects active backups, running databases, logged-in users, and high uncommitted disk writes.
func CheckLiveWorkloads(env sys.Env, _ model.HostInfo) ([]model.Finding, []model.SkippedItem) {
	var findings []model.Finding
	var skipped []model.SkippedItem

	// 1. Detect active backup / data transfer jobs in /proc
	backupTools := []string{"pg_dump", "pg_basebackup", "mysqldump", "mariabackup", "xtrabackup", "borg", "restic", "rsync", "rclone", "vzdump", "dd"}
	activeBackups, backupsComplete := FindProcessesByComm(env, backupTools)
	if len(activeBackups) > 0 {
		findings = append(findings, model.Finding{
			ID:          "WORK-001",
			Category:    model.CategoryWorkload,
			Severity:    model.SeverityHigh,
			Title:       "Active backup or bulk data transfer process detected",
			Detail:      "Rebooting now will abort in-flight backups or raw disk transfers, potentially leaving partial snapshots or locked repositories.",
			Evidence:    strings.Join(activeBackups, ", "),
			Remediation: "Wait for backup/transfer jobs to complete before rebooting.",
		})
	}

	// 2. Detect running critical databases
	dbProcesses := []string{"postgres", "mysqld", "mariadbd", "redis-server", "mongod", "clickhouse-serv"}
	activeDBs, dbComplete := FindProcessesByComm(env, dbProcesses)
	if !backupsComplete || !dbComplete {
		skipped = append(skipped, model.SkippedItem{CheckID: "workload.processes", Reason: "Cannot fully inspect workload processes in /proc"})
	}
	if len(activeDBs) > 0 {
		findings = append(findings, model.Finding{
			ID:          "WORK-002",
			Category:    model.CategoryWorkload,
			Severity:    model.SeverityInfo,
			Title:       "Stateful database server(s) running on this host",
			Detail:      "Ensure graceful shutdown timeout is adequate and replicas/applications are prepared for brief unavailability.",
			Evidence:    strings.Join(activeDBs, ", "),
			Remediation: "Verify replication lag and run `rebootcheck snapshot -o pre-reboot.json` to validate recovery afterward.",
		})
	}

	// 3. Check high dirty / writeback memory pages (/proc/meminfo)
	validDirty, validWriteback := false, false
	if memRaw, err := env.ReadFile("/proc/meminfo"); err == nil {
		var dirtyKB, writebackKB int64
		for _, line := range strings.Split(string(memRaw), "\n") {
			fields := strings.Fields(line)
			if len(fields) != 3 || fields[2] != "kB" {
				continue
			}
			switch fields[0] {
			case "Dirty:":
				dirtyKB, err = strconv.ParseInt(fields[1], 10, 63)
				validDirty = err == nil && dirtyKB >= 0
			case "Writeback:":
				writebackKB, err = strconv.ParseInt(fields[1], 10, 63)
				validWriteback = err == nil && writebackKB >= 0
			}
		}
		totalMB := (dirtyKB + writebackKB) / 1024
		if validDirty && validWriteback && totalMB >= 512 {
			findings = append(findings, model.Finding{
				ID:          "WORK-003",
				Category:    model.CategoryWorkload,
				Severity:    model.SeverityWarn,
				Title:       fmt.Sprintf("High uncommitted disk write cache (%d MiB dirty/writeback)", totalMB),
				Detail:      "Large amounts of dirty memory pages will delay shutdown while flushing to storage.",
				Evidence:    fmt.Sprintf("Dirty=%d MiB, Writeback=%d MiB", dirtyKB/1024, writebackKB/1024),
				Remediation: "Run `sync` and wait for writeback to drop before issuing reboot.",
			})
		}
	}

	if !validDirty || !validWriteback {
		skipped = append(skipped, model.SkippedItem{CheckID: "workload.memory", Reason: "Cannot establish Dirty and Writeback values in /proc/meminfo"})
	}

	// 4. Check multiple logged-in users (`who`)
	if _, err := env.LookPath("who"); err == nil {
		res := env.RunCmd(2*time.Second, "who")
		if res.ExitCode != 0 {
			skipped = append(skipped, model.SkippedItem{CheckID: "workload.sessions", Reason: "who did not return a session inventory"})
		} else {
			var sessions []string
			for _, line := range strings.Split(res.Stdout, "\n") {
				line = strings.TrimSpace(line)
				if line != "" {
					fields := strings.Fields(line)
					if len(fields) >= 2 {
						sessions = append(sessions, fields[0]+"@"+fields[1])
					}
				}
			}
			if len(sessions) > 1 {
				findings = append(findings, model.Finding{
					ID:          "WORK-004",
					Category:    model.CategoryWorkload,
					Severity:    model.SeverityWarn,
					Title:       fmt.Sprintf("%d active interactive login sessions detected", len(sessions)),
					Detail:      "Other administrators or shells are currently logged in and may be running unsaved work.",
					Evidence:    strings.Join(sessions, ", "),
					Remediation: "Coordinate with logged-in users (`who`, `wall`) before rebooting.",
				})
			}
		}
	} else {
		skipped = append(skipped, model.SkippedItem{CheckID: "workload.sessions", Reason: "who unavailable for session inspection"})
	}

	if len(findings) == 0 && len(skipped) == 0 {
		findings = append(findings, model.Finding{
			ID:       "WORK-000",
			Category: model.CategoryWorkload,
			Severity: model.SeverityPass,
			Title:    "No active backups, heavy writeback, or conflicting sessions detected",
			Detail:   "Live workload state is quiet for maintenance.",
		})
	}

	return findings, skipped
}
