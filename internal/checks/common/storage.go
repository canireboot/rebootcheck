package common

import (
	"fmt"
	"strings"
	"time"

	"github.com/canireboot/rebootcheck/internal/model"
	"github.com/canireboot/rebootcheck/internal/sys"
)

// CheckStorageHealth checks mdadm RAID arrays, ZFS pools, and LUKS crypttab boot blockers.
func CheckStorageHealth(env sys.Env, host model.HostInfo) ([]model.Finding, []model.SkippedItem) {
	var findings []model.Finding
	var skipped []model.SkippedItem
	checkedAny := false

	// 1. Software RAID (/proc/mdstat)
	if mdRaw, err := env.ReadFile("/proc/mdstat"); err == nil {
		checkedAny = true
		lines := strings.Split(string(mdRaw), "\n")
		var degraded []string
		var rebuilding []string
		currentMD := ""

		for _, line := range lines {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "md") && strings.Contains(trimmed, " : ") {
				currentMD = strings.Fields(trimmed)[0]
			}
			// Pattern like [2/1] [U_] or [_U]
			if strings.Contains(trimmed, "[") && strings.Contains(trimmed, "_") && strings.Contains(trimmed, "U") {
				degraded = append(degraded, fmt.Sprintf("%s (%s)", currentMD, trimmed))
			}
			if strings.Contains(trimmed, "recovery =") || strings.Contains(trimmed, "resync =") || strings.Contains(trimmed, "reshape =") {
				rebuilding = append(rebuilding, fmt.Sprintf("%s (%s)", currentMD, trimmed))
			}
		}

		if len(rebuilding) > 0 {
			findings = append(findings, model.Finding{
				ID:          "STOR-001",
				Category:    model.CategoryStorage,
				Severity:    model.SeverityCritical,
				Title:       "Software RAID array is actively rebuilding/resyncing",
				Detail:      "Rebooting during an mdadm recovery, resync, or reshape interrupts array reconstruction and risks data loss.",
				Evidence:    strings.Join(rebuilding, "; "),
				Remediation: "Wait for rebuild to finish (`watch cat /proc/mdstat`) before rebooting.",
			})
		}

		if len(degraded) > 0 {
			findings = append(findings, model.Finding{
				ID:          "STOR-002",
				Category:    model.CategoryStorage,
				Severity:    model.SeverityHigh,
				Title:       "Degraded mdadm RAID array detected",
				Detail:      "One or more RAID members are missing/failed. Rebooting a degraded array may fail to assemble if another disk has latent errors.",
				Evidence:    strings.Join(degraded, "; "),
				Remediation: "Inspect `mdadm --detail /dev/mdX`, verify backups, and replace failed drives before rebooting.",
			})
		}
	}

	// 2. ZFS pool health (critical for Proxmox VE & storage servers)
	if _, err := env.LookPath("zpool"); err == nil {
		checkedAny = true
		res := env.RunCmd(4*time.Second, "zpool", "status")
		combined := strings.ToLower(res.Stdout + " " + res.Stderr)
		if res.ExitCode != 0 && !strings.Contains(combined, "no pools available") {
			reason := fmt.Sprintf("`zpool status` failed (exit %d)", res.ExitCode)
			if msg := strings.TrimSpace(res.Stderr); msg != "" {
				reason += ": " + msg
			} else if res.Err != nil {
				reason += ": " + res.Err.Error()
			}
			skipped = append(skipped, model.SkippedItem{
				CheckID: "storage.zfs",
				Reason:  reason,
			})
		} else if res.ExitCode == 0 && !strings.Contains(combined, "no pools available") {
			var pools, states int
			var badPools []string
			var activeOps []string
			var curPool string

			for _, line := range strings.Split(res.Stdout, "\n") {
				trimmed := strings.TrimSpace(line)
				if strings.HasPrefix(trimmed, "pool:") {
					curPool = strings.TrimSpace(strings.TrimPrefix(trimmed, "pool:"))
					if curPool != "" {
						pools++
					}
				}
				if strings.HasPrefix(trimmed, "state:") {
					state := strings.TrimSpace(strings.TrimPrefix(trimmed, "state:"))
					if state != "" && curPool != "" {
						states++
					}
					if state != "ONLINE" {
						badPools = append(badPools, fmt.Sprintf("%s=%s", curPool, state))
					}
				}
				if strings.HasPrefix(trimmed, "scan:") {
					lower := strings.ToLower(trimmed)
					if strings.Contains(lower, "resilver in progress") || strings.Contains(lower, "scrub in progress") {
						activeOps = append(activeOps, fmt.Sprintf("%s: %s", curPool, trimmed))
					}
				}
			}

			if pools == 0 || states != pools {
				skipped = append(skipped, model.SkippedItem{CheckID: "storage.zfs", Reason: "Incomplete or unrecognized zpool status output"})
			}
			if len(badPools) > 0 {
				zfsDetail := "A DEGRADED, FAULTED, or UNAVAIL ZFS pool may fail to import on boot, especially if it hosts rootfs or critical data volumes."
				if host.IsProxmox {
					zfsDetail = "A DEGRADED, FAULTED, or UNAVAIL ZFS pool may fail to import on boot, especially if it hosts rootfs or Proxmox VM disks."
				}
				findings = append(findings, model.Finding{
					ID:          "STOR-003",
					Category:    model.CategoryStorage,
					Severity:    model.SeverityCritical,
					Title:       "ZFS pool is not ONLINE",
					Detail:      zfsDetail,
					Evidence:    strings.Join(badPools, "; "),
					Remediation: "Run `zpool status -x` and resolve pool health issues before rebooting.",
				})
			}

			if len(activeOps) > 0 {
				findings = append(findings, model.Finding{
					ID:          "STOR-004",
					Category:    model.CategoryStorage,
					Severity:    model.SeverityHigh,
					Title:       "ZFS scrub or resilver is currently in progress",
					Detail:      "Rebooting during a resilver pauses redundancy recovery and adds heavy I/O overhead on re-import.",
					Evidence:    strings.Join(activeOps, "; "),
					Remediation: "Wait for the ZFS operation to complete (`zpool status`) before rebooting.",
				})
			}
		}
	}

	// 3. LUKS /etc/crypttab interactive boot passphrase warning
	if cryptRaw, err := env.ReadFile("/etc/crypttab"); err == nil {
		checkedAny = true
		var interactive []string
		hasDropbear := env.FileExists("/etc/dropbear-initramfs/config") || env.IsDir("/etc/dropbear/initramfs") || env.FileExists("/usr/bin/clevis")
		for _, line := range strings.Split(string(cryptRaw), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			fields := strings.Fields(trimmed)
			if len(fields) < 3 {
				continue
			}
			name, keyfile := fields[0], fields[2]
			opts := ""
			if len(fields) >= 4 {
				opts = fields[3]
			}
			if hasOpt(opts, "noauto") || hasOpt(opts, "nofail") {
				continue
			}
			if keyfile == "none" || keyfile == "-" {
				interactive = append(interactive, name)
			}
		}
		if len(interactive) > 0 {
			sev := model.SeverityHigh
			note := "This server will block during early boot waiting for a manual console LUKS passphrase."
			if hasDropbear {
				sev = model.SeverityWarn
				note = "LUKS volumes require unlock on boot (dropbear-initramfs/clevis detected — verify remote unlock access works)."
			}
			findings = append(findings, model.Finding{
				ID:          "STOR-005",
				Category:    model.CategoryStorage,
				Severity:    sev,
				Title:       "Encrypted LUKS volume requires interactive passphrase at boot",
				Detail:      note,
				Evidence:    "crypttab entries with no keyfile: " + strings.Join(interactive, ", "),
				Remediation: "Confirm IPMI/iDRAC/KVM console or dropbear-initramfs SSH unlock is reachable before rebooting.",
			})
		}
	} else if env.FileExists("/etc/crypttab") {
		checkedAny = true
		skipped = append(skipped, model.SkippedItem{
			CheckID: "storage.crypttab",
			Reason:  "/etc/crypttab exists but could not be read: " + err.Error(),
		})
	}

	if len(findings) == 0 && len(skipped) == 0 && checkedAny {
		findings = append(findings, model.Finding{
			ID:       "STOR-000",
			Category: model.CategoryStorage,
			Severity: model.SeverityPass,
			Title:    "RAID, ZFS, and encryption boot checks passed",
			Detail:   "No degraded arrays, active rebuilds, or blocking LUKS prompts detected.",
		})
	} else if len(findings) == 0 && len(skipped) == 0 && !checkedAny {
		findings = append(findings, model.Finding{
			ID:       "STOR-000",
			Category: model.CategoryStorage,
			Severity: model.SeverityPass,
			Title:    "No software RAID, ZFS, or LUKS boot blockers present",
			Detail:   "Standard direct block storage detected.",
		})
	}

	return findings, skipped
}
