package common

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/canireboot/rebootcheck/internal/checks/distros"
	"github.com/canireboot/rebootcheck/internal/model"
	"github.com/canireboot/rebootcheck/internal/sys"
)

// CheckBootIntegrity inspects generic Linux kernel/initramfs/GRUB integrity and delegates
// distro-specific bootloader, reboot-required, and SELinux rules to active distro profiles.
func CheckBootIntegrity(env sys.Env, host model.HostInfo) ([]model.Finding, []model.SkippedItem) {
	if host.IsContainer {
		return []model.Finding{{
			ID:       "BOOT-000",
			Category: model.CategoryBoot,
			Severity: model.SeverityInfo,
			Title:    "Running inside a container; kernel/bootloader checks skipped",
			Detail:   "Containers share the host kernel and do not manage /boot or GRUB directly.",
		}}, nil
	}

	profiles := distros.ProfilesFor(host)
	var findings []model.Finding

	// 1. Check /boot kernel & matching initramfs
	var skipped []model.SkippedItem
	bootFiles, err := env.ReadDirNames("/boot")
	if err != nil || len(bootFiles) == 0 {
		skipped = append(skipped, model.SkippedItem{CheckID: "boot.kernel", Reason: "Cannot inspect kernel images in an empty or unreadable /boot"})
	}
	if err == nil && len(bootFiles) > 0 {
		fileSet := make(map[string]bool, len(bootFiles))
		var kernels []string
		for _, f := range bootFiles {
			fileSet[f] = true
			if strings.HasPrefix(f, "vmlinuz-") {
				kernels = append(kernels, strings.TrimPrefix(f, "vmlinuz-"))
			}
		}
		if len(kernels) == 0 {
			skipped = append(skipped, model.SkippedItem{CheckID: "boot.kernel", Reason: "No recognizable vmlinuz kernel images in /boot. Verify the boot layout manually."})
		}
		sort.Strings(kernels)

		var missingInitrd []string
		for _, k := range kernels {
			candidates := []string{
				"initrd.img-" + k,
				"initramfs-" + k + ".img",
				"initrd-" + k,
				"initrd-" + k + ".img",
			}
			found := false
			for _, c := range candidates {
				if fileSet[c] {
					found = true
					break
				}
			}
			if !found {
				missingInitrd = append(missingInitrd, k)
			}
		}

		if len(missingInitrd) > 0 {
			findings = append(findings, model.Finding{
				ID:          "BOOT-001",
				Category:    model.CategoryBoot,
				Severity:    model.SeverityCritical,
				Title:       "Installed kernel in /boot is missing its initramfs image",
				Detail:      "Booting a kernel without a matching initrd/initramfs image causes an immediate kernel panic ('VFS: Unable to mount root fs').",
				Evidence:    "Missing initramfs for: " + strings.Join(missingInitrd, ", "),
				Remediation: "Regenerate initramfs before rebooting: " + collectInitramfsHint(profiles),
			})
		}

		// Filter out distro-declared non-versioned kernels (e.g. Arch `vmlinuz-linux`, RHEL `0-rescue-*`)
		var versionedKernels []string
		for _, k := range kernels {
			skip := false
			for _, p := range profiles {
				if p.IsNonVersionedKernel(k) {
					skip = true
					break
				}
			}
			if !skip && len(k) > 0 && k[0] >= '1' && k[0] <= '9' {
				versionedKernels = append(versionedKernels, k)
			}
		}
		if len(versionedKernels) > 0 && host.Kernel != "" && host.Kernel != "unknown" {
			newest := versionedKernels[len(versionedKernels)-1]
			if newest != host.Kernel {
				findings = append(findings, model.Finding{
					ID:          "BOOT-002",
					Category:    model.CategoryBoot,
					Severity:    model.SeverityInfo,
					Title:       "Kernel upgrade pending on next reboot",
					Detail:      fmt.Sprintf("Running kernel (%s) differs from newest installed kernel (%s). Verify out-of-tree DKMS/ZFS/NVIDIA modules are built for the target kernel.", host.Kernel, newest),
					Evidence:    fmt.Sprintf("running=%s newest=%s", host.Kernel, newest),
					Remediation: "Check `dkms status` (if used) to confirm kernel modules compiled for " + newest + ".",
				})
			}
		}
	}

	// 2. Check /lib/modules/<running-kernel> exists
	if host.Kernel != "" && host.Kernel != "unknown" && env.IsDir("/lib/modules") {
		modPath := filepath.Join("/lib/modules", host.Kernel)
		if !env.IsDir(modPath) {
			findings = append(findings, model.Finding{
				ID:          "BOOT-003",
				Category:    model.CategoryBoot,
				Severity:    model.SeverityWarn,
				Title:       "Running kernel modules directory is missing",
				Detail:      fmt.Sprintf("%s was removed (common after Arch `pacman -Syu` kernel upgrades or aggressive cleanup). Loading new kernel modules before reboot will fail.", modPath),
				Evidence:    "Missing directory: " + modPath,
				Remediation: "Ensure the target boot kernel in /boot has a valid /lib/modules/<ver> directory and initramfs before rebooting.",
			})
		}
	}

	// 3. Check GRUB configs from active distro profiles
	foundBootloader := false
	seenGrub := make(map[string]bool)
	for _, p := range profiles {
		if p.HasCustomBootloader(env) {
			foundBootloader = true
		}
		for _, gp := range p.GrubConfigPaths() {
			if seenGrub[gp] {
				continue
			}
			seenGrub[gp] = true
			if data, err := env.ReadFile(gp); err == nil {
				foundBootloader = true
				if len(strings.TrimSpace(string(data))) == 0 {
					hint := p.GrubRebuildHint(gp)
					if hint == "" {
						hint = "`sudo update-grub` or `sudo grub2-mkconfig -o " + gp + "`"
					}
					findings = append(findings, model.Finding{
						ID:          "BOOT-004",
						Category:    model.CategoryBoot,
						Severity:    model.SeverityCritical,
						Title:       "Bootloader configuration file is empty",
						Detail:      gp + " exists but is 0 bytes. Rebooting will drop to the GRUB rescue prompt.",
						Evidence:    gp + " is empty",
						Remediation: "Rebuild GRUB config: " + hint + ".",
					})
				}
			}
		}
	}

	// 4. Delegate distro-specific boot checks (BLS/systemd-boot entries, reboot-required, needs-restarting, /.autorelabel)
	seenID := make(map[string]bool)
	for _, p := range profiles {
		for _, f := range p.CheckDistroBoot(env, host) {
			key := f.ID + "|" + f.Evidence
			if !seenID[key] {
				seenID[key] = true
				findings = append(findings, f)
			}
		}
	}

	// 5. EFI system check
	if env.IsDir("/sys/firmware/efi") && !foundBootloader && env.IsDir("/boot") {
		bootHint := "Verify your bootloader configuration (e.g. `efibootmgr -v`) before rebooting."
		if host.IsProxmox {
			bootHint = "Verify your bootloader configuration (e.g. `proxmox-boot-tool status` or `efibootmgr -v`) before rebooting."
		}
		findings = append(findings, model.Finding{
			ID:          "BOOT-006",
			Category:    model.CategoryBoot,
			Severity:    model.SeverityWarn,
			Title:       "Could not locate standard GRUB or systemd-boot config",
			Detail:      "Host is UEFI-booted, but neither grub.cfg nor systemd-boot loader entries were found in standard paths.",
			Evidence:    "/sys/firmware/efi present; standard bootloader configs absent",
			Remediation: bootHint,
		})
	}

	// 6. Stale initramfs / grub.cfg checks using distro trigger configs
	findings = append(findings, checkStaleBootArtifacts(env, host, profiles)...)

	if len(findings) == 0 && len(skipped) == 0 {
		findings = append(findings, model.Finding{
			ID:       "BOOT-007",
			Category: model.CategoryBoot,
			Severity: model.SeverityPass,
			Title:    "Kernel, initramfs, and bootloader configuration look healthy",
			Detail:   "Installed kernels have matching initramfs images and bootloader configuration is intact.",
		})
	}

	return findings, skipped
}

func checkStaleBootArtifacts(env sys.Env, host model.HostInfo, profiles []distros.Profile) []model.Finding {
	var findings []model.Finding

	prefixSet := make(map[string]bool)
	for _, p := range profiles {
		for _, pre := range p.InitramfsPrefixes() {
			prefixSet[pre] = true
		}
	}

	var newestInitrdPath string
	var newestInitrdTime int64
	if bootFiles, err := env.ReadDirNames("/boot"); err == nil {
		for _, f := range bootFiles {
			matched := false
			for pre := range prefixSet {
				if strings.HasPrefix(f, pre) {
					matched = true
					break
				}
			}
			if matched {
				full := filepath.Join("/boot", f)
				if mt, err := env.ModTime(full); err == nil && mt.Unix() > newestInitrdTime {
					newestInitrdTime = mt.Unix()
					newestInitrdPath = full
				}
			}
		}
	}

	if newestInitrdPath != "" {
		seenCfg := make(map[string]bool)
		var newerConfigs []string
		for _, p := range profiles {
			for _, cfg := range p.InitramfsTriggerConfigs(env) {
				if seenCfg[cfg] {
					continue
				}
				seenCfg[cfg] = true
				if mt, err := env.ModTime(cfg); err == nil && mt.Unix() > newestInitrdTime+60 {
					newerConfigs = append(newerConfigs, cfg)
				}
			}
		}
		sort.Strings(newerConfigs)
		if len(newerConfigs) > 0 {
			findings = append(findings, model.Finding{
				ID:          "BOOT-008",
				Category:    model.CategoryBoot,
				Severity:    model.SeverityHigh,
				Title:       "initramfs is older than recently modified early-boot configs",
				Detail:      "Edits to crypttab, mdadm.conf, modprobe.d, dracut.conf, or mkinitcpio.conf do NOT take effect in early boot until initramfs is rebuilt.",
				Evidence:    fmt.Sprintf("Modified after %s: %s", filepath.Base(newestInitrdPath), strings.Join(newerConfigs, ", ")),
				Remediation: "Rebuild initramfs before rebooting: " + collectInitramfsHint(profiles),
			})
		}
	}

	if defaultGrubTime, err := env.ModTime("/etc/default/grub"); err == nil {
		for _, gp := range []string{"/boot/grub/grub.cfg", "/boot/grub2/grub.cfg"} {
			if cfgTime, err := env.ModTime(gp); err == nil {
				if defaultGrubTime.Unix() > cfgTime.Unix()+60 {
					grubHint := "Run `sudo update-grub` (Debian/Ubuntu) or `sudo grub2-mkconfig -o " + gp + "` (RHEL/Rocky/SUSE/Arch)."
					if host.IsProxmox {
						grubHint = "Run `sudo update-grub` (or `sudo proxmox-boot-tool refresh` on ZFS/systemd-boot PVE nodes)."
					}
					findings = append(findings, model.Finding{
						ID:          "BOOT-008B",
						Category:    model.CategoryBoot,
						Severity:    model.SeverityWarn,
						Title:       "/etc/default/grub was edited without regenerating grub.cfg",
						Detail:      "Kernel cmdline changes (such as IOMMU, console, or boot timeout) in /etc/default/grub are not yet compiled into " + gp + ".",
						Evidence:    fmt.Sprintf("/etc/default/grub is newer than %s", gp),
						Remediation: grubHint,
					})
				}
				break
			}
		}
	}

	return findings
}

func collectInitramfsHint(profiles []distros.Profile) string {
	var hints []string
	seen := make(map[string]bool)
	for _, p := range profiles {
		h := p.InitramfsRebuildHint()
		if h != "" && !seen[h] {
			seen[h] = true
			hints = append(hints, h)
		}
	}
	if len(hints) == 0 {
		return "`sudo update-initramfs -u -k all` or `sudo dracut --regenerate-all --force`"
	}
	return strings.Join(hints, " / ")
}
