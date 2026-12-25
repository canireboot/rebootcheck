package output_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/reload2027/rebootcheck/internal/checks"
	"github.com/reload2027/rebootcheck/internal/output"
	"github.com/reload2027/rebootcheck/internal/sys"
)

func TestOutputStratificationPureLinuxHasZeroProxmoxMentions(t *testing.T) {
	env := sys.NewMockEnv()
	env.Root = false
	env.Host = "db-prod-01"
	env.Kernel = "6.8.0-51-generic"
	env.Files["/etc/os-release"] = "ID=ubuntu\nPRETTY_NAME=\"Ubuntu 24.04.2 LTS\"\n"
	env.Files["/etc/network/interfaces.new"] = "auto eth0\n"
	env.Dirs["/sys/firmware/efi"] = []string{}
	env.Dirs["/boot"] = []string{"vmlinuz-6.8.0-51-generic", "initrd.img-6.8.0-51-generic"}
	env.Binaries["zpool"] = "/sbin/zpool"
	env.Commands["zpool list -H -o name,health"] = sys.CmdResult{Stdout: "rpool\tDEGRADED\n"}

	rep := checks.RunAll(env, checks.Options{ToolVersion: "0.1.0"})
	if rep.Host.IsProxmox {
		t.Fatalf("expected pure Linux host, got IsProxmox=true")
	}

	var textBuf, mdBuf bytes.Buffer
	output.RenderText(&textBuf, rep, output.TextOptions{Color: false})
	output.RenderMarkdown(&mdBuf, rep, false)

	for label, rendered := range map[string]string{
		"text":     textBuf.String(),
		"markdown": mdBuf.String(),
	} {
		lower := strings.ToLower(rendered)
		if strings.Contains(lower, "proxmox") || strings.Contains(lower, "pve") {
			t.Errorf("%s output on pure Linux host leaked Proxmox reference:\n%s", label, rendered)
		}
	}
}

func TestOutputStratificationProxmoxPinsClusterRulesFirst(t *testing.T) {
	env := sys.NewMockEnv()
	env.Root = true
	env.Host = "pve-node-02"
	env.Kernel = "6.8.12-4-pve"
	env.Files["/etc/os-release"] = "ID=debian\nPRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\n"
	env.Dirs["/etc/pve"] = []string{"corosync.conf"}
	env.Files["/etc/pve/corosync.conf"] = "totem { config_version: 4 }\n"
	env.Files["/etc/corosync/corosync.conf"] = "totem { config_version: 3 }\n"
	env.Files["/etc/network/interfaces.new"] = "auto vmbr0\n"
	env.Files["/etc/fstab"] = "UUID=dead-disk-0000 /mnt/broken ext4 defaults 0 2\n"
	env.Dirs["/dev/disk/by-uuid"] = []string{"live-root-1111"}
	env.Binaries["pveversion"] = "/usr/bin/pveversion"
	env.Commands["pveversion"] = sys.CmdResult{Stdout: "pve-manager/8.3.2/3e76eec21c4a14a7\n"}
	env.Binaries["pvecm"] = "/usr/bin/pvecm"
	env.Commands["pvecm status"] = sys.CmdResult{Stdout: "Total votes: 2\nQuorum: 2\nQuorate: Yes\n"}

	rep := checks.RunAll(env, checks.Options{ToolVersion: "0.1.0"})
	if !rep.Host.IsProxmox {
		t.Fatalf("expected Proxmox host, got IsProxmox=false")
	}

	// Verify report.Findings pins Proxmox-scoped items before Linux chassis items
	seenLinux := false
	seenProxmox := false
	for _, f := range rep.Findings {
		isPVE := f.IsProxmoxScope() || f.ID == "VIRT-000"
		if isPVE {
			seenProxmox = true
			if seenLinux {
				t.Errorf("Proxmox finding %s appeared after Linux chassis finding in sorted report", f.ID)
			}
		} else {
			seenLinux = true
		}
	}
	if !seenProxmox || !seenLinux {
		t.Fatalf("expected both Proxmox and Linux findings, got seenProxmox=%v seenLinux=%v", seenProxmox, seenLinux)
	}

	var textBuf, mdBuf bytes.Buffer
	output.RenderText(&textBuf, rep, output.TextOptions{Color: false, OnlyIssues: true})
	output.RenderMarkdown(&mdBuf, rep, true)

	textOut := textBuf.String()
	pveIdx := strings.Index(textOut, "PROXMOX VE CLUSTER & HYPERVISOR")
	linuxIdx := strings.Index(textOut, "LINUX CHASSIS")
	if pveIdx < 0 || linuxIdx < 0 || pveIdx >= linuxIdx {
		t.Errorf("expected PROXMOX VE CLUSTER & HYPERVISOR section before LINUX CHASSIS in text output:\n%s", textOut)
	}

	mdOut := mdBuf.String()
	mdPveIdx := strings.Index(mdOut, "## Proxmox VE Cluster & Hypervisor")
	mdLinuxIdx := strings.Index(mdOut, "## Linux Chassis")
	if mdPveIdx < 0 || mdLinuxIdx < 0 || mdPveIdx >= mdLinuxIdx {
		t.Errorf("expected Proxmox section before Linux section in markdown output:\n%s", mdOut)
	}
}
