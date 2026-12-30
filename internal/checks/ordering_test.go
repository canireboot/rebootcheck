package checks

import (
	"strings"
	"testing"
	"time"

	"github.com/canireboot/rebootcheck/internal/model"
	"github.com/canireboot/rebootcheck/internal/sys"
)

func TestCheckBootOrderingCatchesCyclesRacesAndCron(t *testing.T) {
	env := sys.NewMockEnv()
	env.Binaries["systemctl"] = "/usr/bin/systemctl"
	env.Binaries["docker"] = "/usr/bin/docker"

	// ORD-001: sshd binds specific IP without network-online.target & ip_nonlocal_bind=0
	env.Files["/proc/sys/net/ipv4/ip_nonlocal_bind"] = "0\n"
	env.Files["/etc/ssh/sshd_config"] = "Port 22\nListenAddress 10.10.0.5\n"
	env.Commands["systemctl show -p After --value ssh.service"] = sys.CmdResult{ExitCode: 0, Stdout: "network.target auditd.service\n"}

	// ORD-001B: wait-online helpers disabled while a unit waits on network-online.target
	env.Commands["systemctl is-enabled systemd-networkd-wait-online.service"] = sys.CmdResult{ExitCode: 1, Stdout: "disabled\n"}
	env.Commands["systemctl is-enabled NetworkManager-wait-online.service"] = sys.CmdResult{ExitCode: 1, Stdout: "disabled\n"}
	env.Commands["systemctl is-enabled ifupdown-wait-online.service"] = sys.CmdResult{ExitCode: 1, Stdout: "disabled\n"}

	// ORD-002 (cycle A -> B -> A) & ORD-002B (missing ExecStart) & ORD-003 (NFS mount without RequiresMountsFor)
	// & ORD-004 (/run/myapp without RuntimeDirectory) & ORD-005 (Requires without After) & ORD-005B (co-located DB)
	env.Files["/proc/mounts"] = "10.0.0.9:/exports/media /mnt/nas nfs4 rw 0 0\n"
	env.Files["/etc/systemd/system/alpha.service"] = `[Unit]
Description=Alpha service
After=beta.service network-online.target
Requires=redis-server.service
[Service]
WorkingDirectory=/mnt/nas/app
PIDFile=/run/alpha/alpha.pid
ExecStart=/opt/alpha/missing-bin --db=postgres://localhost:5432/prod
[Install]
WantedBy=multi-user.target
`
	env.Files["/etc/systemd/system/beta.service"] = `[Unit]
Description=Beta service
After=alpha.service
[Service]
ExecStart=/usr/bin/true
[Install]
WantedBy=multi-user.target
`
	env.Files["/usr/bin/true"] = ""
	env.Commands["systemctl list-units --type=service --state=running --no-legend --plain --no-pager"] = sys.CmdResult{
		ExitCode: 0,
		Stdout:   "postgresql.service loaded active running PostgreSQL\nredis-server.service loaded active running Redis\n",
	}

	// ORD-006: @reboot cron racing network without sleep
	env.Files["/etc/crontab"] = "@reboot root /usr/bin/autossh -M 0 -N tunnel\n"

	// ORD-007: docker enabled with empty resolv.conf
	env.Commands["systemctl is-enabled docker.service"] = sys.CmdResult{ExitCode: 0, Stdout: "enabled\n"}
	env.Files["/etc/resolv.conf"] = "   \n"

	findings, _ := CheckBootOrdering(env, model.HostInfo{})
	for _, want := range []string{"ORD-001", "ORD-001B", "ORD-002", "ORD-002B", "ORD-003", "ORD-004", "ORD-005", "ORD-005B", "ORD-006", "ORD-007"} {
		if !hasFindingID(findings, want) {
			t.Fatalf("expected ordering finding %s, got %+v", want, findings)
		}
	}
}

func TestVeteranPersistenceAndBootArtifactChecks(t *testing.T) {
	env := sys.NewMockEnv()
	env.Root = true

	// FS-014 volatile device names in fstab + FS-013 unpersisted swapfile
	env.Dirs["/dev/disk/by-uuid"] = []string{}
	env.Files["/dev/sdb1"] = ""
	env.Files["/etc/fstab"] = "/dev/sdb1 /mnt/data ext4 defaults 0 2\n"
	env.Files["/proc/mounts"] = "/dev/sdb1 /mnt/data ext4 rw 0 0\n"
	env.Files["/proc/swaps"] = "Filename\tType\tSize\tUsed\tPriority\n/swapfile\tfile\t2097148\t0\t-2\n"

	fsFindings, _ := CheckFstab(env, model.HostInfo{})
	if !hasFindingID(fsFindings, "FS-014") {
		t.Fatalf("expected FS-014 volatile dev name, got %+v", fsFindings)
	}
	mFindings, _ := CheckActiveMounts(env, model.HostInfo{})
	if !hasFindingID(mFindings, "FS-013") {
		t.Fatalf("expected FS-013 unpersisted swapfile, got %+v", mFindings)
	}

	// BOOT-008 stale initramfs, BOOT-008B stale grub.cfg, BOOT-009 /.autorelabel
	tOld := time.Unix(1700000000, 0)
	tNew := time.Unix(1700003600, 0)
	env.Dirs["/boot"] = []string{"vmlinuz-6.8.0", "initrd.img-6.8.0"}
	env.Files["/boot/initrd.img-6.8.0"] = "img"
	env.ModTimes["/boot/initrd.img-6.8.0"] = tOld
	env.Files["/etc/crypttab"] = "cryptroot UUID=1234 none luks\n"
	env.ModTimes["/etc/crypttab"] = tNew
	env.Files["/boot/grub/grub.cfg"] = "menuentry 'Linux' {}\n"
	env.ModTimes["/boot/grub/grub.cfg"] = tOld
	env.Files["/etc/default/grub"] = "GRUB_CMDLINE_LINUX=\"intel_iommu=on\"\n"
	env.ModTimes["/etc/default/grub"] = tNew
	env.Files["/.autorelabel"] = ""

	bootFindings, _ := CheckBootIntegrity(env, model.HostInfo{Kernel: "6.8.0"})
	for _, want := range []string{"BOOT-008", "BOOT-008B", "BOOT-009"} {
		if !hasFindingID(bootFindings, want) {
			t.Fatalf("expected boot finding %s, got %+v", want, bootFindings)
		}
	}

	// SVC-006 dual web servers + SVC-007 broken daemon.json/nginx + SVC-008 missing [Install]
	env.Binaries["systemctl"] = "/usr/bin/systemctl"
	env.Binaries["nginx"] = "/usr/sbin/nginx"
	env.Files["/etc/docker/daemon.json"] = `{ "log-driver": "json-file", }`
	env.Files["/etc/nginx/nginx.conf"] = "invalid {"
	env.Commands["nginx -t"] = sys.CmdResult{ExitCode: 1, Stderr: "nginx: [emerg] unexpected end of file"}
	env.Files["/etc/systemd/system/custom-worker.service"] = "[Unit]\nDescription=Worker\n[Service]\nExecStart=/bin/true\n"
	env.Commands["systemctl --failed --no-legend --plain --no-pager"] = sys.CmdResult{ExitCode: 0, Stdout: ""}
	env.Commands["systemctl list-units --type=service --state=running --no-legend --plain --no-pager"] = sys.CmdResult{ExitCode: 0, Stdout: "nginx.service loaded active running\n"}
	env.Commands["systemctl list-unit-files --type=service --no-legend --plain --no-pager"] = sys.CmdResult{ExitCode: 0, Stdout: "nginx.service enabled enabled\napache2.service enabled enabled\n"}
	env.Commands["systemctl show --property=NeedDaemonReload --value -- nginx.service"] = sys.CmdResult{ExitCode: 0, Stdout: "no\n"}

	svcFindings, _ := CheckSystemdAndLocks(env, model.HostInfo{IsRoot: true})
	for _, want := range []string{"SVC-006", "SVC-007", "SVC-007B", "SVC-008"} {
		if !hasFindingID(svcFindings, want) {
			t.Fatalf("expected service finding %s, got %+v", want, svcFindings)
		}
	}

	// NET-007 unpersisted sysctl + NET-008 unpersisted iptables + NET-009 cloud-init overwrite
	env.Files["/proc/sys/vm/max_map_count"] = "262144\n"
	env.Files["/etc/sysctl.conf"] = "# empty\n"
	env.Binaries["iptables-save"] = "/usr/sbin/iptables-save"
	env.Commands["iptables-save"] = sys.CmdResult{ExitCode: 0, Stdout: "*filter\n-A INPUT -p tcp --dport 22 -j ACCEPT\nCOMMIT\n"}
	env.Dirs["/etc/cloud"] = []string{"cloud.cfg"}
	env.Files["/etc/cloud/cloud.cfg"] = "manage_etc_hosts: true\n"
	env.Files["/etc/netplan/50-cloud-init.yaml"] = "network:\n  version: 2\n"
	env.Files["/etc/hosts"] = "127.0.0.1 localhost\n"
	env.Files["/run/cloud-init/result.json"] = "{}"
	env.ModTimes["/run/cloud-init/result.json"] = tOld
	env.ModTimes["/etc/netplan/50-cloud-init.yaml"] = tNew
	env.ModTimes["/etc/hosts"] = tNew

	netFindings, _ := CheckNetworkAndSSH(env, model.HostInfo{IsRoot: true})
	for _, want := range []string{"NET-007", "NET-008", "NET-009"} {
		if !hasFindingID(netFindings, want) {
			t.Fatalf("expected network finding %s, got %+v", want, netFindings)
		}
	}

	// PVE-007 Proxmox TrueNAS/OPNsense missing startup order + PVE-008 LXC bind mount on NFS
	env.Dirs["/etc/pve"] = []string{"corosync.conf"}
	env.Binaries["qm"] = "/usr/sbin/qm"
	env.Binaries["pct"] = "/usr/sbin/pct"
	env.Files["/proc/mounts"] = "10.0.0.9:/exports/media /mnt/nas nfs4 rw 0 0\n"
	env.Commands["qm list"] = sys.CmdResult{
		ExitCode: 0,
		Stdout: `      VMID NAME                 STATUS     MEM(MB)    BOOTDISK(GB) PID
       100 truenas-core         running    16384             32.00 1000
       101 app-server           running     8192             64.00 1001
`,
	}
	env.Files["/etc/pve/qemu-server/100.conf"] = "onboot: 1\nhostpci0: 0000:03:00.0\n"
	env.Files["/etc/pve/qemu-server/101.conf"] = "onboot: 1\n"
	env.Commands["pct list"] = sys.CmdResult{
		ExitCode: 0,
		Stdout: `VMID       Status     Lock         Name
201        running                 jellyfin
`,
	}
	env.Files["/etc/pve/lxc/201.conf"] = "onboot: 1\nmp0: /mnt/nas/movies,mp=/media\n"

	pveFindings, _ := CheckVirtAndProxmox(env, model.HostInfo{IsProxmox: true})
	for _, want := range []string{"PVE-007", "PVE-008"} {
		if !hasFindingID(pveFindings, want) {
			t.Fatalf("expected proxmox finding %s, got %+v", want, pveFindings)
		}
	}
}

func TestORD001BIfupdownNetworkingServiceRegression(t *testing.T) {
	// Reproduces stock Debian 12 bare-metal host using ifupdown (networking.service enabled,
	// systemd-networkd-wait-online.service disabled) with a custom unit waiting on network-online.target.
	env := sys.NewMockEnv()
	env.Binaries["systemctl"] = "/usr/bin/systemctl"
	env.Files["/usr/bin/python3"] = ""
	env.Files["/etc/network/interfaces"] = "auto lo\niface lo inet loopback\nauto eno1\niface eno1 inet dhcp\n"
	env.Files["/etc/systemd/system/cir-demo-http.service"] = `[Unit]
Description=HTTP Probe
After=network-online.target
Wants=network-online.target
[Service]
ExecStart=/usr/bin/python3 -m http.server 18080
[Install]
WantedBy=multi-user.target
`
	env.Commands["systemctl is-enabled systemd-networkd-wait-online.service"] = sys.CmdResult{ExitCode: 1, Stdout: "disabled\n"}
	env.Commands["systemctl is-enabled NetworkManager-wait-online.service"] = sys.CmdResult{ExitCode: 1, Stdout: ""}
	env.Commands["systemctl is-enabled ifupdown-wait-online.service"] = sys.CmdResult{ExitCode: 1, Stdout: ""}
	env.Commands["systemctl is-enabled networking.service"] = sys.CmdResult{ExitCode: 0, Stdout: "enabled\n"}

	findings, _ := CheckBootOrdering(env, model.HostInfo{OSID: "debian", DistroFamily: "debian"})
	if hasFindingID(findings, "ORD-001B") {
		t.Fatalf("expected NO ORD-001B false positive on Debian ifupdown host with networking.service enabled, got %+v", findings)
	}

	// Negative case: if networking.service is disabled (no wait-online provider active), ORD-001B MUST still fire.
	env.Commands["systemctl is-enabled networking.service"] = sys.CmdResult{ExitCode: 1, Stdout: "disabled\n"}
	findingsDisabled, _ := CheckBootOrdering(env, model.HostInfo{OSID: "debian", DistroFamily: "debian"})
	if !hasFindingID(findingsDisabled, "ORD-001B") {
		t.Fatalf("expected ORD-001B when networking.service and all wait-online helpers are disabled, got %+v", findingsDisabled)
	}
}

func TestORD002BActiveEnabledSeverityRegression(t *testing.T) {
	// Active + enabled custom unit with missing ExecStart binary is guaranteed to fail
	// with 203/EXEC on reboot, so ORD-002B must escalate to CRITICAL (DO_NOT_REBOOT).
	env := sys.NewMockEnv()
	env.Binaries["systemctl"] = "/usr/bin/systemctl"
	env.Files["/etc/systemd/system/cir-demo-http.service"] = `[Unit]
Description=Active HTTP workload
After=network.target
[Service]
ExecStart=/usr/local/bin/nonexistent-cir-workload-bin
[Install]
WantedBy=multi-user.target
`
	env.Commands["systemctl is-active cir-demo-http.service"] = sys.CmdResult{ExitCode: 0, Stdout: "active\n"}
	env.Commands["systemctl is-enabled cir-demo-http.service"] = sys.CmdResult{ExitCode: 0, Stdout: "enabled\n"}

	findings, _ := CheckBootOrdering(env, model.HostInfo{})
	found := false
	for _, f := range findings {
		if f.ID == "ORD-002B" {
			found = true
			if f.Severity != model.SeverityCritical {
				t.Fatalf("expected ORD-002B severity CRITICAL for active+enabled unit, got %s", f.Severity)
			}
		}
	}
	if !found {
		t.Fatalf("expected ORD-002B finding, got %+v", findings)
	}

	// Inactive/disabled stale custom unit with missing ExecStart should stay HIGH (CAUTION).
	env.Commands["systemctl is-active cir-demo-http.service"] = sys.CmdResult{ExitCode: 3, Stdout: "inactive\n"}
	env.Commands["systemctl is-enabled cir-demo-http.service"] = sys.CmdResult{ExitCode: 1, Stdout: "disabled\n"}
	findingsInactive, _ := CheckBootOrdering(env, model.HostInfo{})
	foundInactive := false
	for _, f := range findingsInactive {
		if f.ID == "ORD-002B" {
			foundInactive = true
			if f.Severity != model.SeverityHigh {
				t.Fatalf("expected ORD-002B severity HIGH for inactive/disabled unit, got %s", f.Severity)
			}
		}
	}
	if !foundInactive {
		t.Fatalf("expected ORD-002B finding for inactive unit, got %+v", findingsInactive)
	}
}

func TestRHELBLSRootBootPrefixAndSystemdSymlinkRegressions(t *testing.T) {
	// Reproduces Rocky Linux 9.9 bare-metal findings:
	// 1. BLS entries on single-partition /boot use `linux /boot/vmlinuz-...` (already rooted at /boot/)
	// 2. /etc/systemd/system/dbus.service is an Alias= symlink to /usr/lib/systemd/system/dbus-broker.service
	env := sys.NewMockEnv()
	env.Root = true
	env.Kernel = "5.14.0-741.37.1.el9_9.x86_64"
	env.Dirs["/boot"] = []string{
		"vmlinuz-5.14.0-741.37.1.el9_9.x86_64",
		"initramfs-5.14.0-741.37.1.el9_9.x86_64.img",
		"loader",
	}
	env.Dirs["/boot/loader/entries"] = []string{"rocky9.conf"}
	env.Dirs["/lib/modules"] = []string{env.Kernel}
	env.Dirs["/lib/modules/"+env.Kernel] = []string{}
	env.Files["/boot/vmlinuz-5.14.0-741.37.1.el9_9.x86_64"] = "kernel"
	env.Files["/boot/initramfs-5.14.0-741.37.1.el9_9.x86_64.img"] = "initrd"
	env.Files["/boot/grub2/grub.cfg"] = "blscfg\n"
	env.Files["/boot/loader/entries/rocky9.conf"] = "title Rocky Linux 9.9\nlinux /boot/vmlinuz-5.14.0-741.37.1.el9_9.x86_64\ninitrd /boot/initramfs-5.14.0-741.37.1.el9_9.x86_64.img\n"

	host := model.HostInfo{OSID: "rocky", DistroFamily: "rhel", Kernel: env.Kernel, IsRoot: true}
	bootFindings, _ := CheckBootIntegrity(env, host)
	if hasFindingID(bootFindings, "BOOT-004B") {
		t.Fatalf("expected NO BOOT-004B false positive when BLS uses /boot/vmlinuz-... and file exists, got %+v", bootFindings)
	}

	// Negative case: delete the kernel -> BOOT-004B MUST still fire!
	delete(env.Files, "/boot/vmlinuz-5.14.0-741.37.1.el9_9.x86_64")
	bootBroken, _ := CheckBootIntegrity(env, host)
	if !hasFindingID(bootBroken, "BOOT-004B") {
		t.Fatalf("expected BOOT-004B when kernel referenced by BLS is actually missing, got %+v", bootBroken)
	}

	// SVC-008 symlink, snapd, and socket-activated regressions
	env.Files["/etc/systemd/system/dbus.service"] = "[Unit]\nDescription=D-Bus\n[Service]\nExecStart=/usr/bin/dbus-broker-launch\n"
	env.Links["/etc/systemd/system/dbus.service"] = "/usr/lib/systemd/system/dbus-broker.service"
	env.Files["/etc/systemd/system/snap.lxd.daemon.service"] = "[Unit]\nDescription=Snap LXD\n[Service]\nExecStart=/usr/bin/snap run lxd.daemon\n"
	env.Files["/etc/systemd/system/my-sock.service"] = "[Unit]\nDescription=Socket activated\n[Service]\nExecStart=/usr/bin/true\n"
	env.Files["/etc/systemd/system/my-sock.socket"] = "[Socket]\nListenStream=8080\n"
	// Genuine custom unit without [Install] MUST still trigger SVC-008
	env.Files["/etc/systemd/system/custom-broken.service"] = "[Unit]\nDescription=Custom\n[Service]\nExecStart=/usr/bin/true\n"
	svcFindings, _ := CheckSystemdAndLocks(env, host)
	for _, f := range svcFindings {
		if f.ID == "SVC-008" {
			if f.Evidence != "custom-broken.service" {
				t.Fatalf("expected SVC-008 evidence to list only custom-broken.service (ignoring symlink/snap/socket units), got %q", f.Evidence)
			}
		}
	}
	if !hasFindingID(svcFindings, "SVC-008") {
		t.Fatalf("expected SVC-008 for genuine custom unit missing [Install], got %+v", svcFindings)
	}
}

func TestSVC004SkipsExternallyActivatedUnitsRegression(t *testing.T) {
	// Reproduces Fedora 44 live test: gssproxy.service is running with unit-file state `disabled`,
	// but is pulled in on boot by enabled/static nfs-client.target (`WantedBy=nfs-client.target`).
	env := sys.NewMockEnv()
	env.Root = true
	env.Binaries["systemctl"] = "/usr/bin/systemctl"
	env.Commands["systemctl --failed --no-legend --plain --no-pager"] = sys.CmdResult{ExitCode: 0, Stdout: ""}
	env.Commands["systemctl show --property=NeedDaemonReload --value -- gssproxy.service upower.service sshd.service"] = sys.CmdResult{ExitCode: 0, Stdout: "no\nno\nno\n"}
	env.Commands["systemctl list-units --type=service --state=running --no-legend --plain --no-pager"] = sys.CmdResult{
		ExitCode: 0,
		Stdout:   "gssproxy.service loaded active running GSSAPI Proxy Daemon\nupower.service loaded active running Daemon for power management\nsshd.service loaded active running OpenSSH\n",
	}
	env.Commands["systemctl list-unit-files --type=service --no-legend --plain --no-pager"] = sys.CmdResult{
		ExitCode: 0,
		Stdout:   "gssproxy.service disabled\nupower.service disabled\nsshd.service enabled\n",
	}
	env.Commands["systemctl show -p Type -p BusName -p TriggeredBy -p WantedBy -p RequiredBy -p PartOf -p BoundBy gssproxy.service"] = sys.CmdResult{
		ExitCode: 0,
		Stdout:   "Type=forking\nBusName=\nTriggeredBy=\nWantedBy=nfs-client.target\nRequiredBy=\nPartOf=\nBoundBy=\n",
	}
	env.Commands["systemctl show -p Type -p BusName -p TriggeredBy -p WantedBy -p RequiredBy -p PartOf -p BoundBy upower.service"] = sys.CmdResult{
		ExitCode: 0,
		Stdout:   "Type=dbus\nBusName=org.freedesktop.UPower\nTriggeredBy=\nWantedBy=\nRequiredBy=\nPartOf=\nBoundBy=\n",
	}
	env.Commands["systemctl is-enabled nfs-client.target"] = sys.CmdResult{
		ExitCode: 0,
		Stdout:   "enabled\n",
	}

	findings, _ := CheckSystemdAndLocks(env, model.HostInfo{OSID: "fedora", DistroFamily: "rhel", IsRoot: true})
	if hasFindingID(findings, "SVC-004") {
		t.Fatalf("expected NO SVC-004 false positive for dependency/dbus-activated units, got %+v", findings)
	}

	// Negative case: genuinely disabled service with no enabled trigger/parent MUST still trigger SVC-004!
	env.Commands["systemctl list-units --type=service --state=running --no-legend --plain --no-pager"] = sys.CmdResult{
		ExitCode: 0,
		Stdout:   "gssproxy.service loaded active running GSSAPI Proxy Daemon\nnginx.service loaded active running Nginx\n",
	}
	env.Commands["systemctl list-unit-files --type=service --no-legend --plain --no-pager"] = sys.CmdResult{
		ExitCode: 0,
		Stdout:   "gssproxy.service disabled\nnginx.service disabled\n",
	}
	env.Commands["systemctl show -p Type -p BusName -p TriggeredBy -p WantedBy -p RequiredBy -p PartOf -p BoundBy nginx.service"] = sys.CmdResult{
		ExitCode: 0,
		Stdout:   "Type=forking\nBusName=\nTriggeredBy=\nWantedBy=\nRequiredBy=\nPartOf=\nBoundBy=\n",
	}
	findings2, _ := CheckSystemdAndLocks(env, model.HostInfo{OSID: "fedora", DistroFamily: "rhel", IsRoot: true})
	if !hasFindingID(findings2, "SVC-004") {
		t.Fatalf("expected SVC-004 for manually-started disabled nginx.service, got %+v", findings2)
	}
}

func TestSVC009StoppedButEnabledPersistentDaemons(t *testing.T) {
	env := sys.NewMockEnv()
	env.Dirs["/proc"] = []string{"1"}
	env.Files["/proc/1/comm"] = "systemd\n"
	env.Root = true
	env.Binaries["systemctl"] = "/usr/bin/systemctl"
	env.Files["/etc/systemd/system/custom-worker.service"] = "[Unit]\nDescription=Worker\n[Service]\nType=simple\nExecStart=/usr/local/bin/worker\n[Install]\nWantedBy=multi-user.target\n"
	env.Files["/etc/systemd/system/custom-oneshot.service"] = "[Unit]\nDescription=Init\n[Service]\nType=oneshot\nExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target\n"
	env.Commands["systemctl --failed --no-legend --plain --no-pager"] = sys.CmdResult{
		ExitCode: 0,
		Stdout:   "haproxy.service loaded failed failed HAProxy\n",
	}
	env.Commands["systemctl show --property=NeedDaemonReload --value -- sshd.service"] = sys.CmdResult{ExitCode: 0, Stdout: "no\n"}
	env.Commands["systemctl list-units --type=service --state=running --no-legend --plain --no-pager"] = sys.CmdResult{
		ExitCode: 0,
		Stdout:   "sshd.service loaded active running OpenSSH\n",
	}
	env.Commands["systemctl list-unit-files --type=service --no-legend --plain --no-pager"] = sys.CmdResult{
		ExitCode: 0,
		Stdout: strings.Join([]string{
			"sshd.service enabled",
			"nginx.service enabled",
			"custom-worker.service enabled",
			"custom-oneshot.service enabled",
			"postgresql.service enabled",
			"docker.service enabled",
			"redis-server.service enabled",
			"haproxy.service enabled",
			"cloud-init.service enabled",
			"google-startup-scripts.service enabled",
			"systemd-networkd-wait-online.service enabled",
		}, "\n") + "\n",
	}
	// Genuine manually stopped persistent daemons -> MUST trigger SVC-009
	env.Commands["systemctl show --all -p Type -p ActiveState -p TriggeredBy -p ConditionResult -p LoadState nginx.service"] = sys.CmdResult{
		ExitCode: 0,
		Stdout:   "Type=forking\nActiveState=inactive\nTriggeredBy=\nConditionResult=yes\nLoadState=loaded\n",
	}
	env.Commands["systemctl show --all -p Type -p ActiveState -p TriggeredBy -p ConditionResult -p LoadState custom-worker.service"] = sys.CmdResult{
		ExitCode: 0,
		Stdout:   "Type=simple\nActiveState=inactive\nTriggeredBy=\nConditionResult=yes\nLoadState=loaded\n",
	}
	// False-positive guards -> MUST NOT trigger SVC-009
	env.Commands["systemctl show --all -p Type -p ActiveState -p TriggeredBy -p ConditionResult -p LoadState custom-oneshot.service"] = sys.CmdResult{
		ExitCode: 0,
		Stdout:   "Type=oneshot\nActiveState=inactive\nTriggeredBy=\nConditionResult=yes\nLoadState=loaded\n",
	}
	env.Commands["systemctl show --all -p Type -p ActiveState -p TriggeredBy -p ConditionResult -p LoadState postgresql.service"] = sys.CmdResult{
		ExitCode: 0,
		Stdout:   "Type=oneshot\nActiveState=active\nTriggeredBy=\nConditionResult=yes\nLoadState=loaded\n",
	}
	env.Commands["systemctl show --all -p Type -p ActiveState -p TriggeredBy -p ConditionResult -p LoadState docker.service"] = sys.CmdResult{
		ExitCode: 0,
		Stdout:   "Type=notify\nActiveState=inactive\nTriggeredBy=docker.socket\nConditionResult=yes\nLoadState=loaded\n",
	}
	env.Commands["systemctl show --all -p Type -p ActiveState -p TriggeredBy -p ConditionResult -p LoadState redis-server.service"] = sys.CmdResult{
		ExitCode: 0,
		Stdout:   "Type=notify\nActiveState=inactive\nTriggeredBy=\nConditionResult=no\nLoadState=loaded\n",
	}

	findings, skipped := CheckSystemdAndLocks(env, model.HostInfo{OSID: "debian", DistroFamily: "debian", IsRoot: true})
	if len(skipped) != 0 {
		t.Fatalf("unexpected skipped checks: %+v", skipped)
	}
	var svc009 *model.Finding
	for i := range findings {
		if findings[i].ID == "SVC-009" {
			svc009 = &findings[i]
			break
		}
	}
	if svc009 == nil {
		t.Fatalf("expected SVC-009 for stopped-but-enabled nginx.service and custom-worker.service, got %+v", findings)
	}
	if svc009.Severity != model.SeverityWarn {
		t.Fatalf("expected SVC-009 severity WARN, got %s", svc009.Severity)
	}
	wantEvidence := "custom-worker.service (enabled, inactive), nginx.service (enabled, inactive)"
	if svc009.Evidence != wantEvidence {
		t.Fatalf("unexpected SVC-009 evidence:\n got: %q\nwant: %q", svc009.Evidence, wantEvidence)
	}

	// Verify verdict is CAUTION (exit 1) when ONLY SVC-009 fires
	summary := ComputeSummaryWithSkips([]model.Finding{*svc009}, nil)
	if summary.Verdict != model.VerdictCaution || summary.RiskScore != 10 {
		t.Fatalf("expected CAUTION with score 10 for SVC-009 only, got verdict=%s score=%d", summary.Verdict, summary.RiskScore)
	}
}

func TestSVC009IncompleteInspectionCannotPass(t *testing.T) {
	for name, result := range map[string]sys.CmdResult{
		"failed":                      {ExitCode: 1},
		"empty":                       {},
		"missing type":                {Stdout: "ActiveState=inactive\nTriggeredBy=\nConditionResult=yes\nLoadState=loaded\n"},
		"missing trigger information": {Stdout: "Type=simple\nActiveState=inactive\nConditionResult=yes\nLoadState=loaded\n"},
		"unit no longer loaded":       {Stdout: "Type=simple\nActiveState=inactive\nTriggeredBy=\nConditionResult=yes\nLoadState=not-found\n"},
	} {
		t.Run(name, func(t *testing.T) {
			env := sys.NewMockEnv()
			env.Dirs["/proc"] = []string{"1"}
			env.Files["/proc/1/comm"] = "systemd\n"
			env.Binaries["systemctl"] = "/usr/bin/systemctl"
			env.Commands["systemctl --failed --no-legend --plain --no-pager"] = sys.CmdResult{}
			env.Commands["systemctl list-units --type=service --state=running --no-legend --plain --no-pager"] = sys.CmdResult{}
			env.Commands["systemctl list-unit-files --type=service --no-legend --plain --no-pager"] = sys.CmdResult{Stdout: "nginx.service enabled\n"}
			env.Commands["systemctl show --all -p Type -p ActiveState -p TriggeredBy -p ConditionResult -p LoadState nginx.service"] = result
			findings, skipped := CheckSystemdAndLocks(env, model.HostInfo{OSID: "debian", DistroFamily: "debian", IsRoot: true})
			if len(findings) != 0 || len(skipped) != 1 || !strings.Contains(skipped[0].Reason, "nginx.service") {
				t.Fatalf("expected only a skipped nginx inspection, got findings=%+v skipped=%+v", findings, skipped)
			}
			if s := ComputeSummaryWithSkips(findings, skipped); s.Verdict != model.VerdictCaution {
				t.Fatalf("expected CAUTION, got %+v", s)
			}
		})
	}
}

func TestNetworkOnlineProvidersAndAliases(t *testing.T) {
	for _, provider := range []string{"wicked.service", "network.service"} {
		env := sys.NewMockEnv()
		env.Binaries["systemctl"] = "systemctl"
		env.Files["/etc/systemd/system/worker.service"] = "[Unit]\nWants=network-online.target\n"
		env.Commands["systemctl is-enabled NetworkManager-wait-online.service"] = sys.CmdResult{ExitCode: 1, Stdout: "disabled"}
		env.Commands["systemctl is-enabled "+provider] = sys.CmdResult{Stdout: "enabled"}
		host := model.HostInfo{OSID: "opensuse"}
		if f, _ := CheckBootOrdering(env, host); hasFindingID(f, "ORD-001B") {
			t.Errorf("ignored %s", provider)
		}
		delete(env.Commands, "systemctl is-enabled "+provider)
		if f, _ := CheckBootOrdering(env, host); !hasFindingID(f, "ORD-001B") {
			t.Errorf("missed disabled providers")
		}
		env.Links["/etc/systemd/system/worker.service"] = "/usr/lib/systemd/system/worker.service"
		if f, _ := CheckBootOrdering(env, host); hasFindingID(f, "ORD-001B") {
			t.Error("alias treated as custom service")
		}
	}
}
