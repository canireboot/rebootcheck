package checks

import (
	"fmt"
	"testing"
	"time"

	"github.com/reload2027/rebootcheck/internal/model"
	"github.com/reload2027/rebootcheck/internal/sys"
)

// makeProcStat builds a realistic /proc/<pid>/stat line with the given comm, ppid, and starttime in ticks (100/sec).
func makeProcStat(pid int, comm string, ppid int, startTicks int64) string {
	// Fields after (comm): state(0) ppid(1) pgrp(2) session(3) tty(4) tpgid(5) flags(6)
	// minflt(7) cminflt(8) majflt(9) cmajflt(10) utime(11) stime(12) cutime(13) cstime(14)
	// priority(15) nice(16) threads(17) itreal(18) starttime(19)
	return fmt.Sprintf("%d (%s) S %d 1 1 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 %d 0 0", pid, comm, ppid, startTicks)
}

func TestSSHDPortDriftAndChildPIDHandling(t *testing.T) {
	bootUnix := int64(1700000000)

	// Case 1: Live sshd listens on 22, on-disk sshd -T says port 2222 -> CRITICAL DRIFT-001
	env := sys.NewMockEnv()
	env.Files["/proc/stat"] = fmt.Sprintf("cpu 0 0 0\nbtime %d\n", bootUnix)
	env.Dirs["/proc"] = []string{"100", "250"}
	env.Files["/proc/100/comm"] = "sshd\n"
	env.Files["/proc/100/stat"] = makeProcStat(100, "sshd", 1, 1000) // started at boot+10s
	env.Binaries["ss"] = "/usr/bin/ss"
	env.Binaries["sshd"] = "/usr/sbin/sshd"
	env.Commands["ss -tlnp"] = sys.CmdResult{
		Stdout: `State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
LISTEN 0      128    0.0.0.0:22         0.0.0.0:*          users:(("sshd",pid=100,fd=3))
LISTEN 0      128    [::]:22            [::]:*             users:(("sshd",pid=100,fd=4))
`,
	}
	env.Commands["sshd -T"] = sys.CmdResult{
		Stdout: "port 2222\nlistenaddress 0.0.0.0:2222\n",
	}

	findings, _ := CheckConfigDrift(env, InspectHost(env))
	if !hasFindingID(findings, "DRIFT-001") {
		t.Fatalf("expected DRIFT-001 for sshd port mismatch, got: %+v", findings)
	}

	// Case 2: No port mismatch, sshd_config edited after master start, AND a fresh SSH login child exists
	// Per-login child PID must NOT mask the master's stale config -> WARN DRIFT-001B
	env2 := sys.NewMockEnv()
	env2.Files["/proc/stat"] = fmt.Sprintf("btime %d\n", bootUnix)
	env2.Dirs["/proc"] = []string{"100", "900"}
	env2.Files["/proc/100/comm"] = "sshd\n"
	env2.Files["/proc/100/stat"] = makeProcStat(100, "sshd", 1, 1000) // master at boot+10s
	env2.Files["/proc/900/comm"] = "sshd\n"
	env2.Files["/proc/900/stat"] = makeProcStat(900, "sshd", 100, 900000) // user login child at boot+9000s
	env2.Files["/etc/ssh/sshd_config"] = "PermitRootLogin no\n"
	env2.ModTimes["/etc/ssh/sshd_config"] = time.Unix(bootUnix+5000, 0) // edited after master, before login child

	findings2, _ := CheckConfigDrift(env2, InspectHost(env2))
	if !hasFindingID(findings2, "DRIFT-001B") {
		t.Fatalf("expected DRIFT-001B when sshd_config edited after master PID despite newer login child, got: %+v", findings2)
	}

	// Case 3: Clean `systemctl reload ssh` happened AFTER the config edit -> ZERO false positives!
	env2.Binaries["systemctl"] = "/usr/bin/systemctl"
	env2.Commands["systemctl show -p StateChangeTimestamp --value ssh.service"] = sys.CmdResult{
		Stdout: fmt.Sprintf("@%d\n", bootUnix+6000),
	}
	findings3, _ := CheckConfigDrift(env2, InspectHost(env2))
	if hasFindingID(findings3, "DRIFT-001B") || hasFindingID(findings3, "DRIFT-001") {
		t.Fatalf("expected NO sshd drift after clean systemctl reload, got: %+v", findings3)
	}
}

func TestNetworkAndFirewallDrift(t *testing.T) {
	bootUnix := int64(1700000000)
	env := sys.NewMockEnv()
	env.Files["/proc/stat"] = fmt.Sprintf("btime %d\n", bootUnix)
	env.Binaries["ip"] = "/usr/sbin/ip"
	env.Commands["ip -4 -o addr show"] = sys.CmdResult{
		Stdout: `1: lo    inet 127.0.0.1/8 scope host lo
2: eth0  inet 10.0.1.50/24 brd 10.0.1.255 scope global eth0
`,
	}
	// Netplan has edited static IP 10.0.1.99/24 (not live!) plus nameservers 8.8.8.8 (must be ignored!)
	env.Files["/etc/netplan/01-netcfg.yaml"] = `network:
  version: 2
  ethernets:
    eth0:
      addresses:
        - 10.0.1.99/24
      nameservers:
        addresses: [8.8.8.8, 1.1.1.1]
`
	env.Files["/etc/nftables.conf"] = "table inet filter {}\n"
	env.ModTimes["/etc/nftables.conf"] = time.Unix(bootUnix+500, 0)

	findings, _ := CheckConfigDrift(env, InspectHost(env))
	if !hasFindingID(findings, "DRIFT-002") {
		t.Fatalf("expected DRIFT-002 for unapplied netplan static IP, got: %+v", findings)
	}
	if !hasFindingID(findings, "DRIFT-002B") {
		t.Fatalf("expected DRIFT-002B for nftables.conf modified after boot, got: %+v", findings)
	}

	// Verify nameservers alone do NOT trigger DRIFT-002 when static IP matches live interface
	env.Files["/etc/netplan/01-netcfg.yaml"] = `network:
  version: 2
  ethernets:
    eth0:
      addresses:
        - 10.0.1.50/24
      nameservers:
        addresses:
          - 8.8.8.8
`
	findingsClean, _ := CheckConfigDrift(env, InspectHost(env))
	if hasFindingID(findingsClean, "DRIFT-002") {
		t.Fatalf("nameserver IPs should NOT trigger DRIFT-002, got: %+v", findingsClean)
	}
}

func TestNginxAndHAProxyDriftAndZeroFalsePositiveReload(t *testing.T) {
	bootUnix := int64(1700000000)

	// Case 1: Nginx missing SSL cert on disk (CRITICAL) + port mismatch (HIGH)
	env := sys.NewMockEnv()
	env.Files["/proc/stat"] = fmt.Sprintf("btime %d\n", bootUnix)
	env.Dirs["/proc"] = []string{"200", "201"}
	env.Files["/proc/200/comm"] = "nginx\n"
	env.Files["/proc/200/stat"] = makeProcStat(200, "nginx", 1, 1000)
	env.Files["/proc/201/comm"] = "nginx\n"
	env.Files["/proc/201/stat"] = makeProcStat(201, "nginx", 200, 1000)
	env.Binaries["nginx"] = "/usr/sbin/nginx"
	env.Binaries["ss"] = "/usr/bin/ss"
	env.Commands["ss -tlnp"] = sys.CmdResult{
		Stdout: `LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:(("nginx",pid=200,fd=6))`,
	}
	env.Commands["nginx -T"] = sys.CmdResult{
		Stdout: `server {
    listen 80;
    listen 443 ssl;
    ssl_certificate /etc/letsencrypt/live/app.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/app.example.com/privkey.pem;
}`,
	}

	findings, _ := CheckConfigDrift(env, InspectHost(env))
	if !hasFindingID(findings, "DRIFT-003") {
		t.Fatalf("expected DRIFT-003 for missing nginx SSL cert, got: %+v", findings)
	}
	if !hasFindingID(findings, "DRIFT-003B") {
		t.Fatalf("expected DRIFT-003B for nginx listen port mismatch, got: %+v", findings)
	}

	// Case 2: Clean `nginx -s reload` — master PID is old (boot+10s), config edited at boot+2000s,
	// new worker PID spawned at boot+2050s -> MUST NOT trigger DRIFT-003C!
	envReload := sys.NewMockEnv()
	envReload.Files["/proc/stat"] = fmt.Sprintf("btime %d\n", bootUnix)
	envReload.Dirs["/proc"] = []string{"200", "550"}
	envReload.Files["/proc/200/comm"] = "nginx\n"
	envReload.Files["/proc/200/stat"] = makeProcStat(200, "nginx", 1, 1000) // old master at boot+10s
	envReload.Files["/proc/550/comm"] = "nginx\n"
	envReload.Files["/proc/550/stat"] = makeProcStat(550, "nginx", 200, 205000) // fresh worker at boot+2050s
	envReload.Files["/etc/nginx/nginx.conf"] = "events {}\n"
	envReload.ModTimes["/etc/nginx/nginx.conf"] = time.Unix(bootUnix+2000, 0)

	findingsReload, _ := CheckConfigDrift(envReload, InspectHost(envReload))
	if hasFindingID(findingsReload, "DRIFT-003C") {
		t.Fatalf("clean nginx reload (worker newer than config) must NOT trigger DRIFT-003C, got: %+v", findingsReload)
	}

	// Case 3: HAProxy missing crt & port drift
	envHA := sys.NewMockEnv()
	envHA.Files["/proc/stat"] = fmt.Sprintf("btime %d\n", bootUnix)
	envHA.Dirs["/proc"] = []string{"300"}
	envHA.Files["/proc/300/comm"] = "haproxy\n"
	envHA.Files["/proc/300/stat"] = makeProcStat(300, "haproxy", 1, 1000)
	envHA.Binaries["ss"] = "/usr/bin/ss"
	envHA.Commands["ss -tlnp"] = sys.CmdResult{
		Stdout: `LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:(("haproxy",pid=300,fd=5))`,
	}
	envHA.Files["/etc/haproxy/haproxy.cfg"] = `frontend web
    bind *:80
    bind *:8443 ssl crt /etc/haproxy/certs/missing.pem
`
	findingsHA, _ := CheckConfigDrift(envHA, InspectHost(envHA))
	if !hasFindingID(findingsHA, "DRIFT-003D") || !hasFindingID(findingsHA, "DRIFT-003E") {
		t.Fatalf("expected DRIFT-003D and DRIFT-003E for HAProxy, got: %+v", findingsHA)
	}
}

func TestKeepalivedDockerDatabaseCorosyncAndDeletedBinaries(t *testing.T) {
	bootUnix := int64(1700000000)
	env := sys.NewMockEnv()
	env.Files["/proc/stat"] = fmt.Sprintf("btime %d\n", bootUnix)
	// 16 GiB RAM host
	env.Files["/proc/meminfo"] = "MemTotal:       16777216 kB\n"
	env.Dirs["/proc"] = []string{"400", "500", "600", "601", "700"}

	// Keepalived running with modified config + missing vrrp_script
	env.Files["/proc/400/comm"] = "keepalived\n"
	env.Files["/proc/400/stat"] = makeProcStat(400, "keepalived", 1, 1000)
	env.Files["/etc/keepalived/keepalived.conf"] = `vrrp_script chk_haproxy {
    script "/usr/local/bin/check_haproxy.sh"
    interval 2
}
`
	env.ModTimes["/etc/keepalived/keepalived.conf"] = time.Unix(bootUnix+500, 0)

	// Docker running overlay2, daemon.json edited to btrfs (CRITICAL!)
	env.Files["/proc/500/comm"] = "dockerd\n"
	env.Files["/proc/500/stat"] = makeProcStat(500, "dockerd", 1, 1000)
	env.Links["/proc/500/exe"] = "/usr/bin/dockerd (deleted)"
	env.Binaries["docker"] = "/usr/bin/docker"
	env.Files["/etc/docker/daemon.json"] = `{"storage-driver": "btrfs", "log-driver": "json-file"}`
	env.Commands["docker info --format {{json .}}"] = sys.CmdResult{
		Stdout: `{"Driver":"overlay2","DockerRootDir":"/var/lib/docker","LoggingDriver":"json-file","CgroupDriver":"systemd","LiveRestoreEnabled":false}`,
	}

	// PostgreSQL master at boot+10s, fresh client backend at boot+9000s,
	// postgresql.conf edited at boot+500s with oversized shared_buffers=14GB (>80% of 16GiB!)
	env.Files["/proc/600/comm"] = "postgres\n"
	env.Files["/proc/600/stat"] = makeProcStat(600, "postgres", 1, 1000)
	env.Files["/proc/601/comm"] = "postgres\n"
	env.Files["/proc/601/stat"] = makeProcStat(601, "postgres", 600, 900000)
	env.Files["/etc/postgresql/16/main/postgresql.conf"] = "port = 5433\nshared_buffers = 14GB\n"
	env.ModTimes["/etc/postgresql/16/main/postgresql.conf"] = time.Unix(bootUnix+500, 0)

	env.Binaries["ss"] = "/usr/bin/ss"
	env.Commands["ss -tlnp"] = sys.CmdResult{
		Stdout: `LISTEN 0 128 127.0.0.1:5432 0.0.0.0:* users:(("postgres",pid=600,fd=5))`,
	}

	// Proxmox corosync divergence
	env.Dirs["/etc/pve"] = []string{"corosync.conf"}
	env.Files["/proc/700/comm"] = "corosync\n"
	env.Files["/proc/700/stat"] = makeProcStat(700, "corosync", 1, 1000)
	env.Files["/etc/pve/corosync.conf"] = "totem { config_version: 5 }\n"
	env.Files["/etc/corosync/corosync.conf"] = "totem { config_version: 4 }\n"
	env.ModTimes["/etc/pve/corosync.conf"] = time.Unix(bootUnix+500, 0)

	findings, _ := CheckConfigDrift(env, InspectHost(env))

	expectedIDs := []string{
		"DRIFT-004",  // keepalived unreloaded config
		"DRIFT-004B", // keepalived missing vrrp_script
		"DRIFT-005",  // docker storage-driver mismatch
		"DRIFT-006",  // postgres live port vs disk port
		"DRIFT-006B", // postgres config edited since postmaster start
		"DRIFT-006C", // postgres shared_buffers > 80% RAM
		"DRIFT-007",  // corosync divergence
		"DRIFT-007B", // corosync unreloaded
		"DRIFT-008",  // dockerd running (deleted) binary
	}
	for _, id := range expectedIDs {
		if !hasFindingID(findings, id) {
			t.Errorf("expected finding %s, got findings: %+v", id, findings)
		}
	}

	// Verify DRIFT-005 severity is CRITICAL for storage-driver drift
	for _, f := range findings {
		if f.ID == "DRIFT-005" && f.Severity != model.SeverityCritical {
			t.Errorf("expected DRIFT-005 to be CRITICAL for storage-driver change, got %s", f.Severity)
		}
	}
}
