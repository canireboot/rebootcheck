# CanIReboot (`rebootcheck`)

**Open-source pre-reboot risk assessment and post-reboot verification CLI for Linux servers and Proxmox VE hosts.**  
Catch broken `/etc/fstab` entries, missing initramfs images, degraded RAID/ZFS pools, SSH lockout risks, live service config drift, and potential Proxmox/Corosync/Ceph quorum loss **before** you run `sudo reboot` — then compare mounts, services, ports, and guests against a saved baseline after startup.

> Read-only checks · Single Go binary (Go 1.24 stdlib, zero third-party Go modules) · No CLI telemetry · MIT Licensed

[Official Website](https://canireboot.com/) · [Proxmox VE Checklist](https://canireboot.com/proxmox) · [Rule catalog](https://canireboot.com/checks) · [Releases](https://github.com/canireboot/rebootcheck/releases)

---

## Why CanIReboot (`rebootcheck`)?

Before planned maintenance, administrators need clear answers to two questions:
- **Before shutdown:** What could break if I reboot this host?
- **After startup:** What failed to come back?

**`rebootcheck`** is a deterministic, zero-dependency Go CLI (Go 1.24 stdlib, `CGO_ENABLED=0`) that inspects your host read-only and outputs:
- A **Verdict** (`SAFE`, `CAUTION`, `DO_NOT_REBOOT`) + **Risk Score (0–100)**
- Exact **Evidence** (offending file, device, unit, or command output) and any **Skipped Checks** (`skipped_checks`)
- Actionable **Remediation** guidance
- Automation-friendly **Exit Codes** (`0` = safe, `1` = caution, `2` = do not reboot or `--strict` caution / failed verify, `3` = invocation error)
- **Pre/Post-Reboot Verification** (`snapshot` & `verify`) to compare mounts, backing filesystems, systemd services, listening ports, addresses, VMs/LXCs, and containers after boot.

---

## Quick Start

### 1. Install the static binary (`linux/amd64` / `linux/arm64`, SHA-256 verified)

Always inspect the [install script](https://canireboot.com/install.sh) or download a release binary directly from [GitHub Releases](https://github.com/canireboot/rebootcheck/releases):

```bash
curl -fsSL https://canireboot.com/install.sh | sh
```

### 2. Run a read-only pre-reboot check

`rebootcheck` runs without root for basic checks, while `sudo` unlocks read-only inspection of root-restricted files and system utilities (`sshd -t`, `ss -tlnp`, `/etc/crypttab`, `pvecm`, `ceph`, `zpool`):

```bash
sudo rebootcheck
```

### Build from source (Go 1.24+, zero third-party Go dependencies)

```bash
git clone https://github.com/canireboot/rebootcheck.git
cd rebootcheck
make build
```

```bash
sudo ./bin/rebootcheck
```

Or install directly with Go 1.24+:

```bash
go install github.com/canireboot/rebootcheck/cmd/rebootcheck@latest
sudo "$(go env GOPATH)/bin/rebootcheck"
```

---

## Usage

### 1. Run a Pre-Reboot Risk Assessment

```bash
sudo rebootcheck
```

Filter to actionable issues only, or export JSON/Markdown for Ansible, CI, or change tickets:

```bash
sudo rebootcheck --only-issues
sudo rebootcheck --format json | jq '.summary'
sudo rebootcheck --format markdown > change-ticket.md
sudo rebootcheck --category drift,ordering,virtualization
```

Incomplete required probes, including unrecognized cluster status, incomplete guest lists, and command deadlines or truncation, can raise `CAUTION`. Review skipped checks and warnings. A configured Ceph cluster needs separate monitor, placement group and local OSD evidence. The combined OSD stop query tests immediate availability and cannot establish long-term redundancy. Docker restart policies `no` and `on-failure` do not start a container on a daemon restart.

### 2. End-to-End Maintenance Safety (`check` → `snapshot` → `reboot` → `verify`)

```bash
# Step 1: Review pre-reboot findings and any skipped checks
sudo rebootcheck

# Step 2: Save a local JSON baseline (mounts, services, ports, addresses, VMs/LXCs, containers)
sudo rebootcheck snapshot -o /var/tmp/pre.json

# Step 3: Reboot when you decide it is safe (rebootcheck never reboots hosts)
sudo reboot

# Step 4: After startup has settled, compare live state against the baseline
sudo rebootcheck verify /var/tmp/pre.json
```

A successful `snapshot` exit confirms that the file was written. Review stderr and the optional JSON `collection_errors` array before proceeding. If either inventory reports collection errors or the hostname changed, `verify` sets `incomplete`, reports the reasons, and exits 2. Missing or malformed snapshot metadata and unsupported schemas exit 3. Old snapshots cannot identify previously silent collection errors. When PID 1 identifies a different init system and no systemd runtime is present, the snapshot records `non_systemd_init` and verification explicitly excludes systemd services. A change of service manager makes the comparison incomplete. Compare the boot IDs separately when a reboot must be proven. A same-boot comparison can still pass.

Follow `verify` with your application's own health checks: a listening port alone cannot prove whether a database query, replication stream, or HTTP transaction succeeds.

### Exit Codes (Ansible / CI / Bash Ready)

<!-- sync:exit-codes:start -->
| Code | Verdict | Meaning |
| :--- | :--- | :--- |
| `0` | `SAFE` | No warnings, blockers, or skipped required checks detected (or post-reboot `verify` passed). Incomplete evidence never returns `SAFE`. |
| `1` | `CAUTION` | Warnings, conditional risks (such as `CORO-004B`), or skipped required checks (`skipped_checks` / `summary.skipped`) detected. Hold for review before rebooting. |
| `2` | `DO_NOT_REBOOT` | Critical boot blocker, quorum/MON loss, unsafe OSD stop, failed post-reboot `verify`, or any `CAUTION` when `--strict` is enabled. |
| `3` | `ERROR` | Invocation failure: invalid CLI flags, unknown `--category` or `--format`, unexpected arguments, unreadable snapshot file, or output encoding error. Never treat exit 3 as safe. |
<!-- sync:exit-codes:end -->

### 3. Read-Only Ansible Fleet Classification Example (No Reboot Task)

This read-only play only classifies hosts so operators know which nodes to hold back—it never mutates Ceph flags or reboots any server. Continuation is prevented on a proven blocker (`rc == 2`), an incomplete required check (`skipped_checks` non-empty or caution `rc == 1`), or a failed invocation (`rc == 3` or unparseable JSON):

<!-- sync:ansible-play:start -->
```yaml
# Read-only fleet classification (never reboots or mutates Ceph flags)
- name: Classify fleet reboot readiness (read-only)
  hosts: linux_and_proxmox_fleet
  gather_facts: false
  become: true
  tasks:
    - name: Run rebootcheck in read-only JSON mode
      ansible.builtin.command: rebootcheck --format json
      register: rc_raw
      changed_when: false
      failed_when: false

    - name: Parse structured JSON report safely
      ansible.builtin.set_fact:
        rc_report: "{{ rc_raw.stdout | from_json }}"
      when: rc_raw.rc in [0, 1, 2] and (rc_raw.stdout | trim | length > 0)

    - name: Classify host outcome without taking mutating action
      ansible.builtin.set_fact:
        reboot_classification: >-
          {% if rc_raw.rc not in [0, 1, 2] or rc_report is not defined -%}
            HOLD_INVOCATION_FAILED
          {%- elif rc_raw.rc == 2 or rc_report.summary.verdict == 'DO_NOT_REBOOT' -%}
            HOLD_BLOCKER
          {%- elif (rc_report.skipped_checks | default([]) | length) > 0 -%}
            HOLD_INCOMPLETE_EVIDENCE
          {%- elif rc_raw.rc == 1 or rc_report.summary.verdict == 'CAUTION' -%}
            HOLD_CAUTION_REVIEW
          {%- else -%}
            READY_FOR_PLANNED_WINDOW
          {%- endif %}

    - name: Hold back non-ready hosts before any manual or gated maintenance
      ansible.builtin.assert:
        that:
          - reboot_classification == 'READY_FOR_PLANNED_WINDOW'
        fail_msg: >-
          HOLD {{ inventory_hostname }} [{{ reboot_classification }}]:
          rc={{ rc_raw.rc }},
          verdict={{ (rc_report.summary.verdict | default('UNAVAILABLE')) }},
          skipped={{ (rc_report.skipped_checks | default([]) | map(attribute='check_id') | list) }}
```
<!-- sync:ansible-play:end -->

---

## Supported Platforms

<!-- sync:distros:start -->
Debian, Ubuntu, Proxmox VE, RHEL, Rocky Linux, AlmaLinux, Fedora, openSUSE/SLES, and Arch Linux (`linux/amd64` and `linux/arm64`).
<!-- sync:distros:end -->

On pure Linux hosts, Proxmox checks stay silent. On Proxmox VE nodes, cluster and hypervisor checks are pinned above the underlying Linux chassis findings.

---

## What It Checks (11 Modules · 113 Rules)

Counts reflect this source revision. The [searchable rule catalog](https://canireboot.com/checks) lists release availability and links to the source for each rule.

| Category | Module ID | Real-World Failure Modes Caught |
| :--- | :--- | :--- |
| **Config Drift** | `drift.config_runtime` | **Running vs on-disk drift**: live `sshd` port vs `sshd -T` mismatch, unapplied `netplan`/`interfaces`/`NetworkManager`/`ifcfg` static IPs, `firewalld` runtime vs `--permanent`, `nginx`/`HAProxy` deleted TLS certs & live-vs-disk port drift (reload-aware), `keepalived` unreloaded VIP config & missing `vrrp_script`, `dockerd` live `docker info` vs `daemon.json`, PostgreSQL/MySQL postmaster-level drift & oversized buffer pools, `/etc/pve/corosync.conf` divergence (`DRIFT-007`) & unreloaded `corosync.conf` (`DRIFT-007B`), critical daemons running `(deleted)` binaries |
| **Boot Ordering** | `ordering.boot_races` | `sshd` binding specific IP without `network-online.target`/`ip_nonlocal_bind`, disabled wait-online helpers, systemd `Before=`/`After=` ordering cycles, missing `ExecStart` binaries, lexical-boundary-safe NFS/CIFS/secondary mount races without `RequiresMountsFor=` (`ORD-003`), `/run/<app>` tmpfs without `RuntimeDirectory=`, `Requires=`/`Wants=` without `After=` parallel boot races, `@reboot` cron races, Docker empty `/etc/resolv.conf` |
| **Filesystem & Consumers** | `fs.fstab`, `fs.mounts`, `fs.space` | `/proc/self/mountinfo` escaped fields/mount-root/stacked mounts (`FS-016`), malformed `/etc/fstab` (`FS-001`), duplicate & systemd `.mount` override conflicts (`FS-002`), missing required local UUIDs (`FS-003`, crypttab- & alias-aware), network mount boot policy (`FS-005`), read-only degradation (`FS-006`), unpersisted mounts & source mismatches (`FS-007`/`FS-007B`), grouped Docker local bind & Proxmox LXC `mp<N>` consumer risks (`FS-015`), critical disk/inode exhaustion (`FS-009..011`), unpersisted swapfiles (`FS-013`), volatile `/dev/sd*` names (`FS-014`) |
| **Boot & Kernel** | `boot.kernel` | Installed `vmlinuz-*` missing matching `initrd`/`initramfs`, empty `grub.cfg`, broken `systemd-boot`/BLS loader entries (`BOOT-004B`), removed `/lib/modules/<running-kernel>`, stale `initramfs`/`grub.cfg`, pending SELinux `/.autorelabel`, distro reboot flags |
| **Storage** | `storage.raid_zfs` | Degraded `mdadm` arrays (`[U_]`), active RAID resync/recovery/reshape, ZFS `DEGRADED`/`FAULTED` pools, active ZFS scrub/resilver, `/etc/crypttab` LUKS volumes requiring interactive console passphrase |
| **Services** | `services.systemd` | Active `dpkg`/`apt`/`dnf`/`dnf5`/`yum`/`pacman`/`zypper` upgrades, failed systemd units, running services disabled on boot, inactive daemons still enabled at boot ([`SVC-009`](https://canireboot.com/checks#SVC-009)), competing web servers, invalid `daemon.json`/`nginx -t`/`haproxy -c`, custom units missing `[Install] WantedBy=`, pending `daemon-reload` |
| **Network & SSH** | `network.access` | Broken `sshd_config` (`sshd -t`), `ssh.service` disabled on boot, unapplied Proxmox/Debian `/etc/network/interfaces.new`, duplicate `iface` stanzas, read-only `netplan get`, unpersisted runtime `sysctl`, active manual `iptables` rules, `cloud-init` overwrites |
| **Corosync, Proxmox VE, Ceph & Containers** | `virt.proxmox_containers` | **Corosync**: weight-aware quorum prediction (`PVE-001`/`002`, `CORO-001`/`002`), voting weights (`CORO-003`), QDevice health & deciding-vote dual outcomes (`CORO-004`/`004B`), KNET redundant link failures (`CORO-005`), service health (`CORO-006`), dynamic/conflicting/inaccessible uncertainty (`CORO-007`). **Proxmox VE**: HA-managed vs unmanaged guests & `shutdown_policy` (`PVE-003`/`004`), boot order (`PVE-007`), LXC NFS bind mounts (`PVE-008`), HA Manager blockers (`PVE-009`). **Ceph**: `HEALTH_ERR` (`PVE-005`/`CEPH-001`), `noout` maintenance context (`PVE-006`/`CEPH-002`), independent MON quorum (`CEPH-003`), OSD/PG availability (`CEPH-004`), combined local `ceph osd ok-to-stop` (`CEPH-005`/`006`). **Containers**: Docker restart policies, Kubernetes `kubelet` |
| **Live Workloads** | `workload.live` | Active backups (`pg_dump`, `vzdump`, `borg`, `restic`, `rsync`, `rclone`, `dd`), running stateful databases, high uncommitted dirty/writeback memory pages, multiple active SSH login sessions |

---

## Practical Guides & Checklists

- [Proxmox VE Reboot Checklist for Quorum & Ceph](https://canireboot.com/proxmox)
- [Is it safe to reboot a Ceph host with `noout` set?](https://canireboot.com/guides/ceph-noout-ok-to-stop)
- [Can I reboot one node in a two-node Proxmox cluster with a QDevice?](https://canireboot.com/guides/proxmox-two-node-qdevice-reboot)
- [Why is Docker running with the wrong data after a reboot?](https://canireboot.com/guides/docker-nfs-missing-after-reboot)
- [Linux server pre-reboot checklist & post-boot verification](https://canireboot.com/guides/linux-pre-reboot-checklist)

---

## Roadmap: Infrastructure Change Risk Assessment Platform

`rebootcheck` is the open-source foundation of CanIReboot:

1. **Pre-Reboot Risk Assessment & Post-Reboot Verification** *(Available now — Open Source, MIT)*
2. **Pre-Upgrade Risk Assessment** *(Planned — not yet released)* — Analyze package, kernel, DKMS/ZFS, and Proxmox VE upgrade risks before package transactions
3. **Pre-Node-Drain & Decommissioning** *(Planned — not yet released)* — Evaluate HA quorum, VM placement, and stateful dependency blast radius before taking a node offline
4. **Pre-Disk Replacement Impact** *(Planned — not yet released)* — Trace physical disk → RAID/ZFS vdev → LVM → mountpoints → running services
5. **Pre-Network Change Impact** *(Planned — not yet released)* — Diff bridge, VLAN, bond, and firewall edits before applying
6. **Multi-Cluster Fleet View & Automated Verification** *(Planned — not yet released)* — Shared view of reboot risks and post-reboot verification across clusters

---

## Security & Trust Model

- **Read-only checks vs explicit writes**: `rebootcheck check` only reads host state and invokes installed read-only system utilities (such as `sshd -t`, `findmnt`, `pvecm`, `ceph`, or `zpool`) when available. It never edits configs, restarts services, sets Ceph flags, or runs `reboot`. The optional shell installer writes `/usr/local/bin/rebootcheck`, and `rebootcheck snapshot -o <path>` writes the local JSON file you specify.
- **Zero third-party Go dependencies**: Built purely on the Go 1.24 standard library (`go.mod` has zero `require` directives) so any administrator can inspect the codebase before running it.
- **No CLI telemetry**: Never phones home and never collects host metadata.

## License

MIT License. See [LICENSE](LICENSE).
