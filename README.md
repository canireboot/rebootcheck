# RebootCheck

**Pre-reboot risk assessment for Linux servers & Proxmox VE hosts.**  
Catch boot blockers, broken `/etc/fstab` entries, missing initramfs images, degraded RAID/ZFS pools, SSH lockouts, and Proxmox cluster quorum loss **before** you type `sudo reboot`.

> Strictly read-only · Single static Go binary · Zero dependencies · MIT Licensed

---

## Why RebootCheck?

Most Linux reboots succeed — until the one at 2:00 AM that drops a remote host into emergency mode, breaks a 2-node Proxmox cluster quorum, forgets a manually started `systemd` service, or triggers a Ceph rebalance storm.

**RebootCheck** is a deterministic, zero-dependency preflight engine that audits your Linux host in under 200ms and outputs:
- A **Verdict** (`SAFE`, `CAUTION`, `DO_NOT_REBOOT`) + **Risk Score (0–100)**
- Exact **Evidence** (offending file, line number, device, or service)
- Actionable **Remediation** commands
- Automation-friendly **Exit Codes** (`0` = safe, `1` = caution, `2` = do not reboot)
- **Pre/Post-Reboot Verification** (`snapshot` & `verify`) to prove every mount, service, listening port, VM, and container came back healthy.

---

## Quick Start

### Install (Linux amd64 / arm64, SHA-256 verified)
```bash
# Always inspect install scripts before running, or build from source below
curl -fsSL https://canireboot.com/install.sh | sh
sudo rebootcheck
```

### Build from source (zero third-party Go dependencies)
```bash
git clone https://github.com/canireboot/rebootcheck.git
cd rebootcheck
make build
sudo ./bin/rebootcheck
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

### 2. End-to-End Maintenance Safety (`snapshot` → `reboot` → `verify`)
```bash
# Step 1: Check risk before rebooting
sudo rebootcheck --strict

# Step 2: Capture healthy baseline (mounts, services, listening ports, Proxmox VMs/LXCs, Docker, IPs)
sudo rebootcheck snapshot -o /var/tmp/pre-reboot.json

# Step 3: Reboot host
sudo reboot

# Step 4: Verify everything recovered identically after boot
sudo rebootcheck verify /var/tmp/pre-reboot.json
```

### Exit Codes (Ansible / CI / Bash Ready)
| Code | Verdict | Meaning |
| :--- | :--- | :--- |
| `0` | `SAFE` | No blocking issues or warnings detected |
| `1` | `CAUTION` | Warnings, conditional risks, or incomplete evidence detected (hold for review) |
| `2` | `DO_NOT_REBOOT` | Critical boot blocker, quorum/MON loss, unsafe OSD stop, or failed post-reboot verify |
| `3` | `ERROR` | Invalid flags or runtime invocation failure |

### 3. Read-Only Ansible Fleet Classification Example (No Reboot Task)

This read-only play only classifies hosts so operators know which nodes to hold back—it never mutates state or reboots any server. Continuation is prevented on a proven blocker (`rc == 2`), an incomplete required check (`skipped_checks` non-empty or caution `rc == 1`), or a failed invocation (`rc == 3` or unparseable JSON):

```yaml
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

    - name: Report classification and hold back non-ready hosts
      ansible.builtin.assert:
        that:
          - reboot_classification == 'READY_FOR_PLANNED_WINDOW'
        success_msg: "{{ inventory_hostname }} classified READY_FOR_PLANNED_WINDOW (0 blockers, 0 skipped required checks)."
        fail_msg: >-
          HOLD {{ inventory_hostname }} [{{ reboot_classification }}]:
          rc={{ rc_raw.rc }},
          verdict={{ (rc_report.summary.verdict | default('UNAVAILABLE')) }},
          skipped={{ (rc_report.skipped_checks | default([]) | map(attribute='check_id') | list) }}
```

---

## What It Checks (Linux Core + Corosync + Proxmox VE + Ceph)

| Category | Module ID | Real-World Failure Modes Caught |
| :--- | :--- | :--- |
| **Config Drift** | `drift.config_runtime` | **Running vs on-disk drift**: live `sshd` port vs `sshd -T` mismatch, unapplied `netplan`/`interfaces`/`NetworkManager`/`ifcfg` static IPs, `firewalld` runtime vs `--permanent`, `nginx`/`HAProxy` deleted TLS certs & live-vs-disk port drift (reload-aware), `keepalived` unreloaded VIP config & missing `vrrp_script`, `dockerd` live `docker info` vs `daemon.json`, PostgreSQL/MySQL postmaster-level drift & oversized buffer pools, `/etc/pve/corosync.conf` divergence (`DRIFT-007`) & unreloaded `corosync.conf` (`DRIFT-007B`), critical daemons running `(deleted)` binaries |
| **Boot Ordering** | `ordering.boot_races` | `sshd` binding specific IP without `network-online.target`/`ip_nonlocal_bind`, disabled wait-online helpers, systemd `Before=`/`After=` ordering cycles, missing `ExecStart` binaries, lexical-boundary-safe NFS/CIFS/secondary mount races without `RequiresMountsFor=` (`ORD-003`), `/run/<app>` tmpfs without `RuntimeDirectory=`, `Requires=`/`Wants=` without `After=` parallel boot races, `@reboot` cron races, Docker empty `/etc/resolv.conf` |
| **Filesystem & Consumers** | `fs.fstab`, `fs.mounts`, `fs.space` | `/proc/self/mountinfo` escaped fields/mount-root/stacked mounts (`FS-016`), malformed `/etc/fstab` (`FS-001`), duplicate & systemd `.mount` override conflicts (`FS-002`), missing required local UUIDs (`FS-003`, crypttab- & alias-aware), network mount boot policy (`FS-005`), read-only degradation (`FS-006`), unpersisted mounts & source mismatches (`FS-007`/`FS-007B`), grouped Docker local bind & Proxmox LXC `mp<N>` consumer risks (`FS-015`), critical disk/inode exhaustion (`FS-009..011`), unpersisted swapfiles (`FS-013`), volatile `/dev/sd*` names (`FS-014`) |
| **Boot & Kernel** | `boot.kernel` | Installed `vmlinuz-*` missing matching `initrd`/`initramfs`, empty `grub.cfg`, broken `systemd-boot`/BLS loader entries (`BOOT-004B`), removed `/lib/modules/<running-kernel>`, stale `initramfs`/`grub.cfg`, pending SELinux `/.autorelabel`, distro reboot flags |
| **Storage** | `storage.raid_zfs` | Degraded `mdadm` arrays (`[U_]`), active RAID resync/recovery/reshape, ZFS `DEGRADED`/`FAULTED` pools, active ZFS scrub/resilver, `/etc/crypttab` LUKS volumes requiring interactive console passphrase |
| **Services** | `services.systemd` | Active `dpkg`/`apt`/`dnf`/`dnf5`/`yum`/`pacman`/`zypper` upgrades, failed systemd units, running services disabled on boot, competing web servers, invalid `daemon.json`/`nginx -t`/`haproxy -c`, custom units missing `[Install] WantedBy=`, pending `daemon-reload` |
| **Network & SSH** | `network.access` | Broken `sshd_config` (`sshd -t`), `ssh.service` disabled on boot, unapplied Proxmox/Debian `/etc/network/interfaces.new`, duplicate `iface` stanzas, read-only `netplan get`, unpersisted runtime `sysctl`, active manual `iptables` rules, `cloud-init` overwrites |
| **Corosync, Proxmox VE, Ceph & Containers** | `virt.proxmox_containers` | **Corosync**: weight-aware quorum prediction (`PVE-001`/`002`, `CORO-001`/`002`), voting weights (`CORO-003`), QDevice health & deciding-vote dual outcomes (`CORO-004`/`004B`), KNET redundant link failures (`CORO-005`), service health (`CORO-006`), dynamic/conflicting/inaccessible uncertainty (`CORO-007`). **Proxmox VE**: HA-managed vs unmanaged guests & `shutdown_policy` (`PVE-003`/`004`), boot order (`PVE-007`), LXC NFS bind mounts (`PVE-008`), HA Manager blockers (`PVE-009`). **Ceph**: `HEALTH_ERR` (`PVE-005`/`CEPH-001`), `noout` maintenance context (`PVE-006`/`CEPH-002`), independent MON quorum (`CEPH-003`), OSD/PG availability (`CEPH-004`), combined local `ceph osd ok-to-stop` (`CEPH-005`/`006`). **Containers**: Docker restart policies, Kubernetes `kubelet` |
| **Live Workloads** | `workload.live` | Active backups (`pg_dump`, `vzdump`, `borg`, `restic`, `rsync`, `rclone`, `dd`), running stateful databases, high uncommitted dirty/writeback memory pages, multiple active SSH login sessions |

---

## Roadmap: Infrastructure Change Risk Assessment Platform

RebootCheck is the open-source foundation of a broader **Infrastructure Change Risk Assessment** suite:

1. **Pre-Reboot Risk Assessment** *(Available now — Open Source, MIT)*
2. **Pre-Upgrade Risk Assessment** — Predict package, kernel, DKMS, and Proxmox VE major/minor upgrade breakages
3. **Pre-Node-Drain & Decommissioning** — Evaluate HA quorum, VM placement, and stateful dependency blast radius before taking a node offline
4. **Pre-Disk Replacement Impact** — Trace physical disk → RAID/ZFS vdev → LVM → mountpoints → running services
5. **Pre-Network Change Impact** — Simulate bridge, VLAN, bond, and firewall changes before `ifreload` or `netplan apply`
6. **Post-Maintenance Automated Verification** — Fleet-wide baseline diffing, synthetic business probes, and audit logs

---

## Security & Trust Model

- **100% read-only**: RebootCheck never edits `/etc/fstab`, never restarts services, never modifies storage, and never runs `reboot`.
- **Zero third-party dependencies**: Built purely on the Go standard library (`go.mod` has zero external modules) so any sysadmin can audit the entire codebase in minutes.
- **No telemetry**: Never phones home, never collects host metadata.

## License

MIT License. See [LICENSE](LICENSE).
