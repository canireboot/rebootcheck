# AGENTS.md — Engineering Guidelines for `canireboot/rebootcheck`

This repository contains **`rebootcheck`**, the open-source MIT CLI for **CanIReboot** (`https://canireboot.com`). Read these guardrails before editing code or documentation.

---

## 1. Repository Layout

```text
cmd/rebootcheck/           # CLI entrypoint (check, snapshot, verify, list-checks, version), flags & exit codes 0/1/2/3
internal/
├── model/                 # Report, Finding, SkippedCheck, Severity weights (CRITICAL=45, HIGH=25, WARN=10)
├── sys/                   # Host abstraction: RealEnv (100% read-only) & MockEnv (deterministic test harness)
├── checks/
│   ├── registry.go        # 11-module orchestrator, host auto-detection, ComputeSummaryWithSkips (fail-closed)
│   ├── common/            # Generic Linux chassis (boot, fstab, mountinfo, storage, systemd, ordering, network, workload)
│   ├── services/          # One file per daemon (sshd, nginx, haproxy, keepalived, docker, postgresql, mysql, kubernetes, deleted_binaries)
│   ├── distros/           # /etc/os-release profiles (debian, rhel, suse, arch, proxmox)
│   ├── corosync/          # Independent peer module (weight-aware quorum, QDevice CORO-004B, KNET, CORO-007, DRIFT-007B)
│   ├── proxmox/           # Independent peer module (/etc/pve drift, VM/LXC onboot/order/bind-mounts, HA PVE-009)
│   └── ceph/              # Independent peer module (HEALTH_ERR, noout, MON quorum CEPH-003, combined ok-to-stop CEPH-005/006)
├── output/                # Stratified text, JSON, and Markdown renderers
└── snapshot/              # Pre/post-reboot snapshot & verify diffing (boot_id, backing mounts, services, ports, guests)
scripts/                   # Reference install.sh + real-daemon Docker E2E sandboxes
```

---

## 2. Non-Negotiable Engineering Guardrails

1. **Zero Third-Party Go Dependencies**: Keep `go.mod` on Go 1.24 stdlib with zero `require` directives (`CGO_ENABLED=0` static binaries for `linux/amd64` and `linux/arm64`). CI enforces this.
2. **100% Read-Only `check` Mode**: All filesystem, `/proc`, symlink, IP, and subprocess reads inside `internal/checks/` MUST go through `internal/sys.Env`. Never mutate host state, restart services, set Ceph flags, run `netplan generate/apply` (use read-only `netplan get`), or invoke `reboot`.
3. **Host-Aware Output Stratification**: Pure Linux hosts must see zero Proxmox/PVE mentions in findings, headers, or tips. Proxmox VE hosts pin cluster/hypervisor findings above the Linux chassis.
4. **Zero-False-Positive & Fail-Closed Discipline**:
   - Prefer semantic live-vs-disk diffs for `HIGH`/`CRITICAL` drift and respect daemon reload lifecycles (`nginx`/`haproxy` newest worker vs `sshd`/`postgresql` master PID).
   - Never return `SAFE` (exit `0`) when required checks were skipped (`skipped_checks` non-empty always escalates to `CAUTION` and suppresses `*-000` PASS summaries).
   - Exit codes: `0` = `SAFE`, `1` = `CAUTION` (`2` with `--strict`), `2` = `DO_NOT_REBOOT` or failed `verify`, `3` = invalid flag/category/format or runtime error.
5. **Preserve `README.md` Sync Markers**:
   - `README.md` contains canonical blocks consumed by the official website (`<!-- sync:exit-codes:start/end -->`, `<!-- sync:ansible-play:start/end -->`, `<!-- sync:distros:start/end -->`).
   - Do not remove these markers, do not add mutating tasks (`ansible.builtin.reboot`) to the introductory Ansible play, and do not reintroduce unverified timing/size claims (such as `under 200ms` or `2.5 MB`).
6. **Public English Documentation**: Keep all code comments, tests, and docs in plain US English.

---

## 3. Verification Gates Before Pushing

```bash
gofmt -l .
go vet ./...
go test -v -race -count=1 ./...
make build && make release
```

Optional Docker sandbox E2E suites (when Docker is available):

```bash
./scripts/sandbox-e2e.sh
./scripts/sandbox-distros.sh
./scripts/sandbox-ubuntu-debian-verify.sh
```
