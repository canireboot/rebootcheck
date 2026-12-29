# Historical Bug Analysis — `canireboot/rebootcheck`

This document records every unique historical bug, regression, and CI/production failure identified across the full Git history (`8b71ab3..c4c6a16`), GitHub Actions runs, and Architecture Decision Records (`ADR-001` through `ADR-012`) for `canireboot/rebootcheck`.

## Scope & Methodology

- **Reviewed sources**: All commits and full diffs in `canireboot/rebootcheck`, GitHub Actions run history across `canireboot/rebootcheck` and downstream `canireboot/canireboot-website` (`sync-from-cli.yml`), and engineering ADRs (`ADR-003`, `ADR-004`, `ADR-011`, `ADR-012`).
- **Counting discipline**: Counted distinct failure incidents rather than commits (e.g., commit `c07f2fa` fixed three independent defects, counted separately as `RC-01`, `RC-02`, and `RC-03`; multi-file fixes for the same defect such as `RC-01` across scoring, check modules, and renderers are deduplicated into one incident).
- **Total unique historical incidents**: **10** (`RC-01` through `RC-10`).

---

## Detailed Incident Breakdown

### RC-01 — False `SAFE` Verdict on Incomplete / Skipped Required Checks (`c07f2fa`)
- **Root cause**: `ComputeSummary` ignored `skipped_checks`, individual checks (`fstab.go`, `storage.go`, `systemd.go`, `network.go`, `sshd.go`) either failed to record `SkippedItem` on missing privileges / D-Bus failures or still emitted `*-000` `PASS` findings when skipped items were present, and Text/Markdown renderers omitted skipped sections (or printed a green `"No blocking issues or warnings detected."` banner).
- **Why existing checks failed**: Pre-`v0.1.1` unit tests only tested root mocks with healthy or explicit-failure commands; no scoring invariant prohibited `SAFE` when `len(skipped) > 0`, and no cross-check invariant forbade `SeverityPass` alongside `SkippedItem`.
- **Simplest structural prevention**:
  1. Property-based scoring & renderer invariant test (`TestComputeSummaryWithSkipsInvariants` in `internal/checks/invariants_test.go`) testing 300 randomized combinations across findings and skipped checks.
  2. Cross-module invariant test (`TestAllChecksSuppressPassWhenSkipped`) sweeping every check in `AllChecks()` under degraded/non-root environments to forbid `SeverityPass` when `len(skipped) > 0`.
  3. Existing scenario tests (`TestIncompleteRequiredChecksProhibitSafe`).
- **Shared risk**: Applies to every new check module added to `AllChecks()` in the future; automatically covered by `TestAllChecksSuppressPassWhenSkipped`.

### RC-02 — Invalid CLI Flags & Unexpected Positional Args Returned Exit `0` (`SAFE`) Instead of Exit `3` (`c07f2fa`)
- **Root cause**: Unknown `--category` values ran zero checks and returned `SAFE` (exit `0`), typos in subcommands (`verfy`) fell through to default `check`, and invalid `verify --format` silently fell back to text output.
- **Why existing checks failed**: No CLI entrypoint tests existed in `cmd/rebootcheck/` prior to `c07f2fa`.
- **Shared risk discovered during analysis**: `runSnapshot` in `cmd/rebootcheck/main.go` still silently ignored unexpected positional arguments (e.g., `rebootcheck snapshot foo.json` wrote `pre-reboot.json` and exited `0`). Fixed in `cmd/rebootcheck/main.go` to exit `3` and locked with `TestSnapshotRejectsUnexpectedArgsWithExit3`.
- **Simplest structural prevention**: Black-box CLI exit-code contract tests in `cmd/rebootcheck/main_test.go`.

### RC-03 — Single-Line Ceph `pgs:` Output Silently Ignored (`c07f2fa`)
- **Root cause**: `ParseClusterStatus` in `internal/checks/ceph/ceph.go` skipped lines beginning with `pgs:` (`strings.HasPrefix(low, "pgs:")`) and used `FindStringSubmatch` (first match only) rather than `FindAllStringSubmatch`. Modern Ceph `ceph -s` single-line output (`pgs: 126 active+clean, 2 stale+inactive`) was completely dropped, causing False `SAFE`.
- **Why existing checks failed**: Original Ceph unit tests (`ceph_test.go`) only used multi-line `pgs:` fixtures.
- **Simplest structural prevention**: Table-driven multi-format tests (`TestParseClusterStatusPGFormats`) plus Go native fuzz testing (`FuzzParseClusterStatus`, 5s in CI) in `internal/checks/ceph/ceph_test.go`.
- **Shared risk**: Any line-based CLI parser (`pvecm`, `ceph`, `zpool`) can silently drop multi-value single-line formats; fuzzing and multi-format table tests cover the parser contract directly.

### RC-04 — Stale Claims (`under 200ms`) & Missing Sync Markers in `README.md` Broke Downstream Auto-Sync CI (`197ead0`, GH Run `51910685460`)
- **Root cause**: `README.md` retained the unverified timing claim `under 200ms` and lacked `<!-- sync:exit-codes -->`, `<!-- sync:ansible-play -->`, and `<!-- sync:distros -->` markers, causing downstream `canireboot/canireboot-website` scheduled workflow run `51910685460` (`2026-12-26T06:41:47Z`) to fail with `Refusing sync: forbidden stale/unsafe pattern /under 200ms/i found in README.md`.
- **Why existing checks failed**: `rebootcheck` CI had zero verification of `README.md` public contracts or sync markers.
- **Simplest structural prevention**: Contract test `TestRepositoryPublicContracts` in `internal/checks/architecture_test.go`, executed in the fast `static-and-contracts` CI job (`make check-static`).
- **Shared risk**: Also validates version consistency across `Makefile`, `cmd/rebootcheck/main.go`, and `internal/checks/registry.go`, plus `go.mod` zero-dependency policy.

### RC-05 — Stale Repository / Module Path (`reload2027/rebootcheck`) Across Go, Docs & Installer (`e17ab7a`)
- **Root cause**: Migrating the repository from `reload2027/rebootcheck` to `canireboot/rebootcheck` left legacy URLs in `go.mod`, `README.md`, and `scripts/install.sh` (`REBOOTCHECK_REPO`).
- **Why existing checks failed**: Go compilation catches mismatched internal import paths only after `go.mod` changes, but does not inspect `README.md` or `scripts/install.sh`.
- **Simplest structural prevention**: `TestRepositoryPublicContracts` verifies canonical module path in `go.mod`, zero `reload2027` references in `README.md` and `scripts/install.sh`, and `sh -n scripts/install.sh` POSIX syntax validation.

### RC-06 — `nginx -T` Exits 1 on Missing SSL Cert, Hiding `DRIFT-003` (`ADR-004`)
- **Root cause**: When an SSL certificate referenced in nginx config is deleted on disk while nginx workers are still running, `nginx -T` exits `1` without printing the config dump. Without a direct-file fallback (`/etc/nginx/nginx.conf`, `conf.d/*.conf`, `sites-enabled/*`), `DRIFT-003` was silently missed.
- **Why existing checks failed**: Existing `TestNginxAndHAProxyDriftAndZeroFalsePositiveReload` only mocked `nginx -T` returning exit `0` with stdout populated.
- **Simplest structural prevention**: Focused behavioral test `TestNginxConfigFallbackWhenNginxTExitsNonZero` in `internal/checks/invariants_test.go` verifying both the exit-1 fallback (`DRIFT-003` fires) and healthy certs on disk (zero false positives).

### RC-07 — `netplan status` Failed Without D-Bus / Missed Invalid YAML, and Read-Only Command Boundary (`ADR-004`, `ADR-002`)
- **Root cause**: `netplan status` requires systemd/D-Bus and does not strictly validate YAML syntax; mutating subcommands (`netplan apply` / `generate` / `try`) violate the 100% read-only guarantee.
- **Why existing checks failed**: No unit test exercised `NET-006` (`netplan get`), and no static check prevented mutating or D-Bus-broken commands from being passed to `env.RunCmd`.
- **Simplest structural prevention**:
  1. Go AST architectural check `TestArchitecturalReadOnlyCommands` (`go/parser` + `go/ast`) scanning every `RunCmd(...)` call across `internal/checks/**` to forbid mutating commands and `netplan status`/`apply`/`generate`/`try`, paired with `TestArchitecturalSysEnvIsolation` forbidding direct `os.*`/`os/exec` calls.
  2. Unit test `TestNetplanReadOnlyValidationViaNetplanGet` in `internal/checks/invariants_test.go`.
- **Shared risk**: Automatically protects all future check modules against accidental host-mutating commands or `sys.Env` bypasses.

### RC-08 — Go `flag` Silently Ignored Flags Placed After Positional Arguments in `verify` (`ADR-004`)
- **Root cause**: Go's stdlib `flag.FlagSet` stops flag parsing at the first non-flag argument, so `rebootcheck verify /tmp/pre.json --format json` ignored `--format json`.
- **Why existing checks failed**: Only discovered during real Docker sandbox E2E testing (`scripts/sandbox-e2e.sh`).
- **Simplest structural prevention**: Dedicated unit tests for `reorderFlagsBeforeArgs` (`TestReorderFlagsBeforeArgs`) plus end-to-end `verify` trailing-flag tests in `cmd/rebootcheck/main_test.go`.

### RC-09 — Minimal Linux Images Lacking `iproute2` (`ip`) Broke `DRIFT-002` Local IP Discovery (`ADR-004`)
- **Root cause**: Minimal containers/images (such as `rockylinux:9-minimal`) do not install `iproute2`. When `LookPath("ip")` failed, `DRIFT-002` had no live IPv4 list unless falling back to pure-Go `env.LocalIPv4s()`.
- **Why existing checks failed**: `MockEnv.LocalIPv4s()` was stubbed to always return `os.ErrNotExist`, and `TestNetworkAndFirewallDrift` always populated `env.Binaries["ip"]`.
- **Simplest structural prevention**: Added `MockEnv.LocalIPs` in `internal/sys/mock.go` and `TestNetworkDriftFallbackWithoutIproute2` in `internal/checks/invariants_test.go`.

### RC-10 — Naive Daemon `mtime` vs PID Start Time Caused Reload False Positives & Child-PID False Negatives (`ADR-003`)
- **Root cause**: Comparing config `mtime` against master PID start time caused false positives after `nginx -s reload` (master PID stays old while new workers spawn) and false negatives on `sshd`/`postgres` when short-lived connection child PIDs masked stale master processes.
- **Why existing checks failed**: Lifecycle-specific PID handling had to be modeled explicitly in `services/sshd.go`, `services/nginx.go`, and `services/postgresql.go`.
- **Simplest structural prevention**: Lifecycle-specific regression tests (`TestSSHDPortDriftAndChildPIDHandling`, `TestNginxAndHAProxyDriftAndZeroFalsePositiveReload` in `internal/checks/drift_test.go`).
