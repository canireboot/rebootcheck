# CI Maintenance Guide — `canireboot/rebootcheck`

This guide explains how to run, diagnose, and evolve the CI checks for `canireboot/rebootcheck` without introducing false positives or breaking zero-dependency constraints.

---

## 1. Local Validation Commands

Run the exact same checks locally before pushing:

```bash
# Fast static checks, AST architectural guardrails, README sync contract, and shell syntax (~4.6s)
make check-static

# Full unit, property, and race-detector test suite (~8s warm)
make test

# Bounded Ceph parser fuzz check (~5s)
go test -run='^$' -fuzz=FuzzParseClusterStatus -fuzztime=5s ./internal/checks/ceph

# Full CI gate locally (static + race tests + amd64/arm64 static release build)
make ci
```

---

## 2. CI Pipeline Structure (`.github/workflows/ci.yml`)

Three independent jobs run in parallel on every push to `main` and every pull request:

1. **`static-and-contracts`** (`make check-static`):
   - `gofmt -l .` formatting check.
   - `go.mod` zero-dependency check (`grep -q '^require' go.mod`).
   - `sh -n scripts/install.sh` POSIX shell syntax validation.
   - `go vet ./...`.
   - `TestArchitecturalSysEnvIsolation`: AST check verifying `internal/checks/**` routes all host inspection through `internal/sys.Env`.
   - `TestArchitecturalReadOnlyCommands`: AST check verifying `env.RunCmd` never invokes mutating commands or `netplan status`/`apply`/`generate`/`try`.
   - `TestRepositoryPublicContracts`: validates canonical `github.com/canireboot/rebootcheck` module/installer paths, `README.md` sync marker blocks (`sync:exit-codes`, `sync:ansible-play`, `sync:distros`), forbidden stale claims, and version parity across `Makefile`, `cmd/rebootcheck/main.go`, and `internal/checks/registry.go`.
2. **`test-race`**:
   - `go test -v -race -count=1 ./...` covering all unit, property, contract, and output stratification tests.
   - Bounded 5-second `FuzzParseClusterStatus` run.
3. **`build-release`**:
   - `make build && make release` verifying static `CGO_ENABLED=0` `linux/amd64` and `linux/arm64` compilation and `SHA256SUMS` generation.

### Scheduled Real-Daemon Sandbox Regression (`.github/workflows/sandbox-e2e.yml`)

Runs weekly (`cron: "0 4 * * 1"`) and on manual `workflow_dispatch` with three parallel Docker E2E jobs:
- `debian-daemon-e2e`: `./scripts/sandbox-e2e.sh` (12 real-daemon suites on Debian 12)
- `multi-distro-e2e`: `./scripts/sandbox-distros.sh` (Rocky Linux 9, openSUSE Leap 15.6, Arch Linux)
- `ubuntu-debian-recovery-e2e`: `./scripts/sandbox-ubuntu-debian-verify.sh` (non-root skipped-check escalation & recovery)

---

## 3. Troubleshooting Common Failures

- **`TestArchitecturalSysEnvIsolation` fails**:
  - Cause: A non-test file in `internal/checks/**` imported `os/exec` or `syscall`, or called `os.ReadFile`/`os.Stat`/`filepath.Glob`/etc. directly.
  - Fix: Route the read through `internal/sys.Env` (extending the interface + `RealEnv` + `MockEnv` if a new read-only primitive is genuinely needed).
- **`TestArchitecturalReadOnlyCommands` fails**:
  - Cause: An `env.RunCmd(...)` call passes a banned mutating binary or subcommand (e.g., `systemctl restart`, `netplan status`, `ceph osd set`).
  - Fix: Replace with a strictly read-only inspection command (e.g., `netplan get`, `systemctl show`, `ceph -s`).
- **`TestRepositoryPublicContracts` fails on version mismatch**:
  - Cause: Bumped `VERSION` in `Makefile` without updating `cmd/rebootcheck/main.go` and `internal/checks/registry.go` (or vice versa).
  - Fix: Keep all three version constants identical on release bumps.
- **`TestRepositoryPublicContracts` fails on `README.md`**:
  - Cause: Removed/renamed `<!-- sync:* -->` markers or reintroduced a banned stale/unsafe claim (`under 200ms`, `2.5 MB`, `ansible.builtin.reboot`, `failed_when: preflight.rc == 2`).
  - Fix: Keep the marker blocks intact so downstream `canireboot/canireboot-website` auto-sync succeeds.
- **`TestAllChecksSuppressPassWhenSkipped` fails**:
  - Cause: A check module returned a `SeverityPass` (`*-000`) finding even though `len(skipped) > 0`.
  - Fix: Guard `*-000` emission with `if len(findings) == 0 && len(skipped) == 0`.

---

## 4. Evolution Principles

- **Zero external dependencies (`ADR-001`)**: Keep all CI checks using Go stdlib (`go/parser`, `go/ast`, `testing`) and standard POSIX tools (`gofmt`, `go vet`, `sh`).
- **Adding new checks**: New check modules registered in `AllChecks()` are automatically covered by `TestArchitecturalSysEnvIsolation`, `TestArchitecturalReadOnlyCommands`, and `TestAllChecksSuppressPassWhenSkipped`.
- **Adding new CLI subcommands or flags**: Add exit-code `3` negative tests (unknown flags, invalid enum values, unexpected positional args) in `cmd/rebootcheck/main_test.go`.
- **Updating `README.md` sync contracts**: Update `TestRepositoryPublicContracts` and `canireboot-website/scripts/sync-from-cli.js` together when intentionally changing marker schemas.
