# Historical Bug Prevention Matrix — `canireboot/rebootcheck`

## Coverage Summary

| Metric | Value | Notes |
| :--- | :--- | :--- |
| **Total Unique Historical Incidents** | **10** | `RC-01` through `RC-10` (all commits, CI failures, and ADR-003/004 records) |
| **Baseline CI Prevention Coverage** | **5 / 10 (50.0%)** | `RC-01`, `RC-02`, `RC-03`, `RC-08`, `RC-10` already had unit tests in CI prior to hardening |
| **Newly Added Verified Coverage** | **+5 / 10 (+50.0%)** | `RC-04`, `RC-05`, `RC-06`, `RC-07`, `RC-09` (plus generalized AST/property/fuzz upgrades to `RC-01`, `RC-02`, `RC-03`, `RC-08`) |
| **Final Verified Prevention Coverage** | **10 / 10 (100.0%)** | Every incident verified to fail on buggy code/reconstruction and pass on fixed code |

---

## Incident Prevention Matrix

| Incident | Root Cause | Prevention Mechanism | Verification | Status |
| :--- | :--- | :--- | :--- | :--- |
| **RC-01**: False `SAFE` on skipped/incomplete checks (`c07f2fa`) | `ComputeSummary` ignored `skipped_checks`; modules emitted `*-000` `PASS` despite skips; renderers hid skips | **Property/Invariant + Unit Tests**: `TestComputeSummaryWithSkipsInvariants` (300 randomized cases + Text/Markdown renderer assertions), `TestAllChecksSuppressPassWhenSkipped` across `AllChecks()`, plus baseline `TestIncompleteRequiredChecksProhibitSafe` | Isolated worktree `e17ab7a`: `TestAllChecksSuppressPassWhenSkipped` failed (`services.systemd` emitted `SVC-000`, `drift.config_runtime` emitted `DRIFT-000` with skipped items); passes on HEAD | **Verified** *(Baseline + Hardened)* |
| **RC-02**: Invalid CLI flags/args returned exit `0` instead of `3` (`c07f2fa`) | Unvalidated `--category`, ignored positional args on `check`/`snapshot`, silent fallback on invalid `verify --format` | **CLI Contract Unit Tests**: `TestCheckRejectsInvalidCategoryWithExit3`, `TestCheckRejectsInvalidFormatAndUnexpectedArgsWithExit3`, `TestVerifyRejectsInvalidFormatWithExit3`, `TestSnapshotRejectsUnexpectedArgsWithExit3` (`cmd/rebootcheck/main_test.go`) | Isolated worktree `e17ab7a`: all 4 CLI contract tests failed (`--category not-a-real-category` exited `0` SAFE; `verfy` exited `1`; `verify --format bogus` exited `0`; `snapshot` extra arg exited `0`); passes on HEAD | **Verified** *(Baseline + Hardened)* |
| **RC-03**: Single-line Ceph `pgs:` output silently ignored (`c07f2fa`) | `ParseClusterStatus` skipped lines starting with `pgs:` and only read the first regex match | **Focused Unit + Fuzz Tests**: `TestParseClusterStatusPGFormats` (5 single/multi-line cases) + `FuzzParseClusterStatus` (5s in CI) in `internal/checks/ceph/ceph_test.go` | Isolated worktree `e17ab7a`: `TestParseClusterStatusPGFormats` failed (`InactivePGStates=[]`, `DegradedPGStates=[]`); passes on HEAD + 75,496 fuzz execs (0 panics) | **Verified** *(Baseline + Hardened)* |
| **RC-04**: `README.md` stale `under 200ms` & missing sync markers broke website auto-sync (`197ead0`, Run `51910685460`) | No contract validation of `README.md` sync blocks or forbidden claims in `rebootcheck` CI | **Public Contract Check**: `TestRepositoryPublicContracts` in `internal/checks/architecture_test.go` (`make check-static`) | Isolated worktree `c07f2fa` (exact commit that broke Run `51910685460`): failed with `forbidden stale/unsafe pattern "(?i)under 200ms"` and `missing sync marker block "exit-codes"`; passes on HEAD | **Verified** *(New)* |
| **RC-05**: Stale `reload2027/rebootcheck` module/repo paths (`e17ab7a`) | Legacy org name remained in `go.mod`, `README.md`, and `scripts/install.sh` | **Public Contract + Shell Syntax Check**: `TestRepositoryPublicContracts` + `sh -n scripts/install.sh` (`make check-static`) | Isolated worktree `8b71ab3`: failed on `go.mod` module path and `reload2027/rebootcheck` in `README.md`/`scripts/install.sh`; passes on HEAD | **Verified** *(New)* |
| **RC-06**: `nginx -T` exit `1` on missing SSL cert hid `DRIFT-003` (`ADR-004`) | Relying solely on `nginx -T` stdout failed when a missing cert aborted `nginx -T` | **Focused Unit Test**: `TestNginxConfigFallbackWhenNginxTExitsNonZero` (`internal/checks/invariants_test.go`) | Faithful reconstruction in isolated HEAD worktree (disabling direct `/etc/nginx` fallback): failed (`expected DRIFT-003, got DRIFT-000`); passes on HEAD (including clean-cert non-FP check) | **Verified** *(New)* |
| **RC-07**: `netplan status` failed without D-Bus & read-only command boundary (`ADR-004`, `ADR-002`) | `netplan status` needed D-Bus and skipped YAML validation; no guard against mutating commands | **Go AST Architectural Constraint + Unit Test**: `TestArchitecturalReadOnlyCommands` + `TestArchitecturalSysEnvIsolation` (`go/parser` + `go/ast`) + `TestNetplanReadOnlyValidationViaNetplanGet` | Faithful reconstruction in isolated HEAD worktree (`netplan get` -> `netplan status`): both AST check (`invokes forbidden "netplan" argument "status"`) and unit test failed; passes on HEAD; legitimate `env.RunCmd(..., "uname", "-m")` passes | **Verified** *(New)* |
| **RC-08**: Stdlib `flag` dropped trailing flags after positional args in `verify` (`ADR-004`) | `flag.FlagSet` stops parsing at first positional argument | **Unit Tests**: `TestReorderFlagsBeforeArgs` + `TestVerifyRejectsInvalidFormatWithExit3` (`cmd/rebootcheck/main_test.go`) | Faithful reconstruction in isolated HEAD worktree (bypassing `reorderFlagsBeforeArgs`): failed (`usage: rebootcheck verify...` instead of parsing `--format`); passes on HEAD | **Verified** *(Baseline + Hardened)* |
| **RC-09**: Minimal Linux images without `iproute2` broke `DRIFT-002` (`ADR-004`) | `ip` binary absent on minimal images; fallback wasn't testable in `MockEnv` | **Mock Support + Unit Test**: `MockEnv.LocalIPs` (`internal/sys/mock.go`) + `TestNetworkDriftFallbackWithoutIproute2` (`internal/checks/invariants_test.go`) | Faithful reconstruction in isolated HEAD worktree (disabling `LocalIPv4s()` fallback): failed (`expected DRIFT-002, got DRIFT-000`); passes on HEAD (including clean-IP non-FP check) | **Verified** *(New)* |
| **RC-10**: Naive `mtime` vs PID start caused reload FPs & child-PID FNs (`ADR-003`) | Master PID stays old after nginx reload; child PIDs spawn on every SSH login | **Lifecycle Unit Tests**: `TestSSHDPortDriftAndChildPIDHandling` & `TestNginxAndHAProxyDriftAndZeroFalsePositiveReload` (`internal/checks/drift_test.go`) | Faithful reconstruction in isolated HEAD worktree (`pt.Latest` -> `pt.Master` in `services/nginx.go`): failed (`clean nginx reload must NOT trigger DRIFT-003C`); passes on HEAD | **Verified** *(Baseline)* |

---

## Breakdown by Prevention Mechanism

| Prevention Layer | Incidents Covered | Files / Jobs |
| :--- | :--- | :--- |
| **Static Analysis & Go AST Architectural Constraints** | `RC-04`, `RC-05`, `RC-07` (+ `ADR-001`/`ADR-002` invariants) | `internal/checks/architecture_test.go`, `Makefile` (`check-static`), `.github/workflows/ci.yml` (`static-and-contracts`) |
| **Property-Based & Fuzz Testing** | `RC-01`, `RC-03` | `internal/checks/invariants_test.go`, `internal/checks/ceph/ceph_test.go` (`FuzzParseClusterStatus`) |
| **Focused Behavioral & CLI Contract Unit Tests** | `RC-01`, `RC-02`, `RC-03`, `RC-06`, `RC-07`, `RC-08`, `RC-09`, `RC-10` | `cmd/rebootcheck/main_test.go`, `internal/checks/invariants_test.go`, `internal/checks/drift_test.go`, `internal/checks/false_safe_and_clean_test.go` |

---

## CI Runtime Impact

Measured locally on Ubuntu 24.04 (Go 1.24, zero third-party dependencies):

| Gate | Baseline | After Hardening | Delta |
| :--- | :--- | :--- | :--- |
| `make check-static` (`gofmt`, zero-deps, `sh -n`, `go vet`, AST & contract tests) | *(not separate)* | `4.6s` (AST/contract tests: `0.055s`) | Fast-fail gate runs in parallel |
| `go test -race -count=1 ./...` (warm Go cache) | `~8.0s` (`39.0s` cold build) | `8.2s` | `+0.2s` |
| `FuzzParseClusterStatus` (`-fuzztime=5s` in CI, `3s` local sample) | `0s` | `~5s` (CI) / `3.7s` (3s local) | Bounded 5s cap inside `test-race` job |
| **GitHub Actions Wall-Clock Structure** | 1 serial job (~48–62s) | 3 parallel jobs (`static-and-contracts`, `test-race`, `build-release`) | Faster feedback on static/contract failures; comparable or lower wall-clock time |
