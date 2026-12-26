#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_PATH="${ROOT_DIR}/bin/rebootcheck"

if [[ ! -x "${BIN_PATH}" ]]; then
  echo "Building rebootcheck binary..."
  (cd "${ROOT_DIR}" && make build)
fi

run_distro_suite() {
  local image="$1"
  local label="$2"
  echo ""
  echo "========================================================================"
  echo "==> E2E False-SAFE & Recovery Verification on ${label} (${image})"
  echo "========================================================================"

  docker run --rm --cap-add=SYS_PTRACE \
    -v "${BIN_PATH}:/usr/local/bin/rebootcheck:ro" \
    "${image}" \
    bash -euo pipefail -c '
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null
apt-get install -y -qq --no-install-recommends \
  openssh-server nginx postgresql iproute2 procps jq ca-certificates >/dev/null

# Clear container marker inside disposable sandbox so host checks also execute
rm -f /.dockerenv

assert_eq() {
  local got="$1" want="$2" desc="$3"
  if [[ "$got" != "$want" ]]; then
    echo "  FAIL [$desc]: got=$got want=$want"
    exit 1
  fi
  echo "  PASS [$desc]: $got"
}

assert_jq() {
  local json="$1" expr="$2" desc="$3"
  if ! echo "$json" | jq -e "$expr" >/dev/null; then
    echo "  FAIL [$desc]: jq expr failed: $expr"
    echo "$json" | jq .
    exit 1
  fi
  echo "  PASS [$desc]"
}

# Start real sshd (:22), nginx (:80), and postgresql (:5432)
mkdir -p /run/sshd
ssh-keygen -A >/dev/null 2>&1
/usr/sbin/sshd
nginx
pg_ver=$(ls /etc/postgresql | head -n1)
pg_ctlcluster "$pg_ver" main start >/dev/null
sleep 1

echo "--- 1. P0 Invalid CLI Arguments (must exit 3, never false SAFE) ---"
set +e
OUT_CAT=$(rebootcheck --category not-a-real-category --format json 2>/tmp/err_cat)
RC_CAT=$?
set -e
assert_eq "$RC_CAT" "3" "invalid --category exits 3"
assert_eq "$OUT_CAT" "" "invalid --category emits empty stdout"

rebootcheck snapshot -o /tmp/pre.json >/dev/null
set +e
OUT_FMT=$(rebootcheck verify /tmp/pre.json --format bogus 2>/tmp/err_fmt)
RC_FMT=$?
set -e
assert_eq "$RC_FMT" "3" "invalid verify --format exits 3"
assert_eq "$OUT_FMT" "" "invalid verify --format emits empty stdout"

echo "--- 2. P0 Non-Root Incomplete Checks Must NEVER Return SAFE ---"
set +e
OUT_NONROOT=$(su -s /bin/sh nobody -c "rebootcheck --category network,drift --format json")
RC_NONROOT=$?
set -e
assert_eq "$RC_NONROOT" "1" "non-root run exits 1 (CAUTION)"
assert_jq "$OUT_NONROOT" ".summary.verdict == \"CAUTION\" and (.skipped_checks | length) >= 2" "non-root verdict=CAUTION with skipped_checks"
assert_jq "$OUT_NONROOT" "[.skipped_checks[].check_id] | index(\"network.sshd\") != null and index(\"drift.config_runtime\") != null" "skipped_checks names network.sshd and drift.config_runtime"

set +e
su -s /bin/sh nobody -c "rebootcheck --category network,drift --strict --format json" >/dev/null
RC_NONROOT_STRICT=$?
set -e
assert_eq "$RC_NONROOT_STRICT" "2" "non-root --strict escalates exit 1 -> 2"

echo "--- 3. P0 False-SAFE: Real SSH Syntax & Port Drift ---"
cp /etc/ssh/sshd_config /tmp/sshd_config.bak
echo "Port 2222" >> /etc/ssh/sshd_config
set +e
OUT_SSH_DRIFT=$(rebootcheck --category drift --format json)
RC_SSH_DRIFT=$?
set -e
assert_eq "$RC_SSH_DRIFT" "2" "sshd port drift exits 2 (DO_NOT_REBOOT)"
assert_jq "$OUT_SSH_DRIFT" ".findings[] | select(.id == \"DRIFT-001\" and .severity == \"CRITICAL\")" "DRIFT-001 CRITICAL emitted"

echo "BadDirectiveXYZ yes" >> /etc/ssh/sshd_config
set +e
OUT_SSH_SYN=$(rebootcheck --category network --format json)
RC_SSH_SYN=$?
set -e
assert_eq "$RC_SSH_SYN" "2" "broken sshd_config exits 2 (DO_NOT_REBOOT)"
assert_jq "$OUT_SSH_SYN" ".findings[] | select(.id == \"NET-001\" and .severity == \"CRITICAL\")" "NET-001 CRITICAL emitted"
cp /tmp/sshd_config.bak /etc/ssh/sshd_config

echo "--- 4. P0 False-SAFE: Real /etc/fstab Syntax & Missing UUID ---"
cp /etc/fstab /tmp/fstab.bak 2>/dev/null || true
cat >/etc/fstab <<EOF
UUID=dead-beef-missing /srv/db ext4 defaults 0 2
broken-two-column-line /mnt/bad
EOF
mkdir -p /dev/disk/by-uuid
set +e
OUT_FS=$(rebootcheck --category filesystem --format json)
RC_FS=$?
set -e
assert_eq "$RC_FS" "2" "broken fstab exits 2 (DO_NOT_REBOOT)"
assert_jq "$OUT_FS" ".findings[] | select(.id == \"FS-001\" and .severity == \"CRITICAL\")" "FS-001 CRITICAL emitted"
assert_jq "$OUT_FS" ".findings[] | select(.id == \"FS-003\" and .severity == \"CRITICAL\")" "FS-003 CRITICAL emitted"
if [[ -f /tmp/fstab.bak ]]; then cp /tmp/fstab.bak /etc/fstab; else rm -f /etc/fstab; fi

echo "--- 5. P0 False-SAFE: Real PostgreSQL Oversized shared_buffers & Port Drift ---"
PG_CONF="/etc/postgresql/${pg_ver}/main/postgresql.conf"
cp "$PG_CONF" /tmp/pg.conf.bak
cat >>"$PG_CONF" <<EOF
port = 5433
shared_buffers = 999GB
EOF
set +e
OUT_PG=$(rebootcheck --category drift --format json)
RC_PG=$?
set -e
assert_eq "$RC_PG" "2" "PostgreSQL oversized shared_buffers + port drift exits 2"
assert_jq "$OUT_PG" ".findings[] | select(.id == \"DRIFT-006C\" and .severity == \"CRITICAL\")" "DRIFT-006C CRITICAL emitted"
assert_jq "$OUT_PG" ".findings[] | select(.id == \"DRIFT-006\" and .severity == \"HIGH\")" "DRIFT-006 HIGH emitted"
cp /tmp/pg.conf.bak "$PG_CONF"

echo "--- 6. P1 Post-Reboot Business Recovery (snapshot -> DB/SSH outage -> verify exit 2 -> restore -> exit 0) ---"
rebootcheck snapshot -o /tmp/business_pre.json >/dev/null
pg_ctlcluster "$pg_ver" main stop >/dev/null
sleep 1
set +e
OUT_VER_FAIL=$(rebootcheck verify /tmp/business_pre.json --format json)
RC_VER_FAIL=$?
set -e
assert_eq "$RC_VER_FAIL" "2" "verify detects stopped PostgreSQL (:5432) with exit 2"
assert_jq "$OUT_VER_FAIL" ".passed == false and ([.missing_ports[].port] | index(5432) != null)" "missing_ports reports 5432"

pg_ctlcluster "$pg_ver" main start >/dev/null
sleep 1
set +e
OUT_VER_OK=$(rebootcheck verify /tmp/business_pre.json --format json)
RC_VER_OK=$?
set -e
assert_eq "$RC_VER_OK" "0" "verify passes (exit 0) once PostgreSQL recovers"
assert_jq "$OUT_VER_OK" ".passed == true" "verify JSON passed=true"
'
}

run_distro_suite "debian:12-slim" "Debian 12 (Bookworm)"
run_distro_suite "ubuntu:24.04" "Ubuntu 24.04 LTS (Noble)"

echo ""
echo "ALL Debian 12 + Ubuntu 24.04 E2E False-SAFE & Recovery checks PASSED."
