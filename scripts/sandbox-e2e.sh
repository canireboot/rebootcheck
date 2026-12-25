#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_PATH="${ROOT_DIR}/bin/rebootcheck"

if [[ ! -x "${BIN_PATH}" ]]; then
  echo "Building rebootcheck binary..."
  (cd "${ROOT_DIR}" && make build)
fi

echo "==> Launching isolated Debian 12 sandbox container for full 12-suite real E2E verification..."

docker run --rm \
  -v "${BIN_PATH}:/usr/local/bin/rebootcheck:ro" \
  debian:12-slim \
  bash -euo pipefail -c '
export DEBIAN_FRONTEND=noninteractive

echo "[setup] Installing real openssh-server, nginx, haproxy, netplan.io, iproute2, openssl, jq..."
apt-get update -qq >/dev/null
apt-get install -y -qq --no-install-recommends \
  openssh-server nginx haproxy netplan.io iproute2 openssl procps jq ca-certificates >/dev/null

# Clear container marker inside this disposable test sandbox so host-only checks (boot.go, DRIFT-002) also execute live
rm -f /.dockerenv

assert_id() {
  local json="$1"
  local id="$2"
  local label="$3"
  if echo "$json" | jq -e --arg id "$id" ".findings[] | select(.id == \$id)" >/dev/null; then
    local sev title ev
    sev=$(echo "$json" | jq -r --arg id "$id" ".findings[] | select(.id == \$id) | .severity" | head -n1)
    title=$(echo "$json" | jq -r --arg id "$id" ".findings[] | select(.id == \$id) | .title" | head -n1)
    ev=$(echo "$json" | jq -r --arg id "$id" ".findings[] | select(.id == \$id) | .evidence" | head -n1)
    echo "  PASS [$label]: $id ($sev) — $title"
    if [[ -n "$ev" && "$ev" != "null" ]]; then
      echo "       Evidence: $ev"
    fi
  else
    echo "  FAIL [$label]: expected $id, got:"
    echo "$json" | jq ".findings"
    exit 1
  fi
}

assert_no_id() {
  local json="$1"
  local id="$2"
  local label="$3"
  if echo "$json" | jq -e --arg id "$id" ".findings[] | select(.id == \$id)" >/dev/null; then
    echo "  FAIL [$label]: unexpected false positive $id!"
    echo "$json" | jq ".findings"
    exit 1
  else
    echo "  PASS [$label]: no false positive for $id"
  fi
}

# ------------------------------------------------------------------
# Setup Real Daemons: sshd (:22), nginx (:80, :443 TLS), haproxy (:9000)
# ------------------------------------------------------------------
mkdir -p /run/sshd /etc/nginx/ssl
ssh-keygen -A >/dev/null 2>&1
/usr/sbin/sshd

openssl req -x509 -nodes -days 30 -newkey rsa:2048 \
  -keyout /etc/nginx/ssl/site.key \
  -out /etc/nginx/ssl/site.crt \
  -subj "/CN=sandbox.local" >/dev/null 2>&1

cat >/etc/nginx/sites-enabled/default <<EOF
server {
    listen 80 default_server;
    listen 443 ssl;
    ssl_certificate /etc/nginx/ssl/site.crt;
    ssl_certificate_key /etc/nginx/ssl/site.key;
    location / { return 200 "ok\n"; }
}
EOF
nginx

cat >/etc/haproxy/haproxy.cfg <<EOF
global
    daemon
    maxconn 256
defaults
    mode http
    timeout connect 5s
    timeout client 10s
    timeout server 10s
frontend web_in
    bind *:9000
    default_backend dummy_back
backend dummy_back
    server s1 127.0.0.1:80
EOF
haproxy -f /etc/haproxy/haproxy.cfg -D
sleep 1

echo ""
echo "=== SUITE 1: Clean Real Daemons Baseline (Zero False Positives) ==="
OUT=$(rebootcheck --category drift --format json || true)
assert_id "$OUT" "DRIFT-000" "Baseline clean daemons"

echo ""
echo "=== SUITE 2: Real sshd Port Drift (:22 -> :2222) & Syntax Error ==="
echo "Port 2222" >> /etc/ssh/sshd_config
OUT=$(rebootcheck --category drift --format json || true)
assert_id "$OUT" "DRIFT-001" "Real sshd port drift"

echo "PermitRootLoginn no" >> /etc/ssh/sshd_config
OUT_NET=$(rebootcheck --category network --format json || true)
assert_id "$OUT_NET" "NET-001" "Real sshd -t broken syntax"
sed -i "/^Port 2222$/d; /^PermitRootLoginn no$/d" /etc/ssh/sshd_config

echo ""
echo "=== SUITE 3: Real nginx Port Drift -> Clean Reload (0 FP) -> Deleted SSL Cert ==="
cat >/etc/nginx/sites-enabled/default <<EOF
server {
    listen 80 default_server;
    listen 443 ssl;
    listen 8080;
    ssl_certificate /etc/nginx/ssl/site.crt;
    ssl_certificate_key /etc/nginx/ssl/site.key;
    location / { return 200 "ok\n"; }
}
EOF
OUT=$(rebootcheck --category drift --format json || true)
assert_id "$OUT" "DRIFT-003B" "Real nginx live vs disk port drift"

sleep 1
nginx -s reload
sleep 1
OUT=$(rebootcheck --category drift --format json || true)
assert_no_id "$OUT" "DRIFT-003B" "Post-reload nginx ports synced"
assert_no_id "$OUT" "DRIFT-003C" "Post-reload nginx worker newer than config"

rm -f /etc/nginx/ssl/site.crt
OUT=$(rebootcheck --category drift --format json || true)
assert_id "$OUT" "DRIFT-003" "Real nginx deleted SSL cert on disk"
OUT_SVC=$(rebootcheck --category services --format json || true)
assert_id "$OUT_SVC" "SVC-007B" "Real nginx -t failure after cert deletion"

echo ""
echo "=== SUITE 4: Real HAProxy Port Drift, Missing TLS Cert & Broken Syntax ==="
cat >>/etc/haproxy/haproxy.cfg <<EOF
frontend tls_in
    bind *:9443 ssl crt /etc/haproxy/deleted-cert.pem
    default_backend dummy_back
EOF
OUT=$(rebootcheck --category drift --format json || true)
assert_id "$OUT" "DRIFT-003D" "Real HAProxy missing TLS cert"
assert_id "$OUT" "DRIFT-003E" "Real HAProxy live vs disk bind port drift"
OUT_SVC=$(rebootcheck --category services --format json || true)
assert_id "$OUT_SVC" "SVC-007C" "Real haproxy -c syntax/cert failure"

echo ""
echo "=== SUITE 5: Real Deleted Daemon Binary (/proc/<pid>/exe ends with deleted) ==="
mkdir -p /tmp/fake-bin
cp /bin/sleep /tmp/fake-bin/keepalived
/tmp/fake-bin/keepalived 300 &
FAKE_PID=$!
sleep 0.3
rm -f /tmp/fake-bin/keepalived
OUT=$(rebootcheck --category drift --format json || true)
assert_id "$OUT" "DRIFT-008" "Real Linux kernel /proc/<pid>/exe (deleted)"
kill "$FAKE_PID" 2>/dev/null || true

echo ""
echo "=== SUITE 6: Filesystem & Mounts (fstab.go: FS-001, FS-002, FS-003, FS-005, FS-014) ==="
mkdir -p /dev/disk/by-uuid
cat >/etc/fstab <<EOF
# Broken fstab test fixture
BADLINE_ONLY_TWO_COLS /mnt/broken
UUID=deadbeef-0000-1111-2222-333344445555 /mnt/missing ext4 defaults 0 2
/dev/sda1 /mnt/dup ext4 defaults 0 2
/dev/sdb1 /mnt/dup ext4 defaults 0 2
10.0.0.5:/srv/share /mnt/nfs nfs4 defaults 0 0
EOF
OUT=$(rebootcheck --category filesystem --format json || true)
assert_id "$OUT" "FS-001" "Malformed /etc/fstab line"
assert_id "$OUT" "FS-002" "Duplicate mountpoint /mnt/dup"
assert_id "$OUT" "FS-003" "Missing UUID device without nofail"
assert_id "$OUT" "FS-005" "NFS mount missing _netdev/nofail"
assert_id "$OUT" "FS-014" "Volatile /dev/sd* device name in fstab"

echo ""
echo "=== SUITE 7: Boot & Kernel (Debian profile: BOOT-001, BOOT-003, BOOT-004, BOOT-005, BOOT-008) ==="
mkdir -p /boot/grub /lib/modules /var/run
touch /boot/vmlinuz-6.12.0-custom
# Healthy pair for BOOT-008 stale-initramfs test (old initrd vs newer /etc/crypttab)
touch -d "2025-01-01 00:00:00" /boot/vmlinuz-6.1.0-ok /boot/initrd.img-6.1.0-ok
: > /boot/grub/grub.cfg
echo "*** System restart required ***" > /var/run/reboot-required
echo "linux-image-6.12.0-custom" > /var/run/reboot-required.pkgs
echo "nvme0n1p3_crypt UUID=1111-2222 none luks" > /etc/crypttab
OUT=$(rebootcheck --category boot --format json || true)
assert_id "$OUT" "BOOT-001" "vmlinuz missing matching initrd"
assert_id "$OUT" "BOOT-003" "Missing /lib/modules/<running-kernel>"
assert_id "$OUT" "BOOT-004" "Empty 0-byte /boot/grub/grub.cfg"
assert_id "$OUT" "BOOT-005" "/var/run/reboot-required detected"
assert_id "$OUT" "BOOT-008" "initramfs older than edited /etc/crypttab"

echo ""
echo "=== SUITE 8: Storage & Encryption (storage.go: STOR-005 LUKS crypttab) ==="
OUT=$(rebootcheck --category storage --format json || true)
assert_id "$OUT" "STOR-005" "LUKS crypttab without keyfile (interactive passphrase)"

echo ""
echo "=== SUITE 9: Services & Package Locks (Debian profile: SVC-001, SVC-007, SVC-008) ==="
mkdir -p /etc/docker /etc/systemd/system /var/run
echo "{\"storage-driver\": \"overlay2\",}" > /etc/docker/daemon.json
cat >/etc/systemd/system/noinstall.service <<EOF
[Unit]
Description=Missing Install Target
[Service]
ExecStart=/bin/true
EOF
# Launch real process whose /proc/<pid>/comm is "dpkg"
cp /bin/sleep /tmp/fake-bin/dpkg
/tmp/fake-bin/dpkg 300 &
DPKG_PID=$!
sleep 0.2
OUT=$(rebootcheck --category services --format json || true)
assert_id "$OUT" "SVC-001" "Real running dpkg process in /proc"
assert_id "$OUT" "SVC-007" "Invalid /etc/docker/daemon.json"
assert_id "$OUT" "SVC-008" "Custom systemd unit missing [Install]"
kill "$DPKG_PID" 2>/dev/null || true
wait "$DPKG_PID" 2>/dev/null || true

echo ""
echo "=== SUITE 10: Network, Interfaces, Netplan & Cloud-Init (network.go + DRIFT-002) ==="
mkdir -p /etc/network /etc/netplan /etc/cloud /run/cloud-init
cat >/etc/network/interfaces <<EOF
auto eth0
iface eth0 inet static
    address 198.51.100.10/24
iface eth0 inet static
    address 198.51.100.11/24
EOF
cp /etc/network/interfaces /etc/network/interfaces.new
echo "manage_etc_hosts: true" > /etc/cloud/cloud.cfg
touch -d "2025-01-01 00:00:00" /run/cloud-init/result.json
cat >/etc/netplan/50-cloud-init.yaml <<EOF
network:
  version: 2
  ethernets:
    eth0:
      addresses:
        - 198.51.100.99/24
EOF
OUT_NET=$(rebootcheck --category network --format json || true)
assert_id "$OUT_NET" "NET-004" "Staged /etc/network/interfaces.new"
assert_id "$OUT_NET" "NET-005" "Duplicate iface stanza in /etc/network/interfaces"
assert_id "$OUT_NET" "NET-009" "cloud-init overwriting edited 50-cloud-init.yaml"
assert_no_id "$OUT_NET" "NET-006" "Valid netplan YAML produces zero false positive"

OUT_DRIFT=$(rebootcheck --category drift --format json || true)
assert_id "$OUT_DRIFT" "DRIFT-002" "On-disk netplan/interfaces static IPs differ from live host"

# Now break Netplan YAML syntax to test real `netplan get` error detection (NET-006)
echo "network: [broken_yaml: : :" > /etc/netplan/99-broken.yaml
OUT_NP=$(rebootcheck --category network --format json || true)
assert_id "$OUT_NP" "NET-006" "Real netplan broken YAML syntax error"

echo ""
echo "=== SUITE 11: Boot Ordering Races (ordering.go: ORD-002, ORD-005) ==="
cat >/etc/systemd/system/alpha.service <<EOF
[Unit]
Description=Alpha
Before=beta.service
[Service]
ExecStart=/bin/true
[Install]
WantedBy=multi-user.target
EOF
cat >/etc/systemd/system/beta.service <<EOF
[Unit]
Description=Beta
Before=alpha.service
[Service]
ExecStart=/bin/true
[Install]
WantedBy=multi-user.target
EOF
cat >/etc/systemd/system/gamma.service <<EOF
[Unit]
Description=Gamma App
Requires=postgresql.service
[Service]
ExecStart=/bin/true
[Install]
WantedBy=multi-user.target
EOF
OUT=$(rebootcheck --category ordering --format json || true)
assert_id "$OUT" "ORD-002" "Systemd Before=/After= ordering cycle"
assert_id "$OUT" "ORD-005" "Systemd Requires= without After= parallel race"

echo ""
echo "=== SUITE 12: Real snapshot -> Service Crash -> verify Regression ==="
rebootcheck snapshot -o /tmp/pre.json
pkill -x haproxy
sleep 0.5
set +e
VERIFY_OUT=$(rebootcheck verify /tmp/pre.json --format json)
VERIFY_RC=$?
set -e
if [[ "$VERIFY_RC" -eq 2 ]] && echo "$VERIFY_OUT" | jq -e ".missing_ports[] | select(.port == 9000)" >/dev/null; then
  echo "  PASS [Post-reboot verify]: caught missing port :9000 with exit code $VERIFY_RC"
else
  echo "  FAIL [Post-reboot verify]: rc=$VERIFY_RC out=$VERIFY_OUT"
  exit 1
fi

echo ""
echo "ALL 12 REAL SANDBOX E2E SUITES PASSED!"
'
