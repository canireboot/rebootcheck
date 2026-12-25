#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_PATH="${ROOT_DIR}/bin/rebootcheck"

if [[ ! -x "${BIN_PATH}" ]]; then
  (cd "${ROOT_DIR}" && make build)
fi

check_distro() {
  local name="$1"
  local image="$2"
  local script="$3"
  echo ""
  echo "=================================================================="
  echo "==> MULTI-DISTRO SANDBOX: ${name} (${image})"
  echo "=================================================================="
  docker run --rm \
    -v "${BIN_PATH}:/usr/local/bin/rebootcheck:ro" \
    "${image}" \
    bash -euo pipefail -c "${script}"
}

# 1. Rocky Linux 9 (RHEL 9 / Alma / CentOS Stream / Fedora family)
check_distro "Rocky Linux 9" "rockylinux:9-minimal" '
rm -f /.dockerenv
echo "[info] OS: $(grep PRETTY_NAME /etc/os-release)"
microdnf install -y -q iproute >/dev/null 2>&1 || true

mkdir -p /boot/efi/EFI/rocky /boot/loader/entries /etc/dracut.conf.d /etc/NetworkManager/system-connections /var/run
touch -d "2025-01-01 00:00:00" /boot/vmlinuz-5.14.0-427.el9.x86_64 /boot/initramfs-5.14.0-427.el9.x86_64.img
: > /boot/efi/EFI/rocky/grub.cfg
cat >/boot/loader/entries/rocky-9.conf <<EOF
title Rocky Linux 9
linux /vmlinuz-5.14.0-427.el9.x86_64
initrd /initramfs-5.14.0-999-missing.img
EOF
echo "add_drivers+=\" vfio \"" > /etc/dracut.conf.d/99-vfio.conf
touch /.autorelabel
cat >/etc/NetworkManager/system-connections/eth0.nmconnection <<EOF
[connection]
id=eth0
type=ethernet
[ipv4]
method=manual
address1=10.99.0.50/24,10.99.0.1
EOF
echo "12345" > /var/run/yum.pid

OUT=$(rebootcheck --category boot,drift,services --format json || true)
for id in BOOT-004 BOOT-004B BOOT-008 BOOT-009 DRIFT-002 SVC-002; do
  if echo "$OUT" | grep -q "\"id\": \"${id}\""; then
    echo "  PASS [Rocky 9]: detected ${id}"
  else
    echo "  FAIL [Rocky 9]: missing ${id}"
    echo "$OUT"
    exit 1
  fi
done
'

# 2. openSUSE Leap 15.6 (openSUSE / SLES family)
check_distro "openSUSE Leap 15.6" "opensuse/leap:15.6" '
rm -f /.dockerenv
echo "[info] OS: $(grep PRETTY_NAME /etc/os-release)"
zypper --non-interactive --quiet install -y iproute2 >/dev/null 2>&1 || true

mkdir -p /boot /etc/dracut.conf.d /etc/sysconfig/network /run /var/run
touch -d "2025-01-01 00:00:00" /boot/vmlinuz-6.4.0-150600-default /boot/initrd-6.4.0-150600-default
echo "1" > /run/reboot-needed
echo "omit_dracutmodules+=\"\"" > /etc/dracut.conf.d/custom.conf
echo "999" > /var/run/zypp.pid
cat >/etc/sysconfig/network/ifcfg-eth0 <<EOF
BOOTPROTO=static
STARTMODE=auto
IPADDR=172.31.99.10/24
EOF

OUT=$(rebootcheck --category boot,drift,services --format json || true)
for id in BOOT-005 BOOT-008 DRIFT-002 SVC-002; do
  if echo "$OUT" | grep -q "\"id\": \"${id}\""; then
    echo "  PASS [openSUSE 15.6]: detected ${id}"
  else
    echo "  FAIL [openSUSE 15.6]: missing ${id}"
    echo "$OUT"
    exit 1
  fi
done
'

# 3. Arch Linux (Arch / systemd-boot / mkinitcpio / systemd-networkd / pacman)
check_distro "Arch Linux" "archlinux:base" '
rm -f /.dockerenv
echo "[info] OS: $(grep PRETTY_NAME /etc/os-release)"

mkdir -p /boot/loader/entries /etc/systemd/network /var/lib/pacman
touch -d "2025-01-01 00:00:00" /boot/vmlinuz-linux /boot/initramfs-linux.img
cat >/boot/loader/entries/arch.conf <<EOF
title Arch Linux
linux /vmlinuz-linux
initrd /initramfs-linux-missing.img
EOF
echo "HOOKS=(base udev autodetect block filesystems)" > /etc/mkinitcpio.conf
touch /var/lib/pacman/db.lck
cat >/etc/systemd/network/20-wired.network <<EOF
[Match]
Name=eth0
[Network]
Address=192.168.99.50/24
EOF

OUT=$(rebootcheck --category boot,drift,services --format json || true)
if echo "$OUT" | grep -q "\"id\": \"BOOT-002\""; then
  echo "  FAIL [Arch Linux]: false positive BOOT-002 on vmlinuz-linux!"
  echo "$OUT"
  exit 1
else
  echo "  PASS [Arch Linux]: zero false positive BOOT-002 on vmlinuz-linux"
fi
for id in BOOT-004B BOOT-008 DRIFT-002 SVC-002; do
  if echo "$OUT" | grep -q "\"id\": \"${id}\""; then
    echo "  PASS [Arch Linux]: detected ${id}"
  else
    echo "  FAIL [Arch Linux]: missing ${id}"
    echo "$OUT"
    exit 1
  fi
done
'

echo ""
echo "ALL TIER-2 MULTI-DISTRO SANDBOX TESTS PASSED (Rocky Linux 9 + openSUSE Leap 15.6 + Arch Linux)!"
