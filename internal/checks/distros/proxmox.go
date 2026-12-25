package distros

import (
	"github.com/canireboot/rebootcheck/internal/sys"
)

// ProxmoxProfile encapsulates Proxmox VE OS-layer distro traits (layered on top of DebianProfile),
// such as systemd-boot/ZFS proxmox-boot-tool bootloader detection.
// Higher-level cluster/hypervisor checks live in their dedicated peer modules:
// internal/checks/proxmox, internal/checks/corosync, and internal/checks/ceph.
type ProxmoxProfile struct {
	BaseProfile
}

func (ProxmoxProfile) Family() Family { return FamilyProxmox }
func (ProxmoxProfile) Name() string   { return "Proxmox VE" }

func (ProxmoxProfile) HasCustomBootloader(env sys.Env) bool {
	return env.FileExists("/etc/kernel/proxmox-boot-uuids")
}
