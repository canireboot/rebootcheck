package services

import (
	"strings"
	"time"

	"github.com/canireboot/rebootcheck/internal/model"
	"github.com/canireboot/rebootcheck/internal/sys"
)

// CheckKubernetesKubelet warns when an active kubelet node should be cordoned & drained before reboot (VIRT-006).
func CheckKubernetesKubelet(env sys.Env) ([]model.Finding, bool) {
	if _, err := env.LookPath("systemctl"); err != nil {
		return nil, false
	}
	kube := env.RunCmd(2*time.Second, "systemctl", "is-active", "kubelet.service")
	if strings.TrimSpace(kube.Stdout) != "active" {
		return nil, false
	}
	return []model.Finding{{
		ID:          "VIRT-006",
		Category:    model.CategoryVirt,
		Severity:    model.SeverityHigh,
		Title:       "Active Kubernetes kubelet detected on this node",
		Detail:      "Rebooting a Kubernetes node without cordoning and draining pods causes abrupt pod eviction and potential stateful disruption.",
		Evidence:    "kubelet.service is active",
		Remediation: "Run `kubectl cordon <node> && kubectl drain <node> --ignore-daemonsets --delete-emptydir-data` before rebooting.",
	}}, true
}
