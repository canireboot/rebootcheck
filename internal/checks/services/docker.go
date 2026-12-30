package services

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/canireboot/rebootcheck/internal/checks/common"
	"github.com/canireboot/rebootcheck/internal/model"
	"github.com/canireboot/rebootcheck/internal/sys"
)

type dockerInfoSnapshot struct {
	Driver             string `json:"Driver"`
	DockerRootDir      string `json:"DockerRootDir"`
	LoggingDriver      string `json:"LoggingDriver"`
	CgroupDriver       string `json:"CgroupDriver"`
	LiveRestoreEnabled bool   `json:"LiveRestoreEnabled"`
}

// CheckDockerConfigSyntax validates /etc/docker/daemon.json JSON syntax (SVC-007).
func CheckDockerConfigSyntax(env sys.Env) []model.Finding {
	raw, err := env.ReadFile("/etc/docker/daemon.json")
	if err != nil || len(strings.TrimSpace(string(raw))) == 0 {
		return nil
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return []model.Finding{{
			ID:          "SVC-007",
			Category:    model.CategoryServices,
			Severity:    model.SeverityCritical,
			Title:       "/etc/docker/daemon.json contains invalid JSON",
			Detail:      "Docker daemon is still running in memory from before this edit, but docker.service will fail to start after reboot.",
			Evidence:    fmt.Sprintf("/etc/docker/daemon.json: %v", err),
			Remediation: "Fix JSON syntax (`jq . /etc/docker/daemon.json`) before rebooting.",
		}}
	}
	return nil
}

// CheckDockerDrift compares live `docker info` against /etc/docker/daemon.json (DRIFT-005 / DRIFT-005B).
func CheckDockerDrift(env sys.Env, procs map[string]common.ProcTiming) []model.Finding {
	pt, running := procs["dockerd"]
	if !running || !env.FileExists("/etc/docker/daemon.json") {
		return nil
	}

	raw, err := env.ReadFile("/etc/docker/daemon.json")
	if err != nil || len(strings.TrimSpace(string(raw))) == 0 {
		return nil
	}
	var diskCfg map[string]any
	if err := json.Unmarshal(raw, &diskCfg); err != nil {
		return nil // caught as CRITICAL by SVC-007
	}

	if _, err := env.LookPath("docker"); err == nil {
		res := env.RunCmd(3*time.Second, "docker", "info", "--format", "{{json .}}")
		if res.ExitCode == 0 && strings.TrimSpace(res.Stdout) != "" {
			var live dockerInfoSnapshot
			if err := json.Unmarshal([]byte(strings.TrimSpace(res.Stdout)), &live); err == nil && live.Driver != "" {
				var criticalDiffs []string
				var highDiffs []string

				if v, ok := diskCfg["storage-driver"].(string); ok && v != "" && !strings.EqualFold(v, live.Driver) {
					criticalDiffs = append(criticalDiffs, fmt.Sprintf("storage-driver: running=%q vs disk=%q", live.Driver, v))
				}
				if v, ok := diskCfg["data-root"].(string); ok && v != "" && filepath.Clean(v) != filepath.Clean(live.DockerRootDir) {
					criticalDiffs = append(criticalDiffs, fmt.Sprintf("data-root: running=%q vs disk=%q", live.DockerRootDir, v))
				}
				if v, ok := diskCfg["log-driver"].(string); ok && v != "" && !strings.EqualFold(v, live.LoggingDriver) {
					highDiffs = append(highDiffs, fmt.Sprintf("log-driver: running=%q vs disk=%q", live.LoggingDriver, v))
				}
				if v, ok := diskCfg["live-restore"].(bool); ok && v != live.LiveRestoreEnabled {
					highDiffs = append(highDiffs, fmt.Sprintf("live-restore: running=%v vs disk=%v", live.LiveRestoreEnabled, v))
				}
				if execOpts, ok := diskCfg["exec-opts"].([]any); ok {
					for _, opt := range execOpts {
						s, _ := opt.(string)
						if strings.HasPrefix(s, "native.cgroupdriver=") {
							diskCG := strings.TrimPrefix(s, "native.cgroupdriver=")
							if diskCG != "" && live.CgroupDriver != "" && !strings.EqualFold(diskCG, live.CgroupDriver) {
								highDiffs = append(highDiffs, fmt.Sprintf("cgroupdriver: running=%q vs disk=%q", live.CgroupDriver, diskCG))
							}
						}
					}
				}

				if len(criticalDiffs) > 0 {
					allDiffs := append(criticalDiffs, highDiffs...)
					return []model.Finding{{
						ID:          "DRIFT-005",
						Category:    model.CategoryDrift,
						Severity:    model.SeverityCritical,
						Title:       "Docker daemon.json changes storage-driver or data-root vs running dockerd",
						Detail:      "Rebooting will switch Docker to a different storage backend or root directory, making all existing containers, images, and local volumes appear missing.",
						Evidence:    strings.Join(allDiffs, "; "),
						Remediation: "Revert unintended storage-driver/data-root changes in /etc/docker/daemon.json or migrate Docker data cleanly before rebooting.",
					}}
				}
				if len(highDiffs) > 0 {
					return []model.Finding{{
						ID:          "DRIFT-005",
						Category:    model.CategoryDrift,
						Severity:    model.SeverityHigh,
						Title:       "Running dockerd runtime differs from /etc/docker/daemon.json",
						Detail:      "Settings like cgroupdriver or log-driver in daemon.json are not active yet and will change on reboot (cgroupdriver mismatches break kubelet/K8s nodes).",
						Evidence:    strings.Join(highDiffs, "; "),
						Remediation: "Review /etc/docker/daemon.json and restart docker.service in a controlled window before rebooting the host.",
					}}
				}
				return nil
			}
		}
	}

	if !pt.Master.IsZero() {
		newer := common.FilesModifiedAfter(env, []string{"/etc/docker/daemon.json"}, pt.Master)
		if len(newer) > 0 {
			return []model.Finding{{
				ID:          "DRIFT-005B",
				Category:    model.CategoryDrift,
				Severity:    model.SeverityWarn,
				Title:       "/etc/docker/daemon.json modified after dockerd started",
				Detail:      "Docker does not automatically apply most daemon.json edits without a daemon restart; untested changes will activate on reboot.",
				Evidence:    fmt.Sprintf("/etc/docker/daemon.json edited after dockerd start (%s)", pt.Master.UTC().Format(time.RFC3339)),
				Remediation: "Inspect `docker info` vs `/etc/docker/daemon.json` and validate daemon restart behavior before rebooting.",
			}}
		}
	}

	return nil
}

// CheckDockerRestartPolicies flags running Docker containers without automatic startup on daemon restart (VIRT-005).
func CheckDockerRestartPolicies(env sys.Env) ([]model.Finding, bool, []model.SkippedItem) {
	if _, err := env.LookPath("docker"); err != nil {
		return nil, false, nil
	}
	res := env.RunCmd(4*time.Second, "docker", "ps", "-q")
	if res.ExitCode != 0 {
		return nil, true, []model.SkippedItem{{CheckID: "virt.docker", Reason: "docker ps failed"}}
	}
	ids := strings.Fields(strings.TrimSpace(res.Stdout))
	if len(ids) == 0 {
		return nil, true, nil
	}
	args := append([]string{"inspect", "--format", "{{.Name}}={{.HostConfig.RestartPolicy.Name}}"}, ids...)
	insp := env.RunCmd(5*time.Second, "docker", args...)
	if insp.ExitCode != 0 {
		return nil, true, []model.SkippedItem{{CheckID: "virt.docker", Reason: "docker inspect failed"}}
	}
	var noRestart []string
	policies := make(map[string]bool)
	for _, line := range strings.Split(insp.Stdout, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) == 2 {
			name := strings.TrimPrefix(parts[0], "/")
			policy := strings.TrimSpace(parts[1])
			switch policy {
			case "no", "", "always", "unless-stopped", "on-failure":
				if name != "" {
					policies[name] = true
				}
			}
			if policy == "" || policy == "no" || policy == "on-failure" {
				noRestart = append(noRestart, name)
			}
		}
	}
	var skips []model.SkippedItem
	if len(policies) != len(ids) {
		skips = append(skips, model.SkippedItem{CheckID: "virt.docker", Reason: "Incomplete container restart policy inventory"})
	}
	if len(noRestart) == 0 {
		return nil, true, skips
	}
	preview := noRestart
	if len(preview) > 8 {
		preview = append(preview[:8], fmt.Sprintf("+%d more", len(noRestart)-8))
	}
	return []model.Finding{{
		ID:          "VIRT-005",
		Category:    model.CategoryVirt,
		Severity:    model.SeverityWarn,
		Title:       fmt.Sprintf("%d running Docker container(s) lack a daemon restart policy", len(noRestart)),
		Detail:      "The no and on-failure policies do not start containers when the Docker daemon restarts.",
		Evidence:    strings.Join(preview, ", "),
		Remediation: "Update restart policy if persistent: `docker update --restart unless-stopped <container>`.",
	}}, true, skips
}

// CheckDockerResolvRace checks if docker.service is enabled while /etc/resolv.conf is missing/empty (ORD-007).
func CheckDockerResolvRace(env sys.Env) []model.Finding {
	if _, err := env.LookPath("docker"); err != nil {
		return nil
	}
	if _, err := env.LookPath("systemctl"); err != nil {
		return nil
	}
	en := env.RunCmd(2*time.Second, "systemctl", "is-enabled", "docker.service")
	if strings.TrimSpace(en.Stdout) != "enabled" {
		return nil
	}
	resolvData, err := env.ReadFile("/etc/resolv.conf")
	if err != nil || len(strings.TrimSpace(string(resolvData))) == 0 {
		return []model.Finding{{
			ID:          "ORD-007",
			Category:    model.CategoryOrdering,
			Severity:    model.SeverityWarn,
			Title:       "Docker is enabled on boot while /etc/resolv.conf is missing or empty",
			Detail:      "Auto-starting Docker containers on boot can fail to start or lose DNS resolution if /etc/resolv.conf is not ready before docker.service launches.",
			Evidence:    "docker.service is enabled; /etc/resolv.conf is missing or empty",
			Remediation: "Ensure `After=network-online.target` on docker.service and verify persistent DNS configuration.",
		}}
	}
	return nil
}
