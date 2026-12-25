package services

import (
	"fmt"
	"strings"

	"github.com/canireboot/rebootcheck/internal/model"
)

// CheckDeletedBinaries flags critical daemons whose /proc/<pid>/exe ends with ` (deleted)` (DRIFT-008).
func CheckDeletedBinaries(deletedDaemons []string) []model.Finding {
	if len(deletedDaemons) == 0 {
		return nil
	}
	return []model.Finding{{
		ID:          "DRIFT-008",
		Category:    model.CategoryDrift,
		Severity:    model.SeverityWarn,
		Title:       fmt.Sprintf("%d critical daemon(s) are running outdated (deleted) binaries on disk", len(deletedDaemons)),
		Detail:      "Packages were upgraded on disk without restarting these daemons. After reboot, newer binary versions will start against existing configs for the first time.",
		Evidence:    strings.Join(deletedDaemons, ", "),
		Remediation: "Test service configs and perform controlled service restarts before rebooting, or verify compatibility with the upgraded package versions.",
	}}
}
