package snapshot

import (
	"testing"
	"time"

	"github.com/reload2027/rebootcheck/internal/model"
)

func TestCompareDetectsRegressionsAfterReboot(t *testing.T) {
	before := model.Snapshot{
		CapturedAt: time.Now().Add(-15 * time.Minute),
		Host: model.HostInfo{
			Hostname:      "db-prod-01",
			Kernel:        "6.8.0-45-generic",
			UptimeSeconds: 900000,
		},
		Mounts: []model.MountRecord{
			{Device: "/dev/nvme0n1p2", Mountpoint: "/", FSType: "ext4", ReadOnly: false},
			{Device: "/dev/sdb1", Mountpoint: "/var/lib/postgresql", FSType: "ext4", ReadOnly: false},
		},
		ActiveServices: []string{"postgresql.service", "nginx.service", "ssh.service"},
		ListeningPorts: []model.PortRecord{
			{Proto: "tcp", Address: "0.0.0.0", Port: 22},
			{Proto: "tcp", Address: "0.0.0.0", Port: 5432},
		},
		RunningGuests: []model.GuestRecord{
			{Type: "qemu", ID: "100", Name: "app-01"},
		},
		RunningDocker: []string{"redis-cache", "worker"},
		NetworkAddrs:  []string{"10.0.1.10/24"},
	}

	after := model.Snapshot{
		CapturedAt: time.Now(),
		Host: model.HostInfo{
			Hostname:      "db-prod-01",
			Kernel:        "6.8.0-51-generic",
			UptimeSeconds: 180,
		},
		Mounts: []model.MountRecord{
			{Device: "/dev/nvme0n1p2", Mountpoint: "/", FSType: "ext4", ReadOnly: false},
			// /var/lib/postgresql is missing!
		},
		ActiveServices: []string{"nginx.service", "ssh.service"}, // postgresql.service stopped
		ListeningPorts: []model.PortRecord{
			{Proto: "tcp", Address: "0.0.0.0", Port: 22},
		},
		RunningGuests: []model.GuestRecord{},
		RunningDocker: []string{"redis-cache"},
		NetworkAddrs:  []string{"10.0.1.10/24"},
	}

	diff := Compare(before, after)
	if diff.Passed {
		t.Fatalf("expected verify diff to fail, got Passed=true")
	}
	if !diff.RebootDetected {
		t.Fatalf("expected RebootDetected=true")
	}
	if len(diff.MissingMounts) != 1 || diff.MissingMounts[0].Mountpoint != "/var/lib/postgresql" {
		t.Fatalf("unexpected missing mounts: %+v", diff.MissingMounts)
	}
	if len(diff.StoppedServices) != 1 || diff.StoppedServices[0] != "postgresql.service" {
		t.Fatalf("unexpected stopped services: %+v", diff.StoppedServices)
	}
	if len(diff.MissingPorts) != 1 || diff.MissingPorts[0].Port != 5432 {
		t.Fatalf("unexpected missing ports: %+v", diff.MissingPorts)
	}
	if len(diff.MissingGuests) != 1 || diff.MissingGuests[0].ID != "100" {
		t.Fatalf("unexpected missing guests: %+v", diff.MissingGuests)
	}
	if len(diff.MissingDocker) != 1 || diff.MissingDocker[0] != "worker" {
		t.Fatalf("unexpected missing docker: %+v", diff.MissingDocker)
	}
}
