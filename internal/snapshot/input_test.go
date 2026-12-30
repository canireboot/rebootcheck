package snapshot

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRejectUnusableBaselines(t *testing.T) {
	p := filepath.Join(t.TempDir(), "snapshot.json")
	for _, body := range []string{"null", "{}", `{"schema_version":"1.1","host":{},"summary":{"verdict":"SAFE"}}`, `{"schema_version":"2.0","host":{"hostname":"a"},"captured_at":"2026-01-01T00:00:00Z","mounts":[]}`} {
		if err := os.WriteFile(p, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(p); err == nil {
			t.Errorf("accepted invalid baseline %s", body)
		}
	}
}

func TestMissingObservationCannotVerify(t *testing.T) {
	env := newBusinessHostEnv("before", "6.8")
	delete(env.Commands, "ip -o addr show scope global")
	before := Capture(env)
	env.Files["/proc/sys/kernel/random/boot_id"] = "after"
	after := Capture(env)
	if result := Compare(before, after); result.Passed || len(result.VerificationNotes) == 0 {
		t.Fatalf("matching blind spots must not verify: %+v", result)
	}
}

func TestLegacySnapshotAndHostIdentity(t *testing.T) {
	p := filepath.Join(t.TempDir(), "legacy.json")
	if err := os.WriteFile(p, []byte(`{"schema_version":"1.0","captured_at":"2025-01-01T12:00:00Z","host":{"hostname":"old-host"},"mounts":[{"mountpoint":"/"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	before, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	after := before
	after.Host.Hostname = "different-host"
	if r := Compare(before, after); r.Passed || !r.Incomplete {
		t.Fatalf("different host passed: %+v", r)
	}
}

func TestMalformedSnapshotEvidence(t *testing.T) {
	for _, key := range []string{"systemctl list-units --type=service --state=running --no-legend --plain --no-pager", "ip -o addr show scope global"} {
		e := newBusinessHostEnv("before", "6.8")
		cmd := e.Commands[key]
		cmd.Stdout = "unexpected output"
		e.Commands[key] = cmd
		s := Capture(e)
		if r := Compare(s, s); r.Passed || !r.Incomplete {
			t.Errorf("malformed %s passed", key)
		}
	}
}

func TestServiceManagerScope(t *testing.T) {
	e := newBusinessHostEnv("before", "6.8")
	delete(e.Binaries, "systemctl")
	e.Files["/proc/1/comm"] = "systemd\n"
	if s := Capture(e); len(s.CollectionErrors) == 0 {
		t.Fatal("systemd without systemctl cannot be verified")
	}
	e.Files["/proc/1/comm"] = "tini\n"
	before := Capture(e)
	e.Files["/proc/sys/kernel/random/boot_id"] = "after"
	after := Capture(e)
	if r := Compare(before, after); !r.Passed || before.NonSystemdInit != "tini" || len(r.VerificationNotes) == 0 {
		t.Fatalf("unreported service scope: %+v", r)
	}
	e.Files["/proc/1/comm"] = "systemd\n"
	if r := Compare(before, Capture(e)); r.Passed || !r.Incomplete {
		t.Fatal("changed manager was not detected")
	}
}
