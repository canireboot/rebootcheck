package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func captureRun(t *testing.T, args []string) (int, string, string) {
	t.Helper()

	origOut, origErr := os.Stdout, os.Stderr
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		t.Fatalf("stderr pipe: %v", err)
	}

	os.Stdout = outW
	os.Stderr = errW

	code := run(args)

	_ = outW.Close()
	_ = errW.Close()
	os.Stdout = origOut
	os.Stderr = origErr

	var outBuf, errBuf bytes.Buffer
	_, _ = io.Copy(&outBuf, outR)
	_, _ = io.Copy(&errBuf, errR)
	_ = outR.Close()
	_ = errR.Close()

	return code, outBuf.String(), errBuf.String()
}

func TestCheckRejectsInvalidCategoryWithExit3(t *testing.T) {
	cases := []struct {
		name      string
		args      []string
		wantInErr string
	}{
		{
			name:      "single bogus category with json format",
			args:      []string{"--category", "not-a-real-category", "--format", "json"},
			wantInErr: "not-a-real-category",
		},
		{
			name:      "mixed valid and invalid category",
			args:      []string{"check", "--category", "boot,bogus_cat", "--format", "json"},
			wantInErr: "bogus_cat",
		},
		{
			name:      "trailing comma empty category entry",
			args:      []string{"--category", "boot,"},
			wantInErr: "empty category entry",
		},
		{
			name:      "only comma category entry",
			args:      []string{"--category", ","},
			wantInErr: "empty category entry",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := captureRun(t, tc.args)
			if code != 3 {
				t.Fatalf("expected exit code 3 for %v, got %d (stdout=%q stderr=%q)", tc.args, code, stdout, stderr)
			}
			if strings.TrimSpace(stdout) != "" {
				t.Fatalf("expected empty stdout on invalid category, got %q", stdout)
			}
			if !strings.Contains(stderr, tc.wantInErr) {
				t.Fatalf("expected stderr to mention %q, got %q", tc.wantInErr, stderr)
			}
			if !strings.Contains(stderr, "valid categories:") {
				t.Fatalf("expected stderr to list valid categories, got %q", stderr)
			}
		})
	}
}

func TestCheckRejectsInvalidFormatAndUnexpectedArgsWithExit3(t *testing.T) {
	code, stdout, stderr := captureRun(t, []string{"--format", "yaml"})
	if code != 3 {
		t.Fatalf("expected exit 3 for invalid check --format, got %d (stderr=%q)", code, stderr)
	}
	if strings.TrimSpace(stdout) != "" {
		t.Fatalf("expected empty stdout on invalid check --format, got %q", stdout)
	}
	if !strings.Contains(stderr, "unsupported --format") {
		t.Fatalf("expected unsupported --format message, got %q", stderr)
	}

	code, _, stderr = captureRun(t, []string{"verfy", "baseline.json"})
	if code != 3 {
		t.Fatalf("expected exit 3 for unknown positional arg/subcommand typo, got %d (stderr=%q)", code, stderr)
	}
	if !strings.Contains(stderr, "unexpected argument") {
		t.Fatalf("expected unexpected argument error, got %q", stderr)
	}
}

func TestVerifyRejectsInvalidFormatWithExit3(t *testing.T) {
	tmpDir := t.TempDir()
	snapPath := filepath.Join(tmpDir, "baseline.json")

	// Capture a valid snapshot first so we prove invalid --format fails even with a real baseline file.
	snapCode, _, snapErr := captureRun(t, []string{"snapshot", "-o", snapPath})
	if snapCode != 0 {
		t.Fatalf("expected snapshot exit 0, got %d (stderr=%q)", snapCode, snapErr)
	}

	cases := [][]string{
		{"verify", snapPath, "--format", "bogus"},
		{"verify", "--format", "bogus", snapPath},
		{"verify", snapPath, "--format=markdown"},
		{"verify", snapPath, "--format", ""},
	}

	for _, args := range cases {
		code, stdout, stderr := captureRun(t, args)
		if code != 3 {
			t.Fatalf("expected exit code 3 for %v, got %d (stdout=%q stderr=%q)", args, code, stdout, stderr)
		}
		if strings.TrimSpace(stdout) != "" {
			t.Fatalf("expected empty stdout on invalid verify --format for %v, got %q", args, stdout)
		}
		if !strings.Contains(stderr, "unsupported --format") {
			t.Fatalf("expected unsupported --format stderr for %v, got %q", args, stderr)
		}
	}

	// Valid --format json should succeed (exit 0 or 2 depending on host, never 3) and output JSON.
	code, stdout, stderr := captureRun(t, []string{"verify", snapPath, "--format", "json"})
	if code == 3 {
		t.Fatalf("expected valid verify --format json not to return exit 3 (stderr=%q)", stderr)
	}
	if !strings.HasPrefix(strings.TrimSpace(stdout), "{") {
		t.Fatalf("expected JSON output for verify --format json, got %q", stdout)
	}
}

func TestParseCategoriesAcceptsAllKnownCategories(t *testing.T) {
	raw := "filesystem,boot,storage,services,drift,ordering,network,virtualization,workload"
	cats, err := parseCategories(raw)
	if err != nil {
		t.Fatalf("unexpected error parsing all valid categories: %v", err)
	}
	if len(cats) != 9 {
		t.Fatalf("expected 9 parsed categories, got %d", len(cats))
	}

	empty, err := parseCategories("")
	if err != nil || empty != nil {
		t.Fatalf("expected empty string to select all categories (nil, nil), got (%v, %v)", empty, err)
	}
}

func TestReorderFlagsBeforeArgs(t *testing.T) {
	valueFlags := map[string]bool{"--format": true, "-format": true}
	cases := []struct {
		name string
		in   []string
		want []string
	}{
		{
			name: "trailing --format json after file",
			in:   []string{"/tmp/pre.json", "--format", "json"},
			want: []string{"--format", "json", "/tmp/pre.json"},
		},
		{
			name: "trailing --format=json and --no-color after file",
			in:   []string{"/tmp/pre.json", "--format=json", "--no-color"},
			want: []string{"--format=json", "--no-color", "/tmp/pre.json"},
		},
		{
			name: "double-dash stops flag reordering",
			in:   []string{"--no-color", "--", "--not-a-flag.json"},
			want: []string{"--no-color", "--not-a-flag.json"},
		},
		{
			name: "flags already before positional arg",
			in:   []string{"-format", "text", "--no-color", "baseline.json"},
			want: []string{"-format", "text", "--no-color", "baseline.json"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := reorderFlagsBeforeArgs(tc.in, valueFlags)
			if strings.Join(got, "\x00") != strings.Join(tc.want, "\x00") {
				t.Fatalf("reorderFlagsBeforeArgs(%v) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

func TestSnapshotRejectsUnexpectedArgsWithExit3(t *testing.T) {
	code, stdout, stderr := captureRun(t, []string{"snapshot", "unexpected-positional.json"})
	if code != 3 {
		t.Fatalf("expected exit 3 for unexpected snapshot positional arg, got %d (stdout=%q stderr=%q)", code, stdout, stderr)
	}
	if strings.TrimSpace(stdout) != "" {
		t.Fatalf("expected empty stdout on invalid snapshot args, got %q", stdout)
	}
	if !strings.Contains(stderr, "unexpected argument") {
		t.Fatalf("expected stderr to mention unexpected argument, got %q", stderr)
	}
}
