package sys

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// MockEnv provides an in-memory Linux host fixture for testing all failure scenarios.
type MockEnv struct {
	Host     string
	Kernel   string
	Root     bool
	Files    map[string]string
	Dirs     map[string][]string
	ModTimes map[string]time.Time
	Links    map[string]string
	Binaries map[string]string
	Commands map[string]CmdResult
	Stats    map[string]FSStat
	LocalIPs []string
}

func NewMockEnv() *MockEnv {
	return &MockEnv{
		Host:     "prod-node-01",
		Kernel:   "6.8.12-4-pve",
		Root:     true,
		Files:    make(map[string]string),
		Dirs:     make(map[string][]string),
		ModTimes: make(map[string]time.Time),
		Links:    make(map[string]string),
		Binaries: make(map[string]string),
		Commands: make(map[string]CmdResult),
		Stats:    make(map[string]FSStat),
	}
}

func (m *MockEnv) ReadFile(path string) ([]byte, error) {
	if content, ok := m.Files[path]; ok {
		return []byte(content), nil
	}
	return nil, os.ErrNotExist
}

func (m *MockEnv) FileExists(path string) bool {
	if _, ok := m.Files[path]; ok {
		return true
	}
	if _, ok := m.Dirs[path]; ok {
		return true
	}
	return false
}

func (m *MockEnv) IsDir(path string) bool {
	_, ok := m.Dirs[path]
	return ok
}

func (m *MockEnv) ModTime(path string) (time.Time, error) {
	if mt, ok := m.ModTimes[path]; ok {
		return mt, nil
	}
	if m.FileExists(path) {
		return time.Unix(1700000000, 0), nil
	}
	return time.Time{}, os.ErrNotExist
}

func (m *MockEnv) Readlink(path string) (string, error) {
	if target, ok := m.Links[path]; ok {
		return target, nil
	}
	return "", os.ErrNotExist
}

func (m *MockEnv) ReadDirNames(path string) ([]string, error) {
	if entries, ok := m.Dirs[path]; ok {
		cp := make([]string, len(entries))
		copy(cp, entries)
		return cp, nil
	}
	// Also synthesize entries from Files under path
	prefix := strings.TrimRight(path, "/") + "/"
	seen := make(map[string]bool)
	for f := range m.Files {
		if strings.HasPrefix(f, prefix) {
			rest := strings.TrimPrefix(f, prefix)
			part := strings.SplitN(rest, "/", 2)[0]
			if part != "" {
				seen[part] = true
			}
		}
	}
	if len(seen) == 0 {
		return nil, os.ErrNotExist
	}
	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	sort.Strings(out)
	return out, nil
}

func (m *MockEnv) Glob(pattern string) ([]string, error) {
	var matches []string
	seen := make(map[string]bool)
	for f := range m.Files {
		ok, err := filepath.Match(pattern, f)
		if err == nil && ok && !seen[f] {
			seen[f] = true
			matches = append(matches, f)
		}
	}
	for d := range m.Dirs {
		ok, err := filepath.Match(pattern, d)
		if err == nil && ok && !seen[d] {
			seen[d] = true
			matches = append(matches, d)
		}
	}
	sort.Strings(matches)
	return matches, nil
}

func (m *MockEnv) LookPath(name string) (string, error) {
	if p, ok := m.Binaries[name]; ok {
		return p, nil
	}
	return "", errors.New("not found")
}

func (m *MockEnv) RunCmd(_ time.Duration, name string, args ...string) CmdResult {
	key := name
	if len(args) > 0 {
		key = name + " " + strings.Join(args, " ")
	}
	if res, ok := m.Commands[key]; ok {
		return res
	}
	return CmdResult{ExitCode: 127, Err: errors.New("command not mocked: " + key)}
}

func (m *MockEnv) Statfs(path string) (FSStat, error) {
	if st, ok := m.Stats[path]; ok {
		return st, nil
	}
	return FSStat{}, os.ErrNotExist
}

func (m *MockEnv) LocalIPv4s() ([]string, error) {
	if len(m.LocalIPs) > 0 {
		out := make([]string, len(m.LocalIPs))
		copy(out, m.LocalIPs)
		return out, nil
	}
	return nil, os.ErrNotExist
}

func (m *MockEnv) Hostname() string      { return m.Host }
func (m *MockEnv) KernelRelease() string { return m.Kernel }
func (m *MockEnv) IsRoot() bool          { return m.Root }
