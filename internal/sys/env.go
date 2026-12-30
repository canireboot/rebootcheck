package sys

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// FSStat holds filesystem usage statistics.
type FSStat struct {
	TotalBytes  uint64
	FreeBytes   uint64
	AvailBytes  uint64
	TotalInodes uint64
	FreeInodes  uint64
}

// CmdResult holds the output of a read-only external command.
type CmdResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
	Err      error
}

// Incomplete identifies failures independent of the tool's exit conventions.
func (r CmdResult) Incomplete() bool {
	return errors.Is(r.Err, context.DeadlineExceeded) || errors.Is(r.Err, ErrOutputLimit) || errors.Is(r.Err, exec.ErrWaitDelay)
}

// Env abstracts read-only Linux host inspection so checks are deterministic and unit-testable.
type Env interface {
	ReadFile(path string) ([]byte, error)
	FileExists(path string) bool
	IsDir(path string) bool
	ModTime(path string) (time.Time, error)
	Readlink(path string) (string, error)
	ReadDirNames(path string) ([]string, error)
	Glob(pattern string) ([]string, error)
	LookPath(name string) (string, error)
	RunCmd(timeout time.Duration, name string, args ...string) CmdResult
	Statfs(path string) (FSStat, error)
	LocalIPv4s() ([]string, error)
	Hostname() string
	KernelRelease() string
	IsRoot() bool
}

// RealEnv inspects the live local Linux host using strictly read-only operations.
type RealEnv struct{}

func NewRealEnv() *RealEnv {
	return &RealEnv{}
}

func (e *RealEnv) ReadFile(path string) ([]byte, error) {
	return os.ReadFile(path)
}

func (e *RealEnv) FileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func (e *RealEnv) IsDir(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.IsDir()
}

func (e *RealEnv) ModTime(path string) (time.Time, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return time.Time{}, err
	}
	return fi.ModTime(), nil
}

func (e *RealEnv) Readlink(path string) (string, error) {
	return os.Readlink(path)
}

func (e *RealEnv) ReadDirNames(path string) ([]string, error) {
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names, nil
}

func (e *RealEnv) Glob(pattern string) ([]string, error) {
	return filepath.Glob(pattern)
}

func (e *RealEnv) LookPath(name string) (string, error) {
	return exec.LookPath(name)
}

// ErrOutputLimit indicates that a command did not return a complete inventory.
var ErrOutputLimit = errors.New("command output exceeded the capture limit")

const maxCmdOutputBytes = 2 << 20 // 2 MiB safety cap per stream

type limitedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	origLen := len(p)
	remaining := l.limit - l.buf.Len()
	if remaining > 0 {
		if len(p) > remaining {
			p = p[:remaining]
			l.truncated = true
		}
		_, _ = l.buf.Write(p)
	} else {
		l.truncated = true
	}
	return origLen, nil
}

func (l *limitedBuffer) String() string {
	return l.buf.String()
}

func (e *RealEnv) RunCmd(timeout time.Duration, name string, args ...string) CmdResult {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, name, args...)
	stdout := &limitedBuffer{limit: maxCmdOutputBytes}
	stderr := &limitedBuffer{limit: maxCmdOutputBytes}
	// Bound waits for inherited pipes if a subprocess outlives its parent.
	cmd.WaitDelay = time.Second
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C")

	err := cmd.Run()
	if ctx.Err() != nil {
		err = ctx.Err()
	} else if stdout.truncated || stderr.truncated {
		err = ErrOutputLimit
	}
	exitCode := 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = -1
		}
	}
	return CmdResult{
		Stdout:   stdout.String(),
		Stderr:   stderr.String(),
		ExitCode: exitCode,
		Err:      err,
	}
}

func (e *RealEnv) Statfs(path string) (FSStat, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return FSStat{}, err
	}
	bsize := uint64(st.Bsize)
	return FSStat{
		TotalBytes:  st.Blocks * bsize,
		FreeBytes:   st.Bfree * bsize,
		AvailBytes:  st.Bavail * bsize,
		TotalInodes: st.Files,
		FreeInodes:  st.Ffree,
	}, nil
}

func (e *RealEnv) LocalIPv4s() ([]string, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, a := range addrs {
		if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil {
			if v4 := ipNet.IP.To4(); v4 != nil {
				out = append(out, v4.String())
			}
		}
	}
	return out, nil
}

func (e *RealEnv) Hostname() string {
	h, err := os.Hostname()
	if err != nil {
		return "unknown"
	}
	return h
}

func (e *RealEnv) KernelRelease() string {
	var uts syscall.Utsname
	if err := syscall.Uname(&uts); err == nil {
		buf := make([]byte, 0, len(uts.Release))
		for _, c := range uts.Release {
			if c == 0 {
				break
			}
			buf = append(buf, byte(c))
		}
		if len(buf) > 0 {
			return string(buf)
		}
	}
	if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		return strings.TrimSpace(string(b))
	}
	return "unknown"
}

func (e *RealEnv) IsRoot() bool {
	return os.Geteuid() == 0
}
