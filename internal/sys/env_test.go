package sys

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func TestBoundedCommands(t *testing.T) {
	switch os.Getenv("REBOOTCHECK_TEST_CHILD") {
	case "overflow":
		fmt.Print(strings.Repeat("x", maxCmdOutputBytes+1))
		os.Exit(0)
	case "timeout":
		time.Sleep(30 * time.Second)
		os.Exit(0)
	}
	t.Setenv("REBOOTCHECK_TEST_CHILD", "overflow")
	result := NewRealEnv().RunCmd(10*time.Second, os.Args[0], "-test.run=^TestBoundedCommands$")
	if result.Err == nil || result.ExitCode == 0 || len(result.Stdout) > maxCmdOutputBytes {
		t.Errorf("truncated output must fail: exit=%d error=%v size=%d", result.ExitCode, result.Err, len(result.Stdout))
	}
	t.Setenv("REBOOTCHECK_TEST_CHILD", "timeout")
	result = NewRealEnv().RunCmd(100*time.Millisecond, os.Args[0], "-test.run=^TestBoundedCommands$")
	if !errors.Is(result.Err, context.DeadlineExceeded) || result.ExitCode == 0 {
		t.Errorf("deadline not preserved: %+v", result)
	}
}
