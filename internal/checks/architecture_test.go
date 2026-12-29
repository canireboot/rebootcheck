package checks

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	// internal/checks -> repo root
	root := filepath.Clean(filepath.Join(wd, "..", ".."))
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("failed to locate repo root from %s: %v", wd, err)
	}
	return root
}

// TestArchitecturalSysEnvIsolation enforces ADR-002 structurally:
// all host filesystem, process, network, and command inspection inside internal/checks/**
// must flow through internal/sys.Env so check mode stays deterministic, mockable, and 100% read-only.
func TestArchitecturalSysEnvIsolation(t *testing.T) {
	root := repoRoot(t)
	checksDir := filepath.Join(root, "internal", "checks")

	forbiddenImports := map[string]string{
		"os/exec": "use sys.Env.RunCmd / sys.Env.LookPath instead of os/exec",
		"syscall": "use sys.Env.Statfs / sys.Env abstractions instead of direct syscalls",
	}
	forbiddenCalls := map[string]map[string]bool{
		"os": {
			"ReadFile":  true,
			"WriteFile": true,
			"Open":      true,
			"OpenFile":  true,
			"Create":    true,
			"Stat":      true,
			"Lstat":     true,
			"ReadDir":   true,
			"Readlink":  true,
			"Remove":    true,
			"RemoveAll": true,
			"Mkdir":     true,
			"MkdirAll":  true,
			"Rename":    true,
			"Chmod":     true,
			"Chown":     true,
			"Hostname":  true,
			"Geteuid":   true,
		},
		"filepath": {
			"Glob":         true,
			"EvalSymlinks": true,
			"Walk":         true,
			"WalkDir":      true,
		},
		"net": {
			"InterfaceAddrs": true,
			"Interfaces":     true,
		},
	}

	fset := token.NewFileSet()
	err := filepath.WalkDir(checksDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}

		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Errorf("parse %s: %v", path, err)
			return nil
		}

		rel, _ := filepath.Rel(root, path)
		pkgAliases := make(map[string]string) // local ident -> import path
		for _, imp := range file.Imports {
			impPath, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				continue
			}
			if reason, banned := forbiddenImports[impPath]; banned {
				t.Errorf("%s imports forbidden package %q (%s)", rel, impPath, reason)
			}
			localName := filepath.Base(impPath)
			if imp.Name != nil && imp.Name.Name != "_" && imp.Name.Name != "." {
				localName = imp.Name.Name
			}
			pkgAliases[localName] = impPath
		}

		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			ident, ok := sel.X.(*ast.Ident)
			if !ok {
				return true
			}
			impPath, known := pkgAliases[ident.Name]
			if !known {
				return true
			}
			basePkg := filepath.Base(impPath)
			if methods, has := forbiddenCalls[basePkg]; has && methods[sel.Sel.Name] {
				pos := fset.Position(call.Pos())
				t.Errorf("%s:%d calls %s.%s directly; route host access through sys.Env", rel, pos.Line, basePkg, sel.Sel.Name)
			}
			return true
		})

		return nil
	})
	if err != nil {
		t.Fatalf("walk internal/checks: %v", err)
	}
}

// TestArchitecturalReadOnlyCommands inspects all env.RunCmd(...) calls across internal/checks/**
// to guarantee rebootcheck never invokes mutating commands or D-Bus-dependent netplan status.
func TestArchitecturalReadOnlyCommands(t *testing.T) {
	root := repoRoot(t)
	checksDir := filepath.Join(root, "internal", "checks")

	bannedCommands := map[string]string{
		"reboot":      "never invoke reboot from read-only checks",
		"shutdown":    "never invoke shutdown from read-only checks",
		"poweroff":    "never invoke poweroff from read-only checks",
		"halt":        "never invoke halt from read-only checks",
		"mount":       "never mount filesystems from read-only checks",
		"umount":      "never unmount filesystems from read-only checks",
		"ifreload":    "never apply network configs from read-only checks",
		"ifup":        "never modify interfaces from read-only checks",
		"ifdown":      "never modify interfaces from read-only checks",
		"rm":          "never delete files from read-only checks",
		"mv":          "never move files from read-only checks",
		"chmod":       "never mutate permissions from read-only checks",
		"chown":       "never mutate ownership from read-only checks",
		"kill":        "never signal processes from read-only checks",
		"pkill":       "never signal processes from read-only checks",
		"mkfs":        "never format block devices from read-only checks",
		"update-grub": "never regenerate bootloader configs from read-only checks",
	}

	bannedSubcommands := map[string]map[string]string{
		"netplan": {
			"apply":    "mutates live networking; use read-only `netplan get`",
			"generate": "writes generated configs; use read-only `netplan get`",
			"try":      "mutates live networking; use read-only `netplan get`",
			"status":   "depends on systemd/D-Bus and skips YAML validation (ADR-004); use `netplan get`",
		},
		"systemctl": {
			"start":         "mutates service state",
			"stop":          "mutates service state",
			"restart":       "mutates service state",
			"reload":        "mutates service state",
			"try-restart":   "mutates service state",
			"enable":        "mutates boot unit state",
			"disable":       "mutates boot unit state",
			"mask":          "mutates boot unit state",
			"unmask":        "mutates boot unit state",
			"daemon-reload": "mutates systemd state",
			"isolate":       "mutates systemd target",
			"reboot":        "mutates host power state",
			"poweroff":      "mutates host power state",
		},
		"ceph": {
			"set":      "mutates cluster flags",
			"unset":    "mutates cluster flags",
			"reweight": "mutates OSD weights",
			"purge":    "mutates cluster state",
			"destroy":  "mutates cluster state",
		},
		"zpool": {
			"import":  "mutates pool state",
			"export":  "mutates pool state",
			"destroy": "mutates pool state",
			"create":  "mutates pool state",
			"scrub":   "mutates pool state",
			"offline": "mutates pool state",
			"online":  "mutates pool state",
			"replace": "mutates pool state",
			"set":     "mutates pool properties",
		},
		"iptables": {
			"-A": "mutates firewall rules",
			"-I": "mutates firewall rules",
			"-D": "mutates firewall rules",
			"-F": "mutates firewall rules",
			"-X": "mutates firewall rules",
			"-P": "mutates firewall rules",
		},
	}

	strLiteral := func(expr ast.Expr) (string, bool) {
		lit, ok := expr.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return "", false
		}
		v, err := strconv.Unquote(lit.Value)
		return v, err == nil
	}

	fset := token.NewFileSet()
	err := filepath.WalkDir(checksDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}

		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Errorf("parse %s: %v", path, err)
			return nil
		}
		rel, _ := filepath.Rel(root, path)

		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "RunCmd" || len(call.Args) < 2 {
				return true
			}
			cmdName, ok := strLiteral(call.Args[1])
			if !ok {
				return true
			}
			pos := fset.Position(call.Pos())
			if reason, banned := bannedCommands[cmdName]; banned {
				t.Errorf("%s:%d invokes forbidden command %q (%s)", rel, pos.Line, cmdName, reason)
			}
			if subRules, has := bannedSubcommands[cmdName]; has {
				for _, arg := range call.Args[2:] {
					if val, ok := strLiteral(arg); ok {
						if reason, banned := subRules[val]; banned {
							t.Errorf("%s:%d invokes forbidden %q argument %q (%s)", rel, pos.Line, cmdName, val, reason)
						}
					}
				}
			}
			return true
		})

		return nil
	})
	if err != nil {
		t.Fatalf("walk internal/checks: %v", err)
	}
}

func extractSyncBlock(t *testing.T, markdown, name string) string {
	t.Helper()
	startTag := "<!-- sync:" + name + ":start -->"
	endTag := "<!-- sync:" + name + ":end -->"
	startIdx := strings.Index(markdown, startTag)
	endIdx := strings.Index(markdown, endTag)
	if startIdx == -1 || endIdx == -1 || endIdx <= startIdx {
		t.Fatalf("README.md missing or malformed sync marker block %q (%s ... %s)", name, startTag, endTag)
	}
	return strings.TrimSpace(markdown[startIdx+len(startTag) : endIdx])
}

// TestRepositoryPublicContracts prevents downstream sync breakages (incident RC-04),
// stale repository references (incident RC-05), dependency leaks (ADR-001), version drift,
// and shell syntax errors in scripts/install.sh.
func TestRepositoryPublicContracts(t *testing.T) {
	root := repoRoot(t)

	// 1. go.mod must remain dependency-free and use canonical module path
	goModBytes, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	goMod := string(goModBytes)
	if !strings.Contains(goMod, "module github.com/canireboot/rebootcheck") {
		t.Errorf("go.mod must declare canonical module github.com/canireboot/rebootcheck")
	}
	for _, line := range strings.Split(goMod, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "require") {
			t.Errorf("go.mod must have zero third-party dependencies, found: %q", line)
		}
	}

	// 2. README.md sync markers and forbidden stale/unsafe claims (prevents website auto-sync CI failure)
	readmeBytes, err := os.ReadFile(filepath.Join(root, "README.md"))
	if err != nil {
		t.Fatalf("read README.md: %v", err)
	}
	readme := string(readmeBytes)

	forbiddenPatterns := []*regexp.Regexp{
		regexp.MustCompile(`(?i)under 200ms`),
		regexp.MustCompile(`(?i)2\.5 MB`),
		regexp.MustCompile(`(?i)3\.26 MiB`),
		regexp.MustCompile(`(?i)Go 1\.22`),
		regexp.MustCompile(`(?i)ansible\.builtin\.reboot`),
		regexp.MustCompile(`failed_when:\s*preflight\.rc\s*==\s*2`),
		regexp.MustCompile(`(?i)reload2027/rebootcheck`),
	}
	for _, re := range forbiddenPatterns {
		if re.MatchString(readme) {
			t.Errorf("README.md contains forbidden stale/unsafe pattern %q", re.String())
		}
	}

	exitBlock := extractSyncBlock(t, readme, "exit-codes")
	var foundCodes []string
	reExitRow := regexp.MustCompile(`^\|\s*` + "`?" + `(\d+)` + "`?" + `\s*\|`)
	for _, line := range strings.Split(exitBlock, "\n") {
		if m := reExitRow.FindStringSubmatch(strings.TrimSpace(line)); len(m) == 2 {
			foundCodes = append(foundCodes, m[1])
		}
	}
	if strings.Join(foundCodes, ",") != "0,1,2,3" {
		t.Errorf("README.md sync:exit-codes block must define exit codes 0,1,2,3 in order, got %q", strings.Join(foundCodes, ","))
	}

	ansibleBlock := extractSyncBlock(t, readme, "ansible-play")
	if !strings.Contains(ansibleBlock, "```yaml") && !strings.Contains(ansibleBlock, "```yml") {
		t.Errorf("README.md sync:ansible-play block must contain a fenced yaml code block")
	}
	if !strings.Contains(ansibleBlock, "ansible.builtin.command") {
		t.Errorf("README.md sync:ansible-play block must use ansible.builtin.command")
	}
	if strings.Contains(ansibleBlock, "ansible.builtin.reboot") {
		t.Errorf("README.md sync:ansible-play block must stay strictly read-only (no ansible.builtin.reboot)")
	}

	distrosBlock := extractSyncBlock(t, readme, "distros")
	if distrosBlock == "" {
		t.Errorf("README.md sync:distros block must not be empty")
	}

	// 3. scripts/install.sh must reference canonical repo and pass POSIX sh -n syntax check
	installPath := filepath.Join(root, "scripts", "install.sh")
	installBytes, err := os.ReadFile(installPath)
	if err != nil {
		t.Fatalf("read scripts/install.sh: %v", err)
	}
	installScript := string(installBytes)
	if strings.Contains(installScript, "reload2027") {
		t.Errorf("scripts/install.sh still references legacy reload2027 repository")
	}
	if !strings.Contains(installScript, "canireboot/rebootcheck") {
		t.Errorf("scripts/install.sh must reference canireboot/rebootcheck")
	}
	if shPath, err := exec.LookPath("sh"); err == nil {
		if out, err := exec.Command(shPath, "-n", installPath).CombinedOutput(); err != nil {
			t.Errorf("scripts/install.sh failed `sh -n` syntax check: %v\n%s", err, string(out))
		}
	}

	// 4. Version consistency across Makefile, cmd/rebootcheck/main.go, and internal/checks/registry.go
	extractVersion := func(relPath string, re *regexp.Regexp) string {
		b, err := os.ReadFile(filepath.Join(root, relPath))
		if err != nil {
			t.Fatalf("read %s: %v", relPath, err)
		}
		m := re.FindStringSubmatch(string(b))
		if len(m) != 2 {
			t.Fatalf("could not extract version from %s using %q", relPath, re.String())
		}
		return m[1]
	}

	makeVer := extractVersion("Makefile", regexp.MustCompile(`(?m)^VERSION\s*:=\s*([0-9]+\.[0-9]+\.[0-9]+)\s*$`))
	mainVer := extractVersion(filepath.Join("cmd", "rebootcheck", "main.go"), regexp.MustCompile(`var\s+version\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"`))
	regVer := extractVersion(filepath.Join("internal", "checks", "registry.go"), regexp.MustCompile(`toolVersion\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"`))
	if makeVer != mainVer || makeVer != regVer {
		t.Errorf("CLI version mismatch: Makefile=%q cmd/rebootcheck/main.go=%q internal/checks/registry.go=%q", makeVer, mainVer, regVer)
	}
}
