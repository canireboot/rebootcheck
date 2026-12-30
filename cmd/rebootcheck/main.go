package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/canireboot/rebootcheck/internal/checks"
	"github.com/canireboot/rebootcheck/internal/model"
	"github.com/canireboot/rebootcheck/internal/output"
	"github.com/canireboot/rebootcheck/internal/snapshot"
	"github.com/canireboot/rebootcheck/internal/sys"
)

var version = "0.1.1"

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) > 0 {
		switch args[0] {
		case "check":
			return runCheck(args[1:])
		case "snapshot":
			return runSnapshot(args[1:])
		case "verify":
			return runVerify(args[1:])
		case "list-checks":
			return runListChecks()
		case "version", "--version", "-v":
			fmt.Printf("rebootcheck v%s\n", version)
			return 0
		case "help", "--help", "-h":
			printUsage()
			return 0
		}
	}
	// Default command is `check`
	return runCheck(args)
}

func validCategoryList() ([]model.Category, map[model.Category]bool) {
	seen := make(map[model.Category]bool)
	var ordered []model.Category
	for _, c := range checks.AllChecks() {
		if !seen[c.Category] {
			seen[c.Category] = true
			ordered = append(ordered, c.Category)
		}
	}
	return ordered, seen
}

func formatValidCategories(cats []model.Category) string {
	names := make([]string, len(cats))
	for i, c := range cats {
		names[i] = string(c)
	}
	return strings.Join(names, ", ")
}

func parseCategories(raw string) (map[model.Category]bool, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	ordered, valid := validCategoryList()
	catMap := make(map[model.Category]bool)
	var invalid []string
	for _, part := range strings.Split(raw, ",") {
		p := strings.TrimSpace(strings.ToLower(part))
		if p == "" {
			return nil, fmt.Errorf("invalid --category %q: empty category entry (valid categories: %s)", raw, formatValidCategories(ordered))
		}
		cat := model.Category(p)
		if !valid[cat] {
			invalid = append(invalid, p)
			continue
		}
		catMap[cat] = true
	}
	if len(invalid) > 0 {
		return nil, fmt.Errorf("invalid --category %q (valid categories: %s)", strings.Join(invalid, ", "), formatValidCategories(ordered))
	}
	if len(catMap) == 0 {
		return nil, fmt.Errorf("invalid --category %q (valid categories: %s)", raw, formatValidCategories(ordered))
	}
	return catMap, nil
}

func runCheck(args []string) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	format := fs.String("format", "text", "Output format: text, json, markdown")
	category := fs.String("category", "", "Comma-separated categories to run (filesystem,boot,storage,services,drift,ordering,network,virtualization,workload)")
	onlyIssues := fs.Bool("only-issues", false, "Hide PASS and INFO items in text/markdown output")
	noColor := fs.Bool("no-color", false, "Disable ANSI color output")
	strict := fs.Bool("strict", false, "Exit 2 on WARN/HIGH as well as CRITICAL")
	fs.Usage = printUsage

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 3
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "unexpected argument %q (run 'rebootcheck --help' for usage)\n", fs.Arg(0))
		return 3
	}

	fmtMode := strings.ToLower(strings.TrimSpace(*format))
	switch fmtMode {
	case "text", "json", "markdown", "md":
	default:
		fmt.Fprintf(os.Stderr, "unsupported --format %q (use text, json, or markdown)\n", *format)
		return 3
	}

	catMap, err := parseCategories(*category)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 3
	}

	env := sys.NewRealEnv()
	rep := checks.RunAll(env, checks.Options{
		Categories:  catMap,
		ToolVersion: version,
	})
	if len(catMap) > 0 && rep.Summary.TotalChecks == 0 && len(rep.SkippedChecks) == 0 {
		fmt.Fprintf(os.Stderr, "no checks matched --category %q\n", *category)
		return 3
	}

	useColor := !*noColor && isTerminal()

	switch fmtMode {
	case "json":
		if err := output.RenderJSON(os.Stdout, rep); err != nil {
			fmt.Fprintf(os.Stderr, "error encoding json: %v\n", err)
			return 3
		}
	case "markdown", "md":
		output.RenderMarkdown(os.Stdout, rep, *onlyIssues)
	case "text":
		output.RenderText(os.Stdout, rep, output.TextOptions{
			Color:      useColor,
			OnlyIssues: *onlyIssues,
		})
	}

	switch rep.Summary.Verdict {
	case model.VerdictDoNotReboot:
		return 2
	case model.VerdictCaution:
		if *strict {
			return 2
		}
		return 1
	default:
		return 0
	}
}

func runSnapshot(args []string) int {
	fs := flag.NewFlagSet("snapshot", flag.ContinueOnError)
	outPath := fs.String("o", "pre-reboot.json", "Path to write snapshot JSON file")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 3
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "unexpected argument %q for snapshot (usage: rebootcheck snapshot [-o file.json])\n", fs.Arg(0))
		return 3
	}

	env := sys.NewRealEnv()
	snap := snapshot.Capture(env)
	if err := snapshot.Save(*outPath, snap); err != nil {
		fmt.Fprintf(os.Stderr, "failed to save snapshot: %v\n", err)
		return 3
	}
	if snap.NonSystemdInit != "" {
		fmt.Fprintf(os.Stderr, "PID 1 is %q. Systemd service inventory is not applicable.\n", snap.NonSystemdInit)
	}
	for _, reason := range snap.CollectionErrors {
		fmt.Fprintf(os.Stderr, "Incomplete snapshot: %s\n", reason)
	}
	fmt.Printf("Saved pre-reboot snapshot to %s (%d mounts, %d active services, %d listening ports, %d guests, %d docker containers)\n",
		*outPath, len(snap.Mounts), len(snap.ActiveServices), len(snap.ListeningPorts), len(snap.RunningGuests), len(snap.RunningDocker))
	return 0
}

func runVerify(args []string) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	format := fs.String("format", "text", "Output format: text, json")
	noColor := fs.Bool("no-color", false, "Disable ANSI color output")
	// Reorder flags before positional args so both `verify --format json pre.json`
	// and `verify pre.json --format json` work naturally.
	reordered := reorderFlagsBeforeArgs(args, map[string]bool{"--format": true, "-format": true})
	if err := fs.Parse(reordered); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 3
	}

	fmtMode := strings.ToLower(strings.TrimSpace(*format))
	switch fmtMode {
	case "text", "json":
	default:
		fmt.Fprintf(os.Stderr, "unsupported --format %q for verify (use text or json)\n", *format)
		return 3
	}

	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: rebootcheck verify [flags] <pre-reboot.json>")
		return 3
	}

	baseline, err := snapshot.Load(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to load snapshot %s: %v\n", fs.Arg(0), err)
		return 3
	}

	env := sys.NewRealEnv()
	current := snapshot.Capture(env)
	res := snapshot.Compare(baseline, current)

	switch fmtMode {
	case "json":
		if err := output.RenderJSON(os.Stdout, res); err != nil {
			fmt.Fprintf(os.Stderr, "error encoding json: %v\n", err)
			return 3
		}
	case "text":
		output.RenderVerifyText(os.Stdout, res, !*noColor && isTerminal())
	}

	if !res.Passed {
		return 2
	}
	return 0
}

func runListChecks() int {
	fmt.Println("Available RebootCheck Audit Modules:")
	fmt.Println(strings.Repeat("─", 72))
	for _, c := range checks.AllChecks() {
		fmt.Printf("%-24s [%-14s] %s\n", c.ID, c.Category, c.Name)
		fmt.Printf("  %s\n\n", c.Description)
	}
	return 0
}

func reorderFlagsBeforeArgs(args []string, valueFlags map[string]bool) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			if !strings.Contains(a, "=") && valueFlags[a] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		} else {
			pos = append(pos, a)
		}
	}
	return append(flags, pos...)
}

func isTerminal() bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	fi, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

func printUsage() {
	fmt.Printf(`rebootcheck v%s — Pre-reboot risk assessment for Linux servers & Proxmox VE hosts
Strictly 100%% read-only · Zero dependencies · Debian/Ubuntu/Proxmox/RHEL/Rocky/Alma/SUSE/Arch

Usage:
  rebootcheck [check] [flags]               Run read-only pre-reboot risk assessment (default)
  rebootcheck snapshot [-o file.json]       Capture pre-reboot baseline state
  rebootcheck verify [flags] <file.json>    Verify mounts, services, ports, and guests after reboot
  rebootcheck list-checks                   List all built-in audit modules
  rebootcheck version                       Show binary version
  rebootcheck help | -h | --help            Show this help message

Flags for check:
  --format text|json|markdown   Output format (default: text)
  --category <list>             Filter categories: filesystem,boot,storage,services,drift,ordering,network,virtualization,workload
  --only-issues                 Hide PASS and INFO items
  --strict                      Return exit code 2 on WARN/HIGH as well as CRITICAL
  --no-color                    Disable ANSI terminal colors

Flags for verify:
  --format text|json            Output format (default: text)
  --no-color                    Disable ANSI terminal colors

Examples:
  sudo rebootcheck
  sudo rebootcheck --category drift,ordering --only-issues
  sudo rebootcheck --format json --strict
  sudo rebootcheck snapshot -o /var/tmp/pre.json && sudo reboot
  sudo rebootcheck verify /var/tmp/pre.json --format json

Exit Codes:
  0  SAFE           No warnings or blocking risks detected
  1  CAUTION        Warnings or high-risk drift detected (review before reboot)
  2  DO_NOT_REBOOT  Critical boot blocker, quorum loss, or failed verification
  3  ERROR          Invalid usage or runtime failure
`, version)
}
