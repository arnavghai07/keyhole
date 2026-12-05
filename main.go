// Command keyhole audits what credentials and secrets a local AI coding agent
// (Claude Code, Cursor, Codex, ...) inherits from your machine, and runs agents
// with ephemeral, downscoped credentials. `keyhole audit` is read-only: it
// never writes files, calls the network, or prints raw secrets.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strings"
	"time"

	"github.com/arnavghai07/keyhole/internal/audit"
	"github.com/arnavghai07/keyhole/internal/config"
	"github.com/arnavghai07/keyhole/internal/doctor"
	kexec "github.com/arnavghai07/keyhole/internal/exec"
)

// Build metadata, set at release time with
//
//	-ldflags "-X main.version=... -X main.commit=... -X main.date=..."
//
// A plain `go install module@vX.Y.Z` has no ldflags; buildVersion then falls
// back to the module version and VCS info recorded by the Go toolchain.
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

const usage = `Usage:
  keyhole doctor [--json]
  keyhole init [--aws-role <arn>] [--kube-context <ctx>] [--duration 1h] [--strict]
               [--claude] [--force]
  keyhole audit [--json] [workspace-dir]
  keyhole exec [--profile readonly|elevated] [--aws-role <arn>] [--k8s-sa <ns/sa>]
               [--k8s-elevated-sa <ns/sa>] [--kube-context <ctx>] [--duration 1h]
               [--strict] [--no-config] -- <command...>
  keyhole elevate --reason "<why>" [--duration 10m]
  keyhole approve [--session <dir>] <code>
  keyhole mcp
  keyhole version

Commands:
  doctor    pre-flight check of the sandbox backend, terminal and ambient credentials
            (--json emits a machine-readable report; exits 1 if any check fails)
  init      write .keyhole.json with exec defaults (--claude also wires keyhole mcp
            into .mcp.json and .claude/settings.json for Claude Code)
  audit     read-only audit of credentials and secrets exposed to local AI agents
            (--json emits a machine-readable report, version ` + audit.Version + `)
  exec      run an agent with ephemeral, downscoped credentials in a sandbox
  elevate   from inside a keyhole exec session, ask the user for temporary elevation
  approve   from a second terminal, approve a pending elevation with the code from its prompt
  mcp       stdio MCP server exposing the request_elevation tool to the agent
  version   print the version, commit and build date (also --version, -v)
`

const execUsage = `Usage: keyhole exec [flags] -- <command...>

Runs <command> with ephemeral credentials in a mode-0700 session dir that is
removed on exit. Ambient AWS/Kubernetes/GitHub/GCP credential env vars are
stripped and ~/.aws, ~/.kube, ~/.ssh, ~/.config/gcloud and ~/.config/gh are
hidden by sandbox-exec (macOS) or bubblewrap (Linux) where available.

Defaults are read from .keyhole.json in the current directory, else
~/.config/keyhole/config.json; explicit flags override them.

Flags:
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "audit":
		return runAudit(args, stdout, stderr)
	case "doctor":
		return runDoctor(args[1:], stdout, stderr)
	case "init":
		return runInit(args[1:], ".", stdout, stderr)
	case "exec":
		return runExec(args[1:], stdout, stderr)
	case "elevate":
		return runElevate(args[1:], stdout, stderr)
	case "approve":
		return runApprove(args[1:], stdout, stderr)
	case kexec.ShimCommand: // internal: runs inside the Linux sandbox
		return kexec.RunShim(args[1:])
	case "mcp":
		return runMCP(stdout, stderr)
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0
	case "version", "--version", "-v":
		fmt.Fprint(stdout, versionString())
		return 0
	}
	fmt.Fprintf(stderr, "keyhole: unknown command %q\n\n%s", args[0], usage)
	return 2
}

// buildVersion returns the ldflags version or, for `go install` builds, the
// module version recorded in the binary.
func buildVersion() string {
	if version != "dev" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return strings.TrimPrefix(bi.Main.Version, "v")
	}
	return version
}

// buildCommitDate returns the ldflags commit and date, falling back to the
// VCS stamp recorded by the Go toolchain.
func buildCommitDate() (string, string) {
	c, d := commit, date
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return c, d
	}
	for _, s := range bi.Settings {
		switch {
		case s.Key == "vcs.revision" && c == "none" && s.Value != "":
			c = s.Value
			if len(c) > 7 {
				c = c[:7]
			}
		case s.Key == "vcs.time" && d == "unknown" && s.Value != "":
			d = s.Value
		}
	}
	return c, d
}

func versionString() string {
	c, d := buildCommitDate()
	return fmt.Sprintf("keyhole %s\ncommit: %s\nbuilt:  %s\n", buildVersion(), c, d)
}

func runAudit(args []string, stdout, stderr io.Writer) int {

	jsonOut := false
	workspace := "."
	positional := 0
	for _, a := range args[1:] {
		switch {
		case a == "--json" || a == "-json":
			jsonOut = true
		case a == "-h" || a == "--help":
			fmt.Fprint(stdout, usage)
			return 0
		case strings.HasPrefix(a, "-"):
			fmt.Fprintf(stderr, "keyhole: unknown flag %q\n\n%s", a, usage)
			return 2
		default:
			positional++
			if positional > 1 {
				fmt.Fprintf(stderr, "keyhole: unexpected argument %q\n\n%s", a, usage)
				return 2
			}
			workspace = a
		}
	}

	report := audit.NewReport(audit.Run(audit.DefaultEnv(workspace)))
	if jsonOut {
		if err := audit.WriteJSON(stdout, report); err != nil {
			fmt.Fprintf(stderr, "keyhole: %v\n", err)
			return 1
		}
		return 0
	}
	audit.WriteText(stdout, report)
	return 0
}

func runExec(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("keyhole exec", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, execUsage); fs.PrintDefaults() }
	var o kexec.Options
	fs.StringVar(&o.Profile, "profile", kexec.ProfileReadOnly, "credential profile: readonly or elevated")
	fs.StringVar(&o.AWSRole, "aws-role", "", "IAM role ARN to assume (omit for zero AWS access)")
	fs.StringVar(&o.K8sSA, "k8s-sa", "", "namespace/serviceaccount to mint a short-lived token for")
	fs.StringVar(&o.K8sElevatedSA, "k8s-elevated-sa", "", "namespace/serviceaccount minted on JIT elevation")
	fs.StringVar(&o.KubeContext, "kube-context", "", "kubeconfig context to use instead of current-context")
	fs.DurationVar(&o.Duration, "duration", kexec.DefaultDuration, "lifetime of the session credentials")
	fs.BoolVar(&o.Strict, "strict", false, "fail closed: empty kubeconfig without --k8s-sa, refuse to run without OS sandbox")
	noConfig := fs.Bool("no-config", false, "ignore .keyhole.json and the user config")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if !*noConfig {
		wd, _ := os.Getwd()
		home, _ := os.UserHomeDir()
		cfg, path, err := config.Load(wd, home, os.Getenv)
		if err != nil {
			fmt.Fprintf(stderr, "keyhole exec: config: %v (use --no-config to ignore it)\n", err)
			return 2
		}
		if path != "" {
			if err := applyConfig(&o, cfg, explicitFlags(fs)); err != nil {
				fmt.Fprintf(stderr, "keyhole exec: %s: %v\n", path, err)
				return 2
			}
			o.ConfigFile = path
		}
	}
	o.Command = fs.Args()
	o.Stdin, o.Stdout, o.Stderr = os.Stdin, stdout, stderr
	return kexec.Run(context.Background(), o)
}

// explicitFlags returns the names of the flags set on the command line.
func explicitFlags(fs *flag.FlagSet) map[string]bool {
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	return set
}

// applyConfig fills in the exec options that were not given as flags from
// the config file. extra_deny_paths are always added: they only hide more.
func applyConfig(o *kexec.Options, cfg config.Config, set map[string]bool) error {
	if !set["aws-role"] && cfg.AWSRoleARN != "" {
		o.AWSRole = cfg.AWSRoleARN
	}
	if !set["kube-context"] && cfg.KubeContext != "" {
		o.KubeContext = cfg.KubeContext
	}
	if !set["duration"] {
		d, err := cfg.Duration()
		if err != nil {
			return err
		}
		if d > 0 {
			o.Duration = d
		}
	}
	if !set["strict"] && cfg.Strict {
		o.Strict = true
	}
	o.ExtraDenyPaths = append(o.ExtraDenyPaths, cfg.ExtraDenyPaths...)
	return nil
}

func runDoctor(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("keyhole doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "emit a machine-readable report")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "keyhole doctor: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	return doctorReport(doctor.DefaultEnv(), *jsonOut, stdout, stderr)
}

func doctorReport(env doctor.Env, jsonOut bool, stdout, stderr io.Writer) int {
	r := doctor.Run(env)
	if jsonOut {
		if err := doctor.WriteJSON(stdout, r); err != nil {
			fmt.Fprintf(stderr, "keyhole doctor: %v\n", err)
			return 1
		}
	} else {
		doctor.WriteText(stdout, r)
	}
	if r.Failed() {
		return 1
	}
	return 0
}

func runInit(args []string, dir string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("keyhole init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfg := config.Default()
	fs.StringVar(&cfg.AWSRoleARN, "aws-role", "", "default IAM role ARN for keyhole exec")
	fs.StringVar(&cfg.KubeContext, "kube-context", "", "default kubeconfig context for keyhole exec")
	fs.StringVar(&cfg.AWSSessionDuration, "duration", cfg.AWSSessionDuration, "default session duration")
	fs.BoolVar(&cfg.Strict, "strict", false, "default to --strict")
	force := fs.Bool("force", false, "overwrite an existing "+config.ProjectFile)
	claude := fs.Bool("claude", false, "register keyhole mcp for Claude Code (.mcp.json, .claude/settings.json)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "keyhole init: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	if err := cfg.Validate(); err != nil {
		fmt.Fprintf(stderr, "keyhole init: %v\n", err)
		return 2
	}

	code := 0
	path, err := config.WriteProject(dir, cfg, *force)
	switch {
	case errors.Is(err, config.ErrExists):
		fmt.Fprintf(stderr, "keyhole init: %s: %v\n", path, err)
		if !*claude {
			return 1
		}
	case err != nil:
		fmt.Fprintf(stderr, "keyhole init: %v\n", err)
		return 1
	default:
		fmt.Fprintf(stdout, "keyhole init: wrote %s\n", path)
	}

	if *claude {
		res, err := config.WireClaude(dir)
		report := func(p string, changed bool) {
			if changed {
				fmt.Fprintf(stdout, "keyhole init: updated %s\n", p)
			} else {
				fmt.Fprintf(stdout, "keyhole init: %s already registers keyhole\n", p)
			}
		}
		if err != nil {
			fmt.Fprintf(stderr, "keyhole init: %v\n", err)
			code = 1
		}
		if err == nil || res.MCPChanged {
			report(res.MCPPath, res.MCPChanged)
		}
		if err == nil {
			report(res.SettingsPath, res.SettingsChanged)
		}
	}
	return code
}

func runElevate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("keyhole elevate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	reason := fs.String("reason", "", "why elevated access is needed (shown to the user)")
	dur := fs.Duration("duration", kexec.DefaultElevation, "elevation window (max 1h)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if strings.TrimSpace(*reason) == "" {
		*reason = strings.Join(fs.Args(), " ")
	}
	resp, err := kexec.RequestElevation(os.Getenv("KEYHOLE_SESSION_DIR"),
		kexec.ElevationRequest{Reason: *reason, Duration: dur.Round(time.Second).String()})
	if err != nil {
		fmt.Fprintf(stderr, "keyhole elevate: %v\n", err)
		return 1
	}
	if !resp.OK {
		fmt.Fprintf(stderr, "keyhole elevate: %s\n", resp.Message)
		return 1
	}
	fmt.Fprintln(stdout, resp.Message)
	return 0
}

func runApprove(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("keyhole approve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	session := fs.String("session", "", "session directory shown in the prompt (default: every running session)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: keyhole approve [--session <dir>] <code>")
		return 2
	}
	// Not a security boundary (the variable is easy to unset), just a guard
	// against an agent approving its own request by accident.
	if os.Getenv("KEYHOLE_SESSION_DIR") != "" {
		fmt.Fprintln(stderr, "keyhole approve: run this from a terminal outside the keyhole exec session")
		return 1
	}
	dirs := []string{*session}
	if *session == "" {
		if dirs = kexec.FindSessions(); len(dirs) == 0 {
			fmt.Fprintln(stderr, "keyhole approve: no running keyhole exec session found")
			return 1
		}
	}
	msg := ""
	for _, d := range dirs {
		resp, err := kexec.ApproveElevation(d, fs.Arg(0))
		switch {
		case err != nil:
			if msg == "" {
				msg = err.Error()
			}
		case resp.OK:
			fmt.Fprintf(stdout, "keyhole approve: %s (%s)\n", resp.Message, d)
			return 0
		case msg == "" || !strings.HasPrefix(resp.Message, "no elevation request"):
			msg = resp.Message
		}
	}
	fmt.Fprintf(stderr, "keyhole approve: %s\n", msg)
	return 1
}

func runMCP(stdout, stderr io.Writer) int {
	dir := os.Getenv("KEYHOLE_SESSION_DIR")
	err := kexec.ServeMCP(os.Stdin, stdout, buildVersion(), func(r kexec.ElevationRequest) (kexec.ElevationResponse, error) {
		return kexec.RequestElevation(dir, r)
	})
	if err != nil {
		fmt.Fprintf(stderr, "keyhole mcp: %v\n", err)
		return 1
	}
	return 0
}
