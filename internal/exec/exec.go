// Package exec implements `keyhole exec`: run an AI agent (or any command)
// with ephemeral, downscoped credentials, ambient credential stores hidden by
// an OS sandbox where available, and 1-keystroke just-in-time elevation.
package exec

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	osexec "os/exec"
	"os/signal"
	"os/user"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	ProfileReadOnly = "readonly"
	ProfileElevated = "elevated"
	DefaultDuration = time.Hour
	killGrace       = 10 * time.Second
)

// Options configures one `keyhole exec` invocation.
type Options struct {
	Profile       string
	AWSRole       string
	K8sSA         string
	K8sElevatedSA string
	KubeContext   string
	Duration      time.Duration
	Strict        bool
	Command       []string

	// ExtraDenyPaths are additional files or dirs to hide from the agent
	// (absolute, ~/..., or relative to WorkDir). Paths that do not exist when
	// the session starts are skipped.
	ExtraDenyPaths []string
	// ConfigFile is the keyhole config the options were loaded from, if any.
	// It is hidden from the agent too, so the agent cannot rewrite the
	// defaults of the user's next session (e.g. swap in a broader role).
	ConfigFile string

	Stdin          io.Reader
	Stdout, Stderr io.Writer
	Environ        []string // ambient environment (default os.Environ())
	Home, WorkDir  string

	// Test hooks.
	runner    CommandRunner
	prompter  Prompter
	signals   chan os.Signal
	noSandbox bool
}

func (o *Options) normalize() error {
	if o.Profile == "" {
		o.Profile = ProfileReadOnly
	}
	if o.Profile != ProfileReadOnly && o.Profile != ProfileElevated {
		return fmt.Errorf("invalid --profile %q (want readonly or elevated)", o.Profile)
	}
	if o.Duration == 0 {
		o.Duration = DefaultDuration
	}
	if o.Duration < 0 {
		return errors.New("--duration must be positive")
	}
	if len(o.Command) == 0 {
		return errors.New("missing command: keyhole exec [flags] -- <command...>")
	}
	if o.AWSRole != "" && !strings.HasPrefix(o.AWSRole, "arn:") {
		return fmt.Errorf("invalid --aws-role %q: want an IAM role ARN", o.AWSRole)
	}
	for _, sa := range []string{o.K8sSA, o.K8sElevatedSA} {
		if sa != "" {
			if _, _, err := ParseServiceAccount(sa); err != nil {
				return err
			}
		}
	}
	if o.Stdout == nil {
		o.Stdout = os.Stdout
	}
	if o.Stderr == nil {
		o.Stderr = os.Stderr
	}
	if o.Environ == nil {
		o.Environ = os.Environ()
	}
	if o.Home == "" {
		o.Home, _ = os.UserHomeDir()
	}
	if o.WorkDir == "" {
		o.WorkDir, _ = os.Getwd()
	}
	if o.runner == nil {
		o.runner = execRunner{}
	}
	if o.prompter == nil {
		o.prompter = ttyPrompter{}
	}
	return nil
}

func currentUser() string {
	if u, err := user.Current(); err == nil {
		name := u.Username
		if i := strings.LastIndexAny(name, `\/`); i >= 0 {
			name = name[i+1:]
		}
		return name
	}
	return ""
}

// Run executes the command and returns its exit code. The session directory
// is removed before Run returns, including after SIGINT/SIGTERM/SIGHUP.
func Run(parent context.Context, o Options) int {
	if err := o.normalize(); err != nil {
		fmt.Fprintf(o.stderr(), "keyhole exec: %v\n", err)
		return 2
	}
	errf := func(format string, a ...any) { fmt.Fprintf(o.Stderr, "keyhole exec: "+format+"\n", a...) }

	sess, err := NewSession()
	if err != nil {
		errf("create session dir: %v", err)
		return 1
	}
	defer func() {
		if err := sess.Close(); err != nil {
			errf("WARNING: could not remove session dir %s: %v", sess.Dir, err)
		}
	}()

	sigs := o.signals
	if sigs == nil {
		sigs = make(chan os.Signal, 4)
		signal.Notify(sigs, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
		defer signal.Stop(sigs)
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()

	// One goroutine owns signal handling for the whole lifetime.
	var (
		childMu  sync.Mutex
		child    *os.Process
		jc       *jobControl // set before child; read only after child != nil
		gotSig   os.Signal
		finished = make(chan struct{})
	)
	defer close(finished)
	go func() {
		for {
			select {
			case <-finished:
				return
			case s := <-sigs:
				childMu.Lock()
				p := child
				if gotSig == nil {
					gotSig = s
				}
				childMu.Unlock()
				if p == nil {
					cancel() // still setting up: abort minting
					continue
				}
				kill := func() { _ = p.Kill() }
				if jc != nil {
					// The child's group owns the terminal, so this signal
					// did not come from it (not even SIGINT): forward it to
					// the whole group.
					kill = jc.kill
					if err := jc.signal(s); err != nil {
						kill()
						continue
					}
					if s == os.Interrupt {
						continue
					}
				} else {
					if s == os.Interrupt {
						continue // same process group: the child got Ctrl-C itself
					}
					if err := p.Signal(s); err != nil {
						kill()
						continue
					}
				}
				go func() {
					select {
					case <-finished:
					case <-time.After(killGrace):
						kill()
					}
				}()
			}
		}
	}()

	// Credentials.
	creds := &CredentialManager{
		Session:  sess,
		Region:   firstNonEmpty(lookupEnv(o.Environ, "AWS_REGION"), lookupEnv(o.Environ, "AWS_DEFAULT_REGION")),
		Deadline: time.Now().Add(o.Duration),
		Kube: &KubeProvider{Runner: o.runner, Env: o.Environ, SA: o.K8sSA,
			ElevatedSA: o.K8sElevatedSA, Strict: o.Strict, Context: o.KubeContext},
	}
	if o.AWSRole != "" {
		creds.AWS = &AWSProvider{RoleARN: o.AWSRole, Runner: o.runner, Env: o.Environ, User: currentUser()}
	}
	elevated := o.Profile == ProfileElevated
	grant, err := creds.Apply(ctx, elevated, o.Duration)
	if err != nil {
		if ctx.Err() != nil {
			errf("interrupted")
			return 130
		}
		errf("%v", err)
		return 1
	}
	revokeTimer := time.AfterFunc(o.Duration, func() {
		if err := creds.Revoke(); err == nil {
			errf("session duration (%s) elapsed; credentials revoked", o.Duration)
		}
	})
	defer revokeTimer.Stop()

	// Sandbox.
	cfg := o.sandboxConfig(sess.Dir)
	sb := SandboxResult{Argv: o.Command, Backend: "disabled"}
	if !o.noSandbox {
		if sb, err = wrapSandbox(cfg, o.Command); err != nil {
			errf("%v", err)
			return 1
		}
	}
	if sb.Cleanup != nil {
		defer sb.Cleanup()
	}
	defer closeFiles(sb.ExtraFiles)

	// Job control: the child becomes the terminal's foreground job, so it can
	// be paused while the user answers an elevation prompt.
	jc = newJobControl(o.Stdin, o.Stdout, o.Stderr)
	if jc != nil {
		defer jc.restore()
	}

	// JIT elevation endpoint.
	elev := &Elevator{Creds: creds, Prompt: o.prompter, Elevated: elevated, Log: o.Stderr, SessionDir: sess.Dir}
	if jc != nil {
		elev.Pause = jc.pause
	}
	defer elev.Close()
	socketNote := "keyhole elevate --reason \"...\"  or MCP server: keyhole mcp"
	if l, err := ListenElevation(sess.Dir); err != nil {
		socketNote = "unavailable (" + err.Error() + ")"
	} else {
		defer l.Close()
		go elev.Serve(ctx, l)
	}

	fmt.Fprintf(o.Stderr, "keyhole exec: session %s\n", sess.Dir)
	fmt.Fprintf(o.Stderr, "  profile:   %s (expires in %s)\n", o.Profile, o.Duration)
	fmt.Fprintf(o.Stderr, "  aws:       %s\n", grant.AWS)
	fmt.Fprintf(o.Stderr, "  kube:      %s\n", grant.Kube)
	fmt.Fprintf(o.Stderr, "  sandbox:   %s\n", sb.Backend)
	if o.ConfigFile != "" {
		fmt.Fprintf(o.Stderr, "  config:    %s\n", o.ConfigFile)
	}
	if !elevated && creds.CanElevate() {
		fmt.Fprintf(o.Stderr, "  elevation: %s\n", socketNote)
	}
	for _, w := range append(grant.Warnings, sb.Warnings...) {
		fmt.Fprintf(o.Stderr, "  WARNING:   %s\n", w)
	}

	// Child.
	cmd := osexec.Command(sb.Argv[0], sb.Argv[1:]...)
	cmd.Env = childEnv(o.Environ, sessionEnv(sess, o.Profile))
	cmd.Dir = o.WorkDir
	cmd.Stdin, cmd.Stdout, cmd.Stderr = o.Stdin, o.Stdout, o.Stderr
	cmd.ExtraFiles = sb.ExtraFiles
	if jc != nil {
		jc.configure(cmd)
	}

	childMu.Lock()
	if ctx.Err() != nil { // signalled between setup and start
		childMu.Unlock()
		return 130
	}
	if sb.IgnoreInterrupts {
		// Inherited by bwrap across fork+exec; see SandboxResult.
		signal.Ignore(os.Interrupt, syscall.SIGQUIT)
	}
	err = cmd.Start()
	if sb.IgnoreInterrupts {
		signal.Reset(syscall.SIGQUIT)
		if o.signals == nil { // Ignore dropped our Notify registration
			signal.Notify(sigs, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
		}
	}
	closeFiles(sb.ExtraFiles)
	if err != nil {
		childMu.Unlock()
		errf("start %s: %v", o.Command[0], err)
		return 127
	}
	child = cmd.Process
	if jc != nil {
		jc.started(cmd.Process.Pid)
	}
	childMu.Unlock()

	if jc != nil {
		code, err := jc.wait(cmd.Process.Pid)
		_ = cmd.Process.Release()
		if err != nil {
			errf("wait: %v", err)
		}
		return code
	}
	err = cmd.Wait()
	childMu.Lock()
	s := gotSig
	childMu.Unlock()
	return exitCode(err, s)
}

// sandboxConfig builds the child's filesystem view: the default credential
// stores plus extra_deny_paths and the keyhole config file.
func (o *Options) sandboxConfig(sessionDir string) SandboxConfig {
	deny, files := defaultDenyPaths(o.Home, o.Environ)
	extra := o.ExtraDenyPaths
	if o.ConfigFile != "" {
		extra = append(append([]string{}, extra...), o.ConfigFile)
	}
	return SandboxConfig{
		Home: o.Home, SessionDir: sessionDir, WorkDir: o.WorkDir, Strict: o.Strict,
		DenyPaths: mergeDenyPaths(deny, extra, o.Home, o.WorkDir), FileHints: files,
	}
}

func exitCode(err error, sig os.Signal) int {
	if err == nil {
		return 0
	}
	var ee *osexec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() >= 0 {
		return ee.ExitCode()
	}
	if sig == syscall.SIGTERM {
		return 143
	}
	return 1
}

func (o *Options) stderr() io.Writer {
	if o.Stderr != nil {
		return o.Stderr
	}
	return os.Stderr
}

func closeFiles(fs []*os.File) {
	for _, f := range fs {
		_ = f.Close()
	}
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}
