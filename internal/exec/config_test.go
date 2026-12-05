package exec

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMergeDenyPathsAddsExistingExtras(t *testing.T) {
	home, work := t.TempDir(), t.TempDir()
	mustWrite := func(p string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	env := filepath.Join(work, ".env")
	state := filepath.Join(work, "infra", "terraform.tfstate")
	op := filepath.Join(home, ".config", "op", "config")
	abs := filepath.Join(t.TempDir(), "secrets.json")
	for _, p := range []string{env, state, op, abs} {
		mustWrite(p)
	}
	base := []string{filepath.Join(home, ".aws")}

	got := mergeDenyPaths(base, []string{
		".env",                      // relative to the working dir
		"infra/terraform.tfstate",   // nested relative path
		"~/.config/op",              // home-relative dir
		abs,                         // absolute
		"missing.env",               // does not exist: skipped
		"",                          // ignored
		".env",                      // duplicate
		string(filepath.Separator),  // filesystem root (relative on Windows, so the working dir): never hidden
		".",                         // the working directory itself: never hidden
		filepath.Dir(work),          // an ancestor of the working directory: never hidden
		filepath.Join(home, ".aws"), // already a default
	}, home, work)

	want := []string{filepath.Join(home, ".aws"), env, state, filepath.Join(home, ".config", "op"), abs}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("mergeDenyPaths:\n got %v\nwant %v", got, want)
	}
	if len(base) != 1 {
		t.Errorf("base slice was modified: %v", base)
	}
}

func TestSandboxConfigMergesExtraDenyPathsAndConfigFile(t *testing.T) {
	home, work := t.TempDir(), t.TempDir()
	cfgFile := filepath.Join(work, ".keyhole.json")
	env := filepath.Join(work, ".env")
	for _, p := range []string{cfgFile, env} {
		if err := os.WriteFile(p, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	o := Options{Home: home, WorkDir: work, Environ: []string{}, ExtraDenyPaths: []string{".env"}, ConfigFile: cfgFile, Strict: true}
	cfg := o.sandboxConfig("/sess")

	defaults, _ := defaultDenyPaths(home, nil)
	want := append(append([]string{}, defaults...), env, cfgFile)
	if strings.Join(cfg.DenyPaths, "|") != strings.Join(want, "|") {
		t.Errorf("DenyPaths:\n got %v\nwant %v", cfg.DenyPaths, want)
	}
	if !cfg.Strict || cfg.SessionDir != "/sess" || cfg.WorkDir != work {
		t.Errorf("unexpected sandbox config %+v", cfg)
	}
	// The Seatbelt profile denies the project file even though the working
	// directory around it is allowed (later rules win in SBPL).
	prof := SeatbeltProfile(cfg)
	if strings.Index(prof, sbplQuote(env)) < strings.Index(prof, "(allow file-read* (subpath "+sbplQuote(work)) {
		t.Errorf("extra deny path must come after the working dir allow:\n%s", prof)
	}
}

func TestRunPrintsConfigFile(t *testing.T) {
	o := helperOptions(t, "exit0", filepath.Join(t.TempDir(), "unused"))
	o.ConfigFile = filepath.Join(o.WorkDir, ".keyhole.json")
	Run(context.Background(), o)
	if s := o.Stderr.(interface{ String() string }).String(); !strings.Contains(s, "config:    "+o.ConfigFile) {
		t.Errorf("session banner does not name the config file:\n%s", s)
	}
}

func TestKubeProviderContext(t *testing.T) {
	r := &fakeRunner{fn: func(name string, args []string) ([]byte, error) {
		switch {
		case hasArg(args, "view"):
			return []byte(ambientKube), nil
		case hasArg(args, "token"):
			return []byte("SA-TOKEN-STG\n"), nil
		}
		return nil, errors.New("unexpected")
	}}
	ctx := context.Background()

	// Stripped kubeconfig keeps the named context instead of current-context.
	cfg, desc, _, err := (&KubeProvider{Runner: r, Context: "stg"}).Render(ctx, false, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if s := string(cfg); !strings.Contains(s, "stg.example") || strings.Contains(s, "dev.example") || !strings.Contains(desc, "stg") {
		t.Errorf("context render: %s\n%s", desc, s)
	}

	// SA tokens are minted against, and point at, the named context.
	cfg, _, _, err = (&KubeProvider{Runner: r, Context: "stg", SA: "ci/deployer"}).Render(ctx, false, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	mint := r.callsTo("create token")
	if len(mint) != 1 || argAfter(mint[0], "--context") != "stg" {
		t.Errorf("kubectl create token must use --context stg: %v", mint)
	}
	if s := string(cfg); !strings.Contains(s, "SA-TOKEN-STG") || !strings.Contains(s, "stg.example") || strings.Contains(s, "dev.example") {
		t.Errorf("token kubeconfig for context:\n%s", s)
	}

	// An unknown context is an error, not a silently empty kubeconfig, and no
	// token is minted for it.
	if _, _, _, err := (&KubeProvider{Runner: r, Context: "nope"}).Render(ctx, false, time.Hour); !errors.Is(err, ErrNoKubeContext) {
		t.Errorf("unknown context: err=%v", err)
	}
	if _, _, _, err := (&KubeProvider{Runner: r, Context: "nope", SA: "ci/x"}).Render(ctx, false, time.Hour); !errors.Is(err, ErrNoKubeContext) {
		t.Errorf("unknown context with SA: err=%v", err)
	}
	if n := len(r.callsTo("create token")); n != 1 {
		t.Errorf("token minted for an unknown context (%d mints)", n)
	}
}
