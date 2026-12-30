package exec

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// ShimCommand is the hidden keyhole subcommand that the Linux sandbox runs
// in front of the agent (see RunShim).
const ShimCommand = "__shim"

// SandboxConfig describes the filesystem view the child should get.
type SandboxConfig struct {
	Home       string
	SessionDir string
	WorkDir    string
	DenyPaths  []string        // ambient credential stores (dirs or files)
	FileHints  map[string]bool // deny paths that name a file, for when they do not exist yet
	Strict     bool            // refuse to run without OS-level isolation
}

// SandboxResult is the (possibly wrapped) argv plus user-facing warnings.
type SandboxResult struct {
	Argv     []string
	Warnings []string
	Backend  string

	// ExtraFiles are inherited by the child as fd 3, 4, ... (bwrap's seccomp
	// program). The caller closes them once the child has started.
	ExtraFiles []*os.File
	// IgnoreInterrupts starts the wrapper with SIGINT/SIGQUIT ignored. Set
	// for bwrap, whose outer process would otherwise die on Ctrl-C and take
	// the sandbox down with --die-with-parent; the in-sandbox shim restores
	// the default dispositions before exec'ing the agent.
	IgnoreInterrupts bool
	// Cleanup undoes setup side effects (placeholder mount points).
	Cleanup func()
}

// defaultDenyPaths returns the ambient credential stores to hide: the
// well-known home dirs and files plus any custom locations named by the ambient env.
// files marks the paths that name a single file (credential files and
// kubeconfigs) rather than a config directory.
func defaultDenyPaths(home string, ambient []string) (paths []string, files map[string]bool) {
	dirs := []string{
		filepath.Join(home, ".aws"),
		filepath.Join(home, ".kube"),
		filepath.Join(home, ".ssh"),
		filepath.Join(home, ".config", "gcloud"),
		filepath.Join(home, ".config", "gh"),
	}
	type cand struct {
		path string
		file bool
	}
	var cands []cand
	for _, d := range dirs {
		cands = append(cands, cand{d, false})
	}
	for _, f := range []string{".npmrc", ".git-credentials"} {
		cands = append(cands, cand{filepath.Join(home, f), true})
	}
	for _, k := range []string{"AWS_SHARED_CREDENTIALS_FILE", "AWS_CONFIG_FILE", "GOOGLE_APPLICATION_CREDENTIALS", "GH_CONFIG_DIR", "CLOUDSDK_CONFIG"} {
		if v := lookupEnv(ambient, k); v != "" {
			cands = append(cands, cand{v, k != "GH_CONFIG_DIR" && k != "CLOUDSDK_CONFIG"})
		}
	}
	if v := lookupEnv(ambient, "KUBECONFIG"); v != "" {
		for _, p := range filepath.SplitList(v) {
			cands = append(cands, cand{p, true})
		}
	}
	files = map[string]bool{}
	seen := map[string]bool{}
	for _, c := range cands {
		p := strings.TrimSpace(c.path)
		if p == "" {
			continue
		}
		if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
			p = filepath.Join(home, p[2:])
		}
		if !filepath.IsAbs(p) {
			continue
		}
		p = filepath.Clean(p)
		if !seen[p] {
			seen[p] = true
			paths = append(paths, p)
			if c.file {
				files[p] = true
			}
		}
	}
	return paths, files
}

// mergeDenyPaths appends user-configured deny paths (extra_deny_paths and the
// keyhole config file) to the default ones. "~/" expands to home and relative
// paths resolve against workDir. Paths that do not exist are skipped: unlike a
// missing ~/.aws, a missing project file is no credential store an agent could
// plant, and a placeholder mount point in the project tree would show up in
// `git status` (and in the agent's next `git add -A`). Filesystem roots and
// the working directory or its ancestors are ignored: hiding them would hide
// the project the agent works on.
func mergeDenyPaths(base, extra []string, home, workDir string) []string {
	out := append([]string{}, base...)
	seen := map[string]bool{}
	for _, p := range base {
		seen[p] = true
	}
	for _, p := range extra {
		p = strings.TrimSpace(p)
		switch {
		case p == "":
			continue
		case p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`):
			if home == "" {
				continue
			}
			p = filepath.Join(home, strings.TrimLeft(p[1:], `/\`))
		case !filepath.IsAbs(p):
			if workDir == "" {
				continue
			}
			p = filepath.Join(workDir, p)
		}
		p = filepath.Clean(p)
		if filepath.Dir(p) == p || seen[p] || (workDir != "" && within(workDir, p)) {
			continue // a root, a duplicate, or the project dir itself (or an ancestor)
		}
		if _, err := os.Lstat(p); err != nil {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

// BwrapFailureHint is bwrapFailureHint for callers outside the package
// (keyhole doctor).
func BwrapFailureHint(stderr string) string { return bwrapFailureHint(stderr) }

// within reports whether p is base or inside it.
func within(p, base string) bool {
	rel, err := filepath.Rel(base, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func sbplQuote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// SeatbeltProfile renders a macOS sandbox-exec (SBPL) profile. In SBPL the
// last matching rule wins, so the order is deliberate:
//  1. allow the working directory,
//  2. deny the credential stores (overrides 1 even if they sit under the
//     working directory, e.g. when it is $HOME),
//  3. allow the session directory (never under a denied path).
//
// Writes are denied too, so an agent cannot plant a credential_process or
// exec plugin in ~/.aws or ~/.kube for the user to run later.
func SeatbeltProfile(cfg SandboxConfig) string {
	var b strings.Builder
	b.WriteString("(version 1)\n")
	b.WriteString("(allow default)\n")
	if cfg.WorkDir != "" {
		b.WriteString("; keyhole: the project directory stays readable\n")
		b.WriteString("(allow file-read* (subpath " + sbplQuote(cfg.WorkDir) + "))\n")
	}
	if len(cfg.DenyPaths) > 0 {
		b.WriteString("; keyhole: hide ambient credential stores from the agent\n")
		b.WriteString("(deny file-read* file-write*\n")
		for _, p := range cfg.DenyPaths {
			b.WriteString("    (subpath " + sbplQuote(p) + ")\n")
		}
		b.WriteString(")\n")
	}
	if cfg.SessionDir != "" {
		b.WriteString("; keyhole: session-scoped, downscoped credentials\n")
		b.WriteString("(allow file-read* file-write* (subpath " + sbplQuote(cfg.SessionDir) + "))\n")
	}
	return b.String()
}

// linkFS is the slice of the filesystem the sandbox planners need. The real
// implementation is osFS; tests substitute an in-memory tree.
type linkFS interface {
	// Stat follows symlinks.
	Stat(p string) (exists, isDir bool)
	// Readlink returns p's target when p itself is a symlink.
	Readlink(p string) (target string, isLink bool)
}

type osFS struct{}

func (osFS) Stat(p string) (bool, bool) {
	st, err := os.Stat(p)
	if err != nil {
		return false, false
	}
	return true, st.IsDir()
}

func (osFS) Readlink(p string) (string, bool) {
	st, err := os.Lstat(p)
	if err != nil || st.Mode()&os.ModeSymlink == 0 {
		return "", false
	}
	t, err := os.Readlink(p)
	return t, err == nil
}

const maxLinkDepth = 40

func isAbsPath(p string) bool {
	return filepath.IsAbs(p) || strings.HasPrefix(p, string(filepath.Separator))
}

// resolvePath returns the real path that p refers to, even when p does not
// exist yet: symlinks are followed in every existing component (including a
// dangling final link, e.g. ~/.aws -> ~/dotfiles/aws before that dir exists),
// and the missing remainder is re-appended to the longest existing ancestor.
// So /tmp/kc/new.yaml becomes /private/tmp/kc/new.yaml on macOS.
func resolvePath(fsys linkFS, p string) string {
	return resolveDepth(fsys, filepath.Clean(p), 0)
}

func resolveDepth(fsys linkFS, p string, depth int) string {
	sep := string(filepath.Separator)
	vol := filepath.VolumeName(p)
	parts := strings.Split(strings.TrimPrefix(p[len(vol):], sep), sep)
	cur := vol + sep
	for i, name := range parts {
		if name == "" {
			continue
		}
		next := filepath.Join(cur, name)
		if t, ok := fsys.Readlink(next); ok && depth < maxLinkDepth {
			if !isAbsPath(t) {
				t = filepath.Join(cur, t) // cur is already real, so ".." is safe
			}
			cur = resolveDepth(fsys, filepath.Clean(t), depth+1)
			continue
		}
		if exists, _ := fsys.Stat(next); !exists {
			return filepath.Join(append([]string{next}, parts[i+1:]...)...)
		}
		cur = next
	}
	return cur
}

// bwrapMount is one credential store that bwrap covers with an empty,
// read-only view.
type bwrapMount struct {
	Target string // real (symlink-resolved) path
	Dir    bool   // cover with the empty dir; otherwise with /dev/null
	Create bool   // Target does not exist; keyhole creates an empty placeholder first
}

// planBwrapMounts decides what to cover for each deny path:
//   - the symlink-resolved target, so a dotfiles link (~/.aws ->
//     ~/dotfiles/aws) cannot be read through its real path;
//   - for a path that does not exist yet, its first missing component, so the
//     agent cannot create e.g. ~/.aws/config with a credential_process that
//     the user's next unsandboxed session would run. bwrap needs a mount
//     point, so these are marked Create;
//   - nothing below a directory that is already covered (bwrap could not
//     create a mount point inside the read-only empty dir).
func planBwrapMounts(cfg SandboxConfig, fsys linkFS) []bwrapMount {
	var all []bwrapMount
	for _, p := range cfg.DenyPaths {
		r := resolvePath(fsys, p)
		if exists, isDir := fsys.Stat(r); exists {
			all = append(all, bwrapMount{Target: r, Dir: isDir})
			continue
		}
		m, ok := firstMissing(fsys, r)
		if !ok {
			continue // the parent is a file or nothing exists: nothing to create under
		}
		all = append(all, bwrapMount{Target: m, Dir: m != r || !cfg.FileHints[p], Create: true})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Target < all[j].Target })
	var out []bwrapMount
	for _, m := range all {
		covered := false
		for _, k := range out {
			if m.Target == k.Target || (k.Dir && within(m.Target, k.Target)) {
				covered = true
				break
			}
		}
		if !covered {
			out = append(out, m)
		}
	}
	return out
}

// firstMissing returns the shallowest missing component of the missing path
// r, provided its parent is an existing directory.
func firstMissing(fsys linkFS, r string) (string, bool) {
	m := r
	for {
		parent := filepath.Dir(m)
		if parent == m {
			return "", false
		}
		if exists, isDir := fsys.Stat(parent); exists {
			return m, isDir
		}
		m = parent
	}
}

// BwrapArgs builds a bubblewrap command line: the host root is bind-mounted,
// then each planned credential store is covered by an empty read-only dir
// (files by /dev/null).
//
// --unshare-pid with a fresh /proc stops the child from reading keyhole's own
// environment via /proc/$PPID/environ. --new-session is deliberately NOT used:
// it detaches the controlling terminal, so TUIs fail to open /dev/tty (ENXIO)
// and Ctrl-C can no longer reach them. Instead the seccomp program on
// seccompFD (see tiocstiFilter) blocks TIOCSTI/TIOCLINUX keystroke injection
// into the approval prompt, which is what bwrap's documentation recommends
// when --new-session is not used (CVE-2017-5226).
func BwrapArgs(cfg SandboxConfig, mounts []bwrapMount, emptyDir string, seccompFD int, argv []string) []string {
	args := []string{
		"--die-with-parent",
		"--unshare-pid",
		"--bind", "/", "/",
		"--dev-bind", "/dev", "/dev",
		"--proc", "/proc",
	}
	if seccompFD >= 0 {
		args = append(args, "--seccomp", strconv.Itoa(seccompFD))
	}
	for _, m := range mounts {
		if m.Dir {
			args = append(args, "--ro-bind", emptyDir, m.Target)
		} else {
			args = append(args, "--ro-bind", "/dev/null", m.Target)
		}
	}
	if cfg.WorkDir != "" {
		args = append(args, "--chdir", cfg.WorkDir)
	}
	args = append(args, "--")
	return append(args, argv...)
}

// bwrapFailureHint explains the usual reason an unprivileged bwrap cannot
// start, given its stderr.
func bwrapFailureHint(stderr string) string {
	s := strings.ToLower(stderr)
	for _, k := range []string{"namespace", "uid map", "permission denied", "operation not permitted", "no permissions"} {
		if strings.Contains(s, k) {
			return "bwrap could not create its namespaces. Ubuntu 24.04+ restricts unprivileged user " +
				"namespaces by default (kernel.apparmor_restrict_unprivileged_userns=1) unless an AppArmor " +
				"profile grants bwrap \"userns\"; see the keyhole README for a profile"
		}
	}
	return ""
}

// ----------------------------------------------------------- seccomp ----

// Classic BPF opcodes and seccomp constants (linux/filter.h, linux/seccomp.h).
const (
	bpfLdAbsW = 0x20 // BPF_LD | BPF_W | BPF_ABS
	bpfJeqK   = 0x15 // BPF_JMP | BPF_JEQ | BPF_K
	bpfRetK   = 0x06 // BPF_RET | BPF_K

	seccompRetAllow = 0x7fff0000
	seccompRetErrno = 0x00050000
	errnoEPERM      = 1

	// struct seccomp_data offsets. Every architecture below is
	// little-endian, so the low 32 bits of args[1] (the ioctl request,
	// which the kernel truncates to 32 bits) sit at offset 24.
	seccompNrOff     = 0
	seccompArchOff   = 4
	seccompArg1LoOff = 24

	ioctlTIOCSTI   = 0x5412
	ioctlTIOCLINUX = 0x541C
)

type bpfInsn struct {
	Code   uint16
	Jt, Jf uint8
	K      uint32
}

// seccompArches maps AUDIT_ARCH_* to that ABI's ioctl syscall numbers.
// Compat ABIs are listed too, so a 32-bit or x32 helper binary cannot dodge
// the filter.
var seccompArches = []struct {
	arch   uint32
	ioctls []uint32
}{
	{0xC000003E, []uint32{16, 0x40000000 + 514}}, // x86_64 (+ x32)
	{0x40000003, []uint32{54}},                   // i386
	{0xC00000B7, []uint32{29}},                   // aarch64
	{0x40000028, []uint32{54}},                   // arm (EABI)
	{0xC00000F3, []uint32{29}},                   // riscv64
	{0xC0000102, []uint32{29}},                   // loongarch64
}

// tiocstiFilter is a seccomp program that fails ioctl(TIOCSTI) and
// ioctl(TIOCLINUX) with EPERM and allows everything else.
func tiocstiFilter() []bpfInsn {
	type insn struct {
		bpfInsn
		jt, jf string // symbolic jump targets, "" = next instruction
	}
	var prog []insn
	labels := map[string]int{}
	label := func(name string) { labels[name] = len(prog) }
	emit := func(code uint16, k uint32, jt, jf string) {
		prog = append(prog, insn{bpfInsn{Code: code, K: k}, jt, jf})
	}

	emit(bpfLdAbsW, seccompArchOff, "", "")
	for i, a := range seccompArches {
		emit(bpfJeqK, a.arch, fmt.Sprintf("arch%d", i), "")
	}
	emit(bpfRetK, seccompRetAllow, "", "") // unknown ABI
	for i, a := range seccompArches {
		label(fmt.Sprintf("arch%d", i))
		emit(bpfLdAbsW, seccompNrOff, "", "")
		for _, nr := range a.ioctls {
			emit(bpfJeqK, nr, "ioctl", "")
		}
		emit(bpfRetK, seccompRetAllow, "", "")
	}
	label("ioctl")
	emit(bpfLdAbsW, seccompArg1LoOff, "", "")
	emit(bpfJeqK, ioctlTIOCSTI, "deny", "")
	emit(bpfJeqK, ioctlTIOCLINUX, "deny", "")
	emit(bpfRetK, seccompRetAllow, "", "")
	label("deny")
	emit(bpfRetK, seccompRetErrno|errnoEPERM, "", "")

	out := make([]bpfInsn, len(prog))
	for i, in := range prog {
		rel := func(name string) uint8 {
			if name == "" {
				return 0
			}
			off := labels[name] - i - 1
			if off < 0 || off > 255 {
				panic("seccomp jump out of range")
			}
			return uint8(off)
		}
		in.Jt, in.Jf = rel(in.jt), rel(in.jf)
		out[i] = in.bpfInsn
	}
	return out
}

// encodeBPF serialises a program as an array of struct sock_filter in
// little-endian byte order (the order of every architecture above).
func encodeBPF(prog []bpfInsn) []byte {
	b := make([]byte, 0, 8*len(prog))
	for _, in := range prog {
		b = binary.LittleEndian.AppendUint16(b, in.Code)
		b = append(b, in.Jt, in.Jf)
		b = binary.LittleEndian.AppendUint32(b, in.K)
	}
	return b
}

// workDirWarning flags a working directory that sits inside a hidden store.
func workDirWarning(cfg SandboxConfig) []string {
	for _, p := range cfg.DenyPaths {
		if cfg.WorkDir != "" && within(cfg.WorkDir, p) {
			return []string{"working directory " + cfg.WorkDir + " is inside hidden credential store " + p + "; it will not be readable"}
		}
	}
	return nil
}
