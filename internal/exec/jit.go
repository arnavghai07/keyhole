package exec

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode"
)

// SocketName is the elevation IPC endpoint inside $KEYHOLE_SESSION_DIR.
const SocketName = "elevate.sock"

const (
	DefaultElevation = 10 * time.Minute
	MaxElevation     = time.Hour
	maxReasonLen     = 200
)

// ElevationRequest is sent by `keyhole elevate` or the MCP tool, or, with
// Approve set, by `keyhole approve` from a second terminal.
type ElevationRequest struct {
	Reason   string `json:"reason"`
	Duration string `json:"duration,omitempty"`
	Approve  string `json:"approve,omitempty"` // one-time code shown in the terminal prompt
}

// ElevationResponse reports the outcome. It never contains credentials.
type ElevationResponse struct {
	OK      bool      `json:"ok"`
	Message string    `json:"message"`
	Expires time.Time `json:"expires,omitempty"`
}

// PromptRequest is one approval question for the human.
type PromptRequest struct {
	Text string // shown on the terminal; already sanitised
	// External delivers a decision made with `keyhole approve` in another
	// terminal. It ends the prompt early.
	External <-chan bool
}

// Prompter asks the human at the terminal to approve an elevation.
type Prompter interface {
	Confirm(req PromptRequest) (bool, error)
}

// SanitizeReason strips control characters (including ESC, so an agent cannot
// inject terminal escape sequences into the approval prompt), collapses
// whitespace and truncates.
func SanitizeReason(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == unicode.ReplacementChar {
			return ' '
		}
		if unicode.Is(unicode.Bidi_Control, r) {
			return -1
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > maxReasonLen {
		s = string(r[:maxReasonLen]) + "..."
	}
	return s
}

// Elevator serves elevation requests: prompt, mint, swap files in place, and
// revert to the baseline grant when the window closes.
type Elevator struct {
	Creds      *CredentialManager
	Prompt     Prompter
	Elevated   bool // session already started with --profile elevated
	Log        io.Writer
	Min        time.Duration // shortest window honoured (default 1m)
	SessionDir string        // shown in the `keyhole approve` hint

	// Pause, if set, stops the agent and takes the terminal for the duration
	// of the prompt, so a raw-mode TUI can neither read the approval keystroke
	// nor clobber the terminal modes. It returns nil if it could not pause.
	Pause func() (resume func())

	ctx    context.Context
	mu     sync.Mutex // one prompt at a time
	timerM sync.Mutex
	timer  *time.Timer
	closed bool

	pendMu  sync.Mutex
	pending *pendingApproval
}

// pendingApproval is the request currently waiting for the human.
type pendingApproval struct {
	code     string
	decide   chan bool // buffered; receives exactly one decision
	failures int
}

const (
	maxApproveFailures = 3
	errNoPending       = "no elevation request is waiting for approval"
)

func (e *Elevator) logf(format string, a ...any) {
	if e.Log != nil {
		fmt.Fprintf(e.Log, "\r\nkeyhole: "+format+"\r\n", a...)
	}
}

// Handle processes one request.
func (e *Elevator) Handle(req ElevationRequest) ElevationResponse {
	if e.Elevated {
		return ElevationResponse{Message: "session already runs with --profile elevated"}
	}
	if !e.Creds.CanElevate() {
		return ElevationResponse{Message: "nothing to elevate: start keyhole exec with --aws-role and/or --k8s-elevated-sa"}
	}
	reason := SanitizeReason(req.Reason)
	if reason == "" {
		return ElevationResponse{Message: "a reason is required"}
	}
	dur := DefaultElevation
	if strings.TrimSpace(req.Duration) != "" {
		d, err := time.ParseDuration(strings.TrimSpace(req.Duration))
		if err != nil || d <= 0 {
			return ElevationResponse{Message: fmt.Sprintf("invalid duration %q (use e.g. 10m)", req.Duration)}
		}
		dur = d
	}
	min := e.Min
	if min <= 0 {
		min = time.Minute
	}
	if dur < min {
		dur = min
	}
	if dur > MaxElevation {
		dur = MaxElevation
	}
	if left := e.Creds.remaining(); dur > left {
		if left < min {
			return ElevationResponse{Message: "session is about to expire; restart keyhole exec"}
		}
		dur = left.Truncate(time.Second)
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	code, err := newApprovalCode()
	if err != nil {
		return ElevationResponse{Message: "elevation denied: " + err.Error()}
	}
	decide := make(chan bool, 1)
	e.pendMu.Lock()
	e.pending = &pendingApproval{code: code, decide: decide}
	e.pendMu.Unlock()
	defer func() {
		e.pendMu.Lock()
		if e.pending != nil && e.pending.decide == decide {
			e.pending = nil
		}
		e.pendMu.Unlock()
	}()

	var resume func()
	if e.Pause != nil {
		resume = e.Pause()
	}
	ok, err := e.Prompt.Confirm(PromptRequest{Text: e.promptText(dur, reason, code, resume != nil), External: decide})
	if resume != nil {
		resume()
	}
	if err != nil {
		return ElevationResponse{Message: "elevation denied: could not ask the user: " + err.Error()}
	}
	if !ok {
		return ElevationResponse{Message: "elevation denied by the user"}
	}
	ctx := e.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	g, err := e.Creds.Apply(ctx, true, dur)
	if err != nil {
		return ElevationResponse{Message: "elevation approved but minting failed: " + err.Error()}
	}
	expires := time.Now().Add(dur)
	e.scheduleRevert(dur)
	e.logf("elevated until %s (AWS: %s; kube: %s)", expires.Format(time.Kitchen), g.AWS, g.Kube)
	msg := fmt.Sprintf("elevated credentials are active until %s; credential files revert automatically", expires.Format(time.RFC3339))
	if !g.AWSExpiry.IsZero() && g.AWSExpiry.After(expires) {
		msg += fmt.Sprintf(" (STS minimum lifetime: the underlying AWS session itself expires at %s)", g.AWSExpiry.UTC().Format(time.RFC3339))
	}
	return ElevationResponse{OK: true, Message: msg, Expires: expires}
}

func (e *Elevator) promptText(dur time.Duration, reason, code string, paused bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "\r\n[keyhole] The agent requests ELEVATED credentials for %s.\r\n[keyhole] Reason: %s\r\n", dur, reason)
	if paused {
		b.WriteString("[keyhole] The agent is paused until you answer.\r\n")
	}
	approve := "keyhole approve " + code
	if e.SessionDir != "" {
		approve = "keyhole approve --session " + e.SessionDir + " " + code
	}
	fmt.Fprintf(&b, "[keyhole] Or approve from another terminal: %s\r\n[keyhole] Approve? [y/N] ", approve)
	return b.String()
}

// HandleApprove resolves the pending request with a code from
// `keyhole approve`. The code is shown only in the terminal prompt, never to
// the requester, so the agent (which can reach the same socket) cannot
// approve its own request; a few wrong guesses deny the request outright.
func (e *Elevator) HandleApprove(code string) ElevationResponse {
	e.pendMu.Lock()
	defer e.pendMu.Unlock()
	p := e.pending
	if p == nil {
		return ElevationResponse{Message: errNoPending}
	}
	if subtle.ConstantTimeCompare([]byte(normalizeCode(code)), []byte(p.code)) != 1 {
		p.failures++
		if p.failures >= maxApproveFailures {
			e.pending = nil
			p.decide <- false
			return ElevationResponse{Message: "wrong approval code; too many attempts, the request was denied"}
		}
		return ElevationResponse{Message: "wrong approval code"}
	}
	e.pending = nil
	p.decide <- true
	return ElevationResponse{OK: true, Message: "elevation approved"}
}

// codeAlphabet is Crockford base32: no I, L, O or U to misread.
const codeAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// newApprovalCode returns 8 random symbols (40 bits) as normalised by
// normalizeCode; formatCode adds the dash for display.
func newApprovalCode() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate approval code: %w", err)
	}
	for i := range b {
		b[i] = codeAlphabet[b[i]&31]
	}
	return formatCode(string(b[:])), nil
}

func formatCode(c string) string { return c[:4] + "-" + c[4:] }

// normalizeCode uppercases, drops separators and maps look-alikes, then
// re-adds the dash so it compares equal to newApprovalCode's output.
func normalizeCode(s string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(s) {
		switch {
		case r == 'O':
			r = '0'
		case r == 'I' || r == 'L':
			r = '1'
		case r == '-' || r == ' ' || r == '_':
			continue
		}
		b.WriteRune(r)
	}
	if b.Len() != 8 {
		return b.String()
	}
	return formatCode(b.String())
}

func (e *Elevator) scheduleRevert(after time.Duration) {
	e.timerM.Lock()
	defer e.timerM.Unlock()
	if e.closed {
		return
	}
	if e.timer != nil {
		e.timer.Stop()
	}
	e.timer = time.AfterFunc(after, e.revert)
}

// revert re-mints the baseline for the rest of the session, failing closed
// (empty credentials) if that is impossible.
func (e *Elevator) revert() {
	ctx := e.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	if left := e.Creds.remaining(); left > 0 {
		if _, err := e.Creds.Apply(ctx, false, left); err == nil {
			e.logf("elevation expired; back to baseline credentials")
			return
		} else {
			e.logf("elevation expired; could not re-mint baseline (%v), revoking all credentials", err)
		}
	}
	if err := e.Creds.Revoke(); err != nil {
		e.logf("failed to revoke credentials: %v", err)
	}
}

// Close stops any pending revert timer.
func (e *Elevator) Close() {
	e.timerM.Lock()
	defer e.timerM.Unlock()
	e.closed = true
	if e.timer != nil {
		e.timer.Stop()
	}
}

// ListenElevation opens the elevation socket inside the session dir. The
// directory is mode 0700, so only the same user can connect.
func ListenElevation(sessionDir string) (net.Listener, error) {
	path := filepath.Join(sessionDir, SocketName)
	if max := maxSocketPath(runtime.GOOS); len(path) >= max {
		return nil, fmt.Errorf("socket path %s is %d bytes; AF_UNIX allows at most %d", path, len(path), max-1)
	}
	return net.Listen("unix", path)
}

// maxSocketPath is sizeof(sockaddr_un.sun_path), which includes the NUL.
func maxSocketPath(goos string) int {
	switch goos {
	case "darwin", "ios", "freebsd", "netbsd", "openbsd", "dragonfly":
		return 104
	}
	return 108
}

// Serve answers requests until l is closed. Each connection carries one
// newline-delimited JSON request and gets one JSON response.
func (e *Elevator) Serve(ctx context.Context, l net.Listener) {
	e.ctx = ctx
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(5 * time.Minute))
			line, err := bufio.NewReader(io.LimitReader(c, 64*1024)).ReadBytes('\n')
			if err != nil && !errors.Is(err, io.EOF) {
				return
			}
			var req ElevationRequest
			resp := ElevationResponse{Message: "malformed request"}
			if json.Unmarshal(line, &req) == nil {
				if req.Approve != "" {
					resp = e.HandleApprove(req.Approve)
				} else {
					resp = e.Handle(req)
				}
			}
			_ = json.NewEncoder(c).Encode(resp)
		}(c)
	}
}

// RequestElevation is the client side used by `keyhole elevate` and the MCP
// server. It blocks until the user answers the prompt.
func RequestElevation(sessionDir string, req ElevationRequest) (ElevationResponse, error) {
	if sessionDir == "" {
		return ElevationResponse{}, errors.New("KEYHOLE_SESSION_DIR is not set: not running inside `keyhole exec`")
	}
	req.Approve = ""
	return roundTrip(sessionDir, req, 6*time.Minute)
}

// ApproveElevation is the client side of `keyhole approve`: it answers the
// pending request of the session in sessionDir with the code from the prompt.
func ApproveElevation(sessionDir, code string) (ElevationResponse, error) {
	if strings.TrimSpace(code) == "" {
		return ElevationResponse{}, errors.New("missing approval code")
	}
	return roundTrip(sessionDir, ElevationRequest{Approve: code}, 10*time.Second)
}

// FindSessions lists the current user's running sessions (directories with
// an elevation socket), for `keyhole approve` without --session.
func FindSessions() []string {
	var out []string
	seen := map[string]bool{}
	for _, parent := range sessionParents() {
		matches, _ := filepath.Glob(filepath.Join(parent, SessionPrefix+"*"))
		for _, d := range matches {
			if seen[d] {
				continue
			}
			seen[d] = true
			fi, err := os.Lstat(d)
			if err != nil || !fi.IsDir() || !ownedByCurrentUser(fi) {
				continue
			}
			if _, err := os.Lstat(filepath.Join(d, SocketName)); err == nil {
				out = append(out, d)
			}
		}
	}
	return out
}

func roundTrip(sessionDir string, req ElevationRequest, timeout time.Duration) (ElevationResponse, error) {
	c, err := net.DialTimeout("unix", filepath.Join(sessionDir, SocketName), 5*time.Second)
	if err != nil {
		return ElevationResponse{}, fmt.Errorf("connect to keyhole elevation socket: %w", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	b, _ := json.Marshal(req)
	if _, err := c.Write(append(b, '\n')); err != nil {
		return ElevationResponse{}, err
	}
	var resp ElevationResponse
	if err := json.NewDecoder(c).Decode(&resp); err != nil {
		return ElevationResponse{}, fmt.Errorf("read elevation response: %w", err)
	}
	return resp, nil
}

// awaitAnswer waits for a keystroke on r, a decision on external, or the
// timeout, whichever comes first, and returns the decision plus the text to
// echo after the prompt. abort must unblock a pending read on r.
func awaitAnswer(r io.Reader, external <-chan bool, timeout time.Duration, abort func()) (yes bool, echo string) {
	keys := make(chan byte, 1)
	go func() {
		buf := make([]byte, 1)
		for {
			n, err := r.Read(buf)
			if n == 1 {
				keys <- buf[0]
				return
			}
			if err != nil {
				close(keys)
				return
			}
		}
	}()
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case b, ok := <-keys:
		if ok && (b == 'y' || b == 'Y') {
			return true, "y"
		}
		return false, "N"
	case d := <-external:
		abort()
		if d {
			return true, "approved from another terminal"
		}
		return false, "denied: too many wrong approval codes"
	case <-t.C:
		abort()
		return false, "N (no answer within " + timeout.String() + ")"
	}
}

const promptTimeout = 2 * time.Minute
