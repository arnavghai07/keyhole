package exec

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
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

// ElevationRequest is sent by `keyhole elevate` or the MCP tool.
type ElevationRequest struct {
	Reason   string `json:"reason"`
	Duration string `json:"duration,omitempty"`
}

// ElevationResponse reports the outcome. It never contains credentials.
type ElevationResponse struct {
	OK      bool      `json:"ok"`
	Message string    `json:"message"`
	Expires time.Time `json:"expires,omitempty"`
}

// Prompter asks the human at the terminal to approve an elevation.
type Prompter interface {
	Confirm(prompt string) (bool, error)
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
	Creds    *CredentialManager
	Prompt   Prompter
	Elevated bool // session already started with --profile elevated
	Log      io.Writer
	Min      time.Duration // shortest window honoured (default 1m)

	ctx    context.Context
	mu     sync.Mutex // one prompt at a time
	timerM sync.Mutex
	timer  *time.Timer
	closed bool
}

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

	prompt := fmt.Sprintf("\r\n[keyhole] The agent requests ELEVATED credentials for %s.\r\n[keyhole] Reason: %s\r\n[keyhole] Approve? [y/N] ", dur, reason)
	ok, err := e.Prompt.Confirm(prompt)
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
	return net.Listen("unix", filepath.Join(sessionDir, SocketName))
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
				resp = e.Handle(req)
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
	c, err := net.DialTimeout("unix", filepath.Join(sessionDir, SocketName), 5*time.Second)
	if err != nil {
		return ElevationResponse{}, fmt.Errorf("connect to keyhole elevation socket: %w", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(6 * time.Minute))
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

// readKey reads a single byte from r, giving up after timeout. On timeout
// abort is called to unblock the pending read.
func readKey(r io.Reader, timeout time.Duration, abort func()) (byte, error) {
	type result struct {
		b   byte
		err error
	}
	ch := make(chan result, 1)
	go func() {
		buf := make([]byte, 1)
		for {
			n, err := r.Read(buf)
			if n == 1 {
				ch <- result{buf[0], nil}
				return
			}
			if err != nil {
				ch <- result{0, err}
				return
			}
		}
	}()
	select {
	case res := <-ch:
		return res.b, res.err
	case <-time.After(timeout):
		abort()
		return 0, errors.New("no answer within " + timeout.String())
	}
}

const promptTimeout = 2 * time.Minute
