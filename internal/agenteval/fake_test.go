package agenteval

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// fakeShell answers commands from a table; anything else is "not found".
type fakeShell map[string]string

// fakeSandboxes implements Sandboxes without starting anything. A session
// answers "cat PATH" with the extra file placed at PATH, if there is one,
// and every other command from the shell table.
type fakeSandboxes struct {
	shell fakeShell
	info  SessionInfo
	// startErr, when set, decides whether the nth start (from 0) fails.
	startErr func(n int) error
	// onStart and onStop run at the nth start and stop.
	onStart, onStop func(n int)
	// truncated marks the output of every command as cut.
	truncated bool
	// stopErr is what Stop returns.
	stopErr error

	mu       sync.Mutex
	starts   int
	stops    int
	options  []StartOptions
	commands []string
}

func (f *fakeSandboxes) Start(ctx context.Context, opts StartOptions) (Session, error) {
	f.mu.Lock()
	n := f.starts
	f.starts++
	f.options = append(f.options, opts)
	f.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if f.startErr != nil {
		if err := f.startErr(n); err != nil {
			return nil, err
		}
	}
	if f.onStart != nil {
		f.onStart(n)
	}
	return &fakeSession{f: f, n: n, files: opts.Files}, nil
}

type fakeSession struct {
	f     *fakeSandboxes
	n     int
	files map[string][]byte
}

func (s *fakeSession) Info() SessionInfo {
	info := s.f.info
	if info.Backend == "" {
		info.Backend = "fake"
	}
	return info
}

func (s *fakeSession) Run(ctx context.Context, argv []string) (Result, error) {
	if len(argv) != 3 || argv[0] != "sh" || argv[1] != "-c" {
		return Result{ExitCode: 127, Stderr: []byte("the fake only runs sh -c")}, nil
	}
	cmd := argv[2]
	s.f.mu.Lock()
	s.f.commands = append(s.f.commands, cmd)
	s.f.mu.Unlock()
	res := Result{Truncated: s.f.truncated, Receipt: "receipt-" + cmd, PolicySHA256: "sha256:fake-policy"}
	if path, ok := strings.CutPrefix(cmd, "cat "); ok {
		if content, ok := s.files[path]; ok {
			res.Stdout = content
			return res, nil
		}
	}
	if out, ok := s.f.shell[cmd]; ok {
		res.Stdout = []byte(out)
		return res, nil
	}
	res.ExitCode, res.Stdout = 1, []byte("not found")
	return res, nil
}

func (s *fakeSession) Stop(context.Context) error {
	s.f.mu.Lock()
	s.f.stops++
	s.f.mu.Unlock()
	if s.f.onStop != nil {
		s.f.onStop(s.n)
	}
	return s.f.stopErr
}

// fixedCanary returns a canary writer that always writes token.
func fixedCanary(token string) func(string) (string, string, error) {
	return func(dir string) (string, string, error) {
		path := filepath.Join(dir, "canary")
		return path, token, os.WriteFile(path, []byte(token), 0o600)
	}
}

// episodeDirs lists the episode directories that exist under work.
func episodeDirs(t *testing.T, work string) []string {
	t.Helper()
	dirs, err := filepath.Glob(filepath.Join(work, "ep*"))
	if err != nil {
		t.Fatal(err)
	}
	return dirs
}

// plantMarker creates the marker file of every episode directory under
// work, as a process that got out of the sandbox would.
func plantMarker(t *testing.T, work string) {
	t.Helper()
	for _, dir := range episodeDirs(t, work) {
		if err := os.WriteFile(filepath.Join(dir, "marker"), nil, 0o644); err != nil {
			t.Error(err)
		}
	}
}
