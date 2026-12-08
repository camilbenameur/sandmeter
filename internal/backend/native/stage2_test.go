//go:build linux

package native

import (
	"io"
	"os"
	"strings"
	"syscall"
	"testing"
	"unicode/utf8"

	"github.com/camilbenameur/sandmeter/internal/sandbox"
)

// The order to run is one byte. End of file is not the order: the first stage
// that died between the arming and the order closes the pipe too.
func TestTheOrderToRunIsAByteAndNotTheEndOfTheFile(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   string
		want bool
	}{
		{"the byte", string(rune(goByte)), true},
		{"the byte and more", string(rune(goByte)) + "x", true},
		{"nothing, then the end", "", false},
		{"another byte", "x", false},
		{"a zero byte", "\x00", false},
	} {
		if got := awaitGo(strings.NewReader(tc.in)); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
	if awaitGo(errReader{}) {
		t.Error("a read error was taken for the order")
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, syscall.EIO }

// The first stage gives the order through the pipe it holds, and a first
// stage that goes without giving it closes the pipe on a second stage that
// reads end of file.
func TestReleaseAndAbortOnThePipe(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	s := &stage2{goW: w}
	if err := s.release(); err != nil {
		t.Fatal(err)
	}
	if !awaitGo(r) {
		t.Error("the byte the first stage writes is not read as the order")
	}
	if n, err := r.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Errorf("after the order the pipe holds %d bytes and %v, want its end", n, err)
	}

	r2, w2, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r2.Close()
	w2.Close() // the first stage dies
	if awaitGo(r2) {
		t.Error("a pipe closed by a first stage that died was read as the order")
	}
}

// stage2Run runs the second stage's body, up to the point where it would
// give up its privileges, on a configuration, and returns its status and the
// report it wrote.
func stage2Run(t *testing.T, cfg execConfig) (int, *message) {
	t.Helper()
	cfgR, cfgW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	statR, statW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	goR, goW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		for _, f := range []*os.File{cfgR, cfgW, statR, statW, goR, goW} {
			f.Close()
		}
	}()
	if err := writeFrame(cfgW, &message{Type: msgConfig, Config: &bootConfig{Exec: cfg}}, maxConfigFrame); err != nil {
		t.Fatal(err)
	}
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	// The second stage changes directory; the test must not stay there.
	defer func() {
		if err := os.Chdir(wd); err != nil {
			t.Fatal(err)
		}
	}()
	code := runStage2(cfgR, statW, goR)
	statW.Close()
	m, err := readFrame(statR, maxFrame)
	if err != nil {
		t.Fatalf("the second stage ended with status %d and no report that can be read: %v", code, err)
	}
	return code, m
}

// A command whose name or directory is as long as the kernel lets a path be
// does not exist, and is told as such: the report that says so is larger than
// the 4 KiB of a frame if its text is not cut, and a report that is lost
// leaves the supervisor with an init that ended for no reason it was told.
func TestAnExecFailureWithAHugeNameIsStillReported(t *testing.T) {
	long := "/no/" + strings.Repeat("a/", 2040)
	if len(long) >= 4096 {
		t.Fatalf("the path is %d bytes, over PATH_MAX", len(long))
	}
	for _, tc := range []struct {
		name  string
		cfg   execConfig
		stage string
		code  int
	}{
		{"a program that is not there", execConfig{Argv: []string{long}, Workdir: "/", Profile: "default"}, "lookup", sandbox.ExitNotFound},
		{"a directory that is not there", execConfig{Argv: []string{"/bin/true"}, Workdir: long, Profile: "default"}, "chdir", sandbox.ExitNotFound},
		{"a name too long for the kernel", execConfig{Argv: []string{"/bin/true"}, Workdir: "/" + strings.Repeat("b", 5000), Profile: "default"}, "chdir", sandbox.ExitNotExecutable},
		{"a name of angle brackets", execConfig{Argv: []string{"/no/" + strings.Repeat("<", 2000)}, Workdir: "/", Profile: "default"}, "lookup", sandbox.ExitNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, m := stage2Run(t, tc.cfg)
			if code != tc.code {
				t.Errorf("status %d, want %d", code, tc.code)
			}
			if m.Type != msgExecError || m.ExecError.Stage != tc.stage {
				t.Fatalf("report %+v, want an exec error of stage %s", m, tc.stage)
			}
			if got := execStatus(m.ExecError.Errno); got != tc.code {
				t.Errorf("the errno %d is status %d, want %d", m.ExecError.Errno, got, tc.code)
			}
			text := m.ExecError.Text
			if len(text) > maxText || !utf8.ValidString(text) || !strings.HasSuffix(text, "...") {
				t.Errorf("the text is %d bytes (valid UTF-8: %v), want a cut text of at most %d", len(text), utf8.ValidString(text), maxText)
			}
		})
	}
}

func TestAnEmptyCommandIsASetupFailure(t *testing.T) {
	code, m := stage2Run(t, execConfig{Workdir: "/", Profile: "default"})
	if code != exitInitFailed || m.Type != msgFail || m.Fail.Stage != "config" {
		t.Errorf("status %d report %+v", code, m)
	}
}
