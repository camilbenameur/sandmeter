//go:build linux

package native

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/sandbox"
)

func TestControlRoundTrip(t *testing.T) {
	cfg := &bootConfig{Hostname: "h", Exec: execConfig{Argv: []string{"true"}, Workdir: "/", Profile: "default"}}
	for _, tc := range []struct {
		name  string
		msg   message
		limit int
	}{
		{"config", message{Type: msgConfig, Config: cfg}, maxConfigFrame},
		{"go", message{Type: msgGo}, maxFrame},
		{"stop", message{Type: msgStop, StopGraceMS: 2000}, maxFrame},
		{"ready", message{Type: msgReady, Ready: &readyInfo{Settings: []sandbox.Setting{{Name: "a", Value: "1"}}, Stage2: 2}}, maxFrame},
		{"armed", message{Type: msgArmed, Armed: &armedInfo{SeccompSHA256: "ab"}}, maxFrame},
		{"exec error", message{Type: msgExecError, ExecError: &execErrorInfo{Stage: "lookup", Errno: 2, Text: "x: command not found"}}, maxFrame},
		{"child", message{Type: msgChild, Child: &childInfo{Kind: "signalled", Value: 9}}, maxFrame},
		{"fail", message{Type: msgFail, Fail: &failInfo{Stage: "root", Text: "no"}}, maxFrame},
		{"trial", message{Type: msgTrial}, maxFrame},
		{"trial result", message{Type: msgTrialResult, TrialResult: &trialResult{Write: "ok"}}, maxFrame},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := writeFrame(&buf, &tc.msg, tc.limit); err != nil {
				t.Fatal(err)
			}
			got, err := readFrame(&buf, tc.limit)
			if err != nil {
				t.Fatal(err)
			}
			if got.Type != tc.msg.Type {
				t.Errorf("type %q, want %q", got.Type, tc.msg.Type)
			}
			if buf.Len() != 0 {
				t.Errorf("%d bytes left after one frame", buf.Len())
			}
		})
	}
}

// frame builds the bytes of a frame around a body, with a length of its own
// choosing.
func frame(length uint32, body string) []byte {
	b := binary.BigEndian.AppendUint32(nil, length)
	return append(b, body...)
}

func TestReadFrameRefusals(t *testing.T) {
	good := `{"type":"go"}`
	for _, tc := range []struct {
		name  string
		in    []byte
		limit int
		want  error
	}{
		{"empty stream", nil, maxFrame, io.EOF},
		{"truncated length", []byte{0, 0}, maxFrame, io.ErrUnexpectedEOF},
		{"truncated body", frame(uint32(len(good)), good[:5]), maxFrame, io.ErrUnexpectedEOF},
		{"length over the limit", frame(maxFrame+1, good), maxFrame, errFrameTooLarge},
		{"length of 4 GiB", frame(1<<32-1, good), maxFrame, errFrameTooLarge},
		{"zero length", frame(0, ""), maxFrame, errFrameTooLarge},
		{"not json", frame(3, "abc"), maxFrame, errBadFrame},
		{"unknown field", frame(uint32(len(`{"type":"go","x":1}`)), `{"type":"go","x":1}`), maxFrame, errBadFrame},
		{"unknown field in a payload", frame(uint32(len(`{"type":"armed","armed":{"y":1}}`)), `{"type":"armed","armed":{"y":1}}`), maxFrame, errBadFrame},
		{"two values", frame(uint32(len(good+good)), good+good), maxFrame, errBadFrame},
		{"a closing brace after the value", frame(uint32(len(good+"}")), good+"}"), maxFrame, errBadFrame},
		{"a closing bracket after the value", frame(uint32(len(good+"]")), good+"]"), maxFrame, errBadFrame},
		{"garbage after the value", frame(uint32(len(good+" x")), good+" x"), maxFrame, errBadFrame},
		{"unknown type", frame(uint32(len(`{"type":"hi"}`)), `{"type":"hi"}`), maxFrame, errBadFrame},
		{"payload of another type", frame(uint32(len(`{"type":"go","child":{"kind":"exited"}}`)), `{"type":"go","child":{"kind":"exited"}}`), maxFrame, errBadFrame},
		{"missing payload", frame(uint32(len(`{"type":"ready"}`)), `{"type":"ready"}`), maxFrame, errBadFrame},
		{"two payloads", frame(uint32(len(`{"type":"fail","fail":{},"armed":{}}`)), `{"type":"fail","fail":{},"armed":{}}`), maxFrame, errBadFrame},
		{"child that neither exited nor was signalled", frame(uint32(len(`{"type":"child","child":{"kind":"x"}}`)), `{"type":"child","child":{"kind":"x"}}`), maxFrame, errBadFrame},
		{"grace on a go", frame(uint32(len(`{"type":"go","stop_grace_ms":5}`)), `{"type":"go","stop_grace_ms":5}`), maxFrame, errBadFrame},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := readFrame(bytes.NewReader(tc.in), tc.limit)
			if !errors.Is(err, tc.want) {
				t.Errorf("error %v, want one wrapping %v", err, tc.want)
			}
		})
	}
}

// A frame of exactly the limit is read and one byte more is not: the limit is
// on the body, and the comparison is not off by one in either direction.
func TestAFrameOfExactlyTheLimit(t *testing.T) {
	const head, tail = `{"type":"fail","fail":{"stage":"s","text":"`, `"}}`
	for _, limit := range []int{maxFrame, 300} {
		pad := limit - len(head) - len(tail)
		body := head + strings.Repeat("a", pad) + tail
		if len(body) != limit {
			t.Fatalf("the body holds %d bytes, want %d", len(body), limit)
		}
		m, err := readFrame(bytes.NewReader(frame(uint32(len(body)), body)), limit)
		if err != nil || m.Fail == nil || len(m.Fail.Text) != pad {
			t.Errorf("limit %d: a frame of exactly the limit: %v", limit, err)
		}
		over := head + strings.Repeat("a", pad+1) + tail
		if _, err := readFrame(bytes.NewReader(frame(uint32(len(over)), over)), limit); !errors.Is(err, errFrameTooLarge) {
			t.Errorf("limit %d: a frame of one byte more: %v, want errFrameTooLarge", limit, err)
		}
		// The writer applies the same limit as the reader.
		if _, err := encodeFrame(&message{Type: msgFail, Fail: &failInfo{Stage: "s", Text: strings.Repeat("a", pad)}}, limit); err != nil {
			t.Errorf("limit %d: a body of exactly the limit was refused: %v", limit, err)
		}
		if _, err := encodeFrame(&message{Type: msgFail, Fail: &failInfo{Stage: "s", Text: strings.Repeat("a", pad+1)}}, limit); !errors.Is(err, errFrameTooLarge) {
			t.Errorf("limit %d: a body of one byte more was written: %v", limit, err)
		}
	}
}

func TestClipText(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   string
		n    int
		want string
	}{
		{"fits", "short", 10, "short"},
		{"exactly", "0123456789", 10, "0123456789"},
		{"cut", "0123456789abc", 10, "0123456..."},
		{"not in the middle of a character", "ab" + strings.Repeat("é", 10), 8, "abé..."},
	} {
		got := clipText(tc.in, tc.n)
		if got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
		if !utf8.ValidString(got) {
			t.Errorf("%s: %q is not valid UTF-8", tc.name, got)
		}
		if len(got) > tc.n {
			t.Errorf("%s: %d bytes, more than %d", tc.name, len(got), tc.n)
		}
	}
	if got := clipText("\xff\xfe"+strings.Repeat("x", 100), 20); !utf8.ValidString(got) || len(got) > 20 {
		t.Errorf("invalid input: %q", got)
	}
}

// A report whose text is larger than the frame limit is cut and sent, not
// dropped: the text embeds the program name and the directory, which the
// command's author chooses.
func TestAReportWithAHugeTextIsCutAndSent(t *testing.T) {
	for _, tc := range []struct {
		name string
		text string
	}{
		{"plain", strings.Repeat("p", 1<<20)},
		{"every byte six when encoded", strings.Repeat("<", 1<<14)},
		{"multibyte", strings.Repeat("é", 1<<14)},
		{"control characters", strings.Repeat("\x01", 1<<14)},
		{"invalid", strings.Repeat("\xff", 1<<14)},
	} {
		for _, m := range []*message{
			{Type: msgExecError, ExecError: &execErrorInfo{Stage: "lookup", Errno: 2, Text: tc.text}},
			{Type: msgFail, Fail: &failInfo{Stage: "root", Text: tc.text}},
		} {
			var buf bytes.Buffer
			if err := writeReport(&buf, m, maxFrame); err != nil {
				t.Errorf("%s %s: %v", tc.name, m.Type, err)
				continue
			}
			got, err := readFrame(&buf, maxFrame)
			if err != nil {
				t.Errorf("%s %s: the frame cannot be read: %v", tc.name, m.Type, err)
				continue
			}
			text := *got.reportText()
			if len(text) == 0 || len(text) > maxText || !utf8.ValidString(text) || !strings.HasSuffix(text, "...") {
				t.Errorf("%s %s: the text read is %d bytes (valid %v)", tc.name, m.Type, len(text), utf8.ValidString(text))
			}
		}
	}
	// A short text is not touched, and a message without text is written as
	// it is.
	var buf bytes.Buffer
	if err := writeReport(&buf, &message{Type: msgExecError, ExecError: &execErrorInfo{Stage: "exec", Errno: 13, Text: "x: permission denied"}}, maxFrame); err != nil {
		t.Fatal(err)
	}
	if got, _ := readFrame(&buf, maxFrame); got == nil || got.ExecError.Text != "x: permission denied" {
		t.Errorf("a short text changed: %+v", got)
	}
	if err := writeReport(io.Discard, &message{Type: msgGo}, maxFrame); err != nil {
		t.Errorf("a message without text: %v", err)
	}
}

func TestFrameCaps(t *testing.T) {
	// The configuration may be as large as the engine's limits allow; no
	// other message may be more than 4 KiB, in either direction.
	big := &message{Type: msgFail, Fail: &failInfo{Stage: "x", Text: strings.Repeat("a", maxFrame)}}
	if err := writeFrame(io.Discard, big, maxFrame); !errors.Is(err, errFrameTooLarge) {
		t.Errorf("a failure report of more than %d bytes was written: %v", maxFrame, err)
	}
	cfg := &message{Type: msgConfig, Config: &bootConfig{Exec: execConfig{Argv: []string{strings.Repeat("a", maxFrame*4)}}}}
	var buf bytes.Buffer
	if err := writeFrame(&buf, cfg, maxConfigFrame); err != nil {
		t.Fatalf("a configuration of %d bytes: %v", maxFrame*4, err)
	}
	if _, err := readFrame(bytes.NewReader(buf.Bytes()), maxFrame); !errors.Is(err, errFrameTooLarge) {
		t.Errorf("a configuration read with the small cap: %v", err)
	}
	huge := &message{Type: msgConfig, Config: &bootConfig{Exec: execConfig{Argv: []string{strings.Repeat("a", maxConfigFrame)}}}}
	if err := writeFrame(io.Discard, huge, maxConfigFrame); !errors.Is(err, errFrameTooLarge) {
		t.Errorf("a configuration over %d bytes was written: %v", maxConfigFrame, err)
	}
}

func TestTwoFramesInOneStream(t *testing.T) {
	var buf bytes.Buffer
	for _, m := range []*message{{Type: msgGo}, {Type: msgStop}} {
		if err := writeFrame(&buf, m, maxFrame); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range []string{msgGo, msgStop} {
		m, err := readFrame(&buf, maxFrame)
		if err != nil || m.Type != want {
			t.Fatalf("got %v, %v; want %s", m, err, want)
		}
	}
	if _, err := readFrame(&buf, maxFrame); !errors.Is(err, io.EOF) {
		t.Errorf("after the last frame: %v, want EOF", err)
	}
}

// A configuration larger than a socket's buffer is written without anybody
// reading yet: the supervisor starts the init and reads nothing until later,
// and a synchronous write of a few megabytes would never return.
func TestAConfigurationLargerThanTheSocketBufferIsSentWithoutAReader(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	mine, theirs := os.NewFile(uintptr(fds[0]), "mine"), os.NewFile(uintptr(fds[1]), "theirs")
	defer mine.Close()
	defer theirs.Close()

	big := strings.Repeat("v", 3<<20)
	cfg := &bootConfig{Hostname: "h", Exec: execConfig{Argv: []string{"true"}, Env: []string{"BIG=" + big}, Workdir: "/", Profile: "default"}}
	frame, err := encodeFrame(&message{Type: msgConfig, Config: cfg}, maxConfigFrame)
	if err != nil {
		t.Fatal(err)
	}
	if len(frame) < 3<<20 {
		t.Fatalf("the frame holds %d bytes", len(frame))
	}
	sent := writeAsync(mine, frame)
	select {
	case err := <-sent:
		t.Fatalf("the write ended before anybody read (%v): the socket cannot hold %d bytes", err, len(frame))
	case <-time.After(100 * time.Millisecond):
	}
	got, err := readFrame(theirs, maxConfigFrame)
	if err != nil {
		t.Fatalf("read the configuration: %v", err)
	}
	if len(got.Config.Exec.Env) != 1 || len(got.Config.Exec.Env[0]) != len("BIG=")+len(big) {
		t.Errorf("the configuration came out changed")
	}
	select {
	case err := <-sent:
		if err != nil {
			t.Errorf("the write failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the write did not end once the reader had read everything")
	}
}

// A write to an end that went away is an error on the channel, and the
// goroutine ends: nothing is left blocked.
func TestAConfigurationWrittenToAnInitThatIsGoneFails(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	mine := os.NewFile(uintptr(fds[0]), "mine")
	defer mine.Close()
	unix.Close(fds[1])
	frame, err := encodeFrame(&message{Type: msgGo}, maxFrame)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-writeAsync(mine, frame):
		if err == nil {
			t.Error("a write to a closed channel succeeded")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the write to a closed channel did not return")
	}
}
