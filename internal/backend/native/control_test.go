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
