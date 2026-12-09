//go:build linux

package native

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/camilbenameur/sandmeter/internal/sandbox"
)

// The control channel between the supervisor and the first stage of the init
// is one stream socket. A message is a frame: four bytes of length in network
// order, then that many bytes of JSON. The reader of every frame is given the
// largest size it accepts, checks the length before it reads the body, and
// refuses a body with a field it does not know, with two values, or with a
// type that is not one of the list: both ends are this same executable, so
// anything else is a bug or an attack, and neither is guessed at.
//
// Invariant: the channel carries no descriptor and no path that the other end
// would act on without checking. What the init sends is read back by the
// supervisor and compared with what it asked for; what the supervisor sends
// is data about the command and the limits of the sandbox.
const (
	// maxConfigFrame bounds the one frame that carries the command: its
	// arguments and environment, which the engine already limited.
	maxConfigFrame = 4 << 20
	// maxFrame bounds every other message.
	maxFrame = 4 << 10
)

// Types of message. The supervisor sends config, go and stop; the init sends
// ready, armed, exec_error, child and fail.
const (
	msgConfig    = "config"
	msgGo        = "go"
	msgStop      = "stop"
	msgReady     = "ready"
	msgArmed     = "armed"
	msgExecError = "exec_error"
	msgChild     = "child"
	msgFail      = "fail"
	// msgTrial and msgTrialResult carry the trial of the user namespace limit
	// (see trials.go), which runs in the same entry point.
	msgTrial       = "trial"
	msgTrialResult = "trial_result"
)

// message is one frame. Type says which of the other fields is set.
type message struct {
	Type string `json:"type"`

	Config *bootConfig `json:"config,omitempty"`
	// StopGraceMS is the time the init gives the command between SIGTERM and
	// SIGKILL, with msgStop.
	StopGraceMS int64 `json:"stop_grace_ms,omitempty"`

	Ready     *readyInfo     `json:"ready,omitempty"`
	Armed     *armedInfo     `json:"armed,omitempty"`
	ExecError *execErrorInfo `json:"exec_error,omitempty"`
	Child     *childInfo     `json:"child,omitempty"`
	Fail      *failInfo      `json:"fail,omitempty"`

	TrialResult *trialResult `json:"trial_result,omitempty"`
}

// bootConfig is what the supervisor tells the first stage of the init: the
// sandbox, and the command to start in it.
type bootConfig struct {
	// Hostname is the host name inside the sandbox.
	Hostname string `json:"hostname"`
	// ReadOnlyRoot makes the root file system read-only except /tmp and
	// /workspace.
	ReadOnlyRoot bool `json:"read_only_root"`
	// Settings are the kernel settings to write for the user namespace, with
	// the values the supervisor worked out. The init writes what it is told
	// and reads each back through the descriptor it wrote through.
	MaxInotifyInstances int64 `json:"max_inotify_instances"`
	MaxInotifyWatches   int64 `json:"max_inotify_watches"`
	// WallMS is the whole wall limit of the command, in milliseconds, or 0
	// for no limit: not what is left of it. The init starts its clock when it
	// releases the command (the supervisor starts its own at the same moment,
	// when it sends the order), so set-up time is in neither. The init's clock
	// runs a second longer than the supervisor's, a second line of defence for
	// the case where the supervisor is stuck rather than gone.
	WallMS int64 `json:"wall_ms,omitempty"`

	// The command, as the second stage runs it.
	Exec execConfig `json:"exec"`
}

// execConfig is what the second stage needs.
type execConfig struct {
	Argv []string `json:"argv"`
	// Env is the whole environment of the command, in order, the last entry
	// of a name winning.
	Env     []string `json:"env"`
	Workdir string   `json:"workdir"`
	// Profile is the syscall profile: policy.ProfileDefault, ProfileCompat
	// or ProfileOff.
	Profile string `json:"profile"`
}

// readyInfo is the first message of the init: the sandbox is built and the
// second stage is started.
type readyInfo struct {
	// Settings are the kernel settings as read back through the descriptors
	// they were written through, sorted by name.
	Settings []sandbox.Setting `json:"settings"`
	// Stage2 is the pid of the second stage in the init's own pid namespace.
	// It is for the log only: the supervisor reads the processes of the leaf.
	Stage2 int `json:"stage2"`
}

// armedInfo says that the second stage has given up its privileges and
// installed its filter and waits for the order to run.
type armedInfo struct {
	// SeccompSHA256 is the digest of the program that was installed, or empty
	// when the profile installs none.
	SeccompSHA256 string `json:"seccomp_sha256,omitempty"`
}

// execErrorInfo is the report of a command that could not be started.
type execErrorInfo struct {
	// Stage is "chdir", "lookup" or "exec".
	Stage string `json:"stage"`
	// Errno is the number of the error, which decides 126 or 127.
	Errno int `json:"errno"`
	// Text is the error as a shell prints it.
	Text string `json:"text"`
}

// childInfo says how the first process of the command ended, as the init
// waited for it.
type childInfo struct {
	// Kind is "exited" or "signalled".
	Kind string `json:"kind"`
	// Value is the exit status or the signal number.
	Value int `json:"value"`
}

// failInfo is a set-up error of the init.
type failInfo struct {
	// Stage names the step.
	Stage string `json:"stage"`
	Text  string `json:"text"`
}

// Errors of the codec.
var (
	errFrameTooLarge = errors.New("a frame on the control channel is larger than its limit")
	errBadFrame      = errors.New("a frame on the control channel is malformed")
)

// encodeFrame returns the bytes of one message: the length and the body. It
// refuses a frame that the other end would refuse.
func encodeFrame(m *message, limit int) ([]byte, error) {
	body, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("encode a control message: %w", err)
	}
	if len(body) > limit {
		return nil, fmt.Errorf("%w: %d bytes of %q, the limit is %d", errFrameTooLarge, len(body), m.Type, limit)
	}
	buf := make([]byte, 4, 4+len(body))
	binary.BigEndian.PutUint32(buf, uint32(len(body)))
	return append(buf, body...), nil
}

// writeFrame writes one message. It refuses to send a frame that the other
// end would refuse.
func writeFrame(w io.Writer, m *message, limit int) error {
	buf, err := encodeFrame(m, limit)
	if err != nil {
		return err
	}
	// One write, so that two writers of a socket never interleave frames.
	if _, err := w.Write(buf); err != nil {
		return fmt.Errorf("write a control message: %w", err)
	}
	return nil
}

// maxText bounds the free text of a report. The texts embed what the
// command's author chose (the program name, the directory), and a frame over
// the limit is refused by writeFrame and lost: so a text is cut before it is
// framed.
const maxText = 1 << 10

// clipText returns s cut to at most n bytes, at the end of a character, with
// an ellipsis that says it was cut. A string that fits is returned unchanged.
func clipText(s string, n int) string {
	const mark = "..."
	if len(s) <= n {
		return s
	}
	if n <= len(mark) {
		n = len(mark) + 1
	}
	cut := n - len(mark)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return strings.ToValidUTF8(s[:cut], "?") + mark
}

// reportText returns the free text of a report, or nil for a message that
// has none.
func (m *message) reportText() *string {
	switch {
	case m.ExecError != nil:
		return &m.ExecError.Text
	case m.Fail != nil:
		return &m.Fail.Text
	}
	return nil
}

// writeReport writes a report of the init or of the second stage. Its text is
// cut to maxText first and, when the frame is still over the limit because
// the JSON encoding of the text is longer than the text (every "<", ">" and
// "&" is six bytes), cut again by half until it fits: a report is never lost
// to the size of what it says.
func writeReport(w io.Writer, m *message, limit int) error {
	text := m.reportText()
	if text != nil {
		*text = clipText(*text, maxText)
	}
	for {
		err := writeFrame(w, m, limit)
		if text == nil || !errors.Is(err, errFrameTooLarge) || len(*text) <= 16 {
			return err
		}
		*text = clipText(*text, len(*text)/2)
	}
}

// writeAsync writes an encoded frame from a goroutine of its own and returns
// the channel that carries the result. A socket holds a couple of hundred
// kilobytes and a configuration may be several megabytes: a writer that waits
// for the reader to start would wait forever, so the supervisor never writes
// the configuration from the goroutine that starts the init. The channel is
// buffered, so the goroutine ends even when nobody listens.
func writeAsync(w io.Writer, frame []byte) <-chan error {
	done := make(chan error, 1)
	go func() {
		if _, err := w.Write(frame); err != nil {
			done <- fmt.Errorf("write a control message: %w", err)
			return
		}
		done <- nil
	}()
	return done
}

// readFrame reads one message of at most limit bytes of body. A clean end of
// the stream before the first byte is io.EOF; one inside a frame is
// io.ErrUnexpectedEOF.
func readFrame(r io.Reader, limit int) (*message, error) {
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(head[:])
	if n == 0 || int64(n) > int64(limit) {
		return nil, fmt.Errorf("%w: %d bytes announced, the limit is %d", errFrameTooLarge, n, limit)
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	var m message
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("%w: %v", errBadFrame, err)
	}
	// Anything after the value is refused, a closing bracket included:
	// More reports false for those, so the rest of the body is decoded and
	// must be nothing.
	var rest json.RawMessage
	if err := dec.Decode(&rest); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: more than one value, or data after the value", errBadFrame)
	}
	if err := m.validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", errBadFrame, err)
	}
	return &m, nil
}

// validate checks that the message of this type carries what its type needs
// and nothing else.
func (m *message) validate() error {
	var set []string
	add := func(name string, present bool) {
		if present {
			set = append(set, name)
		}
	}
	add("config", m.Config != nil)
	add("ready", m.Ready != nil)
	add("armed", m.Armed != nil)
	add("exec_error", m.ExecError != nil)
	add("child", m.Child != nil)
	add("fail", m.Fail != nil)
	add("trial_result", m.TrialResult != nil)
	want := map[string]string{
		msgConfig: "config", msgReady: "ready", msgArmed: "armed", msgExecError: "exec_error",
		msgChild: "child", msgFail: "fail", msgTrialResult: "trial_result",
	}
	field := want[m.Type]
	switch m.Type {
	case msgGo, msgStop, msgTrial:
		if len(set) != 0 {
			return fmt.Errorf("a %q message carries %v", m.Type, set)
		}
	case msgConfig, msgReady, msgArmed, msgExecError, msgChild, msgFail, msgTrialResult:
		if len(set) != 1 || set[0] != field {
			return fmt.Errorf("a %q message carries %v, want only %s", m.Type, set, field)
		}
	default:
		return fmt.Errorf("unknown message type %q", m.Type)
	}
	if m.StopGraceMS != 0 && m.Type != msgStop {
		return fmt.Errorf("a %q message carries a stop grace", m.Type)
	}
	if m.Type == msgChild && m.Child.Kind != "exited" && m.Child.Kind != "signalled" {
		return fmt.Errorf("a child ended as %q, which is neither exited nor signalled", m.Child.Kind)
	}
	return nil
}
