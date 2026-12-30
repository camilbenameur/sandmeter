//go:build linux

package gvisor

// "runsc run" ends with the status of the command when it ran one, and with a
// status of its own when it failed: 128 most of the time, 2 for a flag that it
// does not know or a panic. A command can end with those too, so the status
// alone says nothing. Two files of the host, which the command has no way to
// reach, do:
//
//   - the error log has an entry for each failure that runsc meets once it has
//     read its flags. The Sentry may hold it open while the command runs;
//   - the debug log has endLine on the one path that ends with the status of
//     the sandbox. When runsc lost its Sentry, that is the status the Sentry
//     died with, and the log has sentryLost.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"unicode"

	"github.com/camilbenameur/sandmeter/internal/iox"
	"github.com/camilbenameur/sandmeter/internal/prototype/sandbox"
)

const (
	errorLog = "runsc-error.log"
	debugLog = "runsc-debug.log"
	// panicLog is where the Go runtime of the Sentry writes when it crashes.
	panicLog = "sentry-panic.log"

	// maxLog is how much of a log is read, maxMessage how much an error quotes.
	maxLog     = 64 << 10
	maxMessage = 1 << 10
)

// endLine holds the wait status that runsc ends with.
var endLine = regexp.MustCompile(`(?m)\] Exiting with status: (\d+)$`)

// sentryLost is what runsc logs before it takes the status of the Sentry for
// the command's.
const sentryLost = "Will try waiting on the sandbox process instead"

// endingFlags has the logs written in the bundle, which only root enters and
// which goes with the command. They are for "runsc run" alone.
func endingFlags(bundle string) []string {
	return []string{
		"--log", filepath.Join(bundle, errorLog),
		"--debug-log", filepath.Join(bundle, debugLog),
		// Not the Sentry's: a command can make that one grow.
		"--debug-command", "run",
		"--panic-log", filepath.Join(bundle, panicLog),
	}
}

// checkEnding returns nil when the status that "runsc run" ended with is the
// command's, and the failure of runsc otherwise. The end of stderr, which
// lastOutput holds, is quoted only when runsc left nothing else: the command
// writes there too.
func checkEnding(bundle string, res sandbox.Result, lastOutput iox.Kept) error {
	data, err := readPart(bundle, errorLog, false)
	if err != nil {
		return err
	}
	if failures := parseFailures(data); len(failures) > 0 {
		return fmt.Errorf("gvisor: runsc failed: %s", clean(strings.Join(failures, "; ")))
	}
	data, err = readPart(bundle, debugLog, true)
	if err != nil {
		return err
	}
	end := endLine.FindSubmatch(data)
	if end == nil {
		// With no head, all that was kept is in one of the two.
		last := bytes.TrimSpace(append(lastOutput.Head, lastOutput.Tail...))
		return fmt.Errorf("gvisor: runsc ended with status %d, which it did not report as the command's; the last output is %q", res.ExitCode, last)
	}
	// The task limit of the group counts the threads of the Sentry too, and one
	// that is refused a thread crashes: the limit ended the command then.
	if !bytes.Contains(data, []byte(sentryLost)) || res.Stats.PIDsMaxHits > 0 {
		return nil
	}
	status, err := strconv.ParseUint(string(end[1]), 10, 32)
	if err != nil {
		return fmt.Errorf("gvisor: status of runsc: %w", err)
	}
	return checkSentry(bundle, syscall.WaitStatus(status))
}

// checkSentry returns how the Sentry died, nil when it ended by itself. That is
// no failure: a short command can be over, and its Sentry with it, before runsc
// asks for its status, and the Sentry ends with the same one. It then exits,
// also when a signal ended the command.
func checkSentry(bundle string, status syscall.WaitStatus) error {
	if status.Signaled() {
		return fmt.Errorf("gvisor: signal %d killed the Sentry", status.Signal())
	}
	// A crash of the Go runtime ends with 2, as a command can, and says why.
	if status.ExitStatus() != 2 {
		return nil
	}
	report, err := readPart(bundle, panicLog, false)
	if err != nil {
		return err
	}
	if len(report) > 0 {
		return fmt.Errorf("gvisor: the Sentry crashed: %s", clean(string(report)))
	}
	return nil
}

// readPart returns the start of a log of the bundle, or its end, and nothing
// when there is no such file: runsc can fail before it opens it.
func readPart(bundle, name string, end bool) ([]byte, error) {
	f, err := os.Open(filepath.Join(bundle, name))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("gvisor: %w", err)
	}
	defer f.Close()
	var from int64
	if end {
		fi, err := f.Stat()
		if err != nil {
			return nil, fmt.Errorf("gvisor: %w", err)
		}
		from = max(0, fi.Size()-maxLog)
	}
	data, err := io.ReadAll(io.NewSectionReader(f, from, maxLog))
	if err != nil {
		return nil, fmt.Errorf("gvisor: %w", err)
	}
	return data, nil
}

// parseFailures returns the message of each entry of an error log. runsc puts
// nothing between two entries, not even a newline.
func parseFailures(data []byte) []string {
	var msgs []string
	dec := json.NewDecoder(bytes.NewReader(data))
	for {
		var entry struct {
			Msg string `json:"msg"`
		}
		switch err := dec.Decode(&entry); {
		case errors.Is(err, io.EOF):
			return msgs
		case err != nil:
			return append(msgs, "an entry that cannot be read")
		}
		msgs = append(msgs, entry.Msg)
	}
}

// clean makes a message of runsc fit one line of an error.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, s)
	if len(s) > maxMessage {
		s = strings.ToValidUTF8(s[:maxMessage], "") + "..."
	}
	return s
}
