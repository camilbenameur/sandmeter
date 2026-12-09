package workspace

import (
	"path/filepath"
	"strings"
)

// hostPathMark stands for a directory of the host in an error text.
const hostPathMark = "<layer>"

// pathless is an error whose text does not carry a directory of the host.
type pathless struct {
	err  error
	dirs []string
}

func (e *pathless) Error() string {
	s := e.err.Error()
	for _, d := range e.dirs {
		s = strings.ReplaceAll(s, d, hostPathMark)
	}
	return s
}

// Unwrap keeps errors.Is and errors.As working on the original error.
func (e *pathless) Unwrap() error { return e.err }

// withoutPath returns err with every occurrence of the directories dirs
// replaced in its text, and err itself when it is nil.
//
// Invariant: the errors of the root side of this package are written to be
// shown to the client of a session, and a client must not learn where the
// engine keeps its state or which session ids exist. The file system's own
// errors carry the path they were given (the layer directory, and what is
// below it), so each entry point of the root side scrubs the directories it
// was handed from the text of what it returns. The engine's own logs keep the
// paths; it has them.
func withoutPath(err error, dirs ...string) error {
	if err == nil {
		return nil
	}
	var all []string
	for _, d := range dirs {
		c := filepath.Clean(d)
		if c == "." || c == "/" {
			// Nothing a message could be searched for.
			continue
		}
		// The longest form first: a cleaned path is a prefix of the one
		// with a trailing slash.
		if c != d {
			all = append(all, d, c)
		} else {
			all = append(all, d)
		}
	}
	if len(all) == 0 {
		return err
	}
	return &pathless{err: err, dirs: all}
}
