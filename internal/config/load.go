package config

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/layout"
	"github.com/camilbenameur/sandmeter/policy"
)

// Load reads the operator file at path; an empty path is layout.ConfigFile.
// The path must be absolute and in its shortest form.
//
// When the file does not exist the result is Builtin, provided that every
// directory that exists on the way to it is root-owned and not writable by a
// group or by others (somebody who can write one of them could have removed
// the file). When it exists it is read only if root owns it and every directory above it, and none of them
// can be written by a group or by others; a file that fails that check, and
// a file with any fault in its content, is refused with every reason, as
// Problems. A refused file is never read "in part": the caller does not
// start.
func Load(path string) (Config, error) {
	c, problems := load("/", path, 0)
	if err := problems.Err(); err != nil {
		return Config{}, err
	}
	return c, nil
}

// Check returns every reason Load would refuse the operator file at path,
// for the command an operator runs after editing it. An empty result means
// that Load accepts the file, or that there is none.
func Check(path string) Problems {
	_, problems := load("/", path, 0)
	return problems
}

// load is Load with the two things a test cannot have: it walks from root
// instead of "/", and trusts the files of owner instead of those of uid 0.
func load(root, path string, owner uint32) (Config, Problems) {
	if path == "" {
		path = layout.ConfigFile
	}
	data, found, problems := readTrusted(root, path, owner)
	if len(problems) > 0 {
		return Config{}, problems
	}
	if !found {
		return Builtin(), nil
	}
	c, problems := parse(data)
	if len(problems) > 0 {
		return Config{}, problems
	}
	c.File = path
	return c, nil
}

// readTrusted returns the content of the file at path if nobody but owner
// could have written it or put another file in its place. found is false,
// without a problem, when the file or a directory on the way to it does
// not exist and every component above the first one that is missing is
// trusted: the built-in configuration then applies. When one of those is
// not trusted the problems are returned instead, so that removing the file
// is no way to get rid of what it says.
//
// Invariant: the operator file is believed only if every component of its
// path, from root down to the file, belongs to owner and cannot be written
// by its group or by others. A directory that somebody else can write lets
// that somebody rename another file into place, whatever the mode of the
// file itself.
//
// The check is made on descriptors. Each component is opened relative to
// the descriptor of the directory before it, without following a link, and
// examined with fstat: what was checked is what is then read, and no name
// is resolved twice. Access control lists are covered by the mode: when a
// file has one, its group bits hold the mask that bounds every entry.
func readTrusted(root, path string, owner uint32) (data []byte, found bool, problems Problems) {
	bad := func(where, detail string) {
		problems = append(problems, Problem{Where: where, Detail: detail})
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		bad(strconv.Quote(path), "the path of the operator file must be absolute and in its shortest form")
		return nil, false, problems
	}
	rel, err := filepath.Rel(root, path)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, "../") {
		bad(strconv.Quote(path), "the path is not under "+strconv.Quote(root))
		return nil, false, problems
	}
	names := strings.Split(rel, "/")

	dir, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		bad(root, "cannot be opened: "+err.Error())
		return nil, false, problems
	}
	defer func() { unix.Close(dir) }()
	if why := untrusted(dir, root, owner, true); why != "" {
		bad(root, why)
	}

	at := root
	for i, name := range names {
		at = filepath.Join(at, name)
		last := i == len(names)-1
		// O_PATH with O_NOFOLLOW opens a link itself instead of following
		// it, so that fstat can say it is one.
		fd, err := unix.Openat(dir, name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if errors.Is(err, unix.ENOENT) {
			// Invariant: a file that is not there is Builtin only under
			// directories that nobody else could write. Whoever can write
			// a directory can remove the file from it, and the built-in
			// configuration would then apply in place of everything the
			// operator tightened. The components walked so far have been
			// judged: what is wrong with them is returned, and the caller
			// refuses to start.
			return nil, false, problems
		}
		if err != nil {
			bad(at, "cannot be opened: "+err.Error())
			return nil, false, problems
		}
		why := untrusted(fd, at, owner, !last)
		if why != "" {
			bad(at, why)
		}
		if last {
			defer unix.Close(fd)
			if len(problems) > 0 {
				return nil, true, problems
			}
			data, err := readSame(dir, name, fd)
			if err != nil {
				bad(at, err.Error())
				return nil, true, problems
			}
			return data, true, nil
		}
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR {
			// Not a directory: reported above, and nothing can be opened
			// under it.
			unix.Close(fd)
			return nil, true, problems
		}
		unix.Close(dir)
		dir = fd
	}
	return nil, false, problems
}

// untrusted examines one component through its descriptor and returns why
// it is not trusted, or nothing. wantDir says whether the component must be
// a directory or a regular file.
func untrusted(fd int, path string, owner uint32, wantDir bool) string {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return "cannot be examined: " + err.Error()
	}
	name := "uid " + strconv.FormatUint(uint64(owner), 10)
	who := name + ":" + strconv.FormatUint(uint64(owner), 10)
	if owner == 0 {
		name, who = "root", "root:root"
	}
	what := "file"
	if wantDir {
		what = "directory"
	}
	switch kind := st.Mode & unix.S_IFMT; {
	case kind == unix.S_IFLNK:
		return "is a symbolic link: the operator file is reached through no link, so that nobody can point it elsewhere (put the " + what + " itself there)"
	case wantDir && kind != unix.S_IFDIR:
		return "is not a directory"
	case !wantDir && kind != unix.S_IFREG:
		return "is not a regular file"
	}
	var why []string
	if st.Uid != owner {
		why = append(why, fmt.Sprintf("is owned by uid %d, not by %s (chown %s %s)", st.Uid, name, who, path))
	}
	if st.Mode&0o022 != 0 {
		why = append(why, fmt.Sprintf("has mode %04o, writable by its group or by others (chmod go-w %s)", st.Mode&0o7777, path))
	}
	return strings.Join(why, " and ")
}

// readSame opens name in dir for reading and returns its content, provided
// that it is the very file the descriptor checked refers to.
func readSame(dir int, name string, checked int) ([]byte, error) {
	// O_NONBLOCK keeps the open from waiting on anything that is not a
	// regular file, should the name have changed hands since the check.
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("cannot be opened: %w", err)
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var want, got unix.Stat_t
	if err := unix.Fstat(checked, &want); err != nil {
		return nil, fmt.Errorf("cannot be examined: %w", err)
	}
	if err := unix.Fstat(fd, &got); err != nil {
		return nil, fmt.Errorf("cannot be examined: %w", err)
	}
	if want.Dev != got.Dev || want.Ino != got.Ino {
		return nil, errors.New("was replaced while it was being checked: run the command again")
	}
	// One byte more than the most that is parsed, so that a longer file is
	// refused for its length and not read to its end.
	data, err := io.ReadAll(io.LimitReader(f, policy.MaxFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("cannot be read: %w", err)
	}
	return data, nil
}
