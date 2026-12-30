package differ

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/receipt"
)

// layer builds one layer in a new directory from lines of the form
//
//	d path          a directory
//	o path          a directory marked trusted.overlay.opaque=y
//	f path=content  a regular file
//	l path->target  a symbolic link
//	w path          a whiteout
//
// Parents are created as plain directories.
func layer(t *testing.T, x *fakeXattrs, lines ...string) string {
	t.Helper()
	root := t.TempDir()
	for _, line := range lines {
		kind, rest, _ := strings.Cut(line, " ")
		switch kind {
		case "d":
			mkdir(t, root, rest, 0o755)
		case "o":
			x.markOpaque(t, mkdir(t, root, rest, 0o755))
		case "f":
			path, content, _ := strings.Cut(rest, "=")
			mkfile(t, root, path, content)
		case "l":
			path, target, _ := strings.Cut(rest, "->")
			mklink(t, root, path, target)
		case "w":
			mkwhiteout(t, root, rest)
		default:
			t.Fatalf("layer: line %q", line)
		}
	}
	return root
}

// TestLabelsFollowOverlayfs builds stacks by hand and expects every name of
// the upper layer to be labelled against what the lower layers show once
// merged, not against what any one of them holds.
func TestLabelsFollowOverlayfs(t *testing.T) {
	for _, tc := range []struct {
		name   string
		lowers [][]string // topmost first
		upper  []string
		want   map[string]string
	}{
		{
			name:   "a file over a name the top lower layer deleted",
			lowers: [][]string{{"w x"}, {"f x=old"}},
			upper:  []string{"f x=new"},
			want:   map[string]string{"x": "add file"},
		},
		{
			name:   "a file under a directory that the top lower layer holds as a file",
			lowers: [][]string{{"f a=file"}, {"f a/b=old"}},
			upper:  []string{"f a/b=new"},
			want:   map[string]string{"a": "modify dir", "a/b": "add file"},
		},
		{
			name:   "a file the lower layers show",
			lowers: [][]string{{"d a"}, {"f a/b=old"}},
			upper:  []string{"f a/b=new"},
			want:   map[string]string{"a/b": "modify file"},
		},
		{
			name:   "a whiteout over a file",
			lowers: [][]string{{"f gone=x"}},
			upper:  []string{"w gone"},
			want:   map[string]string{"gone": "delete file"},
		},
		{
			name:   "a whiteout over a directory",
			lowers: [][]string{{"f gone/inside=x"}},
			upper:  []string{"w gone"},
			want:   map[string]string{"gone": "delete dir"},
		},
		{
			name:   "a whiteout over a link",
			lowers: [][]string{{"l gone->elsewhere"}},
			upper:  []string{"w gone"},
			want:   map[string]string{"gone": "delete symlink"},
		},
		{
			name:   "a whiteout over a name of the bottom layer, through a directory of the top one",
			lowers: [][]string{{"d a"}, {"l a/gone->elsewhere"}},
			upper:  []string{"w a/gone"},
			want:   map[string]string{"a/gone": "delete symlink"},
		},
		{
			// The type of a deletion is never that of a whiteout further
			// down: the name was already gone, and the entry says so by
			// naming nothing that could have been there.
			name:   "a whiteout over a whiteout",
			lowers: [][]string{{"w gone"}, {"f gone=x"}},
			upper:  []string{"w gone"},
			want:   map[string]string{"gone": "delete other"},
		},
		{
			name:   "a whiteout over nothing",
			lowers: [][]string{{"f other=x"}},
			upper:  []string{"w gone"},
			want:   map[string]string{"gone": "delete other"},
		},
		{
			name:   "a directory over a name the top lower layer deleted",
			lowers: [][]string{{"w d"}, {"f d/x=old", "f d/y=old"}},
			upper:  []string{"f d/x=new"},
			want:   map[string]string{"d": "add dir", "d/x": "add file"},
		},
		{
			name:   "an opaque directory over a directory",
			lowers: [][]string{{"f d/x=old", "f d/sub/y=old"}},
			upper:  []string{"o d", "f d/x=new", "f d/sub/y=new", "w d/z"},
			want:   map[string]string{"d": "opaque dir", "d/x": "add file", "d/sub": "add dir", "d/sub/y": "add file", "d/z": "delete other"},
		},
		{
			name:   "an opaque directory in a lower layer hides the layers beneath",
			lowers: [][]string{{"o d"}, {"f d/x=old", "f d/sub/y=old"}},
			upper:  []string{"f d/x=new", "f d/sub/y=new"},
			want:   map[string]string{"d/x": "add file", "d/sub": "add dir", "d/sub/y": "add file"},
		},
		{
			name:   "the same stack without the opaque mark",
			lowers: [][]string{{"d d"}, {"f d/x=old", "f d/sub/y=old"}},
			upper:  []string{"f d/x=new", "f d/sub/y=new"},
			want:   map[string]string{"d/x": "modify file", "d/sub/y": "modify file"},
		},
		{
			name:   "an opaque directory in a lower layer still shows what it holds",
			lowers: [][]string{{"o d", "f d/x=mid"}, {"f d/y=old"}},
			upper:  []string{"f d/x=new", "f d/y=new"},
			want:   map[string]string{"d/x": "modify file", "d/y": "add file"},
		},
		{
			name:   "a file in a middle layer hides the directory beneath it",
			lowers: [][]string{{"d d"}, {"f d=file"}, {"f d/x=old"}},
			upper:  []string{"f d/x=new"},
			want:   map[string]string{"d/x": "add file"},
		},
		{
			name:   "a whiteout in a middle layer hides the directory beneath it",
			lowers: [][]string{{"d d"}, {"w d"}, {"f d/x=old"}},
			upper:  []string{"f d/x=new"},
			want:   map[string]string{"d/x": "add file"},
		},
		{
			name:   "a whiteout inside a directory of the top lower layer",
			lowers: [][]string{{"w d/x"}, {"f d/x=old", "f d/y=old"}},
			upper:  []string{"f d/x=new", "f d/y=new"},
			want:   map[string]string{"d/x": "add file", "d/y": "modify file"},
		},
		{
			name:   "a layer that lacks the directory is passed over",
			lowers: [][]string{{"d d"}, {"f other=x"}, {"f d/x=old"}},
			upper:  []string{"f d/x=new"},
			want:   map[string]string{"d/x": "modify file"},
		},
		{
			name:   "a file in the place of a directory",
			lowers: [][]string{{"f d/x=old"}},
			upper:  []string{"f d=file"},
			want:   map[string]string{"d": "modify file"},
		},
		{
			// overlayfs does not merge through a link: the upper directory
			// takes the place of the link, and what it holds is new.
			name:   "a directory in the place of a link to a directory",
			lowers: [][]string{{"f usr/run/real=x", "l run->/usr/run", "l rel->usr/run"}},
			upper:  []string{"f run/real=a", "f rel/real=b"},
			want:   map[string]string{"run": "modify dir", "run/real": "add file", "rel": "modify dir", "rel/real": "add file"},
		},
		{
			// overlayfs marks the directories it creates opaque even where
			// there is nothing beneath them. That is not a change.
			name:   "a new directory that carries the opaque mark",
			lowers: [][]string{{"f other=x"}},
			upper:  []string{"o d", "f d/x=new"},
			want:   map[string]string{"d": "add dir", "d/x": "add file"},
		},
		{
			name:   "an opaque directory in the place of a file",
			lowers: [][]string{{"f d=file"}},
			upper:  []string{"o d"},
			want:   map[string]string{"d": "modify dir"},
		},
		{
			name:   "a directory the lower layers hold, unchanged",
			lowers: [][]string{{"f d/x=old"}},
			upper:  []string{"d d"},
			want:   map[string]string{},
		},
		{
			name:   "no lower layer at all",
			lowers: nil,
			upper:  []string{"f d/x=new", "w gone", "l link->d"},
			want:   map[string]string{"d": "add dir", "d/x": "add file", "gone": "delete other", "link": "add symlink"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newFakeXattrs()
			in := Input{Upper: layer(t, x, tc.upper...), Xattrs: x}
			for _, l := range tc.lowers {
				in.Lowers = append(in.Lowers, layer(t, x, l...))
			}
			res := walk(t, in, DefaultBudget())
			sameLabels(t, labels(res), tc.want)
			if res.Diff.Status != receipt.DiffComplete {
				t.Errorf("status %q, reasons %v", res.Diff.Status, res.Diff.Reasons)
			}
		})
	}
}

// TestUserOpaqueAttributeIsNotAMark: the layers are never mounted with
// userxattr, so user.overlay.opaque is an attribute like any other, which a
// program in the sandbox may set. It must not put an "opaque" entry in a
// signed record, and it must not change how the names beneath are labelled.
func TestUserOpaqueAttributeIsNotAMark(t *testing.T) {
	x := newFakeXattrs()
	lower := layer(t, x, "f d/x=old")
	upper := layer(t, x, "f d/x=new")
	x.userOpaque[inodeOf(t, filepath.Join(upper, "d"))] = true

	res := walk(t, Input{Upper: upper, Lowers: []string{lower}, Xattrs: x}, DefaultBudget())
	sameLabels(t, labels(res), map[string]string{"d/x": "modify file"})
	if res.Diff.Counts.Opaque != 0 {
		t.Errorf("%d opaque entries counted", res.Diff.Counts.Opaque)
	}
	for name := range x.asked {
		if name != "trusted.overlay.opaque" {
			t.Errorf("the walk read attribute %q; only the trusted mark may decide anything", name)
		}
	}
	if x.asked["trusted.overlay.opaque"] == 0 {
		t.Error("the walk never read the trusted mark: the test proves nothing")
	}
}

// The same with the real attribute, where the filesystem has user
// attributes: the directory is not opaque, and when it is listed the
// attribute shows among its names like any other.
func TestUserOpaqueAttributeOnDisk(t *testing.T) {
	lower := layer(t, nil, "f d/x=old")
	upper := layer(t, nil, "f d/x=new", "d fresh")
	userXattr(t, filepath.Join(upper, "d"), "user.overlay.opaque", "y")
	userXattr(t, filepath.Join(upper, "fresh"), "user.overlay.opaque", "y")

	res := walk(t, Input{Upper: upper, Lowers: []string{lower}}, DefaultBudget())
	sameLabels(t, labels(res), map[string]string{"d/x": "modify file", "fresh": "add dir"})
	if got := byPathV2(res)["fresh"].Xattrs; !reflect.DeepEqual(got, []string{"user.overlay.opaque"}) {
		t.Errorf("attributes of the new directory = %v, want the user attribute listed as a name", got)
	}
}

func TestDirectoryModeAndOwnerChanges(t *testing.T) {
	t.Run("mode of a lower directory", func(t *testing.T) {
		lower := layer(t, nil, "f etc/conf=x", "d srv")
		upper := layer(t, nil, "d etc", "d srv")
		check(t, os.Chmod(filepath.Join(upper, "etc"), 0o777))
		check(t, os.Chmod(filepath.Join(upper, "srv"), 0o755|os.ModeSetuid))
		res := walk(t, Input{Upper: upper, Lowers: []string{lower}}, DefaultBudget())
		sameLabels(t, labels(res), map[string]string{"etc": "modify dir", "srv": "modify dir"})
		if e := byPathV2(res)["etc"]; e.Mode != 0o777 || e.Nlink != 0 {
			t.Errorf("etc = %+v, want mode 0777 and no link count", e)
		}
		if e := byPathV2(res)["srv"]; e.Mode != 0o4755 {
			t.Errorf("srv: mode %#o, want 04755: the setuid bit is part of the mode", e.Mode)
		}
	})

	t.Run("mode against the topmost lower directory, not any", func(t *testing.T) {
		top := layer(t, nil, "d etc")
		check(t, os.Chmod(filepath.Join(top, "etc"), 0o700))
		bottom := layer(t, nil, "d etc")
		upper := layer(t, nil, "d etc") // 0755, as in the bottom layer
		res := walk(t, Input{Upper: upper, Lowers: []string{top, bottom}}, DefaultBudget())
		sameLabels(t, labels(res), map[string]string{"etc": "modify dir"})
	})

	t.Run("mode of the root", func(t *testing.T) {
		lower := layer(t, nil, "f x=1")
		check(t, os.Chmod(lower, 0o755))
		upper := layer(t, nil)
		check(t, os.Chmod(upper, 0o755))
		res := walk(t, Input{Upper: upper, Lowers: []string{lower}}, DefaultBudget())
		sameLabels(t, labels(res), map[string]string{})

		check(t, os.Chmod(upper, 0o700))
		res = walk(t, Input{Upper: upper, Lowers: []string{lower}}, DefaultBudget())
		sameLabels(t, labels(res), map[string]string{".": "modify dir"})
		if e := byPathV2(res)["."]; e.Mode != 0o700 {
			t.Errorf("root: mode %#o, want 0700", e.Mode)
		}
		if c := res.Diff.Counts; c.Modified != 1 {
			t.Errorf("counts = %+v, want one modification", c)
		}
	})

	t.Run("root without a lower layer has nothing to differ from", func(t *testing.T) {
		upper := layer(t, nil)
		check(t, os.Chmod(upper, 0o700))
		sameLabels(t, labels(walk(t, Input{Upper: upper}, DefaultBudget())), map[string]string{})
	})

	// A test that is not root can give a directory away only to another of
	// its own groups; root can give it to anyone.
	other := -1
	if os.Geteuid() == 0 {
		other = 12345
	} else if groups, err := os.Getgroups(); err == nil {
		for _, g := range groups {
			if g != os.Getegid() {
				other = g
				break
			}
		}
	}
	t.Run("owner of a lower directory and of the root", func(t *testing.T) {
		if other < 0 {
			t.Skip("this user has one group only and cannot change the owner of a directory")
		}
		lower := layer(t, nil, "d etc")
		check(t, os.Chmod(lower, 0o755))
		upper := layer(t, nil, "d etc")
		check(t, os.Chmod(upper, 0o755))
		check(t, os.Chown(filepath.Join(upper, "etc"), -1, other))
		check(t, os.Chmod(filepath.Join(upper, "etc"), 0o755))
		res := walk(t, Input{Upper: upper, Lowers: []string{lower}}, DefaultBudget())
		sameLabels(t, labels(res), map[string]string{"etc": "modify dir"})
		if e := byPathV2(res)["etc"]; e.GID != uint32(other) {
			t.Errorf("etc: gid %d, want %d", e.GID, other)
		}

		check(t, os.Chown(upper, -1, other))
		check(t, os.Chmod(upper, 0o755))
		res = walk(t, Input{Upper: upper, Lowers: []string{lower}}, DefaultBudget())
		sameLabels(t, labels(res), map[string]string{".": "modify dir", "etc": "modify dir"})
	})

	// The comparison itself, on every field, without needing a second id.
	base := unix.Stat_t{Mode: unix.S_IFDIR | 0o755, Uid: 1000, Gid: 1000}
	for name, change := range map[string]func(*unix.Stat_t){
		"permission bits": func(s *unix.Stat_t) { s.Mode = unix.S_IFDIR | 0o750 },
		"setgid bit":      func(s *unix.Stat_t) { s.Mode |= unix.S_ISGID },
		"sticky bit":      func(s *unix.Stat_t) { s.Mode |= unix.S_ISVTX },
		"user":            func(s *unix.Stat_t) { s.Uid = 0 },
		"group":           func(s *unix.Stat_t) { s.Gid = 0 },
	} {
		upper := base
		change(&upper)
		if !dirChanged(&upper, &base) {
			t.Errorf("a directory with another %s than its lower one does not read as changed", name)
		}
	}
	same := base
	same.Mtim.Sec, same.Nlink, same.Ino = 99, 7, 42
	if dirChanged(&same, &base) {
		t.Error("a directory that differs in time, links and inode only reads as changed")
	}
}

func TestOwnersAreRecordedAsTheSandboxSeesThem(t *testing.T) {
	const base = 1879048192
	for _, tc := range []struct {
		name       string
		base, host uint32
		want       uint32
	}{
		{"the sandbox's root", base, base, 0},
		{"a user of the sandbox", base, base + 1000, 1000},
		{"the last id of the sandbox", base, base + 65535, 65535},
		{"the first id past the sandbox", base, base + 65536, 65534},
		{"the id under the base", base, base - 1, 65534},
		{"the host's root", base, 0, 65534},
		{"a user of the host", base, 1000, 65534},
		{"the largest id", base, 1<<32 - 1, 65534},
		{"base zero maps ids onto themselves", 0, 1000, 1000},
		{"base zero, past the range", 0, 65536, 65534},
	} {
		if got := owner(tc.base, tc.host); got != tc.want {
			t.Errorf("%s: host id %d under base %d is recorded as %d, want %d", tc.name, tc.host, tc.base, got, tc.want)
		}
	}

	// Through a walk, with the ids the test's own files have.
	upper := layer(t, nil, "f file=x", "d dir")
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	inside := uid - min(uid, 1000) // the file's owner is then id min(uid, 1000) of the sandbox
	res := walk(t, Input{Upper: upper, IDBase: inside}, DefaultBudget())
	for _, p := range []string{"file", "dir"} {
		e := byPathV2(res)[p]
		if e.UID != uid-inside || e.GID != owner(inside, gid) {
			t.Errorf("%s under base %d: owner %d:%d, want %d:%d", p, inside, e.UID, e.GID, uid-inside, owner(inside, gid))
		}
	}
	if uid < 1<<32-1-65536 {
		res = walk(t, Input{Upper: upper, IDBase: uid + 1}, DefaultBudget())
		if e := byPathV2(res)["file"]; e.UID != 65534 {
			t.Errorf("a file of host id %d under base %d is recorded as %d, want 65534: it is not an id of the sandbox", uid, uid+1, e.UID)
		}
	}

	if _, err := Diff(context.Background(), Input{Upper: upper, IDBase: 1<<32 - 65535}, DefaultBudget()); err == nil {
		t.Error("an id base whose range passes the largest id was accepted")
	}
}

func TestEntriesDescribeWhatTheLayerHolds(t *testing.T) {
	x := newFakeXattrs()
	upper := t.TempDir()
	file := mkfile(t, upper, "dir/file", "hello")
	check(t, os.Chmod(file, 0o750|os.ModeSetuid))
	check(t, os.Link(file, filepath.Join(upper, "dir/twin")))
	mklink(t, upper, "link", "../../etc/passwd")
	mkfile(t, upper, "empty", "")
	check(t, unix.Mkfifo(filepath.Join(upper, "pipe"), 0o600))
	mkwhiteout(t, upper, "gone")
	x.names[inodeOf(t, file)] = []string{"user.b", "security.capability", "user.\xff", `"quoted`, "trusted.overlay.origin"}

	res := walk(t, Input{Upper: upper, Xattrs: x, IDBase: uint32(os.Geteuid())}, DefaultBudget())
	sameLabels(t, labels(res), map[string]string{
		"dir": "add dir", "dir/file": "add file", "dir/twin": "add file", "link": "add symlink",
		"empty": "add file", "pipe": "add other", "gone": "delete other",
	})
	m := byPathV2(res)

	f := m["dir/file"]
	if f.Size != 5 || f.SHA256 != sum("hello") || f.Mode != 0o4750 || f.Nlink != 2 || f.UID != 0 || f.Skipped != "" {
		t.Errorf("dir/file = %+v", f)
	}
	// Sorted as recorded, the two names that need quoting first; the
	// overlay's own attribute is not a name of the file.
	wantNames := []string{`"\"quoted"`, `"user.\xff"`, "security.capability", "user.b"}
	if !reflect.DeepEqual(f.Xattrs, wantNames) || !f.XattrsEscaped || f.XattrsTruncated {
		t.Errorf("dir/file attributes = %q (escaped %v, truncated %v), want %q", f.Xattrs, f.XattrsEscaped, f.XattrsTruncated, wantNames)
	}
	for _, text := range f.Xattrs {
		if _, err := receipt.UnescapeXattr(text); err != nil {
			t.Errorf("attribute %q does not read back: %v", text, err)
		}
	}
	if twin := m["dir/twin"]; twin.SHA256 != f.SHA256 || twin.Nlink != 2 {
		t.Errorf("dir/twin = %+v", twin)
	}
	if d := m["dir"]; d.Nlink != 0 || d.Size != 0 || d.SHA256 != "" || d.Mode != 0o755 {
		t.Errorf("dir = %+v", d)
	}
	if l := m["link"]; l.Target != "../../etc/passwd" || l.TargetEscaped || l.SHA256 != "" || l.Size != 0 || l.Nlink != 1 {
		t.Errorf("link = %+v", l)
	}
	if e := m["empty"]; e.SHA256 != sum("") || e.Size != 0 || e.Skipped != "" {
		t.Errorf("empty = %+v", e)
	}
	if p := m["pipe"]; p.SHA256 != "" || p.Mode != 0o600 || p.Skipped != "" {
		t.Errorf("pipe = %+v", p)
	}
	if g := m["gone"]; g.Mode != 0 || g.UID != 0 || g.GID != 0 || g.Nlink != 0 || g.Size != 0 {
		t.Errorf("gone = %+v: a deletion carries a type and nothing else", g)
	}
	if c := res.Diff.Counts; c != (receipt.DiffCountsV2{Exact: true, Added: 6, Deleted: 1}) {
		t.Errorf("counts = %+v", c)
	}
	if res.Stats.Scanned != 7 || res.Stats.FilesHashed != 3 {
		t.Errorf("stats = %+v, want 7 names read and 3 files hashed", res.Stats)
	}
}

func TestManyAttributeNamesAreCutAndSaidSo(t *testing.T) {
	x := newFakeXattrs()
	upper := t.TempDir()
	file := mkfile(t, upper, "file", "x")
	var names []string
	for i := range receipt.MaxXattrNames + 10 {
		names = append(names, "user."+string(rune('a'+i/26))+string(rune('a'+i%26)))
	}
	x.names[inodeOf(t, file)] = names
	e := byPathV2(walk(t, Input{Upper: upper, Xattrs: x}, DefaultBudget()))["file"]
	if len(e.Xattrs) != receipt.MaxXattrNames || !e.XattrsTruncated || e.Xattrs[0] != "user.aa" {
		t.Errorf("%d names listed (truncated %v), first %q; want the first %d in order and the flag", len(e.Xattrs), e.XattrsTruncated, e.Xattrs[0], receipt.MaxXattrNames)
	}
}

// failingXattrs cannot list anything.
type failingXattrs struct{ err error }

func (f failingXattrs) Get(int, string, []byte) (int, error) { return 0, unix.ENODATA }
func (f failingXattrs) List(int, []byte) (int, error)        { return 0, f.err }

func TestAnUnreadableAttributeListIsNotAnEmptyOne(t *testing.T) {
	upper := layer(t, nil, "f file=x")
	e := byPathV2(walk(t, Input{Upper: upper, Xattrs: failingXattrs{unix.EIO}}, DefaultBudget()))["file"]
	if len(e.Xattrs) != 0 || !e.XattrsTruncated {
		t.Errorf("after a failed listing: names %v, truncated %v; want none and the flag", e.Xattrs, e.XattrsTruncated)
	}
	e = byPathV2(walk(t, Input{Upper: upper, Xattrs: failingXattrs{unix.ENOTSUP}}, DefaultBudget()))["file"]
	if len(e.Xattrs) != 0 || e.XattrsTruncated {
		t.Errorf("on a filesystem without attributes: names %v, truncated %v; want none and no flag", e.Xattrs, e.XattrsTruncated)
	}
}

func TestNamesThatAreNotUTF8(t *testing.T) {
	upper := t.TempDir()
	mkfile(t, upper, "a\xff", "1")
	mkfile(t, upper, "a\xfe", "2")
	mkfile(t, upper, `"a\xff"`, "3") // valid UTF-8 that spells the quoted form of the first
	mklink(t, upper, "l", "t\xff")
	mkfile(t, upper, "z", "4")

	res := walk(t, Input{Upper: upper}, DefaultBudget())
	type name struct {
		path    string
		escaped bool
	}
	var got []name
	for _, e := range res.Diff.Entries {
		got = append(got, name{e.Path, e.PathEscaped})
		raw, err := receipt.UnescapeName(e.Path, e.PathEscaped)
		if err != nil {
			t.Errorf("%q does not read back: %v", e.Path, err)
		}
		if _, err := os.Lstat(filepath.Join(upper, raw)); err != nil {
			t.Errorf("%q reads back as a name the layer does not hold: %v", e.Path, err)
		}
	}
	// Plain names first, in the order of their bytes; then the quoted ones.
	want := []name{{`"a\xff"`, false}, {"l", false}, {"z", false}, {`"a\xfe"`, true}, {`"a\xff"`, true}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("names = %v\n want %v", got, want)
	}
	if l := byPathV2(res)["l"]; !l.TargetEscaped || l.Target != `"t\xff"` {
		t.Errorf("link = %+v", l)
	}
}

func TestEmptyLayer(t *testing.T) {
	res := walk(t, Input{Upper: t.TempDir(), Lowers: []string{t.TempDir()}}, DefaultBudget())
	d := res.Diff
	if len(d.Entries) != 0 || d.Status != receipt.DiffComplete || !d.Counts.Exact {
		t.Errorf("diff of an empty layer = %+v", d)
	}
	if want := (receipt.DiffBudgetV2{Entries: 100_000, Bytes: 16 << 20, Depth: 128}); d.Budget != want {
		t.Errorf("budget = %+v, want %+v", d.Budget, want)
	}
	b, err := json.Marshal(d)
	check(t, err)
	if want := `{"base":{"kind":"","snapshot":""},"status":"complete","reasons":[],"error":"","counts":{"exact":true,"added":0,"modified":0,"deleted":0,"opaque":0},"budget":{"entries":100000,"bytes":16777216,"depth":128},"entries":[]}`; string(b) != want {
		t.Errorf("encoded:\n %s\nwant:\n %s", b, want)
	}
}

func TestTwoWalksOfOneTreeAreTheSameBytes(t *testing.T) {
	x := newFakeXattrs()
	lower := layer(t, x, "f a/x=old", "f gone=1", "d etc")
	upper := layer(t, x, "f a/x=new", "f b/c/d=deep", "w gone", "l link->a", "o etc", "f etc/conf=1", "f z\xff=odd")
	for i := range 300 {
		mkfile(t, upper, "many/"+strings.Repeat("n", i%7+1)+string(rune('a'+i%26))+string(rune('a'+i/26)), "x")
	}
	in := Input{Upper: upper, Lowers: []string{lower}, Xattrs: x}
	first, err := json.Marshal(walk(t, in, DefaultBudget()).Diff)
	check(t, err)
	second, err := json.Marshal(walk(t, in, DefaultBudget()).Diff)
	check(t, err)
	if string(first) != string(second) {
		t.Errorf("two walks of one tree differ:\n %s\n %s", first, second)
	}
	// And the bytes follow the content.
	mkfile(t, upper, "a/x", "newer")
	third, err := json.Marshal(walk(t, in, DefaultBudget()).Diff)
	check(t, err)
	if string(third) == string(first) {
		t.Error("the diff is the same after a file changed")
	}
}

// The upper layer is written by the sandbox. Every link in it is recorded
// with its target and none is followed, wherever it points.
func TestLinksAreRecordedAndNeverFollowed(t *testing.T) {
	outside := t.TempDir()
	secret := mkfile(t, outside, "secret", "secret")
	mkfile(t, outside, "tree/inside", "x")

	upper := t.TempDir()
	targets := map[string]string{
		"abs": secret, "dangling": "/nonexistent/path", "loop1": "loop2", "loop2": "loop1",
		"up": "../..", "tree": filepath.Join(outside, "tree"),
	}
	for name, target := range targets {
		mklink(t, upper, name, target)
	}
	res := walk(t, Input{Upper: upper}, DefaultBudget())
	if len(res.Diff.Entries) != len(targets) {
		t.Errorf("%d entries for %d links: a link was walked into: %v", len(res.Diff.Entries), len(targets), labels(res))
	}
	for name, target := range targets {
		e, ok := byPathV2(res)[name]
		if !ok || e.Type != receipt.TypeSymlink || e.Target != target {
			t.Errorf("%s = %+v, want a link to %q", name, e, target)
		}
		if e.SHA256 != "" || e.Size != 0 {
			t.Errorf("%s was read through: %+v", name, e)
		}
	}
	if res.Stats.FilesHashed != 0 || res.Stats.BytesHashed != 0 {
		t.Errorf("stats = %+v: something was read", res.Stats)
	}

	// Neither is a link in the place of a layer itself.
	real := layer(t, nil, "f x=1")
	alias := filepath.Join(t.TempDir(), "alias")
	check(t, os.Symlink(real, alias))
	if res, err := Diff(context.Background(), Input{Upper: alias}, DefaultBudget()); err == nil || res.Diff.Status != receipt.DiffError {
		t.Errorf("a link given as the upper directory: status %q, error %v; want a refusal", res.Diff.Status, err)
	}
	if _, err := Diff(context.Background(), Input{Upper: real, Lowers: []string{alias}}, DefaultBudget()); err == nil {
		t.Error("a link given as a lower directory was followed")
	}
}

func TestFIFOsDoNotBlock(t *testing.T) {
	plain := t.TempDir()
	check(t, unix.Mkfifo(filepath.Join(plain, "pipe"), 0o600))

	// The same when the name was a regular file a moment before: the open
	// does not wait for a writer, and what is not a regular file is not
	// read.
	swapped := t.TempDir()
	victim := mkfile(t, swapped, "pipe", "content")
	swap := func(what, path string) {
		if what != "file" || path != "pipe" {
			return
		}
		if err := os.Remove(victim); err != nil {
			t.Error(err)
		}
		if err := unix.Mkfifo(victim, 0o600); err != nil {
			t.Error(err)
		}
	}

	for _, tc := range []struct {
		name string
		in   Input
		want string
	}{
		{"a FIFO", Input{Upper: plain}, "add other"},
		{"a FIFO in the place of a file", Input{Upper: swapped, hook: swap}, "add file unreadable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			done := make(chan Result, 1)
			go func() {
				res, _ := Diff(context.Background(), tc.in, DefaultBudget())
				done <- res
			}()
			select {
			case res := <-done:
				sameLabels(t, labels(res), map[string]string{"pipe": tc.want})
				if res.Stats.BytesHashed != 0 {
					t.Errorf("%d bytes were read from a FIFO", res.Stats.BytesHashed)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the walk blocked on a FIFO")
			}
		})
	}
}

// A directory that becomes a link between the moment its name is examined
// and the moment it is opened is refused, not followed.
func TestDirectorySwappedForALinkIsNotEntered(t *testing.T) {
	outside := t.TempDir()
	mkfile(t, outside, "canary", "must not be listed")

	lower := layer(t, nil, "d merged")
	upper := layer(t, nil, "f fresh/own=x", "f merged/own=x")
	in := Input{Upper: upper, Lowers: []string{lower}, hook: func(what, path string) {
		if what == "dir" {
			victim := filepath.Join(upper, path)
			check(t, os.RemoveAll(victim))
			check(t, os.Symlink(outside, victim))
		}
	}}
	res, err := Diff(context.Background(), in, DefaultBudget())
	wellFormed(t, res)
	// Both are listed, also the one the lower layer holds, which would have
	// had no entry of its own: what was inside was not seen.
	sameLabels(t, labels(res), map[string]string{"fresh": "add dir unreadable", "merged": "modify dir unreadable"})
	// And a diff with a directory nobody looked into is not a complete one.
	if err == nil || res.Diff.Status != receipt.DiffError || res.Diff.Counts.Exact {
		t.Errorf("status %q, exact %v, error %v; want a failure that says two directories were not entered", res.Diff.Status, res.Diff.Counts.Exact, err)
	}
	if err != nil && (!strings.Contains(err.Error(), "2 of the directories") || !strings.Contains(err.Error(), `"fresh"`)) {
		t.Errorf("error %q does not say how many directories and which was the first", err)
	}
}

func TestUnreadableEntriesAreListed(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads whatever the mode")
	}
	lower := layer(t, nil, "d locked-below")
	upper := layer(t, nil, "f ok=fine", "f secret=s", "d locked", "f locked-below/x=1")
	check(t, os.Chmod(filepath.Join(upper, "secret"), 0))
	for _, d := range []string{"locked", "locked-below"} {
		p := filepath.Join(upper, d)
		check(t, os.Chmod(p, 0))
		t.Cleanup(func() { _ = os.Chmod(p, 0o755) })
	}
	res, err := Diff(context.Background(), Input{Upper: upper, Lowers: []string{lower}}, DefaultBudget())
	wellFormed(t, res)
	sameLabels(t, labels(res), map[string]string{
		"ok": "add file", "secret": "add file unreadable",
		"locked": "add dir unreadable", "locked-below": "modify dir unreadable",
	})
	if !errors.Is(err, unix.EACCES) || res.Diff.Status != receipt.DiffError {
		t.Errorf("status %q, error %v; want a failure that wraps EACCES: two directories were not entered", res.Diff.Status, err)
	}
	if e := byPathV2(res)["secret"]; e.Size != 1 || e.SHA256 != "" {
		t.Errorf("secret = %+v, want its size and no hash", e)
	}
	if byPathV2(res)["ok"].SHA256 != sum("fine") {
		t.Error("the readable file lost its hash")
	}
}

func TestFailuresOfTheHostAreErrors(t *testing.T) {
	upper := layer(t, nil, "f x=1")
	missing := filepath.Join(t.TempDir(), "missing")
	for name, in := range map[string]Input{
		"no upper directory":      {Upper: missing},
		"no lower directory":      {Upper: upper, Lowers: []string{t.TempDir(), missing}},
		"upper that is a file":    {Upper: filepath.Join(upper, "x")},
		"lower that is a file":    {Upper: upper, Lowers: []string{filepath.Join(upper, "x")}},
		"an empty upper path":     {},
		"an id base out of range": {Upper: upper, IDBase: 1<<32 - 1},
	} {
		res, err := Diff(context.Background(), in, DefaultBudget())
		if err == nil {
			t.Errorf("%s: no error", name)
			continue
		}
		d := res.Diff
		if d.Status != receipt.DiffError || d.Error != err.Error() || d.Counts.Exact || d.Entries == nil || d.Reasons == nil || len(d.Reasons) != 0 {
			t.Errorf("%s: block %+v with error %v; want status error, the message, counts that are not exact and empty lists", name, d, err)
		}
		if strings.Contains(d.Error, missing) || strings.Contains(d.Error, upper) {
			t.Errorf("%s: the message that goes into a record names a path of the host: %s", name, d.Error)
		}
	}

	for _, b := range []Budget{{Entries: -1}, {Bytes: -1}, {Depth: -1}, {Descriptors: -1}, {PathBytes: -1}, {FileBytes: -1}, {HashBytes: -1}, {Scan: -1}} {
		res, err := Diff(context.Background(), Input{Upper: upper}, b)
		if err == nil || res.Diff.Status != receipt.DiffError {
			t.Errorf("budget %+v: status %q, error %v; want a refusal: a negative budget must not read as no limit", b, res.Diff.Status, err)
		}
	}
}

// A lower directory that cannot be read is a failure of the host: the label
// of what is inside the upper directory above it cannot be told, and a guess
// would be signed. It does not end the walk, though: a sandbox that can pick
// a path that the upper layer and a lower layer share would otherwise turn
// every later diff into a failure and hide what the commands after it
// changed. The directory is listed as unreadable, like one of the upper
// layer, and the names after it are walked.
func TestUnreadableLowerDirectoryIsListedAndTheWalkGoesOn(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads whatever the mode")
	}
	lower := layer(t, nil, "f d/x=old", "f e/y=old")
	locked := filepath.Join(lower, "d")
	check(t, os.Chmod(locked, 0))
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
	upper := layer(t, nil, "f a=1", "f d/x=new", "f e/y=new", "f z=1")

	res, err := Diff(context.Background(), Input{Upper: upper, Lowers: []string{lower}}, DefaultBudget())
	wellFormed(t, res)
	if !errors.Is(err, unix.EACCES) || res.Diff.Status != receipt.DiffError || res.Diff.Counts.Exact {
		t.Fatalf("status %q, exact %v, error %v; want an error that wraps EACCES, and counts that are lower bounds", res.Diff.Status, res.Diff.Counts.Exact, err)
	}
	// The directory is there, unread; what comes before and after it is
	// walked.
	got := labels(res)
	for name, want := range map[string]string{"a": "add file", "d": "modify dir unreadable", "z": "add file", "e/y": "modify file"} {
		if got[name] != want {
			t.Errorf("%s: %q, want %q (entries %v)", name, got[name], want, got)
		}
	}
	if _, ok := got["d/x"]; ok {
		t.Errorf("d/x is listed although the directory was not read: %v", got)
	}
}

// A name that cannot be examined may be a directory, a deletion or anything
// else: it is listed, and the diff is a failure, because nobody looked at what
// it holds. A directory that may be read and not searched gives its names and
// refuses to stat them.
func TestNameThatCannotBeExaminedIsAnError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads whatever the mode")
	}
	upper := layer(t, nil, "f d/x=1", "f z=1")
	locked := filepath.Join(upper, "d")
	check(t, os.Chmod(locked, 0o600))
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })

	res, err := Diff(context.Background(), Input{Upper: upper}, DefaultBudget())
	wellFormed(t, res)
	if !errors.Is(err, unix.EACCES) || res.Diff.Status != receipt.DiffError || res.Diff.Counts.Exact {
		t.Errorf("status %q, exact %v, error %v; want an error that wraps EACCES, and counts that are lower bounds", res.Diff.Status, res.Diff.Counts.Exact, err)
	}
	// The walk goes on past the name it could not examine.
	sameLabels(t, labels(res), map[string]string{"d": "add dir", "d/x": "add other unreadable", "z": "add file"})
}

// A mark that cannot be read is not the absence of a mark. Without it the
// label of the names below would be a guess, and the guess is "modify".
func TestUnreadableOpaqueMarkIsAnError(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		fail bool
	}{
		{"no such attribute", unix.ENODATA, false},
		{"no attributes on this filesystem", unix.ENOTSUP, false},
		{"a value that does not fit one byte", unix.ERANGE, false},
		{"a failing disk", unix.EIO, true},
		{"a refusal", unix.EPERM, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lower := layer(t, nil, "f d/x=old")
			upper := layer(t, nil, "f a=1", "f d/x=new", "f z=1")

			// In the upper layer.
			res, err := Diff(context.Background(), Input{Upper: upper, Lowers: []string{lower}, Xattrs: refusingMarks{inode: inodeOf(t, filepath.Join(upper, "d")), err: tc.err}}, DefaultBudget())
			wellFormed(t, res)
			if tc.fail {
				if !errors.Is(err, tc.err) || res.Diff.Status != receipt.DiffError || res.Diff.Counts.Exact {
					t.Errorf("upper: status %q, exact %v, error %v; want an error that wraps %v", res.Diff.Status, res.Diff.Counts.Exact, err, tc.err)
				}
			} else if err != nil || labels(res)["d/x"] != "modify file" {
				t.Errorf("upper: error %v, entries %v; want the answer \"no mark\"", err, labels(res))
			}

			// In a lower layer: the directory is listed as unreadable and the
			// walk goes on.
			res, err = Diff(context.Background(), Input{Upper: upper, Lowers: []string{lower}, Xattrs: refusingMarks{inode: inodeOf(t, filepath.Join(lower, "d")), err: tc.err}}, DefaultBudget())
			wellFormed(t, res)
			if tc.fail {
				if !errors.Is(err, tc.err) || res.Diff.Status != receipt.DiffError || labels(res)["d"] != "modify dir unreadable" || labels(res)["z"] != "add file" {
					t.Errorf("lower: status %q, error %v, entries %v; want an error that wraps %v, d unreadable and z walked", res.Diff.Status, err, labels(res), tc.err)
				}
			} else if err != nil || labels(res)["d/x"] != "modify file" {
				t.Errorf("lower: error %v, entries %v; want the answer \"no mark\"", err, labels(res))
			}
		})
	}
}

// refusingMarks answers every question about the opaque mark of one
// directory with an error, and says no mark for every other.
type refusingMarks struct {
	inode inode
	err   error
}

func (r refusingMarks) Get(fd int, name string, buf []byte) (int, error) {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return 0, err
	}
	if (inode{uint64(st.Dev), uint64(st.Ino)}) == r.inode {
		return 0, r.err
	}
	return 0, unix.ENODATA
}

func (refusingMarks) List(int, []byte) (int, error) { return 0, unix.ENODATA }

// Every system call of the walk takes one name relative to the descriptor
// of its directory. A name that is more than one path component would lead
// out of that directory: it is refused before any call sees it.
func TestNameWithASeparatorIsRefused(t *testing.T) {
	outside := t.TempDir()
	mkfile(t, outside, "secret", "must not be read")
	upper := layer(t, nil, "d inner")
	fd, err := openRoot(upper)
	check(t, err)
	defer unix.Close(fd)

	rel, err := filepath.Rel(upper, outside)
	check(t, err)
	for _, name := range []string{"inner/..", "../" + filepath.Base(upper), rel + "/secret", "/etc/hostname"} {
		w := &walker{ctx: context.Background(), b: DefaultBudget(), xattrs: kernelXattrs{}}
		w.visit(&level{fd: fd}, name)
		res, err := w.result()
		if err == nil || res.Diff.Status != receipt.DiffError || len(res.Diff.Entries) != 0 || w.stats.FilesHashed != 0 {
			t.Errorf("name %q: status %q, %d entries, error %v; want the walk to end without touching it", name, res.Diff.Status, len(res.Diff.Entries), err)
		}
	}
}

// The walk holds one descriptor per layer for each level it is in, and no
// more: a deep tree cannot use up the descriptors of the service.
func TestDescriptorsAreBoundedByDepthAndLayers(t *testing.T) {
	const depth = 12
	deep := strings.TrimSuffix(strings.Repeat("d/", depth), "/")
	lowers := []string{layer(t, nil, "f "+deep+"/x=1"), layer(t, nil, "f "+deep+"/x=1")}
	upper := layer(t, nil, "f "+deep+"/x=2")
	for i := range 40 {
		mkfile(t, upper, deep+"/"+string(rune('a'+i%26))+string(rune('a'+i/26)), "x")
	}
	res := walk(t, Input{Upper: upper, Lowers: lowers}, DefaultBudget())
	// One more for the file being read.
	if limit := (depth+1)*(1+len(lowers)) + 1; res.Stats.PeakDescriptors > limit || res.Stats.PeakDescriptors < depth+1 {
		t.Errorf("peak of %d descriptors, want between %d and %d", res.Stats.PeakDescriptors, depth+1, limit)
	}

	before := openDescriptors(t)
	walk(t, Input{Upper: upper, Lowers: lowers}, Budget{Entries: 3, Bytes: 1 << 20, Depth: 5, Descriptors: 100, PathBytes: 4096, FileBytes: 1, HashBytes: 1, Scan: 30})
	if after := openDescriptors(t); after != before {
		t.Errorf("%d descriptors open before the walk, %d after", before, after)
	}
}

func openDescriptors(t *testing.T) int {
	t.Helper()
	names, err := os.ReadDir("/proc/self/fd")
	check(t, err)
	return len(names)
}
