package layout

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/internal/ids"
)

func TestHomePaths(t *testing.T) {
	h, err := NewHome(DefaultHome, "")
	if err != nil {
		t.Fatal(err)
	}
	id, err := ids.Parse("00112233445566778899aabbccddeeff")
	if err != nil {
		t.Fatal(err)
	}
	for got, want := range map[string]string{
		h.Images():                 "/var/lib/sandmeter/images",
		h.State():                  "/var/lib/sandmeter/state",
		h.Receipts():               "/var/lib/sandmeter/receipts",
		h.Keys():                   "/var/lib/sandmeter/keys",
		h.Session(id):              "/var/lib/sandmeter/state/00112233445566778899aabbccddeeff",
		h.UserReceipts(1000):       "/var/lib/sandmeter/receipts/1000",
		h.SessionReceipts(0, id):   "/var/lib/sandmeter/receipts/0/00112233445566778899aabbccddeeff",
		h.StoreDir(StoreImages):    "/var/lib/sandmeter/images",
		h.StoreDir(StoreState):     "/var/lib/sandmeter/state",
		h.StoreDir(StoreReceipts):  "/var/lib/sandmeter/receipts",
		h.StoreDir(StoreKeys):      "/var/lib/sandmeter/keys",
		filepath.Dir(Socket):       SocketDir,
		filepath.Dir(ConfigFile):   "/etc/sandmeter",
		filepath.Base(DefaultHome): "sandmeter",
	} {
		if got != want {
			t.Errorf("got %s, want %s", got, want)
		}
	}
	// Nothing persistent is kept on /run: only the socket lives there.
	for _, s := range Stores {
		if strings.HasPrefix(h.StoreDir(s), "/run") {
			t.Errorf("the %s store is on /run", s)
		}
	}

	moved, err := NewHome("/srv/sandmeter", "/mnt/fast/sandmeter-state")
	if err != nil || moved.State() != "/mnt/fast/sandmeter-state" || moved.Session(id) != "/mnt/fast/sandmeter-state/"+id.String() {
		t.Errorf("a state directory of its own: %+v, %v", moved, err)
	}
}

func TestNewHomeRefusesPathsThatBreakMountOptions(t *testing.T) {
	for name, dirs := range map[string][2]string{
		"relative home":   {"var/lib/sandmeter", ""},
		"relative state":  {"/var/lib/sandmeter", "state"},
		"colon":           {"/var/lib/sand:meter", ""},
		"comma in state":  {"/var/lib/sandmeter", "/var/lib/a,b"},
		"trailing slash":  {"/var/lib/sandmeter/", ""},
		"dot segment":     {"/var/lib/../sandmeter", ""},
		"doubled slash":   {"/var//lib/sandmeter", ""},
		"root directory":  {"/", ""},
		"empty":           {"", ""},
		"nul":             {"/var/lib/sand\x00meter", ""},
		"state is a root": {"/var/lib/sandmeter", "/"},
	} {
		if _, err := NewHome(dirs[0], dirs[1]); err == nil {
			t.Errorf("%s: NewHome(%q, %q) was accepted", name, dirs[0], dirs[1])
		}
	}
}

func TestIDRange(t *testing.T) {
	// The whole reservation stays below the largest id a kernel accepts
	// (2^32-2: the last value is "no id").
	if uint64(DefaultIDBase)+ReservedIDs > 1<<32-1 {
		t.Error("the default id range does not fit in 32 bits")
	}
	if fetchIDOffset < IDCount || egressIDOffset < IDCount || fetchIDOffset == egressIDOffset || egressIDOffset >= ReservedIDs {
		t.Error("the service ids must be two distinct ids just above the sandbox ids")
	}
}

// TestServiceIDs: the two service ids are computed in one place, which
// refuses a base they would not fit above. Checking the sandbox ids alone let
// through a base whose egress id is the value that means "leave unchanged",
// and one whose egress id wraps around to 0: the proxy would have run as
// root.
func TestServiceIDs(t *testing.T) {
	const highest = 1<<32 - 2 - 65537
	for base, want := range map[uint32][2]uint32{
		DefaultIDBase: {DefaultIDBase + 65536, DefaultIDBase + 65537},
		65536:         {131072, 131073},
		100000:        {165536, 165537},
		highest:       {1<<32 - 3, 1<<32 - 2},
	} {
		fetch, egress, err := ServiceIDs(base)
		if err != nil || fetch != want[0] || egress != want[1] {
			t.Errorf("ServiceIDs(%d) = %d, %d, %v; want %d, %d", base, fetch, egress, err, want[0], want[1])
		}
		if egress > MaxID || fetch <= base || egress <= fetch {
			t.Errorf("ServiceIDs(%d) = %d, %d: not two ids above the sandbox's", base, fetch, egress)
		}
	}
	for name, base := range map[string]uint32{
		"root":                           0,
		"an account":                     1000,
		"the last id below a sandbox's":  65535,
		"egress id is 'leave unchanged'": highest + 1, // 4294901758
		"egress id wraps to root":        highest + 2, // 4294901759
		"fetch id wraps to root":         1<<32 - 65536,
		"the last value":                 1<<32 - 1,
	} {
		fetch, egress, err := ServiceIDs(base)
		if err == nil || fetch != 0 || egress != 0 {
			t.Errorf("%s: ServiceIDs(%d) = %d, %d, %v; want an error and no ids", name, base, fetch, egress, err)
			continue
		}
		if !strings.Contains(err.Error(), fmt.Sprint(base)) {
			t.Errorf("%s: the error does not name the base: %v", name, err)
		}
	}
	if MaxID != 1<<32-2 {
		t.Errorf("MaxID = %d", MaxID)
	}
}

func TestRecordFileNames(t *testing.T) {
	if got := RecordFile(3, "command"); got != "0000000003-command.json" {
		t.Errorf("RecordFile = %q", got)
	}
	if got := IntentFile(3); got != "0000000003.intent" {
		t.Errorf("IntentFile = %q", got)
	}
	// Names sort in the order of the chain, across a change of width in the
	// number.
	names := []string{RecordFile(10, "stop"), RecordFile(9, "command"), RecordFile(100, "export"), RecordFile(1, "command")}
	sort.Strings(names)
	for i, want := range []uint64{1, 9, 10, 100} {
		if seq, _, ok := ParseRecordFile(names[i]); !ok || seq != want {
			t.Errorf("position %d holds %q", i, names[i])
		}
	}
	if seq, kind, ok := ParseRecordFile(RecordFile(42, "interrupted")); !ok || seq != 42 || kind != "interrupted" {
		t.Errorf("round trip: %d %q %v", seq, kind, ok)
	}
	if seq, ok := ParseIntentFile(IntentFile(42)); !ok || seq != 42 {
		t.Errorf("intent round trip: %d %v", seq, ok)
	}
	for _, bad := range []string{
		"", "format", "3-command.json", "0000000003-command", "0000000003-.json", "0000000003_command.json",
		"0000000000-command.json", "000000003a-command.json", "0000000003-Command.json", "0000000003-a/b.json",
		"0000000003-command.json.tmp", "../0000000003-command.json", "00000000003-command.json",
	} {
		if _, _, ok := ParseRecordFile(bad); ok {
			t.Errorf("ParseRecordFile accepted %q", bad)
		}
	}
	for _, bad := range []string{"", "3.intent", "0000000003.intent.tmp", "0000000000.intent", "000000000x.intent", "0000000003-command.json"} {
		if _, ok := ParseIntentFile(bad); ok {
			t.Errorf("ParseIntentFile accepted %q", bad)
		}
	}
}

func writeFormat(t *testing.T, dir, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, FormatFile), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestEnsureFreshStore(t *testing.T) {
	// A directory that does not exist yet, below one that does not either.
	dir := filepath.Join(t.TempDir(), "home", "images")
	if err := Ensure(dir, StoreImages, nil); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, FormatFile))
	if err != nil || string(b) != "images 1\n" {
		t.Fatalf("format file: %q, %v", b, err)
	}
	for _, p := range []string{dir, filepath.Dir(dir)} {
		if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != DirMode {
			t.Errorf("%s: %v, %v, want mode %v", p, fi.Mode(), err, DirMode)
		}
	}
	if fi, err := os.Stat(filepath.Join(dir, FormatFile)); err != nil || fi.Mode().Perm() != FileMode {
		t.Errorf("format file mode: %v, %v", fi.Mode(), err)
	}
	// A second start finds the current format and changes nothing.
	if err := Ensure(dir, StoreImages, func(int) error { t.Error("upgrade called on a current store"); return nil }); err != nil {
		t.Fatal(err)
	}
	if v, err := ReadFormat(dir, StoreImages); v != 1 || err != nil {
		t.Errorf("ReadFormat = %d, %v", v, err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("the store holds %d entries after two starts, want the format file alone", len(entries))
	}

	// An existing, empty directory is a fresh store too.
	empty := t.TempDir()
	if v, err := ReadFormat(empty, StoreState); v != -1 || err != nil {
		t.Errorf("ReadFormat of an empty directory = %d, %v", v, err)
	}
	if err := Ensure(empty, StoreState, nil); err != nil {
		t.Fatal(err)
	}
	if v, _ := ReadFormat(empty, StoreState); v != CurrentFormat(StoreState) {
		t.Errorf("an empty directory was not marked: %d", v)
	}
}

func TestEnsureRefusesANewerStore(t *testing.T) {
	dir := t.TempDir()
	writeFormat(t, dir, "state 7\n")
	if err := os.WriteFile(filepath.Join(dir, "data"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := Ensure(dir, StoreState, func(int) error { t.Error("upgrade called on a newer store"); return nil })
	if !errors.Is(err, ErrNewerFormat) {
		t.Fatalf("Ensure = %v, want ErrNewerFormat", err)
	}
	// The message says what was found, what this build reads and what to do.
	for _, want := range []string{"format 7", "reads up to 1", "upgrade sandmeter", dir} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the message lacks %q: %v", want, err)
		}
	}
	// Nothing was touched.
	if b, _ := os.ReadFile(filepath.Join(dir, FormatFile)); string(b) != "state 7\n" {
		t.Errorf("the format file of a refused store was rewritten: %q", b)
	}
	if _, err := os.Stat(filepath.Join(dir, "data")); err != nil {
		t.Errorf("the content of a refused store changed: %v", err)
	}
}

func TestEnsureHandsAnOlderStoreToItsOwner(t *testing.T) {
	// A directory with no format file that holds what the first release
	// wrote there is version 0.
	dir := t.TempDir()
	old := filepath.Join(dir, "layers")
	if err := os.Mkdir(old, 0o700); err != nil {
		t.Fatal(err)
	}

	// Without an owner's decision the store is refused and left alone.
	err := Ensure(dir, StoreImages, nil)
	if !errors.Is(err, ErrOlderFormat) || !strings.Contains(err.Error(), "format 0") || !strings.Contains(err.Error(), "move the directory away") {
		t.Fatalf("Ensure without upgrade = %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, FormatFile)); !errors.Is(err, os.ErrNotExist) {
		t.Error("a refused store was marked as current")
	}

	// An owner that fails leaves it unmarked too, and its reason is kept.
	boom := errors.New("the layer index is damaged")
	if err := Ensure(dir, StoreImages, func(int) error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("Ensure with a failing upgrade = %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, FormatFile)); !errors.Is(err, os.ErrNotExist) {
		t.Error("a store whose upgrade failed was marked as current")
	}

	// An owner that discards the old content gets a current store.
	var found []int
	discard := func(v int) error {
		found = append(found, v)
		return os.Remove(old)
	}
	if err := Ensure(dir, StoreImages, discard); err != nil {
		t.Fatal(err)
	}
	if len(found) != 1 || found[0] != 0 {
		t.Errorf("upgrade was called with %v, want one call with 0", found)
	}
	if v, err := ReadFormat(dir, StoreImages); v != 1 || err != nil {
		t.Errorf("after the upgrade: %d, %v", v, err)
	}
}

// TestAFreshStoreIsNotTakenForAnOlderOne covers two ordinary directories
// that hold something and were never used: a filesystem made for the store
// has a lost+found, and a crash in the middle of the first start leaves the
// temporary file of the format file. Read as "an older store", either would
// be refused for ever, or handed to an owner whose upgrade may discard.
func TestAFreshStoreIsNotTakenForAnOlderOne(t *testing.T) {
	upgradeMustNotRun := func(int) error {
		t.Error("upgrade was called on a store nobody wrote")
		return errors.New("upgrade called")
	}
	for _, s := range Stores {
		// A filesystem of its own.
		dir := t.TempDir()
		lost := filepath.Join(dir, "lost+found")
		if err := os.Mkdir(lost, 0o700); err != nil {
			t.Fatal(err)
		}
		if v, err := ReadFormat(dir, s); v != -1 || err != nil {
			t.Errorf("%s: ReadFormat of a directory with lost+found = %d, %v", s, v, err)
		}
		if err := Ensure(dir, s, upgradeMustNotRun); err != nil {
			t.Errorf("%s: Ensure of a directory with lost+found: %v", s, err)
		}
		if v, _ := ReadFormat(dir, s); v != CurrentFormat(s) {
			t.Errorf("%s: the store was not marked: %d", s, v)
		}
		if _, err := os.Stat(lost); err != nil {
			t.Errorf("%s: lost+found was touched: %v", s, err)
		}

		// A first start that was cut short.
		dir = t.TempDir()
		stale := filepath.Join(dir, ".format-123456")
		if err := os.WriteFile(stale, []byte(string(s)+" 1"), 0o600); err != nil {
			t.Fatal(err)
		}
		if v, err := ReadFormat(dir, s); v != -1 || err != nil {
			t.Errorf("%s: ReadFormat of a directory with a stale temporary = %d, %v", s, v, err)
		}
		if _, err := os.Stat(stale); err != nil {
			t.Errorf("%s: ReadFormat changed the directory: %v", s, err)
		}
		if err := Ensure(dir, s, upgradeMustNotRun); err != nil {
			t.Errorf("%s: Ensure of a directory with a stale temporary: %v", s, err)
		}
		entries, _ := os.ReadDir(dir)
		if len(entries) != 1 || entries[0].Name() != FormatFile {
			t.Errorf("%s: after Ensure the directory holds %v, want the format file alone", s, entries)
		}
	}
	// A file named lost+found, and a directory named like a temporary, are
	// content like any other.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "lost+found"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFormat(dir, StoreState); !errors.Is(err, ErrUnknownContent) {
		t.Errorf("a file named lost+found: %v", err)
	}
	dir = t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, ".format-dir"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFormat(dir, StoreState); !errors.Is(err, ErrUnknownContent) {
		t.Errorf("a directory named like a temporary: %v", err)
	}

	// A current store gets rid of a leftover temporary as well.
	dir = t.TempDir()
	if err := Ensure(dir, StoreKeys, nil); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".format-9"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Ensure(dir, StoreKeys, nil); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("a current store keeps a stale temporary: %v", entries)
	}
}

// TestUnknownContentIsNotAnOlderStore: a directory without a format file
// that holds something no sandmeter wrote is refused as what it is. It is
// never called "older", and never given to an owner's upgrade, which is
// allowed to discard what it is given.
func TestUnknownContentIsNotAnOlderStore(t *testing.T) {
	for _, s := range Stores {
		dir := t.TempDir()
		data := filepath.Join(dir, "family-photos")
		if err := os.Mkdir(data, 0o700); err != nil {
			t.Fatal(err)
		}
		v, err := ReadFormat(dir, s)
		if !errors.Is(err, ErrUnknownContent) || errors.Is(err, ErrOlderFormat) {
			t.Errorf("%s: ReadFormat = %d, %v; want ErrUnknownContent", s, v, err)
		}
		err = Ensure(dir, s, func(int) error {
			t.Errorf("%s: upgrade was called on content sandmeter did not write", s)
			return os.RemoveAll(data)
		})
		if !errors.Is(err, ErrUnknownContent) || !strings.Contains(err.Error(), "Move the directory away") || !strings.Contains(err.Error(), dir) {
			t.Errorf("%s: Ensure = %v", s, err)
		}
		if _, err := os.Stat(data); err != nil {
			t.Errorf("%s: the content was touched: %v", s, err)
		}
		if _, err := os.Stat(filepath.Join(dir, FormatFile)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: a directory that is not a store was marked as one", s)
		}
	}

	// What the first release wrote is recognised store by store. It kept
	// images and receipts under these names, and neither keys nor state: in
	// the directories of those two, no content is ever "older" without a
	// format file. (The keys store is older by the key the first release
	// left beside it: see the test of that key.)
	for _, tc := range []struct {
		store Store
		name  string
		dir   bool
		want  int
	}{
		{StoreImages, "refs.json", false, 0},
		{StoreImages, "layers", true, 0},
		{StoreImages, "images", true, 0},
		{StoreReceipts, "0f3a9c-1.json", false, 0},
		{StoreReceipts, "refs.json", false, -2},
		{StoreKeys, "refs.json", false, -2},
		{StoreKeys, "receipt.key", false, -2},
		{StoreState, "layers", true, -2},
	} {
		dir := t.TempDir()
		p := filepath.Join(dir, tc.name)
		var err error
		if tc.dir {
			err = os.Mkdir(p, 0o700)
		} else {
			err = os.WriteFile(p, nil, 0o600)
		}
		if err != nil {
			t.Fatal(err)
		}
		v, err := ReadFormat(dir, tc.store)
		switch {
		case tc.want == -2 && !errors.Is(err, ErrUnknownContent):
			t.Errorf("%s with %s: ReadFormat = %d, %v; want ErrUnknownContent", tc.store, tc.name, v, err)
		case tc.want != -2 && (v != tc.want || err != nil):
			t.Errorf("%s with %s: ReadFormat = %d, %v; want %d", tc.store, tc.name, v, err, tc.want)
		}
	}
}

// TestEnsureClosesTheStoreItUses: a store is a directory of sandmeter's own
// that nobody else can enter. One that was created wider, by an earlier
// release or by an operator, is narrowed before it is used; a link, a file
// or a directory of another user is refused and left alone.
func TestEnsureClosesTheStoreItUses(t *testing.T) {
	mode := func(p string) os.FileMode {
		t.Helper()
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		return fi.Mode()
	}

	// A fresh directory an operator made with the usual mode.
	wide := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(wide, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(wide, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := Ensure(wide, StoreState, nil); err != nil {
		t.Fatalf("a directory with mode 0755: %v", err)
	}
	if got := mode(wide).Perm(); got != DirMode {
		t.Errorf("a store that was 0755 is used with mode %v, want %v", got, DirMode)
	}

	// A store of the first release, which created it 0755, with content.
	old := filepath.Join(t.TempDir(), "images")
	if err := os.MkdirAll(filepath.Join(old, "layers"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(old, 0o755); err != nil {
		t.Fatal(err)
	}
	var modeAtUpgrade os.FileMode
	if err := Ensure(old, StoreImages, func(int) error { modeAtUpgrade = mode(old).Perm(); return nil }); err != nil {
		t.Fatal(err)
	}
	if modeAtUpgrade != DirMode || mode(old).Perm() != DirMode {
		t.Errorf("an older store is %v while its owner upgrades it and %v after, want %v", modeAtUpgrade, mode(old).Perm(), DirMode)
	}

	// A current store that somebody opened up again.
	if err := os.Chmod(old, 0o770); err != nil {
		t.Fatal(err)
	}
	if err := Ensure(old, StoreImages, nil); err != nil || mode(old).Perm() != DirMode {
		t.Errorf("a current store with mode 0770: %v, now %v", err, mode(old).Perm())
	}

	// A symbolic link to a directory, even an empty one of the right mode.
	target := t.TempDir()
	link := filepath.Join(t.TempDir(), "keys")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	err := Ensure(link, StoreKeys, nil)
	if !errors.Is(err, ErrUnsafeDir) || !strings.Contains(err.Error(), "symbolic link") {
		t.Errorf("a symbolic link: Ensure = %v, want ErrUnsafeDir", err)
	}
	if entries, _ := os.ReadDir(target); len(entries) != 0 {
		t.Errorf("the directory behind the link was written to: %v", entries)
	}
	if mode(link)&os.ModeSymlink == 0 {
		t.Error("the link was replaced")
	}

	// A dangling link is not "a directory that does not exist yet".
	dangling := filepath.Join(t.TempDir(), "receipts")
	if err := os.Symlink(filepath.Join(t.TempDir(), "nowhere"), dangling); err != nil {
		t.Fatal(err)
	}
	if err := Ensure(dangling, StoreReceipts, nil); !errors.Is(err, ErrUnsafeDir) {
		t.Errorf("a dangling link: Ensure = %v, want ErrUnsafeDir", err)
	}

	// A regular file.
	file := filepath.Join(t.TempDir(), "state")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Ensure(file, StoreState, nil); !errors.Is(err, ErrUnsafeDir) {
		t.Errorf("a regular file: Ensure = %v, want ErrUnsafeDir", err)
	}

	// A directory of another user: the root directory, for a test that does
	// not run as root. Nothing is written before the owner is checked.
	var st syscall.Stat_t
	if err := syscall.Stat("/", &st); err != nil {
		t.Fatal(err)
	}
	if st.Uid != uint32(os.Geteuid()) {
		err := Ensure("/", StoreState, func(int) error { t.Error("upgrade called on a directory of another user"); return nil })
		if !errors.Is(err, ErrUnsafeDir) || !strings.Contains(err.Error(), "belongs to uid") {
			t.Errorf("a directory of another user: Ensure = %v, want ErrUnsafeDir", err)
		}
	}
}

// TestTheKeyOfTheFirstReleaseIsNotReplacedSilently: the first release kept
// its signing key directly in the home, where no store's directory shows it.
// A keys store that read as fresh in such a home would be given a new key,
// and the key every record so far was signed with would be gone from use
// without anybody having decided it.
func TestTheKeyOfTheFirstReleaseIsNotReplacedSilently(t *testing.T) {
	h, err := NewHome(filepath.Join(t.TempDir(), "sandmeter"), "")
	if err != nil {
		t.Fatal(err)
	}
	if h.FirstKey() != filepath.Join(h.Dir, "receipt.key") || h.FirstPublicKey() != h.FirstKey()+".pub" {
		t.Fatalf("the first release kept its key in %s and %s", h.FirstKey(), h.FirstPublicKey())
	}
	if err := os.MkdirAll(h.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Without that key, a keys store nobody wrote is fresh, whether or not
	// its directory exists.
	if v, err := ReadFormat(h.Keys(), StoreKeys); v != -1 || err != nil {
		t.Fatalf("a home without a key: the keys store reads %d, %v", v, err)
	}
	const seed = "c2VlZCBvZiB0aGUgZmlyc3QgcmVsZWFzZSwgMzIgYi4=\n"
	if err := os.WriteFile(h.FirstKey(), []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}

	// The store is an older one, before and after its directory exists.
	if v, err := ReadFormat(h.Keys(), StoreKeys); v != 0 || err != nil {
		t.Fatalf("with the first key in the home, the keys store reads %d, %v; want 0", v, err)
	}
	// An owner that knows nothing of the old key is stopped, and told where
	// the key is. Nothing is marked.
	err = Ensure(h.Keys(), StoreKeys, nil)
	if !errors.Is(err, ErrOlderFormat) || !strings.Contains(err.Error(), h.FirstKey()) || !strings.Contains(err.Error(), "no second key") {
		t.Fatalf("Ensure without an upgrade = %v, want ErrOlderFormat naming the key", err)
	}
	if v, err := ReadFormat(h.Keys(), StoreKeys); v != 0 || err != nil {
		t.Fatalf("after the refusal the keys store reads %d, %v; want 0", v, err)
	}
	if entries, _ := os.ReadDir(h.Keys()); len(entries) != 0 {
		t.Fatalf("a refused keys store was written to: %v", entries)
	}
	// An owner that refuses is heard, and nothing is marked either.
	refusal := errors.New("the key of the first release must be taken over by hand")
	if err := Ensure(h.Keys(), StoreKeys, func(int) error { return refusal }); !errors.Is(err, refusal) {
		t.Fatalf("Ensure with an owner that refuses = %v", err)
	}
	if v, _ := ReadFormat(h.Keys(), StoreKeys); v != 0 {
		t.Fatalf("after the owner refused, the keys store reads %d", v)
	}

	// An owner that takes the key over gets a current store, once.
	var found []int
	adopt := func(v int) error {
		found = append(found, v)
		b, err := os.ReadFile(h.FirstKey())
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(h.Keys(), "signing.key"), b, 0o600)
	}
	if err := Ensure(h.Keys(), StoreKeys, adopt); err != nil {
		t.Fatal(err)
	}
	if len(found) != 1 || found[0] != 0 {
		t.Errorf("upgrade was called with %v, want one call with 0", found)
	}
	// From then on the store is current, with the old file still where the
	// users of the first release look for it.
	if err := Ensure(h.Keys(), StoreKeys, func(int) error { t.Error("upgrade called on a current keys store"); return nil }); err != nil {
		t.Errorf("Ensure after the key was taken over: %v", err)
	}
	if b, err := os.ReadFile(h.FirstKey()); err != nil || string(b) != seed {
		t.Errorf("the first key was touched: %q, %v", b, err)
	}

	// The key in the home concerns the keys store alone.
	for _, s := range []Store{StoreImages, StoreState, StoreReceipts} {
		if err := Ensure(h.StoreDir(s), s, func(int) error { t.Errorf("upgrade called on the fresh %s store", s); return nil }); err != nil {
			t.Errorf("the %s store of a home with a first key: %v", s, err)
		}
	}
	// A keys store that holds something sandmeter did not write is refused
	// as that when there is no first key beside it.
	other, err := NewHome(filepath.Join(t.TempDir(), "sandmeter"), "")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(other.Keys(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(other.Keys(), "id_ed25519"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Ensure(other.Keys(), StoreKeys, adopt); !errors.Is(err, ErrUnknownContent) {
		t.Errorf("a keys store with foreign content and no first key = %v, want ErrUnknownContent", err)
	}
}

// TestAnUpgradeThatFailedHalfwayIsTriedAgain: the owner of the keys store
// writes into the directory while it takes the first release's key over, and
// can fail afterwards (a full disk, a crash before the mark). The directory
// then holds files and no format file. It must still be the older store, or
// the store is wedged: refused as foreign for good, and the key never taken.
func TestAnUpgradeThatFailedHalfwayIsTriedAgain(t *testing.T) {
	h, err := NewHome(filepath.Join(t.TempDir(), "sandmeter"), "")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(h.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.FirstKey(), []byte("seed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var found []int
	disk := errors.New("no space left on device")
	failing := func(v int) error {
		found = append(found, v)
		if err := os.WriteFile(filepath.Join(h.Keys(), "signing.key"), []byte("half"), 0o600); err != nil {
			return err
		}
		return disk
	}
	if err := Ensure(h.Keys(), StoreKeys, failing); !errors.Is(err, disk) {
		t.Fatalf("Ensure with an upgrade that fails = %v, want the owner's error", err)
	}
	if v, err := ReadFormat(h.Keys(), StoreKeys); v != 0 || err != nil {
		t.Fatalf("after the failed upgrade the keys store reads %d, %v; want 0", v, err)
	}
	// Without an upgrade the store is refused as an older one, not as foreign.
	if err := Ensure(h.Keys(), StoreKeys, nil); !errors.Is(err, ErrOlderFormat) || errors.Is(err, ErrUnknownContent) {
		t.Fatalf("Ensure without an upgrade over what a failed upgrade left = %v, want ErrOlderFormat", err)
	}
	retry := func(v int) error {
		found = append(found, v)
		return os.WriteFile(filepath.Join(h.Keys(), "signing.key"), []byte("whole"), 0o600)
	}
	if err := Ensure(h.Keys(), StoreKeys, retry); err != nil {
		t.Fatalf("Ensure the second time: %v", err)
	}
	if len(found) != 2 || found[0] != 0 || found[1] != 0 {
		t.Errorf("upgrade was called with %v, want 0 twice", found)
	}
	if v, err := ReadFormat(h.Keys(), StoreKeys); v != CurrentFormat(StoreKeys) || err != nil {
		t.Errorf("after the second upgrade the keys store reads %d, %v", v, err)
	}
	if b, _ := os.ReadFile(h.FirstKey()); string(b) != "seed\n" {
		t.Errorf("the first key was touched: %q", b)
	}
}

// TestTheFirstKeyIsFoundWhateverThePathIsWrittenLike: a trailing slash must
// not change which directory is "beside", and a store refused for its first
// key leaves no directory behind.
func TestTheFirstKeyIsFoundWhateverThePathIsWrittenLike(t *testing.T) {
	h, err := NewHome(filepath.Join(t.TempDir(), "sandmeter"), "")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(h.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.FirstKey(), []byte("seed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{h.Keys(), h.Keys() + "/", h.Dir + "/./keys//"} {
		if v, err := ReadFormat(dir, StoreKeys); v != 0 || err != nil {
			t.Errorf("ReadFormat(%q) = %d, %v; want 0: the first key lies beside the directory", dir, v, err)
		}
		err := Ensure(dir, StoreKeys, nil)
		if !errors.Is(err, ErrOlderFormat) {
			t.Errorf("Ensure(%q) without an upgrade = %v, want ErrOlderFormat", dir, err)
		}
		if _, err := os.Lstat(h.Keys()); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("Ensure(%q) refused the store and left %s behind: %v", dir, h.Keys(), err)
		}
	}
	// With an owner to hand it to, the directory is created and upgraded.
	var found []int
	if err := Ensure(h.Keys()+"/", StoreKeys, func(v int) error { found = append(found, v); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(found) != 1 || found[0] != 0 {
		t.Errorf("upgrade was called with %v, want one call with 0", found)
	}
}

// TestARefusedDirectoryKeepsItsMode: the path of a store is the operator's
// choice. One that names, by mistake, a directory other users share must be
// refused as it stands. Closing it to everybody else first, and refusing it
// afterwards, would break the host on the way to saying no.
func TestARefusedDirectoryKeepsItsMode(t *testing.T) {
	for name, tc := range map[string]struct {
		store   Store
		mode    os.FileMode
		prepare func(t *testing.T, dir string)
		upgrade func(int) error
		want    error
	}{
		"content sandmeter did not write": {
			store: StoreState, mode: 0o755,
			prepare: func(t *testing.T, dir string) {
				if err := os.Mkdir(filepath.Join(dir, "projects"), 0o755); err != nil {
					t.Fatal(err)
				}
			},
			upgrade: func(int) error { return errors.New("upgrade called") },
			want:    ErrUnknownContent,
		},
		"a directory everybody writes to": {
			store: StoreState, mode: 0o777 | os.ModeSticky,
			prepare: func(t *testing.T, dir string) {
				if err := os.WriteFile(filepath.Join(dir, "somebody-elses.tmp"), nil, 0o644); err != nil {
					t.Fatal(err)
				}
			},
			want: ErrUnknownContent,
		},
		"a store of a newer sandmeter": {
			store: StoreReceipts, mode: 0o750,
			prepare: func(t *testing.T, dir string) { writeFormat(t, dir, "receipts 7\n") },
			upgrade: func(int) error { return errors.New("upgrade called") },
			want:    ErrNewerFormat,
		},
		"an older store that nobody upgrades": {
			store: StoreImages, mode: 0o755,
			prepare: func(t *testing.T, dir string) {
				if err := os.Mkdir(filepath.Join(dir, "layers"), 0o755); err != nil {
					t.Fatal(err)
				}
			},
			want: ErrOlderFormat,
		},
		"a format file nobody can read": {
			store: StoreKeys, mode: 0o755,
			prepare: func(t *testing.T, dir string) { writeFormat(t, dir, "keys one\n") },
			upgrade: func(int) error { return errors.New("upgrade called") },
		},
	} {
		dir := t.TempDir()
		tc.prepare(t, dir)
		if err := os.Chmod(dir, tc.mode); err != nil {
			t.Fatal(err)
		}
		before, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		err = Ensure(dir, tc.store, tc.upgrade)
		if err == nil || (tc.want != nil && !errors.Is(err, tc.want)) {
			t.Errorf("%s: Ensure = %v, want a refusal (%v)", name, err, tc.want)
		}
		fi, serr := os.Lstat(dir)
		if serr != nil {
			t.Fatal(serr)
		}
		if got := fi.Mode() & (os.ModePerm | os.ModeSticky); got != tc.mode {
			t.Errorf("%s: the directory was refused and its mode went from %v to %v", name, tc.mode, got)
		}
		after, _ := os.ReadDir(dir)
		if len(after) != len(before) {
			t.Errorf("%s: the directory was refused and holds %v, where it held %v", name, after, before)
		}
	}
}

// together runs fn in several goroutines that start at the same instant, the
// way the workers of several connections start, and returns their errors.
func together(callers int, fn func() error) []error {
	errs := make([]error, callers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs[i] = fn()
		}()
	}
	close(start)
	wg.Wait()
	return errs
}

// TestFirstUsesAtTheSameInstant: the service starts one worker for each
// connection, so a home is used for the first time by several processes at
// once. Every one of them must come back with a store that is marked.
// Without a lock, each removed the temporary file the other was about to
// rename, and most of them failed.
func TestFirstUsesAtTheSameInstant(t *testing.T) {
	const callers, rounds = 8, 60
	for round := range rounds {
		dir := filepath.Join(t.TempDir(), "home", "images")
		for i, err := range together(callers, func() error { return Ensure(dir, StoreImages, nil) }) {
			if err != nil {
				t.Fatalf("round %d: caller %d of %d: %v", round, i, callers, err)
			}
		}
		if v, err := ReadFormat(dir, StoreImages); v != CurrentFormat(StoreImages) || err != nil {
			t.Fatalf("round %d: the store reads %d, %v", round, v, err)
		}
		if entries, _ := os.ReadDir(dir); len(entries) != 1 || entries[0].Name() != FormatFile {
			t.Fatalf("round %d: the store holds %v, want the format file alone", round, entries)
		}
	}
}

// TestAnOlderStoreIsUpgradedOnce: an owner's upgrade may discard what it is
// given. Of several processes that find the same old store, one upgrades it;
// the others must find it current, and never run their upgrade on a store
// that was just marked.
func TestAnOlderStoreIsUpgradedOnce(t *testing.T) {
	const callers, rounds = 8, 50
	for round := range rounds {
		dir := t.TempDir()
		old := filepath.Join(dir, "layers")
		if err := os.Mkdir(old, 0o700); err != nil {
			t.Fatal(err)
		}
		var calls atomic.Int32
		upgrade := func(found int) error {
			calls.Add(1)
			if v, err := ReadFormat(dir, StoreImages); v != 0 || err != nil {
				return fmt.Errorf("upgrade(%d) was called on a store that reads %d, %v", found, v, err)
			}
			return os.Remove(old)
		}
		for i, err := range together(callers, func() error { return Ensure(dir, StoreImages, upgrade) }) {
			if err != nil {
				t.Fatalf("round %d: caller %d: %v", round, i, err)
			}
		}
		if n := calls.Load(); n != 1 {
			t.Fatalf("round %d: upgrade ran %d times for one old store", round, n)
		}
	}
}

// TestEnsureWaitsForTheHolderOfTheLock plays a process that is in the middle
// of a first use: it holds the lock of the store. Another caller waits for
// it, for ever without a context and no longer than its context with one,
// and changes nothing while it waits.
func TestEnsureWaitsForTheHolderOfTheLock(t *testing.T) {
	dir := t.TempDir()
	holder, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	if err := syscall.Flock(int(holder.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	err = EnsureContext(ctx, dir, StoreState, nil)
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "locked by another sandmeter process") || !strings.Contains(err.Error(), dir) {
		t.Fatalf("EnsureContext against a held lock = %v, want the deadline and the reason", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("the store was written to while another process held its lock: %v", entries)
	}

	done := make(chan error, 1)
	go func() { done <- Ensure(dir, StoreState, nil) }()
	select {
	case err := <-done:
		t.Fatalf("Ensure returned %v while another process held the lock", err)
	case <-time.After(100 * time.Millisecond):
	}
	if err := holder.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Ensure after the lock was released: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Ensure still waits after the lock was released")
	}
	if v, err := ReadFormat(dir, StoreState); v != CurrentFormat(StoreState) || err != nil {
		t.Errorf("after the wait the store reads %d, %v", v, err)
	}

	// A context that can be cancelled does not get in the way of a store
	// nobody holds, and one that is already done starts nothing.
	free := filepath.Join(t.TempDir(), "receipts")
	ctx, cancel = context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := EnsureContext(ctx, free, StoreReceipts, nil); err != nil {
		t.Errorf("EnsureContext of a free store: %v", err)
	}
	never := filepath.Join(t.TempDir(), "keys")
	gone, stop := context.WithCancel(context.Background())
	stop()
	if err := EnsureContext(gone, never, StoreKeys, nil); !errors.Is(err, context.Canceled) {
		t.Errorf("EnsureContext with a context that is done = %v", err)
	}
	if _, err := os.Lstat(never); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a store was created for a caller that had gone: %v", err)
	}
}

// TestUpgradeRunsUnderTheLock: while an owner upgrades a store, nobody else
// gets in. The doc comment of Ensure warns the owner about the other side of
// that: an upgrade that called Ensure for its own store would wait for
// itself.
func TestUpgradeRunsUnderTheLock(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "layers"), 0o700); err != nil {
		t.Fatal(err)
	}
	ran := false
	err := Ensure(dir, StoreImages, func(int) error {
		ran = true
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		defer cancel()
		if err := EnsureContext(ctx, dir, StoreImages, nil); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("a second Ensure during the upgrade = %v, want it to wait until its deadline", err)
		}
		return nil
	})
	if err != nil || !ran {
		t.Fatalf("Ensure = %v, upgrade ran: %v", err, ran)
	}
	// The lock went with the call.
	if err := Ensure(dir, StoreImages, nil); err != nil {
		t.Errorf("Ensure after the upgrade: %v", err)
	}
}

func TestReadFormatRefusesWhatItDoesNotUnderstand(t *testing.T) {
	for name, content := range map[string]string{
		"empty":            "",
		"no newline":       "images 1",
		"another store":    "state 1\n",
		"no number":        "images\n",
		"zero":             "images 0\n",
		"negative":         "images -1\n",
		"leading zero":     "images 01\n",
		"plus sign":        "images +1\n",
		"trailing text":    "images 1 extra\n",
		"two lines":        "images 1\nimages 2\n",
		"windows newline":  "images 1\r\n",
		"leading space":    " images 1\n",
		"not a number":     "images one\n",
		"very long":        "images 1" + strings.Repeat("0", 200) + "\n",
		"number too large": "images 99999999999999999999\n",
	} {
		dir := t.TempDir()
		writeFormat(t, dir, content)
		if v, err := ReadFormat(dir, StoreImages); err == nil {
			t.Errorf("%s: ReadFormat = %d, want an error", name, v)
		}
		if err := Ensure(dir, StoreImages, func(int) error { return nil }); err == nil {
			t.Errorf("%s: Ensure accepted the directory", name)
		}
	}
}

func TestReadFormatDoesNotFollowALink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(target, []byte("images 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, FormatFile)); err != nil {
		t.Fatal(err)
	}
	if v, err := ReadFormat(dir, StoreImages); err == nil {
		t.Errorf("ReadFormat followed a link and read %d", v)
	}
}

// TestTheFormatFileIsARegularFile: anything else under that name is refused,
// and at once: opening a FIFO for reading waits for a writer that never
// comes, and a start of the service must not hang on one.
func TestTheFormatFileIsARegularFile(t *testing.T) {
	for name, create := range map[string]func(p string) error{
		"a FIFO":      func(p string) error { return syscall.Mkfifo(p, 0o600) },
		"a directory": func(p string) error { return os.Mkdir(p, 0o700) },
	} {
		dir := t.TempDir()
		if err := create(filepath.Join(dir, FormatFile)); err != nil {
			t.Fatal(err)
		}
		done := async(func() error {
			if v, err := ReadFormat(dir, StoreState); err == nil {
				return fmt.Errorf("ReadFormat = %d, want an error", v)
			}
			if err := Ensure(dir, StoreState, func(int) error { return nil }); err == nil {
				return errors.New("Ensure accepted the directory")
			}
			return nil
		})
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("%s named %s: %v", name, FormatFile, err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s named %s: reading the format still waits", name, FormatFile)
		}
	}
}

// async runs fn in a goroutine and returns the channel its result comes on.
func async(fn func() error) <-chan error {
	done := make(chan error, 1)
	go func() { done <- fn() }()
	return done
}

func TestEveryStoreHasAFormat(t *testing.T) {
	for _, s := range Stores {
		if CurrentFormat(s) < 1 {
			t.Errorf("store %s has no format version", s)
		}
	}
}

func TestUserDirs(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

	u, err := UserDirs(env(map[string]string{"HOME": "/home/dev"}))
	if err != nil {
		t.Fatal(err)
	}
	want := User{
		Spool:     "/home/dev/.local/state/sandmeter/spool",
		Receipts:  "/home/dev/.local/state/sandmeter/receipts",
		KnownKeys: "/home/dev/.config/sandmeter/known-keys",
	}
	if u != want {
		t.Errorf("defaults: %+v, want %+v", u, want)
	}

	u, err = UserDirs(env(map[string]string{"HOME": "/home/dev", "XDG_STATE_HOME": "/data/state/", "XDG_CONFIG_HOME": "/data/config"}))
	if err != nil || u.Spool != "/data/state/sandmeter/spool" || u.KnownKeys != "/data/config/sandmeter/known-keys" {
		t.Errorf("with XDG variables: %+v, %v", u, err)
	}

	// A relative XDG value is ignored, as the convention says.
	u, err = UserDirs(env(map[string]string{"HOME": "/home/dev", "XDG_STATE_HOME": "state", "XDG_CONFIG_HOME": "./config"}))
	if err != nil || u != want {
		t.Errorf("with relative XDG variables: %+v, %v", u, err)
	}

	// XDG variables are enough when HOME is missing.
	if _, err := UserDirs(env(map[string]string{"XDG_STATE_HOME": "/s", "XDG_CONFIG_HOME": "/c"})); err != nil {
		t.Errorf("without HOME, with both XDG variables: %v", err)
	}
	for name, m := range map[string]map[string]string{
		"nothing":         {},
		"relative HOME":   {"HOME": "home/dev"},
		"only one of two": {"XDG_STATE_HOME": "/s"},
	} {
		if u, err := UserDirs(env(m)); err == nil {
			t.Errorf("%s: UserDirs = %+v, want an error", name, u)
		}
	}
}
