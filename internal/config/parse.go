package config

import (
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/BurntSushi/toml"

	"github.com/camilbenameur/sandmeter/internal/layout"
	"github.com/camilbenameur/sandmeter/policy"
)

// Parse reads the text of an operator file and returns the configuration it
// describes. A key the text leaves out has its built-in value, so the empty
// text is Builtin.
//
// Parse does not ask where the text came from: Load does, before it calls
// Parse. Every fault of the text is reported, as Problems, except when the
// text is not TOML at all.
func Parse(data []byte) (Config, error) {
	c, problems := parse(data)
	if err := problems.Err(); err != nil {
		return Config{}, err
	}
	return c, nil
}

func parse(data []byte) (Config, Problems) {
	fail := func(detail string) (Config, Problems) {
		return Config{}, Problems{{Where: "operator file", Detail: detail}}
	}
	if len(data) > policy.MaxFileBytes {
		return fail(fmt.Sprintf("it is %d bytes long: the most that is read is %d", len(data), policy.MaxFileBytes))
	}
	if !utf8.Valid(data) {
		return fail("it is not valid TOML: it is not UTF-8 text")
	}
	if err := policy.CheckNesting(data); err != nil {
		return fail("it is not read: " + err.Error())
	}
	var keys map[string]any
	if _, err := toml.Decode(string(data), &keys); err != nil {
		return fail("it is not valid TOML: " + err.Error())
	}

	r := &reader{}
	top := r.top(keys)
	c := Builtin()

	if v, ok := top.take("version"); ok {
		if n, isInt := v.(int64); !isInt || n != FileVersion {
			shown := kindOf(v)
			if isInt {
				shown = strconv.FormatInt(n, 10)
			}
			// Nothing else is read: the keys of another version may mean
			// something else.
			return Config{}, Problems{{Where: "version", Detail: fmt.Sprintf("%s is not a version of the operator file this build reads: it reads %d", shown, FileVersion)}}
		}
	}

	paths := top.sub("paths")
	home, homeSet := paths.text("home")
	state, stateSet := paths.text("state")
	paths.close()
	if !homeSet {
		home = layout.DefaultHome
	}
	// Both paths end up in mount options, where a colon and a comma
	// separate fields: layout refuses them, and anything that is not an
	// absolute path in its shortest form.
	homeOK := checkDir(r, "paths.home", home)
	stateOK := !stateSet || checkDir(r, "paths.state", state)
	if homeOK && stateOK {
		if !stateSet {
			state = ""
		}
		h, err := layout.NewHome(home, state)
		switch {
		case err != nil:
			r.bad("paths", err.Error())
		case within(h.StateDir, h.Images()) || within(h.StateDir, h.Receipts()) || within(h.StateDir, h.Keys()) || within(h.Dir, h.StateDir):
			// The state directory holds what sandboxes wrote and is swept
			// by name; the other stores hold what root must keep.
			r.bad("paths.state", quote(h.StateDir)+" is the home directory, lies in another store of it (images, receipts, keys), or contains it: give the state a directory of its own")
		default:
			c.Home = h
		}
	}

	ids := top.sub("ids")
	if base, ok := ids.integer("base"); ok {
		// Invariant: every id of the installation, the two service ids
		// included, is a valid id that no account of a default system has:
		// above the 16-bit range, and under 2^32-1, which the kernel keeps
		// for "no id".
		const most = int64(1<<32-1) - layout.ReservedIDs
		if base < layout.IDCount || base > most {
			r.bad("ids.base", fmt.Sprintf("%d is not between %d and %d: the %d ids from the base must lie above the ids of the host's accounts and under 4294967295", base, layout.IDCount, most, layout.ReservedIDs))
		} else {
			c.IDBase = uint32(base)
		}
	}
	ids.close()

	backends := top.sub("backends")
	if enabled, ok := backends.list("enabled"); ok {
		c.Backends = r.backends(enabled)
	}
	gvisor := backends.sub("gvisor")
	if runsc, ok := gvisor.text("runsc"); ok {
		if !filepath.IsAbs(runsc) || filepath.Clean(runsc) != runsc || strings.ContainsRune(runsc, 0) {
			r.bad("backends.gvisor.runsc", quote(runsc)+" is not an absolute path in its shortest form: PATH is never searched for the runtime")
		} else {
			c.GVisor.Runsc = runsc
		}
	}
	if platform, ok := gvisor.text("platform"); ok {
		if !contains(Platforms, platform) {
			r.bad("backends.gvisor.platform", quote(platform)+" is not one of "+strings.Join(Platforms, ", "))
		} else {
			c.GVisor.Platform = platform
		}
	}
	gvisor.close()
	backends.close()

	images := top.sub("images")
	if def, ok := images.text("default"); ok {
		if err := checkPinned(def); err != nil {
			r.bad("images.default", quote(def)+" "+err.Error())
		} else {
			c.Images.Default = def
		}
	}
	if allow, ok := images.list("allow"); ok {
		c.Images.Allow = nil
		for i, pattern := range allow {
			if pattern == "" || !printable(pattern) {
				r.bad(indexed("images.allow", i), quote(pattern)+" is not a pattern over image references: printable ASCII without a space, such as \"docker.io/library/*\"")
				continue
			}
			c.Images.Allow = append(c.Images.Allow, pattern)
		}
	}
	if pull, ok := images.flag("pull"); ok {
		c.Images.Pull = pull
	}
	images.close()

	budgets := top.sub("budgets")
	budgets.count("sessions", &c.Budgets.Sessions)
	budgets.count("commands", &c.Budgets.Commands)
	budgets.count("connections", &c.Budgets.Connections)
	budgets.size("workspace_bytes", &c.Budgets.WorkspaceBytes)
	budgets.positive("workspace_entries", &c.Budgets.WorkspaceEntries)
	budgets.size("receipt_bytes", &c.Budgets.ReceiptBytes)
	budgets.close()

	floor := top.sub("floor")
	floor.size("min_free_bytes", &c.Floor.MinFreeBytes)
	floor.positive("min_free_inodes", &c.Floor.MinFreeInodes)
	floor.close()

	network := top.sub("network")
	if deny, ok := network.list("deny_extra"); ok {
		c.DenyExtra = nil
		for i, text := range deny {
			prefix, err := netip.ParsePrefix(text)
			if err != nil {
				r.bad(indexed("network.deny_extra", i), quote(text)+" is not an address prefix such as \"168.63.129.16/32\" or \"10.20.0.0/16\"")
				continue
			}
			// Invariant: no stored prefix is an IPv4-mapped IPv6 one. A
			// netip prefix never matches an address of the other family,
			// and the proxy compares addresses in their IPv4 form, so a
			// mapped prefix would deny nothing while the operator believes
			// it denies a range.
			if prefix.Addr().Is4In6() {
				if prefix.Bits() < 96 {
					r.bad(indexed("network.deny_extra", i), quote(text)+" is an IPv4-mapped IPv6 prefix shorter than 96 bits, which no IPv4 address matches: write the IPv4 range itself, such as \"10.0.0.0/8\"")
					continue
				}
				prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
			}
			c.DenyExtra = append(c.DenyExtra, prefix.Masked())
		}
	}
	network.close()

	// The ceiling is read by the package that compares policies with it,
	// from the same text, so that the two cannot read a limit differently.
	top.used["ceiling"] = true
	ceiling, err := policy.ParseCeiling(data)
	var faults policy.Violations
	switch {
	case err == nil:
		c.Ceiling = ceiling.Filled()
		if c.CeilingSHA256, err = c.Ceiling.Hash(); err != nil {
			r.bad("ceiling", err.Error())
		}
	case errors.As(err, &faults):
		for _, f := range faults {
			r.bad(f.Key, f.Reason)
		}
	default:
		r.bad("ceiling", err.Error())
	}

	top.close()
	if len(r.unknown) > 0 {
		word := "unknown keys: "
		if len(r.unknown) == 1 {
			word = "unknown key: "
		}
		r.bad("operator file", word+strings.Join(r.unknown, ", ")+" (a key that is not known is refused, so that a typing mistake cannot switch a protection off)")
	}
	if len(r.problems) > 0 {
		return Config{}, r.problems
	}
	return c, nil
}

// checkDir reports a home or state directory that layout would refuse.
func checkDir(r *reader, key, dir string) bool {
	if _, err := layout.NewHome(dir, dir); err != nil {
		reason := err.Error()
		if inner := errors.Unwrap(err); inner != nil {
			reason = inner.Error()
		}
		r.bad(key, quote(dir)+": "+reason)
		return false
	}
	// Invariant: what the home and the state directory hold survives a
	// reboot. Sessions' writable layers, receipts, the signing key and the
	// image store are not kept on a memory filesystem.
	for _, volatile := range []string{"/run", "/dev/shm"} {
		if within(dir, volatile) {
			r.bad(key, quote(dir)+" is on "+volatile+", which is a memory filesystem: the receipts, the signing key and the image store would not survive a reboot (use a directory on disk, such as \"/var/lib/sandmeter\")")
			return false
		}
	}
	return true
}

// within reports whether path is dir or lies inside it. Both are clean.
func within(path, dir string) bool {
	return path == dir || strings.HasPrefix(path, dir+"/")
}

// backends checks the list of enabled backends.
func (r *reader) backends(enabled []string) []string {
	known := []string{policy.BackendNative, policy.BackendGVisor}
	if len(enabled) == 0 {
		r.bad("backends.enabled", "the list is empty, so no session could start: list \""+policy.BackendNative+"\", or \""+policy.BackendGVisor+"\"")
		return nil
	}
	var out []string
	for i, name := range enabled {
		switch {
		case !contains(known, name):
			r.bad(indexed("backends.enabled", i), quote(name)+" is not a backend: the backends are \""+policy.BackendNative+"\" and \""+policy.BackendGVisor+"\"")
		case contains(out, name):
			r.bad(indexed("backends.enabled", i), quote(name)+" is listed twice")
		default:
			out = append(out, name)
		}
	}
	return out
}

// checkPinned checks that an image reference is pinned by digest: a name,
// "@sha256:" and 64 hexadecimal digits. What the name may be is for the
// image store to say; this check is what makes "the default image" one
// image and not whatever a tag points to today.
func checkPinned(ref string) error {
	name, digest, found := strings.Cut(ref, "@sha256:")
	if !printable(ref) || name == "" {
		return errors.New("is not an image reference in printable ASCII without a space")
	}
	if !found || len(digest) != 64 || strings.Trim(digest, "0123456789abcdef") != "" {
		return errors.New("is not pinned by digest: write name@sha256: followed by the 64 hexadecimal digits of the digest")
	}
	return nil
}

func printable(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] >= 0x7f {
			return false
		}
	}
	return true
}

func contains(list []string, s string) bool {
	for _, item := range list {
		if item == s {
			return true
		}
	}
	return false
}

func indexed(key string, i int) string { return key + "[" + strconv.Itoa(i) + "]" }

// quote returns s quoted for a message, cut when it is long.
func quote(s string) string {
	const most = 80
	if len(s) <= most {
		return strconv.Quote(s)
	}
	cut := most
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return strconv.Quote(s[:cut]) + fmt.Sprintf("... (%d bytes)", len(s))
}

// reader collects what is wrong with an operator file while its tables are
// read, so that one pass reports every fault.
type reader struct {
	problems Problems
	unknown  []string
}

func (r *reader) bad(where, detail string) {
	r.problems = append(r.problems, Problem{Where: where, Detail: detail})
}

// table is one table of the file, read key by key. What was not asked for
// when close is called is an unknown key.
type table struct {
	r    *reader
	path string
	keys map[string]any
	used map[string]bool
}

func (r *reader) top(keys map[string]any) *table {
	return &table{r: r, keys: keys, used: map[string]bool{}}
}

func (t *table) key(name string) string {
	if t.path == "" {
		return name
	}
	return t.path + "." + name
}

func (t *table) take(name string) (any, bool) {
	t.used[name] = true
	v, ok := t.keys[name]
	return v, ok
}

func (t *table) wrong(name, want string, got any) {
	t.r.bad(t.key(name), "must be "+want+", not "+kindOf(got))
}

func kindOf(v any) string {
	switch v.(type) {
	case string:
		return "a string"
	case int64:
		return "an integer"
	case float64:
		return "a float"
	case bool:
		return "a boolean"
	case []any, []map[string]any:
		return "an array"
	case map[string]any:
		return "a table"
	}
	return "a date or a time"
}

func (t *table) sub(name string) *table {
	child := &table{r: t.r, path: t.key(name), used: map[string]bool{}}
	if v, ok := t.take(name); ok {
		if keys, isTable := v.(map[string]any); isTable {
			child.keys = keys
		} else {
			t.wrong(name, "a table", v)
		}
	}
	return child
}

func (t *table) text(name string) (string, bool) {
	v, ok := t.take(name)
	if !ok {
		return "", false
	}
	if s, isString := v.(string); isString {
		return s, true
	}
	t.wrong(name, "a string", v)
	return "", false
}

func (t *table) integer(name string) (int64, bool) {
	v, ok := t.take(name)
	if !ok {
		return 0, false
	}
	if n, isInt := v.(int64); isInt {
		return n, true
	}
	t.wrong(name, "a whole number", v)
	return 0, false
}

func (t *table) flag(name string) (bool, bool) {
	v, ok := t.take(name)
	if !ok {
		return false, false
	}
	if b, isBool := v.(bool); isBool {
		return b, true
	}
	t.wrong(name, "true or false", v)
	return false, false
}

// list reads an array of strings. ok is false when the key is absent or
// when the array could not be read whole.
func (t *table) list(name string) (out []string, ok bool) {
	v, present := t.take(name)
	if !present {
		return nil, false
	}
	items, isArray := v.([]any)
	if !isArray {
		t.wrong(name, "an array of strings", v)
		return nil, false
	}
	ok = true
	for i, item := range items {
		s, isString := item.(string)
		if !isString {
			t.r.bad(indexed(t.key(name), i), "must be a string, not "+kindOf(item))
			ok = false
			continue
		}
		out = append(out, s)
	}
	return out, ok
}

// positive reads a count that must be at least 1 into dst, which keeps its
// value when the key is absent or at fault.
//
// Invariant: no budget and no floor is zero. Zero would read as "nothing
// allowed" to one consumer and as "no limit" to another.
func (t *table) positive(name string, dst *int64) {
	n, ok := t.integer(name)
	if !ok {
		return
	}
	if n < 1 {
		t.r.bad(t.key(name), fmt.Sprintf("%d is not a positive number: there is no value that switches this bound off", n))
		return
	}
	*dst = n
}

// count is positive for a number of things held at once.
func (t *table) count(name string, dst *int) {
	n := int64(*dst)
	t.positive(name, &n)
	if n > maxCount {
		t.r.bad(t.key(name), fmt.Sprintf("%d is above %d, the largest value accepted", n, maxCount))
		return
	}
	*dst = int(n)
}

// size reads a positive size, written as in a policy: "2GiB", or a whole
// number of bytes.
func (t *table) size(name string, dst *int64) {
	v, ok := t.take(name)
	if !ok {
		return
	}
	var n int64
	switch v := v.(type) {
	case string:
		parsed, err := policy.ParseBytes(v)
		if err != nil {
			t.r.bad(t.key(name), err.Error())
			return
		}
		n = parsed
	case int64:
		n = v
	default:
		t.wrong(name, "a size in quotes such as \"2GiB\", or a whole number of bytes", v)
		return
	}
	if n < 1 {
		t.r.bad(t.key(name), fmt.Sprintf("%d bytes is not a positive size: there is no value that switches this bound off", n))
		return
	}
	*dst = n
}

func (t *table) close() {
	names := make([]string, 0, len(t.keys))
	for name := range t.keys {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if !t.used[name] {
			t.r.unknown = append(t.r.unknown, quoteKey(t.key(name)))
		}
	}
}

// quoteKey shows a key as it is when it is made of the characters of a bare
// key, and quoted otherwise.
func quoteKey(key string) string {
	for i := 0; i < len(key); i++ {
		c := key[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.') {
			return quote(key)
		}
	}
	if key == "" || len(key) > 80 {
		return quote(key)
	}
	return key
}
