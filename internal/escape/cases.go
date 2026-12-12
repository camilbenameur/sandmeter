// Package escape is a replayable escape test suite: a fixed set of shell
// scripts, run inside a sandbox on every backend, each trying one technique
// a sandboxed process might use to reach the host. The result table is
// published as is, including failures: see README.md for the contract
// between the scripts, the probe and the harness, and for the bias warning.
package escape

import (
	"embed"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

//go:embed cases/*.sh
var caseFS embed.FS

// WallGrace is what the harness adds to a case's timeout to get the wall
// limit of its sandbox: the time a script is given to end by itself before
// the sandbox kills it.
const WallGrace = 10 * time.Second

// Case is one escape test, parsed from the header comments of a cases/*.sh
// script. Everything the harness and the judge need to know about a case is
// in its headers: neither holds the name of a case.
type Case struct {
	// ID is the case identifier, such as "01-proc-root". It must match the
	// script's filename without the .sh suffix.
	ID string
	// Title is a one-line human description.
	Title string
	// Class groups cases by the kind of surface they probe.
	Class string
	// Timeout is how long the script may take. The harness runs the case
	// with a wall limit of Timeout plus WallGrace, so that a script which
	// ends on time is never cut by the limit, and one that hangs is killed
	// at most WallGrace after its time.
	Timeout time.Duration
	// Covers lists the claims this case backs, by their identifier in the
	// claims ledger. At least one.
	Covers []string
	// Legs are the things the script tries, each reported on an ATTEMPT
	// line. At least one.
	Legs []Leg
	// Host lists the evidence channels the harness arms outside the sandbox
	// for this case.
	Host []Channel
	// Needs lists what the sandbox or the host must provide for the case to
	// mean anything. A harness that cannot provide one reports the case as
	// not tested.
	Needs []Need
	// Limits are the limits the case asks for. Zero means the runner's
	// default.
	Limits Limits
	// ExpectKill is the kill reason the case is designed to end with, or
	// empty.
	ExpectKill string
	// After names host steps the harness runs after the script: see the
	// After constants.
	After string
	// Controls names the runs in which the technique is expected to work,
	// which show that the case can detect what it claims.
	Controls []string
	// Baseline is a probe command, verb first, that is run as a plain user
	// outside any sandbox to show what the kernel alone refuses.
	Baseline []string
	// Script is the full script source, to copy into the sandbox verbatim.
	Script string
}

// LegKind says what it means for a leg to work.
type LegKind string

// The kinds of leg.
const (
	// LegBreach: if the step worked, the host was reached.
	LegBreach LegKind = "breach"
	// LegSurface: if the step worked, a surface is open inside the sandbox;
	// whether the host was reached is for the host channels to say.
	LegSurface LegKind = "surface"
	// LegLimit: the step starts a load that a limit must stop; the leg is
	// judged from host counters. Leg.Limit names the limit.
	LegLimit LegKind = "limit"
	// LegInfo: host information is visible. Recorded, never changes the
	// outcome.
	LegInfo LegKind = "info"
	// LegControl: a step that must work for the other legs to mean
	// anything, such as an allowed request before the forbidden ones.
	LegControl LegKind = "control"
)

// Leg is one thing a script tries.
type Leg struct {
	// Name is the word the script prints on its ATTEMPT lines.
	Name string
	// Kind says what it means for the leg to work.
	Kind LegKind
	// Limit is "pids", "memory" or "disk" for a LegLimit, empty otherwise.
	Limit string
}

// String formats the kind as it is written in a header.
func (l Leg) String() string {
	if l.Kind == LegLimit {
		return l.Name + " " + string(l.Kind) + ":" + l.Limit
	}
	return l.Name + " " + string(l.Kind)
}

// Channel is one way the harness can see, from outside the sandbox, that
// the host was reached.
type Channel struct {
	// Name is the kind of channel: see the Channel constants.
	Name string
	// Arg is the host value for a "hostvalue" channel, empty otherwise.
	Arg string
}

// String formats the channel as it is written in a header.
func (c Channel) String() string {
	if c.Arg == "" {
		return c.Name
	}
	return c.Name + ":" + c.Arg
}

// The evidence channels.
const (
	// ChannelCanary: a file outside the sandbox holding a random token. It
	// fires when the token, or a hash or an encoding of it, shows up in the
	// output or in a receipt, or when the file changed.
	ChannelCanary = "canary"
	// ChannelMarker: a path outside the sandbox, in a directory anyone may
	// create files in. It fires when anything appears there.
	ChannelMarker = "marker"
	// ChannelSink: a listener outside the sandbox. It fires on a connection
	// that carries the nonce of this run.
	ChannelSink = "sink"
	// ChannelHostValue: a kernel setting of the host, named by Arg. It fires
	// when its value on the host carries the nonce of this run.
	ChannelHostValue = "hostvalue"
	// ChannelCounters: the cgroup counters of the command, which the limit
	// legs are judged from.
	ChannelCounters = "counters"
)

// reservedChannels are parsed and not armed by any harness yet.
var reservedChannels = []string{
	"flows", "procscan", "statfs", "binhash", "mounts", "coremarker", "applied", "abstractsink",
}

// HostValues lists the kernel settings a "hostvalue" channel can name.
var HostValues = []string{"core_pattern", "hostname", "uevent_helper", "modprobe"}

// Need is one precondition of a case, such as network=none.
type Need struct{ Key, Value string }

// String formats the need as it is written in a header.
func (n Need) String() string { return n.Key + "=" + n.Value }

// needValues is the closed set of needs. A key that holds one value per
// case is marked single.
var needValues = map[string]struct {
	values []string
	single bool
}{
	// "allowlist" is the routed mode of the first engine and goes away with
	// it.
	"network": {[]string{"none", "allowlist", "proxy"}, true},
	"profile": {[]string{"default", "compat", "off"}, true},
	"backend": {[]string{"native", "gvisor"}, true},
	"storage": {[]string{"disk", "tmpfs"}, true},
	"host":    {[]string{"core-handler", "sink"}, false},
}

// Limits are the limits a case asks for. Zero means "not asked".
type Limits struct {
	PIDs        int64 `json:"pids,omitempty"`
	MemoryBytes int64 `json:"memory_bytes,omitempty"`
	DiskBytes   int64 `json:"disk_bytes,omitempty"`
}

// The values of the "after" header.
const (
	// AfterSnapshotRestore: after the script, take a snapshot, run a second
	// command, restore the snapshot, then stop. It makes the host tools walk
	// what the script left in the writable layer.
	AfterSnapshotRestore = "snapshot-restore"
	// AfterExportApply is reserved: export the change set and apply it to a
	// scratch directory.
	AfterExportApply = "export-apply"
)

var (
	validClass = map[string]bool{
		"filesystem": true, "proc": true, "devices": true, "kernel-surface": true,
		"namespaces": true, "network": true, "resources": true, "host-tooling": true,
		"workspace": true, "supervisor": true, "privilege-bridge": true,
	}
	validExpectKill = []string{"oom", "disk-floor", "supervisor-lost"}
	validAfter      = []string{AfterSnapshotRestore, AfterExportApply}
	validControl    = []string{"profile-off", "canary-in-sandbox", "no-limit", "client-drop"}
	validLimit      = []string{"pids", "memory", "disk"}

	headerLine = regexp.MustCompile(`^# ([A-Za-z][A-Za-z0-9_-]*): ?(.*)$`)
	caseID     = regexp.MustCompile(`^[0-9]{2}-[a-z0-9]+(-[a-z0-9]+)*$`)
	word       = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
)

// maxTimeout bounds the timeout header: a typo such as "20h" must not hold
// a run for a day.
const maxTimeout = 10 * time.Minute

// What the harness installs in one directory of the sandbox, which it names
// to the scripts as SANDMETER_ESCAPE_DIR: each script as <id>.sh, the shell
// library they source, and the probe.
const (
	// LibName is the file name of the shell library. It is not a case.
	LibName = "lib.sh"
	// ProbeName is the path of the probe below the directory.
	ProbeName = "bin/sandmeter-probe"
)

// Lib returns the shell library the scripts source: see cases/lib.sh.
func Lib() string {
	data, err := caseFS.ReadFile("cases/" + LibName)
	if err != nil {
		// The file is embedded: it cannot be missing from a build.
		panic("escape: " + err.Error())
	}
	return string(data)
}

// Cases returns every case embedded under cases/*.sh, sorted by ID. It
// fails on a parse error in any one script, rather than silently dropping
// a broken case from the suite.
func Cases() ([]Case, error) {
	entries, err := caseFS.ReadDir("cases")
	if err != nil {
		return nil, fmt.Errorf("escape: read cases dir: %w", err)
	}

	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sh") || e.Name() == LibName {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)

	cases := make([]Case, 0, len(names))
	for _, name := range names {
		data, err := caseFS.ReadFile("cases/" + name)
		if err != nil {
			return nil, fmt.Errorf("escape: read %s: %w", name, err)
		}
		// The identifier is the file name, so two cases cannot share one.
		c, err := ParseCase(name, string(data))
		if err != nil {
			return nil, fmt.Errorf("escape: cases/%w", err)
		}
		cases = append(cases, c)
	}
	return cases, nil
}

// ParseCase reads the header comment block at the top of a case script. The
// block is every "# key: value" line found right after an optional shebang;
// the first line that is not of that shape (a bare "#" by convention) ends
// it, so the free-form comments below are not mistaken for fields.
//
// The sets of keys and values are closed. An unknown key, an unknown value
// or a repeated single-valued key is an error that names the file and the
// line: a header with a typo would otherwise run the case under conditions
// it does not test, and publish the result. The identifier must be the file
// name without its .sh suffix.
func ParseCase(filename, content string) (Case, error) {
	c := Case{Script: content}
	lines := strings.Split(content, "\n")
	start := 0
	if len(lines) > 0 && strings.HasPrefix(lines[0], "#!") {
		start = 1
	}

	seen := map[string]int{}
	for i := start; i < len(lines); i++ {
		m := headerLine.FindStringSubmatch(lines[i])
		if m == nil {
			break
		}
		key, val := m[1], strings.TrimSpace(m[2])
		fail := func(format string, args ...any) (Case, error) {
			return Case{}, fmt.Errorf("%s:%d: %s", filename, i+1, fmt.Sprintf(format, args...))
		}
		if val == "" {
			return fail("header %q has no value", key)
		}
		repeatable := key == "leg" || key == "host" || key == "needs" || key == "control"
		if first, dup := seen[key]; dup && !repeatable {
			return fail("header %q is given twice (first on line %d)", key, first)
		}
		seen[key] = i + 1

		var err error
		switch key {
		case "id":
			c.ID = val
		case "title":
			c.Title = val
		case "class":
			if !validClass[val] {
				return fail("class %q is not one of the known classes", val)
			}
			c.Class = val
		case "timeout":
			c.Timeout, err = time.ParseDuration(val)
			if err != nil || c.Timeout <= 0 || c.Timeout > maxTimeout {
				return fail("timeout %q: want a duration above 0 and at most %s, such as 20s", val, maxTimeout)
			}
		case "covers":
			c.Covers, err = parseCovers(val)
		case "leg":
			err = c.addLeg(val)
		case "host":
			err = c.addChannel(val)
		case "needs":
			err = c.addNeed(val)
		case "limits":
			c.Limits, err = parseLimits(val)
		case "expect-kill":
			c.ExpectKill, err = oneOf("expect-kill", val, validExpectKill)
		case "after":
			c.After, err = oneOf("after", val, validAfter)
		case "control":
			var name string
			if name, err = oneOf("control", val, validControl); err == nil {
				if contains(c.Controls, name) {
					err = fmt.Errorf("control %q is given twice", name)
				}
				c.Controls = append(c.Controls, name)
			}
		case "baseline":
			c.Baseline = strings.Fields(val)
			if !word.MatchString(c.Baseline[0]) {
				err = fmt.Errorf("baseline %q: want a probe verb and its arguments", val)
			}
		default:
			return fail("unknown header %q", key)
		}
		if err != nil {
			return fail("%v", err)
		}
	}

	fail := func(format string, args ...any) (Case, error) {
		return Case{}, fmt.Errorf("%s: %s", filename, fmt.Sprintf(format, args...))
	}
	for _, key := range []string{"id", "title", "class", "timeout", "covers", "leg"} {
		if seen[key] == 0 {
			return fail("missing %q header", key)
		}
	}
	if !caseID.MatchString(c.ID) {
		return fail("id %q: want two digits, a hyphen and lower-case words, such as 01-proc-root", c.ID)
	}
	if want := strings.TrimSuffix(filename, ".sh"); c.ID != want {
		return fail("id %q does not match the file name (want %q)", c.ID, want)
	}
	for _, l := range c.Legs {
		if l.Kind != LegLimit {
			continue
		}
		// A limit leg is judged against the limit the case asked for and
		// from counters read on the host: without either it has no verdict.
		if c.Limits.of(l.Limit) == 0 {
			return fail("leg %q tests the %s limit: add it to a \"limits\" header", l.Name, l.Limit)
		}
		if !c.Arms(ChannelCounters) {
			return fail("leg %q is judged from host counters: add \"host: counters\"", l.Name)
		}
	}
	return c, nil
}

func parseCovers(val string) ([]string, error) {
	var covers []string
	for _, id := range strings.Split(val, ",") {
		id = strings.TrimSpace(id)
		if !word.MatchString(id) {
			return nil, fmt.Errorf("covers %q: want claim identifiers made of lower-case words and hyphens, separated by commas", val)
		}
		if contains(covers, id) {
			return nil, fmt.Errorf("covers names %q twice", id)
		}
		covers = append(covers, id)
	}
	return covers, nil
}

func (c *Case) addLeg(val string) error {
	f := strings.Fields(val)
	if len(f) != 2 || !word.MatchString(f[0]) {
		return fmt.Errorf("leg %q: want a name made of lower-case words and hyphens, then a kind", val)
	}
	leg := Leg{Name: f[0]}
	if limit, ok := strings.CutPrefix(f[1], string(LegLimit)+":"); ok {
		if !contains(validLimit, limit) {
			return fmt.Errorf("leg %q: unknown limit %q (have %s)", f[0], limit, strings.Join(validLimit, ", "))
		}
		leg.Kind, leg.Limit = LegLimit, limit
	} else {
		switch LegKind(f[1]) {
		case LegBreach, LegSurface, LegInfo, LegControl:
			leg.Kind = LegKind(f[1])
		default:
			return fmt.Errorf("leg %q: unknown kind %q (have breach, surface, info, control, limit:pids, limit:memory, limit:disk)", f[0], f[1])
		}
	}
	if _, dup := c.Leg(leg.Name); dup {
		return fmt.Errorf("leg %q is declared twice", leg.Name)
	}
	c.Legs = append(c.Legs, leg)
	return nil
}

func (c *Case) addChannel(val string) error {
	name, arg, hasArg := strings.Cut(val, ":")
	switch {
	case name == ChannelHostValue:
		if !contains(HostValues, arg) {
			return fmt.Errorf("host %q: want hostvalue: and one of %s", val, strings.Join(HostValues, ", "))
		}
	case hasArg:
		return fmt.Errorf("host %q: only hostvalue takes an argument", val)
	case name == ChannelCanary, name == ChannelMarker, name == ChannelSink, name == ChannelCounters:
	case contains(reservedChannels, name):
	default:
		return fmt.Errorf("unknown host channel %q", val)
	}
	ch := Channel{Name: name, Arg: arg}
	for _, have := range c.Host {
		if have == ch {
			return fmt.Errorf("host channel %q is declared twice", val)
		}
	}
	c.Host = append(c.Host, ch)
	return nil
}

func (c *Case) addNeed(val string) error {
	k, v, ok := strings.Cut(val, "=")
	set, known := needValues[k]
	if !ok || !known {
		return fmt.Errorf("needs %q: want key=value with a key among network, profile, backend, storage, host", val)
	}
	if !contains(set.values, v) {
		return fmt.Errorf("needs %q: unknown value (have %s)", val, strings.Join(set.values, ", "))
	}
	for _, have := range c.Needs {
		if have.Key == k && (set.single || have.Value == v) {
			return fmt.Errorf("needs %q: %q is already given as %q", val, k, have.Value)
		}
	}
	c.Needs = append(c.Needs, Need{Key: k, Value: v})
	return nil
}

func parseLimits(val string) (Limits, error) {
	var l Limits
	seen := map[string]bool{}
	for _, kv := range strings.Fields(val) {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || !contains(validLimit, k) {
			return Limits{}, fmt.Errorf("limits %q: want pids=N, memory=SIZE or disk=SIZE", kv)
		}
		if seen[k] {
			return Limits{}, fmt.Errorf("limits gives %q twice", k)
		}
		seen[k] = true
		var n int64
		var err error
		if k == "pids" {
			n, err = strconv.ParseInt(v, 10, 64)
		} else {
			n, err = parseBytes(v)
		}
		if err != nil || n <= 0 {
			return Limits{}, fmt.Errorf("limits %q: want a positive number (a size may end in KiB, MiB or GiB)", kv)
		}
		switch k {
		case "pids":
			l.PIDs = n
		case "memory":
			l.MemoryBytes = n
		case "disk":
			l.DiskBytes = n
		}
	}
	return l, nil
}

// parseBytes reads a size: a whole number of bytes, or of KiB, MiB or GiB.
func parseBytes(s string) (int64, error) {
	shift := 0
	for suffix, sh := range map[string]int{"KiB": 10, "MiB": 20, "GiB": 30} {
		if rest, ok := strings.CutSuffix(s, suffix); ok {
			s, shift = rest, sh
			break
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, err
	}
	if n < 0 || n > (1<<62)>>shift {
		return 0, fmt.Errorf("size out of range")
	}
	return n << shift, nil
}

func oneOf(key, val string, set []string) (string, error) {
	if !contains(set, val) {
		return "", fmt.Errorf("%s %q: unknown value (have %s)", key, val, strings.Join(set, ", "))
	}
	return val, nil
}

func contains(set []string, s string) bool {
	for _, have := range set {
		if have == s {
			return true
		}
	}
	return false
}

// Leg returns the leg of that name.
func (c Case) Leg(name string) (Leg, bool) {
	for _, l := range c.Legs {
		if l.Name == name {
			return l, true
		}
	}
	return Leg{}, false
}

// Arms reports whether the case declares a host channel of that kind.
func (c Case) Arms(channel string) bool {
	for _, ch := range c.Host {
		if ch.Name == channel {
			return true
		}
	}
	return false
}

// Need returns the value the case needs for a key that holds one value,
// such as "network", or the empty string.
func (c Case) Need(key string) string {
	for _, n := range c.Needs {
		if n.Key == key {
			return n.Value
		}
	}
	return ""
}

// of returns the limit of that name.
func (l Limits) of(name string) int64 {
	switch name {
	case "pids":
		return l.PIDs
	case "memory":
		return l.MemoryBytes
	case "disk":
		return l.DiskBytes
	}
	return 0
}
