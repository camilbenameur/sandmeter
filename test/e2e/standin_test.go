package e2e

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/camilbenameur/sandmeter/internal/mcpserver"
	"github.com/camilbenameur/sandmeter/internal/testhost"
	"github.com/camilbenameur/sandmeter/receipt"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// This file proves the checks, not sandmeter. Real sandboxes need root and
// a throwaway machine, so the checks could go wrong in the one way that
// nobody sees: by passing on anything. Here they run against this test
// binary, re-executed as a sandmeter that starts nothing. It knows the few
// commands of the checks and what they do, signs real receipts, and has one
// fault at a time.

// envFault makes this binary act as the stand-in, with the fault it names.
const envFault = "SANDMETER_E2E_FAULT"

// noFault is the stand-in that does everything right.
const noFault = "none"

func TestMain(m *testing.M) {
	if fault := os.Getenv(envFault); fault != "" {
		os.Exit(standIn{fault}.main(os.Args[1:]))
	}
	// As root, the host is compared around the whole run.
	os.Exit(testhost.Main(m))
}

// faults ties each assertion of the checks to what must make it fail: a
// fault of the stand-in, the check that meets it, and the assertion that has
// to report it. An assertion about several things that sandmeter does, such
// as a status and what is printed with it, has a fault for each. Where it
// also asks that a call of the checks gave no error, that part has none: the
// value of the call shows the error too, or only the host can cause it.
var faults = []struct{ fault, check, breaks string }{
	{"version prints nothing", "setup", "setup/version"},
	{"version ends with an error", "setup", "setup/version"},
	{"keygen names another key", "setup", "setup/keygen"},
	{"keygen ends with an error", "setup", "setup/keygen"},
	{"pull prints no digest", "setup", "setup/pull"},
	{"pull ends with an error", "setup", "setup/pull"},

	{"run loses the status of the command", "run", "run/status"},
	{"the streams are swapped", "run", "run/stdout"},
	{"the streams are swapped", "run", "run/stderr"},
	{"run adds a line to stderr", "run", "run/stderr"},
	{"a timeout ends with the status of the signal", "run", "run/timeout-status"},
	{"the receipt does not say why it was killed", "run", "run/timeout-recorded"},
	{"the time limit comes late", "run", "run/timeout-duration"},
	{"the time limit comes early", "run", "run/timeout-duration"},

	{"run loses the status of the command", "receipt", "receipt/status"},
	{"run names no receipt", "receipt", "receipt/announced"},
	{"another key signs", "receipt", "receipt/signature"},
	{"the copy of the receipt is cut", "receipt", "receipt/copy"},
	{"the receipt names another command", "receipt", "receipt/argv"},
	{"the receipt says that all went well", "receipt", "receipt/exit-code"},
	{"the receipt says that the command was killed", "receipt", "receipt/killed"},
	{"the receipt names another backend", "receipt", "receipt/backend"},
	{"the receipt names another image", "receipt", "receipt/image"},
	{"the receipt names another digest", "receipt", "receipt/image"},
	{"the receipt names another version", "receipt", "receipt/version"},
	{"the hash of stdout is stale", "receipt", "receipt/stdout-hash"},
	{"the hash of stderr is stale", "receipt", "receipt/stderr-hash"},
	{"the default policy has a network", "receipt", "receipt/policy"},
	{"the default policy has a writable root", "receipt", "receipt/policy"},
	{"the default policy filters no syscall", "receipt", "receipt/policy"},

	{"run fails although the command did not", "diff", "diff/status"},
	{"the diff lists a path nobody changed", "diff", "diff/entries"},
	{"the diff misses a deletion", "diff", "diff/entries"},
	{"the diff takes a change for an addition", "diff", "diff/entries"},
	{"the hash of the added file is stale", "diff", "diff/content"},
	{"the size of the added file is wrong", "diff", "diff/content"},
	{"the diff is cut", "diff", "diff/truncated"},
	{"the hash of the diff is stale", "diff", "diff/hash"},
	{"verify -json prints no diff", "diff", "diff/json"},
	{"verify -json ends with an error", "diff", "diff/json"},

	{"verify refuses a good receipt", "verify", "verify/good-status"},
	{"verify names another key", "verify", "verify/good-output"},
	{"no signature is checked", "verify", "verify/altered-status"},
	{"verify gives no reason", "verify", "verify/altered-reason"},
	{"verify prints what it refuses", "verify", "verify/altered-output"},
	{"verify does not read -pub", "verify", "verify/other-key-status"},
	{"verify gives no reason", "verify", "verify/other-key-reason"},

	{"replay always fails", "replay", "replay/fixed-status"},
	{"replay finds that everything changed", "replay", "replay/fixed-report"},
	{"replay names the receipt it was given", "replay", "replay/new-receipt"},
	{"replay runs another command", "replay", "replay/same-command"},
	{"replay runs on another backend", "replay", "replay/same-command"},
	{"replay runs another image", "replay", "replay/same-command"},
	{"replay hides that the status changed", "replay", "replay/same-result"},
	{"replay hides that stdout changed", "replay", "replay/same-result"},
	{"replay hides that the diff changed", "replay", "replay/same-result"},
	{"replay never fails", "replay", "replay/random-status"},
	{"replay finds that nothing changed", "replay", "replay/random-report"},
	{"no signature is checked", "replay", "replay/altered-status"},
	{"replay gives no reason", "replay", "replay/altered-reason"},
	{"replay runs what it refuses", "replay", "replay/altered-ran"},

	{"check accepts a misspelt policy", "refused", "refused/misspelt/check-status"},
	{"check gives no reason", "refused", "refused/misspelt/check-reason"},
	{"run accepts a misspelt policy", "refused", "refused/misspelt/run-status"},
	{"run gives no reason", "refused", "refused/misspelt/run-reason"},
	{"run refuses a policy after the command", "refused", "refused/misspelt/run-output"},
	{"a refused run leaves a receipt", "refused", "refused/misspelt/run-receipt"},
	{"check accepts a two-faults policy", "refused", "refused/two-faults/check-status"},
	{"check gives no reason", "refused", "refused/two-faults/check-reason"},
	{"only the first reason is given", "refused", "refused/two-faults/check-reason"},
	{"only the last reason is given", "refused", "refused/two-faults/check-reason"},
	{"run accepts a two-faults policy", "refused", "refused/two-faults/run-status"},
	{"run gives no reason", "refused", "refused/two-faults/run-reason"},
	{"only the first reason is given", "refused", "refused/two-faults/run-reason"},
	{"only the last reason is given", "refused", "refused/two-faults/run-reason"},
	{"run refuses a policy after the command", "refused", "refused/two-faults/run-output"},
	{"a refused run leaves a receipt", "refused", "refused/two-faults/run-receipt"},
	{"check refuses every policy", "refused", "refused/control"},
	{"check accepts with an error status", "refused", "refused/control"},
	{"check accepts in silence", "refused", "refused/control"},

	{"every connection opens", "network", "network/none-output"},
	{"a sandbox without a network reaches the internet", "network", "network/none-output"},
	{"every connection opens", "network", "network/allowlist-output"},
	{"no connection opens", "network", "network/allowlist-output"},
	{"the sandbox reaches its host in silence", "network", "network/none-listener"},
	{"the sandbox reaches its host in silence", "network", "network/allowlist-listener"},
	{"a connection is recorded without a network", "network", "network/none-recorded"},
	{"the allowed connection is not recorded", "network", "network/allowlist-allowed"},
	{"every connection is recorded as allowed", "network", "network/allowlist-allowed"},
	{"the denied connection is not recorded", "network", "network/allowlist-denied"},
	{"the connection to the host is not recorded", "network", "network/allowlist-denied-host"},

	{"mcp does not start", "mcp", "mcp/connect"},
	{"mcp lacks a tool", "mcp", "mcp/tools"},
	{"mcp starts no session", "mcp", "mcp/start"},
	{"mcp starts another backend", "mcp", "mcp/start"},
	{"mcp starts another image", "mcp", "mcp/start"},
	{"mcp starts a session without an id", "mcp", "mcp/start"},
	{"a command of a session fails", "mcp", "mcp/run"},
	{"a snapshot has no id", "mcp", "snapshot/taken"},
	{"a session does not change", "mcp", "snapshot/changed"},
	{"restore is refused", "mcp", "snapshot/restore"},
	{"restore says that it failed", "mcp", "snapshot/restore"},
	{"restore does nothing", "mcp", "snapshot/restored"},
	{"restore leaves the new files", "mcp", "snapshot/restored"},
	{"restore takes any snapshot", "mcp", "snapshot/unknown"},
	{"the receipt names another command", "mcp", "mcp/receipt"},
	{"the hash of stdout is stale", "mcp", "mcp/receipt"},
	{"report does not check the signature", "mcp", "mcp/report"},
	{"stop is refused", "mcp", "mcp/stop"},
	{"stop says that it failed", "mcp", "mcp/stop"},
	{"a stopped session runs commands", "mcp", "mcp/stopped"},
	{"mcp ends with an error", "mcp", "mcp/exit"},
}

// receiptFaults are the faults that lie in what the receipt says.
var receiptFaults = map[string]func(*receipt.Receipt){
	"the receipt does not say why it was killed": func(r *receipt.Receipt) { r.Killed = "" },
	"the time limit comes late":                  func(r *receipt.Receipt) { r.DurationMS = 30_000 },
	"the time limit comes early":                 func(r *receipt.Receipt) { r.DurationMS = 10 },

	"the receipt names another command":            func(r *receipt.Receipt) { r.Argv = []string{"true"} },
	"the receipt says that all went well":          func(r *receipt.Receipt) { r.ExitCode = 0 },
	"the receipt says that the command was killed": func(r *receipt.Receipt) { r.Killed = receipt.KillOOM },
	"the receipt names another backend":            func(r *receipt.Receipt) { r.Backend = "other" },
	"the receipt names another image":              func(r *receipt.Receipt) { r.Image.Ref = "docker.io/library/busybox:1" },
	"the receipt names another digest":             func(r *receipt.Receipt) { r.Image.Digest = "sha256:" + hash("other") },
	"the receipt names another version":            func(r *receipt.Receipt) { r.Host.SandmeterVersion = "other" },
	"the hash of stdout is stale":                  func(r *receipt.Receipt) { r.StdoutSHA256 = hash("other") },
	"the hash of stderr is stale":                  func(r *receipt.Receipt) { r.StderrSHA256 = hash("other") },

	"the diff lists a path nobody changed": func(r *receipt.Receipt) {
		r.Diff.Entries = append(r.Diff.Entries, receipt.Entry{Path: "zz", Op: receipt.OpAdd, Type: receipt.TypeFile})
	},
	"the diff misses a deletion":              func(r *receipt.Receipt) { r.Diff.Entries = slices.Delete(r.Diff.Entries, 1, 2) },
	"the diff takes a change for an addition": func(r *receipt.Receipt) { r.Diff.Entries[0].Op = receipt.OpAdd },
	"the hash of the added file is stale":     func(r *receipt.Receipt) { r.Diff.Entries[2].SHA256 = hash("other") },
	"the size of the added file is wrong":     func(r *receipt.Receipt) { r.Diff.Entries[2].Size = 0 },
	"the diff is cut":                         func(r *receipt.Receipt) { r.Diff.Truncated = true },
	"the hash of the diff is stale":           func(r *receipt.Receipt) { r.Diff.SHA256 = hash("other") },

	"a connection is recorded without a network": func(r *receipt.Receipt) {
		if len(r.Connections) == 0 {
			r.Connections = []receipt.ConnectionV1{{Proto: "tcp", DstIP: "1.1.1.1", DstPort: 80}}
		}
	},
	"the allowed connection is not recorded": func(r *receipt.Receipt) {
		r.Connections = slices.DeleteFunc(r.Connections, func(f receipt.ConnectionV1) bool { return f.Allowed })
	},
	"every connection is recorded as allowed": func(r *receipt.Receipt) {
		for i := range r.Connections {
			r.Connections[i].Allowed = true
		}
	},
	"the denied connection is not recorded": func(r *receipt.Receipt) {
		r.Connections = slices.DeleteFunc(r.Connections, func(f receipt.ConnectionV1) bool { return f.DstIP == "1.0.0.1" })
	},
	"the connection to the host is not recorded": func(r *receipt.Receipt) {
		r.Connections = slices.DeleteFunc(r.Connections, func(f receipt.ConnectionV1) bool { return f.DstIP == "127.0.0.1" })
	},
}

// replayFaults are the faults of a replay that reports everything as it saw
// it and signs something else.
var replayFaults = map[string]func(*receipt.Receipt){
	"replay runs another command":          func(r *receipt.Receipt) { r.Argv = []string{"true"} },
	"replay runs on another backend":       func(r *receipt.Receipt) { r.Backend = "other" },
	"replay runs another image":            func(r *receipt.Receipt) { r.Image.Digest = "sha256:" + hash("other") },
	"replay hides that the status changed": func(r *receipt.Receipt) { r.ExitCode = 0 },
	"replay hides that stdout changed":     func(r *receipt.Receipt) { r.StdoutSHA256 = hash("other") },
	"replay hides that the diff changed":   func(r *receipt.Receipt) { r.Diff.SHA256 = hash("other") },
}

// policyFaults are the faults of the default policy.
var policyFaults = map[string]func(*receipt.PolicyV1){
	"the default policy has a network":       func(p *receipt.PolicyV1) { p.Network.Mode = "allowlist" },
	"the default policy has a writable root": func(p *receipt.PolicyV1) { p.Filesystem.ReadOnlyRoot = false },
	"the default policy filters no syscall":  func(p *receipt.PolicyV1) { p.Syscalls.Filter = "off" },
}

// standInRace is the GORACE of the stand-in. Under the race detector a
// program waits a second before it ends, which the many commands of the
// checks add up to minutes. What GORACE already says follows, and has the
// last word.
func standInRace() string {
	return strings.TrimSpace("atexit_sleep_ms=0 " + os.Getenv("GORACE"))
}

// standInChecker returns a checker of the stand-in with a fault.
func standInChecker(t *testing.T, fault string) *checker {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	return &checker{
		bin:     self,
		home:    filepath.Join(work, "home"),
		work:    work,
		hostIP:  "127.0.0.1",
		env:     []string{envFault + "=" + fault, "GORACE=" + standInRace()},
		backend: "native",
		log:     func(string) {},
		made:    map[string]bool{},
	}
}

// checkNamed returns the check with that name.
func checkNamed(t *testing.T, name string) func(*checker) {
	t.Helper()
	for _, check := range checks {
		if check.name == name {
			return check.run
		}
	}
	t.Fatalf("there is no check %q", name)
	return nil
}

// TestChecksPassWhenNothingIsWrong: the checks accept a sandmeter that does
// what the documents say, and each assertion they make is one that a fault
// below breaks.
func TestChecksPassWhenNothingIsWrong(t *testing.T) {
	c := standInChecker(t, noFault)
	c.setup()
	for _, backend := range []string{"native", "gvisor"} {
		c.backend = backend
		for _, check := range checks {
			check.run(c)
		}
	}
	for _, d := range c.found {
		t.Errorf("a deviation of a stand-in that has none: %s", d)
	}
	broken := map[string]bool{}
	for _, f := range faults {
		broken[f.breaks] = true
	}
	for _, id := range slices.Sorted(maps.Keys(c.made)) {
		if !broken[id] {
			t.Errorf("no fault shows that the assertion %s can fail", id)
		}
	}
	for _, id := range slices.Sorted(maps.Keys(broken)) {
		if !c.made[id] {
			t.Errorf("a fault is there to break the assertion %s, which no check makes", id)
		}
	}
}

// TestChecksFindEveryFault: each fault is found by the check that meets it,
// under the name of the assertion it breaks.
func TestChecksFindEveryFault(t *testing.T) {
	for _, f := range faults {
		t.Run(f.breaks+"/"+f.fault, func(t *testing.T) {
			t.Parallel()
			c := standInChecker(t, f.fault)
			c.setup()
			if f.check != "setup" {
				if len(c.found) > 0 {
					t.Fatalf("setup already fails: %v", c.found)
				}
				checkNamed(t, f.check)(c)
			}
			var ids []string
			for _, d := range c.found {
				if d.id == brokenID {
					t.Errorf("the check could not be made: %s", d)
				}
				ids = append(ids, d.id)
			}
			if !slices.Contains(ids, f.breaks) {
				t.Errorf("the check %s did not report %s; it reported %q", f.check, f.breaks, ids)
			}
		})
	}
}

// TestChecksFailWhenTheyCannotRun: no program, and a host that cannot make
// the comparison, are failures and not silence.
func TestChecksFailWhenTheyCannotRun(t *testing.T) {
	c := standInChecker(t, noFault)
	c.bin = filepath.Join(c.work, "no-such-program")
	c.setup()
	if len(c.found) != 3 || !strings.Contains(c.found[0].text, "no such file") {
		t.Errorf("without a program setup reports %q, want its three assertions and why", c.found)
	}

	c = standInChecker(t, noFault)
	c.hostIP = "192.0.2.1" // an address of the documents: no host has it
	c.checkNetwork()
	if len(c.found) != 1 || c.found[0].id != brokenID {
		t.Errorf("without a listener the network check reports %q, want that it could not be made", c.found)
	}
}

// TestStandInDoesNotWaitAtExit: the stand-in is told not to, and keeps what
// GORACE already asks for.
func TestStandInDoesNotWaitAtExit(t *testing.T) {
	t.Setenv("GORACE", "halt_on_error=1")
	c := standInChecker(t, noFault)
	got := ""
	for _, v := range c.environ(c.home) {
		if value, ok := strings.CutPrefix(v, "GORACE="); ok {
			got = value // the last one counts
		}
	}
	if want := "atexit_sleep_ms=0 halt_on_error=1"; got != want {
		t.Errorf("the stand-in runs with GORACE=%q, want %q", got, want)
	}
}

// TestDeviationShowsTheCommand: nobody can run the failed command again on
// the machine that failed, so the message has to hold it all.
func TestDeviationShowsTheCommand(t *testing.T) {
	c := standInChecker(t, "run loses the status of the command")
	c.setup()
	c.checkRun()
	if len(c.found) == 0 {
		t.Fatal("no deviation")
	}
	got := c.found[0].String()
	for _, want := range []string{"run/status: status 0, want 7", `"run" "-backend" "native" "-q" "--" "sh"`, `stdout: "to stdout\n"`, `stderr: "to stderr\n"`} {
		if !strings.Contains(got, want) {
			t.Errorf("the deviation does not say %q:\n%s", want, got)
		}
	}
}

// standIn is a sandmeter that starts nothing.
type standIn struct{ fault string }

func (s standIn) has(fault string) bool { return s.fault == fault }

var standInDigest = "sha256:" + hash("the image of the stand-in")

const standInVersion = "0.0.0-stand-in"

// must ends the stand-in where the stand-in itself, and not a fault, is wrong.
func must(err error) {
	if err != nil {
		panic(err)
	}
}

func say(format string, args ...any) { fmt.Fprintf(os.Stderr, "sandmeter: "+format+"\n", args...) }

func standInHome() string { return os.Getenv("SANDMETER_HOME") }

func standInKey() ed25519.PrivateKey {
	key, err := receipt.LoadOrCreateKey(filepath.Join(standInHome(), "receipt.key"))
	must(err)
	return key
}

func keyID(key ed25519.PrivateKey) string { return receipt.KeyID(key.Public().(ed25519.PublicKey)) }

func (s standIn) main(args []string) int {
	switch args[0] {
	case "version":
		if !s.has("version prints nothing") {
			fmt.Println(standInVersion)
		}
		return s.statusOf("version ends with an error")
	case "keygen":
		id := keyID(standInKey())
		if s.has("keygen names another key") {
			id = "0000000000000000"
		}
		fmt.Printf("key %s\npublic key: %s\n", id, publicKey(standInHome()))
		return s.statusOf("keygen ends with an error")
	case "pull":
		digest := standInDigest
		if s.has("pull prints no digest") {
			digest = "unknown"
		}
		fmt.Printf("%s %s (1 layers)\n", args[1], digest)
		return s.statusOf("pull ends with an error")
	case "run":
		return s.run(args[1:])
	case "verify":
		return s.verify(args[1:])
	case "replay":
		return s.replay(args[1])
	case "check":
		return s.check(args[1:])
	case "mcp":
		return s.mcp()
	default:
		say("unknown command %q", args[0])
		return 2
	}
}

// statusOf is the status of a command that did what it had to: 1 when that
// is the fault.
func (s standIn) statusOf(fault string) int {
	if s.has(fault) {
		return 1
	}
	return 0
}

// refusal is why a policy is refused, or "".
func (s standIn) refusal(text string) string {
	switch text {
	case policyMisspelt:
		return "policy: unknown keys: network.alow"
	case policyTwoFaults:
		first := "\nlimits.pids: must be >= 0, got -1"
		last := "\nnetwork.mode: must be \"none\" or \"allowlist\", got \"open\""
		switch {
		case s.has("only the first reason is given"):
			last = ""
		case s.has("only the last reason is given"):
			first = ""
		}
		return "policy refused by backend:" + first + last
	}
	return ""
}

// accepts reports whether the fault is that a command takes a policy it must
// refuse.
func (s standIn) accepts(command, text string) bool {
	for _, p := range refusedPolicies {
		if p.text == text && s.has(command+" accepts a "+p.name+" policy") {
			return true
		}
	}
	return false
}

func (s standIn) check(args []string) int {
	data, err := os.ReadFile(args[len(args)-1])
	must(err)
	reason := s.refusal(string(data))
	if s.has("check refuses every policy") {
		reason = "policy refused"
	}
	if reason != "" && !s.accepts("check", string(data)) {
		if s.has("check gives no reason") {
			reason = "policy refused"
		}
		say("%s", reason)
		return 1
	}
	if !s.has("check accepts in silence") {
		fmt.Println("ok: the backend can enforce this policy")
	}
	return s.statusOf("check accepts with an error status")
}

// policy is what a policy file of the checks means.
func (s standIn) policy(text string) receipt.PolicyV1 {
	p := receipt.PolicyV1{
		Limits:     receipt.PolicyLimitsV1{CPU: 1, Memory: "512MiB", PIDs: 256, Wall: "60s"},
		Network:    receipt.PolicyNetworkV1{Mode: "none"},
		Filesystem: receipt.PolicyFilesystemV1{ReadOnlyRoot: true},
		Syscalls:   receipt.PolicySyscallsV1{Filter: "default"},
	}
	switch text {
	case "":
		if change := policyFaults[s.fault]; change != nil {
			change(&p)
		}
	case policyWall:
		p.Limits.Wall = "1s"
	case policyWritable:
		p.Filesystem.ReadOnlyRoot = false
	case policyAllow:
		p.Network = receipt.PolicyNetworkV1{Mode: "allowlist", Allow: []string{allowedDest}}
	}
	return p
}

// outcome is what came of a command in the sandbox.
type outcome struct {
	status         int
	killed         string
	ms             int64
	stdout, stderr string
	entries        []receipt.Entry
	flows          []receipt.ConnectionV1
}

func added(path, content string) receipt.Entry {
	return receipt.Entry{Path: path, Op: receipt.OpAdd, Type: receipt.TypeFile, Mode: 0o644, Size: int64(len(content)), SHA256: hash(content)}
}

// exec does what a command of the checks does.
func (s standIn) exec(argv []string, p receipt.PolicyV1) outcome {
	if slices.Equal(argv, []string{"sleep", "30"}) {
		return outcome{status: 137, killed: receipt.KillWallTimeout, ms: 1002}
	}
	if slices.Equal(argv, []string{"echo", "ran"}) {
		return outcome{stdout: "ran\n"}
	}
	if len(argv) < 3 || argv[0] != "sh" || argv[1] != "-c" {
		panic(fmt.Sprintf("the stand-in does not know the command %q", argv))
	}
	switch argv[2] {
	case scriptStreams:
		return outcome{status: 7, stdout: "to stdout\n", stderr: "to stderr\n"}
	case scriptFixed:
		return outcome{status: 3, stdout: "hello\n", stderr: "oops\n", entries: []receipt.Entry{added("workspace/out.txt", "data\n")}}
	case scriptRandom:
		return outcome{stdout: rand.Text() + "\n", entries: []receipt.Entry{added("workspace/random", rand.Text())}}
	case scriptDiff:
		changed := added("etc/issue", "Welcome\nchanged\n")
		changed.Op = receipt.OpModify
		return outcome{entries: []receipt.Entry{
			changed,
			{Path: "etc/motd", Op: receipt.OpDelete, Type: receipt.TypeFile},
			added("workspace/added.txt", "added"),
		}}
	case scriptConnect:
		return s.connect(argv[4:], p)
	}
	panic(fmt.Sprintf("the stand-in does not know the script %q", argv[2]))
}

// connect answers scriptConnect. Nothing leaves the machine: a connection
// that opens is only said to.
func (s standIn) connect(dests []string, p receipt.PolicyV1) outcome {
	var o outcome
	for _, dest := range dests {
		allowed := slices.Contains(p.Network.Allow, dest)
		ip, port, err := net.SplitHostPort(dest)
		must(err)
		opens := allowed && !s.has("no connection opens") || s.has("every connection opens") ||
			p.Network.Mode == "none" && ip != "127.0.0.1" && s.has("a sandbox without a network reaches the internet")
		word := "blocked"
		if opens {
			word = "connected"
		}
		o.stdout += dest + " " + word + "\n"
		if s.has("the sandbox reaches its host in silence") && ip == "127.0.0.1" {
			conn, err := net.Dial("tcp4", dest)
			must(err)
			conn.Close()
		}
		if p.Network.Mode == "allowlist" {
			n, err := strconv.ParseUint(port, 10, 16)
			must(err)
			o.flows = append(o.flows, receipt.ConnectionV1{Proto: "tcp", DstIP: ip, DstPort: uint16(n), Allowed: allowed})
		}
	}
	return o
}

// sign writes the receipt of a command and returns its path and what it says,
// after the changes given.
func (s standIn) sign(backend string, argv []string, p receipt.PolicyV1, o outcome, changes ...func(*receipt.Receipt)) (string, receipt.Receipt) {
	policy, err := json.Marshal(p)
	must(err)
	if o.entries == nil {
		o.entries = []receipt.Entry{}
	}
	entries, err := json.Marshal(o.entries)
	must(err)
	var id [16]byte
	_, err = rand.Read(id[:])
	must(err)
	r := receipt.Receipt{
		Schema:       receipt.SchemaV1,
		ID:           hex.EncodeToString(id[:]),
		Backend:      backend,
		PolicySHA256: receipt.PolicyHashV1(policy),
		Policy:       policy,
		Image:        receipt.ImageRef{Ref: testImage, Digest: standInDigest},
		Argv:         argv,
		ExitCode:     o.status,
		Killed:       o.killed,
		StartedAt:    time.Now(),
		FinishedAt:   time.Now(),
		DurationMS:   o.ms,
		StdoutSHA256: hash(o.stdout),
		StderrSHA256: hash(o.stderr),
		Diff:         receipt.Diff{SHA256: hash(string(entries)), Entries: o.entries},
		Connections:  o.flows,
		Host:         receipt.Host{SandmeterVersion: standInVersion},
	}
	if change := receiptFaults[s.fault]; change != nil {
		change(&r)
	}
	for _, change := range changes {
		change(&r)
	}
	key := standInKey()
	if s.has("another key signs") {
		_, key, err = ed25519.GenerateKey(nil)
		must(err)
	}
	envelope, err := receipt.Sign(r, key)
	must(err)
	dir := filepath.Join(standInHome(), "receipts")
	must(os.MkdirAll(dir, 0o755))
	path := filepath.Join(dir, r.ID[:12]+"-1.json")
	must(os.WriteFile(path, envelope, 0o644))
	return path, r
}

func (s standIn) run(args []string) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	backend := fs.String("backend", "native", "")
	file := fs.String("policy", "", "")
	copied := fs.String("receipt", "", "")
	quiet := fs.Bool("q", false, "")
	must(fs.Parse(args))
	argv := fs.Args()
	var text string
	if *file != "" {
		data, err := os.ReadFile(*file)
		must(err)
		text = string(data)
	}
	if reason := s.refusal(text); reason != "" && !s.accepts("run", text) {
		if s.has("run gives no reason") {
			reason = "policy refused"
		}
		if s.has("run refuses a policy after the command") {
			fmt.Print(s.exec(argv, s.policy(text)).stdout)
		}
		if s.has("a refused run leaves a receipt") {
			s.sign(*backend, argv, s.policy(text), outcome{})
		}
		say("%s", reason)
		return 125
	}
	p := s.policy(text)
	o := s.exec(argv, p)
	path, _ := s.sign(*backend, argv, p, o)
	if *copied != "" {
		data, err := os.ReadFile(path)
		must(err)
		if s.has("the copy of the receipt is cut") {
			data = data[:len(data)/2]
		}
		must(os.WriteFile(*copied, data, 0o644))
	}
	if s.has("the streams are swapped") {
		o.stdout, o.stderr = o.stderr, o.stdout
	}
	fmt.Print(o.stdout)
	fmt.Fprint(os.Stderr, o.stderr)
	if s.has("run adds a line to stderr") {
		say("done")
	}
	if !*quiet && !s.has("run names no receipt") {
		fmt.Fprintf(os.Stderr, "--- sandmeter receipt %s\nrecord:   a summary\n", path)
	}
	switch {
	case s.has("run loses the status of the command"):
		return 0
	case s.has("run fails although the command did not") && o.status == 0:
		return 1
	case o.killed != "" && !s.has("a timeout ends with the status of the signal"):
		return 124
	}
	return o.status
}

func (s standIn) verify(args []string) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	pub := fs.String("pub", "", "")
	asJSON := fs.Bool("json", false, "")
	must(fs.Parse(args))
	if *pub == "" || s.has("verify does not read -pub") {
		*pub = publicKey(standInHome())
	}
	key, err := receipt.LoadPublicKey(*pub)
	must(err)
	data, err := os.ReadFile(fs.Arg(0))
	must(err)
	r, err := receipt.Verify(data, key)
	if s.has("verify refuses a good receipt") {
		err = errors.New("no")
	}
	good := fmt.Sprintf("signature ok (key %s)\nrecord:   a summary\n", receipt.KeyID(key))
	if s.has("verify names another key") {
		good = "signature ok (key 0000000000000000)\n"
	}
	if err != nil && !s.has("no signature is checked") {
		if s.has("verify prints what it refuses") {
			fmt.Print(good)
		}
		if s.has("verify gives no reason") {
			say("no")
			return 1
		}
		say("verify failed: %v", err)
		return 1
	}
	if *asJSON {
		if s.has("verify -json prints no diff") {
			r.Diff = receipt.Diff{}
		}
		must(json.NewEncoder(os.Stdout).Encode(r))
		return s.statusOf("verify -json ends with an error")
	}
	fmt.Print(good)
	return 0
}

func (s standIn) replay(path string) int {
	key, err := receipt.LoadPublicKey(publicKey(standInHome()))
	must(err)
	data, err := os.ReadFile(path)
	must(err)
	rec, err := receipt.Verify(data, key)
	if err != nil {
		if s.has("no signature is checked") {
			return 0
		}
		if s.has("replay runs what it refuses") {
			s.sign("native", []string{"true"}, s.policy(""), outcome{})
		}
		if s.has("replay gives no reason") {
			say("no")
			return 1
		}
		say("verify failed: %v", err)
		return 1
	}
	p, err := receipt.DecodePolicyV1(rec.Policy)
	must(err)
	var exit, stdout, diff bool
	again, _ := s.sign(rec.Backend, rec.Argv, p, s.exec(rec.Argv, p), func(r *receipt.Receipt) {
		exit, stdout, diff = r.ExitCode == rec.ExitCode, r.StdoutSHA256 == rec.StdoutSHA256, r.Diff.SHA256 == rec.Diff.SHA256
		if change := replayFaults[s.fault]; change != nil {
			change(r)
		}
	})
	if s.has("replay names the receipt it was given") {
		again = path
	}
	word := func(same bool) string {
		if s.has("replay finds that everything changed") || !same && !s.has("replay finds that nothing changed") {
			return "DIFFERENT"
		}
		return "same"
	}
	status := 0
	if !stdout || !diff {
		status = 1
	}
	fmt.Printf("replayed on %s: exit %s, stdout %s, diff %s\nnew receipt: %s\n",
		rec.Backend, word(exit), word(stdout), word(diff), again)
	switch {
	case s.has("replay always fails"):
		return 1
	case s.has("replay never fails"):
		return 0
	}
	return status
}

func (s standIn) mcp() int {
	if s.has("mcp does not start") {
		return 1
	}
	server := mcpserver.New(&standInSession{s: s, files: map[string]string{}, snapshots: map[string]map[string]string{}}, standInVersion)
	if s.has("mcp lacks a tool") {
		server.RemoveTools("restore")
	}
	server.AddReceivingMiddleware(s.denySuccess)
	must(server.Run(context.Background(), &mcp.StdioTransport{}))
	if s.has("mcp ends with an error") {
		return 1
	}
	return 0
}

// denySuccess makes a tool that did what it was asked answer that it did
// not, when that is the fault: the server of sandmeter never does.
func (s standIn) denySuccess(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		res, err := next(ctx, method, req)
		call, ok := req.GetParams().(*mcp.CallToolParamsRaw)
		if !ok || !s.has(call.Name+" says that it failed") {
			return res, err
		}
		if result, ok := res.(*mcp.CallToolResult); ok && !result.IsError {
			result.StructuredContent = mcpserver.OKOutput{}
		}
		return res, err
	}
}

// standInSession is the service behind the MCP server of the stand-in: one
// session, whose files are kept in memory.
type standInSession struct {
	s         standIn
	backend   string
	stopped   bool
	files     map[string]string
	snapshots map[string]map[string]string
}

func (m *standInSession) Start(_ context.Context, req mcpserver.StartRequest) (mcpserver.Session, error) {
	if m.s.has("mcp starts no session") {
		return mcpserver.Session{}, errors.New("no session")
	}
	m.backend = req.Backend
	started := mcpserver.Session{ID: "000000000001", Backend: req.Backend, ImageDigest: standInDigest}
	if m.s.has("mcp starts a session without an id") {
		started.ID = ""
	}
	if m.s.has("mcp starts another backend") {
		started.Backend = "other"
	}
	if m.s.has("mcp starts another image") {
		started.ImageDigest = "sha256:" + hash("other")
	}
	return started, nil
}

func (m *standInSession) Run(_ context.Context, _ string, argv []string) (mcpserver.RunResult, error) {
	if m.stopped && !m.s.has("a stopped session runs commands") {
		return mcpserver.RunResult{}, errors.New("unknown session")
	}
	var o outcome
	if len(argv) > 2 {
		switch argv[2] {
		case scriptWrite:
			content, name := argv[4], argv[5]
			if len(m.snapshots) == 0 || !m.s.has("a session does not change") {
				m.files[name] = content
			}
		case scriptList:
			for _, name := range slices.Sorted(maps.Keys(m.files)) {
				o.stdout += name + "=" + m.files[name] + "\n"
			}
		}
	}
	if m.s.has("a command of a session fails") {
		o.status = 1
	}
	path, _ := m.s.sign(m.backend, argv, m.s.policy(""), o)
	return mcpserver.RunResult{ExitCode: o.status, Stdout: o.stdout, ReceiptPath: path}, nil
}

func (m *standInSession) Snapshot(context.Context, string) (string, error) {
	if m.s.has("a snapshot has no id") {
		return "", nil
	}
	m.snapshots["s1"] = maps.Clone(m.files)
	return "s1", nil
}

func (m *standInSession) Restore(_ context.Context, _, id string) error {
	files, ok := m.snapshots[id]
	switch {
	case !ok && m.s.has("restore takes any snapshot"), m.s.has("restore does nothing") && ok:
		return nil
	case !ok, m.s.has("restore is refused"):
		return errors.New("unknown snapshot")
	case m.s.has("restore leaves the new files"):
		maps.Copy(m.files, files)
	default:
		m.files = maps.Clone(files)
	}
	return nil
}

func (m *standInSession) Stop(context.Context, string) error {
	if m.s.has("stop is refused") {
		return errors.New("no")
	}
	m.stopped = true
	return nil
}

func (m *standInSession) Report(_ context.Context, path string) (string, error) {
	if m.s.has("report does not check the signature") {
		return "a summary of " + path, nil
	}
	return "signature ok (key " + keyID(standInKey()) + ")\na summary", nil
}
