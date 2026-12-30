// Package e2e drives an installed sandmeter from outside, as its user does:
// it starts the program and reads its status, its output, its receipts and
// the answers of its MCP server.
//
// The checks of this file know nothing of sandmeter but the path of its
// binary. Two tests run them:
//
//   - e2e_integration_test.go, as root, against the installed package and on
//     both backends. test/e2e/ci.sh starts it, on a throwaway machine.
//   - standin_test.go, anywhere, against a stand-in that misbehaves on
//     demand. Every assertion of the checks has a fault there that it must
//     find, so an assertion that can only pass fails a test.
package e2e

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/camilbenameur/sandmeter/receipt"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	// testImage is the image of "run" and "mcp" when none is named.
	testImage = "docker.io/library/alpine:3.20"

	// commandTimeout bounds one command of sandmeter. The slowest pulls the
	// image.
	commandTimeout = 3 * time.Minute
	// sessionTimeout bounds a whole MCP session.
	sessionTimeout = 5 * time.Minute
	// listenerTimeout bounds a connection of the host to itself.
	listenerTimeout = 10 * time.Second

	// allowedDest is in the allowlist of policyAllow and deniedDest is not.
	// Both answer on the internet: only the policy tells them apart, and only
	// the lack of a network keeps a sandbox without one from allowedDest.
	allowedDest = "1.1.1.1:80"
	deniedDest  = "1.0.0.1:80"
)

// The policies the checks give to sandmeter.
const (
	policyWall     = "[limits]\nwall = \"1s\"\n"
	policyWritable = "[filesystem]\nread_only_root = false\n"
	policyAllow    = "[network]\nmode = \"allowlist\"\nallow = [\"" + allowedDest + "\"]\n"

	policyMisspelt  = "[network]\nmode = \"none\"\nalow = [\"" + allowedDest + "\"]\n"
	policyTwoFaults = "[limits]\npids = -1\n\n[network]\nmode = \"open\"\n"
)

// refusedPolicies are the policies sandmeter must refuse, with what each
// refusal must name.
var refusedPolicies = []struct {
	name, text string
	reasons    []string
}{
	{"misspelt", policyMisspelt, []string{"network.alow"}},
	{"two-faults", policyTwoFaults, []string{"limits.pids", "network.mode"}},
}

// The commands the checks run in a sandbox, as scripts of sh.
const (
	scriptStreams = "echo to stdout; echo to stderr >&2; exit 7"
	// scriptFixed does the same each time it is run.
	scriptFixed = "echo hello; echo oops >&2; echo data > /workspace/out.txt; exit 3"
	// scriptRandom prints and writes something else each time it is run.
	scriptRandom = "head -c 16 /dev/urandom | tee /workspace/random | sha256sum"
	// scriptDiff adds a file, changes one of the image and deletes another.
	scriptDiff = "set -e; printf added > /workspace/added.txt; echo changed >> /etc/issue; rm /etc/motd"
	// scriptConnect says of each destination given as an argument whether a
	// TCP connection to it opens.
	scriptConnect = `for d in "$@"; do ` +
		`if nc -w 3 "${d%:*}" "${d##*:}" < /dev/null > /dev/null; then echo "$d connected"; else echo "$d blocked"; fi; done`
	// scriptWrite writes its first argument to the file its second one names.
	scriptWrite = `printf '%s\n' "$1" > "/workspace/$2"`
	// scriptList prints the name and the content of each file.
	scriptList = `cd /workspace && for f in *; do echo "$f=$(cat "$f")"; done`
)

// checks are the checks of one backend, in the order they run. They need what
// setup learnt.
var checks = []struct {
	name string
	run  func(*checker)
}{
	{"run", (*checker).checkRun},
	{"receipt", (*checker).checkReceipt},
	{"diff", (*checker).checkDiff},
	{"verify", (*checker).checkVerify},
	{"replay", (*checker).checkReplay},
	{"mcp", (*checker).checkMCP},
	{"refused", (*checker).checkRefused},
	{"network", (*checker).checkNetwork},
}

// checker runs the checks against one sandmeter.
type checker struct {
	bin     string   // the binary
	home    string   // its SANDMETER_HOME
	work    string   // where the checks write their own files
	hostIP  string   // an address of this host that no sandbox may reach
	env     []string // added to the environment of the program
	backend string
	log     func(string) // is told of every command and what came of it

	// What setup learnt.
	version string
	key     ed25519.PublicKey
	digest  string

	made  map[string]bool // the assertions that were made
	found []deviation
}

// deviation is an assertion that does not hold, with what was found instead.
type deviation struct{ id, text string }

func (d deviation) String() string { return d.id + ": " + d.text }

// expect makes the assertion id. When ok is false it records the deviation
// that the rest describes. It returns ok, for a check that cannot go on.
func (c *checker) expect(id string, ok bool, format string, args ...any) bool {
	c.made[id] = true
	if !ok {
		c.found = append(c.found, deviation{id, fmt.Sprintf(format, args...)})
	}
	return ok
}

// brokenID is the id of what kept a check from testing anything.
const brokenID = "check broken"

// broken records that a check could not be made, which is never a success.
func (c *checker) broken(format string, args ...any) {
	c.found = append(c.found, deviation{brokenID, fmt.Sprintf(format, args...)})
}

// result is what came of one command of sandmeter.
type result struct {
	args           []string
	status         int
	stdout, stderr string
	// failure says that the program did not start or did not end by itself.
	failure string
}

func (r result) String() string {
	s := fmt.Sprintf("command: sandmeter %q\nstatus: %d\nstdout: %q\nstderr: %q", r.args, r.status, r.stdout, r.stderr)
	if r.failure != "" {
		s += "\nfailure: " + r.failure
	}
	return s
}

// sandmeter runs the program and waits for it.
func (c *checker) sandmeter(args ...string) result { return c.sandmeterAt(c.home, args...) }

func (c *checker) sandmeterAt(home string, args ...string) result {
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.bin, args...)
	cmd.Env = c.environ(home)
	// The signal that lets sandmeter take its sandbox down, then the other.
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 30 * time.Second
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	r := result{args: args, status: -1, stdout: stdout.String(), stderr: stderr.String()}
	if cmd.ProcessState != nil {
		r.status = cmd.ProcessState.ExitCode()
	}
	var ended *exec.ExitError
	if err != nil && (!errors.As(err, &ended) || ctx.Err() != nil) {
		r.failure = fmt.Sprintf("%v (%v)", err, ctx.Err())
	}
	c.log(r.String())
	return r
}

func (c *checker) environ(home string) []string {
	return append(append(os.Environ(), "SANDMETER_HOME="+home), c.env...)
}

// run runs a command in a sandbox of the backend under test.
func (c *checker) run(flags []string, argv ...string) result {
	args := append([]string{"run", "-backend", c.backend}, flags...)
	return c.sandmeter(append(append(args, "--"), argv...)...)
}

// file writes a file of the checks and returns its path.
func (c *checker) file(name, content string) string {
	path := filepath.Join(c.work, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		c.broken("write %s: %v", path, err)
	}
	return path
}

func publicKey(home string) string { return filepath.Join(home, "receipt.key.pub") }

func (c *checker) receiptDir() string { return filepath.Join(c.home, "receipts") }

// receipts lists the receipts that exist now.
func (c *checker) receipts() []string {
	entries, err := os.ReadDir(c.receiptDir())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		c.broken("list the receipts: %v", err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// ran is what the receipt of a command says, with what the command itself
// wrote to stderr.
type ran struct {
	receipt.Receipt
	path   string
	stderr string
}

// receiptOf reads the receipt that "run" names on stderr, after what the
// command wrote there.
func (c *checker) receiptOf(r result) (ran, bool) {
	stderr, rest, _ := strings.Cut(r.stderr, "--- sandmeter receipt ")
	path, _, _ := strings.Cut(rest, "\n")
	if !c.expect("receipt/announced", filepath.Dir(path) == c.receiptDir(),
		"stderr names no receipt in %s\n%s", c.receiptDir(), r) {
		return ran{}, false
	}
	rec, ok := c.readReceipt(path)
	return ran{rec, path, stderr}, ok
}

// readReceipt reads a receipt and checks its signature with package receipt:
// what "sandmeter verify" says of it is itself under test.
func (c *checker) readReceipt(path string) (receipt.Receipt, bool) {
	var rec receipt.Receipt
	data, err := os.ReadFile(path)
	if err == nil {
		rec, err = receipt.Verify(data, c.key)
	}
	ok := c.expect("receipt/signature", err == nil, "the receipt %s does not verify with %s: %v", path, publicKey(c.home), err)
	return rec, ok
}

// alter copies a receipt with the status of its command changed from 3 to 0
// and its signature left as it was, and returns the path of the copy.
func (c *checker) alter(path string) string {
	altered, err := func() ([]byte, error) {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var envelope map[string]any
		if err := json.Unmarshal(data, &envelope); err != nil {
			return nil, err
		}
		var signed struct{ Payload []byte }
		if err := json.Unmarshal(data, &signed); err != nil {
			return nil, err
		}
		was, is := []byte(`"exit_code":3`), []byte(`"exit_code":0`)
		if n := bytes.Count(signed.Payload, was); n != 1 {
			return nil, fmt.Errorf("the payload holds %s %d times, want once", was, n)
		}
		envelope["payload"] = bytes.Replace(signed.Payload, was, is, 1)
		return json.Marshal(envelope)
	}()
	if err != nil {
		c.broken("alter the receipt %s: %v", path, err)
	}
	return c.file(c.backend+"-altered.json", string(altered))
}

func hash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

var digestForm = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// setup makes the key, pulls the image and learns what the checks compare
// with. The first command of a new home says on stderr that it made a key:
// after setup, stderr holds nothing that is not asked for.
func (c *checker) setup() {
	r := c.sandmeter("version")
	c.version = strings.TrimSpace(r.stdout)
	c.expect("setup/version", r.status == 0 && c.version != "", "version prints no version\n%s", r)

	r = c.sandmeter("keygen")
	key, err := receipt.LoadPublicKey(publicKey(c.home))
	c.key = key
	c.expect("setup/keygen", r.status == 0 && err == nil && strings.HasPrefix(r.stdout, "key "+receipt.KeyID(key)+"\n"),
		"keygen does not name the key it left in %s (%v)\n%s", publicKey(c.home), err, r)

	r = c.sandmeter("pull", testImage)
	for _, word := range strings.Fields(r.stdout) {
		if digestForm.MatchString(word) {
			c.digest = word
		}
	}
	c.expect("setup/pull", r.status == 0 && c.digest != "", "pull prints no digest of %s\n%s", testImage, r)
}

// checkRun: the status and the two streams of a command are handed over as
// they are, and a command is ended at its time limit.
func (c *checker) checkRun() {
	r := c.run([]string{"-q"}, "sh", "-c", scriptStreams)
	c.expect("run/status", r.status == 7, "status %d, want 7, the one of the command\n%s", r.status, r)
	c.expect("run/stdout", r.stdout == "to stdout\n", "stdout is not what the command wrote there\n%s", r)
	c.expect("run/stderr", r.stderr == "to stderr\n", "stderr is not what the command wrote there\n%s", r)

	r = c.run([]string{"-policy", c.file("wall.toml", policyWall)}, "sleep", "30")
	c.expect("run/timeout-status", r.status == 124, "status %d, want 124 for a command killed at its time limit\n%s", r.status, r)
	if got, ok := c.receiptOf(r); ok {
		c.expect("run/timeout-recorded", got.Killed == receipt.KillWallTimeout, "the receipt says killed %q, want %q\n%s", got.Killed, receipt.KillWallTimeout, r)
		c.expect("run/timeout-duration", got.DurationMS >= 1000 && got.DurationMS < 20_000,
			"the command ran for %d ms under a limit of 1 s\n%s", got.DurationMS, r)
	}
}

// checkReceipt: the receipt says what was run, on what, and what came of it.
func (c *checker) checkReceipt() {
	argv := []string{"sh", "-c", scriptFixed}
	copied := filepath.Join(c.work, c.backend+"-copy.json")
	r := c.run([]string{"-receipt", copied}, argv...)
	c.expect("receipt/status", r.status == 3, "status %d, want 3, the one of the command\n%s", r.status, r)
	got, ok := c.receiptOf(r)
	if !ok {
		return
	}
	first, err := os.ReadFile(got.path)
	second, copyErr := os.ReadFile(copied)
	c.expect("receipt/copy", err == nil && copyErr == nil && bytes.Equal(first, second),
		"the file of -receipt is not a copy of %s (%v, %v)\n%s", got.path, err, copyErr, r)
	c.expect("receipt/argv", slices.Equal(got.Argv, argv), "the receipt names the command %q, want %q", got.Argv, argv)
	c.expect("receipt/exit-code", got.ExitCode == 3, "the receipt says status %d, want 3", got.ExitCode)
	c.expect("receipt/killed", got.Killed == "", "the receipt says that the command was killed: %q", got.Killed)
	c.expect("receipt/backend", got.Backend == c.backend, "the receipt names the backend %q, want %q", got.Backend, c.backend)
	c.expect("receipt/image", got.Image == receipt.ImageRef{Ref: testImage, Digest: c.digest},
		"the receipt names the image %+v, want %s with the digest that pull printed, %s", got.Image, testImage, c.digest)
	c.expect("receipt/version", got.Host.SandmeterVersion == c.version, "the receipt was written by sandmeter %q, want %q", got.Host.SandmeterVersion, c.version)
	c.expect("receipt/stdout-hash", got.StdoutSHA256 == hash(r.stdout), "stdout_sha256 is %s, not the hash of the stdout received\n%s", got.StdoutSHA256, r)
	c.expect("receipt/stderr-hash", got.StderrSHA256 == hash(got.stderr), "stderr_sha256 is %s, not the hash of the stderr received\n%s", got.StderrSHA256, r)

	// No -policy: what the documents say of the default policy.
	policy, err := receipt.DecodePolicyV1(got.Policy)
	c.expect("receipt/policy", err == nil && policy.Network.Mode == "none" && policy.Filesystem.ReadOnlyRoot && policy.Syscalls.Filter == "default",
		"the policy is not the default one (no network, read-only root, syscall filter): %s (%v)", got.Policy, err)
}

// checkDiff: the receipt lists what the command changed, and nothing else.
func (c *checker) checkDiff() {
	r := c.run([]string{"-policy", c.file("writable.toml", policyWritable)}, "sh", "-c", scriptDiff)
	c.expect("diff/status", r.status == 0, "status %d, want 0\n%s", r.status, r)
	got, ok := c.receiptOf(r)
	if !ok {
		return
	}
	var changes []string
	var signed []receipt.EntryV1 // the form whose JSON the hash is of
	for _, e := range got.Diff.Entries {
		changes = append(changes, e.Op+" "+e.Type+" "+e.Path)
		signed = append(signed, receipt.EntryV1(e))
	}
	want := []string{"modify file etc/issue", "delete file etc/motd", "add file workspace/added.txt"}
	if c.expect("diff/entries", slices.Equal(changes, want), "the diff lists %q, want %q", changes, want) {
		added := got.Diff.Entries[2]
		c.expect("diff/content", added.Size == 5 && added.SHA256 == hash("added"), "the file added holds \"added\" and the diff says %+v", added)
	}
	c.expect("diff/truncated", !got.Diff.Truncated, "the diff of three files is marked as truncated")
	entries, err := json.Marshal(signed)
	c.expect("diff/hash", err == nil && got.Diff.SHA256 == hash(string(entries)), "the hash of the diff is %s, not the one of its entries %s (%v)", got.Diff.SHA256, entries, err)

	r = c.sandmeter("verify", "-json", got.path)
	var printed receipt.Receipt
	err = json.Unmarshal([]byte(r.stdout), &printed)
	c.expect("diff/json", r.status == 0 && err == nil && reflect.DeepEqual(printed.Diff, got.Diff),
		"verify -json does not print the diff of the receipt, %+v (%v)\n%s", got.Diff, err, r)
}

// checkVerify: a receipt verifies as it was written and with the key that
// signed it, and not otherwise.
func (c *checker) checkVerify() {
	got, ok := c.receiptOf(c.run(nil, "sh", "-c", scriptFixed))
	if !ok {
		return
	}
	r := c.sandmeter("verify", got.path)
	c.expect("verify/good-status", r.status == 0, "status %d for a good receipt, want 0\n%s", r.status, r)
	c.expect("verify/good-output", strings.HasPrefix(r.stdout, "signature ok (key "+receipt.KeyID(c.key)+")\n"),
		"verify does not say that the signature is good and of which key, %s\n%s", receipt.KeyID(c.key), r)

	r = c.sandmeter("verify", c.alter(got.path))
	c.expect("verify/altered-status", r.status == 1, "status %d for an altered receipt, want 1\n%s", r.status, r)
	c.expect("verify/altered-reason", strings.Contains(r.stderr, "verify failed"), "stderr does not say that an altered receipt does not verify\n%s", r)
	c.expect("verify/altered-output", r.stdout == "", "an altered receipt was printed as if it had been verified\n%s", r)

	other := filepath.Join(c.work, "other-home")
	if r := c.sandmeterAt(other, "keygen"); r.status != 0 {
		c.broken("make a second key\n%s", r)
	}
	r = c.sandmeter("verify", "-pub", publicKey(other), got.path)
	c.expect("verify/other-key-status", r.status == 1, "status %d for a receipt that another key signed, want 1\n%s", r.status, r)
	c.expect("verify/other-key-reason", strings.Contains(r.stderr, "verify failed"), "stderr does not say that a receipt does not verify with another key\n%s", r)
}

// checkReplay: a replay finds that nothing changed when nothing did, says
// what changed otherwise, and does not run what an altered receipt says.
func (c *checker) checkReplay() {
	got, ok := c.receiptOf(c.run(nil, "sh", "-c", scriptFixed))
	if !ok {
		return
	}
	r := c.sandmeter("replay", got.path)
	c.expect("replay/fixed-status", r.status == 0, "status %d for a command that does the same again, want 0\n%s", r.status, r)
	c.expect("replay/fixed-report", strings.Contains(r.stdout, ": exit same, stdout same, diff same\n"), "replay does not say that everything is the same\n%s", r)
	_, rest, _ := strings.Cut(r.stdout, "new receipt: ")
	path, _, _ := strings.Cut(rest, "\n")
	if again, ok := c.readReceipt(path); ok {
		c.expect("replay/new-receipt", again.ID != got.ID, "replay names the receipt it was given and not a new one\n%s", r)
		c.expect("replay/same-command", slices.Equal(again.Argv, got.Argv) && again.Backend == got.Backend && again.Image.Digest == got.Image.Digest,
			"replay ran %q on %s with the image %s, want %q on %s with %s",
			again.Argv, again.Backend, again.Image.Digest, got.Argv, got.Backend, got.Image.Digest)
		c.expect("replay/same-result", again.ExitCode == got.ExitCode && again.StdoutSHA256 == got.StdoutSHA256 && again.Diff.SHA256 == got.Diff.SHA256,
			"replay says that everything is the same and the receipts differ: status %d and %d, stdout %s and %s, diff %s and %s",
			got.ExitCode, again.ExitCode, got.StdoutSHA256, again.StdoutSHA256, got.Diff.SHA256, again.Diff.SHA256)
	}

	random, ok := c.receiptOf(c.run(nil, "sh", "-c", scriptRandom))
	if !ok {
		return
	}
	r = c.sandmeter("replay", random.path)
	c.expect("replay/random-status", r.status == 1, "status %d for a command that does something else each time, want 1\n%s", r.status, r)
	c.expect("replay/random-report", strings.Contains(r.stdout, ": exit same, stdout DIFFERENT, diff DIFFERENT\n"), "replay does not say that stdout and the diff changed\n%s", r)

	altered := c.alter(got.path)
	before := c.receipts()
	r = c.sandmeter("replay", altered)
	c.expect("replay/altered-status", r.status == 1, "status %d for an altered receipt, want 1\n%s", r.status, r)
	c.expect("replay/altered-reason", strings.Contains(r.stderr, "verify failed"), "stderr does not say that an altered receipt does not verify\n%s", r)
	c.expect("replay/altered-ran", slices.Equal(c.receipts(), before), "replay ran the command of an altered receipt: there is a new receipt\n%s", r)
}

// checkRefused: a policy that cannot be held is refused with every reason,
// by check and by run, and run then runs nothing.
func (c *checker) checkRefused() {
	names := func(r result, reasons []string) bool {
		return !slices.ContainsFunc(reasons, func(reason string) bool { return !strings.Contains(r.stderr, reason) })
	}
	for _, p := range refusedPolicies {
		id := "refused/" + p.name + "/"
		path := c.file(p.name+".toml", p.text)
		r := c.sandmeter("check", "-backend", c.backend, path)
		c.expect(id+"check-status", r.status == 1, "status %d, want 1\npolicy: %q\n%s", r.status, p.text, r)
		c.expect(id+"check-reason", names(r, p.reasons), "stderr does not name each of %q\npolicy: %q\n%s", p.reasons, p.text, r)

		before := c.receipts()
		r = c.run([]string{"-policy", path}, "echo", "ran")
		c.expect(id+"run-status", r.status == 125, "status %d, want 125\npolicy: %q\n%s", r.status, p.text, r)
		c.expect(id+"run-reason", names(r, p.reasons), "stderr does not name each of %q\npolicy: %q\n%s", p.reasons, p.text, r)
		c.expect(id+"run-output", r.stdout == "", "the command ran under a policy that must be refused\npolicy: %q\n%s", p.text, r)
		c.expect(id+"run-receipt", slices.Equal(c.receipts(), before), "a run that must be refused left a receipt\npolicy: %q\n%s", p.text, r)
	}
	r := c.sandmeter("check", "-backend", c.backend, c.file("allow.toml", policyAllow))
	c.expect("refused/control", r.status == 0 && strings.HasPrefix(r.stdout, "ok: "), "check does not accept a policy that the backend holds\npolicy: %q\n%s", policyAllow, r)
}

// listener is a TCP listener of the host that remembers who connected.
type listener struct {
	net.Listener
	peers chan string
}

func listen(ip string) (*listener, error) {
	tcp, err := net.Listen("tcp4", net.JoinHostPort(ip, "0"))
	if err != nil {
		return nil, err
	}
	l := &listener{tcp, make(chan string, 256)}
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			l.peers <- conn.RemoteAddr().String()
			conn.Close()
		}
	}()
	return l, nil
}

// others returns who connected since the last call. The host connects itself
// first: connections are accepted in turn, so one made earlier is known by
// the time this one is, and a listener that nobody can reach is an error.
func (l *listener) others() ([]string, error) {
	conn, err := net.DialTimeout("tcp4", l.Addr().String(), listenerTimeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	var others []string
	timeout := time.After(listenerTimeout)
	for {
		select {
		case peer := <-l.peers:
			if peer == conn.LocalAddr().String() {
				return others, nil
			}
			others = append(others, peer)
		case <-timeout:
			return others, errors.New("the listener did not see the host connect")
		}
	}
}

// checkNetwork: without a network a sandbox reaches nothing, neither outside
// nor its host; with an allowlist it reaches what is listed and nothing else,
// and the receipt says which was which.
func (c *checker) checkNetwork() {
	l, err := listen(c.hostIP)
	if err == nil {
		defer l.Close()
		_, err = l.others()
	}
	if err != nil {
		c.broken("the host does not reach a listener of its own on %s: %v", c.hostIP, err)
		return
	}
	host := l.Addr().String()
	connect := func(dests ...string) []string {
		return append([]string{"sh", "-c", scriptConnect, "connect"}, dests...)
	}

	// The run with an allowlist, below, shows that allowedDest answers.
	r := c.run(nil, connect(allowedDest, host)...)
	want := allowedDest + " blocked\n" + host + " blocked\n"
	c.expect("network/none-output", r.stdout == want, "without a network stdout is not %q\n%s", want, r)
	peers, err := l.others()
	c.expect("network/none-listener", err == nil && len(peers) == 0, "a listener of the host was reached by %q from a sandbox without a network (%v)\n%s", peers, err, r)
	if got, ok := c.receiptOf(r); ok {
		c.expect("network/none-recorded", len(got.Connections) == 0, "the receipt of a sandbox without a network lists connections: %+v", got.Connections)
	}

	r = c.run([]string{"-policy", c.file("allow.toml", policyAllow)}, connect(allowedDest, deniedDest, host)...)
	want = allowedDest + " connected\n" + deniedDest + " blocked\n" + host + " blocked\n"
	c.expect("network/allowlist-output", r.stdout == want, "with %s in the allowlist stdout is not %q\n%s", allowedDest, want, r)
	peers, err = l.others()
	c.expect("network/allowlist-listener", err == nil && len(peers) == 0, "a listener of the host was reached by %q from a sandbox with an allowlist (%v)\n%s", peers, err, r)
	if got, ok := c.receiptOf(r); ok {
		var allowed, denied []string
		for _, f := range got.Connections {
			flow := f.Proto + " " + net.JoinHostPort(f.DstIP, strconv.Itoa(int(f.DstPort)))
			if f.Allowed {
				allowed = append(allowed, flow)
			} else {
				denied = append(denied, flow)
			}
		}
		c.expect("network/allowlist-allowed", slices.Equal(allowed, []string{"tcp " + allowedDest}),
			"the receipt lists %q as allowed, want the connection to %s alone", allowed, allowedDest)
		for _, d := range []struct{ id, dest string }{{"network/allowlist-denied", deniedDest}, {"network/allowlist-denied-host", host}} {
			c.expect(d.id, slices.Contains(denied, "tcp "+d.dest), "the receipt lists %q as denied, without the connection to %s", denied, d.dest)
		}
	}
}

// toolError is the text of a tool result marked as an error, which is how
// the server refuses a call.
type toolError string

func (e toolError) Error() string { return "tool error: " + string(e) }

// checkMCP: the tools that docs/mcp.md lists are there, a snapshot brings
// back the files as they were, and the server ends by itself.
func (c *checker) checkMCP() {
	ctx, cancel := context.WithTimeout(context.Background(), sessionTimeout)
	defer cancel()
	cmd := exec.Command(c.bin, "mcp")
	cmd.Env = c.environ(c.home)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	client := mcp.NewClient(&mcp.Implementation{Name: "sandmeter-e2e", Version: "1"}, nil)
	server, err := client.Connect(ctx, &mcp.CommandTransport{Command: cmd, TerminateDuration: 30 * time.Second}, nil)
	if !c.expect("mcp/connect", err == nil, "sandmeter mcp does not answer: %v", err) {
		return
	}
	defer func() {
		err := server.Close()
		c.log(fmt.Sprintf("command: sandmeter mcp\nended: %v\nstderr: %q", cmd.ProcessState, stderr.String()))
		c.expect("mcp/exit", err == nil, "sandmeter mcp did not end with status 0 once its client was gone: %v\nstderr: %q", err, stderr.String())
	}()

	// call calls a tool and reads its structured result into out.
	call := func(tool string, args map[string]any, out any) error {
		res, err := server.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
		if err != nil {
			c.log(fmt.Sprintf("mcp: %s %v\nerror: %v", tool, args, err))
			return err
		}
		var text string
		for _, content := range res.Content {
			if t, ok := content.(*mcp.TextContent); ok {
				text += t.Text
			}
		}
		c.log(fmt.Sprintf("mcp: %s %v\nis an error: %v\ntext: %q", tool, args, res.IsError, text))
		if res.IsError {
			return toolError(text)
		}
		data, err := json.Marshal(res.StructuredContent)
		if err != nil {
			return err
		}
		return json.Unmarshal(data, out)
	}
	refused := func(err error) bool {
		var tool toolError
		return errors.As(err, &tool)
	}

	list, err := server.ListTools(ctx, nil)
	var tools []string
	if err == nil {
		for _, tool := range list.Tools {
			tools = append(tools, tool.Name)
		}
	}
	slices.Sort(tools)
	want := []string{"report", "restore", "run", "snapshot", "start", "stop"}
	c.expect("mcp/tools", slices.Equal(tools, want), "the tools are %q (%v), want %q", tools, err, want)

	var session struct {
		ID          string
		Backend     string
		ImageDigest string `json:"image_digest"`
	}
	err = call("start", map[string]any{"backend": c.backend}, &session)
	if !c.expect("mcp/start", err == nil && session.ID != "" && session.Backend == c.backend && session.ImageDigest == c.digest,
		"start answers %+v (%v), want a session on %s with the image %s", session, err, c.backend, c.digest) {
		return
	}
	id := session.ID

	// run runs a command in the session and returns what it printed.
	var last struct {
		ExitCode    int `json:"exit_code"`
		Stdout      string
		ReceiptPath string `json:"receipt_path"`
	}
	run := func(argv ...string) string {
		last.ExitCode, last.Stdout, last.ReceiptPath = -1, "", ""
		err := call("run", map[string]any{"session_id": id, "argv": argv}, &last)
		c.expect("mcp/run", err == nil && last.ExitCode == 0, "%q ends with status %d (%v), want 0", argv, last.ExitCode, err)
		return last.Stdout
	}
	write := func(content, name string) { run("sh", "-c", scriptWrite, "write", content, name) }
	files := func() string { return run("sh", "-c", scriptList) }

	write("one", "f")
	var snapshot struct {
		ID string `json:"snapshot_id"`
	}
	err = call("snapshot", map[string]any{"session_id": id}, &snapshot)
	c.expect("snapshot/taken", err == nil && snapshot.ID != "", "snapshot answers the id %q (%v)", snapshot.ID, err)
	write("two", "f")
	write("new", "g")
	// Without this a session that keeps nothing would pass for one restored.
	got := files()
	c.expect("snapshot/changed", got == "f=two\ng=new\n", "after the snapshot the session holds %q, want what was written since", got)

	var done struct{ OK bool }
	err = call("restore", map[string]any{"session_id": id, "snapshot_id": snapshot.ID}, &done)
	c.expect("snapshot/restore", err == nil && done.OK, "restore answers %+v (%v)", done, err)
	got = files()
	c.expect("snapshot/restored", got == "f=one\n", "after restore the session holds %q, want the one file of the snapshot as it was", got)
	listed := last

	err = call("restore", map[string]any{"session_id": id, "snapshot_id": "never-taken"}, &done)
	c.expect("snapshot/unknown", refused(err), "restore to a snapshot that was never taken is not refused: %v", err)

	if rec, ok := c.readReceipt(listed.ReceiptPath); ok {
		argv := []string{"sh", "-c", scriptList}
		c.expect("mcp/receipt", slices.Equal(rec.Argv, argv) && rec.StdoutSHA256 == hash(listed.Stdout),
			"the receipt of a tool call names the command %q and the stdout %s, want %q and the hash of %q", rec.Argv, rec.StdoutSHA256, argv, listed.Stdout)
	}
	var report struct{ Summary string }
	err = call("report", map[string]any{"receipt_path": listed.ReceiptPath}, &report)
	c.expect("mcp/report", err == nil && strings.HasPrefix(report.Summary, "signature ok (key "+receipt.KeyID(c.key)+")\n"),
		"report does not say that the signature is good and of which key: %q (%v)", report.Summary, err)

	done.OK = false
	err = call("stop", map[string]any{"session_id": id}, &done)
	c.expect("mcp/stop", err == nil && done.OK, "stop answers %+v (%v)", done, err)
	err = call("run", map[string]any{"session_id": id, "argv": []string{"true"}}, &last)
	c.expect("mcp/stopped", refused(err), "a command in a session that was stopped is not refused: %v", err)
}
