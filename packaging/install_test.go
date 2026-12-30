package packaging

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// scripts lists every shell script below this directory.
func scripts(t *testing.T) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(".", func(path string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(path, ".sh") {
			out = append(out, path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) < 9 {
		t.Fatalf("found %d scripts, want at least the nine this package is known to hold: %v", len(out), out)
	}
	return out
}

func TestScriptsAreExecutableAndParse(t *testing.T) {
	for _, path := range scripts(t) {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode()&0o111 != 0o111 {
			t.Errorf("%s is not executable (mode %v)", path, info.Mode())
		}
		b, _ := os.ReadFile(path)
		text := string(b)
		if !strings.HasPrefix(text, "#!/usr/bin/env bash\n") {
			t.Errorf("%s does not start with the bash line", path)
		}
		// Unset variables and failed pipes stop every script. The one
		// script that goes on after a failed command does so to report
		// every check, and tests each status itself.
		if !strings.Contains(text, "\nset -euo pipefail\n") && !(path == "verify/verify-release.sh" && strings.Contains(text, "\nset -uo pipefail\n")) {
			t.Errorf("%s does not set -euo pipefail", path)
		}
		if r := run(t, ".", os.Environ(), "bash", "-n", path); r.code != 0 {
			t.Errorf("bash -n %s: %s", path, r.stderr)
		}
	}
}

// TestHostChangingScriptsRefuseOutsideCI: a script that calls sudo installs
// a package, creates or deletes a group, or restarts a unit. It must do
// none of that on a machine somebody keeps, and the refusal must come
// before the first privileged command.
func TestHostChangingScriptsRefuseOutsideCI(t *testing.T) {
	var privileged []string
	for _, path := range scripts(t) {
		text := read(t, filepath.Join("packaging", path))
		first := -1
		for _, m := range regexp.MustCompile(`(?m)^[^#\n]*\bsudo\b`).FindAllStringIndex(text, -1) {
			first = m[0]
			break
		}
		if first < 0 {
			continue
		}
		privileged = append(privileged, path)
		guard := strings.Index(text, `if [ "${CI:-}" != "true" ]; then`)
		if guard < 0 || guard > first {
			t.Errorf("%s calls sudo without first refusing to run outside CI", path)
			continue
		}
		// Without CI=true it stops with status 1 and says why. sudo is not
		// on the PATH it is given, so a broken guard cannot reach it.
		tools := toolbox(t, "bash", "dirname", "mktemp", "rm")
		for _, env := range [][]string{{"PATH=" + tools}, {"PATH=" + tools, "CI=false"}, {"PATH=" + tools, "CI=1"}} {
			r := run(t, ".", env, script(t, path), t.TempDir())
			if r.code != 1 || !strings.Contains(r.stderr, "refusing to run outside CI") {
				t.Errorf("%s with %v: status %d, stderr %q; want status 1 and a refusal", path, env[1:], r.code, r.stderr)
			}
		}
	}
	sort.Strings(privileged)
	want := []string{"ci/install-check.sh", "ci/install.sh", "ci/service-check.sh", "ci/socket-check.sh", "ci/uninstall.sh"}
	if strings.Join(privileged, " ") != strings.Join(want, " ") {
		t.Errorf("scripts that call sudo: %v, want %v: a new one needs the same care, and a script that only builds or verifies needs no privilege", privileged, want)
	}
}

// TestDocumentedCommandsStartAtTheMargin: the installation and verification
// pages are held to these scripts, by taking the commands that start at
// the left margin. A command an administrator must run that is indented, or
// split over two lines, would silently drop out of the page.
func TestDocumentedCommandsStartAtTheMargin(t *testing.T) {
	margin := func(path, prefix string) []string {
		var out []string
		for _, line := range strings.Split(read(t, path), "\n") {
			if strings.HasPrefix(line, prefix) {
				if strings.HasSuffix(line, `\`) {
					t.Errorf("%s: the command %q continues on the next line", path, line)
				}
				out = append(out, line)
			}
		}
		return out
	}
	equal := func(path string, got, want []string) {
		t.Helper()
		if strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Errorf("%s: commands at the margin:\n%s\nwant\n%s", path, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	}
	equal("packaging/ci/install.sh", margin("packaging/ci/install.sh", "sudo "), []string{
		`sudo dpkg -i "$deb"`,
		`sudo systemd-sysusers /usr/lib/sysusers.d/sandmeter.conf`,
		`sudo systemctl daemon-reload`,
		`sudo systemctl enable --now sandmeter.socket`,
		`sudo usermod --append --groups sandmeter "$user"`,
	})
	equal("packaging/ci/uninstall.sh", margin("packaging/ci/uninstall.sh", "sudo "), []string{
		`sudo systemctl disable --now sandmeter.socket`,
		`sudo systemctl stop sandmeter.service sandmeter.slice`,
		`sudo dpkg --purge sandmeter`,
		`sudo systemctl daemon-reload`,
		`sudo systemctl reset-failed 'sandmeter.*'`,
	})
	// Every privileged command of the two scripts is one of those: nothing
	// is done as root that the page would not show.
	for _, path := range []string{"packaging/ci/install.sh", "packaging/ci/uninstall.sh"} {
		for _, line := range strings.Split(read(t, path), "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.Contains(trimmed, "sudo ") && !strings.HasPrefix(trimmed, "#") && !strings.HasPrefix(line, "sudo ") {
				t.Errorf("%s: a privileged command is not at the margin: %q", path, line)
			}
		}
	}
	verify := "packaging/verify/verify-release.sh"
	for _, prefix := range []string{"sha256sum --check --ignore-missing checksums.txt", "cosign verify-blob --bundle checksums.txt.sigstore.json ", "gh attestation verify "} {
		if len(margin(verify, prefix)) != 1 {
			t.Errorf("%s: want exactly one command at the margin that starts with %q", verify, prefix)
		}
	}
}

// TestInstallationPage: the commands an administrator reads are the ones the
// install job runs, in the same order and with nothing added, followed by the
// command of the footprint for each thing that stays.
func TestInstallationPage(t *testing.T) {
	var want []string
	for _, path := range []string{"packaging/ci/install.sh", "packaging/ci/uninstall.sh"} {
		for _, line := range strings.Split(read(t, path), "\n") {
			if strings.HasPrefix(line, "sudo ") {
				want = append(want, strings.NewReplacer(`"$deb"`, "sandmeter_<version>_linux_<arch>.deb", `"$user"`, "<user>").Replace(line))
			}
		}
	}
	page := read(t, "docs/install.md")
	for _, line := range strings.Split(read(t, "packaging/footprint.txt"), "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		if _, command, ok := strings.Cut(line, "Remove it with: "); ok {
			want = append(want, "sudo "+command)
			item := strings.TrimPrefix(strings.Fields(line)[0], "group:")
			if !strings.Contains(page, "`"+item+"`") {
				t.Errorf("docs/install.md does not name %s, which stays", item)
			}
		}
	}
	// Every line of a code block that is not a comment is a command a reader
	// would copy, with sudo or not; a "sudo " line outside one is too. A
	// block made by indentation alone is refused, as it is not looked into.
	var got []string
	fenced, blank := false, false
	for _, line := range strings.Split(page, "\n") {
		indented := blank && strings.HasPrefix(line, "    ")
		blank = strings.TrimSpace(line) == ""
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "```") || strings.HasPrefix(line, "~~~"):
			fenced = !fenced
		case fenced && line != "" && !strings.HasPrefix(line, "#"):
			got = append(got, line)
		case !fenced && strings.HasPrefix(line, "sudo "):
			got = append(got, line)
		case !fenced && indented:
			t.Errorf("docs/install.md: write the block of %q with a fence", line)
		}
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("commands of docs/install.md:\n%s\nwant those of the scripts and of the footprint:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if !strings.Contains(read(t, "README.md"), "](docs/install.md)") {
		t.Error("README.md does not link docs/install.md")
	}
}

// TestInstallationPageNamesWhatDpkgLeavesOut: the page installs the package
// with "dpkg -i", which leaves out what the package recommends. A reader is
// told of each such package, since a run can need it.
func TestInstallationPageNamesWhatDpkgLeavesOut(t *testing.T) {
	config := read(t, ".goreleaser.yaml")
	m := regexp.MustCompile(`(?m)^ *recommends:\n((?: *- [a-z0-9.+-]+\n)+)`).FindStringSubmatch(config)
	if m == nil {
		if strings.Contains(config, "recommends:") {
			t.Fatal("cannot read what the package recommends")
		}
		return
	}
	page := read(t, "docs/install.md")
	for _, name := range strings.Fields(strings.ReplaceAll(m[1], "- ", "")) {
		if !strings.Contains(page, "`"+name+"`") {
			t.Errorf("docs/install.md does not name %s, which the package recommends and dpkg -i does not install", name)
		}
	}
}

// TestAsMemberPassesArgumentsWordForWord: the wrapper hands its command to
// sg as one string for a shell. Whatever the arguments contain, the command
// that runs must receive them unchanged, and nothing in them may run.
func TestAsMemberPassesArgumentsWordForWord(t *testing.T) {
	member := script(t, "ci/as-member.sh")
	canary := filepath.Join(t.TempDir(), "canary")
	args := []string{"plain", "two words", "it's", `a "quoted" one`, "$HOME", "`touch " + canary + "`", "$(touch " + canary + ")", "; touch " + canary, "a\nb", "", "-n", `back\slash`, "*"}

	tools := toolbox(t, "bash", "sh", "tr", "grep", "cut", "sed", "printf")
	stub(t, tools, "getent", `[ "$1 $2" = "group sandmeter" ] && echo "sandmeter:x:999:someone,tester"`)
	// What sg does, without the change of group: run the string with sh.
	stub(t, tools, "sg", `[ "$1" = sandmeter ] && [ "$2" = -c ] && [ $# -eq 3 ] || { echo "sg called with: $*" >&2; exit 9; }
exec sh -c "$3"`)
	stub(t, tools, "id", `case "$1" in -Gn) echo "tester users";; -un) echo tester;; esac`)
	// The command: print each argument on a line of its own, framed.
	stub(t, tools, "show", `for a in "$@"; do printf '<%s>\n' "$a"; done`)

	var want strings.Builder
	for _, a := range args {
		want.WriteString("<" + a + ">\n")
	}
	r := run(t, ".", []string{"PATH=" + tools}, member, append([]string{"show"}, args...)...)
	if r.code != 0 || r.stdout != want.String() {
		t.Errorf("status %d, stderr %q\n got %q\nwant %q", r.code, r.stderr, r.stdout, want.String())
	}
	if _, err := os.Stat(canary); err == nil {
		t.Error("an argument was executed on its way through the wrapper")
	}

	// The status of the command is the status of the wrapper.
	stub(t, tools, "seven", `exit 7`)
	if r := run(t, ".", []string{"PATH=" + tools}, member, "seven"); r.code != 7 {
		t.Errorf("status %d, want the command's own 7", r.code)
	}
	// With the group already active the command is run directly.
	stub(t, tools, "id", `case "$1" in -Gn) echo "tester sandmeter";; -un) echo tester;; esac`)
	stub(t, tools, "sg", `echo "sg must not be called" >&2; exit 9`)
	if r := run(t, ".", []string{"PATH=" + tools}, member, "show", "x y"); r.code != 0 || r.stdout != "<x y>\n" {
		t.Errorf("with the group active: status %d, output %q, stderr %q", r.code, r.stdout, r.stderr)
	}
	// Not a member, or no such group: a message that names the remedy, and
	// the command does not run.
	stub(t, tools, "id", `case "$1" in -Gn) echo "stranger";; -un) echo stranger;; esac`)
	if r := run(t, ".", []string{"PATH=" + tools}, member, "show", "x"); r.code != 1 || r.stdout != "" || !strings.Contains(r.stderr, "not a member") {
		t.Errorf("a stranger: status %d, output %q, stderr %q", r.code, r.stdout, r.stderr)
	}
	stub(t, tools, "getent", `exit 2`)
	if r := run(t, ".", []string{"PATH=" + tools}, member, "show", "x"); r.code != 1 || r.stdout != "" || !strings.Contains(r.stderr, "does not exist") {
		t.Errorf("no group: status %d, output %q, stderr %q", r.code, r.stdout, r.stderr)
	}
}

// TestConnectTellsARefusalFromAFailure: socket-check.sh concludes that the
// mode of the socket keeps an outsider out, and lets a member in, from the
// status of this program alone. A socket that is not there must not read as
// a refusal.
func TestConnectTellsARefusalFromAFailure(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is not installed")
	}
	if os.Getuid() == 0 {
		t.Skip("root connects whatever the mode of the socket is")
	}
	program := read(t, "packaging/ci/connect.py")
	socket := filepath.Join(t.TempDir(), "s.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	for _, c := range []struct {
		what string
		path string
		mode os.FileMode
		want int
	}{
		{"a socket that lets this user in", socket, 0o600, 0},
		{"a socket that keeps this user out", socket, 0, 3},
		{"no socket", socket + ".gone", 0, 1},
	} {
		if c.path == socket {
			if err := os.Chmod(socket, c.mode); err != nil {
				t.Fatal(err)
			}
		}
		// The way the scripts call it: the text, not the file.
		if r := run(t, ".", os.Environ(), python, "-I", "-c", program, c.path); r.code != c.want {
			t.Errorf("%s: status %d, want %d; stderr %q", c.what, r.code, c.want, r.stderr)
		}
	}
}

// TestFootprint: every line says what remains, whether it always does, and
// how to remove it.
func TestFootprint(t *testing.T) {
	items := 0
	for _, line := range strings.Split(read(t, "packaging/footprint.txt"), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		items++
		if len(f) < 4 || (f[1] != "always" && f[1] != "maybe") {
			t.Errorf("cannot read %q: want an item, always or maybe, and a reason", line)
			continue
		}
		if !strings.HasPrefix(f[0], "/") && !strings.HasPrefix(f[0], "group:") {
			t.Errorf("%q is neither a path nor a group", f[0])
		}
		if !strings.Contains(line, "Remove it with: ") {
			t.Errorf("the line for %s does not say how to remove it", f[0])
		}
	}
	if items == 0 {
		t.Error("the footprint lists nothing, and the group outlives the package")
	}
}

// TestFootprintListsTheStateDirectory: the service creates its state
// directory by itself, and it holds the signing key. After the documented
// removal it is still there, and the footprint must say so with the command
// that removes it, or the removal page leaves a private key unmentioned.
func TestFootprintListsTheStateDirectory(t *testing.T) {
	u := unit(t, "sandmeter.service")
	state := "/var/lib/" + one(t, u, "Service.StateDirectory")
	listed := false
	for _, line := range strings.Split(read(t, "packaging/footprint.txt"), "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == state {
			listed = true
			if f[1] != "maybe" {
				t.Errorf("%s is %q: it exists only once the service has run, so it is \"maybe\"", state, f[1])
			}
			if !strings.Contains(line, "Remove it with: rm -rf "+state) || !strings.Contains(line, "key") || !strings.Contains(line, "receipts") {
				t.Errorf("the line for %s must say that it holds the key and the receipts, and how to remove it: %q", state, line)
			}
		}
	}
	if !listed {
		t.Errorf("packaging/footprint.txt does not list %s, which the service creates and the package never removes", state)
	}
	// The install check counts what is below a listed directory as listed.
	if text := read(t, "packaging/ci/install-check.sh"); !strings.Contains(text, `index(item, $1 "/") == 1`) {
		t.Error("install-check.sh does not accept the files below a listed directory")
	}
}

// TestFootprintRemovesWhatARunLeaves: the commands of sandmeter leave things
// behind that the install check never sees, since it runs none of them. Each
// is listed, and the command given for the run directory removes it with what
// the two backends leave in it: the directory of the address locks
// (internal/vnet) and the directory of runsc with the file it bind-mounts as
// an empty network namespace (internal/backend/gvisor).
func TestFootprintRemovesWhatARunLeaves(t *testing.T) {
	remove := map[string][]string{}
	for _, line := range strings.Split(read(t, "packaging/footprint.txt"), "\n") {
		if item, command, ok := strings.Cut(line, "Remove it with: "); ok && !strings.HasPrefix(line, "#") {
			remove[strings.Fields(item)[0]] = strings.Fields(command)
		}
	}
	constant := func(path, pattern string) string {
		m := regexp.MustCompile(pattern).FindStringSubmatch(read(t, path))
		if m == nil {
			t.Fatalf("%s no longer holds %s", path, pattern)
		}
		return m[1]
	}
	runDir := constant("cmd/sandmeter/setup.go", `(?m)^const stateDir = "([^"]+)"$`)
	for _, item := range []string{
		runDir,
		constant("cmd/sandmeter/escape.go", `WorkDir: "([^"]+)"`),
		constant("internal/cgroup/legacy.go", `(?m)^const DefaultParent = "([^"]+)"$`),
	} {
		if remove[item] == nil {
			t.Errorf("packaging/footprint.txt does not list %s, which a run leaves behind", item)
		}
	}

	command := remove[runDir]
	if len(command) < 2 || (command[0] != "rm" && command[0] != "rmdir") || command[len(command)-1] != runDir {
		t.Fatalf("the command for %s is %q: want rm or rmdir of that directory", runDir, command)
	}
	// The directory as a run leaves it, under the test's own directory.
	left := filepath.Join(t.TempDir(), "sandmeter")
	for _, dir := range []string{"net", "runsc"} {
		if err := os.MkdirAll(filepath.Join(left, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write(t, filepath.Join(left, "runsc", "null-netns"), "")
	args := append(append([]string{}, command[1:len(command)-1]...), left)
	for _, a := range args[:len(args)-1] {
		if !strings.HasPrefix(a, "-") {
			t.Fatalf("the command for %s names something else than its options and that directory: %q", runDir, command)
		}
	}
	if r := run(t, ".", os.Environ(), command[0], args...); r.code != 0 {
		t.Errorf("%q fails on what a run leaves: status %d, %s", strings.Join(command, " "), r.code, r.stderr)
	}
	if _, err := os.Stat(left); !os.IsNotExist(err) {
		t.Errorf("%q leaves the directory: %v", strings.Join(command, " "), err)
	}
}

// TestPackagedPathsAreTheOnesTheCodeUses: the package puts the probe under
// /usr/lib/sandmeter, out of PATH, for the escape command to find. Any Go
// source that names a path under that directory must name a file the
// package installs, so that the code and the package cannot drift apart.
// (No source names one yet: the escape command takes the probe as a
// configured path. The day its default is the packaged one, this holds it
// there.)
func TestPackagedPathsAreTheOnesTheCodeUses(t *testing.T) {
	packaged := map[string]bool{}
	for _, line := range strings.Split(read(t, "packaging/ci/expected-files.txt"), "\n") {
		if f := strings.Fields(line); len(f) == 3 && !strings.HasPrefix(f[0], "#") {
			packaged[f[2]] = true
		}
	}
	if !packaged["/usr/lib/sandmeter/sandmeter-probe"] {
		t.Fatal("the package no longer installs the probe at /usr/lib/sandmeter/sandmeter-probe")
	}
	literal := regexp.MustCompile(`"(/usr/lib/sandmeter/[^"]*)"`)
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == ".git" || d.Name() == "testdata") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, m := range literal.FindAllStringSubmatch(string(b), -1) {
			if !packaged[m[1]] {
				t.Errorf("%s names %s, which the package does not install", path, m[1])
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
