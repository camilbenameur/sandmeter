// Package corpus lists commands that must keep working under the default
// syscall profile: what a coding agent runs all day.
//
// An allow list fails differently from a deny list. A call that was
// forgotten does not open a hole, it breaks a tool, and the only way to
// know is to run the tool. The tests of the seccomp package run each entry
// under the bare filter, without a sandbox around it, on both
// architectures. The same list is here for the tests that run it where the
// C library is another one and the filter is installed by the real init:
// inside a sandbox, on its default image.
//
// The package is data: it runs nothing and installs nothing.
package corpus

// Entry is one command of the corpus.
type Entry struct {
	// Name identifies the entry in the output of a test.
	Name string
	// Tools are the programs the script needs on PATH beyond a POSIX shell
	// and the utilities every system image has (cat, test, grep, printf).
	// A runner that lacks one of them does not have this entry.
	Tools []string
	// Script is run by "sh -c" and must exit with status 0. It starts in an
	// empty directory it may write to, creates what it needs there under
	// relative names, and expects TMPDIR and HOME, when they are set, to be
	// writable. It needs no network and no terminal.
	Script string
}

// Entries returns the corpus. The first entries need nothing but the
// utilities of a small image; the others each need the tool they are named
// after.
func Entries() []Entry {
	return []Entry{
		{
			Name: "pipeline",
			// Pipes, subshells, a background job, wait, command
			// substitution and here-documents: fork, pipe, dup and wait in
			// the forms a shell uses.
			Script: `set -e
test "$(printf 'b\na\nc\n' | sort | head -n 1)" = a
(sleep 0.1; echo late) > late.txt &
wait
grep -qx late late.txt
count=$(cat <<EOF | wc -l
one
two
EOF
)
test "$count" -eq 2
`,
		},
		{
			Name: "ls",
			// Directory listings with owners, times and links.
			Script: `set -e
ls -la /etc > /dev/null
ls -lR /usr/bin > /dev/null
`,
		},
		{
			Name: "id",
			// The user database, as the C library reads it.
			Script: `set -e
id > /dev/null
test -n "$(id -u)"
`,
		},
		{
			Name: "env",
			Script: `set -e
env > /dev/null
test "$(env GREETING=hello sh -c 'echo $GREETING')" = hello
`,
		},
		{
			Name: "date",
			// The clock and the time zone files.
			Script: `set -e
date > /dev/null
test "$(date -u +%Y)" -ge 2024
`,
		},
		{
			Name:  "tar",
			Tools: []string{"tar", "gzip"},
			// A round trip with a link, modes and a compressor started as a
			// child or built in.
			Script: `set -e
mkdir src out
echo hello > src/a
chmod 640 src/a
ln -s a src/link
tar -czf archive.tgz src
tar -tzf archive.tgz > /dev/null
tar -xzf archive.tgz -C out
cmp src/a out/src/a
test -L out/src/link
`,
		},
		{
			Name:  "python3",
			Tools: []string{"python3"},
			// A child process, a thread, a pseudo-terminal, a socket pair, a
			// temporary directory.
			Script: `set -e
PYTHONDONTWRITEBYTECODE=1 python3 - <<'EOF'
import os, pty, socket, subprocess, sys, tempfile, threading

out = subprocess.run([sys.executable, "-c", "print(6 * 7)"], capture_output=True, text=True, check=True).stdout
assert out.strip() == "42", out

seen = []
t = threading.Thread(target=lambda: seen.append(threading.get_ident()))
t.start()
t.join()
assert seen and seen[0] != threading.get_ident()

master, slave = pty.openpty()
assert os.ttyname(slave).startswith("/dev/")
os.write(slave, b"x\n")
assert os.read(master, 16).startswith(b"x")
os.close(master)
os.close(slave)

a, b = socket.socketpair()
a.sendall(b"ping")
assert b.recv(4) == b"ping"

with tempfile.TemporaryDirectory(dir=".") as d:
    with open(os.path.join(d, "f"), "w") as f:
        f.write("x")
EOF
`,
		},
		{
			Name:  "git",
			Tools: []string{"git"},
			// A repository, two commits, a status, a log and a local clone.
			Script: `set -e
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
export GIT_AUTHOR_NAME=corpus GIT_AUTHOR_EMAIL=corpus@example.invalid
export GIT_COMMITTER_NAME=corpus GIT_COMMITTER_EMAIL=corpus@example.invalid
git init -q repo
cd repo
git commit -q --allow-empty -m one
echo content > file
git add file
git commit -q -m two
test -z "$(git status --porcelain)"
test "$(git log --oneline | wc -l)" -eq 2
cd ..
git clone -q repo copy
cmp repo/file copy/file
`,
		},
		{
			Name:  "go build",
			Tools: []string{"go"},
			// The compiler, the linker and the program they produce.
			Script: `set -e
cat > hello.go <<'EOF'
package main

import "fmt"

func main() { fmt.Println("hello from go") }
EOF
GOTOOLCHAIN=local GOFLAGS= GOWORK=off GOPROXY=off go build -o hello hello.go
test "$(./hello)" = "hello from go"
`,
		},
		{
			Name:  "gcc",
			Tools: []string{"gcc"},
			// The driver and the passes it starts, then the program.
			Script: `set -e
cat > hello.c <<'EOF'
#include <stdio.h>

int main(void) {
	puts("hello from c");
	return 0;
}
EOF
gcc -o hello hello.c
test "$(./hello)" = "hello from c"
`,
		},
		{
			Name:  "node",
			Tools: []string{"node"},
			// The event loop, a child process, a worker thread and files.
			Script: `set -e
node - <<'EOF'
const { execFileSync } = require("child_process");
const { Worker } = require("worker_threads");
const fs = require("fs");

const out = execFileSync(process.execPath, ["-e", "console.log(6 * 7)"]).toString().trim();
if (out !== "42") throw new Error("child printed " + out);

fs.writeFileSync("f", "x");
if (fs.readFileSync("f", "utf8") !== "x") throw new Error("file read back differs");

const worker = new Worker("require('worker_threads').parentPort.postMessage('done')", { eval: true });
worker.on("message", (m) => { if (m !== "done") process.exit(1); });
worker.on("error", (e) => { console.error(e); process.exit(1); });
EOF
`,
		},
		{
			Name:  "gpg",
			Tools: []string{"gpg"},
			// gpg sets the limit on core files to zero for itself and
			// stops when the kernel refuses; the filter refuses it, in
			// every profile, to keep the sandbox's limit where it is. The
			// entry pins that cost: gpg either runs or says in one line
			// why it cannot, and never fails in another way.
			Script: `set -e
mkdir -m 700 gnupg
if GNUPGHOME=$PWD/gnupg gpg --batch --list-keys > out 2> err; then
	exit 0
fi
grep -q "disable core dumps" err || { cat err >&2; exit 1; }
`,
		},
		{
			Name:  "getent",
			Tools: []string{"getent"},
			// The name service of the C library: it reads the hosts file
			// and may open a socket to a name service daemon, a path the
			// resolver of a Go program does not take.
			Script: `set -e
getent hosts localhost > /dev/null
`,
		},
		{
			Name:   "curl",
			Tools:  []string{"curl"},
			Script: "curl --version > /dev/null\n",
		},
		{
			Name:   "ssh",
			Tools:  []string{"ssh"},
			Script: "ssh -V 2> /dev/null\n",
		},
	}
}

// Tools returns every tool an entry of the corpus names, each once, in the
// order of the entries: what a runner must have for no entry to be left out.
func Tools() []string {
	var tools []string
	seen := map[string]bool{}
	for _, e := range Entries() {
		for _, tool := range e.Tools {
			if !seen[tool] {
				seen[tool] = true
				tools = append(tools, tool)
			}
		}
	}
	return tools
}
