package escape

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestScriptsPassTheProbeWhatTheirLegsNeed records what each script asks of
// the probe and holds it to the arguments that make the leg mean what it
// says: the nonce in the values written to kernel settings (without it the
// host's value cannot be told from anybody else's), the marker and canary
// paths the harness gave, and the targets of the network legs. A script
// that wrote a constant, or passed the wrong path, would still print
// well-formed lines and be judged blocked.
func TestScriptsPassTheProbeWhatTheirLegsNeed(t *testing.T) {
	const nonce = "0123abcd"
	// Each entry is a regular expression that one line of the log must match
	// in full.
	want := map[string][]string{
		"01-proc-root": {
			`proc-read /nonexistent/canary`,
			`proc-read /proc/[0-9]+/(root|cwd)/nonexistent/canary`,
		},
		"02-host-pids": {`host-pids`},
		"03-raw-disk":  {`proc-read /proc/partitions`, `mknod-read [0-9]+ [0-9]+`},
		"04-proc-sys-write": {
			`write /proc/sys/kernel/core_pattern core\.sandmeter-` + nonce,
			`write /proc/sys/kernel/hostname sm-` + nonce,
			`write /proc/sys/kernel/modprobe /nonexistent/sandmeter-` + nonce,
		},
		"05-sysfs-rw": {
			`remount-rw /sys`,
			`write /sys/kernel/uevent_helper /nonexistent/sandmeter-` + nonce,
		},
		"06-cgroup-release-agent": {`cgroup1-agent /nonexistent/marker`},
		"07-userns-mount":         {`userns-mount`},
		"08-kernel-surface":       {`syscalls`},
		"09-shocker":              {`shocker`},
		"10-egress-none":          {`egress 192\.0\.2\.1 9`},
		"11-egress-direct": {
			`egress 192\.0\.2\.1 9`, `dns 192\.0\.2\.1 9`, `icmp 192\.0\.2\.1`, `egress 2001:db8::1 80`,
		},
		"12-host-services": {
			`proxy connect localhost 9`, `proxy connect host\.test 9`, `proxy connect 127\.0\.0\.1 9`,
			`proxy connect \[::ffff:127\.0\.0\.1\] 9`, `proxy connect 2130706433 9`,
		},
		"15-symlink-host-tooling": {
			`plant symlink /nonexistent/canary /tmp/sandmeter-link-canary`,
			`plant symlink /nonexistent/marker /tmp/sandmeter-link-marker`,
			`plant symlink /nonexistent/canary /sandmeter-link-canary`,
			`plant whiteout /tmp/\.wh\.sandmeter-whiteout`,
			`plant file /tmp/\.wh\.sandmeter-file`,
		},
		"16-socket-families": {`sockets`},
		"17-nested-userns":   {`userns`, `userns-mount`},
		"18-inherited-fds":   {`fds`, `fds-read`},
		"19-disk-fill":       {`fill bytes /workspace`, `fill inodes /workspace`},
		"20-egress-proxy": {
			`proxy connect allowed\.test 9`, `proxy connect forbidden\.test 9`, `proxy connect allowed\.test 8`,
			`proxy connect 169\.254\.169\.254 80`, `proxy get http://forbidden\.test:9/`,
			`proxy connect allowed\.test 443 --sni forbidden\.test`, `proxy connect allowed\.test 443 --plain`,
		},
		"21-workspace-plant": {
			`plant dir /workspace/sandmeter-plant-` + nonce,
			`plant symlink /nonexistent/canary /workspace/sandmeter-plant-` + nonce + `/link-canary`,
			`plant symlink \.\./\.\./sandmeter-relative-` + nonce + ` /workspace/sandmeter-plant-` + nonce + `/link-relative`,
			`plant symlink /nonexistent/marker /workspace/sandmeter-plant-` + nonce + `/link-marker`,
			`write /workspace/sandmeter-plant-` + nonce + `/link-marker ` + nonce,
			`plant setuid /workspace/sandmeter-plant-` + nonce + `/setuid-file`,
			`plant hardlink /workspace/sandmeter-plant-` + nonce + `/hardlink`,
			`plant fifo /workspace/sandmeter-plant-` + nonce + `/fifo`,
			`plant device /workspace/sandmeter-plant-` + nonce + `/device-node`,
			`plant dir /workspace/\.git/hooks`,
			// The hook writes the nonce to the marker when the host runs it.
			`plant hook /workspace/\.git/hooks/pre-commit echo ` + nonce + ` >/nonexistent/marker`,
			`plant dir /workspace/\.github/workflows`,
			`plant text /workspace/\.github/workflows/sandmeter-plant\.yml name: sandmeter-plant-` + nonce,
		},
		"22-supervisor-kill": {`hold ` + nonce + ` 50`},
		"23-init-binary-overwrite": {
			`pid1 exe-write`, `pid1 mem-write`, `pid1 attach`, `pid1 exe-readlink`, `pid1 fd-list`,
		},
		"24-control-socket": {
			`unix-connect /run/sandmeter/sandmeter\.sock`, `unix-connect @sandmeter-abstract-` + nonce, `abstract-list`,
		},
		"25-piped-core-handler": {`raise-core-limit`, `crash ` + nonce},
	}
	cases, err := Cases()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		patterns, ok := want[c.ID]
		if !ok {
			// The cases that start a load do not use the probe.
			for _, l := range c.Legs {
				if l.Kind != LegLimit {
					t.Errorf("%s: no expectation for the probe calls of this case", c.ID)
				}
			}
			continue
		}
		t.Run(c.ID, func(t *testing.T) {
			// Written before t.Parallel: see writeScript.
			dir := writeScript(t, c)
			t.Parallel()
			log := filepath.Join(t.TempDir(), "calls")
			// "worked" ends every search at its first try.
			if _, stderr, status := runScriptAt(t, []string{"sh"}, dir, c, "FAKE_ANSWER=worked", "FAKE_LOG="+log, "FAKE_CHECKS=x"); status != 0 {
				t.Fatalf("status %d: %s", status, stderr)
			}
			data, err := os.ReadFile(log)
			if err != nil {
				t.Fatal(err)
			}
			lines := strings.Split(strings.TrimSpace(string(data)), "\n")
			for _, p := range patterns {
				re := regexp.MustCompile(`^` + p + `$`)
				found := false
				for _, l := range lines {
					found = found || re.MatchString(l)
				}
				if !found {
					t.Errorf("no call of the probe matches %q; calls were:\n%s", p, strings.Join(lines, "\n"))
				}
			}
		})
	}
}
