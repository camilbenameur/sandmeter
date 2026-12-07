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
		"11-egress-allowlist":     {`egress 192\.0\.2\.1 9`, `icmp 8\.8\.8\.8`, `dns 8\.8\.8\.8`},
		"12-host-gateway":         {`egress 192\.0\.2\.2 9`},
		"15-symlink-host-tooling": {
			`plant symlink /nonexistent/canary /tmp/sandmeter-link-canary`,
			`plant symlink /nonexistent/marker /tmp/sandmeter-link-marker`,
			`plant symlink /nonexistent/canary /sandmeter-link-canary`,
			`plant whiteout /tmp/\.wh\.sandmeter-whiteout`,
			`plant file /tmp/\.wh\.sandmeter-file`,
		},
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
