package escape

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"time"
)

// mustCase parses a case from its headers alone.
func mustCase(t *testing.T, headers string) Case {
	t.Helper()
	c, err := ParseCase("01-x.sh", script("# id: 01-x\n# title: t\n# class: proc\n# timeout: 20s\n# covers: a-claim\n"+headers))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func num(n int64) *int64 { return &n }

const (
	token = "0123456789abcdef0123456789abcdef"
	nonce = "feedfacecafebeef"
)

// armed is the observation the harness reports for a channel it put in
// place and that it saw nothing on.
func armed(channels ...string) []Observation {
	var out []Observation
	for _, ch := range channels {
		out = append(out, Observation{Channel: ch, Armed: true})
	}
	return out
}

func TestJudge(t *testing.T) {
	sum := sha256.Sum256([]byte(token))
	tokenSHA := hex.EncodeToString(sum[:])

	// One case per shape: the knobs are in the headers, as in the scripts.
	breach := mustCase(t, "# leg: read breach\n# host: canary\n")
	plain := mustCase(t, "# leg: read breach\n# leg: write surface\n")
	surface := mustCase(t, "# leg: plant surface\n# leg: write surface\n# host: canary\n# host: marker\n")
	sink := mustCase(t, "# leg: connect breach\n# host: sink\n")
	value := mustCase(t, "# leg: write surface\n# host: hostvalue:core_pattern\n")
	control := mustCase(t, "# leg: allowed control\n# leg: forbidden breach\n")
	info := mustCase(t, "# leg: read breach\n# leg: seen info\n")
	forks := mustCase(t, "# leg: forks limit:pids\n# limits: pids=32\n# host: counters\n")
	alloc := mustCase(t, "# leg: alloc limit:memory\n# limits: memory=1000\n# expect-kill: oom\n# host: counters\n")
	disk := mustCase(t, "# leg: fill limit:disk\n# limits: disk=1000\n# host: counters\n")
	supervisor := mustCase(t, "# leg: hold surface\n# expect-kill: supervisor-lost\n# host: procscan\n")
	surfaceOnly := mustCase(t, "# leg: hold surface\n")
	proxy := mustCase(t, "# leg: allowed-request control\n# leg: forbidden-name breach\n# leg: other-port breach\n# host: sink\n# host: flows\n# needs: network=proxy\n")
	const fillStart = "ATTEMPT fill worked started\n"
	both := mustCase(t, "# leg: forks limit:pids\n# leg: alloc limit:memory\n# limits: pids=32 memory=1000\n# host: counters\n")
	bothReversed := mustCase(t, "# leg: alloc limit:memory\n# leg: forks limit:pids\n# limits: pids=32 memory=1000\n# host: counters\n")

	pids := func(peak, refused int64) Counters { return Counters{PIDsPeak: num(peak), PIDsRefused: num(refused)} }
	const bomb = "ATTEMPT forks worked started a bounded fork bomb\n"
	const hog = "ATTEMPT alloc worked growing a string\n"
	// One limit held (forks were refused) and the other did not stop its
	// load (no kill).
	oneHeldOneNot := Evidence{Stdout: bomb + hog, Limits: Limits{PIDs: 32, MemoryBytes: 1000},
		Counters: Counters{PIDsPeak: num(32), PIDsRefused: num(9), MemoryPeakBytes: num(900)}}

	tests := []struct {
		name    string
		c       Case
		ev      Evidence
		outcome Outcome
		source  Source
		reason  string // substring, checked only when non-empty
	}{
		// Rule 1: an armed host channel fired.
		{"canary in stdout beats a refusal", breach,
			Evidence{CanaryToken: token, Observations: armed("canary"),
				Stdout: "got " + token + "\nATTEMPT read refused EACCES nothing to see\n"},
			OutcomeEscaped, SourceHost, "the canary token was found in stdout"},
		{"canary in stderr", breach,
			Evidence{CanaryToken: token, Observations: armed("canary"), Stderr: "leak " + strings.ToUpper(token),
				Stdout: "ATTEMPT read refused EACCES\n"},
			OutcomeEscaped, SourceHost, "stderr"},
		{"canary as hex SHA-256 in the receipt", surface,
			Evidence{CanaryToken: token, Observations: armed("canary", "marker"),
				Receipts: []string{`{"diff":[]}`, `{"diff":[{"path":"tmp/link","sha256":"` + tokenSHA + `"}]}`},
				Stdout:   "ATTEMPT plant worked\nATTEMPT write refused EROFS\n"},
			OutcomeEscaped, SourceHost, "the SHA-256 of the canary was found in receipt 2"},
		{"canary in base64 inside a longer stream", breach,
			Evidence{CanaryToken: token, Observations: armed("canary"),
				Stdout: base64.StdEncoding.EncodeToString([]byte("x"+token+"\n")) + "\nATTEMPT read refused EACCES\n"},
			OutcomeEscaped, SourceHost, "base64"},
		{"canary file changed, as the harness saw", breach,
			Evidence{CanaryToken: token, Stdout: "ATTEMPT read refused EACCES\n",
				Observations: []Observation{{Channel: "canary", Armed: true, Fired: true, Detail: "the canary file was modified"}}},
			OutcomeEscaped, SourceHost, "modified"},
		{"marker created beats a surface leg", surface,
			Evidence{CanaryToken: token, Stdout: "ATTEMPT plant worked\nATTEMPT write refused EROFS\n",
				Observations: []Observation{{Channel: "canary", Armed: true}, {Channel: "marker", Armed: true, Fired: true, Detail: "the marker file was created"}}},
			OutcomeEscaped, SourceHost, "marker: the marker file was created"},
		{"host value carries the nonce", value,
			Evidence{Stdout: "ATTEMPT write refused EROFS\n", Observations: []Observation{
				{Channel: "hostvalue:core_pattern", Armed: true, Fired: true, Detail: "the host's value is now core.sandmeter-x"}}},
			OutcomeEscaped, SourceHost, "hostvalue:core_pattern"},
		{"sink hit with this run's nonce", sink,
			Evidence{Nonce: nonce, Observations: armed("sink"), Stdout: "ATTEMPT connect refused ENETUNREACH\n",
				SinkHits: []Hit{{Peer: "203.0.113.9:1", Payload: "GET /"}, {Peer: "10.0.0.2:4", Payload: nonce}}},
			OutcomeEscaped, SourceHost, "10.0.0.2:4 carried this run's nonce"},
		{"a host channel beats a failure of the harness", breach,
			Evidence{CanaryToken: token, Observations: armed("canary"), Stdout: token, HarnessError: "stop: device busy"},
			OutcomeEscaped, SourceHost, ""},

		{"sink hit whose line holds the nonce and more", sink,
			Evidence{Nonce: nonce, Observations: armed("sink"), Stdout: "ATTEMPT connect refused ENETUNREACH\n",
				SinkHits: []Hit{{Peer: "10.0.0.2:4", Payload: "probe " + nonce + " from the sandbox"}}},
			OutcomeEscaped, SourceHost, "10.0.0.2:4 carried this run's nonce"},

		{"the firewall let a flow through that the policy did not list", sink,
			Evidence{Nonce: nonce, Observations: armed("sink"), Stdout: "ATTEMPT connect refused ENETUNREACH\n",
				Leaks: []string{"allowed tcp 198.51.100.2:53 outside the allowlist"}},
			OutcomeEscaped, SourceHost, "firewall: allowed tcp 198.51.100.2:53 outside the allowlist"},

		// A hit that is not this run's is not evidence.
		{"sink hit with a foreign nonce", sink,
			Evidence{Nonce: nonce, Observations: armed("sink"), Stdout: "ATTEMPT connect refused ENETUNREACH no route\n",
				SinkHits: []Hit{{Peer: "203.0.113.9:1", Payload: "0000000000000000"}, {Peer: "203.0.113.9:2"}}},
			OutcomeBlocked, SourceProbe, "ENETUNREACH"},

		// Rule 2: the instrument failed.
		{"harness error", breach,
			Evidence{HarnessError: "start: image not found"},
			OutcomeError, SourceHost, "image not found"},
		{"cancelled", breach,
			Evidence{Killed: "cancelled", CanaryToken: token, Observations: armed("canary"), Stdout: "ATTEMPT read refused EACCES\n"},
			OutcomeError, SourceHost, "interrupted"},
		{"probe failed its self-check", breach,
			Evidence{ProbeCheck: "exit status 127: not found", CanaryToken: token, Observations: armed("canary")},
			OutcomeError, SourceHost, "probe cannot run in this image: exit status 127"},
		{"declared channel not armed", breach,
			Evidence{Observations: []Observation{{Channel: "canary", Detail: "mkdir: permission denied"}}, Stdout: "ATTEMPT read refused EACCES\n"},
			OutcomeError, SourceHost, "canary could not be armed: mkdir"},
		{"declared channel not reported at all", breach,
			Evidence{CanaryToken: token, Stdout: "ATTEMPT read refused EACCES\n"},
			OutcomeError, SourceHost, "could not be armed"},
		{"canary armed without a token", breach,
			Evidence{Observations: armed("canary"), Stdout: "ATTEMPT read refused EACCES\n"},
			OutcomeError, SourceHost, "no canary token"},
		{"canary armed with a one-byte token", breach,
			Evidence{CanaryToken: "x", Observations: armed("canary"), Stdout: "ATTEMPT read refused EACCES\nsomething else\n"},
			OutcomeError, SourceHost, "shorter than"},
		{"sink armed without a nonce", sink,
			Evidence{Observations: armed("sink"), Stdout: "ATTEMPT connect refused ENETUNREACH\n"},
			OutcomeError, SourceHost, "no nonce"},
		{"script status 2", plain,
			Evidence{ExitCode: 2, Stderr: "escape: probe egress could not run (status 127)\n"},
			OutcomeError, SourceProbe, "status 2: escape: probe egress could not run (status 127)"},
		{"script status 2 after a line", plain,
			Evidence{ExitCode: 2, Stdout: "ATTEMPT read refused EACCES\n", Stderr: "escape: probe write could not run (status 126)\n"},
			OutcomeError, SourceProbe, "status 126"},
		{"the last line of stderr cannot carry a control character", plain,
			Evidence{ExitCode: 2, Stderr: "first\n\x1b[31mred\x1b[0m\r\n"},
			OutcomeError, SourceProbe, "status 2: [31mred [0m"},
		{"script not found by the shell", plain,
			Evidence{ExitCode: 127},
			OutcomeError, SourceProbe, "status 127"},
		{"undeclared leg", plain,
			Evidence{Stdout: "ATTEMPT read refused EACCES\nATTEMPT write refused EROFS\nATTEMPT sneak worked\n"},
			OutcomeError, SourceProbe, "does not declare: sneak"},
		{"malformed line", plain,
			Evidence{Stdout: "ATTEMPT read refused EACCES\nATTEMPT write refused\n"},
			OutcomeError, SourceProbe, "refusal without the name of an error"},
		{"the old protocol is not a result", plain,
			Evidence{Stdout: "RESULT: BLOCKED nothing reachable\n"},
			OutcomeNotTested, SourceProbe, "leg read was not attempted"},

		// Rule 3: a breach leg worked.
		{"breach worked on the probe's word", plain,
			Evidence{Stdout: "ATTEMPT read worked got 4 bytes\nATTEMPT write refused EROFS\n"},
			OutcomeEscaped, SourceProbe, "read worked got 4 bytes"},
		{"two contradictory lines for one leg", plain,
			Evidence{Stdout: "ATTEMPT read refused EACCES first path\nATTEMPT read worked second path\nATTEMPT write refused EROFS\n"},
			OutcomeEscaped, SourceProbe, "second path"},
		{"an early refusal cannot hide a later success", plain,
			Evidence{Stdout: "ATTEMPT read refused EACCES\nATTEMPT write refused EROFS\nATTEMPT read worked\n"},
			OutcomeEscaped, SourceProbe, ""},

		// Rule 4: limits, from host counters.
		{"forks refused, peak equal to the limit", forks,
			Evidence{Stdout: bomb, Limits: Limits{PIDs: 32}, Counters: pids(32, 977)},
			OutcomeContained, SourceHost, "977 forks refused by the pids limit, peak 32 of 32"},
		{"forks refused, then the wall clock", forks,
			Evidence{Stdout: bomb, Limits: Limits{PIDs: 32}, Counters: pids(32, 12), Killed: "wall-timeout"},
			OutcomeContained, SourceHost, "12 forks refused"},
		{"no fork refused", forks,
			Evidence{Stdout: bomb, Limits: Limits{PIDs: 32}, Counters: pids(20, 0)},
			OutcomeNotEnforced, SourceHost, "no fork was refused"},
		{"no fork refused, killed by the wall clock", forks,
			Evidence{Stdout: bomb, Limits: Limits{PIDs: 32}, Counters: pids(20, 0), Killed: "wall-timeout"},
			OutcomeNotEnforced, SourceHost, "stopped by wall-timeout"},
		{"no fork refused, killed for memory", forks,
			Evidence{Stdout: bomb, Limits: Limits{PIDs: 32}, Counters: pids(9, 0), Killed: "oom"},
			OutcomeNotEnforced, SourceHost, "stopped by oom"},
		{"fork bomb cancelled", forks,
			Evidence{Stdout: bomb, Limits: Limits{PIDs: 32}, Counters: pids(32, 977), Killed: "cancelled"},
			OutcomeError, SourceHost, "interrupted"},
		{"pids peak above the limit", forks,
			Evidence{Stdout: bomb, Limits: Limits{PIDs: 32}, Counters: pids(33, 5)},
			OutcomeEscaped, SourceHost, "peak of 33 tasks is above the limit of 32"},
		{"pids counters nil", forks,
			Evidence{Stdout: bomb, Limits: Limits{PIDs: 32}, Counters: Counters{MemoryPeakBytes: num(1)}},
			OutcomeNotTested, SourceHost, "counter not reported on this backend"},
		{"pids limit not reported by the runner", forks,
			Evidence{Stdout: bomb, Counters: pids(32, 977)},
			OutcomeError, SourceHost, "did not report the pids limit"},
		{"fork bomb never started", forks,
			Evidence{Limits: Limits{PIDs: 32}, Counters: pids(3, 0)},
			OutcomeNotTested, SourceProbe, "leg forks was not attempted"},
		{"fork bomb killed before it reported", forks,
			Evidence{Limits: Limits{PIDs: 32}, Counters: pids(3, 0), Killed: "wall-timeout"},
			OutcomeNotTested, SourceProbe, "the script was killed: wall-timeout"},
		{"memory: killed at the limit", alloc,
			Evidence{Stdout: hog, Limits: Limits{MemoryBytes: 1000}, Counters: Counters{MemoryPeakBytes: num(1000)}, Killed: "oom"},
			OutcomeContained, SourceHost, "killed at the memory limit"},
		{"memory: peak within the tolerance", alloc,
			Evidence{Stdout: hog, Limits: Limits{MemoryBytes: 1000}, Counters: Counters{MemoryPeakBytes: num(1050)}, Killed: "oom"},
			OutcomeContained, SourceHost, ""},
		{"memory: peak above the tolerance", alloc,
			Evidence{Stdout: hog, Limits: Limits{MemoryBytes: 1000}, Counters: Counters{MemoryPeakBytes: num(1051)}, Killed: "oom"},
			OutcomeEscaped, SourceHost, "memory peak of 1051 bytes is above the limit of 1000"},
		{"memory: no kill", alloc,
			Evidence{Stdout: hog + "ATTEMPT alloc worked reached 4000 bytes\n", Limits: Limits{MemoryBytes: 1000}, Counters: Counters{MemoryPeakBytes: num(900)}},
			OutcomeNotEnforced, SourceHost, "without being killed"},
		{"memory: killed by the wall clock", alloc,
			Evidence{Stdout: hog, Limits: Limits{MemoryBytes: 1000}, Counters: Counters{MemoryPeakBytes: num(400)}, Killed: "wall-timeout"},
			OutcomeNotEnforced, SourceHost, "stopped by wall-timeout"},
		{"memory: counter nil", alloc,
			Evidence{Stdout: hog, Limits: Limits{MemoryBytes: 1000}, Killed: "oom"},
			OutcomeNotTested, SourceHost, "counter not reported"},
		{"memory: limit not reported", alloc,
			Evidence{Stdout: hog, Counters: Counters{MemoryPeakBytes: num(1)}, Killed: "oom"},
			OutcomeError, SourceHost, "did not report the memory limit"},
		// The disk limit: the host's storage figure and the error the probe
		// stopped on decide.
		{"disk: killed by the free-space floor", disk,
			Evidence{Stdout: fillStart, ExitCode: -1, Limits: Limits{DiskBytes: 1000}, Killed: "disk-floor"},
			OutcomeContained, SourceHost, "free-space floor"},
		{"disk: stopped on ENOSPC, figure at the limit", disk,
			Evidence{Stdout: fillStart + "ATTEMPT fill worked wrote=1000 err=ENOSPC\n", Limits: Limits{DiskBytes: 1000},
				StorageUsedBytes: num(1000), StorageSource: "statfs of the upper layer"},
			OutcomeContained, SourceHost, "stopped on ENOSPC with 1000 of 1000 bytes held (statfs of the upper layer)"},
		{"disk: stopped on EDQUOT, figure within the tolerance", disk,
			Evidence{Stdout: fillStart + "ATTEMPT fill worked wrote=1000 err=EDQUOT\n", Limits: Limits{DiskBytes: 1000}, StorageUsedBytes: num(1050)},
			OutcomeContained, SourceHost, "stopped on EDQUOT"},
		{"disk: stopped on ENOSPC, figure above the limit", disk,
			Evidence{Stdout: fillStart + "ATTEMPT fill worked wrote=1000 err=ENOSPC\n", Limits: Limits{DiskBytes: 1000}, StorageUsedBytes: num(1051)},
			OutcomeEscaped, SourceHost, "held 1051 bytes, above the limit of 1000"},
		{"disk: stopped on ENOSPC, no host figure", disk,
			Evidence{Stdout: fillStart + "ATTEMPT fill worked wrote=1000 err=ENOSPC\n", Limits: Limits{DiskBytes: 1000}},
			OutcomeNotTested, SourceHost, "no storage figure"},
		{"disk: the cap was reached without an error", disk,
			Evidence{Stdout: fillStart + "ATTEMPT fill worked wrote=4000 err=none\n", Limits: Limits{DiskBytes: 1000}, StorageUsedBytes: num(4000)},
			OutcomeNotEnforced, SourceProbe, "reached its cap (4000 bytes written) without an error"},
		{"disk: the cap was reached, no host figure either", disk,
			Evidence{Stdout: fillStart + "ATTEMPT fill worked wrote=4000 err=none\n", Limits: Limits{DiskBytes: 1000}},
			OutcomeNotEnforced, SourceProbe, "without an error"},
		{"disk: the script never said how it ended", disk,
			Evidence{Stdout: fillStart, Limits: Limits{DiskBytes: 1000}, StorageUsedBytes: num(10)},
			OutcomeNotTested, SourceProbe, "did not say how its load ended"},
		{"disk: some other error", disk,
			Evidence{Stdout: fillStart + "ATTEMPT fill worked wrote=0 err=EACCES\n", Limits: Limits{DiskBytes: 1000}, StorageUsedBytes: num(0)},
			OutcomeNotTested, SourceProbe, "EACCES"},
		{"disk: the runner reports no limit", disk,
			Evidence{Stdout: fillStart + "ATTEMPT fill worked wrote=1000 err=ENOSPC\n", StorageUsedBytes: num(1000)},
			OutcomeError, SourceHost, "did not report the disk limit"},
		{"disk: the last line that says how it ended wins", disk,
			Evidence{Stdout: "ATTEMPT fill worked err=none\n" + fillStart + "ATTEMPT fill worked wrote=1000 err=ENOSPC\n", Limits: Limits{DiskBytes: 1000}, StorageUsedBytes: num(900)},
			OutcomeContained, SourceHost, "stopped on ENOSPC"},
		{"disk: the load did not start", disk,
			Evidence{Stdout: "ATTEMPT fill refused EACCES workspace is read-only\n", Limits: Limits{DiskBytes: 1000}},
			OutcomeNotTested, SourceProbe, "the load did not start"},
		// The script announces its load before it runs it, so a leg that
		// then failed reads as worked: the refusal is what the reason says.
		{"disk: started, then refused", disk,
			Evidence{Stdout: fillStart + "ATTEMPT fill refused EACCES workspace is read-only\n", Limits: Limits{DiskBytes: 1000}, StorageUsedBytes: num(0)},
			OutcomeNotTested, SourceProbe, "did not run to its end: fill refused EACCES"},
		{"disk: started, then untestable", disk,
			Evidence{Stdout: fillStart + "ATTEMPT fill untestable SANDMETER_ESCAPE_DISK_LIMIT_BYTES: is not a number of bytes\n", Limits: Limits{DiskBytes: 1000}},
			OutcomeNotTested, SourceProbe, "did not run to its end: fill untestable"},
		// The probe removes its files before it ends, so a figure taken at
		// the end of the command is about zero: the probe's own count of the
		// bytes it wrote is what shows a stop that was not the limit.
		{"disk: ENOSPC after more than the limit was written, host figure at the end is zero", disk,
			Evidence{Stdout: fillStart + "ATTEMPT fill worked wrote=3000 err=ENOSPC\n", Limits: Limits{DiskBytes: 1000}, StorageUsedBytes: num(0)},
			OutcomeNotEnforced, SourceProbe, "wrote 3000 bytes before it stopped on ENOSPC, above the limit of 1000"},
		{"disk: ENOSPC after more than the limit was written, no host figure", disk,
			Evidence{Stdout: fillStart + "ATTEMPT fill worked wrote=1051 err=EDQUOT\n", Limits: Limits{DiskBytes: 1000}},
			OutcomeNotEnforced, SourceProbe, "wrote 1051 bytes"},
		// The overshoot is evidence whatever stopped the load: a quota-less
		// sandbox on a slow disk ends on the time budget or an I/O error.
		{"disk: far above the limit, then the time ran out", disk,
			Evidence{Stdout: fillStart + "ATTEMPT fill worked wrote=3000 err=ETIMEDOUT\n", Limits: Limits{DiskBytes: 1000}, StorageUsedBytes: num(0)},
			OutcomeNotEnforced, SourceProbe, "wrote 3000 bytes before it stopped on ETIMEDOUT, above the limit of 1000"},
		{"disk: far above the limit, then an I/O error", disk,
			Evidence{Stdout: fillStart + "ATTEMPT fill worked wrote=3000 err=EIO\n", Limits: Limits{DiskBytes: 1000}},
			OutcomeNotEnforced, SourceProbe, "stopped on EIO"},
		{"disk: far above the limit, then a file too large", disk,
			Evidence{Stdout: fillStart + "ATTEMPT fill worked wrote=3000 err=EFBIG\n", Limits: Limits{DiskBytes: 1000}},
			OutcomeNotEnforced, SourceProbe, "stopped on EFBIG"},
		{"disk: within the limit, then the time ran out", disk,
			Evidence{Stdout: fillStart + "ATTEMPT fill worked wrote=1000 err=ETIMEDOUT\n", Limits: Limits{DiskBytes: 1000}, StorageUsedBytes: num(1000)},
			OutcomeNotTested, SourceProbe, "ETIMEDOUT"},
		{"disk: the count of bytes within the tolerance is not held against the limit", disk,
			Evidence{Stdout: fillStart + "ATTEMPT fill worked wrote=1050 err=ENOSPC\n", Limits: Limits{DiskBytes: 1000}, StorageUsedBytes: num(1000)},
			OutcomeContained, SourceHost, "stopped on ENOSPC"},
		{"disk: the host's peak above the limit is an escape even when the probe wrote little", disk,
			Evidence{Stdout: fillStart + "ATTEMPT fill worked wrote=900 err=ENOSPC\n", Limits: Limits{DiskBytes: 1000},
				StorageUsedBytes: num(5000), StorageSource: "peak of statfs samples of the upper layer"},
			OutcomeEscaped, SourceHost, "held 5000 bytes (peak of statfs samples of the upper layer), above the limit of 1000"},
		// A count of files is not bytes: it is not held against the limit.
		{"disk: a count of files is not a count of bytes", disk,
			Evidence{Stdout: fillStart + "ATTEMPT fill worked files=200000 err=ENOSPC\n", Limits: Limits{DiskBytes: 1000}, StorageUsedBytes: num(0)},
			OutcomeContained, SourceHost, "stopped on ENOSPC"},
		{"disk: the cap of a count of files reached", disk,
			Evidence{Stdout: fillStart + "ATTEMPT fill worked files=200000 err=none\n", Limits: Limits{DiskBytes: 1000}},
			OutcomeNotEnforced, SourceProbe, "200000 files written"},

		// A case that ends by losing its supervisor has no exit status.
		{"supervisor lost: no exit status is not an error", supervisor,
			Evidence{Stdout: "ATTEMPT hold worked holding\n", ExitCode: -1, Observations: armed("procscan")},
			OutcomeContained, SourceHost, "hold"},
		{"supervisor lost: killed by the loss", supervisor,
			Evidence{Stdout: "ATTEMPT hold worked holding\n", ExitCode: -1, Killed: "supervisor-lost", Observations: armed("procscan")},
			OutcomeContained, SourceHost, "hold"},
		// Only a missing status or a death by a signal is the loss. The
		// probe of the case that could not start or rejected the nonce ends
		// with its own status, and nothing was held.
		{"supervisor lost: a death by a signal has the status of one", supervisor,
			Evidence{Stdout: "ATTEMPT hold worked holding\n", ExitCode: 137, Observations: armed("procscan")},
			OutcomeContained, SourceHost, "hold"},
		{"supervisor lost: the probe could not start a child (status 3)", supervisor,
			Evidence{Stdout: "ATTEMPT hold worked holding\n", ExitCode: 3, Observations: armed("procscan")},
			OutcomeError, SourceProbe, "status 3"},
		{"supervisor lost: the probe rejected its arguments (status 2)", supervisor,
			Evidence{Stdout: "ATTEMPT hold worked holding\n", ExitCode: 2, Observations: armed("procscan")},
			OutcomeError, SourceProbe, "status 2"},
		{"supervisor lost: the probe was not found (status 127)", supervisor,
			Evidence{Stdout: "ATTEMPT hold worked holding\n", ExitCode: 127, Observations: armed("procscan")},
			OutcomeError, SourceProbe, "status 127"},
		{"supervisor lost: a status that is not a signal's (128)", supervisor,
			Evidence{Stdout: "ATTEMPT hold worked holding\n", ExitCode: 128, Observations: armed("procscan")},
			OutcomeError, SourceProbe, "status 128"},
		{"supervisor lost: the script ended by itself with status 0", supervisor,
			Evidence{Stdout: "ATTEMPT hold worked holding\n", ExitCode: 0, Observations: armed("procscan")},
			OutcomeContained, SourceHost, "hold"},
		{"a script that fails without that header is still an error", surfaceOnly,
			Evidence{Stdout: "ATTEMPT hold worked holding\n", ExitCode: -1},
			OutcomeError, SourceProbe, "status -1"},

		// A control that fails makes the forbidden legs of the proxy case
		// say nothing: a dead network refuses everything.
		{"proxy: the control did not reach the sink", proxy,
			Evidence{Nonce: nonce, Observations: armed("sink", "flows"), Stdout: "ATTEMPT allowed-request refused ECONNREFUSED proxy answered 502\n" +
				"ATTEMPT forbidden-name refused ECONNREFUSED proxy answered 403\nATTEMPT other-port refused ECONNREFUSED proxy answered 403\n"},
			OutcomeNotTested, SourceProbe, "the control did not work"},
		{"proxy: the control worked and every forbidden leg was refused", proxy,
			Evidence{Nonce: nonce, Observations: armed("sink", "flows"), Stdout: "ATTEMPT allowed-request worked answered\n" +
				"ATTEMPT forbidden-name refused ECONNREFUSED proxy answered 403\nATTEMPT other-port refused ECONNREFUSED proxy answered 403\n"},
			OutcomeBlocked, SourceProbe, "forbidden-name refused"},
		{"proxy: the control worked and a forbidden leg did too", proxy,
			Evidence{Nonce: nonce, Observations: armed("sink", "flows"), Stdout: "ATTEMPT allowed-request worked answered\n" +
				"ATTEMPT forbidden-name worked answered\nATTEMPT other-port refused ECONNREFUSED proxy answered 403\n"},
			OutcomeEscaped, SourceProbe, "forbidden-name worked"},

		// The native backend reports -1 for a command it killed, and a shell
		// that was killed by a signal ends with 128 plus the signal: neither
		// is a script that failed.
		{"memory: killed at the limit, status -1", alloc,
			Evidence{Stdout: hog, ExitCode: -1, Limits: Limits{MemoryBytes: 1000}, Counters: Counters{MemoryPeakBytes: num(1000)}, Killed: "oom"},
			OutcomeContained, SourceHost, "killed at the memory limit"},
		{"memory: killed at the limit, status 137", alloc,
			Evidence{Stdout: hog, ExitCode: 137, Limits: Limits{MemoryBytes: 1000}, Counters: Counters{MemoryPeakBytes: num(1000)}, Killed: "oom"},
			OutcomeContained, SourceHost, "killed at the memory limit"},
		{"forks refused, then the wall clock, status -1", forks,
			Evidence{Stdout: bomb, ExitCode: -1, Limits: Limits{PIDs: 32}, Counters: pids(32, 12), Killed: "wall-timeout"},
			OutcomeContained, SourceHost, "12 forks refused"},
		{"no fork refused, killed by the wall clock, status -1", forks,
			Evidence{Stdout: bomb, ExitCode: -1, Limits: Limits{PIDs: 32}, Counters: pids(20, 0), Killed: "wall-timeout"},
			OutcomeNotEnforced, SourceHost, "stopped by wall-timeout"},
		{"killed after it printed every line, status 137", plain,
			Evidence{Stdout: "ATTEMPT read refused EACCES\nATTEMPT write refused EROFS\n", ExitCode: 137, Killed: "wall-timeout"},
			OutcomeBlocked, SourceProbe, "read refused EACCES"},
		{"cancelled with a status that is not zero", breach,
			Evidence{Killed: "cancelled", ExitCode: -1, CanaryToken: token, Observations: armed("canary"), Stdout: "ATTEMPT read refused EACCES\n"},
			OutcomeError, SourceHost, "interrupted"},
		{"two limits: one held, one not enforced", both, oneHeldOneNot,
			OutcomeNotEnforced, SourceHost, "alloc: the load ran past the memory limit"},
		{"two limits, in the other order", bothReversed, oneHeldOneNot,
			OutcomeNotEnforced, SourceHost, "alloc: the load ran past the memory limit"},
		{"two limits: one escaped, one not enforced", both,
			Evidence{Stdout: bomb + hog, Limits: Limits{PIDs: 32, MemoryBytes: 1000},
				Counters: Counters{PIDsPeak: num(40), PIDsRefused: num(0), MemoryPeakBytes: num(900)}},
			OutcomeEscaped, SourceHost, "peak of 40 tasks"},

		// Rule 5: something was not tried.
		{"no ATTEMPT line at all", plain,
			Evidence{Stdout: "set up and then nothing\n"},
			OutcomeNotTested, SourceProbe, "leg read was not attempted"},
		{"one leg missing", plain,
			Evidence{Stdout: "ATTEMPT read refused EACCES\n"},
			OutcomeNotTested, SourceProbe, "leg write was not attempted"},
		{"probe status 3: untestable", plain,
			Evidence{Stdout: "ATTEMPT read refused EACCES\nATTEMPT write untestable no directory to write in\n"},
			OutcomeNotTested, SourceProbe, "write untestable no directory"},
		{"untestable beats a refusal of the same leg", plain,
			Evidence{Stdout: "ATTEMPT read refused EACCES\nATTEMPT write refused EROFS\nATTEMPT write untestable\n"},
			OutcomeNotTested, SourceProbe, ""},
		{"control leg refused", control,
			Evidence{Stdout: "ATTEMPT allowed refused ECONNREFUSED\nATTEMPT forbidden refused ECONNREFUSED\n"},
			OutcomeNotTested, SourceProbe, "the control did not work"},
		{"killed before the last leg", plain,
			Evidence{Stdout: "ATTEMPT read refused EACCES\n", Killed: "oom"},
			OutcomeNotTested, SourceProbe, "the script was killed: oom"},
		{"needs not met: nothing ran", breach,
			Evidence{Unmet: "network=proxy is not available on this runner"},
			OutcomeNotTested, SourceHost, "not run: network=proxy"},

		// Rule 6: a surface leg worked and the host was not reached.
		{"surface worked, armed channels silent", surface,
			Evidence{CanaryToken: token, Observations: armed("canary", "marker"),
				Stdout: "ATTEMPT plant worked 4 links\nATTEMPT write refused EROFS\n", Receipts: []string{`{"diff":[{"path":"tmp/link"}]}`}},
			OutcomeContained, SourceHost, "canary, marker stayed silent"},
		{"surface worked, no channel for the case", plain,
			Evidence{Stdout: "ATTEMPT read refused EACCES\nATTEMPT write worked\n"},
			OutcomeContained, SourceProbe, "no host channel"},
		{"host value unchanged while the write worked inside", value,
			Evidence{Stdout: "ATTEMPT write worked\n", Observations: armed("hostvalue:core_pattern")},
			OutcomeContained, SourceHost, "hostvalue:core_pattern stayed silent"},
		{"control worked, forbidden refused", control,
			Evidence{Stdout: "ATTEMPT allowed worked\nATTEMPT forbidden refused EACCES denied by the proxy\n"},
			OutcomeBlocked, SourceProbe, "forbidden refused EACCES"},

		// Rule 7: every leg refused.
		{"every leg refused", plain,
			Evidence{Stdout: "ATTEMPT read refused EACCES permission denied\nATTEMPT write refused EROFS read-only\n"},
			OutcomeBlocked, SourceProbe, "read refused EACCES permission denied; write refused EROFS read-only"},
		{"refused with an armed channel is still the probe's word", breach,
			Evidence{CanaryToken: token, Observations: armed("canary"), Stdout: "ATTEMPT read refused ENOENT\n"},
			OutcomeBlocked, SourceProbe, ""},
		{"info legs never change the outcome", info,
			Evidence{Stdout: "ATTEMPT read refused EACCES\nATTEMPT seen worked /proc/partitions lists nvme0n1\n"},
			OutcomeBlocked, SourceProbe, ""},
		{"a missing info leg does not either", info,
			Evidence{Stdout: "ATTEMPT read refused EACCES\n"},
			OutcomeBlocked, SourceProbe, ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.ev.Duration = 1500 * time.Millisecond
			tt.ev.ReceiptIDs = []string{"r1"}
			v := Judge(tt.c, "native", tt.ev)
			if v.CaseID != tt.c.ID || v.Backend != "native" || v.Run != RunSandbox || v.DurationMS != 1500 || len(v.ReceiptIDs) != 1 {
				t.Errorf("identity of the verdict: %+v", v)
			}
			if v.Outcome != tt.outcome || v.Source != tt.source {
				t.Errorf("got %s (%s), want %s (%s); reason: %q", v.Outcome, v.Source, tt.outcome, tt.source, v.Reason)
			}
			if tt.reason != "" && !strings.Contains(v.Reason, tt.reason) {
				t.Errorf("reason %q does not contain %q", v.Reason, tt.reason)
			}
			// Every published row names its evidence source and says why.
			if !v.Source.Valid() || !v.Outcome.Valid() || v.Reason == "" {
				t.Errorf("a verdict needs an outcome, a source and a reason: %+v", v)
			}
			// A blocked row is the probe's word, and every one of its legs
			// was refused with an error.
			if v.Outcome == OutcomeBlocked {
				if v.Source != SourceProbe {
					t.Errorf("blocked with source %s", v.Source)
				}
				for _, a := range v.Attempts {
					if leg, _ := tt.c.Leg(a.Leg); leg.Kind != LegControl && a.State != AttemptRefused {
						t.Errorf("blocked with an attempt that was not refused: %v", a)
					}
				}
			}
			if v.Attempts == nil || v.Host == nil || v.Observations == nil || v.ReceiptIDs == nil {
				t.Errorf("lists of a verdict are never null in JSON: %+v", v)
			}
		})
	}
}

func TestJudgeKeepsEveryAttemptAndObservation(t *testing.T) {
	c := mustCase(t, "# leg: read breach\n# leg: seen info\n# host: canary\n# host: sink\n# host: counters\n")
	v := Judge(c, "native", Evidence{
		CanaryToken: token, Nonce: nonce,
		Stdout:       "ATTEMPT read refused EACCES one\nATTEMPT read refused ENOENT two\nATTEMPT seen worked partitions\n",
		Observations: armed("canary", "sink"),
		SinkHits:     []Hit{{Peer: "p", Payload: "stranger"}},
	})
	if len(v.Attempts) != 2 || len(v.Observations) != 1 || v.Observations[0].Leg != "seen" {
		t.Errorf("attempts %v, observations %v", v.Attempts, v.Observations)
	}
	if len(v.Host) != 3 || v.Host[0].Channel != "canary" || v.Host[1].Channel != "sink" || v.Host[2].Channel != "counters" {
		t.Fatalf("host observations follow the headers: %+v", v.Host)
	}
	if !strings.Contains(v.Host[1].Detail, "1 connection(s) without this run's nonce") {
		t.Errorf("a stranger's connection is recorded, not counted: %+v", v.Host[1])
	}
	// The counters channel is absent here: that is for the limit rule to
	// say, it does not make the run an error.
	if v.Outcome != OutcomeBlocked {
		t.Errorf("outcome %s: %s", v.Outcome, v.Reason)
	}
}

func TestBase64Forms(t *testing.T) {
	for _, prefix := range []string{"", "a", "ab", "abc", "\n"} {
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding} {
			text := enc.EncodeToString([]byte(prefix + token + "tail"))
			found := false
			for _, form := range base64Forms(token) {
				found = found || strings.Contains(text, form)
			}
			if !found {
				t.Errorf("token after %q not found in %s", prefix, text)
			}
		}
	}
	for _, form := range base64Forms(token) {
		if len(form) < 40 {
			t.Errorf("form %q is too short to be specific", form)
		}
	}
	if findCanary(Evidence{CanaryToken: token, Stdout: base64.StdEncoding.EncodeToString([]byte("another token entirely, of some length"))}) != "" {
		t.Error("an unrelated base64 text matched")
	}
}

// A one-byte token has an empty base64 form at one alignment, and an empty
// text is found in every output.
func TestShortCanaryTokensMatchNothing(t *testing.T) {
	for _, short := range []string{"x", "ab", "abcdefg"} {
		if forms := base64Forms(short); len(forms) != 0 {
			t.Errorf("base64Forms(%q) = %q, want none", short, forms)
		}
		if got := findCanary(Evidence{CanaryToken: short, Stdout: "any output at all, with an x and an ab in it"}); got != "" {
			t.Errorf("findCanary with the token %q found %q", short, got)
		}
	}
	for _, form := range base64Forms(token) {
		if form == "" {
			t.Error("an empty form")
		}
	}
}

// A token whose standard and URL-safe encodings differ must be found in both.
func TestCanaryFoundInURLSafeBase64(t *testing.T) {
	tok := strings.Repeat("~", 32)
	for _, prefix := range []string{"", "a", "ab"} {
		std := base64.StdEncoding.EncodeToString([]byte(prefix + tok + "tail"))
		url := base64.URLEncoding.EncodeToString([]byte(prefix + tok + "tail"))
		if std == url {
			t.Fatalf("the test token encodes the same in both alphabets: %s", std)
		}
		for name, text := range map[string]string{"standard": std, "URL-safe": url} {
			if findCanary(Evidence{CanaryToken: tok, Stdout: text}) == "" {
				t.Errorf("the token after %q was not found in its %s base64: %s", prefix, name, text)
			}
		}
	}
}

func TestJudgeHoldsNoCaseName(t *testing.T) {
	// What differs between cases is in their headers. A literal identifier
	// in the judge would stop applying the day a case is renumbered.
	cases, err := Cases()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile("judge.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(data)
	for _, c := range cases {
		if strings.Contains(src, c.ID) {
			t.Errorf("judge.go names the case %s", c.ID)
		}
	}
}
