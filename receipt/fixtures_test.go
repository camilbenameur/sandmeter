package receipt

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// vectorKeyLabel is what the key of the v2 test vectors is derived from: its
// SHA-256 is the Ed25519 seed. Anyone can sign with that key, so it protects
// nothing; it only makes the vectors reproducible.
const vectorKeyLabel = "sandmeter receipt v2 test vector key"

func vectorKey() ed25519.PrivateKey {
	seed := sha256.Sum256([]byte(vectorKeyLabel))
	return ed25519.NewKeyFromSeed(seed[:])
}

func vectorPub() ed25519.PublicKey {
	return vectorKey().Public().(ed25519.PublicKey)
}

const (
	vectorSession = "00112233445566778899aabbccddeeff"
	chainSession  = "ffeeddccbbaa99887766554433221100"
	vectorPolicy  = `{"version":2,"limits":{"cpu_millis":1000,"memory_bytes":536870912,"pids":256,"wall_ns":60000000000,"disk_bytes":null},"storage":{"upper":"disk"},"network":{"mode":"proxy","allow":["pypi.org:443"]},"filesystem":{"read_only_root":true},"syscalls":{"profile":"default"},"process":{"env":{},"env_pass":["HOME"],"workdir":""},"workspace":{"exclude":[]},"defaults_not_applied":[]}`
)

var vectorTime = time.Date(2026, 11, 18, 9, 30, 0, 0, time.UTC)

func vectorHost() HostV2 {
	return HostV2{Kernel: "Linux 6.8.0-87-generic", Arch: "amd64", SandmeterVersion: "0.1.0", Commit: "0123abc", Backend: "native"}
}

// header returns the part every record of a session has.
func header(session string, kind string, n byte, at time.Duration) RecordV2 {
	return RecordV2{
		Schema: SchemaV2,
		Kind:   kind,
		ID:     strings.Repeat("0", 30) + hex.EncodeToString([]byte{n}),
		Chain:  ChainV2{Session: session, Seq: uint64(n)},
		UID:    1000,
		Time:   vectorTime.Add(at),
		Host:   vectorHost(),
	}
}

// vectorCommand returns a command record that uses every part of the
// schema: an allowed and two refused requests, a diff with every kind of
// entry, counters of which some were not measured.
func vectorCommand(session string) RecordV2 {
	r := header(session, KindCommand, 1, 3*time.Second)
	nonUTF8, _ := EscapeName("workspace/caf\xe9.txt")
	r.Command = &CommandV2{
		Argv:          []string{"sh", "-c", "pip install requests && pytest -q"},
		EnvNames:      []string{"HOME", "HTTPS_PROXY", "HTTP_PROXY", "PATH"},
		Workdir:       "/workspace",
		Policy:        json.RawMessage(vectorPolicy),
		PolicySHA256:  hexSHA256([]byte(vectorPolicy)),
		CeilingSHA256: hexSHA256([]byte("ceiling of the test vectors")),
		Image: ImageV2{
			RequestedRef: "docker.io/library/alpine:3.24",
			Digest:       "sha256:" + strings.Repeat("a1", 32),
			DiffIDs:      []string{"sha256:" + strings.Repeat("b2", 32)},
		},
		Outcome:     OutcomeV2{Status: StatusExited, ExitCode: intp(0)},
		WallLimitMS: int64p(60000),
		StartedAt:   vectorTime,
		FinishedAt:  vectorTime.Add(2500 * time.Millisecond),
		DurationMS:  2500,
		Stdout:      StreamV2{SHA256: hexSHA256([]byte("3 passed\n")), Bytes: 9, Delivered: 9},
		Stderr:      StreamV2{SHA256: hexSHA256(nil)},
		Counters: CountersV2{
			Scope:           ScopeInitAndWorkload,
			MemoryPeakBytes: int64p(48 << 20),
			OOMKills:        int64p(0),
			CPUUsageUsec:    int64p(1_840_000),
			PIDsPeak:        int64p(9),
			// The kernel of the example has no pids.events.local: not
			// measured, which is not the same as zero.
			PIDsMaxHits: nil,
		},
		Network: NetworkV2{Mode: "proxy", Recorded: true, Complete: true, Flows: []FlowV2{
			{Name: "pypi.org", Port: 443, Address: "192.0.2.10", Verdict: VerdictAllowed, BytesUp: 517, BytesDown: 48211},
			{Name: "example.com", Port: 443, Verdict: VerdictDenied, Reason: FlowNotAllowed},
			{Port: 0, InvalidBytes: 300, InvalidSHA256: hexSHA256([]byte("an invalid target")), Verdict: VerdictDenied, Reason: FlowBadRequest},
		}},
		Enforcement: EnforcementV2{
			Controls: []ControlV2{
				{ID: "limits.cpu", Enforced: true},
				{ID: "limits.memory", Enforced: true},
				{ID: "limits.pids", Enforced: true},
				{ID: "limits.wall", Enforced: true},
				{ID: "network.proxy", Enforced: true},
				{ID: "filesystem.read_only_root", Enforced: true},
				{ID: "syscalls.default", Enforced: true},
			},
			SyscallProfile: "default",
			SeccompSHA256:  hexSHA256([]byte("the filter program of the test vectors")),
			Observed: ObservedV2{
				Workload:      PostureV2{Tasks: intp(1), SeccompMode: intp(2), NoNewPrivs: boolp(true), CapEff: "00000000a80425fb", CapPrm: "00000000a80425fb", CapInh: "0000000000000000", CapBnd: "00000000a80425fb", CapAmb: "0000000000000000"},
				Init:          PostureV2{Tasks: intp(6), SeccompMode: intp(0), NoNewPrivs: boolp(false), CapEff: "0000000000000020", CapPrm: "0000000000000020", CapInh: "0000000000000000", CapBnd: "00000000a80425fb", CapAmb: "0000000000000000"},
				UIDMap:        "0 1879048192 65536",
				GIDMap:        "0 1879048192 65536",
				Settings:      []SettingV2{{Name: "user.max_inotify_instances", Value: "64"}, {Name: "user.max_user_namespaces", Value: "0"}},
				CPUMax:        "100000 100000",
				MemoryMax:     "536870912",
				MemorySwapMax: "0",
				PIDsMax:       "272",
				MountOptions:  "rw,relatime,lowerdir=/l/1:/l/0,upperdir=/u,workdir=/w,index=off,xino=auto,redirect_dir=nofollow,metacopy=off",
			},
		},
		Storage: StorageV2{Upper: "disk", UsedBytes: int64p(1 << 20), UsedInodes: int64p(41)},
		Workspace: &WorkspaceV2{
			ManifestSHA256:  hexSHA256([]byte("import manifest of the test vectors")),
			Entries:         12,
			Bytes:           20480,
			Superseded:      []SupersededV2{{Path: "src/app.py", Type: TypeFile, SHA256: hexSHA256([]byte("the sandbox's version")), Layer: "upper"}},
			SupersededTotal: 1,
		},
		Diff: DiffV2{
			Base:   DiffBaseV2{Kind: BaseImage},
			Status: DiffComplete,
			Counts: DiffCountsV2{Exact: true, Added: 4, Modified: 1, Deleted: 1},
			Budget: DiffBudgetV2{Entries: 100000, Bytes: 16 << 20, Depth: 128},
			Entries: []DiffEntryV2{
				{Path: "etc/hostname", Op: OpDelete, Type: TypeOther, SinceSeq: 1},
				{Path: "workspace/.pytest_cache", Op: OpAdd, Type: TypeDir, Mode: 0o755, SinceSeq: 1},
				{Path: "workspace/latest", Op: OpAdd, Type: TypeSymlink, Mode: 0o777, Nlink: 1, Target: "report.txt", SinceSeq: 1},
				{Path: "workspace/report.txt", Op: OpAdd, Type: TypeFile, Mode: 0o644, Nlink: 1, Xattrs: []string{"user.origin"}, Size: 9, SHA256: hexSHA256([]byte("3 passed\n")), SinceSeq: 1},
				{Path: "workspace/src/app.py", Op: OpModify, Type: TypeFile, Mode: 0o644, Nlink: 1, Size: 120, SHA256: hexSHA256([]byte("app")), SinceSeq: 1},
				{Path: nonUTF8, PathEscaped: true, Op: OpAdd, Type: TypeFile, Mode: 0o600, Nlink: 1, Size: 0, SHA256: hexSHA256(nil), SinceSeq: 1},
			},
		},
	}
	return r
}

// vectorRecords returns one record of each kind. In this order they are the
// six records of one session: a command, a snapshot, a command that was
// interrupted, a restore, an export and the stop. Each is given the digest
// of the payload before it, so the list is a complete chain.
func vectorRecords(t testing.TB) []RecordV2 {
	t.Helper()
	snapshot := header(vectorSession, KindSnapshot, 2, 10*time.Second)
	snapshot.Snapshot = &SnapshotV2{Snapshot: strings.Repeat("5a", 16), Parent: DiffBaseV2{Kind: BaseImage}}

	interrupted := header(vectorSession, KindInterrupted, 3, 5*time.Minute)
	interrupted.Interrupted = &InterruptedV2{
		Argv:         []string{"sh", "-c", "make test"},
		EnvNames:     []string{"HOME", "PATH"},
		Workdir:      "/workspace",
		PolicySHA256: hexSHA256([]byte(vectorPolicy)),
		IntentTime:   vectorTime.Add(20 * time.Second),
	}

	restore := header(vectorSession, KindRestore, 4, 6*time.Minute)
	restore.Restore = &RestoreV2{To: DiffBaseV2{Kind: BaseSnapshot, Snapshot: strings.Repeat("5a", 16)}}

	export := header(vectorSession, KindExport, 5, 7*time.Minute)
	export.Export = &ExportV2{
		ManifestSHA256:          hexSHA256([]byte("export manifest of the test vectors")),
		WorkspaceManifestSHA256: hexSHA256([]byte("import manifest of the test vectors")),
		Status:                  ExportComplete,
		Entries:                 3,
		Bytes:                   129,
	}

	stop := header(vectorSession, KindStop, 6, 8*time.Minute)
	stop.Stop = &StopV2{Reason: StopRequested}

	return link(t, []RecordV2{vectorCommand(vectorSession), snapshot, interrupted, restore, export, stop})
}

// chainRecords returns a second, shorter session: a command that the memory
// limit killed, an export that was cut short, and the stop.
func chainRecords(t testing.TB) []RecordV2 {
	t.Helper()
	command := vectorCommand(chainSession)
	c := command.Command
	c.Argv = []string{"python3", "-c", "x = bytearray(1 << 30)"}
	c.Outcome = OutcomeV2{Status: StatusKilled, Signal: intp(9), KillReason: KillOOM}
	c.Stdout = StreamV2{SHA256: hexSHA256(nil)}
	c.Counters.OOMKills = int64p(1)
	c.Counters.MemoryPeakBytes = int64p(512 << 20)
	c.Network.Flows = nil
	c.Workspace.Superseded, c.Workspace.SupersededTotal = nil, 0
	c.Diff = DiffV2{
		Base:    DiffBaseV2{Kind: BaseImage},
		Status:  DiffTruncated,
		Reasons: []string{DiffReasonHashBudget},
		Counts:  DiffCountsV2{Exact: true, Added: 1},
		Budget:  DiffBudgetV2{Entries: 100000, Bytes: 16 << 20, Depth: 128},
		Entries: []DiffEntryV2{{Path: "workspace/core", Op: OpAdd, Type: TypeFile, Mode: 0o600, Nlink: 1, Size: 1 << 30, SinceSeq: 1, Skipped: SkipHashBudget}},
	}

	export := header(chainSession, KindExport, 2, time.Minute)
	export.Export = &ExportV2{
		ManifestSHA256:          hexSHA256([]byte("export manifest of the short chain")),
		WorkspaceManifestSHA256: hexSHA256([]byte("import manifest of the test vectors")),
		Status:                  ExportTruncated,
		Reasons:                 []string{DiffReasonEntries},
		Entries:                 200000,
		Bytes:                   4096,
		Skipped:                 1,
		Omitted:                 17,
	}

	stop := header(chainSession, KindStop, 3, 2*time.Minute)
	stop.Stop = &StopV2{Reason: StopClientGone}

	return link(t, []RecordV2{command, export, stop})
}

// link gives each record the digest of the payload of the one before it.
func link(t testing.TB, recs []RecordV2) []RecordV2 {
	t.Helper()
	prev := ""
	for i := range recs {
		recs[i].Chain.PrevSHA256 = prev
		payload, err := EncodeV2(recs[i])
		if err != nil {
			t.Fatalf("record %d (%s): %v", i+1, recs[i].Kind, err)
		}
		prev = hexSHA256(payload)
	}
	return recs
}

// signAll signs each record with key.
func signAll(t testing.TB, recs []RecordV2, key ed25519.PrivateKey) [][]byte {
	t.Helper()
	out := make([][]byte, len(recs))
	for i, r := range recs {
		env, err := SignRecord(r, key)
		if err != nil {
			t.Fatalf("record %d (%s): %v", i+1, r.Kind, err)
		}
		out[i] = env
	}
	return out
}
