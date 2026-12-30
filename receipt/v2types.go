package receipt

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// This file declares schema "sandmeter.receipt/v2": the wire structs, the
// bounds of the lists they hold and, at the end, the rules for writing down a
// name that a program in a sandbox chose. Nothing here decides how a record
// is produced, signed or verified.
//
// Every struct here is owned by this package. None is an alias of a type the
// engine or a backend works with, so that a change over there cannot change a
// signed byte.
//
// Schema v2 is under the rule the package comment states: no field is added
// to these structs, none is removed, renamed, re-tagged or given another
// type. A change of any kind is schema v3, in a file of its own.
//
// # What a v2 receipt is
//
// A session is a chain of records. Each record is one DSSE envelope whose
// payload is the JSON encoding of a RecordV2. The first record of a session
// has sequence number 1; each later one carries the SHA-256 of the payload
// bytes of the record before it, exactly as they were signed. A record that
// is missing in the middle, reordered or replaced breaks the chain. A record
// missing at the end does not: a chain proves nothing about what came after
// its last record, and a session whose last record is not of kind "stop"
// may have lost its tail.
//
// There are six kinds of record:
//
//   - "command": a command ran, or was to run and the sandbox could not be
//     set up. One is written for every command for which a sandbox was
//     created, whatever failed afterwards.
//   - "snapshot" and "restore": the writable layer was frozen, or reset.
//   - "export": the changes of the workspace left the service as a change
//     set, whose manifest hash the record carries.
//   - "stop": the session ended in an orderly way.
//   - "interrupted": a command was about to start and no record of its end
//     exists, because the service died. The record is written at the next
//     start from the intent that was put on disk before the command began
//     (IntentV2), and it takes the sequence number the command would have
//     had.
//
// # Three values, never a zero that means "unknown"
//
// A measurement that could not be taken is null, and where a list could be
// incomplete a field says so. A verifier must treat null as "not measured"
// and must not read it as zero.
//
// # What only the service saw
//
// Every record states what the root side observed. Nothing a client reports
// about itself (that it applied a change set, for instance) is ever signed
// here.

// SchemaV2 is the value of RecordV2.Schema.
const SchemaV2 = "sandmeter.receipt/v2"

// IntentSchemaV2 is the value of IntentV2.Schema.
const IntentSchemaV2 = "sandmeter.intent/v2"

// Record kinds, the values of RecordV2.Kind.
const (
	KindCommand     = "command"
	KindSnapshot    = "snapshot"
	KindRestore     = "restore"
	KindExport      = "export"
	KindStop        = "stop"
	KindInterrupted = "interrupted"
)

// Statuses of a command, the values of OutcomeV2.Status.
const (
	// StatusExited: the command ran and ended by itself. ExitCode is set.
	StatusExited = "exited"
	// StatusSignalled: a signal that the sandbox did not send ended the
	// command. Signal is set.
	StatusSignalled = "signalled"
	// StatusKilled: the sandbox ended the command. KillReason is set.
	StatusKilled = "killed"
	// StatusExecFailed: the sandbox was set up and the command could not be
	// started in it. ExitCode is 126 (found, cannot be executed) or 127 (not
	// found), and Error says why.
	StatusExecFailed = "exec-failed"
	// StatusSetupFailed: the sandbox could not be set up. No process of the
	// command existed. Error says why.
	StatusSetupFailed = "setup-failed"
)

// Reasons the sandbox ended a command, the values of OutcomeV2.KillReason.
const (
	// KillWallTimeout: the command ran longer than its time limit.
	KillWallTimeout = "wall-timeout"
	// KillOOM: the kernel killed the sandbox for exceeding its memory limit.
	KillOOM = "oom"
	// KillCancelled: the client cancelled the command, or went away.
	KillCancelled = "cancelled"
	// KillStopped: the session was stopped while the command ran.
	KillStopped = "stopped"
	// KillDiskFloor: free space on the state filesystem fell under the
	// operator's floor while the command ran.
	KillDiskFloor = "disk-floor"
	// KillSupervisorLost: the process that supervised the sandbox from the
	// host went away, and the sandbox ended itself.
	KillSupervisorLost = "supervisor-lost"
	// KillInitLost: the first process of the sandbox ended without reporting
	// how the command ended. What the command did before is unknown.
	KillInitLost = "init-lost"
)

// Scopes of the counters, the values of CountersV2.Scope: which processes the
// numbers cover besides the command itself.
const (
	ScopeWorkload           = "workload"
	ScopeInitAndWorkload    = "init+workload"
	ScopeRuntimeAndWorkload = "runtime+workload"
)

// Verdicts of a flow, the values of FlowV2.Verdict.
const (
	VerdictAllowed = "allowed"
	VerdictDenied  = "denied"
)

// Reasons of a denied or failed flow, the values of FlowV2.Reason. An allowed
// flow that completed has an empty reason.
const (
	// FlowNotAllowed: the name and port are not in the allow list. No name
	// was resolved and no connection was made.
	FlowNotAllowed = "not-allowed"
	// FlowSpecialAddress: the address about to be dialled is a loopback,
	// link-local, private, shared, reserved, multicast or metadata address,
	// one of the host's own, or one the operator denies.
	FlowSpecialAddress = "special-address"
	// FlowSNIMismatch: the TLS handshake inside the tunnel named another
	// server than the request did.
	FlowSNIMismatch = "sni-mismatch"
	// FlowNotTLS: the destination requires TLS and the first bytes of the
	// tunnel were not a TLS handshake.
	FlowNotTLS = "not-tls"
	// FlowBadRequest: the request was not one the proxy serves, or its
	// target is not a valid destination.
	FlowBadRequest = "bad-request"
	// FlowResolveFailed: the name is allowed and did not resolve.
	FlowResolveFailed = "resolve-failed"
	// FlowDialFailed: the name is allowed and the connection failed.
	FlowDialFailed = "dial-failed"
	// FlowLimit: a bound of the proxy was reached (concurrent tunnels,
	// header size, a timeout).
	FlowLimit = "limit"
)

// Operations, types and statuses of a diff.
const (
	OpAdd    = "add"
	OpModify = "modify"
	OpDelete = "delete"
	OpOpaque = "opaque"

	TypeFile    = "file"
	TypeDir     = "dir"
	TypeSymlink = "symlink"
	TypeOther   = "other"

	// TypeWhiteout and TypeOpaque only occur in SupersededV2: a deletion, or
	// an "everything below is gone" mark, that the session had written and
	// that was dropped.
	TypeWhiteout = "whiteout"
	TypeOpaque   = "opaque"

	// DiffComplete: every change is listed.
	DiffComplete = "complete"
	// DiffTruncated: a budget was reached. Reasons names each one. The list
	// of entries is cut short, or holds entries without a content hash.
	DiffTruncated = "truncated"
	// DiffError: the diff could not be computed. Error says why.
	DiffError = "error"

	// ExportComplete: the manifest of the change set lists every path the
	// session changed under the project directory.
	ExportComplete = "complete"
	// ExportTruncated: it does not. Reasons names what cut it short and
	// Omitted counts what is known to be missing from it.
	ExportTruncated = "truncated"

	// BaseImage: the diff is relative to the image and the imported
	// workspace.
	BaseImage = "image"
	// BaseSnapshot: the diff is relative to a snapshot of the session.
	BaseSnapshot = "snapshot"
)

// Budgets a diff can reach, the values of DiffV2.Reasons.
const (
	// DiffReasonEntries: more changed paths than the budget lists.
	DiffReasonEntries = "entries"
	// DiffReasonBytes: the encoded list reached its size budget.
	DiffReasonBytes = "bytes"
	// DiffReasonDepth: a directory deeper than the budget was not entered.
	DiffReasonDepth = "depth"
	// DiffReasonPath: a path longer than the budget was not entered.
	DiffReasonPath = "path"
	// DiffReasonHashBudget: the bytes hashed reached their budget; later
	// files are listed without a content hash.
	DiffReasonHashBudget = "hash-budget"
	// DiffReasonScan: the number of directory entries read reached its
	// bound. The walk stopped: the counts are lower bounds.
	DiffReasonScan = "scan"
	// DiffReasonCancelled: the walk ran out of time. The counts are lower
	// bounds.
	DiffReasonCancelled = "cancelled"
)

// Reasons an entry is listed without its content, the values of
// DiffEntryV2.Skipped.
const (
	// SkipUnreadable: the file could not be opened or read.
	SkipUnreadable = "unreadable"
	// SkipTooLarge: the file is larger than the bound on one hashed file.
	SkipTooLarge = "too_large"
	// SkipHashBudget: the budget of hashed bytes was spent before this file.
	SkipHashBudget = "hash_budget"
	// SkipTooDeep: a directory deeper than the budget. It was not entered,
	// and what it holds is not listed.
	SkipTooDeep = "too_deep"
	// SkipPathTooLong: a path longer than the budget. If it is a directory
	// it was not entered.
	SkipPathTooLong = "path_too_long"
)

// Bounds of the list of superseded paths that one record carries
// (WorkspaceV2.Superseded). A list beyond either is cut and says so.
const (
	// MaxSupersededEntries is the largest number of entries listed.
	MaxSupersededEntries = 10_000
	// MaxSupersededBytes is the largest size of the list once encoded. It
	// counts the marshalled list from the opening [ to the closing ],
	// inclusive.
	MaxSupersededBytes = 4 << 20
)

// MaxXattrNames is the largest number of attribute names one diff entry
// lists (DiffEntryV2.Xattrs).
const MaxXattrNames = 64

// Reasons a session ended, the values of StopV2.Reason.
const (
	// StopRequested: the client asked for it.
	StopRequested = "requested"
	// StopClientGone: the client's connection closed.
	StopClientGone = "client-gone"
	// StopShutdown: the service was told to stop.
	StopShutdown = "shutdown"
	// StopServiceLost: the process that held the session died. The record
	// was written by a later start of the service, which found the session
	// without an owner.
	StopServiceLost = "service-lost"
	// StopError: the session could not go on. Error says why.
	StopError = "error"
)

// RecordV2 is the signed payload of one record of schema v2. Exactly one of
// the six blocks is present: the one Kind names.
type RecordV2 struct {
	// Schema is SchemaV2.
	Schema string `json:"schema"`
	// Kind is one of the Kind constants.
	Kind string `json:"kind"`
	// ID is 32 hexadecimal digits chosen at random for this record.
	ID string `json:"id"`
	// Chain places the record in its session.
	Chain ChainV2 `json:"chain"`
	// UID is the user the session belongs to: the uid of the process at the
	// other end of the service's socket, as the kernel reported it, or 0 when
	// root ran the command without the service.
	UID uint32 `json:"uid"`
	// Time is the host clock, in UTC, when the record was built. It is the
	// host's word and nothing checks it.
	Time time.Time `json:"time"`
	Host HostV2    `json:"host"`

	Command     *CommandV2     `json:"command,omitempty"`
	Snapshot    *SnapshotV2    `json:"snapshot,omitempty"`
	Restore     *RestoreV2     `json:"restore,omitempty"`
	Export      *ExportV2      `json:"export,omitempty"`
	Stop        *StopV2        `json:"stop,omitempty"`
	Interrupted *InterruptedV2 `json:"interrupted,omitempty"`
}

// ChainV2 links a record to the one before it in the same session.
type ChainV2 struct {
	// Session is the session identifier: 32 lower-case hexadecimal digits.
	Session string `json:"session"`
	// Seq is the position of the record in the session, starting at 1 and
	// growing by one with every record of any kind.
	Seq uint64 `json:"seq"`
	// PrevSHA256 is the lower-case hexadecimal SHA-256 of the payload bytes
	// of record Seq-1 as they were signed. It is empty when Seq is 1.
	PrevSHA256 string `json:"prev_sha256"`
}

// HostV2 describes the machine and the software that wrote the record.
type HostV2 struct {
	// Kernel is the system name and release, such as "Linux 6.8.0-generic".
	Kernel string `json:"kernel"`
	// Arch is the architecture of the binaries, such as "amd64".
	Arch string `json:"arch"`
	// SandmeterVersion and Commit identify the build of the root side.
	SandmeterVersion string `json:"sandmeter_version"`
	Commit           string `json:"commit"`
	// Backend is "native" or "gvisor". BackendVersion is the release of the
	// external runtime a backend wraps, and empty for the native backend.
	Backend        string `json:"backend"`
	BackendVersion string `json:"backend_version"`
}

// CommandV2 is the block of a "command" record.
type CommandV2 struct {
	// Argv is the command, verbatim. Every element is valid UTF-8 without a
	// NUL byte: the service refuses anything else before it runs.
	Argv []string `json:"argv"`
	// EnvNames lists the names of the environment variables the command was
	// given, sorted. Values are never recorded.
	EnvNames []string `json:"env_names"`
	// Workdir is the working directory of the command inside the sandbox.
	Workdir string `json:"workdir"`

	// Policy is the policy in force, as the canonical bytes of its resolved
	// form. PolicySHA256 is the lower-case hexadecimal SHA-256 of those bytes
	// as they stand here: a verifier hashes the bytes of this field and
	// never encodes a decoded policy again.
	Policy       json.RawMessage `json:"policy"`
	PolicySHA256 string          `json:"policy_sha256"`
	// CeilingSHA256 identifies the operator ceiling the policy was checked
	// against.
	CeilingSHA256 string `json:"ceiling_sha256"`

	Image   ImageV2   `json:"image"`
	Outcome OutcomeV2 `json:"outcome"`

	// WallLimitMS is the longest this command was allowed to run, in
	// milliseconds: the limit of the policy, or a shorter one the client
	// asked for with the command. Null when the policy sets no limit and the
	// client asked for none. A limit that is not a whole number of
	// milliseconds is rounded up: a limit that was in force is never
	// recorded as 0.
	WallLimitMS *int64 `json:"wall_limit_ms"`
	// StartedAt and FinishedAt are host clock readings in UTC, taken around
	// the command. DurationMS is measured separately, on a monotonic clock.
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
	DurationMS int64     `json:"duration_ms"`

	Stdout StreamV2 `json:"stdout"`
	Stderr StreamV2 `json:"stderr"`

	Counters    CountersV2    `json:"counters"`
	Network     NetworkV2     `json:"network"`
	Enforcement EnforcementV2 `json:"enforcement"`
	Storage     StorageV2     `json:"storage"`
	// Workspace is null when the session has no imported project.
	Workspace *WorkspaceV2 `json:"workspace"`
	Diff      DiffV2       `json:"diff"`

	// Errors lists what failed on the host while the command was torn down
	// and this record was built: a counter that could not be read, a mount
	// that would not go away. It is empty, never null, when nothing did. The
	// parts of the record such a failure affects say so themselves.
	Errors []string `json:"errors"`
}

// ImageV2 names the root filesystem image of the session.
type ImageV2 struct {
	// RequestedRef is the reference the session was started with.
	RequestedRef string `json:"requested_ref"`
	// Digest is the digest of the image manifest that was used.
	Digest string `json:"digest"`
	// DiffIDs are the digests of the uncompressed layers the root filesystem
	// was built from, bottom layer first, as the image configuration lists
	// them. It is empty, never null, when the service does not know them.
	DiffIDs []string `json:"diff_ids"`
}

// OutcomeV2 is how a command ended. Status decides which other fields are
// set; the others are null or empty.
type OutcomeV2 struct {
	// Status is one of the Status constants.
	Status string `json:"status"`
	// ExitCode is the exit status of the command, with StatusExited and
	// StatusExecFailed. Null otherwise.
	ExitCode *int `json:"exit_code"`
	// Signal is the number of the signal that ended the command, with
	// StatusSignalled, and with StatusKilled when a signal did the killing.
	// Null otherwise.
	Signal *int `json:"signal"`
	// KillReason is one of the Kill constants with StatusKilled, else empty.
	KillReason string `json:"kill_reason"`
	// Error is the reason of StatusExecFailed or StatusSetupFailed, else
	// empty.
	Error string `json:"error"`
}

// StreamV2 describes one output stream of a command.
type StreamV2 struct {
	// SHA256 is the lower-case hexadecimal SHA-256 of every byte the command
	// wrote to the stream, whether or not it was delivered.
	SHA256 string `json:"sha256"`
	// Bytes is the number of bytes the command wrote to the stream.
	Bytes int64 `json:"bytes"`
	// Delivered is the number of those bytes that were handed to the client.
	// It is less than Bytes when the client stopped reading.
	Delivered int64 `json:"delivered"`
}

// CountersV2 are resource counters of a command. Each is null when the
// kernel or the backend could not provide it.
type CountersV2 struct {
	// Scope is one of the Scope constants: what the numbers cover.
	Scope           string `json:"scope"`
	MemoryPeakBytes *int64 `json:"memory_peak_bytes"`
	OOMKills        *int64 `json:"oom_kills"`
	CPUUsageUsec    *int64 `json:"cpu_usage_usec"`
	PIDsPeak        *int64 `json:"pids_peak"`
	// PIDsMaxHits counts the forks the task limit refused.
	PIDsMaxHits *int64 `json:"pids_max_hits"`
	// Error says why counters are null when reading them failed. It is empty
	// when the kernel simply does not have them.
	Error string `json:"error"`
}

// NetworkV2 is what the command did on the network, as far as the host
// could see.
type NetworkV2 struct {
	// Mode is the network mode of the policy: "none" or "proxy".
	Mode string `json:"mode"`
	// Recorded is false when nothing recorded flows: with mode "none" there
	// is no proxy and nothing leaves the sandbox. Flows is then empty and
	// that emptiness is not evidence.
	Recorded bool `json:"recorded"`
	// Complete is true when every request the proxy received is in Flows.
	// It is false when the record of the proxy was cut short; Incomplete
	// then says why.
	Complete   bool   `json:"complete"`
	Incomplete string `json:"incomplete"`
	// Flows lists the requests the proxy received, allowed or not, in the
	// order they arrived. The list is the proxy's own account. A program
	// that does not use the proxy has no route out of the sandbox and
	// leaves no entry here.
	Flows []FlowV2 `json:"flows"`
}

// FlowV2 is one request to the egress proxy.
type FlowV2 struct {
	// Name is the host of the request in normalised form: a lower-case DNS
	// name or an IPv4 address. It is chosen by the program in the sandbox
	// and is data, not a statement of the service. It is empty when the
	// target of the request was not a valid destination; InvalidBytes and
	// InvalidSHA256 then describe what was sent, without repeating it.
	Name string `json:"name"`
	Port uint16 `json:"port"`
	// InvalidBytes is the length of a target that was not valid and
	// InvalidSHA256 its lower-case hexadecimal SHA-256; zero and empty
	// otherwise.
	InvalidBytes  int64  `json:"invalid_bytes"`
	InvalidSHA256 string `json:"invalid_sha256"`
	// Address is the address that was dialled, and empty when none was.
	Address string `json:"address"`
	// Verdict is VerdictAllowed or VerdictDenied.
	Verdict string `json:"verdict"`
	// Reason is one of the Flow constants, or empty.
	Reason string `json:"reason"`
	// BytesUp and BytesDown count the bytes relayed from and to the sandbox.
	BytesUp   int64 `json:"bytes_up"`
	BytesDown int64 `json:"bytes_down"`
}

// EnforcementV2 says what was in force around the command.
type EnforcementV2 struct {
	// Controls lists every control the policy in force required, with what
	// the host probe found for it before the session started. A session
	// starts only when each of them is enforced.
	//
	// After them it lists, as not enforced and with the reason, the control
	// behind every built-in default limit that was not applied because the
	// backend cannot enforce it on this host. The policy shows such a limit
	// as null and names its key under "defaults_not_applied"; this line is
	// what a reader who checks for a control finds. A limit that is null
	// because the policy asked for "unlimited" has no line here: nothing was
	// required and nothing was withheld.
	Controls []ControlV2 `json:"controls"`
	// SyscallProfile is the profile of the policy. SeccompSHA256 is the
	// lower-case hexadecimal SHA-256 of the filter program that was
	// installed for the command, when the backend built that program
	// itself.
	//
	// The digest is empty whenever there is no such program to hash: with
	// profile "off", where no filter is installed; on a backend that hands
	// the profile to an external runtime, which builds and installs a
	// program of its own that the service never sees (Host.Backend
	// "gvisor"); and for a command whose sandbox could not be set up as far
	// as the filter. Nothing stands in for it: the digest of the program
	// the backend would have built is not recorded, since that program did
	// not run. An empty digest means "not known", never "no filter was
	// needed": a gate that requires a digest, or one digest in particular,
	// fails on an empty one.
	SyscallProfile string `json:"syscall_profile"`
	SeccompSHA256  string `json:"seccomp_sha256"`
	// Observed holds what was read back from the kernel for this command.
	Observed ObservedV2 `json:"observed"`
}

// ControlV2 is the state of one control.
type ControlV2 struct {
	// ID names the control, such as "limits.memory" or "network.proxy".
	ID       string `json:"id"`
	Enforced bool   `json:"enforced"`
	// Reason says why the control is not enforced; empty when it is.
	Reason string `json:"reason"`
}

// ObservedV2 is what was in force around the command, as the host read it
// back from the kernel after setting it and before the command started. A
// field that could not be read is null, or empty for the fields that are
// copies of kernel text and for the lists. Nothing here is what the service
// intended: a value appears only if the kernel reported it.
type ObservedV2 struct {
	// Workload is the posture of the process that became the command, read
	// when everything was installed on it and before it executed the
	// command's program.
	Workload PostureV2 `json:"workload"`
	// Init is the posture of the first process of the sandbox, the small
	// supervising program of the backend that stays for the life of the
	// command. Every field of it is null on a backend that has no such
	// process on the host's kernel.
	Init PostureV2 `json:"init"`
	// UIDMap and GIDMap are the lines of /proc/<pid>/uid_map and gid_map of
	// the workload, fields separated by one space and lines by a newline.
	// They are empty on a backend whose workload is not a process of the
	// host's kernel: what such a backend was configured to map is not an
	// observation, and is not recorded as one.
	UIDMap string `json:"uid_map"`
	GIDMap string `json:"gid_map"`
	// Settings lists the kernel settings the backend wrote for the sandbox's
	// own user namespace, each read back through the descriptor it was
	// written through: the bound on nested user namespaces and the bounds on
	// kernel objects that are otherwise charged to the host's root. A setting
	// that is not in the list was not read back: a verifier that needs one
	// looks for its name and treats its absence as "not enforced". Sorted by
	// name; empty, never null.
	Settings []SettingV2 `json:"settings"`
	// The limits as read from the cgroup files of the session, verbatim and
	// trimmed. PIDsMax includes what the backend reserves for its own
	// processes inside the sandbox (see CountersV2.Scope).
	CPUMax        string `json:"cpu_max"`
	MemoryMax     string `json:"memory_max"`
	MemorySwapMax string `json:"memory_swap_max"`
	PIDsMax       string `json:"pids_max"`
	// MountOptions are the options of the root overlay as the kernel reports
	// them in mountinfo.
	MountOptions string `json:"mount_options"`
	// Runtime lists the host processes of the external runtime that ran the
	// command, with the ids they ran under on the host. It is empty, never
	// null, for the native backend, which wraps no runtime. On gVisor the
	// files a command writes can be owned by the sandbox's ids while these
	// processes are not: this list is what says which.
	Runtime []RuntimeProcessV2 `json:"runtime"`
}

// PostureV2 is the security posture of the tasks of one process, from
// /proc/<pid>/task/*/status. Tasks is how many were read; each other field
// holds a value only if every one of those tasks agreed on it.
type PostureV2 struct {
	Tasks *int `json:"tasks"`
	// SeccompMode is the Seccomp field: 2 with a filter, 0 without.
	SeccompMode *int `json:"seccomp_mode"`
	// NoNewPrivs is the NoNewPrivs field.
	NoNewPrivs *bool `json:"no_new_privs"`
	// The capability sets, as the hexadecimal masks of the same file.
	CapEff string `json:"cap_eff"`
	CapPrm string `json:"cap_prm"`
	CapInh string `json:"cap_inh"`
	CapBnd string `json:"cap_bnd"`
	CapAmb string `json:"cap_amb"`
}

// SettingV2 is one kernel setting as read back.
type SettingV2 struct {
	// Name is the name of the setting under /proc/sys with dots for slashes,
	// such as "user.max_user_namespaces" or "user.max_inotify_instances".
	Name string `json:"name"`
	// Value is what the kernel printed, trimmed.
	Value string `json:"value"`
}

// RuntimeProcessV2 is one host process of an external runtime.
type RuntimeProcessV2 struct {
	// Role says what the process is, in the runtime's own words: "sentry" or
	// "gofer" for gVisor.
	Role string `json:"role"`
	// UID and GID are the effective ids of the process on the host, from
	// /proc/<pid>/status. 0 is the host's root.
	UID uint32 `json:"uid"`
	GID uint32 `json:"gid"`
}

// StorageV2 describes the writable layer of the session after the command.
type StorageV2 struct {
	// Upper is the storage mode of the policy: "disk" or "tmpfs".
	Upper string `json:"upper"`
	// QuotaBytes and QuotaInodes are the hard quota of the layer. Null with
	// "disk", where there is none.
	QuotaBytes  *int64 `json:"quota_bytes"`
	QuotaInodes *int64 `json:"quota_inodes"`
	// UsedBytes and UsedInodes are what the layer holds. Null when it could
	// not be measured.
	UsedBytes  *int64 `json:"used_bytes"`
	UsedInodes *int64 `json:"used_inodes"`
}

// WorkspaceV2 describes the imported project the command saw.
type WorkspaceV2 struct {
	// ManifestSHA256 is the hash of the import manifest the service computed
	// from what it extracted: the project exactly as this command saw it.
	ManifestSHA256 string `json:"manifest_sha256"`
	// Entries and Bytes are the size of the import.
	Entries int64 `json:"entries"`
	Bytes   int64 `json:"bytes"`
	// Superseded lists what the session had written at a path that then
	// changed on the host, and that was dropped before this command so that
	// the host's version is the one it saw. It is empty, never null, when
	// nothing was. It is sorted by path as a diff is, then by layer,
	// strictly ascending: no two entries have the same path and layer.
	//
	// The list is bounded: at most MaxSupersededEntries entries, and at most
	// MaxSupersededBytes once encoded. A program in the sandbox can rewrite
	// every file of a large project and so make this list as long as the
	// project; it cannot make a record grow with it.
	Superseded []SupersededV2 `json:"superseded"`
	// SupersededTotal is the number of entries that were dropped, whatever
	// the list holds: it is exact.
	SupersededTotal int64 `json:"superseded_total"`
	// SupersededTruncated is true when the list was cut at one of its
	// bounds and so holds fewer entries than SupersededTotal. Every entry
	// was dropped all the same: the bound is on the account, not on the
	// rule that the host's version wins.
	SupersededTruncated bool `json:"superseded_truncated"`
}

// SupersededV2 is one path of the writable layer that was dropped in favour
// of the host's newer version. A list of them is sorted by path as a diff
// is, then by layer, strictly ascending.
type SupersededV2 struct {
	// Path is relative to the workspace. PathEscaped is set when the name is
	// not valid UTF-8; Path then holds its quoted form. As in a diff, the
	// pair of the two identifies the name.
	Path        string `json:"path"`
	PathEscaped bool   `json:"path_escaped"`
	// Type is one of the Type constants, TypeWhiteout and TypeOpaque
	// included.
	Type string `json:"type"`
	// SHA256 is the hash of the content that was dropped, for a regular file
	// that could be hashed, else empty.
	SHA256 string `json:"sha256"`
	// Layer says where the entry was: "upper" for the writable layer, or the
	// identifier of a snapshot.
	Layer string `json:"layer"`
}

// DiffV2 is the change set of the writable layer: everything the session
// wrote since Base, not only what the last command wrote. SinceSeq on each
// entry tells the two apart.
type DiffV2 struct {
	Base DiffBaseV2 `json:"base"`
	// Status is DiffComplete, DiffTruncated or DiffError.
	Status string `json:"status"`
	// Reasons lists the budgets that were reached, with DiffTruncated: the
	// DiffReason constants, each at most once, in the order they are
	// declared. Empty, never null, otherwise.
	Reasons []string `json:"reasons"`
	// Error says what failed, with DiffError; empty otherwise.
	Error string `json:"error"`
	// Counts include the entries a budget kept out of the list.
	Counts DiffCountsV2 `json:"counts"`
	Budget DiffBudgetV2 `json:"budget"`
	// Entries holds each changed name once, sorted: first the names that are
	// valid UTF-8 (PathEscaped false), in the order of the bytes of Path,
	// then the names that are not (PathEscaped true), in the order of the
	// bytes of their quoted form. A name is the pair of Path and
	// PathEscaped: the same text can be one name plain and another name
	// quoted, and the two are different entries. It is empty, never null,
	// when there is nothing to list.
	Entries []DiffEntryV2 `json:"entries"`
}

// DiffBaseV2 says what a diff is relative to.
type DiffBaseV2 struct {
	// Kind is BaseImage or BaseSnapshot.
	Kind string `json:"kind"`
	// Snapshot is the snapshot identifier with BaseSnapshot, else empty.
	Snapshot string `json:"snapshot"`
}

// DiffCountsV2 counts the changed paths by operation.
type DiffCountsV2 struct {
	// Exact is true when the whole writable layer was walked: the counts are
	// then the true numbers, whatever the list holds. It is false when the
	// walk itself stopped early (DiffReasonScan, DiffReasonCancelled,
	// DiffError) or did not enter a directory (DiffReasonDepth, or an entry of
	// type TypeDir with Skipped set that is not a delete): the counts are then
	// lower bounds.
	Exact    bool  `json:"exact"`
	Added    int64 `json:"added"`
	Modified int64 `json:"modified"`
	Deleted  int64 `json:"deleted"`
	Opaque   int64 `json:"opaque"`
}

// DiffBudgetV2 is the budget the diff was computed under.
type DiffBudgetV2 struct {
	// Entries is the largest number of entries listed.
	Entries int64 `json:"entries"`
	// Bytes is the largest size of the encoded list.
	Bytes int64 `json:"bytes"`
	// Depth is the deepest directory level walked.
	Depth int64 `json:"depth"`
}

// DiffEntryV2 is one changed path. Path is slash separated and relative to
// the root of the sandbox filesystem. Path is "." for a change of mode or
// owner of that root itself.
type DiffEntryV2 struct {
	Path string `json:"path"`
	// PathEscaped and TargetEscaped are set when the name or the link target
	// is not valid UTF-8. The field then holds the quoted form of the raw
	// bytes, quotes included, in the one spelling EscapeName writes: bytes
	// that JSON cannot carry are spelled out instead of being replaced, so
	// two different names never become the same text by being encoded, and
	// one name is never recorded under two texts.
	//
	// The text alone does not identify a name, though. A name that is valid
	// UTF-8 can itself be spelled with quotes and backslashes, and then be,
	// character for character, the quoted form of another name. The flag
	// tells them apart: a name is the pair of Path and PathEscaped, and
	// nothing compares, sorts or looks up entries by Path alone.
	PathEscaped   bool `json:"path_escaped"`
	TargetEscaped bool `json:"target_escaped"`
	// Op is one of the Op constants and Type one of the Type constants.
	Op   string `json:"op"`
	Type string `json:"type"`
	// Mode holds the permission, setuid, setgid and sticky bits.
	Mode uint32 `json:"mode"`
	// UID and GID are the owner as the sandbox sees it: 0 is its root. An
	// owner outside the ids of the sandbox, which no process inside can be,
	// is recorded as 65534, the id the kernel shows the sandbox for it.
	UID uint32 `json:"uid"`
	GID uint32 `json:"gid"`
	// Nlink is the link count of an entry that is not a directory: above 1,
	// the same content has other names. 0 for a directory and for a delete.
	Nlink uint32 `json:"nlink"`
	// Xattrs lists the names of the extended attributes of the entry,
	// without their values and without the overlay's own marks. At most
	// MaxXattrNames are listed; XattrsTruncated says that there were more.
	// Empty, never null, when there is none.
	//
	// The names were chosen in the sandbox. One that is not valid UTF-8, or
	// that begins with a double quote, is recorded in its quoted form,
	// quotes included (EscapeXattr). A recorded name that begins with a
	// double quote is therefore always a quoted one, and is read back with
	// UnescapeXattr; any other is the name itself. Two different names never
	// have the same recorded text, and one name never has two. The list is
	// sorted by that text, compared as bytes.
	Xattrs          []string `json:"xattrs"`
	XattrsTruncated bool     `json:"xattrs_truncated"`
	// XattrsEscaped is true when at least one name of Xattrs is recorded in
	// its quoted form.
	XattrsEscaped bool `json:"xattrs_escaped"`
	// Size is the apparent size of a regular file.
	Size int64 `json:"size"`
	// SHA256 is the lower-case hexadecimal SHA-256 of a regular file's
	// content, else empty. An entry without it carries Skipped.
	SHA256 string `json:"sha256"`
	// Target is a symlink target, verbatim. It is never resolved.
	Target string `json:"target"`
	// SinceSeq is the sequence number of the record after which the path was
	// first seen in this state: the changes of the command with sequence
	// number n are the entries whose SinceSeq is n.
	SinceSeq uint64 `json:"since_seq"`
	// Skipped is empty for a normal entry. Otherwise it is one of the Skip
	// constants and the entry is recorded without its content. A program in
	// the sandbox cannot suppress the diff by making one entry hard to read.
	Skipped string `json:"skipped"`
}

// SnapshotV2 is the block of a "snapshot" record.
type SnapshotV2 struct {
	// Snapshot is the identifier of the snapshot that was taken.
	Snapshot string `json:"snapshot"`
	// Parent is what the snapshot was taken on top of.
	Parent DiffBaseV2 `json:"parent"`
}

// RestoreV2 is the block of a "restore" record.
type RestoreV2 struct {
	// To is the state the writable layer was reset to.
	To DiffBaseV2 `json:"to"`
}

// ExportV2 is the block of an "export" record. It binds a change set that
// left the service to the chain: a client applies a change set only after
// checking its manifest against this hash, under a key it has pinned.
type ExportV2 struct {
	// ManifestSHA256 is the hash of the manifest of the change set.
	ManifestSHA256 string `json:"manifest_sha256"`
	// WorkspaceManifestSHA256 is the import manifest the changes are
	// relative to.
	WorkspaceManifestSHA256 string `json:"workspace_manifest_sha256"`
	// Status is ExportComplete when the manifest lists every path the
	// session changed under the project directory, and ExportTruncated when
	// it does not. A change set is never complete by default: a program in
	// the sandbox can create more paths, deeper or with longer names, than
	// a manifest holds, and what the manifest leaves out must not look as if
	// it had not happened.
	Status string `json:"status"`
	// Reasons lists what cut the manifest short, with ExportTruncated: the
	// DiffReason constants that apply, each at most once, in the order they
	// are declared. Empty, never null, with ExportComplete.
	Reasons []string `json:"reasons"`
	// Entries is the number of entries of the manifest and Bytes the sum of
	// the sizes of the bodies that were sent.
	Entries int64 `json:"entries"`
	Bytes   int64 `json:"bytes"`
	// Skipped is the number of entries listed without a body: special files,
	// entries over a budget, names that cannot be carried.
	Skipped int64 `json:"skipped"`
	// Omitted is the number of changed paths that are known to exist and
	// that the manifest does not list at all. It is a lower bound when the
	// walk of the writable layer itself stopped early (DiffReasonDepth,
	// DiffReasonPath, DiffReasonScan, DiffReasonCancelled), and 0 with
	// ExportComplete.
	Omitted int64 `json:"omitted"`
}

// StopV2 is the block of a "stop" record.
type StopV2 struct {
	// Reason is one of the Stop constants.
	Reason string `json:"reason"`
	// Error is the failure with StopError, and any failure to release what
	// the session held; empty when there was none.
	Error string `json:"error"`
}

// InterruptedV2 is the block of an "interrupted" record: what is known of a
// command that was about to start when the service died. Whether it ran, and
// what it did, is not known.
type InterruptedV2 struct {
	// The fields below are those of the intent, as it was written before the
	// command started.
	Argv         []string  `json:"argv"`
	EnvNames     []string  `json:"env_names"`
	Workdir      string    `json:"workdir"`
	PolicySHA256 string    `json:"policy_sha256"`
	IntentTime   time.Time `json:"intent_time"`
}

// IntentV2 is what the service writes to its own disk, and syncs, before it
// lets a command start. It is not signed and never leaves the service. If no
// record of the command follows, the next start of the service turns it into
// an "interrupted" record, so that a command cannot run and leave no trace
// by taking the service down. When the intent cannot be written the command
// does not start.
type IntentV2 struct {
	// Schema is IntentSchemaV2.
	Schema string `json:"schema"`
	// Chain is the place the command's record will take.
	Chain ChainV2 `json:"chain"`
	// Time is the host clock, in UTC, when the intent was written.
	Time         time.Time `json:"time"`
	Argv         []string  `json:"argv"`
	EnvNames     []string  `json:"env_names"`
	Workdir      string    `json:"workdir"`
	PolicySHA256 string    `json:"policy_sha256"`
}

// The functions below are the rules, stated once, for the names in a record
// that a program in a sandbox chose: how a name that JSON cannot carry is
// written, and in what order names are listed. Whoever produces a list of
// such names and whoever reads one back uses them, so that the two cannot
// disagree on a signed byte.

// EscapeName returns how the name of a file is recorded in a field that has
// an "escaped" flag beside it (DiffEntryV2.Path and Target,
// SupersededV2.Path): the name itself and false when it is valid UTF-8, its
// quoted form and true when it is not.
//
// The quoted form is a double-quoted Go string literal in printable ASCII,
// as strconv.QuoteToASCII writes it: a byte that is not part of valid UTF-8
// becomes \xNN in lower-case hexadecimal, a character outside ASCII \uNNNN
// or \UNNNNNNNN, a control character its short escape or \xNN, and a double
// quote or a backslash is backslashed. A name has exactly one such spelling.
// It depends on the bytes of the name and on nothing else: strconv.Quote,
// which leaves printable characters as they are, spells the same name
// differently from one version of the Unicode tables to the next, and a
// record written by one build would no longer be in its recorded form for
// the next.
func EscapeName(raw string) (text string, escaped bool) {
	if utf8.ValidString(raw) {
		return raw, false
	}
	return strconv.QuoteToASCII(raw), true
}

// UnescapeName is the inverse of EscapeName, and only that: it returns the
// bytes of the name that was recorded as text with the given flag, and an
// error for a pair that EscapeName never returns. With the flag, the text
// must be the quoted form, in its one spelling, of a name that is not valid
// UTF-8. Without it, the text must be valid UTF-8.
//
// Invariant: one name has one recorded form. A string literal can spell a
// byte in several ways ("\xff", "\377" and "\xFF" are one byte), and a name
// that is valid UTF-8 can be quoted too. Were those read back, the same name
// could stand in a list twice, under two texts, and "each name once" would
// hold for the texts while it failed for the names.
func UnescapeName(text string, escaped bool) (raw string, err error) {
	if !escaped {
		if !utf8.ValidString(text) {
			return "", errors.New("a name that is not valid UTF-8 and is not marked as escaped")
		}
		return text, nil
	}
	raw, err = unquoteCanonical(text)
	if err != nil {
		return "", err
	}
	if utf8.ValidString(raw) {
		return "", fmt.Errorf("the escaped name %s is valid UTF-8: such a name is recorded as it is", strconv.QuoteToASCII(text))
	}
	return raw, nil
}

// unquoteCanonical reads back a quoted form, and refuses a text that is a
// string literal without being the one strconv.QuoteToASCII writes for its
// value.
func unquoteCanonical(text string) (string, error) {
	raw, err := strconv.Unquote(text)
	if err != nil {
		return "", fmt.Errorf("the escaped name %s is not a quoted string", strconv.QuoteToASCII(text))
	}
	if strconv.QuoteToASCII(raw) != text {
		return "", fmt.Errorf("the escaped name %s is not in the one spelling a name is recorded in", strconv.QuoteToASCII(text))
	}
	return raw, nil
}

// NameLess reports whether the name recorded as (a, aEscaped) is listed
// before the one recorded as (b, bEscaped): names that are not escaped come
// first, and within each group the texts are compared as bytes. It is the
// order of DiffV2.Entries and of WorkspaceV2.Superseded.
//
// Two recorded names are the same name only when both the text and the flag
// are equal: neither NameLess(x, y) nor NameLess(y, x) holds then.
func NameLess(a string, aEscaped bool, b string, bEscaped bool) bool {
	if aEscaped != bEscaped {
		return !aEscaped
	}
	return a < b
}

// EscapeXattr returns how the name of an extended attribute is recorded in
// DiffEntryV2.Xattrs, a list that has one flag for all its names: the name
// itself and false when it is valid UTF-8 and does not begin with a double
// quote, its quoted form (see EscapeName) and true otherwise. Quoting the
// names that begin with a double quote is what makes the first character of
// a recorded name say, without a flag of its own, whether it is quoted.
func EscapeXattr(raw string) (text string, escaped bool) {
	if utf8.ValidString(raw) && !strings.HasPrefix(raw, `"`) {
		return raw, false
	}
	return strconv.QuoteToASCII(raw), true
}

// UnescapeXattr is the inverse of EscapeXattr, and only that: it returns an
// error for a text that EscapeXattr never returns. A text that begins with a
// double quote must be the quoted form, in its one spelling, of a name that
// is not valid UTF-8 or that begins with a double quote; any other text must
// be valid UTF-8. One attribute name has one recorded form, for the reason
// UnescapeName gives.
func UnescapeXattr(text string) (raw string, err error) {
	if !strings.HasPrefix(text, `"`) {
		if !utf8.ValidString(text) {
			return "", errors.New("an attribute name that is not valid UTF-8 and is not quoted")
		}
		return text, nil
	}
	raw, err = unquoteCanonical(text)
	if err != nil {
		return "", err
	}
	if utf8.ValidString(raw) && !strings.HasPrefix(raw, `"`) {
		return "", fmt.Errorf("the quoted attribute name %s is recorded as it is, without quotes", strconv.QuoteToASCII(text))
	}
	return raw, nil
}
