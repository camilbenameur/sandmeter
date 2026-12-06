package receipt

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

// v2Field is one member of a v2 struct as this file states it: the Go name,
// the Go type and the JSON key with its options.
type v2Field struct{ name, typ, key string }

// v2Frozen is schema v2 written out a second time, by hand, apart from the
// declarations in v2types.go: every struct a record or an intent reaches,
// with every member in its order. TestV2FieldsArePinned holds the
// declarations to it.
//
// Nothing here is edited to make a test pass. A member that is added,
// removed, renamed, moved or given another type is a change to a published
// format: it belongs in a new schema version.
var v2Frozen = []struct {
	name   string
	fields []v2Field
}{
	{"RecordV2", []v2Field{
		{"Schema", "string", "schema"},
		{"Kind", "string", "kind"},
		{"ID", "string", "id"},
		{"Chain", "receipt.ChainV2", "chain"},
		{"UID", "uint32", "uid"},
		{"Time", "time.Time", "time"},
		{"Host", "receipt.HostV2", "host"},
		{"Command", "*receipt.CommandV2", "command,omitempty"},
		{"Snapshot", "*receipt.SnapshotV2", "snapshot,omitempty"},
		{"Restore", "*receipt.RestoreV2", "restore,omitempty"},
		{"Export", "*receipt.ExportV2", "export,omitempty"},
		{"Stop", "*receipt.StopV2", "stop,omitempty"},
		{"Interrupted", "*receipt.InterruptedV2", "interrupted,omitempty"},
	}},
	{"ChainV2", []v2Field{
		{"Session", "string", "session"},
		{"Seq", "uint64", "seq"},
		{"PrevSHA256", "string", "prev_sha256"},
	}},
	{"HostV2", []v2Field{
		{"Kernel", "string", "kernel"},
		{"Arch", "string", "arch"},
		{"SandmeterVersion", "string", "sandmeter_version"},
		{"Commit", "string", "commit"},
		{"Backend", "string", "backend"},
		{"BackendVersion", "string", "backend_version"},
	}},
	{"CommandV2", []v2Field{
		{"Argv", "[]string", "argv"},
		{"EnvNames", "[]string", "env_names"},
		{"Workdir", "string", "workdir"},
		{"Policy", "json.RawMessage", "policy"},
		{"PolicySHA256", "string", "policy_sha256"},
		{"CeilingSHA256", "string", "ceiling_sha256"},
		{"Image", "receipt.ImageV2", "image"},
		{"Outcome", "receipt.OutcomeV2", "outcome"},
		{"WallLimitMS", "*int64", "wall_limit_ms"},
		{"StartedAt", "time.Time", "started_at"},
		{"FinishedAt", "time.Time", "finished_at"},
		{"DurationMS", "int64", "duration_ms"},
		{"Stdout", "receipt.StreamV2", "stdout"},
		{"Stderr", "receipt.StreamV2", "stderr"},
		{"Counters", "receipt.CountersV2", "counters"},
		{"Network", "receipt.NetworkV2", "network"},
		{"Enforcement", "receipt.EnforcementV2", "enforcement"},
		{"Storage", "receipt.StorageV2", "storage"},
		{"Workspace", "*receipt.WorkspaceV2", "workspace"},
		{"Diff", "receipt.DiffV2", "diff"},
		{"Errors", "[]string", "errors"},
	}},
	{"ImageV2", []v2Field{
		{"RequestedRef", "string", "requested_ref"},
		{"Digest", "string", "digest"},
		{"DiffIDs", "[]string", "diff_ids"},
	}},
	{"OutcomeV2", []v2Field{
		{"Status", "string", "status"},
		{"ExitCode", "*int", "exit_code"},
		{"Signal", "*int", "signal"},
		{"KillReason", "string", "kill_reason"},
		{"Error", "string", "error"},
	}},
	{"StreamV2", []v2Field{
		{"SHA256", "string", "sha256"},
		{"Bytes", "int64", "bytes"},
		{"Delivered", "int64", "delivered"},
	}},
	{"CountersV2", []v2Field{
		{"Scope", "string", "scope"},
		{"MemoryPeakBytes", "*int64", "memory_peak_bytes"},
		{"OOMKills", "*int64", "oom_kills"},
		{"CPUUsageUsec", "*int64", "cpu_usage_usec"},
		{"PIDsPeak", "*int64", "pids_peak"},
		{"PIDsMaxHits", "*int64", "pids_max_hits"},
		{"Error", "string", "error"},
	}},
	{"NetworkV2", []v2Field{
		{"Mode", "string", "mode"},
		{"Recorded", "bool", "recorded"},
		{"Complete", "bool", "complete"},
		{"Incomplete", "string", "incomplete"},
		{"Flows", "[]receipt.FlowV2", "flows"},
	}},
	{"FlowV2", []v2Field{
		{"Name", "string", "name"},
		{"Port", "uint16", "port"},
		{"InvalidBytes", "int64", "invalid_bytes"},
		{"InvalidSHA256", "string", "invalid_sha256"},
		{"Address", "string", "address"},
		{"Verdict", "string", "verdict"},
		{"Reason", "string", "reason"},
		{"BytesUp", "int64", "bytes_up"},
		{"BytesDown", "int64", "bytes_down"},
	}},
	{"EnforcementV2", []v2Field{
		{"Controls", "[]receipt.ControlV2", "controls"},
		{"SyscallProfile", "string", "syscall_profile"},
		{"SeccompSHA256", "string", "seccomp_sha256"},
		{"Observed", "receipt.ObservedV2", "observed"},
	}},
	{"ControlV2", []v2Field{
		{"ID", "string", "id"},
		{"Enforced", "bool", "enforced"},
		{"Reason", "string", "reason"},
	}},
	{"ObservedV2", []v2Field{
		{"Workload", "receipt.PostureV2", "workload"},
		{"Init", "receipt.PostureV2", "init"},
		{"UIDMap", "string", "uid_map"},
		{"GIDMap", "string", "gid_map"},
		{"Settings", "[]receipt.SettingV2", "settings"},
		{"CPUMax", "string", "cpu_max"},
		{"MemoryMax", "string", "memory_max"},
		{"MemorySwapMax", "string", "memory_swap_max"},
		{"PIDsMax", "string", "pids_max"},
		{"MountOptions", "string", "mount_options"},
		{"Runtime", "[]receipt.RuntimeProcessV2", "runtime"},
	}},
	{"PostureV2", []v2Field{
		{"Tasks", "*int", "tasks"},
		{"SeccompMode", "*int", "seccomp_mode"},
		{"NoNewPrivs", "*bool", "no_new_privs"},
		{"CapEff", "string", "cap_eff"},
		{"CapPrm", "string", "cap_prm"},
		{"CapInh", "string", "cap_inh"},
		{"CapBnd", "string", "cap_bnd"},
		{"CapAmb", "string", "cap_amb"},
	}},
	{"SettingV2", []v2Field{
		{"Name", "string", "name"},
		{"Value", "string", "value"},
	}},
	{"RuntimeProcessV2", []v2Field{
		{"Role", "string", "role"},
		{"UID", "uint32", "uid"},
		{"GID", "uint32", "gid"},
	}},
	{"StorageV2", []v2Field{
		{"Upper", "string", "upper"},
		{"QuotaBytes", "*int64", "quota_bytes"},
		{"QuotaInodes", "*int64", "quota_inodes"},
		{"UsedBytes", "*int64", "used_bytes"},
		{"UsedInodes", "*int64", "used_inodes"},
	}},
	{"WorkspaceV2", []v2Field{
		{"ManifestSHA256", "string", "manifest_sha256"},
		{"Entries", "int64", "entries"},
		{"Bytes", "int64", "bytes"},
		{"Superseded", "[]receipt.SupersededV2", "superseded"},
		{"SupersededTotal", "int64", "superseded_total"},
		{"SupersededTruncated", "bool", "superseded_truncated"},
	}},
	{"SupersededV2", []v2Field{
		{"Path", "string", "path"},
		{"PathEscaped", "bool", "path_escaped"},
		{"Type", "string", "type"},
		{"SHA256", "string", "sha256"},
		{"Layer", "string", "layer"},
	}},
	{"DiffV2", []v2Field{
		{"Base", "receipt.DiffBaseV2", "base"},
		{"Status", "string", "status"},
		{"Reasons", "[]string", "reasons"},
		{"Error", "string", "error"},
		{"Counts", "receipt.DiffCountsV2", "counts"},
		{"Budget", "receipt.DiffBudgetV2", "budget"},
		{"Entries", "[]receipt.DiffEntryV2", "entries"},
	}},
	{"DiffBaseV2", []v2Field{
		{"Kind", "string", "kind"},
		{"Snapshot", "string", "snapshot"},
	}},
	{"DiffCountsV2", []v2Field{
		{"Exact", "bool", "exact"},
		{"Added", "int64", "added"},
		{"Modified", "int64", "modified"},
		{"Deleted", "int64", "deleted"},
		{"Opaque", "int64", "opaque"},
	}},
	{"DiffBudgetV2", []v2Field{
		{"Entries", "int64", "entries"},
		{"Bytes", "int64", "bytes"},
		{"Depth", "int64", "depth"},
	}},
	{"DiffEntryV2", []v2Field{
		{"Path", "string", "path"},
		{"PathEscaped", "bool", "path_escaped"},
		{"TargetEscaped", "bool", "target_escaped"},
		{"Op", "string", "op"},
		{"Type", "string", "type"},
		{"Mode", "uint32", "mode"},
		{"UID", "uint32", "uid"},
		{"GID", "uint32", "gid"},
		{"Nlink", "uint32", "nlink"},
		{"Xattrs", "[]string", "xattrs"},
		{"XattrsTruncated", "bool", "xattrs_truncated"},
		{"XattrsEscaped", "bool", "xattrs_escaped"},
		{"Size", "int64", "size"},
		{"SHA256", "string", "sha256"},
		{"Target", "string", "target"},
		{"SinceSeq", "uint64", "since_seq"},
		{"Skipped", "string", "skipped"},
	}},
	{"SnapshotV2", []v2Field{
		{"Snapshot", "string", "snapshot"},
		{"Parent", "receipt.DiffBaseV2", "parent"},
	}},
	{"RestoreV2", []v2Field{
		{"To", "receipt.DiffBaseV2", "to"},
	}},
	{"ExportV2", []v2Field{
		{"ManifestSHA256", "string", "manifest_sha256"},
		{"WorkspaceManifestSHA256", "string", "workspace_manifest_sha256"},
		{"Status", "string", "status"},
		{"Reasons", "[]string", "reasons"},
		{"Entries", "int64", "entries"},
		{"Bytes", "int64", "bytes"},
		{"Skipped", "int64", "skipped"},
		{"Omitted", "int64", "omitted"},
	}},
	{"StopV2", []v2Field{
		{"Reason", "string", "reason"},
		{"Error", "string", "error"},
	}},
	{"InterruptedV2", []v2Field{
		{"Argv", "[]string", "argv"},
		{"EnvNames", "[]string", "env_names"},
		{"Workdir", "string", "workdir"},
		{"PolicySHA256", "string", "policy_sha256"},
		{"IntentTime", "time.Time", "intent_time"},
	}},
	{"IntentV2", []v2Field{
		{"Schema", "string", "schema"},
		{"Chain", "receipt.ChainV2", "chain"},
		{"Time", "time.Time", "time"},
		{"Argv", "[]string", "argv"},
		{"EnvNames", "[]string", "env_names"},
		{"Workdir", "string", "workdir"},
		{"PolicySHA256", "string", "policy_sha256"},
	}},
}

// structsOf returns the struct types of this package that the given types
// reach, each once, in the order a walk of the declarations finds them: a
// struct, then the structs of its members in their order.
func structsOf(roots ...reflect.Type) []reflect.Type {
	var out []reflect.Type
	seen := map[reflect.Type]bool{}
	var walk func(t reflect.Type)
	walk = func(t reflect.Type) {
		for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice {
			t = t.Elem()
		}
		if t.Kind() != reflect.Struct || t == reflect.TypeFor[time.Time]() || seen[t] {
			return
		}
		seen[t] = true
		out = append(out, t)
		for i := range t.NumField() {
			walk(t.Field(i).Type)
		}
	}
	for _, r := range roots {
		walk(r)
	}
	return out
}

// v2Structs returns the structs of schema v2 in the order of v2Frozen.
func v2Structs() []reflect.Type {
	return structsOf(reflect.TypeFor[RecordV2](), reflect.TypeFor[IntentV2]())
}

// goTypeName prints a type the way v2Frozen spells it.
func goTypeName(t reflect.Type) string {
	if t == reflect.TypeFor[[]byte]() || t.String() == "json.RawMessage" || (t.Kind() == reflect.Slice && t.Elem().Kind() == reflect.Uint8) {
		return "json.RawMessage"
	}
	return t.String()
}

// TestV2FieldsArePinned compares the declarations of schema v2, as the
// compiler sees them, with the list above: the same structs in the same
// order, each with the same members, types and JSON keys. A member added to
// a v2 struct fails this test, the comparison with testdata/v2/shape.txt,
// the comparison of the JSON Schema with what is committed, and the check
// that the format document lists every member.
func TestV2FieldsArePinned(t *testing.T) {
	structs := v2Structs()
	if len(structs) != len(v2Frozen) {
		var names []string
		for _, s := range structs {
			names = append(names, s.Name())
		}
		t.Fatalf("schema v2 has %d structs (%s) and the frozen list has %d", len(structs), strings.Join(names, ", "), len(v2Frozen))
	}
	for i, s := range structs {
		want := v2Frozen[i]
		if s.Name() != want.name {
			t.Errorf("struct %d is %s, the frozen list says %s", i, s.Name(), want.name)
			continue
		}
		if s.NumMethod() != 0 || reflect.PointerTo(s).NumMethod() != 0 {
			t.Errorf("%s has methods: one named MarshalJSON or UnmarshalJSON would decide how it is signed and read", s.Name())
		}
		if s.NumField() != len(want.fields) {
			t.Errorf("%s has %d members, the frozen list says %d", s.Name(), s.NumField(), len(want.fields))
			continue
		}
		for j := range s.NumField() {
			f := s.Field(j)
			got := v2Field{f.Name, goTypeName(f.Type), f.Tag.Get("json")}
			if got != want.fields[j] {
				t.Errorf("%s, member %d: declared as %+v, frozen as %+v", s.Name(), j, got, want.fields[j])
			}
			if string(f.Tag) != `json:"`+f.Tag.Get("json")+`"` {
				t.Errorf("%s.%s has the tag %q: a v2 member has a JSON key and nothing else", s.Name(), f.Name, f.Tag)
			}
			if !f.IsExported() || f.Anonymous {
				t.Errorf("%s.%s is unexported or embedded", s.Name(), f.Name)
			}
		}
	}
}
