package bench

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestMain lets the test binary be the child of the baseline, as the lab
// binary is.
func TestMain(m *testing.M) {
	BaselineMain()
	os.Exit(runTests(m))
}

func TestCheckIdentityRefusesRootOfTheHost(t *testing.T) {
	status := func(uid, gid, groups string) string {
		return "Name:\tsandmeter-lab\nUid:\t" + uid + "\nGid:\t" + gid + "\nFDSize:\t64\nGroups:\t" + groups + "\nNStgid:\t1\n"
	}
	shifted := "         0     100000      65536\n"
	tests := []struct {
		name           string
		status, uidMap string
		refused        string
	}{
		{"shifted ids, no groups", status("100000\t100000\t100000\t100000", "100000\t100000\t100000\t100000", ""), shifted, ""},
		{"a plain user mapped alone", status("1001\t1001\t1001\t1001", "1001\t1001\t1001\t1001", "27 100 1001"), "0 1001 1", ""},
		{"real uid 0", status("0\t100000\t100000\t100000", "100000\t100000\t100000\t100000", ""), shifted, "uid 0"},
		{"filesystem uid 0", status("100000\t100000\t100000\t0", "100000\t100000\t100000\t100000", ""), shifted, "uid 0"},
		// A child that entered a user namespace and did not change its ids:
		// unmapped inside, and still root of the host for every file.
		{"never left uid 0", status("0\t0\t0\t0", "0\t0\t0\t0", "0"), shifted, "uid 0"},
		{"gid 0", status("100000\t100000\t100000\t100000", "0\t0\t0\t0", ""), shifted, "gid 0"},
		{"kept group 0", status("100000\t100000\t100000\t100000", "100000\t100000\t100000\t100000", "0 4"), shifted, "group 0"},
		{"the map of the initial namespace", status("1001\t1001\t1001\t1001", "1001\t1001\t1001\t1001", ""), "         0          0 4294967295\n", "root inside is root of the host"},
		{"root mapped to root in a small map", status("1001\t1001\t1001\t1001", "1001\t1001\t1001\t1001", ""), "0 0 1", "root inside is root of the host"},
		{"two map lines", status("1001\t1001\t1001\t1001", "1001\t1001\t1001\t1001", ""), "0 100000 1\n1 0 1\n", "uid map"},
		{"no map yet", status("1001\t1001\t1001\t1001", "1001\t1001\t1001\t1001", ""), "", "uid map"},
		{"no ids in the status", "Name:\tx\n", shifted, "does not give its ids"},
		{"a short Uid line", status("100000\t100000", "100000\t100000\t100000\t100000", ""), shifted, "unreadable Uid"},
		{"a Groups line that is not numbers", status("100000\t100000\t100000\t100000", "100000\t100000\t100000\t100000", "root"), shifted, "unreadable Groups"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			proof, err := checkIdentity(tt.status, tt.uidMap)
			if tt.refused == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				if proof.HostUID == 0 || proof.HostGID == 0 || proof.UIDMap == "" {
					t.Fatalf("proof %+v", proof)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.refused) || !strings.Contains(err.Error(), "refusing to run the image's shell") {
				t.Fatalf("error %v, want a refusal about %q", err, tt.refused)
			}
		})
	}
}

func TestCheckRefusesAProcessOfTheInitialNamespace(t *testing.T) {
	// This very process: whatever its user, it is not in a user namespace of
	// its own, and the check must not take it for a baseline child.
	uidMap, err := os.ReadFile("/proc/self/uid_map")
	if err != nil {
		t.Skip(err)
	}
	if fields := strings.Fields(string(uidMap)); len(fields) != 3 || fields[0] != "0" || fields[1] != "0" {
		t.Skipf("the tests themselves run in a user namespace (uid map %q)", strings.TrimSpace(string(uidMap)))
	}
	if _, err := check(os.Getpid()); err == nil {
		t.Fatal("a process of the initial user namespace passed the check")
	}
	if _, err := check(1 << 30); err == nil {
		t.Fatal("a process that does not exist passed the check")
	}
}

func TestBaselineRefusesToMapRootToRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		// The refusal is on the root path; without root, check that the
		// only map on offer is the caller's own id.
		uids, gids, root, err := (&Baseline{}).idMaps()
		if err != nil || root || len(uids) != 1 || uids[0].HostID != os.Getuid() || uids[0].Size != 1 || gids[0].HostID != os.Getgid() {
			t.Fatalf("%v %v %v %v", uids, gids, root, err)
		}
		return
	}
	if _, _, _, err := (&Baseline{}).idMaps(); err == nil {
		t.Fatal("root with no id base got a map")
	}
}

func TestBaselineEntryPointIsNotForPeople(t *testing.T) {
	// Started by hand, with no parent on the handshake descriptor, the
	// entry point refuses and runs nothing.
	cmd := exec.Command("/proc/self/exe", BaselineArg)
	cmd.Env = []string{}
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "internal entry point") {
		t.Fatalf("error %v, output %q", err, out)
	}
}

// usernsRestricted says why this host does not let a plain user create a
// user namespace it can use, or returns the empty string.
func usernsRestricted() string {
	for file, bad := range map[string]string{
		"/proc/sys/kernel/apparmor_restrict_unprivileged_userns": "1",
		"/proc/sys/kernel/unprivileged_userns_clone":             "0",
		"/proc/sys/user/max_user_namespaces":                     "0",
	} {
		if data, err := os.ReadFile(file); err == nil && strings.TrimSpace(string(data)) == bad {
			return file + " is " + bad
		}
	}
	return ""
}

func TestBaselineAsAPlainUser(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("this test is the plain user's; as root the baseline is exercised by the benchmark's own root test")
	}
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("the go tool is needed to build the helper that stands in for the image's shell")
	}
	// A root directory that holds one static program, as /bin/sh.
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	build := exec.Command("go", "build", "-o", filepath.Join(root, "bin", "sh"), "./testdata/fakesh")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build the helper: %v\n%s", err, out)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	b := &Baseline{Root: root}
	run, err := b.Run(ctx, "the script")
	if err != nil {
		if why := usernsRestricted(); why != "" {
			t.Skipf("this host does not let a plain user use a user namespace (%s): %v", why, err)
		}
		t.Fatal(err)
	}
	out := strings.TrimSpace(string(run.Output))
	// Inside, the script's shell is root, in the root directory it was
	// given, and was handed the script.
	for _, want := range []string{"uid=0 gid=0", "cwd=/", "workspace=true", "root=bin,workspace", "args=-c|the script"} {
		if !strings.Contains(out, want) {
			t.Errorf("the shell reports %q, which lacks %q", out, want)
		}
	}
	// Seen from the host, it is this user, and the map is not the identity.
	if run.Proof.HostUID != os.Getuid() || run.Proof.HostGID != os.Getgid() {
		t.Errorf("host ids %d:%d, want %d:%d", run.Proof.HostUID, run.Proof.HostGID, os.Getuid(), os.Getgid())
	}
	if fields := strings.Fields(run.Proof.UIDMap); len(fields) != 3 || fields[0] != "0" || fields[1] == "0" || fields[2] != "1" {
		t.Errorf("uid map %q, want root inside mapped to this user alone", run.Proof.UIDMap)
	}
	if run.Wall <= 0 {
		t.Errorf("wall time %v", run.Wall)
	}

	// A script that fails is an error that carries its output.
	if _, err := b.Run(ctx, "fail"); err == nil || !strings.Contains(err.Error(), "exit status 7") || !strings.Contains(err.Error(), "args=-c|fail") {
		t.Errorf("failing script: %v", err)
	}
}

func TestNewBaselineLayout(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("as root the layout is owned by the sandbox ids, which this test cannot assume exist")
	}
	parent := t.TempDir()
	b, err := NewBaseline([]string{t.TempDir()}, 100000, 65536, parent, 3<<20+5)
	if err != nil {
		t.Fatal(err)
	}
	seed, err := os.Stat(filepath.Join(b.upper(), "workspace", "seed"))
	if err != nil || seed.Size() != 3<<20+5 {
		t.Fatalf("seed: %v, %v", seed, err)
	}
	// The mount point is reachable by anyone and lists nothing.
	if info, err := os.Stat(b.mountDir); err != nil || info.Mode().Perm() != 0o711 {
		t.Fatalf("mount directory: %v %v", info, err)
	}
	if !strings.HasPrefix(b.scratch, parent) {
		t.Fatalf("the writable layer is at %s, not under the directory that decides its filesystem", b.scratch)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{b.scratch, b.mountDir} {
		if _, err := os.Stat(dir); err == nil {
			t.Errorf("%s was left behind", dir)
		}
	}
	if _, err := NewBaseline(nil, 100000, 65536, parent, 0); err == nil {
		t.Error("a baseline was made from an image without layers")
	}
	if left, _ := os.ReadDir(parent); len(left) != 0 {
		t.Errorf("left under the parent: %v", left)
	}
}
