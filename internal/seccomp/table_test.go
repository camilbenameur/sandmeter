//go:build linux && (amd64 || arm64) && !seccomp_stub

package seccomp

import (
	"errors"
	"maps"
	"strings"
	"testing"
)

// TestEveryCallHasOneClass is the gate on the table: every name of both
// tables of numbers is in exactly one class of each profile, and the table
// names nothing else. After an update of golang.org/x/sys that brings a new
// call, this test and every other that builds a profile fail until the call
// has a class.
func TestEveryCallHasOneClass(t *testing.T) {
	known := map[string]bool{}
	for _, a := range arches() {
		for _, c := range a.numbers {
			known[c.name] = true
		}
	}
	ruled := map[string]bool{}
	for _, r := range argRules {
		ruled[r.call] = true
	}
	for name := range known {
		m, ok := table[name]
		if !ok {
			t.Errorf("%s has a number and no class in the table", name)
			continue
		}
		for _, profile := range []string{profileDefault, profileCompat} {
			_, direct := m.action(profile)
			switch {
			case m == argued && direct, m != argued && !direct:
				t.Errorf("%s: mark %d does not give exactly one class in profile %s", name, m, profile)
			case m == argued && !ruled[name]:
				t.Errorf("%s is left to an argument rule and has none", name)
			}
		}
	}
	for name := range table {
		if !known[name] {
			t.Errorf("the table classifies %s, which neither architecture has", name)
		}
	}
	if err := checkTable(table, argRules); err != nil {
		t.Errorf("checkTable: %v", err)
	}
	if len(known) < 380 {
		t.Errorf("the two tables of numbers name %d calls: the test would pass on too little", len(known))
	}
}

func TestTableErrors(t *testing.T) {
	with := func(change func(m map[string]mark)) map[string]mark {
		m := maps.Clone(table)
		change(m)
		return m
	}
	rulesWithout := func(call string) []argRule {
		var out []argRule
		for _, r := range argRules {
			if r.call != call {
				out = append(out, r)
			}
		}
		return out
	}
	rulesWith := func(extra ...argRule) []argRule {
		return append(append([]argRule(nil), argRules...), extra...)
	}
	socketRule := argRules[2]
	if socketRule.call != "socket" {
		t.Fatalf("the third rule is for %s: this test takes it for the socket rule", socketRule.call)
	}
	changed := func(change func(r *argRule)) []argRule {
		r := socketRule
		r.values = append([]uint32(nil), r.values...)
		change(&r)
		return append(rulesWithout("socket"), r)
	}

	for _, tc := range []struct {
		name    string
		marks   map[string]mark
		rules   []argRule
		wantErr string
	}{
		{"an unknown name", with(func(m map[string]mark) { m["no_such_call"] = allowed }), argRules, `"no_such_call", which is not a system call`},
		{"an unknown name that is refused", with(func(m map[string]mark) { m["mountt"] = refused }), argRules, `"mountt", which is not a system call`},
		{"a call without a class", with(func(m map[string]mark) { delete(m, "read") }), argRules, `"read" has a number and no class`},
		{"a call of one architecture without a class", with(func(m map[string]mark) { delete(m, "arch_prctl") }), argRules, `"arch_prctl" has a number and no class`},
		{"a class that does not exist", with(func(m map[string]mark) { m["read"] = unchosen + 1 }), argRules, `"read" a class that does not exist`},
		{"the zero class", with(func(m map[string]mark) { m["read"] = 0 }), argRules, `"read" a class that does not exist`},
		{"a call left to a rule that does not exist", with(func(m map[string]mark) { m["read"] = argued }), argRules, `leaves "read" to an argument rule and there is none`},
		{"a rule for a call that is simply allowed", with(func(m map[string]mark) { m["socket"] = allowed }), argRules, `an argument rule for "socket"`},
		{"a rule taken away", table, rulesWithout("ioctl"), `leaves "ioctl" to an argument rule and there is none`},
		{"two rules for one call", table, rulesWith(socketRule), `two argument rules for "socket"`},
		{"a rule on a seventh argument", table, changed(func(r *argRule) { r.arg = 6 }), "an argument a system call does not have"},
		{"a rule on a negative argument", table, changed(func(r *argRule) { r.arg = -1 }), "an argument a system call does not have"},
		{"a rule whose pointer is the compared argument", table, changed(func(r *argRule) { r.pointer = r.arg }), "a pointer argument that is not another argument"},
		{"a rule whose pointer is no argument", table, changed(func(r *argRule) { r.pointer = 6 }), "a pointer argument that is not another argument"},
		{"a rule without values", table, changed(func(r *argRule) { r.values = nil }), "compares with nothing"},
		{"a mask rule with two masks", table, changed(func(r *argRule) { r.anyBit = true }), "exactly one mask"},
		{"a mask rule with an empty mask", table, changed(func(r *argRule) { r.anyBit, r.values = true, []uint32{0} }), "exactly one mask"},
		{"a rule with one answer", table, changed(func(r *argRule) { r.other = r.match }), "the same answer"},
		{"a rule with a value twice", table, changed(func(r *argRule) { r.values = append(r.values, r.values[0]) }), "twice"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, profile := range []string{profileDefault, profileCompat} {
				_, err := newRuleset(profile, tc.marks, tc.rules)
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("newRuleset(%s): error = %v, want one that contains %q", profile, err, tc.wantErr)
				}
				// The assembler checks for itself: it must not depend on its
				// caller having asked.
				for _, a := range arches() {
					if _, err := assemble(profile, a, tc.marks, tc.rules); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
						t.Errorf("assemble(%s, %s): error = %v, want one that contains %q", profile, a.goarch, err, tc.wantErr)
					}
				}
			}
		})
	}
}

// TestACallThatMustBeRefusedWhenNamed: a call on the waiting list has no
// number today. The day a table names it, no class but "refused" is taken.
func TestACallThatMustBeRefusedWhenNamed(t *testing.T) {
	for _, name := range refuseWhenNamed {
		if _, ok := table[name]; ok {
			t.Errorf("%s is in the table and still on the waiting list: take it off the list", name)
		}
	}
	future := arches()
	future[0].numbers = append(append([]sysnum(nil), future[0].numbers...), sysnum{nr: future[0].highest() + 1, name: "fchroot"})
	for _, tc := range []struct {
		m       mark
		wantErr string
	}{
		{allowed, `"fchroot" now has a number and must be refused`},
		{unchosen, `"fchroot" now has a number and must be refused`},
		{absent, `"fchroot" now has a number and must be refused`},
		{refused, ""},
	} {
		marks := maps.Clone(table)
		marks["fchroot"] = tc.m
		err := checkAgainst(marks, argRules, future, []string{"fchroot"})
		switch {
		case tc.wantErr == "" && err != nil:
			t.Errorf("mark %d: %v", tc.m, err)
		case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
			t.Errorf("mark %d: error = %v, want one that contains %q", tc.m, err, tc.wantErr)
		}
	}
	if err := checkAgainst(table, argRules, future, []string{"fchroot"}); err == nil || !strings.Contains(err.Error(), `"fchroot" has a number and no class`) {
		t.Errorf("a table that does not know the new call: error = %v", err)
	}
}

// TestProfilesDifferOnlyOnUnchosenCalls: compat is the default profile with
// one difference, the calls nobody chose to allow.
func TestProfilesDifferOnlyOnUnchosenCalls(t *testing.T) {
	unchosenSeen := 0
	for name, m := range table {
		def, _ := m.action(profileDefault)
		compat, _ := m.action(profileCompat)
		switch {
		case m == unchosen:
			unchosenSeen++
			if def != actENOSYS || compat != actAllow {
				t.Errorf("%s is unchosen: default answers %s and compat %s, want ERRNO(ENOSYS) and ALLOW", name, show(def), show(compat))
			}
		case def != compat:
			t.Errorf("%s: default answers %s and compat %s, and the call is not unchosen", name, show(def), show(compat))
		}
	}
	if unchosenSeen == 0 {
		t.Error("no call is unchosen: the two profiles are the same")
	}
}

// TestNoProfileAllowsTheseCalls names what must stay refused in every
// profile whatever else changes: a profile that lost one of them would undo
// a protection that is not its own.
func TestNoProfileAllowsTheseCalls(t *testing.T) {
	mustRefuse := map[string]string{
		"io_uring_setup":    "its operations do not pass through the filter: it can open a socket of any family",
		"io_uring_enter":    "the same",
		"io_uring_register": "the same",
		"keyctl":            "kernel keyrings are shared across sandboxes",
		"add_key":           "the same",
		"request_key":       "the same",
		"unshare":           "a new user namespace gives back every capability inside it",
		"setns":             "the same, by joining one",
		"mount":             "the filesystem view is the sandbox's, not the command's",
		"umount2":           "the same: it could uncover what a mount hides",
		"pivot_root":        "the same",
		"chroot":            "the same",
		"move_mount":        "the same",
		"open_tree":         "the same",
		"open_tree_attr":    "the same",
		"fsopen":            "the same",
		"fsmount":           "the same",
		"fsconfig":          "the same",
		"fspick":            "the same",
		"mount_setattr":     "the same",
		"open_by_handle_at": "it opens files by handle, around every check made on a path",
		"ptrace":            "a command must not read the first process of its sandbox",
		"process_vm_readv":  "the same",
		"process_vm_writev": "the same",
		"pidfd_getfd":       "the same, for its descriptors",
		"bpf":               "kernel code loaded by a command",
		"perf_event_open":   "the same reach into the kernel",
		"userfaultfd":       "it holds the kernel still in the middle of an operation",
		"init_module":       "kernel code",
		"finit_module":      "kernel code",
		"delete_module":     "kernel code",
		"kexec_load":        "another kernel",
		"kexec_file_load":   "another kernel",
		"reboot":            "the machine is not the command's",
	}
	eachProgram(t, func(t *testing.T, r Ruleset, a arch, p Program) {
		for name, why := range mustRefuse {
			got, err := emulate(p, call{nr: a.number(t, name), arch: a.audit})
			if err != nil {
				t.Fatal(err)
			}
			if got != actEPERM {
				t.Errorf("%s: the program answers %s, want ERRNO(EPERM): %s", name, show(got), why)
			}
		}
		got, err := emulate(p, call{nr: a.number(t, "clone3"), arch: a.audit})
		if err != nil {
			t.Fatal(err)
		}
		if got != actENOSYS {
			t.Errorf("clone3: the program answers %s, want ERRNO(ENOSYS): its flags cannot be read, and the caller must fall back to clone", show(got))
		}
	})
}

// TestTheRuntimeOfTheInitIsAllowed names the calls the Go runtime of the
// processes that run under the default profile cannot do without. They are
// allowed upstream too; this says why they must stay.
func TestTheRuntimeOfTheInitIsAllowed(t *testing.T) {
	needed := []string{
		"pidfd_open", "pidfd_send_signal", "waitid", // how os/exec starts and waits for a child
		"rt_sigaction", "rt_sigprocmask", "rt_sigreturn", "sigaltstack", "tgkill", // signals and preemption
		"futex", "mmap", "munmap", "madvise", "nanosleep", "sched_yield", "sched_getaffinity", // scheduler and memory
		"epoll_create1", "epoll_ctl", "epoll_pwait", "eventfd2", "pipe2", // the network poller
		"wait4", "exit_group", "execve", "getpid", "gettid", "kill", "prctl", "close_range", "capget", "capset",
	}
	eachProgram(t, func(t *testing.T, r Ruleset, a arch, p Program) {
		calls := append([]string(nil), needed...)
		if a.goarch == "amd64" {
			calls = append(calls, "arch_prctl") // sets the thread pointer on amd64
		}
		for _, name := range calls {
			got, err := emulate(p, call{nr: a.number(t, name), arch: a.audit})
			if err != nil {
				t.Fatal(err)
			}
			if got != actAllow {
				t.Errorf("%s: the program answers %s, want ALLOW: the Go runtime needs it", name, show(got))
			}
		}
	})
}

func TestNamed(t *testing.T) {
	for _, name := range []string{"default", "compat"} {
		r, err := Named(name)
		if err != nil {
			t.Errorf("Named(%q): %v", name, err)
			continue
		}
		if r.Name() != name {
			t.Errorf("Named(%q).Name() = %q", name, r.Name())
		}
		if _, err := r.Program(); err != nil {
			t.Errorf("%s: Program: %v", name, err)
		}
	}

	r, err := Named("off")
	if !errors.Is(err, ErrNoFilter) {
		t.Errorf(`Named("off"): error = %v, want ErrNoFilter`, err)
	}
	if _, err := r.Program(); err == nil {
		t.Error(`the Ruleset returned with ErrNoFilter builds a program: "off" must install nothing`)
	}

	for _, name := range []string{"", "Default", "DEFAULT", "default ", "unconfined", "denylist", "strict", "allow"} {
		r, err := Named(name)
		if err == nil || errors.Is(err, ErrNoFilter) {
			t.Errorf("Named(%q): error = %v, want an unknown-profile error", name, err)
			continue
		}
		if !strings.Contains(err.Error(), `"default"`) || !strings.Contains(err.Error(), `"compat"`) {
			t.Errorf("Named(%q): the error does not say which profiles exist: %v", name, err)
		}
		if _, err := r.Program(); err == nil {
			t.Errorf("Named(%q) failed and its Ruleset still builds a program", name)
		}
	}
}

func TestZeroRulesetIsNoProfile(t *testing.T) {
	var r Ruleset
	if r.Name() != "" {
		t.Errorf("Name() = %q", r.Name())
	}
	if p, err := r.Program(); err == nil {
		t.Errorf("Program() of the zero Ruleset: %d instructions and no error", p.Len())
	}
	if _, err := r.ProgramFor("amd64"); err == nil {
		t.Error("ProgramFor of the zero Ruleset: no error")
	}
	if _, err := r.OCI(); err == nil {
		t.Error("OCI of the zero Ruleset: no error")
	}
}

func TestProgramForUnknownArchitecture(t *testing.T) {
	r, err := Named("default")
	if err != nil {
		t.Fatal(err)
	}
	for _, goarch := range []string{"", "386", "arm", "riscv64", "x86_64", "aarch64", "AMD64"} {
		if _, err := r.ProgramFor(goarch); err == nil || !strings.Contains(err.Error(), "amd64 and arm64") {
			t.Errorf("ProgramFor(%q): error = %v, want one that names the two architectures", goarch, err)
		}
	}
}
