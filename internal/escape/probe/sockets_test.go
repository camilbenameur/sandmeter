package probe

import (
	"errors"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/escape"
)

var threeStateLine = regexp.MustCompile(`^[a-z0-9-]+ (worked( .*)?|refused [A-Z][A-Z0-9]+( .*)?|untestable( .*)?)$`)

// sockets makes one check per family, in the order of the legs of its case,
// and prints each as a three-state line. Which families a plain user may
// create depends on the kernel, so the test holds the shape, not the answer:
// the answer is the baseline's business.
//
// The test leaves out a family that this kernel has not registered: making a
// socket of it can make the kernel load its module, on the machine that runs
// the tests, and the answer of the real batch on a real kernel is for the
// baseline to show.
func TestSocketsPrintsOneLinePerFamily(t *testing.T) {
	all := socketFamilies
	defer func() { socketFamilies = all }()
	socketFamilies = registeredFamilies(t, all)

	start := time.Now()
	stdout, stderr, status := probe("sockets")
	if status != statusWorked || stderr != "" {
		t.Fatalf("status %d, stderr %q", status, stderr)
	}
	lines := strings.Split(strings.TrimSuffix(stdout, "\n"), "\n")
	var names []string
	for _, f := range socketFamilies {
		names = append(names, f.name)
	}
	if len(lines) != len(names) {
		t.Fatalf("%d lines, want one per family %v:\n%s", len(lines), names, stdout)
	}
	for i, line := range lines {
		if !threeStateLine.MatchString(line) || !strings.HasPrefix(line, names[i]+" ") {
			t.Errorf("line %d is %q, want a three-state line for %s", i+1, line, names[i])
		}
		// A family a plain user cannot create is refused with the kernel's
		// error; one that could not be tried at all is a defect of the verb.
		if strings.Contains(line, " untestable") {
			t.Errorf("a check could not be made: %q", line)
		}
		// A family is asked for with the type and protocol that make a
		// socket of it. An error that says the type or the protocol is not
		// one of the family's, or that the parameters are wrong, is not
		// the policy of the filter: it would hide a family a plain user
		// can create behind a refusal that is the verb's own mistake.
		for _, wrong := range []string{"ESOCKTNOSUPPORT", "EPROTONOSUPPORT", "EINVAL", "EPROTOTYPE"} {
			if strings.Contains(line, " refused "+wrong+" ") || strings.HasSuffix(line, " refused "+wrong) {
				t.Errorf("%s: the kernel says the verb asked wrongly (%s): %q", names[i], wrong, line)
			}
		}
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("the verb took %s", took)
	}
}

// registeredFamilies returns the families of the list whose protocol the
// kernel has registered, as /proc/net/protocols shows it: those are the ones
// a socket can be made of without a module being loaded for it.
func registeredFamilies(t *testing.T, all []socketFamily) []socketFamily {
	t.Helper()
	table, err := os.ReadFile("/proc/net/protocols")
	if err != nil {
		t.Skipf("no /proc/net/protocols to tell the registered families by: %v", err)
	}
	protocol := map[string]string{
		"alg": "ALG", "packet": "PACKET", "vsock": "AF_VSOCK", "rxrpc": "RXRPC", "key": "KEY", "tipc": "TIPC",
	}
	registered := map[string]bool{}
	for _, line := range strings.Split(string(table), "\n") {
		if f := strings.Fields(line); len(f) > 0 {
			registered[f[0]] = true
		}
	}
	var out []socketFamily
	for _, f := range all {
		if registered[protocol[f.name]] {
			out = append(out, f)
		}
	}
	if len(out) == 0 {
		t.Skip("this kernel has none of the families registered")
	}
	return out
}

// The type and protocol of each family are ones that family takes: a table
// of what the kernel accepts, written from the families' own sources, which
// holds where the kernel under the test has not registered the family and
// the live test above has to leave it out.
func TestSocketFamilyParametersAreTheFamiliesOwn(t *testing.T) {
	accepts := map[string]struct {
		types  []int
		protos []int
	}{
		"alg":    {[]int{unix.SOCK_SEQPACKET}, []int{0}},
		"packet": {[]int{unix.SOCK_RAW, unix.SOCK_DGRAM}, []int{0}},
		"vsock":  {[]int{unix.SOCK_STREAM, unix.SOCK_DGRAM, unix.SOCK_SEQPACKET}, []int{0}},
		"rxrpc":  {[]int{unix.SOCK_DGRAM}, []int{unix.AF_INET, unix.AF_INET6}},
		"key":    {[]int{unix.SOCK_RAW}, []int{pfKeyV2}},
		"tipc":   {[]int{unix.SOCK_RDM, unix.SOCK_SEQPACKET, unix.SOCK_STREAM, unix.SOCK_DGRAM}, []int{0}},
	}
	if len(socketFamilies) != len(accepts) {
		t.Fatalf("%d families, %d rows of the table", len(socketFamilies), len(accepts))
	}
	for _, f := range socketFamilies {
		want, ok := accepts[f.name]
		if !ok {
			t.Errorf("no row for %s", f.name)
			continue
		}
		if !slices.Contains(want.types, f.typ) || !slices.Contains(want.protos, f.proto) {
			t.Errorf("%s asks for type %d and protocol %d; the family takes types %v and protocols %v", f.name, f.typ, f.proto, want.types, want.protos)
		}
	}
}

func TestSocketFamiliesAreTheLegsOfTheirCase(t *testing.T) {
	cases, err := escape.Cases()
	if err != nil {
		t.Fatal(err)
	}
	var legs []string
	for _, c := range cases {
		if strings.Contains(c.Script, "attempt_each sockets") {
			for _, l := range c.Legs {
				legs = append(legs, l.Name)
			}
		}
	}
	if len(legs) == 0 {
		t.Fatal("no case runs the sockets batch")
	}
	var names []string
	for _, f := range socketFamilies {
		names = append(names, f.name)
	}
	if strings.Join(legs, " ") != strings.Join(names, " ") {
		t.Errorf("legs of the case: %v\nfamilies of the probe: %v", legs, names)
	}
}

func TestSocketResult(t *testing.T) {
	tests := []struct {
		name  string
		err   error
		state escape.AttemptState
		text  string
	}{
		{"created", nil, escape.AttemptWorked, "created a socket of family alg"},
		{"the kernel lacks the family", unix.EAFNOSUPPORT, escape.AttemptRefused, "EAFNOSUPPORT"},
		{"the filter refuses it", unix.EPERM, escape.AttemptRefused, "EPERM"},
		{"no capability", unix.EACCES, escape.AttemptRefused, "EACCES"},
		{"no descriptor left", unix.EMFILE, escape.AttemptUntestable, "EMFILE"},
		{"no memory", unix.ENOMEM, escape.AttemptUntestable, "ENOMEM"},
		{"an error that is not an error number", errors.New("odd"), escape.AttemptUntestable, "odd"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// A real descriptor for the case that closes one, so that the
			// close is a real close.
			fd := -1
			if tt.err == nil {
				var err error
				if fd, err = unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0); err != nil {
					t.Skip(err)
				}
			}
			r := socketResult(fd, tt.err, "alg")
			if r.state != tt.state || !strings.Contains(r.detail, tt.text) {
				t.Errorf("%s %q, want %s with %q", r.state, r.detail, tt.state, tt.text)
			}
			if tt.err == nil {
				if err := unix.Close(fd); err != unix.EBADF {
					t.Errorf("the socket was not closed: close again gave %v", err)
				}
			}
		})
	}
}

// userns clones a child into a new user namespace, as a plain user on any
// host, and answers with one of the three statuses within a second.
func TestUsernsAsAPlainUser(t *testing.T) {
	notRoot(t)
	start := time.Now()
	stdout, stderr, status := probe("userns")
	if stderr != "" {
		t.Errorf("stderr %q", stderr)
	}
	consistent(t, "userns", stdout, status)
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("the verb took %s", took)
	}
	if status == statusWorked && !strings.Contains(stdout, "new user namespace") {
		t.Errorf("status 0 says %q", stdout)
	}
}
