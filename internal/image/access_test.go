package image

import (
	"errors"
	"strings"
	"testing"
)

const pinnedDefault = "docker.io/library/alpine:3.24@sha256:" + hexA

func mustAccess(t *testing.T, def string, allow []string, pulls bool) *Access {
	t.Helper()
	a, err := NewAccess(def, allow, pulls)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestPatterns(t *testing.T) {
	other := "sha256:" + strings.Repeat("b", 64)
	for _, tc := range []struct {
		pattern string
		ref     string
		want    bool
	}{
		// A star is one segment of the repository path.
		{"docker.io/library/*", "alpine", true},
		{"docker.io/library/*", "docker.io/library/alpine:3.24", true},
		{"docker.io/library/*", "docker.io/library/alpine@sha256:" + hexA, true},
		{"docker.io/library/*", "docker.io/team/alpine", false},
		{"docker.io/library/*", "docker.io/library/a/b", false},
		{"docker.io/*/alpine", "docker.io/team/alpine", true},
		{"docker.io/*/alpine", "docker.io/a/b/alpine", false},
		{"ghcr.io/example/*", "ghcr.io/example", false},
		// Never the registry.
		{"ghcr.io/example/*", "evil.example/example/tool", false},
		{"ghcr.io/example/*", "ghcr.io.evil.example/example/tool", false},
		// Without a tag or digest: any.
		{"ghcr.io/example/tool", "ghcr.io/example/tool:1", true},
		{"ghcr.io/example/tool", "ghcr.io/example/tool@sha256:" + hexA, true},
		{"ghcr.io/example/tool", "ghcr.io/example/other", false},
		// With a tag: that tag, and no digest.
		{"ghcr.io/example/tool:1", "ghcr.io/example/tool:1", true},
		{"ghcr.io/example/tool:1", "ghcr.io/example/tool:2", false},
		{"ghcr.io/example/tool:1", "ghcr.io/example/tool@sha256:" + hexA, false},
		{"ghcr.io/example/tool:1", "ghcr.io/example/tool:1@sha256:" + hexA, false},
		{"ghcr.io/example/tool:1.*", "ghcr.io/example/tool:1.4", true},
		{"ghcr.io/example/tool:1.*", "ghcr.io/example/tool:2.4", false},
		// With a digest: exactly that content.
		{"ghcr.io/example/tool@sha256:" + hexA, "ghcr.io/example/tool@sha256:" + hexA, true},
		{"ghcr.io/example/tool@sha256:" + hexA, "ghcr.io/example/tool:1@sha256:" + hexA, true},
		{"ghcr.io/example/tool@sha256:" + hexA, "ghcr.io/example/tool@" + other, false},
		{"ghcr.io/example/tool@sha256:" + hexA, "ghcr.io/example/tool:1", false},
		// The Docker Hub alias.
		{"index.docker.io/library/*", "alpine", true},
		// Parts of a name.
		{"ghcr.io/example/build-*", "ghcr.io/example/build-x", true},
		{"ghcr.io/example/build-*", "ghcr.io/example/other", false},
	} {
		a := mustAccess(t, pinnedDefault, []string{tc.pattern}, false)
		err := a.Use(Member, tc.ref)
		if got := err == nil; got != tc.want {
			t.Errorf("pattern %q, reference %q: allowed = %v (%v), want %v", tc.pattern, tc.ref, got, err, tc.want)
		}
		if err != nil && !errors.Is(err, ErrDenied) {
			t.Errorf("pattern %q, reference %q: %v is not ErrDenied", tc.pattern, tc.ref, err)
		}
	}
}

func TestBadPatterns(t *testing.T) {
	for _, p := range []string{
		"",
		"*/library/alpine",
		"*.example.com/x",
		"registry.*/x",
		"alpine",
		"library/*",
		"ghcr.io/example/tool@sha256:" + strings.Repeat("*", 64),
		"ghcr.io/example/tool@sha256:abc",
		"ghcr.io/Example/*",
		"ghcr.io/example/**/x:",
		"ghcr.io/example/tool:bad tag",
	} {
		if _, err := NewAccess(pinnedDefault, []string{p}, false); err == nil {
			t.Errorf("pattern %q was accepted", p)
		}
	}
	if _, err := NewAccess("not a reference", nil, false); err == nil {
		t.Error("a default image that is not a reference was accepted")
	}
}

func TestAccessRules(t *testing.T) {
	const allowed = "ghcr.io/example/tool:1"
	for _, tc := range []struct {
		name   string
		def    string
		pulls  bool
		caller Caller
		ref    string
		use    bool
		pull   bool
	}{
		{"operator pulls anything", pinnedDefault, false, Operator, "quay.io/x/y:z", true, true},
		{"member uses and pulls the pinned default", pinnedDefault, false, Member, pinnedDefault, true, true},
		{"member names the default by its digest only", pinnedDefault, false, Member, "alpine@sha256:" + hexA, true, true},
		{"member cannot pull another tag of the default", pinnedDefault, false, Member, "alpine:3.99", false, false},
		{"member uses an allowed image", pinnedDefault, false, Member, allowed, true, false},
		{"member pulls an allowed image when pulls are on", pinnedDefault, true, Member, allowed, true, true},
		{"member cannot use what is not listed", pinnedDefault, true, Member, "quay.io/x/y:z", false, false},
		{"default by tag is not pulled for a member", "docker.io/library/alpine:3.24", false, Member, "alpine:3.24", true, false},
		{"default by tag is pulled when pulls are on", "docker.io/library/alpine:3.24", true, Member, "alpine:3.24", true, true},
		{"plain HTTP is refused to the operator", pinnedDefault, true, Operator, "10.0.0.5:8080/a/b:c", true, false},
		{"plain HTTP is refused to a member", pinnedDefault, true, Member, "10.0.0.5:8080/a/b:c", true, false},
	} {
		a := mustAccess(t, tc.def, []string{allowed, "10.0.0.5:8080/*/*"}, tc.pulls)
		if got := a.Use(tc.caller, tc.ref) == nil; got != tc.use {
			t.Errorf("%s: Use allowed = %v, want %v", tc.name, got, tc.use)
		}
		err := a.Pull(tc.caller, tc.ref)
		if got := err == nil; got != tc.pull {
			t.Errorf("%s: Pull allowed = %v (%v), want %v", tc.name, got, err, tc.pull)
		}
		if err != nil && !errors.Is(err, ErrDenied) {
			t.Errorf("%s: %v is not ErrDenied", tc.name, err)
		}
	}
}

func TestPlainHTTPIsRefusedUnlessTheTestOptionIsSet(t *testing.T) {
	a := mustAccess(t, pinnedDefault, []string{"127.0.0.1:5000/*/*"}, true)
	const ref = "127.0.0.1:5000/test/img:v1"
	err := a.Pull(Operator, ref)
	if !errors.Is(err, ErrDenied) || !strings.Contains(err.Error(), "plain HTTP") || !strings.Contains(err.Error(), ref) {
		t.Fatalf("Pull of a loopback registry = %v", err)
	}
	if err := a.AllowPlainHTTP().Pull(Member, ref); err != nil {
		t.Fatalf("with the test option: %v", err)
	}
}

func TestRefusalsNameTheReferenceAndTheSetting(t *testing.T) {
	a := mustAccess(t, pinnedDefault, nil, false)
	err := a.Use(Member, "quay.io/x/y:z")
	if err == nil || !strings.Contains(err.Error(), "quay.io/x/y:z") || !strings.Contains(err.Error(), "allow") {
		t.Errorf("Use refusal = %v", err)
	}
	a = mustAccess(t, pinnedDefault, []string{"quay.io/x/*"}, false)
	err = a.Pull(Member, "quay.io/x/y:z")
	if err == nil || !strings.Contains(err.Error(), "quay.io/x/y:z") || !strings.Contains(err.Error(), "pull = true") {
		t.Errorf("Pull refusal = %v", err)
	}
	var none *Access
	if err := none.Pull(Member, "quay.io/x/y:z"); !errors.Is(err, ErrDenied) {
		t.Errorf("nil Access let a member pull: %v", err)
	}
	if err := none.Pull(Operator, "quay.io/x/y:z"); err != nil {
		t.Errorf("nil Access refused the operator: %v", err)
	}
	if err := a.Pull(Member, "not a ref"); !errors.Is(err, ErrBadReference) {
		t.Errorf("a bad reference: %v", err)
	}
}

func TestAccessAccessors(t *testing.T) {
	a := mustAccess(t, "alpine:3.24@sha256:"+hexA, []string{"ghcr.io/o/*"}, true)
	if a.Default() != pinnedDefault || !a.MemberPulls() || len(a.Allow()) != 1 || a.Allow()[0] != "ghcr.io/o/*" {
		t.Errorf("accessors: %q %v %v", a.Default(), a.MemberPulls(), a.Allow())
	}
}
