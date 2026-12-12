package image

import (
	"errors"
	"strings"
	"testing"
)

const hexA = "a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"

func TestParseReferenceCanonicalForm(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
		key  string
	}{
		{"alpine", "docker.io/library/alpine:latest", "docker.io/library/alpine:latest"},
		{"alpine:3.24", "docker.io/library/alpine:3.24", "docker.io/library/alpine:3.24"},
		{"docker.io/library/alpine:3.24", "docker.io/library/alpine:3.24", "docker.io/library/alpine:3.24"},
		{"index.docker.io/library/alpine:3.24", "docker.io/library/alpine:3.24", "docker.io/library/alpine:3.24"},
		{"Registry.Example/team/tool:1", "registry.example/team/tool:1", "registry.example/team/tool:1"},
		{"team/tool", "docker.io/team/tool:latest", "docker.io/team/tool:latest"},
		{"localhost:5000/a", "localhost:5000/a:latest", "localhost:5000/a:latest"},
		{"ghcr.io/o/r@sha256:" + hexA, "ghcr.io/o/r@sha256:" + hexA, "ghcr.io/o/r@sha256:" + hexA},
		// The tag beside a digest is a note: the key leaves it out, the
		// canonical text keeps it.
		{"alpine:3.24@sha256:" + hexA, "docker.io/library/alpine:3.24@sha256:" + hexA, "docker.io/library/alpine@sha256:" + hexA},
	} {
		r, err := ParseReference(tc.in)
		if err != nil {
			t.Errorf("ParseReference(%q): %v", tc.in, err)
			continue
		}
		if r.String() != tc.want || r.Key() != tc.key {
			t.Errorf("ParseReference(%q) = %s (key %s), want %s (key %s)", tc.in, r, r.Key(), tc.want, tc.key)
		}
		// Parsing the canonical text gives the same reference again.
		again, err := ParseReference(r.String())
		if err != nil || again != r {
			t.Errorf("canonical text %q parses to %+v, %v; want %+v", r, again, err, r)
		}
	}
}

func TestParseReferenceRefusals(t *testing.T) {
	for _, in := range []string{
		"",
		"has space/x",
		"UPPER/case",
		"x:",
		"x:-tag",
		"x@sha256:" + strings.Repeat("A", 64),
		"x@sha256:abc",
		"x@sha512:" + strings.Repeat("a", 64),
		"reg.example:99999/x",
		"reg.example:0/x",
		"-bad.example/x",
		"reg..example/x",
		"reg.example/",
		"reg.example/a//b",
		"reg.example/a/-b",
		"reg.example/a/b-",
		"reg.example/a/*",
		"café.example/x",
		strings.Repeat("a", maxReferenceLen+1),
		"x\x00y",
		"../../etc/passwd",
	} {
		_, err := ParseReference(in)
		if !errors.Is(err, ErrBadReference) {
			t.Errorf("ParseReference(%q) = %v, want ErrBadReference", clip(in), err)
		}
	}
}

func TestPlainHTTPRegistries(t *testing.T) {
	for in, want := range map[string]bool{
		"localhost/a":              true,
		"localhost:5000/a":         true,
		"foo.localhost/a":          true,
		"printer.local:5000/a":     true,
		"127.0.0.1:5000/a":         true,
		"10.0.0.5:8080/a/b:c":      true,
		"192.168.1.1/a":            true,
		"172.16.0.1/a":             true,
		"169.254.169.254/a":        true,
		"0.0.0.0/a":                true,
		"docker.io/library/alpine": false,
		"ghcr.io/o/r":              false,
		"8.8.8.8/a":                false,
		"registry.example/a":       false,
	} {
		r, err := ParseReference(in)
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		if got, _ := r.plainHTTP(); got != want {
			t.Errorf("plainHTTP(%q) = %v, want %v", in, got, want)
		}
	}
}
