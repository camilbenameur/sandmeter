package image

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// ErrBadReference is the error of a text that is not an image reference,
// wrapped with what is wrong with it.
var ErrBadReference = errors.New("not an image reference")

// The registry a reference without one belongs to, the alias it is also
// known under, and the tag of a reference without tag or digest.
const (
	defaultRegistry      = "docker.io"
	defaultRegistryAlias = "index.docker.io"
	defaultNamespace     = "library"
	defaultTag           = "latest"
)

// maxReferenceLen bounds the text of a reference. A repository name is at
// most 255 bytes, a tag 128 and a digest 71.
const maxReferenceLen = 512

// Reference is an image reference in canonical form: every part written
// out, so that two texts which name the same image are the same Reference.
// "alpine", "alpine:latest" and "docker.io/library/alpine:latest" are one.
//
// The store keys what it holds by this form, and the operator's patterns
// are matched against it. It is parsed here, by a few lines that link
// nothing: the registry client has a parser too, and stays in the process
// that talks to registries.
type Reference struct {
	// Registry is the host of the registry, in lower case, with its port
	// when the reference gives one: "docker.io", "registry.example:5000".
	Registry string
	// Repository is the path of the repository on the registry:
	// "library/alpine".
	Repository string
	// Tag is the tag, or empty for a reference that has a digest and no
	// tag. Beside a digest it is a note for the reader: the digest alone
	// says what is fetched.
	Tag string
	// Digest is "sha256:" and 64 hexadecimal digits, or empty.
	Digest string
}

// ParseReference reads an image reference as the container tools write
// them and returns its canonical form. A text that is not a reference is
// ErrBadReference.
func ParseReference(s string) (Reference, error) {
	bad := func(format string, args ...any) (Reference, error) {
		return Reference{}, fmt.Errorf("%s: %w: %s", strconv.Quote(clip(s)), ErrBadReference, fmt.Sprintf(format, args...))
	}
	switch {
	case s == "":
		return bad("it is empty")
	case len(s) > maxReferenceLen:
		return bad("it is %d bytes long, more than %d", len(s), maxReferenceLen)
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] > '~' {
			return bad("it holds a space or a character outside ASCII")
		}
	}

	name, digest, pinned := strings.Cut(s, "@")
	if pinned {
		if _, err := digestHex(digest); err != nil {
			return bad("%v", err)
		}
	}
	tag := ""
	if i := strings.LastIndexByte(name, ':'); i > strings.LastIndexByte(name, '/') {
		name, tag = name[:i], name[i+1:]
		if !validTag(tag, false) {
			return bad("%s is not a tag", strconv.Quote(tag))
		}
	}

	// The first component is a registry when it looks like a host: it has a
	// dot or a port, or is "localhost". Otherwise the whole name is a
	// repository of the default registry.
	registry, repository := defaultRegistry, name
	if first, rest, ok := strings.Cut(name, "/"); ok && looksLikeHost(first) {
		registry, repository = strings.ToLower(first), rest
	} else if !ok {
		repository = defaultNamespace + "/" + name
	}
	if registry == defaultRegistryAlias {
		registry = defaultRegistry
	}
	if err := checkRegistry(registry); err != nil {
		return bad("%v", err)
	}
	if err := checkRepository(repository, false); err != nil {
		return bad("%v", err)
	}
	if tag == "" && digest == "" {
		tag = defaultTag
	}
	return Reference{Registry: registry, Repository: repository, Tag: tag, Digest: digest}, nil
}

// clip cuts a text that came from outside to a length fit for a message.
func clip(s string) string {
	const max = 200
	if len(s) > max {
		return s[:max] + "..."
	}
	return s
}

func looksLikeHost(s string) bool {
	return strings.ContainsAny(s, ".:") || s == "localhost"
}

// digestHex returns the hexadecimal part of a "sha256:..." digest. Only
// SHA-256 is accepted: it is the one digest every part of the pull checks.
//
// Invariant: a digest that passes is 64 characters of [0-9a-f]. File names
// of the store are built from it and from nothing else that came from
// outside.
func digestHex(d string) (string, error) {
	h, ok := strings.CutPrefix(d, "sha256:")
	if !ok || len(h) != 64 {
		return "", fmt.Errorf("%s is not a sha256 digest", strconv.Quote(clip(d)))
	}
	for i := 0; i < len(h); i++ {
		if c := h[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return "", fmt.Errorf("%s is not a sha256 digest", strconv.Quote(clip(d)))
		}
	}
	return h, nil
}

func alnum(c byte, upper bool) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || upper && c >= 'A' && c <= 'Z'
}

// validTag reports whether s is a tag: a letter, digit or underscore, then
// up to 127 letters, digits, underscores, dots and dashes. With wild, a
// star may stand anywhere: the tag of a pattern.
func validTag(s string, wild bool) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case alnum(c, true), c == '_', wild && c == '*':
		case (c == '.' || c == '-') && i > 0:
		default:
			return false
		}
	}
	return true
}

// checkRegistry holds the host of a registry to the form "name[:port]",
// where name is a DNS name or an IPv4 address.
func checkRegistry(reg string) error {
	host, port, hasPort := strings.Cut(reg, ":")
	if hasPort {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
			return fmt.Errorf("%s is not a port", strconv.Quote(port))
		}
	}
	if host == "" || len(host) > 253 {
		return fmt.Errorf("%s is not the name of a registry", strconv.Quote(reg))
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("%s is not the name of a registry", strconv.Quote(reg))
		}
		for i := 0; i < len(label); i++ {
			if !alnum(label[i], false) && label[i] != '-' {
				return fmt.Errorf("%s is not the name of a registry", strconv.Quote(reg))
			}
		}
	}
	return nil
}

// checkRepository holds the path of a repository to lower-case components
// of letters and digits, separated inside a component by dots, underscores
// and dashes. With wild, a star may stand anywhere in a component: the path
// of a pattern.
func checkRepository(repo string, wild bool) error {
	if repo == "" || len(repo) > 255 {
		return fmt.Errorf("%s is not the name of a repository", strconv.Quote(repo))
	}
	for _, c := range strings.Split(repo, "/") {
		ok := c != ""
		for i := 0; ok && i < len(c); i++ {
			switch ch := c[i]; {
			case alnum(ch, false), wild && ch == '*':
			case ch == '.' || ch == '_' || ch == '-':
				// A separator stands between two other characters.
				ok = i > 0 && i < len(c)-1
			default:
				ok = false
			}
		}
		if !ok {
			return fmt.Errorf("%s is not the name of a repository (lower-case letters, digits, and dots, underscores or dashes inside a component)", strconv.Quote(repo))
		}
	}
	return nil
}

// Name returns the registry and the repository: "docker.io/library/alpine".
func (r Reference) Name() string { return r.Registry + "/" + r.Repository }

// String returns the canonical text of the reference.
func (r Reference) String() string {
	s := r.Name()
	if r.Tag != "" {
		s += ":" + r.Tag
	}
	if r.Digest != "" {
		s += "@" + r.Digest
	}
	return s
}

// Pinned reports whether the reference names its content by digest.
func (r Reference) Pinned() bool { return r.Digest != "" }

// Key returns what decides which image a reference names: the name and the
// digest, or, without a digest, the name and the tag. A tag written beside
// a digest is not part of it. The store keys its references by it, and it
// is the text the fetcher is given.
func (r Reference) Key() string {
	if r.Digest != "" {
		return r.Name() + "@" + r.Digest
	}
	return r.Name() + ":" + r.Tag
}

// plainHTTP reports whether a registry client would be willing to speak to
// the registry of the reference without TLS, and says why: registries on
// this machine and on private networks are the ones tools traditionally
// reach in clear text.
func (r Reference) plainHTTP() (bool, string) {
	host, _, _ := strings.Cut(r.Registry, ":")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") {
		return true, "it names this machine"
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		switch {
		case addr.IsLoopback(), addr.IsUnspecified():
			return true, "it is an address of this machine"
		case addr.IsPrivate(), addr.IsLinkLocalUnicast():
			return true, "it is an address of a private network"
		}
	}
	return false, ""
}
