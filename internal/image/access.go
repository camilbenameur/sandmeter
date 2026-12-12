package image

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// ErrDenied is the error of a reference the caller may not use or may not
// have pulled, wrapped with the reference and the setting of the operator
// file that would allow it.
var ErrDenied = errors.New("image not allowed")

// Caller says on whose behalf an image is asked for.
type Caller int

const (
	// Member is anybody whose request the root side serves: a member of the
	// group that may connect, and root itself when it starts a session like
	// one. It is the zero value: a caller nobody named is held to the rules.
	Member Caller = iota
	// Operator is root administering the store: its own "image pull".
	// Nothing in Access restricts it.
	Operator
)

// Access decides which images a session may run on and whether asking for
// one may make the root side fetch it. It is built from three settings of
// the operator file and holds nothing else.
//
// The rules, for a member:
//
//   - an image may be used when it is the default image or when its
//     reference matches one of the patterns;
//   - an image that may be used and is not in the store is pulled for the
//     member when it is the default image and that one is pinned by a
//     digest, or when the operator turned member pulls on.
//
// A nil *Access allows a member nothing.
type Access struct {
	def      Reference
	patterns []pattern
	pulls    bool
	// plainHTTP is the test option that lets a registry on this machine or
	// on a private network be spoken to in clear text.
	plainHTTP bool
}

// pattern is one entry of the operator's list.
type pattern struct {
	text     string
	registry string
	path     []string
	tag      string
	digest   string
}

// NewAccess builds the rules from the default image, the patterns of the
// other images members may use, and whether a member's request may trigger
// a pull.
//
// A pattern is a reference with every part written out, in which a star
// stands for any run of characters inside one component of the repository
// path, or inside the tag:
//
//	docker.io/library/*          any image of that namespace, any tag or digest
//	ghcr.io/example/build-*:1.*  a tag that matches, and no digest
//	quay.io/example/tool@sha256:...  exactly that content
//
// A star never crosses a slash and never stands in the registry: a pattern
// names the host it trusts. A pattern without tag or digest matches every
// tag and every digest of the repositories it matches. A pattern with a tag
// does not match a reference that carries a digest, because the tag beside
// a digest is a note that nothing checks.
func NewAccess(defaultImage string, allow []string, memberPulls bool) (*Access, error) {
	def, err := ParseReference(defaultImage)
	if err != nil {
		return nil, fmt.Errorf("default image: %w", err)
	}
	a := &Access{def: def, pulls: memberPulls}
	for _, text := range allow {
		p, err := parsePattern(text)
		if err != nil {
			return nil, err
		}
		a.patterns = append(a.patterns, p)
	}
	return a, nil
}

func parsePattern(text string) (pattern, error) {
	bad := func(format string, args ...any) (pattern, error) {
		return pattern{}, fmt.Errorf("image pattern %s: %s", strconv.Quote(clip(text)), fmt.Sprintf(format, args...))
	}
	if text == "" || len(text) > maxReferenceLen {
		return bad("it is empty or longer than %d bytes", maxReferenceLen)
	}
	p := pattern{text: text}
	name, digest, pinned := strings.Cut(text, "@")
	if pinned {
		if _, err := digestHex(digest); err != nil {
			return bad("%v; a digest is written whole, without a star", err)
		}
		p.digest = digest
	}
	if i := strings.LastIndexByte(name, ':'); i > strings.LastIndexByte(name, '/') && strings.Contains(name, "/") {
		name, p.tag = name[:i], name[i+1:]
		if !validTag(p.tag, true) {
			return bad("%s is not a tag or a pattern of one", strconv.Quote(p.tag))
		}
	}
	registry, repository, ok := strings.Cut(name, "/")
	if !ok || !looksLikeHost(registry) {
		return bad("it does not start with a registry; write it out, as in %s", strconv.Quote(defaultRegistry+"/"+defaultNamespace+"/*"))
	}
	// Invariant: the registry of a pattern is a literal. A star there would
	// let the name of an image choose the host that root's side talks to.
	if strings.Contains(registry, "*") {
		return bad("a star cannot stand in the registry: name each registry in a pattern of its own")
	}
	registry = strings.ToLower(registry)
	if registry == defaultRegistryAlias {
		registry = defaultRegistry
	}
	if err := checkRegistry(registry); err != nil {
		return bad("%v", err)
	}
	if err := checkRepository(repository, true); err != nil {
		return bad("%v", err)
	}
	p.registry, p.path = registry, strings.Split(repository, "/")
	return p, nil
}

// glob reports whether s matches pattern, in which a star stands for any
// run of characters, empty included.
//
// It is the two-pointer algorithm that remembers only the last star, so the
// time is at most the product of the two lengths whatever the number of
// stars: the text is chosen by a member and the pattern by the operator, and
// neither may make the other expensive.
func glob(pattern, s string) bool {
	p, i := 0, 0
	star, mark := -1, 0
	for i < len(s) {
		switch {
		case p < len(pattern) && pattern[p] == '*':
			star, mark = p, i
			p++
		case p < len(pattern) && pattern[p] == s[i]:
			p++
			i++
		case star >= 0:
			// Let the last star take one more character.
			mark++
			p, i = star+1, mark
		default:
			return false
		}
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}

func (p pattern) matches(r Reference) bool {
	if p.registry != r.Registry {
		return false
	}
	parts := strings.Split(r.Repository, "/")
	if len(parts) != len(p.path) {
		return false
	}
	for i, part := range parts {
		if !glob(p.path[i], part) {
			return false
		}
	}
	switch {
	case p.digest != "":
		return r.Digest == p.digest
	case p.tag != "":
		// Invariant: a tag is believed only when it is what gets resolved.
		// Beside a digest it is decoration, so a pattern that allows a tag
		// allows no reference by digest.
		return r.Digest == "" && glob(p.tag, r.Tag)
	}
	return true
}

// AllowPlainHTTP lets Pull accept references whose registry would be
// contacted without TLS: this machine and private networks. It exists for
// tests against a registry on the loopback; the operator file has no
// setting for it, and a build that serves members never calls it.
func (a *Access) AllowPlainHTTP() *Access {
	a.plainHTTP = true
	return a
}

// checkTransport refuses a reference whose registry would be reached in
// clear text, unless the test option allows it.
//
// Invariant: nothing the root side fetches crosses the network without TLS.
// The registry client picks plain HTTP by itself for names and addresses of
// this machine and of private networks, so a name that looks like one is
// refused here, for every caller, root's own included: what arrives could
// be changed on the way, and the digest it is checked against would come
// from the same hands.
func checkTransport(r Reference, allow bool) error {
	if ok, why := r.plainHTTP(); ok && !allow {
		return fmt.Errorf("%w: %s would be fetched over plain HTTP (%s); registries are reached over TLS only", ErrDenied, r, why)
	}
	return nil
}

// Default returns the canonical reference of the default image.
func (a *Access) Default() string { return a.def.String() }

// Allow returns the patterns as the operator wrote them.
func (a *Access) Allow() []string {
	out := make([]string, 0, len(a.patterns))
	for _, p := range a.patterns {
		out = append(out, p.text)
	}
	return out
}

// MemberPulls reports whether a member's request may trigger the pull of an
// allowed image.
func (a *Access) MemberPulls() bool { return a.pulls }

// isDefault reports whether r names the default image: the same repository
// and the same digest when the default has one, the same tag and no digest
// otherwise.
func (a *Access) isDefault(r Reference) bool {
	if r.Name() != a.def.Name() {
		return false
	}
	if a.def.Digest != "" {
		return r.Digest == a.def.Digest
	}
	return r.Digest == "" && r.Tag == a.def.Tag
}

// Use reports whether the caller may run a session on the image ref names,
// supposing the store holds it. A refusal is ErrDenied.
func (a *Access) Use(c Caller, ref string) error {
	r, err := ParseReference(ref)
	if err != nil {
		return err
	}
	return a.use(c, r)
}

func (a *Access) use(c Caller, r Reference) error {
	if c == Operator {
		return nil
	}
	if a == nil {
		return fmt.Errorf("%w: %s: no image is open to members here", ErrDenied, r)
	}
	if a.isDefault(r) {
		return nil
	}
	for _, p := range a.patterns {
		if p.matches(r) {
			return nil
		}
	}
	return fmt.Errorf("%w: %s is neither the default image (%s) nor matched by a pattern of \"allow\" under [images] in the operator file; root adds one there to open it to members", ErrDenied, r, a.def)
}

// Pull reports whether a request of the caller for the image ref names may
// make the root side fetch it. A refusal is ErrDenied. An image the caller
// may not use may not be pulled for it either.
func (a *Access) Pull(c Caller, ref string) error {
	r, err := ParseReference(ref)
	if err != nil {
		return err
	}
	if err := checkTransport(r, a != nil && a.plainHTTP); err != nil {
		return err
	}
	if c == Operator {
		return nil
	}
	if err := a.use(c, r); err != nil {
		return err
	}
	// Invariant: what a member can make root fetch is content the operator
	// fixed (the default image by its digest) or a class of references the
	// operator opened to pulls on purpose. Nothing else leaves the machine
	// on a member's word.
	if a.pulls || a.isDefault(r) && a.def.Pinned() {
		return nil
	}
	if a.isDefault(r) {
		return fmt.Errorf("%w: %s is not in the store, and it is not pinned by a digest, so only root pulls it: run \"sandmeterd image pull %s\" as root, pin \"default\" under [images] in the operator file by its digest, or set \"pull = true\" there", ErrDenied, r, r)
	}
	return fmt.Errorf("%w: %s is not in the store and members may not have it pulled: run \"sandmeterd image pull %s\" as root, or set \"pull = true\" under [images] in the operator file", ErrDenied, r, r)
}
