package changeset

// This file decides, for every entry of a verified change set, what applying
// it would do to the project as it is now. It opens nothing for writing.
//
// An entry becomes one of six actions: write (a regular file, as a new
// inode), link (a symbolic link), mkdir, delete, skip (left out, with a reason
// from a closed list) or conflict (the project differs from what the change
// is based on; left alone, with a reason). The plan is what a person reads
// before anything is written, and what Apply carries out.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
	"syscall"
)

// Action says what applying an entry does.
type Action string

// The actions of a plan.
const (
	// ActionWrite creates or replaces a regular file with the body of the
	// entry, as a new inode.
	ActionWrite Action = "write"
	// ActionLink creates or replaces a symbolic link.
	ActionLink Action = "link"
	// ActionMkdir creates a directory.
	ActionMkdir Action = "mkdir"
	// ActionDelete removes a file or a link, or an empty directory.
	ActionDelete Action = "delete"
	// ActionSkip leaves the entry out, for the Reason.
	ActionSkip Action = "skip"
	// ActionConflict leaves the entry out because the project changed since
	// the import, for the Reason. Nothing is overwritten.
	ActionConflict Action = "conflict"
)

// Reason is a word from the closed list below. It says why an entry was
// skipped or is in conflict, and, after an apply, why something was kept or
// removed.
type Reason string

// The reasons. The list is closed: every skip and every conflict of a plan,
// and every outcome of an apply that is not a plain success, carries one.
const (
	// ReasonName: the name is not a path that can be written: not valid
	// UTF-8, too long to carry, or not clean.
	ReasonName Reason = "name"
	// ReasonSpecial: a device, a FIFO, a socket or a hard link: never applied.
	ReasonSpecial Reason = "special"
	// ReasonNoHash: the signed manifest holds no content hash for the file,
	// so nothing vouches for its content.
	ReasonNoHash Reason = "no-hash"
	// ReasonBudget: the export left the body out: it hit a size or count
	// budget.
	ReasonBudget Reason = "budget"
	// ReasonTarget: the link target could not be carried as text.
	ReasonTarget Reason = "link-target"
	// ReasonAbsoluteLink: a link with an absolute target.
	ReasonAbsoluteLink Reason = "absolute-link"
	// ReasonParentLink: a directory above the path is a symbolic link, on
	// the project or in this change set.
	ReasonParentLink Reason = "parent-is-link"
	// ReasonParentNotDir: something above the path is neither a directory nor
	// a link.
	ReasonParentNotDir Reason = "parent-not-directory"
	// ReasonParentMissing: a directory above the path is absent from the
	// project and the change set does not create it.
	ReasonParentMissing Reason = "parent-missing"
	// ReasonSensitive: a path that is run or obeyed without being asked
	// (version-control data, hooks, agent, editor or CI configuration), not
	// named by the person applying.
	ReasonSensitive Reason = "sensitive"
	// ReasonNotSelected: outside the paths the person asked for.
	ReasonNotSelected Reason = "not-selected"
	// ReasonAlreadyApplied: the project already holds what the entry makes.
	ReasonAlreadyApplied Reason = "already-applied"
	// ReasonAlreadyAbsent: the entry deletes what is not there.
	ReasonAlreadyAbsent Reason = "already-absent"
	// ReasonNotImported: the entry deletes a path the import never held.
	ReasonNotImported Reason = "not-imported"
	// ReasonDirMetadata: only the mode of a directory changed, which is not
	// applied.
	ReasonDirMetadata Reason = "directory-metadata"
	// ReasonChanged: the project changed since the import: the file differs
	// from the one the change is based on.
	ReasonChanged Reason = "changed-on-host"
	// ReasonExists: the path is taken by something other than what the entry
	// would create.
	ReasonExists Reason = "exists-on-host"
	// ReasonMissing: the project no longer has what the entry modifies.
	ReasonMissing Reason = "missing-on-host"
	// ReasonKind: the entry changes what kind of thing the path is, and a
	// directory is on one side of it.
	ReasonKind Reason = "kind-changed"
	// ReasonBase: the entry and the import manifest disagree about the base.
	ReasonBase Reason = "base-mismatch"
	// ReasonLinkEscapes: a link whose target leads, or could be made to
	// lead, outside the project: the plan leaves it out, and an apply
	// removes a link that was created and resolved outside the project.
	ReasonLinkEscapes Reason = "link-escapes"
	// ReasonNotEmpty: a directory the sandbox deleted still holds files the
	// project has, and was kept (apply only).
	ReasonNotEmpty Reason = "not-empty"
	// ReasonFailed: the operation failed; the detail says how (apply only).
	ReasonFailed Reason = "failed"
)

// PlanReasons is the closed list, in the order of the constants.
var PlanReasons = []Reason{
	ReasonName, ReasonSpecial, ReasonNoHash, ReasonBudget, ReasonTarget, ReasonAbsoluteLink,
	ReasonParentLink, ReasonParentNotDir, ReasonParentMissing, ReasonSensitive, ReasonNotSelected,
	ReasonAlreadyApplied, ReasonAlreadyAbsent, ReasonNotImported, ReasonDirMetadata,
	ReasonChanged, ReasonExists, ReasonMissing, ReasonKind, ReasonBase,
	ReasonLinkEscapes, ReasonNotEmpty, ReasonFailed,
}

// Benign reports whether a reason leaves the project as the change set wants
// it: nothing was left undone.
func (r Reason) Benign() bool {
	switch r {
	case ReasonAlreadyApplied, ReasonAlreadyAbsent, ReasonDirMetadata:
		return true
	}
	return false
}

// Text returns a sentence fragment that says what the reason means.
func (r Reason) Text() string {
	switch r {
	case ReasonName:
		return "the name cannot be written as a path"
	case ReasonSpecial:
		return "a special file or a hard link, never applied"
	case ReasonNoHash:
		return "the signed manifest holds no content hash for it"
	case ReasonBudget:
		return "the export left it out for a size or count budget"
	case ReasonTarget:
		return "the link target could not be carried as text"
	case ReasonAbsoluteLink:
		return "a link to an absolute path"
	case ReasonParentLink:
		return "a directory above it is a symbolic link"
	case ReasonParentNotDir:
		return "something above it is not a directory"
	case ReasonParentMissing:
		return "a directory above it is missing from the project"
	case ReasonSensitive:
		return "a path that is run or obeyed without being asked; name it to apply it"
	case ReasonNotSelected:
		return "not among the paths asked for"
	case ReasonAlreadyApplied:
		return "the project already has it"
	case ReasonAlreadyAbsent:
		return "the project does not have it"
	case ReasonNotImported:
		return "the import never held this path"
	case ReasonDirMetadata:
		return "only the mode of a directory changed"
	case ReasonChanged:
		return "the project changed since the import"
	case ReasonExists:
		return "the project has something else there"
	case ReasonMissing:
		return "the project no longer has it"
	case ReasonKind:
		return "it changes what kind of thing the path is"
	case ReasonBase:
		return "the change and the import manifest disagree about its base"
	case ReasonLinkEscapes:
		return "the link leads, or could be made to lead, outside the project; it was left out or removed"
	case ReasonNotEmpty:
		return "the project has files in it, and it was kept"
	case ReasonFailed:
		return "the operation failed"
	}
	return string(r)
}

// PlanOptions are the choices of the person applying.
type PlanOptions struct {
	// Named lists paths the person named explicitly. A path that is
	// sensitive (tier refused) is applied only when it, or a directory above
	// it, is named here. These are paths, never patterns, compared as they
	// are written. A symbolic link that is sensitive only because of its
	// target text (docs/x leading to ../.git/hooks) is the exception: only
	// its own path or the path it leads to, named exactly, lets it through,
	// and a directory above it does not, since naming a directory does not
	// show the person that it holds such a link.
	Named []string
	// Only, when not empty, selects the entries at or below these paths;
	// everything else is skipped as not selected. The added directories
	// above a selected path come with it.
	Only []string
}

// Item is the plan for one entry of the manifest.
type Item struct {
	// Index is the position of the entry in the manifest.
	Index int
	// Entry is the entry.
	Entry  ExportEntry
	Action Action
	// Reason is set for ActionSkip and ActionConflict.
	Reason Reason
	// Tier and Why say how sensitive the path is, and what runs or obeys it.
	Tier Tier
	Why  string
	// Mode is the mode a created file or directory gets: 0644 or 0755.
	Mode fs.FileMode

	// base is what the project had to hold for the entry to apply: used again
	// at the moment of the write.
	base baseState
}

// baseState is what a modification or a deletion expects to find.
type baseState struct {
	kind   string // TypeFile, TypeDir, TypeSymlink, or "" for nothing
	sha256 string
	target string
}

// Plan is the list of what an apply would do.
type Plan struct {
	// Project is the project directory.
	Project string
	// Verified is the change set the plan is for.
	Verified *Verified
	// Items has one item per entry of the manifest, in its order.
	Items []Item
	// Truncated says that the manifest does not list every path the session
	// changed, and Omitted how many paths it knows of and left out (0 when
	// it never counted them): whatever the plan does, the project does not
	// match the sandbox afterwards.
	Truncated bool
	Omitted   int64
}

// Count returns the number of items with an action.
func (p *Plan) Count(a Action) int {
	n := 0
	for _, it := range p.Items {
		if it.Action == a {
			n++
		}
	}
	return n
}

// Plan works out what applying v to the project directory would do. It reads
// the project and writes nothing.
func (v *Verified) Plan(project string, opts PlanOptions) (*Plan, error) {
	return v.plan(project, opts, false)
}

// plan is Plan; ignoreTier reports sensitive paths as if they were named, for
// a listing that shows the tier in a column of its own.
func (v *Verified) plan(project string, opts PlanOptions, ignoreTier bool) (*Plan, error) {
	for _, p := range append(append([]string{}, opts.Named...), opts.Only...) {
		if err := CheckPath(p); err != nil {
			return nil, fmt.Errorf("plan: the path %q: %w", p, err)
		}
	}
	root, err := os.OpenRoot(project)
	if err != nil {
		return nil, fmt.Errorf("plan: open the project: %w", err)
	}
	defer root.Close()
	pl := &planner{v: v, root: root, opts: opts, ignoreTier: ignoreTier, host: map[string]hostEntry{}}
	pl.byPath = make(map[string]int, len(v.Export.Entries))
	for i, e := range v.Export.Entries {
		if e.Skipped == "" && e.Path != "" {
			pl.byPath[e.Path] = i
		}
	}
	pl.selected = pl.selection()
	plan := &Plan{Project: project, Verified: v, Items: make([]Item, len(v.Export.Entries)), Truncated: v.Export.Status != StatusComplete, Omitted: v.Export.Omitted}
	pl.items = plan.Items
	for i, e := range v.Export.Entries {
		plan.Items[i] = pl.entry(i, e)
	}
	return plan, nil
}

type planner struct {
	v          *Verified
	root       *os.Root
	opts       PlanOptions
	ignoreTier bool
	byPath     map[string]int
	selected   map[int]bool
	items      []Item
	host       map[string]hostEntry
}

// hostEntry is what the project holds at a path.
type hostEntry struct {
	kind   string // "" absent, else TypeFile, TypeDir, TypeSymlink, TypeOther
	target string
	perm   fs.FileMode // the permission bits, for what exists
	err    error
}

// lookup describes the project at a path whose ancestors were checked to be
// directories.
func (p *planner) lookup(rel string) hostEntry {
	if h, ok := p.host[rel]; ok {
		return h
	}
	h := hostEntry{}
	fi, err := p.root.Lstat(rel)
	switch {
	case errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR):
	case err != nil:
		h.err = err
	default:
		h.kind = kindOf(fi.Mode())
		h.perm = fi.Mode().Perm()
		if h.kind == TypeSymlink {
			if t, err := p.root.Readlink(rel); err == nil {
				h.target = t
			} else {
				h.err = err
			}
		}
	}
	p.host[rel] = h
	return h
}

func kindOf(m fs.FileMode) string {
	switch {
	case m&fs.ModeSymlink != 0:
		return TypeSymlink
	case m.IsDir():
		return TypeDir
	case m.IsRegular():
		return TypeFile
	}
	return TypeOther
}

// hostHash returns the SHA-256 of the regular file at rel, opened without
// following a link.
func (p *planner) hostHash(rel string) (string, error) {
	return hashFileAt(p.root, rel)
}

// hashFileAt hashes a regular file of a root, refusing a link and anything
// that is not a regular file. O_NONBLOCK keeps a FIFO that replaced the file
// from blocking the open.
func hashFileAt(root *os.Root, name string) (string, error) {
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() {
		return "", errors.New("not a regular file")
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// selection returns the set of entries the person asked for, or nil when
// every entry is.
func (p *planner) selection() map[int]bool {
	if len(p.opts.Only) == 0 {
		return nil
	}
	sel := map[int]bool{}
	for i, e := range p.v.Export.Entries {
		if e.Skipped != "" || e.Path == "" {
			continue
		}
		for _, o := range p.opts.Only {
			if hasPrefixPath(e.Path, o) {
				sel[i] = true
			}
		}
	}
	// The directories the change set adds above a selected path come with it.
	for i := range sel {
		path := p.v.Export.Entries[i].Path
		for j := strings.LastIndexByte(path, '/'); j > 0; j = strings.LastIndexByte(path[:j], '/') {
			if k, ok := p.byPath[path[:j]]; ok {
				if e := p.v.Export.Entries[k]; e.Type == TypeDir && e.Op == OpAdd {
					sel[k] = true
				}
			}
		}
	}
	return sel
}

// named reports whether the person named the path, or a directory above it.
// A directory that the change set adds above a named path counts too: the
// named path cannot be written without it.
//
// A link that is sensitive only because of its target (see tierOf) is named
// by its own path or by the path it leads to, written exactly, and by nothing
// above them: naming "docs" says that the person has seen the files of docs,
// not that one of them is a link to ".git/hooks".
func (p *planner) named(i int, e ExportEntry) bool {
	byTarget := tierByTarget(e)
	for _, n := range p.opts.Named {
		if byTarget {
			if n == e.Path || n == path.Join(path.Dir(e.Path), e.Target) {
				return true
			}
			continue
		}
		if hasPrefixPath(e.Path, n) {
			return true
		}
		if e.Type == TypeDir && e.Op == OpAdd && strings.HasPrefix(n, e.Path+"/") {
			return true
		}
	}
	return false
}

// tierOf returns the tier of an entry: that of its path, and for a symbolic
// link the stricter of that and the one its target text would have as a path.
// A target such as "../.git/hooks" is how a link is made to lead to a place
// that is run without being asked.
func tierOf(e ExportEntry) (Tier, string) {
	t, rule := Classify(e.Path)
	if e.Type == TypeSymlink && t != TierRefused {
		if tt, trule := targetTier(e); tt == TierRefused {
			return tt, "link target: " + trule.Why
		}
	}
	return t, rule.Why
}

// targetTier classifies the names a link target passes through. A target
// that only moves around ("..", ".") names nothing.
func targetTier(e ExportEntry) (Tier, Rule) {
	if name := targetAsPath(e.Target); name != "" {
		return Classify(name)
	}
	return TierOrdinary, Rule{}
}

// tierByTarget reports whether a link is sensitive only because of its
// target.
func tierByTarget(e ExportEntry) bool {
	if e.Type != TypeSymlink {
		return false
	}
	if t, _ := Classify(e.Path); t == TierRefused {
		return false
	}
	t, _ := targetTier(e)
	return t == TierRefused
}

// targetAsPath drops the components of a link target that only move around
// ("", "." and ".."), so that what is left is the names it passes through.
func targetAsPath(target string) string {
	var keep []string
	for _, c := range strings.Split(target, "/") {
		if c != "" && c != "." && c != ".." {
			keep = append(keep, c)
		}
	}
	return strings.Join(keep, "/")
}

// linkStaysInside reports whether a link at linkPath with the given target
// text can only ever lead to a place inside the project, whatever else
// exists or is created there.
//
// Invariant: a target is accepted only when every ".." in it comes before the
// first name, and there are no more of them than directories above the link.
// Such a target starts at a directory of the project (the link's own
// directory, which is a real directory of the project because no entry is
// written through a link) and then only descends, so it cannot reach the
// outside whatever its names turn out to be: a name that does not exist now
// and is made a link or a directory later changes where inside the project
// the target ends, never whether it is inside. A ".." that comes after a name
// is refused for the opposite reason: the name before it may be a link to
// anywhere, or may not exist yet, and the target then ends at a place that
// cannot be known from its text.
func linkStaysInside(linkPath, target string) bool {
	depth := strings.Count(linkPath, "/")
	up, named := 0, false
	for _, c := range strings.Split(target, "/") {
		switch c {
		case "", ".":
		case "..":
			if named {
				return false
			}
			up++
		default:
			named = true
		}
	}
	return up <= depth
}

func modeOf(e ExportEntry) fs.FileMode {
	if e.Type == TypeDir || e.Mode&0o111 != 0 {
		return 0o755
	}
	return 0o644
}

// modeOver returns the mode a file gets when it replaces one that has the
// permission bits host: never a group or other bit the replaced file lacked.
//
// Invariant: a change the sandbox chose does not widen access to a file of the
// project. A private file (a key, a local configuration) that the sandbox
// edited stays as private as it was; the owner's bits are not restricted.
func modeOver(mode, host fs.FileMode) fs.FileMode {
	return mode & (host.Perm() | 0o700)
}

func skip(it Item, r Reason) Item {
	it.Action, it.Reason = ActionSkip, r
	return it
}

func conflict(it Item, r Reason) Item {
	it.Action, it.Reason = ActionConflict, r
	return it
}

// entry plans one entry.
func (p *planner) entry(i int, e ExportEntry) Item {
	it := Item{Index: i, Entry: e}
	// An entry that is only listed: nothing of it can be applied.
	switch e.Skipped {
	case SkippedSpecial:
		return skip(it, ReasonSpecial)
	case SkippedUnhashed:
		return skip(it, ReasonNoHash)
	case SkippedBudget:
		return skip(it, ReasonBudget)
	case SkippedTarget:
		return skip(it, ReasonTarget)
	case SkippedName, SkippedPathTooLong:
		return skip(it, ReasonName)
	}
	if e.Type == TypeOther {
		return skip(it, ReasonSpecial)
	}
	// Invariant: only a path that CheckPath accepts reaches the filesystem.
	if e.PathEscaped || CheckPath(e.Path) != nil {
		return skip(it, ReasonName)
	}
	it.Tier, it.Why = tierOf(e)
	it.Mode = modeOf(e)
	if e.Type == TypeSymlink && (strings.HasPrefix(e.Target, "/") || e.Target == "") {
		return skip(it, ReasonAbsoluteLink)
	}
	// Invariant: a link that is created never leads out of the project, now
	// or after any other change. This is decided from the text of the link
	// alone, so that nothing created later, by this change set or by anyone
	// else, can change it: see linkStaysInside.
	if e.Type == TypeSymlink && !linkStaysInside(e.Path, e.Target) {
		return skip(it, ReasonLinkEscapes)
	}
	if p.selected != nil && !p.selected[i] {
		return skip(it, ReasonNotSelected)
	}
	// Invariant: a path that is run or obeyed without being asked is applied
	// only when the person named it.
	if it.Tier == TierRefused && !p.ignoreTier && !p.named(i, e) {
		return skip(it, ReasonSensitive)
	}
	if r, act := p.checkParents(e); act != "" {
		if act == ActionSkip {
			return skip(it, r)
		}
		return conflict(it, r)
	}
	return p.base(it)
}

// checkParents walks the directories above the path, from the top. Each must
// be a real directory, on the project and in the change set: a link in the
// way, a file, or a hole makes the entry something that is not written.
//
// Invariant: no entry is applied through a link. A directory that the
// sandbox put where the project has a link (to .git, say) would otherwise
// be written through it.
func (p *planner) checkParents(e ExportEntry) (Reason, Action) {
	parts := strings.Split(e.Path, "/")
	for n := 1; n < len(parts); n++ {
		dir := strings.Join(parts[:n], "/")
		h := p.lookup(dir)
		if h.err != nil {
			return ReasonParentNotDir, ActionConflict
		}
		if h.kind == TypeSymlink {
			return ReasonParentLink, ActionSkip
		}
		if k, ok := p.byPath[dir]; ok {
			pe := p.v.Export.Entries[k]
			if pe.Op != OpDelete {
				switch pe.Type {
				case TypeSymlink:
					return ReasonParentLink, ActionSkip
				case TypeDir:
				default:
					return ReasonParentNotDir, ActionSkip
				}
				// The directory exists, or the plan creates it.
				if h.kind == TypeDir || p.willMkdir(k) {
					continue
				}
				if h.kind != "" {
					return ReasonParentNotDir, ActionConflict
				}
				return ReasonParentMissing, ActionConflict
			}
		}
		switch h.kind {
		case TypeDir:
		case "":
			if e.Op == OpDelete {
				return ReasonAlreadyAbsent, ActionSkip
			}
			return ReasonParentMissing, ActionConflict
		default:
			return ReasonParentNotDir, ActionConflict
		}
	}
	return "", ""
}

// willMkdir reports whether the entry at k, a directory the change set adds,
// is going to be created: it comes before its children in the manifest, so
// its item is known.
func (p *planner) willMkdir(k int) bool {
	return k < len(p.items) && p.items[k].Action == ActionMkdir
}

// base compares the project with what the entry is based on, and returns the
// item with its action.
func (p *planner) base(it Item) Item {
	e := it.Entry
	h := p.lookup(e.Path)
	if h.err != nil {
		return conflict(it, ReasonChanged)
	}
	imp, inImport := p.v.Import.Lookup(e.Path)
	switch e.Op {
	case OpAdd:
		return p.baseAdd(it, h, inImport)
	case OpModify:
		return p.baseModify(it, h, imp, inImport)
	case OpDelete:
		return p.baseDelete(it, h, imp, inImport)
	}
	return conflict(it, ReasonBase)
}

func (p *planner) baseAdd(it Item, h hostEntry, inImport bool) Item {
	e := it.Entry
	if inImport {
		// An addition of a path the import held: the manifest is not
		// consistent with itself; leave it alone.
		return conflict(it, ReasonBase)
	}
	if h.kind == "" {
		return setAction(it, e)
	}
	switch {
	case e.Type == TypeFile && h.kind == TypeFile:
		if sum, err := p.hostHash(e.Path); err == nil && sum == e.SHA256 {
			return skip(it, ReasonAlreadyApplied)
		}
	case e.Type == TypeDir && h.kind == TypeDir:
		return skip(it, ReasonAlreadyApplied)
	case e.Type == TypeSymlink && h.kind == TypeSymlink && h.target == e.Target:
		return skip(it, ReasonAlreadyApplied)
	}
	return conflict(it, ReasonExists)
}

func setAction(it Item, e ExportEntry) Item {
	switch e.Type {
	case TypeFile:
		it.Action = ActionWrite
	case TypeSymlink:
		it.Action = ActionLink
	case TypeDir:
		it.Action = ActionMkdir
	}
	return it
}

func (p *planner) baseModify(it Item, h hostEntry, imp ImportEntry, inImport bool) Item {
	e := it.Entry
	if !inImport {
		return conflict(it, ReasonBase)
	}
	if e.BaseSHA256 != "" && (imp.Type != TypeFile || imp.SHA256 != e.BaseSHA256) {
		return conflict(it, ReasonBase)
	}
	if imp.Type == TypeDir || e.Type == TypeDir {
		if imp.Type == TypeDir && e.Type == TypeDir {
			if h.kind == TypeDir {
				return skip(it, ReasonDirMetadata)
			}
			if h.kind == "" {
				return conflict(it, ReasonMissing)
			}
			return conflict(it, ReasonChanged)
		}
		// A directory replaced by a file or a link, or the other way round.
		// What is inside is not the entry's to remove or to move.
		return conflict(it, ReasonKind)
	}
	if h.kind == "" {
		return conflict(it, ReasonMissing)
	}
	// Already what the change makes?
	switch {
	case e.Type == TypeFile && h.kind == TypeFile:
		if sum, err := p.hostHash(e.Path); err == nil && sum == e.SHA256 {
			return skip(it, ReasonAlreadyApplied)
		}
	case e.Type == TypeSymlink && h.kind == TypeSymlink && h.target == e.Target:
		return skip(it, ReasonAlreadyApplied)
	}
	// The project must still hold what the import held.
	switch imp.Type {
	case TypeFile:
		if h.kind != TypeFile {
			return conflict(it, ReasonChanged)
		}
		if sum, err := p.hostHash(e.Path); err != nil || sum != imp.SHA256 {
			return conflict(it, ReasonChanged)
		}
	case TypeSymlink:
		if h.kind != TypeSymlink || h.target != imp.Target {
			return conflict(it, ReasonChanged)
		}
	default:
		return conflict(it, ReasonBase)
	}
	it.base = baseState{kind: imp.Type, sha256: imp.SHA256, target: imp.Target}
	if e.Type == TypeFile && h.kind == TypeFile {
		it.Mode = modeOver(it.Mode, h.perm)
	}
	return setAction(it, e)
}

func (p *planner) baseDelete(it Item, h hostEntry, imp ImportEntry, inImport bool) Item {
	e := it.Entry
	if !inImport {
		return skip(it, ReasonNotImported)
	}
	if h.kind == "" {
		return skip(it, ReasonAlreadyAbsent)
	}
	if e.Type != imp.Type || (e.BaseSHA256 != "" && e.BaseSHA256 != imp.SHA256) {
		return conflict(it, ReasonBase)
	}
	switch imp.Type {
	case TypeFile:
		if h.kind != TypeFile {
			return conflict(it, ReasonChanged)
		}
		if sum, err := p.hostHash(e.Path); err != nil || sum != imp.SHA256 {
			return conflict(it, ReasonChanged)
		}
	case TypeSymlink:
		if h.kind != TypeSymlink || h.target != imp.Target {
			return conflict(it, ReasonChanged)
		}
	case TypeDir:
		if h.kind != TypeDir {
			return conflict(it, ReasonChanged)
		}
	}
	it.Action = ActionDelete
	it.base = baseState{kind: imp.Type, sha256: imp.SHA256, target: imp.Target}
	return it
}
