package image

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/layout"
	"github.com/camilbenameur/sandmeter/internal/untar"
)

// Pull fetches ref for linux/<runtime.GOARCH> and extracts every layer that
// is not in the store yet.
//
// # What is trusted
//
// Nothing that comes from the fetcher. It is a process that talks to a
// registry, and what it says is checked here:
//
//   - the digest of the image: for a reference that names one, the SHA-256
//     of the manifest bytes (or of the index bytes, when the reference
//     names an index, and then the manifest has to be one the index lists
//     for this platform) equals it;
//   - the SHA-256 of the configuration equals the digest the manifest gives
//     for it, and the configuration is for this platform;
//   - each layer is hashed as it is unpacked and equals the diff id that the
//     configuration lists for it. The store is keyed by that digest, so a
//     registry cannot get content cached under another's name.
//
// A reference without a digest is resolved by the registry: what Pull then
// records is the digest it was given, and a later Pull of the same tag may
// give another.
//
// Whether the caller may pull this reference at all is Access's question and
// is answered before Pull is called, except for one thing that is checked
// here for everybody: a registry reached without TLS is refused.
//
// A root process with no id base does not pull: there would be no account to
// run the fetcher under but root's.
func (s *Store) Pull(ctx context.Context, ref string) (Image, error) {
	r, err := ParseReference(ref)
	if err != nil {
		return Image{}, err
	}
	if err := checkTransport(r, s.Insecure); err != nil {
		return Image{}, err
	}
	cfg, err := s.spawnConfig()
	if err != nil {
		return Image{}, err
	}
	root, err := s.open()
	if err != nil {
		return Image{}, err
	}
	if err := s.sweep(ctx, root); err != nil {
		return Image{}, err
	}
	lim := s.Limits.withDefaults()

	sp := s.Spawner
	if sp == nil {
		sp = ExecSpawner{}
	}
	f, err := sp.Spawn(ctx, cfg)
	if err != nil {
		return Image{}, err
	}
	p := &pull{s: s, root: root, ref: r, lim: lim, f: f, frames: newFrameReader(withIdle(f.Output(), s.idle()+30*time.Second))}
	img, err := p.run(ctx)
	if err != nil {
		f.Kill()
		if werr := f.Wait(); werr != nil {
			err = fmt.Errorf("%w (%v)", err, werr)
		}
		return Image{}, err
	}
	img.FetchUnfiltered = len(s.FetchFilter) == 0
	return img, nil
}

func (s *Store) idle() time.Duration {
	if s.IdleTimeout > 0 {
		return s.IdleTimeout
	}
	return 60 * time.Second
}

func (s *Store) header() time.Duration {
	if s.HeaderTimeout > 0 {
		return s.HeaderTimeout
	}
	return 30 * time.Second
}

// spawnConfig decides the identity of the fetcher.
//
// Invariant: the registry client never runs as root. A root parent starts
// it under the id base plus layout.FetchIDOffset (or the ids it was given),
// which no account has and no sandbox maps; with neither an id base nor ids
// there is no such identity and no fallback to another, so the pull is
// refused. A parent that is not root starts it under its own ids.
func (s *Store) spawnConfig() (SpawnConfig, error) {
	cfg := SpawnConfig{Cgroup: s.FetchCgroup}
	if os.Geteuid() != 0 {
		return cfg, nil
	}
	uid, gid := s.FetchUID, s.FetchGID
	if uid == 0 {
		if s.IDShift == 0 {
			return cfg, errors.New("cannot pull an image as root without an id base: the registry client runs under the id base plus 65536, never as root; set id_base in the operator file, or pull as an ordinary user")
		}
		if uint64(s.IDShift)+layout.FetchIDOffset >= math.MaxUint32 {
			return cfg, fmt.Errorf("the id base %d leaves no room for the id of the image fetcher", s.IDShift)
		}
		uid = s.IDShift + layout.FetchIDOffset
	}
	if gid == 0 {
		gid = uid
	}
	cfg.UID, cfg.GID, cfg.SetIDs = uid, gid, true
	return cfg, nil
}

// pull is one Pull in progress.
type pull struct {
	s      *Store
	root   string
	ref    Reference
	lim    Limits
	f      Fetcher
	frames *frameReader
}

// fetchFailed is the error of a fetcher that reported a failure itself.
func fetchFailed(text []byte) error {
	return fmt.Errorf("the image fetcher failed: %s", strconv.Quote(clip(string(text))))
}

// expect reads the next frame, which has to be one of the types listed. A
// frame that tells the fetcher failed is an error whatever was expected.
func (p *pull) expect(types ...byte) (byte, []byte, error) {
	typ, payload, err := p.frames.next()
	if err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return 0, nil, errors.New("the image fetcher stopped before it was done: the stream is short")
		}
		return 0, nil, err
	}
	if typ == frameError {
		return 0, nil, fetchFailed(payload)
	}
	for _, t := range types {
		if typ == t {
			return typ, payload, nil
		}
	}
	return 0, nil, fmt.Errorf("%w: a frame %q where one of %q was due", errProtocol, typ, types)
}

func (p *pull) run(ctx context.Context) (Image, error) {
	req := request{
		Ref:             p.ref.Key(),
		OS:              "linux",
		Architecture:    runtime.GOARCH,
		PlainHTTP:       p.s.Insecure,
		MaxLayers:       p.lim.MaxLayers,
		HeaderTimeoutMS: p.s.header().Milliseconds(),
		IdleTimeoutMS:   p.s.idle().Milliseconds(),
		Filter:          p.s.FetchFilter,
	}
	line, err := json.Marshal(req)
	if err != nil {
		return Image{}, err
	}
	if _, err := p.f.Control().Write(append(line, '\n')); err != nil {
		return Image{}, fmt.Errorf("send the request to the image fetcher: %w", err)
	}

	var index, manifest, config []byte
	typ, payload, err := p.expect(frameIndex, frameManifest)
	if err != nil {
		return Image{}, err
	}
	if typ == frameIndex {
		index = bytes.Clone(payload)
		if _, payload, err = p.expect(frameManifest); err != nil {
			return Image{}, err
		}
	}
	manifest = bytes.Clone(payload)
	if _, payload, err = p.expect(frameConfig); err != nil {
		return Image{}, err
	}
	config = bytes.Clone(payload)

	v, err := verifyImage(p.ref, index, manifest, config, p.lim, runtime.GOARCH)
	if err != nil {
		return Image{}, err
	}

	diffHex := make([]string, len(v.diffIDs))
	dirs := make([]string, len(v.diffIDs))
	for i, d := range v.diffIDs {
		h, err := digestHex(d)
		if err != nil {
			return Image{}, err
		}
		diffHex[i] = h
		dirs[i] = p.s.layerDir(p.root, h)
	}
	if err := p.checkSpace(v, dirs); err != nil {
		return Image{}, err
	}

	var extracted []LayerStats
	var total int64
	done := map[string]bool{}
	for i := range v.diffIDs {
		if done[v.diffIDs[i]] {
			continue
		}
		done[v.diffIDs[i]] = true
		st, ok, err := p.layer(ctx, i, diffHex[i], dirs[i], p.lim.MaxImageBytes-total)
		if err != nil {
			return Image{}, fmt.Errorf("layer %d (%s): %w", i, v.diffIDs[i], err)
		}
		if ok {
			total += st.Bytes
			extracted = append(extracted, st)
		}
	}

	// Everything is in place: tell the fetcher, and hold it to a clean end.
	if _, err := p.f.Control().Write([]byte(cmdEnd + "\n")); err != nil {
		return Image{}, fmt.Errorf("tell the image fetcher it is done: %w", err)
	}
	if _, _, err := p.expect(frameDone); err != nil {
		return Image{}, err
	}
	p.f.Control().Close()
	if err := p.f.Wait(); err != nil {
		return Image{}, err
	}

	file := imageFile{Digest: "sha256:" + v.manifestHex, IndexDigest: v.indexDigest, DiffIDs: v.diffIDs, Platform: platform(), Config: v.config}
	data, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return Image{}, err
	}
	if err := writeFileAtomic(filepath.Join(p.root, "images", v.manifestHex+".json"), data); err != nil {
		return Image{}, fmt.Errorf("save the image: %w", err)
	}
	if err := p.s.updateRefs(ctx, p.root, p.ref.Key(), file.Digest); err != nil {
		return Image{}, fmt.Errorf("save the reference: %w", err)
	}
	return Image{
		Ref:         p.ref.String(),
		Digest:      file.Digest,
		IndexDigest: file.IndexDigest,
		DiffIDs:     file.DiffIDs,
		Platform:    file.Platform,
		Layers:      topmost(dirs),
		Config:      file.Config,
		IDBase:      p.s.IDShift,
		Extracted:   extracted,
	}, nil
}

// checkSpace refuses a pull that the free space of the store's filesystem
// cannot take, before anything is downloaded: the layers that are not
// in the store, at the size their manifest gives, with the floor that
// must remain.
func (p *pull) checkSpace(v *verified, dirs []string) error {
	var need int64
	counted := map[string]bool{}
	for i, d := range dirs {
		if counted[d] || p.s.reusable(d) {
			continue
		}
		counted[d] = true
		need += v.layerSizes[i]
	}
	if len(counted) == 0 {
		return nil
	}
	dir := filepath.Join(p.root, "layers")
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return fmt.Errorf("measure the free space of %s: %w", dir, err)
	}
	free := int64(st.Bavail) * int64(st.Bsize)
	if free < need+p.lim.MinFreeBytes {
		return fmt.Errorf("not enough free space for %s in %s: the layers to download are %d bytes, %d bytes are free and %d must stay free; free some space, or move the store to a larger filesystem",
			p.ref, dir, need, free, p.lim.MinFreeBytes)
	}
	// Some filesystems have no inode count: a total of zero.
	if st.Files > 0 && int64(st.Ffree) < p.lim.MinFreeInodes {
		return fmt.Errorf("not enough free inodes for %s in %s: %d are free and %d must stay free; free some inodes, or move the store to another filesystem",
			p.ref, dir, st.Ffree, p.lim.MinFreeInodes)
	}
	return nil
}

// layer makes the layer at position i usable, under the lock of its
// directory. It returns false when another pull had done it.
//
// The lock is taken before the fetcher is asked for anything: eight pulls of
// one image download each layer once, the others find it done when their
// turn comes. A pull holds one layer's lock at a time, and a lock is never
// waited for while another is held, so two pulls cannot wait for each
// other.
func (p *pull) layer(ctx context.Context, i int, hexID, dir string, budget int64) (LayerStats, bool, error) {
	if err := mkdirPrivate(filepath.Join(p.root, "layers")); err != nil {
		return LayerStats{}, false, err
	}
	base := p.s.baseDir(p.root)
	for _, d := range []string{base, filepath.Join(base, "sha256")} {
		if err := mkdirPrivate(d); err != nil {
			return LayerStats{}, false, err
		}
	}
	unlock, err := lockFile(ctx, dir+".lock")
	if err != nil {
		return LayerStats{}, false, err
	}
	defer unlock()
	if p.s.reusable(dir) {
		return LayerStats{}, false, nil
	}
	if budget <= 0 {
		return LayerStats{}, false, fmt.Errorf("%w: the image is over %d bytes of file content", untar.ErrLimit, p.lim.MaxImageBytes)
	}

	// Same filesystem as the final directory, so that the rename is one.
	tmp, err := os.MkdirTemp(base, ".tmp-")
	if err != nil {
		return LayerStats{}, false, fmt.Errorf("create the temporary layer: %w", err)
	}
	defer removeTree(tmp)
	// The top of the layer is a directory of the sandbox like the ones that
	// extraction creates for the archive: root of the sandbox, mode 0755,
	// unless the archive has an entry for it, which has the last word.
	if err := os.Chmod(tmp, 0o755); err != nil {
		return LayerStats{}, false, fmt.Errorf("set the mode of the layer: %w", err)
	}
	if os.Geteuid() == 0 {
		if err := os.Lchown(tmp, int(p.s.IDShift), int(p.s.IDShift)); err != nil {
			return LayerStats{}, false, fmt.Errorf("give the layer to the sandbox's root: %w", err)
		}
	}

	stats, err := p.fetchLayer(ctx, i, hexID, tmp, min(budget, p.lim.MaxLayerBytes))
	if err != nil {
		return LayerStats{}, false, err
	}
	if err := p.install(tmp, dir, stats); err != nil {
		return LayerStats{}, false, err
	}
	return layerStats("sha256:"+hexID, stats), true, nil
}

// layerStats summarises an extraction.
func layerStats(diff string, s untar.Stats) LayerStats {
	out := LayerStats{DiffID: diff, Entries: s.Entries, Bytes: s.Bytes, Squashed: s.Squashed, Sparse: s.Sparse, Xattrs: s.Xattrs}
	if len(s.Skipped) > 0 {
		out.Skipped = make(map[string]int, len(s.Skipped))
		for reason, sk := range s.Skipped {
			out.Skipped[reason] = sk.Count
		}
	}
	return out
}

// fetchLayer asks the fetcher for layer i, unpacks it into tmp and checks
// it against its diff id.
func (p *pull) fetchLayer(ctx context.Context, i int, hexID, tmp string, maxBytes int64) (untar.Stats, error) {
	if _, err := p.f.Control().Write(layerCommand(i)); err != nil {
		return untar.Stats{}, fmt.Errorf("ask the image fetcher for the layer: %w", err)
	}
	_, payload, err := p.expect(frameLayerStart)
	if err != nil {
		return untar.Stats{}, err
	}
	if got := binary.BigEndian.Uint32(payload); got != uint32(i) {
		return untar.Stats{}, fmt.Errorf("%w: layer %d came for layer %d", errProtocol, got, i)
	}
	// What the tar reader consumes is more than the content it writes: the
	// headers and the padding. The stream is cut well above that.
	ls := &layerStream{p: p, left: 2*maxBytes + 1<<20}
	h := sha256.New()
	stats, err := untar.Extract(ctx, io.TeeReader(ls, h), tmp, untar.Options{
		IDShift:    p.s.IDShift,
		IDRange:    layout.IDCount,
		Whiteouts:  whiteoutMode(),
		MaxBytes:   maxBytes,
		MaxEntries: p.lim.MaxEntries,
		MaxDepth:   p.lim.MaxDepth,
		Sync:       true,
	})
	if err != nil {
		return stats, fmt.Errorf("extract: %w", err)
	}
	// The tar reader stops at the end-of-archive blocks; what follows is
	// padding that the diff id covers.
	if _, err := io.Copy(h, ls); err != nil {
		return stats, err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != hexID {
		return stats, fmt.Errorf("the layer hashes to sha256:%s, not to the diff id %s that the configuration gives", got, "sha256:"+hexID)
	}
	return stats, nil
}

// layerStream is the data frames of one layer as a reader. It ends at the
// end frame, and fails on anything else that is not data.
type layerStream struct {
	p    *pull
	buf  []byte
	left int64
	done bool
	err  error
}

func (l *layerStream) Read(b []byte) (int, error) {
	for len(l.buf) == 0 {
		if l.err != nil {
			return 0, l.err
		}
		if l.done {
			return 0, io.EOF
		}
		typ, payload, err := l.p.expect(frameLayerData, frameLayerEnd)
		if err != nil {
			l.err = err
			return 0, err
		}
		if typ == frameLayerEnd {
			l.done = true
			return 0, io.EOF
		}
		l.left -= int64(len(payload))
		if l.left < 0 {
			l.err = fmt.Errorf("%w: the stream of the layer is longer than it can be", untar.ErrLimit)
			return 0, l.err
		}
		l.buf = payload
	}
	n := copy(b, l.buf)
	l.buf = l.buf[n:]
	return n, nil
}

// install moves the extracted tree to its place and writes the marker.
//
// The order is what makes it safe to stop at any point: the contents are
// flushed to disk (untar's Sync), the tree is renamed, the directory is
// synced, and only then is the marker written and synced. A layer with no
// marker is never used, and the next pull removes it and begins again.
// The marker lives next to the layer, not in it, because the layer is an
// overlay lower dir and must hold only image content.
func (p *pull) install(tmp, final string, stats untar.Stats) error {
	// What is left of a failed install, or a layer built another way.
	if err := os.Remove(final + ".complete"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("clear a stale marker: %w", err)
	}
	if err := removeTree(final); err != nil {
		return fmt.Errorf("clear a stale layer: %w", err)
	}
	if err := os.Rename(tmp, final); err != nil {
		return fmt.Errorf("install the layer: %w", err)
	}
	if err := syncDir(filepath.Dir(final)); err != nil {
		return fmt.Errorf("sync the layer directory: %w", err)
	}
	m := layerMarker{
		Format:        markerFormat,
		IDBase:        p.s.IDShift,
		IDRange:       layout.IDCount,
		Overlay:       whiteoutMode() == untar.WhiteoutOverlay,
		Entries:       stats.Entries,
		Bytes:         stats.Bytes,
		Squashed:      stats.Squashed,
		WhiteoutPaths: stats.WhiteoutPaths,
		OpaquePaths:   stats.OpaquePaths,
	}
	if len(stats.Skipped) > 0 {
		m.Skipped = make(map[string]int, len(stats.Skipped))
		for reason, sk := range stats.Skipped {
			m.Skipped[reason] = sk.Count
		}
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFileAtomic(final+".complete", data); err != nil {
		return fmt.Errorf("write the marker: %w", err)
	}
	return nil
}

// descriptor is the part of an OCI descriptor that is read here.
type descriptor struct {
	Digest string `json:"digest"`
	Size   int64  `json:"size"`
}

// verified is an image whose documents were checked against each other and
// against the digest that was asked for.
type verified struct {
	manifestHex string
	indexDigest string
	layerSizes  []int64
	diffIDs     []string
	config      Config
}

// verifyImage is the whole of what the parent believes of an image, as a
// function of the bytes the fetcher sent and nothing else:
//
//   - for a reference with a digest, the hash of the index (when there is
//     one) or of the manifest equals it;
//   - a manifest that came by way of an index is one that the index lists
//     for this platform;
//   - the configuration hashes to the digest the manifest names, has the
//     length it names, and is for linux and this architecture;
//   - the layers of the manifest and the diff ids of the configuration are
//     the same in number, and each digest is a SHA-256.
func verifyImage(ref Reference, index, manifest, config []byte, lim Limits, arch string) (*verified, error) {
	sum := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
	v := &verified{manifestHex: sum(manifest)}

	if len(index) > 0 {
		ih := sum(index)
		v.indexDigest = "sha256:" + ih
		if ref.Digest != "" && ref.Digest != v.indexDigest {
			return nil, fmt.Errorf("the registry answered %s with an index of digest %s, not the digest %s that was asked for", ref, v.indexDigest, ref.Digest)
		}
		var ix struct {
			Manifests []struct {
				Digest   string `json:"digest"`
				Platform *struct {
					OS           string `json:"os"`
					Architecture string `json:"architecture"`
				} `json:"platform"`
			} `json:"manifests"`
		}
		if err := json.Unmarshal(index, &ix); err != nil {
			return nil, fmt.Errorf("decode the index: %w", err)
		}
		listed := false
		for _, m := range ix.Manifests {
			if m.Digest == "sha256:"+v.manifestHex && m.Platform != nil && m.Platform.OS == "linux" && m.Platform.Architecture == arch {
				listed = true
			}
		}
		if !listed {
			return nil, fmt.Errorf("the manifest sha256:%s that came with the index of %s is not one the index lists for linux/%s", v.manifestHex, ref, arch)
		}
	} else if ref.Digest != "" && ref.Digest != "sha256:"+v.manifestHex {
		return nil, fmt.Errorf("the registry answered %s with a manifest of digest sha256:%s, not the digest %s that was asked for", ref, v.manifestHex, ref.Digest)
	}

	var m struct {
		SchemaVersion int          `json:"schemaVersion"`
		Config        descriptor   `json:"config"`
		Layers        []descriptor `json:"layers"`
	}
	if err := json.Unmarshal(manifest, &m); err != nil {
		return nil, fmt.Errorf("decode the manifest: %w", err)
	}
	if m.SchemaVersion != 2 {
		return nil, fmt.Errorf("the manifest has schema version %d; only version 2 is supported", m.SchemaVersion)
	}
	if n := len(m.Layers); n == 0 || n > lim.MaxLayers {
		return nil, fmt.Errorf("the image has %d layers; between 1 and %d are allowed", n, lim.MaxLayers)
	}
	cfgHex, err := digestHex(m.Config.Digest)
	if err != nil {
		return nil, fmt.Errorf("manifest, configuration: %w", err)
	}
	if got := sum(config); got != cfgHex {
		return nil, fmt.Errorf("the configuration hashes to sha256:%s, not to the %s that the manifest names", got, m.Config.Digest)
	}
	if m.Config.Size != int64(len(config)) {
		return nil, fmt.Errorf("the configuration is %d bytes, the manifest says %d", len(config), m.Config.Size)
	}
	for i, l := range m.Layers {
		if _, err := digestHex(l.Digest); err != nil {
			return nil, fmt.Errorf("manifest, layer %d: %w", i, err)
		}
		if l.Size < 0 {
			return nil, fmt.Errorf("manifest, layer %d: a negative size", i)
		}
		v.layerSizes = append(v.layerSizes, l.Size)
	}

	var c struct {
		OS           string `json:"os"`
		Architecture string `json:"architecture"`
		Config       struct {
			Env        []string `json:"Env"`
			Entrypoint []string `json:"Entrypoint"`
			Cmd        []string `json:"Cmd"`
			WorkingDir string   `json:"WorkingDir"`
			User       string   `json:"User"`
		} `json:"config"`
		RootFS struct {
			Type    string   `json:"type"`
			DiffIDs []string `json:"diff_ids"`
		} `json:"rootfs"`
	}
	if err := json.Unmarshal(config, &c); err != nil {
		return nil, fmt.Errorf("decode the configuration: %w", err)
	}
	if c.OS != "linux" || c.Architecture != arch {
		return nil, fmt.Errorf("the image is for %s/%s and this host runs linux/%s", c.OS, c.Architecture, arch)
	}
	if c.RootFS.Type != "layers" {
		return nil, fmt.Errorf("the configuration has a root filesystem of type %q, not \"layers\"", c.RootFS.Type)
	}
	if len(c.RootFS.DiffIDs) != len(m.Layers) {
		return nil, fmt.Errorf("the manifest has %d layers and the configuration lists %d diff ids", len(m.Layers), len(c.RootFS.DiffIDs))
	}
	for i, d := range c.RootFS.DiffIDs {
		if _, err := digestHex(d); err != nil {
			return nil, fmt.Errorf("configuration, diff id %d: %w", i, err)
		}
	}
	v.diffIDs = c.RootFS.DiffIDs
	v.config = Config{Env: c.Config.Env, Entrypoint: c.Config.Entrypoint, Cmd: c.Config.Cmd, WorkingDir: c.Config.WorkingDir, User: c.Config.User}
	return v, nil
}
