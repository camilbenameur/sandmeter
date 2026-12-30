package packaging

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// toolbox returns a directory that holds the named programs and nothing
// else, to serve as the whole PATH of a script: what the script finds there
// is then decided by the test, not by the machine it runs on.
func toolbox(t *testing.T, names ...string) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range names {
		path, err := exec.LookPath(name)
		if err != nil {
			t.Skipf("%s is not installed: %v", name, err)
		}
		if err := os.Symlink(path, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// stub writes an executable shell script into dir.
func stub(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
}

// identity is the pattern verify-release.sh holds the signer to, as cosign
// receives it. The test reads it from a run of the script, so that what is
// judged is what a user's cosign would be given.
func signerPattern(t *testing.T, env ...string) (pattern string, args []string) {
	t.Helper()
	dir := releaseDir(t)
	write(t, filepath.Join(dir, "checksums.txt.sigstore.json"), "{}\n")
	tools := toolbox(t, "bash", "sha256sum", "awk")
	record := filepath.Join(t.TempDir(), "args")
	stub(t, tools, "cosign", `printf '%s\n' "$@" > "`+record+`"`)
	stub(t, tools, "gh", `exit 0`)
	r := run(t, ".", append([]string{"PATH=" + tools}, env...), script(t, "verify/verify-release.sh"), dir)
	if r.code != 0 {
		t.Fatalf("verify-release.sh with every tool answering yes: status %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	b, err := os.ReadFile(record)
	if err != nil {
		t.Fatalf("cosign was not called: %v", err)
	}
	args = strings.Split(strings.TrimSpace(string(b)), "\n")
	for i, arg := range args {
		if arg == "--certificate-identity-regexp" && i+1 < len(args) {
			return args[i+1], args
		}
	}
	t.Fatalf("cosign was called without an identity pattern: %q", args)
	return "", nil
}

// releaseDir makes a directory that looks like a downloaded release: two
// files and the checksum file that lists them.
func releaseDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	write(t, filepath.Join(dir, "sandmeter_0.1.0_linux_amd64.tar.gz"), "archive\n")
	write(t, filepath.Join(dir, "sandmeter_0.1.0_linux_amd64.deb"), "package\n")
	r := run(t, dir, os.Environ(), "sha256sum", "sandmeter_0.1.0_linux_amd64.tar.gz", "sandmeter_0.1.0_linux_amd64.deb", "/dev/null")
	if r.code != 0 {
		t.Fatalf("sha256sum: %s", r.stderr)
	}
	// The checksum file also lists a file that was not downloaded.
	write(t, filepath.Join(dir, "checksums.txt"), strings.Replace(r.stdout, "/dev/null", "sandmeter_0.1.0_linux_arm64.deb", 1))
	return dir
}

// TestVerifyReleaseHoldsTheSignerToTheReleaseWorkflow is the security
// property of the verification: only the release workflow of this
// repository, running for a version tag, is accepted as the signer.
func TestVerifyReleaseHoldsTheSignerToTheReleaseWorkflow(t *testing.T) {
	pattern, args := signerPattern(t)
	joined := strings.Join(args, " ")
	for _, want := range []string{"verify-blob", "--bundle checksums.txt.sigstore.json", "--certificate-oidc-issuer https://token.actions.githubusercontent.com"} {
		if !strings.Contains(joined, want) {
			t.Errorf("cosign arguments %q lack %q", joined, want)
		}
	}
	if args[len(args)-1] != "checksums.txt" {
		t.Errorf("the signed file must be checksums.txt, got %q", args[len(args)-1])
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		t.Fatalf("the identity pattern %q does not compile: %v", pattern, err)
	}
	const repo = "https://github.com/camilbenameur/sandmeter"
	for _, id := range []string{
		repo + "/.github/workflows/release.yml@refs/tags/v0.1.0",
		repo + "/.github/workflows/release.yml@refs/tags/v0.1.0-rc.1",
		repo + "/.github/workflows/release.yml@refs/tags/v1.12.3",
	} {
		if !re.MatchString(id) {
			t.Errorf("the pattern refuses the release workflow's own identity %q", id)
		}
	}
	for _, id := range []string{
		// Not a tag: anyone who can push a branch can run a workflow on it.
		repo + "/.github/workflows/release.yml@refs/heads/main",
		repo + "/.github/workflows/release.yml@refs/heads/v0.1.0",
		repo + "/.github/workflows/release.yml@refs/pull/7/merge",
		// A tag that is not a version.
		repo + "/.github/workflows/release.yml@refs/tags/vnext",
		repo + "/.github/workflows/release.yml@refs/tags/v1",
		repo + "/.github/workflows/release.yml@refs/tags/0.1.0",
		// Another workflow of the same repository.
		repo + "/.github/workflows/ci.yml@refs/tags/v0.1.0",
		repo + "/.github/workflows/release.yml.bak@refs/tags/v0.1.0",
		repo + "/.github/workflows/releaseXyml@refs/tags/v0.1.0",
		// Another repository, a fork, a look-alike host or a prefix.
		"https://github.com/someone-else/sandmeter/.github/workflows/release.yml@refs/tags/v0.1.0",
		"https://github.com/camilbenameur/sandmeter-fork/.github/workflows/release.yml@refs/tags/v0.1.0",
		"https://githubXcom/camilbenameur/sandmeter/.github/workflows/release.yml@refs/tags/v0.1.0",
		"https://github.com.example.org/camilbenameur/sandmeter/.github/workflows/release.yml@refs/tags/v0.1.0",
		"https://example.org/?" + repo + "/.github/workflows/release.yml@refs/tags/v0.1.0",
		repo + "/.github/workflows/release.yml@refs/tags/v0.1.0\n",
		repo + "/.github/workflows/release.yml@refs/tags/v0.1.0/../../heads/main",
	} {
		if re.MatchString(id) {
			t.Errorf("the pattern accepts the foreign identity %q", id)
		}
	}
	// The override exists for a rehearsal in another repository, and says
	// so every time it is used.
	other, _ := signerPattern(t, "SANDMETER_VERIFY_REPO=someone/rehearsal.repo")
	if re := regexp.MustCompile(other); !re.MatchString("https://github.com/someone/rehearsal.repo/.github/workflows/release.yml@refs/tags/v0.1.0-rc.1") ||
		re.MatchString("https://github.com/someone/rehearsalXrepo/.github/workflows/release.yml@refs/tags/v0.1.0-rc.1") ||
		re.MatchString(repo+"/.github/workflows/release.yml@refs/tags/v0.1.0") {
		t.Errorf("the pattern for another repository is wrong: %q", other)
	}
}

// TestVerifyRelease: what each outcome of the three checks does to the
// verdict. A check that could not be made is never a pass.
func TestVerifyRelease(t *testing.T) {
	verify := script(t, "verify/verify-release.sh")
	yes, no := `exit 0`, `echo refused >&2; exit 1`
	// A GitHub CLI that is logged in and finds no attestation.
	noAttestation := `[ "$1" = auth ] && exit 0; echo "no attestation" >&2; exit 1`
	type tools struct{ cosign, gh string } // "" means not installed
	for _, c := range []struct {
		name     string
		snapshot bool
		tools    tools
		prepare  func(t *testing.T, dir string)
		code     int
		lines    []string
	}{
		{name: "all three pass", tools: tools{yes, yes}, code: 0,
			lines: []string{"checksums: verified", "signature: verified", "provenance: verified"}},
		{name: "the signature does not verify", tools: tools{no, yes}, code: 1,
			lines: []string{"checksums: verified", "signature: FAILED", "provenance: verified"}},
		{name: "the provenance does not verify", tools: tools{yes, noAttestation}, code: 1,
			lines: []string{"signature: verified", "provenance: FAILED"}},
		{name: "cosign is not installed", tools: tools{"", yes}, code: 3,
			lines: []string{"checksums: verified", "signature: skipped (cosign is not installed)", "provenance: verified"}},
		{name: "the GitHub CLI is not installed", tools: tools{yes, ""}, code: 3,
			lines: []string{"signature: verified", "provenance: skipped (the GitHub CLI is not installed)"}},
		{name: "the GitHub CLI is not logged in", tools: tools{yes, `[ "$1" = auth ] && exit 1; exit 0`}, code: 3,
			lines: []string{"provenance: skipped (the GitHub CLI is not logged in: run gh auth login)"}},
		{name: "the bundle was not downloaded", tools: tools{yes, yes}, code: 1,
			prepare: func(t *testing.T, dir string) { os.Remove(filepath.Join(dir, "checksums.txt.sigstore.json")) },
			lines:   []string{"checksums: verified", "signature: FAILED"}},
		{name: "a file was altered", tools: tools{yes, yes}, code: 1,
			prepare: func(t *testing.T, dir string) {
				write(t, filepath.Join(dir, "sandmeter_0.1.0_linux_amd64.deb"), "another package\n")
			},
			lines: []string{"checksums: FAILED"}},
		{name: "a file is not part of the release", tools: tools{yes, yes}, code: 1,
			prepare: func(t *testing.T, dir string) { write(t, filepath.Join(dir, "extra_0.1.0_linux_amd64.deb"), "x\n") },
			lines:   []string{"checksums: FAILED"}},
		{name: "nothing was downloaded but the checksum file", tools: tools{yes, yes}, code: 1,
			prepare: func(t *testing.T, dir string) {
				os.Remove(filepath.Join(dir, "sandmeter_0.1.0_linux_amd64.deb"))
				os.Remove(filepath.Join(dir, "sandmeter_0.1.0_linux_amd64.tar.gz"))
			},
			lines: []string{"checksums: FAILED"}},
		{name: "no checksum file", tools: tools{yes, yes}, code: 1,
			prepare: func(t *testing.T, dir string) { os.Remove(filepath.Join(dir, "checksums.txt")) },
			lines:   []string{"checksums: FAILED", "signature: FAILED"}},
		{name: "a snapshot checks the checksums only", snapshot: true, tools: tools{no, no}, code: 0,
			prepare: func(t *testing.T, dir string) { os.Remove(filepath.Join(dir, "checksums.txt.sigstore.json")) },
			lines:   []string{"checksums: verified", "signature: skipped (a snapshot build is not signed)", "provenance: skipped (a snapshot build has no attestation)"}},
		{name: "a snapshot with an altered file", snapshot: true, tools: tools{yes, yes}, code: 1,
			prepare: func(t *testing.T, dir string) {
				write(t, filepath.Join(dir, "sandmeter_0.1.0_linux_amd64.tar.gz"), "another archive\n")
			},
			lines: []string{"checksums: FAILED"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := releaseDir(t)
			write(t, filepath.Join(dir, "checksums.txt.sigstore.json"), "{}\n")
			if c.prepare != nil {
				c.prepare(t, dir)
			}
			path := toolbox(t, "bash", "sha256sum", "awk")
			if c.tools.cosign != "" {
				stub(t, path, "cosign", c.tools.cosign)
			}
			if c.tools.gh != "" {
				stub(t, path, "gh", c.tools.gh)
			}
			args := []string{dir}
			if c.snapshot {
				args = []string{"--snapshot", dir}
			}
			r := run(t, ".", []string{"PATH=" + path}, verify, args...)
			if r.code != c.code {
				t.Errorf("status %d, want %d\n%s\n%s", r.code, c.code, r.stdout, r.stderr)
			}
			for _, line := range c.lines {
				if !strings.Contains(r.stdout, "  "+line+"\n") {
					t.Errorf("the summary lacks %q:\n%s", line, r.stdout)
				}
			}
			// Invariant: "verified" is printed for a check only when its
			// command ran and succeeded.
			if c.code != 0 && !strings.Contains(r.stdout, "FAILED") && !strings.Contains(r.stdout, "skipped") {
				t.Errorf("a run that did not pass names no failed or skipped check:\n%s", r.stdout)
			}
		})
	}
	if r := run(t, ".", os.Environ(), verify); r.code != 2 {
		t.Errorf("without a directory: status %d, want 2", r.code)
	}
}

// TestReleaseConfiguration holds what can be read from the configuration
// without building: the build that packaging/ci/snapshot.sh runs checks the
// rest on the real artifacts.
func TestReleaseConfiguration(t *testing.T) {
	text := read(t, ".goreleaser.yaml")
	if !strings.Contains(text, "\nversion: 2\n") {
		t.Error("the configuration is not in format 2")
	}
	// Invariant: the package runs nothing at install time and brings no
	// privilege. A maintainer script would be root code nobody reads.
	for _, banned := range []string{"scripts:", "preinstall", "postinstall", "preremove", "postremove", "triggers:", "setuid", "setgid", "0o4", "0o2755", "capabilities", "rpm", "apk"} {
		for _, line := range strings.Split(text, "\n") {
			if !strings.HasPrefix(strings.TrimSpace(line), "#") && strings.Contains(line, banned) {
				t.Errorf("the configuration contains %q: %q", banned, strings.TrimSpace(line))
			}
		}
	}
	for _, want := range []string{
		"CGO_ENABLED=0", "- -trimpath", "- amd64", "- arm64",
		"-X main.version={{ .Version }} -X main.commit={{ .FullCommit }} -X main.date={{ .CommitDate }}",
		`mod_timestamp: "{{ .CommitTimestamp }}"`,
		"name_template: checksums.txt", "algorithm: sha256",
		// The build publishes nothing, whatever flags it is started with.
		// Without this block GoReleaser would publish for real.
		"\nrelease:\n  disable: true\n",
		"\nchangelog:\n  disable: true\n",
		"type: config|noreplace",
		"maintainer: The sandmeter maintainers",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the configuration lacks %q", want)
		}
	}
	// Nor does it sign: the workflow signs what was checked after the build.
	if strings.Contains(text, "\nsigns:") {
		t.Error("the configuration signs: the build would sign files that nothing has checked yet")
	}
	// Every file the package installs is in the list the build and the
	// install check hold it to, and nothing else is.
	listed := map[string]bool{}
	for _, line := range strings.Split(read(t, "packaging/ci/expected-files.txt"), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		if len(f) != 3 {
			t.Errorf("expected-files.txt: cannot read %q", line)
			continue
		}
		if strings.ContainsAny(f[0], "sStT") || f[0][5] == 'w' || f[0][8] == 'w' || f[1] != "root/root" {
			t.Errorf("expected-files.txt lists an entry with a special bit, a wide mode or another owner: %q", line)
		}
		if !strings.HasSuffix(f[2], "/") {
			listed[f[2]] = false
		}
	}
	for _, m := range regexp.MustCompile(`(?m)^\s+dst: (/\S+)$`).FindAllStringSubmatch(text, -1) {
		if _, ok := listed[m[1]]; !ok {
			t.Errorf("the configuration installs %s, which expected-files.txt does not list", m[1])
		}
		listed[m[1]] = true
	}
	// The binaries placed in bindir by their build id.
	for _, binary := range []string{"/usr/bin/sandmeter", "/usr/bin/sandmeterd"} {
		if _, ok := listed[binary]; !ok {
			t.Errorf("expected-files.txt does not list %s", binary)
		}
		listed[binary] = true
	}
	for path, seen := range listed {
		if !seen {
			t.Errorf("expected-files.txt lists %s, which the configuration does not install", path)
		}
	}
	// The lab is in no package: it links a model SDK and is for throwaway
	// hosts.
	for path := range listed {
		if strings.Contains(path, "lab") {
			t.Errorf("the package holds %s", path)
		}
	}
	// What the package installs for systemd is what the tests of this
	// package check.
	for _, src := range []string{"packaging/sandmeter.socket", "packaging/sandmeter.service", "packaging/sandmeter.slice", "packaging/sysusers.d/sandmeter.conf", "packaging/config.toml"} {
		if strings.Count(text, "src: "+src+"\n") != 2 {
			t.Errorf("%s must be in the package and in the archive, once each", src)
		}
	}
}

// TestVerifyReleaseHoldsProvenanceToTheTag: the attestation is held to the
// same ref as the signature. Without it, an attestation that the release
// workflow made on a branch would pass the provenance check while the
// signature check refuses the same run.
func TestVerifyReleaseHoldsProvenanceToTheTag(t *testing.T) {
	verify := script(t, "verify/verify-release.sh")
	attempt := func(t *testing.T, prepare func(dir string)) (result, string) {
		t.Helper()
		dir := releaseDir(t)
		write(t, filepath.Join(dir, "checksums.txt.sigstore.json"), "{}\n")
		if prepare != nil {
			prepare(dir)
		}
		path := toolbox(t, "bash", "sha256sum", "awk")
		record := filepath.Join(t.TempDir(), "calls")
		stub(t, path, "cosign", `exit 0`)
		stub(t, path, "gh", `[ "$1" = auth ] && exit 0; echo "$*" >> "`+record+`"`)
		r := run(t, ".", []string{"PATH=" + path}, verify, dir)
		b, _ := os.ReadFile(record)
		return r, string(b)
	}

	r, calls := attempt(t, nil)
	if r.code != 0 {
		t.Fatalf("status %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	if got := strings.Count(calls, "attestation verify "); got != 2 {
		t.Fatalf("the attestation of %d files was verified, want 2: %q", got, calls)
	}
	if got := strings.Count(calls, " --source-ref refs/tags/v0.1.0\n"); got != 2 {
		t.Errorf("%d of 2 verifications name the tag the files carry: %q", got, calls)
	}

	// Files of two versions in one directory: the tag cannot be told, and
	// no attestation is accepted by guessing.
	r, calls = attempt(t, func(dir string) {
		write(t, filepath.Join(dir, "sandmeter_0.2.0_linux_amd64.deb"), "other\n")
		b, _ := os.ReadFile(filepath.Join(dir, "checksums.txt"))
		sum := run(t, dir, os.Environ(), "sha256sum", "sandmeter_0.2.0_linux_amd64.deb")
		write(t, filepath.Join(dir, "checksums.txt"), string(b)+sum.stdout)
	})
	if r.code != 1 || !strings.Contains(r.stdout, "provenance: FAILED") || calls != "" {
		t.Errorf("two versions: status %d, gh calls %q\n%s\n%s", r.code, calls, r.stdout, r.stderr)
	}
}
