//go:build linux

package claim

import (
	"bufio"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"testing"
)

const ownerEnv = "SANDMETER_TEST_CLAIM"

func TestMain(m *testing.M) {
	if path := os.Getenv(ownerEnv); path != "" {
		c, err := Take(path)
		if err != nil {
			os.Stderr.WriteString(err.Error())
			os.Exit(1)
		}
		os.Stdout.WriteString("held\n")
		_, _ = io.Copy(io.Discard, os.Stdin) // until it is killed
		c.Close()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func mustTake(t *testing.T, path string) *Claim {
	t.Helper()
	c, err := Take(path)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestAClaimIsHeldUntilItsOwnerIsKilled(t *testing.T) {
	path := filepath.Join(t.TempDir(), "0")
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), ownerEnv+"="+path)
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdin.Close()
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || line != "held\n" {
		t.Fatalf("the owner said %q, %v", line, err)
	}
	if _, err := Abandoned(path); !errors.Is(err, ErrHeld) {
		t.Errorf("while the owner lives: %v, want ErrHeld", err)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()

	if _, err := Take(path); !errors.Is(err, fs.ErrExist) {
		t.Errorf("the claim of a dead owner was taken again: %v, want fs.ErrExist", err)
	}
	c, err := Abandoned(path)
	if err != nil {
		t.Fatalf("after the owner was killed: %v", err)
	}
	// Whoever takes it over is its owner until it is released.
	if _, err := Abandoned(path); !errors.Is(err, ErrHeld) {
		t.Errorf("while it is being collected: %v, want ErrHeld", err)
	}
	if err := c.Release(); err != nil {
		t.Fatal(err)
	}
	if err := mustTake(t, path).Release(); err != nil {
		t.Fatal(err)
	}
	if _, err := Abandoned(path); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("after the release: %v, want fs.ErrNotExist", err)
	}
}

func TestAClosedClaimStaysToBeFound(t *testing.T) {
	path := filepath.Join(t.TempDir(), "0")
	if err := mustTake(t, path).Close(); err != nil {
		t.Fatal(err)
	}
	c, err := Abandoned(path)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}

// Only what Take made is ever taken over: the file of an older version, which
// has no lock, may belong to a process that is alive.
func TestAnotherFileIsNotAClaim(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{"empty": "", "pid": "4242\n", "longer": content + "x"} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Abandoned(path); !errors.Is(err, ErrNotAClaim) {
			t.Errorf("%s: %v, want ErrNotAClaim", name, err)
		}
		if _, err := Take(path); !errors.Is(err, fs.ErrExist) {
			t.Errorf("%s: %v, want fs.ErrExist", name, err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "dir"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Abandoned(filepath.Join(dir, "dir")); !errors.Is(err, ErrNotAClaim) {
		t.Errorf("a directory: %v, want ErrNotAClaim", err)
	}
	claimed := filepath.Join(dir, "claimed")
	if err := mustTake(t, claimed).Close(); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(claimed, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Abandoned(link); err == nil {
		t.Error("a link was followed")
	}
}

// Owners that come and go on a few names, which are used again and again, are
// never mistaken for dead ones.
func TestALiveOwnerIsNeverTakenForADeadOne(t *testing.T) {
	const names, owners, rounds = 3, 4, 300
	dir := t.TempDir()
	path := func(i int) string { return filepath.Join(dir, strconv.Itoa(i%names)) }
	var owning, looking sync.WaitGroup
	done := make(chan struct{})
	for range 3 {
		looking.Add(1)
		go func() {
			defer looking.Done()
			for i := 0; ; i++ {
				select {
				case <-done:
					return
				default:
				}
				c, err := Abandoned(path(i))
				if err == nil {
					t.Errorf("%s was taken from an owner that is alive", c.path)
					c.Close()
					return
				}
				if !errors.Is(err, ErrHeld) && !errors.Is(err, fs.ErrNotExist) {
					t.Error(err)
				}
			}
		}()
	}
	for n := range owners {
		owning.Add(1)
		go func() {
			defer owning.Done()
			for i := range rounds {
				c, err := Take(path(n + i))
				if errors.Is(err, fs.ErrExist) {
					continue
				}
				if err != nil {
					t.Error(err)
					return
				}
				if err := c.Release(); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	owning.Wait()
	close(done)
	looking.Wait()
}

func TestTakeLeavesNothingWhenItFails(t *testing.T) {
	dir := t.TempDir()
	c := mustTake(t, filepath.Join(dir, "0"))
	defer c.Close()
	if _, err := Take(filepath.Join(dir, "0")); !errors.Is(err, fs.ErrExist) {
		t.Errorf("a second Take: %v, want fs.ErrExist", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Errorf("the directory holds %v, %v, want the claim alone", entries, err)
	}
	if _, err := Take(filepath.Join(dir, "missing", "0")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("in a directory that does not exist: %v, want fs.ErrNotExist", err)
	}
}

func TestNoClaimHoldsNothing(t *testing.T) {
	var c *Claim
	if err := errors.Join(c.Close(), c.Release()); err != nil {
		t.Error(err)
	}
}

func TestCollect(t *testing.T) {
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	live := mustTake(t, path("live"))
	defer live.Close()
	for _, name := range []string{"dead", "stuck"} {
		if err := mustTake(t, path(name)).Close(); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(path("other"), []byte("4242\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	all := []string{path("absent"), path("dead"), path("live"), path("other"), path("stuck")}
	busy := errors.New("device busy")
	var removed []string
	remove := func(p string) error {
		removed = append(removed, filepath.Base(p))
		// Nobody else collects it meanwhile.
		if _, err := Abandoned(p); !errors.Is(err, ErrHeld) {
			t.Errorf("%s while it is removed: %v, want ErrHeld", p, err)
		}
		if p == path("stuck") {
			return busy
		}
		return nil
	}
	collected, unknown, err := Collect(all, remove)
	if !errors.Is(err, busy) || !slices.Equal(collected, all[1:2]) || !slices.Equal(unknown, all[3:4]) || !slices.Equal(removed, []string{"dead", "stuck"}) {
		t.Errorf("collected %q, unknown %q, removed %q, %v", collected, unknown, removed, err)
	}
	// What failed is there for the next time.
	collected, _, err = Collect(all, func(string) error { return nil })
	if err != nil || !slices.Equal(collected, all[4:]) {
		t.Errorf("the second time: collected %q, %v, want the one that failed", collected, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 2 {
		t.Errorf("left %v, %v, want the live claim and the other file", entries, err)
	}
}
