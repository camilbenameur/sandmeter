//go:build integration && linux

package e2e

import (
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/testhost"
)

const (
	// installed is the command of the package.
	installed = "/usr/bin/sandmeter"
	// runscRoot is where the gVisor backend has runsc keep its sandboxes.
	runscRoot = "/run/sandmeter/runsc"
)

// TestInstalledPackage runs the checks against the installed package, on both
// backends. What the checks saw goes to the directory that E2E_OUT names:
// every command with what came of it, the receipts, and the public key they
// verify with.
func TestInstalledPackage(t *testing.T) {
	testhost.Require(t, testhost.Root, testhost.Cgroup2, testhost.Overlay, testhost.Runsc,
		testhost.Internet, testhost.Throwaway, testhost.Package)
	testhost.AssertClean(t, testhost.Scope{
		Binaries:   []string{installed, "/usr/bin/sandmeterd"},
		RunscRoots: []string{runscRoot},
	})
	removeRuntimeDirs(t)

	out := os.Getenv("E2E_OUT")
	if out == "" {
		t.Fatal("E2E_OUT names no directory for what the checks see")
	}
	transcript, err := os.Create(filepath.Join(out, "transcript.txt"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := transcript.Close(); err != nil {
			t.Errorf("the transcript is not complete: %v", err)
		}
	})
	logTo := func(t *testing.T) func(string) {
		return func(entry string) {
			t.Log(entry)
			if _, err := transcript.WriteString(entry + "\n\n"); err != nil {
				t.Errorf("the transcript is not complete: %v", err)
			}
		}
	}

	work := t.TempDir()
	c := &checker{
		bin:    installed,
		home:   filepath.Join(work, "home"),
		work:   work,
		hostIP: hostIP(t),
		log:    logTo(t),
		made:   map[string]bool{},
	}
	t.Cleanup(func() {
		if err := os.CopyFS(filepath.Join(out, "receipts"), os.DirFS(c.receiptDir())); err != nil {
			t.Errorf("keep the receipts: %v", err)
		}
		key, err := os.ReadFile(publicKey(c.home))
		if err == nil {
			err = os.WriteFile(filepath.Join(out, "receipt.key.pub"), key, 0o644)
		}
		if err != nil {
			t.Errorf("keep the public key: %v", err)
		}
	})

	c.setup()
	for _, d := range c.found {
		t.Error(d)
	}
	if t.Failed() {
		t.FailNow() // the checks compare with what setup learnt
	}
	for _, backend := range []string{"native", "gvisor"} {
		t.Run(backend, func(t *testing.T) {
			for _, check := range checks {
				t.Run(check.name, func(t *testing.T) {
					c.backend, c.log, c.found = backend, logTo(t), nil
					check.run(c)
					for _, d := range c.found {
						t.Error(d)
					}
				})
			}
		})
	}
}

// hostIP is the address of this host on its default route: one that is not
// special in any way, and that only the sandbox keeps a command from.
func hostIP(t *testing.T) string {
	t.Helper()
	// Connecting a UDP socket sends nothing: it picks the source address.
	conn, err := net.Dial("udp4", allowedDest)
	if err != nil {
		t.Fatalf("this host has no route to the internet: %v", err)
	}
	defer conn.Close()
	return conn.LocalAddr().(*net.UDPAddr).IP.String()
}

// removeRuntimeDirs has the directories removed that the commands make in
// /run on first use and keep for the next ones, unless they were there before.
// It is called after testhost.AssertClean, so that it runs first. A directory
// that is not empty stays, and is an error: a network lock, a sandbox or a
// mount left in it is what the comparison of the host is for.
func removeRuntimeDirs(t *testing.T) {
	t.Helper()
	var made []string
	for _, dir := range []string{runscRoot, "/run/sandmeter/net", "/run/sandmeter"} {
		if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
			made = append(made, dir)
		}
	}
	t.Cleanup(func() {
		for _, dir := range made {
			if dir == runscRoot {
				// The file that runsc mounted an empty network namespace on.
				// It is not removed while it is still a mount point.
				_ = os.Remove(filepath.Join(dir, "null-netns"))
			}
			if err := os.Remove(dir); err != nil && !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("the commands left something in %s: %v", dir, err)
			}
		}
	})
}
