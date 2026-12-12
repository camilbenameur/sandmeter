package config

import (
	"os"
	"reflect"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/layout"
)

// FuzzConfig: no text makes the parser of the operator file panic, and a
// text it accepts never yields a configuration that switches a bound off.
func FuzzConfig(f *testing.F) {
	for _, name := range []string{packaged, examples + "/" + exampleOperatorFile} {
		data, err := os.ReadFile(name)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data)
	}
	for _, seed := range []string{
		"", everyKey, "version = 2\n", "[paths]\nhome = \"/a:b\"\nstate = \"/\"\n", "[ids]\nbase = 4294967295\n",
		"[backends]\nenabled = [\"gvisor\", \"gvisor\"]\n[backends.gvisor]\nrunsc = \"runsc\"\nplatform = \"\"\n",
		"[images]\ndefault = \"a@sha256:\"\nallow = [\"\", 1]\npull = 1\n",
		"[budgets]\nsessions = 0\ncommands = 9223372036854775807\nworkspace_bytes = \"9999999999999999999TiB\"\nreceipt_bytes = -1\n",
		"[floor]\nmin_free_bytes = 0\nmin_free_inodes = nan\n[network]\ndeny_extra = [\"::/0\", \"0.0.0.0/0\", \"x\"]\n",
		"[ceiling.limits]\ncpu = nan\nmemory = \"unlimited\"\npids = 0\nwall = \"\"\n[ceiling.network]\nmode = \"proxy\"\nallow = [\"*\", \"*.example.org\"]\n",
		"ceiling = 1\npaths = []\n[[budgets]]\n", "[paths\n", "\xff\xfe",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		c, err := Parse(data)
		if err != nil {
			if !reflect.DeepEqual(c, Config{}) {
				t.Fatalf("a refused text left a configuration behind: %+v", c)
			}
			return
		}
		if _, err := layout.NewHome(c.Home.Dir, c.Home.StateDir); err != nil {
			t.Fatalf("accepted directories that layout refuses: %v", err)
		}
		if c.IDBase < layout.IDCount || uint64(c.IDBase)+layout.ReservedIDs > 1<<32-1 {
			t.Fatalf("accepted the id base %d", c.IDBase)
		}
		if len(c.Backends) == 0 {
			t.Fatal("accepted a configuration without a backend")
		}
		if err := checkPinned(c.Images.Default); err != nil {
			t.Fatalf("accepted the default image %q, which %v", c.Images.Default, err)
		}
		b := c.Budgets
		if b.Sessions < 1 || b.Commands < 1 || b.Connections < 1 || b.WorkspaceBytes < 1 || b.WorkspaceEntries < 1 || b.ReceiptBytes < 1 || c.Floor.MinFreeBytes < 1 || c.Floor.MinFreeInodes < 1 {
			t.Fatalf("accepted a bound that is not positive: %+v %+v", b, c.Floor)
		}
		for _, prefix := range c.DenyExtra {
			if !prefix.IsValid() || prefix != prefix.Masked() || prefix.Addr().Is4In6() {
				t.Fatalf("accepted the prefix %v", prefix)
			}
		}
		// The ceiling is one a policy can be compared with, it is written
		// out in full, and its hash is the one recorded.
		if vs := c.Ceiling.Check(); len(vs) != 0 {
			t.Fatalf("accepted a ceiling that is not valid:\n%s", vs)
		}
		if !reflect.DeepEqual(c.Ceiling.Filled(), c.Ceiling) {
			t.Fatalf("the ceiling has keys left out: %+v", c.Ceiling)
		}
		if hash, err := c.Ceiling.Hash(); err != nil || hash != c.CeilingSHA256 {
			t.Fatalf("ceiling hash %q, recorded %q, %v", hash, c.CeilingSHA256, err)
		}
	})
}
