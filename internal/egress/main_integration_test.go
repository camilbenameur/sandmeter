//go:build integration

package egress

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/camilbenameur/sandmeter/internal/testhost"
)

// nobodyAnswers checks that a listener of the test, handed to a process
// that refused to run, was not served: the connection is taken by the
// kernel, for the listener is still open here, and no byte comes back.
func nobodyAnswers(t *testing.T, ln net.Listener) {
	t.Helper()
	conn, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatalf("connect to the test's own listener: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(300 * time.Millisecond))
	fmt.Fprint(conn, "CONNECT ok.example:443 HTTP/1.1\r\n\r\n")
	if n, err := conn.Read(make([]byte, 1)); n != 0 || err == nil {
		t.Errorf("something answered on the listener of a process that refused to run")
	}
}

// TestIntegrationTheProxyRefusesToRunAsRoot: started as root, with the
// handshake, a good configuration and a listener, the process says why it
// will not run and serves nothing.
func TestIntegrationTheProxyRefusesToRunAsRoot(t *testing.T) {
	testhost.Require(t, testhost.Root)
	testhost.AssertClean(t)
	ln := listen(t)
	c := startChild(t, socketFile(t, ln.(*net.TCPListener)), func(cmd *exec.Cmd) {
		// As root, which is what this test is.
		cmd.SysProcAttr = nil
	})
	c.configure(goodConfig(t))
	c.refused("refuses to run as root")
	nobodyAnswers(t, ln)
}

// TestIntegrationTheProxyRefusesACapability: an id of its own is not
// enough. Started under the service id with one capability left, the
// process refuses in the same way.
func TestIntegrationTheProxyRefusesACapability(t *testing.T) {
	testhost.Require(t, testhost.Root)
	testhost.AssertClean(t)
	ln := listen(t)
	c := startChild(t, socketFile(t, ln.(*net.TCPListener)), func(cmd *exec.Cmd) {
		cmd.SysProcAttr.AmbientCaps = []uintptr{unix.CAP_NET_BIND_SERVICE}
	})
	c.configure(goodConfig(t))
	c.refused("refuses to run with capabilities")
	nobodyAnswers(t, ln)
}

// TestIntegrationTheProxyServesUnderItsOwnID is the control of the two
// tests above, and the start a supervisor makes: under the service id,
// without capability, the process confines itself and serves. The kernel's
// account of it is read while it runs.
func TestIntegrationTheProxyServesUnderItsOwnID(t *testing.T) {
	testhost.Require(t, testhost.Root)
	testhost.AssertClean(t)
	ln, err := net.Listen("tcp4", ListenAddr)
	if err != nil {
		t.Fatalf("the proxy process accepts a listener on %s only, and this host does not give it: %v", ListenAddr, err)
	}
	t.Cleanup(func() { ln.Close() })

	lifeOfAProxyProcess(t, ln.(*net.TCPListener), func(pid int) {
		status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
		if err != nil {
			t.Fatalf("read the status of the proxy process: %v", err)
		}
		id := fmt.Sprint(uint32(serviceID))
		for _, name := range []string{"Uid", "Gid"} {
			// Real, effective, saved and filesystem id.
			v, _ := statusField(string(status), name)
			if got := strings.Fields(v); len(got) != 4 || got[0] != id || got[1] != id || got[2] != id || got[3] != id {
				t.Errorf("%s of the proxy process is %q, want %s four times", name, v, id)
			}
		}
		if v, _ := statusField(string(status), "Groups"); v != "" {
			t.Errorf("the proxy process is in the groups %q, want none", v)
		}
		for _, set := range []string{"CapInh", "CapPrm", "CapEff", "CapAmb"} {
			if v, _ := statusField(string(status), set); strings.Trim(v, "0") != "" || v == "" {
				t.Errorf("%s of the proxy process is %q, want no capability", set, v)
			}
		}
	})
}
