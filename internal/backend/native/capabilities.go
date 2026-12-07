//go:build linux

package native

import (
	"github.com/camilbenameur/sandmeter/internal/cgroup"
	"github.com/camilbenameur/sandmeter/internal/hostprobe"
	"github.com/camilbenameur/sandmeter/internal/sandbox"
	"github.com/camilbenameur/sandmeter/policy"
)

// minMemoryBytes is the smallest memory limit under which a command can run
// here: the init, the second stage and a static program fit in 16 MiB with
// room to spare, and the tests boot one at that limit.
const minMemoryBytes = 16 << 20

// minPIDs is the smallest task limit of the workload. The tasks of the init
// are reserved on top of it.
const minPIDs = 1

// initPIDReserve is what the backend adds to the task limit of a session for
// its own processes inside the sandbox: the init's threads (the Go runtime
// makes a few, and the kernel counts threads) and the second stage during its
// start, which share the leaf of the command.
const initPIDReserve = 16

// capabilitiesFor builds what the backend enforces from the report of the
// host probe. It starts from what the host lets this backend do, sets the
// minimums, and withdraws what this version does not offer. It never turns a
// control on: a control is enforced only because a check of the probe said so
// on this host.
func capabilitiesFor(report hostprobe.Report) sandbox.Capabilities {
	c := report.Capabilities(policy.BackendNative)
	c.MinMemoryBytes = minMemoryBytes
	c.MinPIDs = minPIDs
	c.MinCPUMillis = cgroup.MinCPUMillis
	// The proxy network needs the listener and the egress process, which this
	// backend does not start yet.
	c.Controls[policy.ControlNetworkProxy] = policy.Control{Reason: "the egress proxy is not built in this version of the native backend"}
	return c
}
