Machine: 2 vCPU, 7931 MB RAM, kernel 7.0.0-1019-azure. Image docker.io/library/alpine:3.20 (sha256:c64c687cbea9). 2026-11-11.

| Backend | Start p50 | Start p90 | Start p99 | Snapshot p50 | Restore p50 | CPU loop vs chroot | 128 MiB fsync write vs chroot | Concurrent sandboxes |
|---|---|---|---|---|---|---|---|---|
| native | 5.7 ms | 7.1 ms | 10.5 ms | 0.3 ms | 0.3 ms | 397 ms vs 383 ms (x1.04) | n/a | 20 ok in 2141 ms |
| gvisor (runsc version release-20261019.0) | 53.6 ms | 63.6 ms | 74.5 ms | 0.8 ms | 0.5 ms | 456 ms vs 376 ms (x1.21) | n/a | 20 ok in 2923 ms |

Start = the backend's own duration for `true` in an already started session, from the launch of the process (`clone` or `runsc`) to its exit (namespaces, init, exec); it excludes the overlay mount, the creation and removal of the cgroup and the receipt. n=100 per backend. Overhead ratios compare medians of 5 runs against a plain chroot into the same image layers, which still pays process start but no isolation.

## What two of the columns include

This table was printed by the benchmark of the first prototype. Two of its
columns time something else besides what they are named after:

- **CPU loop vs chroot.** The loop was short, about 0.4 s, and was timed from the
  launch of the sandbox's process, so the start is inside the figure. Taking the
  median start off gives ratios of about x1.02 for native and x1.07 for gvisor,
  not x1.04 and x1.21.
- **Concurrent sandboxes.** Each of the 20 sandboxes ran `sleep 2`, and the
  figure is the whole wall time. Taking the sleep off leaves about 141 ms for
  native and 923 ms for gvisor: about 6.5 times as long, where the table reads
  1.4 times.

These corrections are arithmetic on the medians above, not a measure. The samples
of the run are not in this repository, so the table cannot be computed again. A
new run of `sandmeter-lab bench`, which subtracts the sleep and sizes the loop to
about 8 s, is needed to replace it.
