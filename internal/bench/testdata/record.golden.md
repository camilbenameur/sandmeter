Machine: AMD EPYC 7763 64-Core Processor, 4 vCPU, 15990 MB RAM, amd64, kernel 6.8.0-1017-azure, state directory on ext4. Go 1.27.4, lab v0.1.0 (commit 0123456789ab). Image `docker.io/library/alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf`. 2026-11-25.

| Backend | Exec in a warm session p50 / p90 / p99 | Cold session p50 / p90 / p99 | Command only, as reported by the backend p50 | Snapshot p50 | Restore, empty layer p50 | Restore after 1,000 files p50 | Concurrent sandboxes |
|---|---|---|---|---|---|---|---|
| native | 12.0 ms / 14.0 ms / 14.0 ms | 40.0 ms / 45.0 ms / 45.0 ms | 6.0 ms | 0.3 ms | 0.2 ms | 9.0 ms | 20 of 20 ok, 140 ms above the sleep |
| gvisor (runsc version release-20261116.0) | 60.0 ms / 70.0 ms / 70.0 ms | 200 ms / 225 ms / 225 ms | 30.0 ms | 1.5 ms | 1.0 ms | 45.0 ms | 20 of 20 ok, 700 ms above the sleep |

| Backend | CPU loop in the sandbox, min / median / max | CPU loop in the baseline, min / median / max | Ratio of medians | Copy of 128 MiB with fsync in the sandbox, min / median / max | In the baseline, min / median / max | Ratio of medians |
|---|---|---|---|---|---|---|
| native | 6100 ms / 6150 ms / 6200 ms | 6000 ms / 6020 ms / 6050 ms | x1.02 | 400 ms / 410 ms / 430 ms | 380 ms / 390 ms / 400 ms | x1.05 |
| gvisor (runsc version release-20261116.0) | 30500 ms / 30750 ms / 31000 ms | 6000 ms / 6020 ms / 6050 ms | x5.11 | 2000 ms / 2050 ms / 2150 ms | 380 ms / 390 ms / 400 ms | x5.26 |

Every time is wall time measured on the host, in the program that asks for the sandbox. Percentiles are nearest-rank: each is a sample that was observed.

- **Exec in a warm session**: one run of `true` in a session that is already started, from the call to its return, the signed record of the command included. n=4 per backend.
- **Cold session**: start a session, run `true` once, stop the session. n=4 per backend.
- **Command only, as reported by the backend**: the duration the backend itself reports for the commands of the first column. It leaves out what the backend does before the command starts and after it ends, and the record; it is here to show how much of the first column is not the command.
- **Snapshot**: freeze the writable layer after one small write. **Restore, empty layer**: go back to a snapshot when nothing was written since, the best case. **Restore after files**: the same after a command created that many files. Samples per backend: native 2 snapshots, 2 and 2 restores; gvisor 2 snapshots, 2 and 2 restores.
- **Concurrent sandboxes**: 20 sessions started at once, each running `sleep 2`; the figure is the wall time of the whole above the 2 s of sleep.
- **CPU loop**: a shell counting loop sized to run about 6 s, n=3 on each side. The sandbox side is one command in a session that is already started, so its wall time includes that command's signed record (compare the warm exec p50 in the first table) and no sandbox start; the baseline side includes starting its child and mounting its root.
- **Copy with fsync**: `dd conv=fsync` of a 128 MiB file created beforehand, to the writable layer, n=3 on each side. The sandbox side includes the signed record of the command; the file being copied sits in a snapshot, so the record does not hash it again.
- **Baseline**: the same script, run by the image's own shell, in a child process that has a new user namespace (root inside is mapped to the unprivileged ids the sandbox uses), a private mount namespace and a root directory made there from the image's layers, and nothing else of a sandbox: no pid, network or cgroup namespace, no resource limit, no system call filter. It pays for a process and an overlay mount, not for isolation. It never runs as root of the host.
