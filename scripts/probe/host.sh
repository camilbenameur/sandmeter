#!/usr/bin/env bash
# Prints what this host offers to a sandbox: KVM, user namespaces, cgroups v2, tools.
# Read-only: changes nothing on the host. Safe to run unprivileged.
#
#   host.sh [--json FILE [--quiet]]
#
# With --json it also writes a record of the host to FILE (it needs jq): the
# runner image, the kernel, the architecture, the cgroup and LSM facts and the
# version of runsc. The continuous integration keeps one record per job and
# builds from them the table of the hosts the tests ran on. --quiet writes
# the record without the report, which tries to create user namespaces.
set -u

usage() {
  echo "usage: host.sh [--json FILE [--quiet]]" >&2
  exit 2
}

json=
quiet=
while [ $# -gt 0 ]; do
  case $1 in
    --json)
      if [ $# -lt 2 ] || [ -z "$2" ]; then
        usage
      fi
      json=$2
      shift 2
      ;;
    --quiet)
      quiet=1
      shift
      ;;
    *) usage ;;
  esac
done
if [ -n "$quiet" ] && [ -z "$json" ]; then
  usage
fi

section() { printf '\n## %s\n' "$1"; }

report() {
  section kernel
  uname -srm
  grep -m1 'model name' /proc/cpuinfo || true
  printf 'vcpus: %s\n' "$(nproc)"
  printf 'virt: %s\n' "$(systemd-detect-virt 2>/dev/null || echo unknown)"

  section kvm
  if [ -e /dev/kvm ]; then ls -l /dev/kvm; else echo '/dev/kvm: absent'; fi
  printf 'cpu flags vmx/svm: %s\n' "$(grep -cE 'vmx|svm' /proc/cpuinfo)"
  for m in kvm_intel kvm_amd; do
    f=/sys/module/$m/parameters/nested
    [ -r "$f" ] && printf '%s nested: %s\n' "$m" "$(cat "$f")"
  done
  if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
    python3 - <<'PY' || true
import fcntl, os
fd = os.open("/dev/kvm", os.O_RDWR)
print("KVM_GET_API_VERSION:", fcntl.ioctl(fd, 0xAE00))
PY
  fi

  section user-namespaces
  for k in kernel.unprivileged_userns_clone user.max_user_namespaces \
           kernel.apparmor_restrict_unprivileged_userns; do
    sysctl -n "$k" >/dev/null 2>&1 && printf '%s = %s\n' "$k" "$(sysctl -n "$k")"
  done
  if out=$(unshare -Ur sh -c 'id -u; cat /proc/self/uid_map' 2>&1); then
    echo "unshare -Ur: ok"
    # shellcheck disable=SC2001 # every line of the output is indented
    echo "$out" | sed 's/^/  /'
  else
    echo "unshare -Ur: FAILED: $out"
  fi
  if out=$(unshare -Urpmn --fork --mount-proc sh -c 'echo pid=$$' 2>&1); then
    echo "unshare -Urpmn (pid+mnt+net): ok ($out)"
  else
    echo "unshare -Urpmn: FAILED: $out"
  fi

  section cgroups
  printf 'fs: %s\n' "$(stat -fc %T /sys/fs/cgroup)"
  printf 'root controllers: %s\n' "$(cat /sys/fs/cgroup/cgroup.controllers 2>/dev/null)"
  printf 'own cgroup: %s\n' "$(cat /proc/self/cgroup)"
  uid=$(id -u)
  d=/sys/fs/cgroup/user.slice/user-$uid.slice/user@$uid.service
  [ -r "$d/cgroup.subtree_control" ] && printf 'delegated to user@%s: %s\n' "$uid" "$(cat "$d/cgroup.subtree_control")"

  section seccomp
  grep -E '^(Seccomp|NoNewPrivs)' /proc/self/status

  section tools
  for t in go runsc nft ip unshare firecracker; do
    printf '%-12s %s\n' "$t" "$(command -v "$t" || echo absent)"
  done
}

[ -n "$quiet" ] || report

[ -n "$json" ] || exit 0

if ! command -v jq > /dev/null; then
  echo "host.sh: --json needs jq" >&2
  exit 1
fi
# shellcheck disable=SC1091 # a file of the host, read in a subshell
os_name=$(. /etc/os-release 2>/dev/null && printf '%s' "${PRETTY_NAME:-}")
runsc_version=
if command -v runsc > /dev/null; then
  # "runsc version release-20261019.0"
  runsc_version=$(runsc --version 2>/dev/null | sed -n '1s/^runsc version //p')
fi
go_version=
if command -v go > /dev/null; then
  go_version=$(go env GOVERSION 2>/dev/null)
fi
# RUNNER_LABEL is the label the job asked for; ImageOS and ImageVersion are
# set on hosted runners and name the image that label resolved to.
jq -n \
  --arg runner "${RUNNER_LABEL:-}" \
  --arg job "${GITHUB_JOB:-}" \
  --arg image_os "${ImageOS:-}" \
  --arg image_version "${ImageVersion:-}" \
  --arg os "$os_name" \
  --arg kernel "$(uname -r)" \
  --arg arch "$(uname -m)" \
  --arg cgroup_fs "$(stat -fc %T /sys/fs/cgroup 2>/dev/null)" \
  --arg cgroup_controllers "$(cat /sys/fs/cgroup/cgroup.controllers 2>/dev/null)" \
  --arg lsm "$(cat /sys/kernel/security/lsm 2>/dev/null)" \
  --arg apparmor_userns "$(sysctl -n kernel.apparmor_restrict_unprivileged_userns 2>/dev/null)" \
  --arg runsc "$runsc_version" \
  --arg go "$go_version" \
  --arg date "$(date -u +%Y-%m-%d)" \
  '{schema: "sandmeter.host-record/v1"} + $ARGS.named' > "$json" || {
  echo "host.sh: cannot write $json" >&2
  exit 1
}
printf '\nhost record written to %s\n' "$json"
