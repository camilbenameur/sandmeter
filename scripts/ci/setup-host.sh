#!/usr/bin/env bash
# Prepares a throwaway CI runner for the root tests: loads the overlay
# module, turns on what the routed network mode needs while that mode
# exists, and installs the pinned gVisor release. It changes the host: never
# run it on a machine you care about.
set -euo pipefail

if [ "${CI:-}" != "true" ]; then
  echo "setup-host.sh: refusing to run outside CI: it installs a runtime as root and changes host network settings (set CI=true on a throwaway machine)" >&2
  exit 1
fi

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd "$here/../.." && pwd)

# The tests ask for the overlay filesystem by reading the list of the
# filesystems the kernel has loaded; on a runner where nothing mounted an
# overlay yet, the module is not in it.
sudo modprobe overlay

# The hosted runner images leave /opt and /usr/local/bin writable by
# everybody (mode 777), and both the product and install-bin.sh rightly
# refuse a program that root runs from a directory another user could
# change. This machine is thrown away after the job, so these directories
# get the permissions they have on an ordinary host, instead of the programs
# going elsewhere: the tests then exercise the default paths.
sudo chmod go-w /opt /usr/local /usr/local/bin

# The routed network mode forwards packets from a veth pair to the uplink
# and filters them with nftables. All of this goes away with the mode.
if [ -d "$repo/internal/netpolicy" ]; then
  sudo sysctl -q -w net.ipv4.ip_forward=1
  # Docker on the runner sets the iptables FORWARD policy to DROP, which
  # would drop forwarded packets that the mode's own nftables table accepts.
  if command -v iptables > /dev/null; then
    sudo iptables -P FORWARD ACCEPT
  fi
  nft --version || sudo apt-get install -y -qq nftables
fi

# The release and its checksums change together: gvisor.sha512 holds one
# line per architecture, named after the release, with the content of the
# ".sha512" file the vendor publishes beside each archive, read once when the
# release was chosen. The archive is checked against the committed line, not
# against a checksum fetched with it: whoever can replace the archive in the
# bucket can replace a checksum that lies beside it.
GVISOR_RELEASE=20261019.0
arch=$(uname -m)
archive=gvisor-$GVISOR_RELEASE-$arch.tar.zstd

if ! grep -q "  $archive\$" "$here/gvisor.sha512"; then
  echo "setup-host.sh: scripts/ci/gvisor.sha512 has no line for $archive: add the checksum of that release and architecture" >&2
  exit 1
fi
command -v zstd > /dev/null || sudo apt-get install -y -qq zstd

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
curl -fsSL --retry 3 -o "$work/$archive" \
  "https://storage.googleapis.com/gvisor/releases/release/$GVISOR_RELEASE/$arch/gvisor.tar.zstd"
(cd "$work" && grep "  $archive\$" "$here/gvisor.sha512" | sha512sum --check --strict -)

# The product refuses a runsc that is a symbolic link or that somebody other
# than root could replace. So runsc is installed as a regular file of root in
# /usr/local/bin, with the helper programs of the release in gvisor-bin
# beside it, as the archive lays them out.
#
# The archive is unpacked into a directory of its own first, by the calling
# user: the members are looked for there, whether the archive names them
# "runsc" or "./runsc", and a layout that is not the expected one fails here
# with the listing of the archive instead of in the middle of a tar command.
# What is installed is copied from there and made root's explicitly.
bin=/usr/local/bin
extract=$work/extract
mkdir "$extract"
tar --zstd --no-same-owner --no-same-permissions -xf "$work/$archive" -C "$extract"
runsc_src=$(find "$extract" -maxdepth 2 -type f -name runsc | head -n 1)
helpers_src=$(find "$extract" -maxdepth 2 -type d -name gvisor-bin | head -n 1)
if [ -z "$runsc_src" ] || [ -z "$helpers_src" ]; then
  echo "setup-host.sh: $archive does not hold runsc and gvisor-bin as expected; it holds:" >&2
  tar --zstd -tf "$work/$archive" | head -n 30 >&2
  exit 1
fi
sudo rm -rf "$bin/runsc" "$bin/gvisor-bin"
sudo install -o root -g root -m 0755 "$runsc_src" "$bin/runsc"
sudo cp -R "$helpers_src" "$bin/gvisor-bin"
sudo chown -R 0:0 "$bin/gvisor-bin"
sudo chmod 0755 "$bin/gvisor-bin"
sudo chmod -R go-w "$bin/gvisor-bin"

# Check what was promised above, on the file and on every directory that
# leads to it.
if [ -L "$bin/runsc" ] || [ ! -f "$bin/runsc" ]; then
  echo "setup-host.sh: $bin/runsc is not a regular file" >&2
  exit 1
fi
if [ "$(stat -c '%u:%g %a' "$bin/runsc")" != "0:0 755" ]; then
  echo "setup-host.sh: $bin/runsc is $(stat -c '%U:%G mode %a' "$bin/runsc"), want root:root mode 755" >&2
  exit 1
fi
for dir in / /usr /usr/local "$bin" "$bin/gvisor-bin"; do
  owner=$(stat -c '%u' "$dir")
  mode=$(stat -c '%a' "$dir")
  # The last two digits of the mode are those of the group and of the
  # others; 2, 3, 6 and 7 hold the write bit.
  case "$owner $mode" in
    "0 "*[2367]? | "0 "*[2367]) echo "setup-host.sh: $dir (mode $mode) can be written by its group or by everybody" >&2; exit 1 ;;
    "0 "*) ;;
    *) echo "setup-host.sh: $dir belongs to uid $owner, not to root" >&2; exit 1 ;;
  esac
done

"$bin/runsc" --version
