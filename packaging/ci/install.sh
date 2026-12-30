#!/usr/bin/env bash
# Installs the snapshot package on a CI runner exactly the way the
# installation page (docs/install.md) tells an administrator to: the five
# commands that start at the left margin below, in this order, and nothing
# else. A test holds the page to this file, so that what is documented is
# what is tested.
#
#   packaging/ci/install.sh DIST
#
# DIST is the directory of a snapshot build (packaging/ci/snapshot.sh). The
# script changes the host: it refuses to run unless CI=true.
#
# The package itself runs nothing at install time: it has no maintainer
# script. Creating the group, starting the socket and choosing who may use
# the service are the administrator's steps, taken here one by one.
set -euo pipefail

if [ "${CI:-}" != "true" ]; then
  echo "install: refusing to run outside CI: this installs a package and creates a group (set CI=true on a throwaway machine)" >&2
  exit 1
fi
if [ $# -ne 1 ] || [ ! -d "$1" ]; then
  echo "usage: install.sh DIST" >&2
  exit 2
fi

arch=$(dpkg --print-architecture)
deb=$(find "$1" -maxdepth 1 -type f -name "sandmeter_*_linux_${arch}.deb")
if [ "$(printf '%s\n' "$deb" | grep -c .)" -ne 1 ]; then
  echo "install: expected one sandmeter package for $arch in $1, found: ${deb:-none}" >&2
  exit 1
fi
user=$(id -un)

# 1. The files. Nothing is started and nothing is enabled by this step.
sudo dpkg -i "$deb"

# Whether the group exists at this point depends on the distribution: some
# run systemd-sysusers for a package that ships a sysusers.d file, some do
# not. The next step makes it true everywhere; this line records which
# case this host is.
if getent group sandmeter >/dev/null; then
  echo "install: after dpkg -i the group sandmeter exists already"
else
  echo "install: after dpkg -i the group sandmeter does not exist yet"
fi

# 2. The group whose members may use the service. The file creates the
#    group and nothing else: no account.
sudo systemd-sysusers /usr/lib/sysusers.d/sandmeter.conf

# 3. The units the package installed.
sudo systemctl daemon-reload

# 4. The socket. systemd creates it as root:sandmeter, mode 0660, and
#    starts the service on the first connection. If the group did not
#    exist this would fail: there is no wider mode to fall back to.
sudo systemctl enable --now sandmeter.socket

# 5. Who may use the service. Membership lets a user run commands in
#    sandboxes within the ceiling of /etc/sandmeter/config.toml; it is a
#    privilege, given to one user at a time. It takes effect at that
#    user's next login (packaging/ci/as-member.sh runs a command with it
#    at once).
sudo usermod --append --groups sandmeter "$user"

echo "install: installed $(dpkg-query --show --showformat='${Package} ${Version}' sandmeter); $user is a member of sandmeter"
