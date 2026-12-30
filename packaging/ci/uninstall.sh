#!/usr/bin/env bash
# Removes the package from a CI runner the way the installation page
# (docs/install.md) tells an administrator to: the five commands that start
# at the left margin below, in this order.
#
#   packaging/ci/uninstall.sh
#
# The package has no maintainer script, so removing it stops nothing by
# itself: the socket and the service are stopped first, by hand. What is
# left on the host afterwards, and how to remove that too, is listed in
# packaging/footprint.txt. The script changes the host: it refuses to run
# unless CI=true.
#
# Not done here, on purpose: /var/lib/sandmeter. Once the service has run it
# holds the key that signs receipts and the receipts, and the package never
# deletes them. An administrator who wants them gone copies out the receipts
# first and then removes the directory (the command is in the footprint).
# The installation page says so after the five commands below.
set -euo pipefail

if [ "${CI:-}" != "true" ]; then
  echo "uninstall: refusing to run outside CI: this removes a package and stops a service (set CI=true on a throwaway machine)" >&2
  exit 1
fi

# 1. Stop listening, and do not listen again at the next boot.
sudo systemctl disable --now sandmeter.socket

# 2. Stop the service if a connection had started it, and the slice it runs
#    in, which stays active after its last unit has stopped. This ends every
#    session: the unit kills its whole control group.
sudo systemctl stop sandmeter.service sandmeter.slice

# 3. The files, the operator file included.
sudo dpkg --purge sandmeter

# 4. Make systemd forget the units that are gone.
sudo systemctl daemon-reload

# 5. A unit that had failed stays in systemd's list after its file is gone,
#    until its state is reset. The pattern matches nothing, and that is no
#    error, when none had.
sudo systemctl reset-failed 'sandmeter.*'

echo "uninstall: removed"
