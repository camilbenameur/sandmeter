# Install and remove the Debian package

Verify the download first: the commands are in the
[README](../README.md#install-from-a-release). sandmeter has not been audited
by a third party, and `sandmeter run` works as root: use a throwaway VM.

## What this version does with the package

The service is not built yet. The package holds its systemd units and a
`sandmeterd` that, started as the service, says so and ends. The first command
below is therefore all you need today, and `sudo sandmeter run` is the way to
use sandmeter. Leave the socket disabled: on the first connection systemd
starts the program a few times, gives up, and closes the socket until it is
started again.

The commands of this page are those of
[`packaging/ci/install.sh`](../packaging/ci/install.sh) and
[`packaging/ci/uninstall.sh`](../packaging/ci/uninstall.sh), which every push
runs on Ubuntu 22.04 and 24.04.

## Install

```sh
sudo dpkg -i sandmeter_<version>_linux_<arch>.deb
```

This copies files and starts nothing: the package has no maintainer script. On
some distributions systemd creates the group at this point already; the first
command below does it everywhere. `dpkg -i` does not install what the package
recommends: the network allowlist of `sandmeter run` calls `nft`, so install
`nftables` first if you use one (`apt install` of the package brings it). The
other needs of a run are in the [README](../README.md#quick-start).

The rest is for the administrator to decide, one step at a time:

```sh
# the group whose members may use the service; no account is created
sudo systemd-sysusers /usr/lib/sysusers.d/sandmeter.conf
# the units the package installed
sudo systemctl daemon-reload
# the socket, now and at every boot: root:sandmeter, mode 0660
sudo systemctl enable --now sandmeter.socket
# who may use it, one user at a time; it takes effect at their next login
sudo usermod --append --groups sandmeter <user>
```

Membership is a privilege. A member runs commands in sandboxes, through a
service that is root, within the ceiling and the budgets of
`/etc/sandmeter/config.toml`. Without the group the socket unit fails: there is
no wider mode to fall back to.

## Remove

Removing the package stops nothing by itself, so the socket and the service
are stopped first. That ends every sandbox of the service.

```sh
sudo systemctl disable --now sandmeter.socket
sudo systemctl stop sandmeter.service sandmeter.slice
sudo dpkg --purge sandmeter
sudo systemctl daemon-reload
# a unit that had failed stays in systemd's list until its state is reset
sudo systemctl reset-failed 'sandmeter.*'
```

`--purge` deletes `/etc/sandmeter/config.toml` too, with your changes in it.

## What stays

The removal leaves these on purpose, and the commands of sandmeter leave some
of them too. The list is
[`packaging/footprint.txt`](../packaging/footprint.txt). The run on every push
installs and removes the package, and fails when it finds anything else; it
runs no sandbox, and it does not look below `/sys`.

- The group `sandmeter`. Files or members may still refer to it.

  ```sh
  sudo groupdel sandmeter
  ```

- `/run/sandmeter`, where the socket and the running sandboxes were, gone at
  the next boot. It is empty if only the service used it; `sudo sandmeter run`
  leaves directories of the network and gVisor backends in it. Let every
  `sandmeter` command end first.

  ```sh
  sudo rm -r --one-file-system /run/sandmeter
  ```

- `/run/sandmeter-escape`, once `sudo sandmeter escape` has run: an empty
  directory, gone at the next boot.

  ```sh
  sudo rmdir /run/sandmeter-escape
  ```

- `/sys/fs/cgroup/sandmeter`, once `sudo sandmeter` has started a sandbox:
  the cgroup above those of the sandboxes, gone at the next boot.

  ```sh
  sudo rmdir /sys/fs/cgroup/sandmeter
  ```

- `/var/lib/sandmeter`, once the service or `sudo sandmeter run` has run. It
  holds your receipts and **the private key that signs them**, and nothing but
  you deletes it. Copy first what you want to keep: the receipts, in
  `receipts/`, and the public key, `receipt.key.pub`, without which nobody can
  verify them.

  ```sh
  sudo rm -rf /var/lib/sandmeter
  ```
