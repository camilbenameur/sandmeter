#!/usr/bin/env bash
# Installs the commands that build.sh built into a directory that only root
# can change, for the jobs whose tests run them as root.
#
#   sudo -E install-bin.sh [SRC [DEST]]     (defaults: bin, /opt/sandmeter-ci/bin)
#
# The product refuses to start a program that somebody other than root could
# have replaced: a root test that starts the built commands out of the
# checkout (owned by the runner's user) would be refused, or, worse, would
# run whatever that user left there. Each command is copied to DEST as a
# regular file owned by root, mode 0755, and DEST and every directory above
# it must be a real directory, owned by root and closed to group and others.
# That rules out /usr/local, which Debian makes group-writable by staff, and
# a path under a user's home or under /tmp. The check is made before anything
# is created and again before the first file is copied; a path that fails it
# is refused, not repaired.
#
# The commands are those of testhost.Commands, and hoststate, when built.
#
# It changes the host, so it runs only where CI=true says the machine is
# thrown away.
set -euo pipefail

usage() {
  echo "usage: sudo -E install-bin.sh [SRC [DEST]]" >&2
  exit 2
}
refuse() {
  echo "install-bin.sh: $*" >&2
  exit 1
}

[ $# -le 2 ] || usage
src=${1:-bin}
dest=${2:-/opt/sandmeter-ci/bin}
names="sandmeter sandmeterd sandmeter-probe sandmeter-lab hoststate"

if [ "${CI:-}" != "true" ]; then
  refuse "refusing to run outside CI: it installs programs that root tests run (set CI=true on a throwaway machine)"
fi

case $dest in
  /*) ;;
  *) refuse "the destination $dest is not an absolute path" ;;
esac
# Neither "." nor ".." nor an empty component: the path that is checked must
# be the path that is used.
case "$dest/" in
  *//* | */./* | */../*) refuse "the destination $dest is not in its plain form (no //, no . or .. component, no trailing slash)" ;;
esac

# check_closed DIR: DIR, if it exists, is a real directory (not a link), owned
# by root and not writable by group or others. Prints what is wrong.
check_closed() {
  local dir=$1 owner mode
  [ -e "$dir" ] || [ -L "$dir" ] || return 0
  if [ -L "$dir" ]; then
    echo "$dir is a symbolic link"
    return 0
  fi
  if [ ! -d "$dir" ]; then
    echo "$dir is not a directory"
    return 0
  fi
  owner=$(stat -c %u "$dir")
  mode=$(stat -c %a "$dir")
  if [ "$owner" != 0 ]; then
    echo "$dir is owned by uid $owner, not by root"
  fi
  if [ $((8#$mode & 8#022)) -ne 0 ]; then
    echo "$dir has mode $mode: it is writable by group or others"
  fi
}

# check_path: every directory from DEST up to / is closed. Prints one line
# per problem; returns 1 when there is one.
check_path() {
  local dir=$dest problems=
  while :; do
    problems+=$(check_closed "$dir")
    [ -z "$problems" ] || problems+=$'\n'
    [ "$dir" != / ] || break
    dir=$(dirname "$dir")
  done
  problems=$(printf '%s' "$problems" | sed '/^$/d')
  if [ -n "$problems" ]; then
    printf 'install-bin.sh: %s\n' "$problems" >&2
    return 1
  fi
}

if ! check_path; then
  refuse "$dest cannot hold programs that root runs: every directory on its path must be a real directory owned by root and closed to group and others (use a path such as /opt/sandmeter-ci/bin; /usr/local is group-writable on Debian)"
fi

if [ "$(id -u)" -ne 0 ]; then
  refuse "must run as root (sudo -E scripts/ci/install-bin.sh): the files are given to root"
fi
[ -d "$src" ] || refuse "the directory of built commands $src does not exist: run scripts/ci/build.sh first"

installed=()
for name in $names; do
  file=$src/$name
  if [ ! -e "$file" ] && [ ! -L "$file" ]; then
    echo "install-bin.sh: $file was not built, not installed"
    continue
  fi
  if [ -L "$file" ] || [ ! -f "$file" ] || [ ! -x "$file" ]; then
    refuse "$file is not a regular executable file"
  fi
  installed+=("$name")
done
[ ${#installed[@]} -gt 0 ] || refuse "no built command in $src: run scripts/ci/build.sh first"

umask 022
install -d -m 0755 -o root -g root "$dest"
# Again, now that the path exists: what was created, and what was there.
if ! check_path; then
  refuse "$dest is not closed after it was created"
fi
for name in "${installed[@]}"; do
  install -T -m 0755 -o root -g root "$src/$name" "$dest/$name"
done

# What is there is what the runners will run: regular, root, 0755, and the
# same bytes as the build.
for name in "${installed[@]}"; do
  got=$(stat -c '%u:%g %a %F' "$dest/$name")
  [ "$got" = "0:0 755 regular file" ] || refuse "$dest/$name is [$got], want [0:0 755 regular file]"
  cmp -s "$src/$name" "$dest/$name" || refuse "$dest/$name differs from $src/$name"
done
ls -l "$dest"
echo "install-bin.sh: ${#installed[@]} command(s) installed in $dest"
