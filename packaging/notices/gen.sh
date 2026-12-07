#!/usr/bin/env bash
# Writes THIRD_PARTY_NOTICES: what the released binaries link, under which
# licences, with the licence texts, and what the source tree keeps of other
# projects.
#
#   gen.sh                       rewrite THIRD_PARTY_NOTICES
#   gen.sh --check               fail if the committed file is out of date
#   gen.sh --binaries DIR ...    read the modules from the built binaries
#                                under DIR instead of from the source
#   gen.sh --name FILE           print the licence names found in FILE
#   gen.sh --review              print the lines of reviewed.txt that the
#                                licence files in use still need
#   gen.sh --reviewed FILE       read the list of reviewed texts from FILE
#
# Invariant: the script refuses to produce a file, and --check fails, when a
# linked module has no licence file or carries a licence whose name is
# neither in allowed.txt nor accepted for that module in exceptions.txt. A dependency under terms nobody looked at stops the build
# instead of shipping.
#
# Invariant: a licence name is a guess from one sentence, and a file can
# carry that sentence and an extra restriction. So the name is not the
# review. reviewed.txt holds, for each licence or notice file of each
# module, the SHA-256 of its text with white space normalised, and a file
# whose text is not listed for its module stops the build, however it is
# named. A new version of a module whose text did not change passes; one
# whose text changed (even a year) waits for a person to read it and add
# the line that "gen.sh --review" prints.
#
# Two derivations of the module lists exist on purpose. Without --binaries
# the lists come from the package graph ("go list -deps"), which needs no
# build. With --binaries they come from what the linker recorded in each
# binary ("go version -m"), which is what is really shipped. The snapshot
# build checks the committed file against the second; the tests check it
# against the first. If the two ever disagree, one of them fails.
set -euo pipefail
export LC_ALL=C

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
output=$root/THIRD_PARTY_NOTICES

# Every command a release ships. One whose directory does not exist is left
# out, so that the list need not change when a command is added or removed.
commands="sandmeter sandmeterd sandmeter-probe sandmeter-lab"
architectures="amd64 arm64"

die() {
  echo "notices: $*" >&2
  exit 1
}

reviewed_file=$here/reviewed.txt
review=0

# text_hash FILE prints the SHA-256 of the text of FILE with every run of
# white space made one space: a licence re-wrapped or given another line
# ending is the same text.
text_hash() {
  tr -s '[:space:]' ' ' <"$1" | sha256sum | cut -d ' ' -f 1
}

# text_reviewed KEY FILE PATH: whether the text at PATH is listed in the
# reviewed list for KEY (a module path, "std" for the Go toolchain, or a
# vendored directory) under the name FILE. With --review it records what is
# missing instead of failing.
text_reviewed() {
  local hash
  hash=$(text_hash "$3")
  if awk -F '\t' -v k="$1" -v f="$2" -v h="$hash" '!/^[[:space:]]*(#|$)/ && $1 == k && $2 == f && $3 == h { hit = 1 } END { exit !hit }' "$reviewed_file"; then
    return 0
  fi
  if [ "$review" -eq 1 ]; then
    printf '%s\t%s\t%s\n' "$1" "$2" "$hash" >>"$work/unreviewed"
    return 0
  fi
  echo "notices: $1: the text of $2 is not one that anybody reviewed (sha256 $hash)." >&2
  echo "notices: read it. If its terms are acceptable for what sandmeter ships, run packaging/notices/gen.sh --review and add the line it prints to packaging/notices/reviewed.txt." >&2
  return 1
}

# names FILE prints, one per line, the licences whose text FILE holds. It
# recognises each by a sentence that only that licence has; a file in which
# it recognises nothing is "unknown", which no list allows.
names() {
  local file=$1 text found=0
  [ -f "$file" ] || die "$file: no such file"
  # One line, single spaces: a sentence broken over two lines still matches.
  text=$(tr -s '[:space:]' ' ' <"$file")
  has() { grep -q -F -- "$1" <<<"$text"; }
  ihas() { grep -q -i -F -- "$1" <<<"$text"; }
  # grep exits 1 when it finds nothing, which here is the count zero.
  count() { { grep -o -i -F -- "$1" <<<"$text" || true; } | wc -l; }
  say() {
    echo "$1"
    found=1
  }

  if ihas "Apache License" && ihas "Version 2.0, January 2004"; then say Apache-2.0; fi
  if ihas "Permission is hereby granted, free of charge, to any person obtaining a copy"; then say MIT; fi
  if ihas "Redistribution and use in source and binary forms"; then
    local blocks endorsing
    blocks=$(count "Redistribution and use in source and binary forms")
    endorsing=$(count "endorse or promote products derived from")
    if ihas "All advertising materials mentioning features"; then say BSD-4-Clause; fi
    if [ "$endorsing" -gt 0 ]; then say BSD-3-Clause; fi
    if [ "$blocks" -gt "$endorsing" ]; then say BSD-2-Clause; fi
  fi
  if ihas "Permission to use, copy, modify, and/or distribute this software for any purpose" ||
    ihas "Permission to use, copy, modify, and distribute this software for any purpose"; then say ISC; fi
  if ihas "Mozilla Public License" && ihas "version 2.0"; then say MPL-2.0; fi
  if ihas "This is free and unencumbered software released into the public domain"; then say Unlicense; fi
  # Titles in capitals, as the texts print them: other licences mention the
  # GNU licences in passing, in lower case.
  if has "GNU AFFERO GENERAL PUBLIC LICENSE"; then say AGPL; fi
  if has "GNU LESSER GENERAL PUBLIC LICENSE"; then say LGPL; fi
  if has "GNU GENERAL PUBLIC LICENSE"; then say GPL; fi
  if ihas "Creative Commons"; then
    if ihas "Attribution-ShareAlike"; then
      say CC-BY-SA
    elif ihas "Attribution 4.0 International"; then
      say CC-BY-4.0
    else
      say Creative-Commons
    fi
  fi
  if ihas "Eclipse Public License"; then say EPL; fi
  if ihas "COMMON DEVELOPMENT AND DISTRIBUTION LICENSE"; then say CDDL; fi
  if ihas "Server Side Public License"; then say SSPL; fi
  if ihas "Business Source License"; then say BUSL; fi
  if [ "$found" -eq 0 ]; then echo unknown; fi
}

# listed FILE prints the first field of every line of a list in this
# directory that is not blank or a comment.
listed() {
  awk -F '\t' '!/^[[:space:]]*(#|$)/ { print $1 }' "$here/$1"
}

# allowed NAME [MODULE]: whether the licence is on the list, or accepted for
# that one module in exceptions.txt.
allowed() {
  if listed allowed.txt | grep -q -x -F -- "$1"; then return 0; fi
  [ $# -ge 2 ] || return 1
  awk -F '\t' -v m="$2" -v n="$1" '!/^[[:space:]]*(#|$)/ && $1 == m && $2 == n { hit = 1 } END { exit !hit }' "$here/exceptions.txt"
}

# skipped MODULE FILE: whether skipped.txt names that file of that module.
skipped() {
  awk -F '\t' -v m="$1" -v f="$2" '!/^[[:space:]]*(#|$)/ && $1 == m && $2 == f { hit = 1 } END { exit !hit }' "$here/skipped.txt"
}

# modules_from_source COMMAND prints "path version" for every module the
# command links on any released architecture.
modules_from_source() {
  local arch
  for arch in $architectures; do
    (cd "$root" && GOOS=linux GOARCH=$arch CGO_ENABLED=0 GOFLAGS=-mod=readonly go list -deps \
      -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}}{{if .Replace}} replaced{{end}}{{end}}{{end}}' \
      "./cmd/$1")
  done | sort -u
}

# modules_from_binaries COMMAND DIR prints the same from the build
# information of every file named COMMAND under DIR.
modules_from_binaries() {
  local files file
  files=$(find "$2" -type f -name "$1" | sort)
  [ -n "$files" ] || die "no binary named $1 under $2"
  while IFS= read -r file; do
    go version -m "$file" | awk '
      $1 == "dep" { print $2, $3 }
      $1 == "=>"  { print $2, $3, "replaced" }'
  done <<<"$files" | sort -u
}

# module_dir PATH VERSION prints the directory of the module in the module
# cache, downloading it if it is not there.
module_dir() {
  local dir
  dir=$(cd "$root" && go mod download -json "$1@$2" | sed -n 's/^[[:space:]]*"Dir": "\(.*\)",\{0,1\}$/\1/p')
  if [ -z "$dir" ] || [ ! -d "$dir" ]; then die "cannot find $1 $2 in the module cache"; fi
  echo "$dir"
}

# licence_files DIR prints the names of the licence files at the top of a
# module, and after them the files that add to a licence without being one.
licence_files() {
  (cd "$1" && find . -maxdepth 1 -type f | sed 's|^\./||' | sort) | awk '
    { u = toupper($0) }
    u ~ /^(LICEN[CS]E|COPYING|UNLICENSE)([.-].*)?$/ { licence[++n] = $0; next }
    u ~ /^(NOTICE|PATENTS)([.-].*)?$/ { extra[++m] = $0 }
    END {
      for (i = 1; i <= n; i++) print "licence " licence[i]
      for (i = 1; i <= m; i++) print "extra " extra[i]
    }'
}

generate() {
  local binaries=$1 work=$2
  local command present="" list path version rest dir kind file found all problems=0

  for command in $commands; do
    [ -d "$root/cmd/$command" ] || continue
    present="$present $command"
    if [ -n "$binaries" ]; then
      modules_from_binaries "$command" "$binaries" >"$work/$command.modules"
    else
      modules_from_source "$command" >"$work/$command.modules"
    fi
    if grep -q ' replaced$' "$work/$command.modules"; then
      die "$command links a replaced module; this script does not know whose licence that is: $(grep ' replaced$' "$work/$command.modules" | head -1)"
    fi
  done
  [ -n "$present" ] || die "no command directory under $root/cmd"
  for command in $present; do cat "$work/$command.modules"; done | sort -u >"$work/all.modules"

  # Pass 1: find and name the licence of every module, and refuse what is
  # not allowed, before a line is written.
  while read -r path version rest; do
    dir=$(module_dir "$path" "$version")
    list=$work/$(echo "$path@$version" | tr '/' '_')
    echo "$dir" >"$list.dir"
    : >"$list.files"
    : >"$list.names"
    found=0
    while read -r kind file; do
      [ -n "$kind" ] || continue
      if skipped "$path" "$file"; then continue; fi
      echo "$kind $file" >>"$list.files"
      text_reviewed "$path" "$file" "$dir/$file" || problems=1
      if [ "$kind" = licence ]; then
        found=1
        names "$dir/$file" >>"$list.names"
      fi
    done < <(licence_files "$dir")
    if [ "$found" -eq 0 ]; then
      echo "notices: $path $version has no licence file at the top of the module" >&2
      problems=1
      continue
    fi
    sort -u -o "$list.names" "$list.names"
    while read -r all; do
      if ! allowed "$all" "$path"; then
        echo "notices: $path $version is under \"$all\", which packaging/notices/allowed.txt does not list (an exception for one module goes in exceptions.txt, with its reason)" >&2
        problems=1
      fi
    done <"$list.names"
  done <"$work/all.modules"

  local vpath vlicence vupstream
  while IFS=$'\t' read -r vpath vlicence vupstream; do
    case $vpath in '' | '#'*) continue ;; esac
    if [ -z "$vlicence" ] || [ -z "$vupstream" ]; then
      echo "notices: vendored.txt: the line for $vpath needs a path, a licence and an upstream, separated by tabs" >&2
      problems=1
      continue
    fi
    if ! allowed "$vlicence"; then
      echo "notices: $vpath is under \"$vlicence\", which packaging/notices/allowed.txt does not list" >&2
      problems=1
    fi
    if [ ! -d "$root/$vpath" ]; then
      echo "notices: warning: vendored.txt lists $vpath, which is not in the tree; nothing is written for it" >&2
      continue
    fi
    if ! grep -q -E -o '\b[0-9a-f]{40}\b' "$root/$vpath/README" 2>/dev/null; then
      echo "notices: $vpath/README does not name the upstream commit (40 hexadecimal digits)" >&2
      problems=1
    fi
    if [ -z "$(licence_files "$root/$vpath" | awk '$1 == "licence"')" ]; then
      echo "notices: $vpath has no licence file beside the data" >&2
      problems=1
    fi
    while read -r kind file; do
      [ -n "$kind" ] || continue
      text_reviewed "$vpath" "$file" "$root/$vpath/$file" || problems=1
    done < <(licence_files "$root/$vpath")
  done <"$here/vendored.txt"

  # The toolchain's own licence, linked into every binary.
  local go_licence go_names
  go_licence=$(go env GOROOT)/LICENSE
  [ -f "$go_licence" ] || die "the Go toolchain at $(go env GOROOT) has no LICENSE file"
  text_reviewed std LICENSE "$go_licence" || problems=1
  go_names=$(names "$go_licence" | paste -s -d ' ' | sed 's/ / AND /g')
  while read -r all; do
    if ! allowed "$all"; then
      echo "notices: the Go runtime and standard library are under \"$all\", which packaging/notices/allowed.txt does not list" >&2
      problems=1
    fi
  done < <(names "$go_licence")

  if [ "$review" -eq 1 ]; then
    # What was left to review; the other findings still stop the run.
    [ "$problems" -eq 0 ] || die "refusing to go on; see the lines above"
    if [ -s "$work/unreviewed" ]; then sort -u "$work/unreviewed"; fi
    exit 0
  fi
  [ "$problems" -eq 0 ] || die "refusing to write the notices; see the lines above"

  # Pass 2: write.
  {
    cat <<'EOF'
THIRD-PARTY NOTICES

sandmeter is distributed under the MIT licence (file LICENSE). Its binaries
are statically linked: each contains the Go runtime and standard library and
the modules listed for it below, which stay under their own licences. Those
licences are reproduced in full in the second part of this file.

This file is generated by packaging/notices/gen.sh from the modules the
binaries link. Do not edit it: run the script.

================================================================================
1. What each binary links
================================================================================
EOF
    for command in $present; do
      echo
      echo "$command"
      echo "  the Go runtime and standard library ($go_names)"
      while read -r path version rest; do
        list=$work/$(echo "$path@$version" | tr '/' '_')
        echo "  $path $version ($(paste -s -d ' ' "$list.names" | sed 's/ / AND /g'))"
      done <"$work/$command.modules"
    done
    cat <<'EOF'

================================================================================
2. Licence texts
================================================================================
EOF
    echo
    echo "--------------------------------------------------------------------------------"
    echo "The Go runtime and standard library"
    echo "Licence: $go_names"
    echo "--------------------------------------------------------------------------------"
    echo
    sed -e 's/\r$//' -e 's/[[:space:]]*$//' "$go_licence"
    while read -r path version rest; do
      list=$work/$(echo "$path@$version" | tr '/' '_')
      dir=$(cat "$list.dir")
      echo
      echo "--------------------------------------------------------------------------------"
      echo "$path $version"
      echo "Licence: $(paste -s -d ' ' "$list.names" | sed 's/ / AND /g')"
      echo "--------------------------------------------------------------------------------"
      while read -r kind file; do
        echo
        echo "[$file]"
        echo
        # Texts are copied as they are, except trailing spaces and a
        # missing final newline, which would make this file differ from
        # one editor or checkout to the next.
        sed -e 's/\r$//' -e 's/[[:space:]]*$//' "$dir/$file"
      done <"$list.files"
    done <"$work/all.modules"
    cat <<'EOF'

================================================================================
3. Data of other projects kept in the source tree
================================================================================

Nothing listed here is linked into a binary or shipped in a package. Each
directory holds its own licence text beside the data.
EOF
    local commit any=0
    while IFS=$'\t' read -r vpath vlicence vupstream; do
      case $vpath in '' | '#'*) continue ;; esac
      [ -d "$root/$vpath" ] || continue
      any=1
      commit=$(grep -E -o '\b[0-9a-f]{40}\b' "$root/$vpath/README" | head -1)
      echo
      echo "$vpath"
      echo "  from $vupstream at commit $commit"
      echo "  Licence: $vlicence (text in $vpath/$(licence_files "$root/$vpath" | awk '$1 == "licence" { print $2; exit }'))"
    done <"$here/vendored.txt"
    if [ "$any" -eq 0 ]; then
      echo
      echo "(none in this tree)"
    fi
  } >"$work/notices"
}

check=0
binaries=""
while [ $# -gt 0 ]; do
  case $1 in
    --check) check=1 ;;
    --binaries)
      [ $# -ge 2 ] || die "--binaries needs a directory"
      binaries=$2
      [ -d "$binaries" ] || die "$binaries: no such directory"
      binaries=$(cd "$binaries" && pwd)
      shift
      ;;
    --review) review=1 ;;
    --reviewed)
      [ $# -ge 2 ] || die "--reviewed needs a file"
      reviewed_file=$2
      [ -f "$reviewed_file" ] || die "$reviewed_file: no such file"
      shift
      ;;
    --name)
      [ $# -eq 2 ] || die "--name needs one file"
      names "$2"
      exit 0
      ;;
    -h | --help)
      sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *) die "unknown argument $1 (see --help)" ;;
  esac
  shift
done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
if [ "$review" -eq 1 ] && [ "$check" -eq 1 ]; then die "--review and --check do not go together"; fi
generate "$binaries" "$work"

if [ "$check" -eq 1 ]; then
  if ! diff -u "$output" "$work/notices" >"$work/diff"; then
    head -40 "$work/diff" >&2
    die "THIRD_PARTY_NOTICES is out of date: run packaging/notices/gen.sh and commit the result"
  fi
  echo "notices: THIRD_PARTY_NOTICES is up to date"
else
  cp "$work/notices" "$output"
  echo "notices: wrote $output"
fi
