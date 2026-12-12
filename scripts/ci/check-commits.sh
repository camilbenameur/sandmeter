#!/usr/bin/env bash
# Checks the form of commit messages, the one the history is written in:
#
#   Say what the commit does, in one imperative sentence
#
#   A short paragraph that says why.
#
#   check-commits.sh RANGE           every commit of a git range (base..head),
#                                    except merges and the commits of bots
#   check-commits.sh --message FILE  one message, as a commit-msg hook gets it
#
# The rules: a subject of at most 72 characters that starts with a capital
# letter and does not end with a period; no "type:" or "type(scope):"
# prefix (the sentence says what the change is); a blank line between the
# subject and the body. A message that breaks one is refused with the rule
# and the subject, so that the commit can be reworded before it is pushed.
set -euo pipefail

max_subject=72

findings=0

# check WHERE MESSAGE: the findings of one message, WHERE naming it.
check() {
  local where=$1 message=$2 subject second
  # A commit-msg hook gets the comments of the editor too.
  message=$(sed -e '/^#/d' <<< "$message")
  subject=$(sed -n 1p <<< "$message")
  second=$(sed -n 2p <<< "$message")
  if [ -z "$subject" ]; then
    refuse "$where" "the subject is empty" "$subject"
    return
  fi
  if [ "${#subject}" -gt "$max_subject" ]; then
    refuse "$where" "the subject has ${#subject} characters, at most $max_subject: say less, and say the rest in the body" "$subject"
  fi
  if [[ $subject =~ ^[a-z]+(\([^\)]*\))?!?:[[:space:]] ]]; then
    refuse "$where" "the subject has a \"type:\" prefix: write one imperative sentence that says what the commit does" "$subject"
  elif ! [[ $subject =~ ^[A-Z] ]]; then
    refuse "$where" "the subject does not start with a capital letter" "$subject"
  fi
  if [[ $subject == *. ]]; then
    refuse "$where" "the subject ends with a period" "$subject"
  fi
  if [ -n "$second" ]; then
    refuse "$where" "the second line is not blank: the body is separated from the subject by an empty line" "$subject"
  fi
}

refuse() {
  echo "$1: $2"
  echo "    $3"
  findings=$((findings + 1))
}

case ${1:-} in
  --message)
    [ $# -eq 2 ] || { echo "usage: check-commits.sh --message FILE" >&2; exit 2; }
    check "the message" "$(cat -- "$2")"
    ;;
  "" | -*)
    echo "usage: check-commits.sh RANGE | --message FILE" >&2
    exit 2
    ;;
  *)
    [ $# -eq 1 ] || { echo "usage: check-commits.sh RANGE" >&2; exit 2; }
    commits=$(git rev-list --no-merges --reverse "$1") || {
      echo "check-commits.sh: git cannot read the range $1 (in CI, the checkout must fetch the history)" >&2
      exit 2
    }
    for commit in $commits; do
      if [[ $(git log -1 --format=%an "$commit") == *'[bot]' ]]; then
        continue
      fi
      check "commit $(git rev-parse --short "$commit")" "$(git log -1 --format=%B "$commit")"
    done
    ;;
esac

if [ "$findings" -gt 0 ]; then
  echo "check-commits.sh: $findings finding(s); reword with git commit --amend, or git rebase -i for an older commit" >&2
  exit 1
fi
echo "check-commits.sh: the messages hold their form"
