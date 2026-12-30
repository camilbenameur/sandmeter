#!/usr/bin/env bash
# Says whether the continuous integration passed on COMMIT. The release
# workflow runs it before anything is built or signed.
#
#   packaging/ci/ci-passed.sh [--report] COMMIT
#
# COMMIT is the full hash. The runs of .github/workflows/ci.yml that count
# are those of this very commit, as a commit of main: started by a push, by
# the daily schedule or by hand. A run of a pull request does not count: it
# tests the merge of a branch, and a fork can name its branch "main".
#
# The newest of those runs decides, and it must have ended in success. It
# fails when that run failed, was cancelled or has not ended, when there is
# no run (a push of several commits is one run, for the last of them), and
# when GitHub cannot be asked or its answer cannot be read: a result that is
# not known is not a pass.
#
# With --report it prints the same finding and exits 0: that is for a dry
# run of the workflow, which publishes nothing.
#
# Needs on PATH: gh, logged in (GH_TOKEN in a workflow, with the permission
# "actions: read"), and jq; GITHUB_REPOSITORY names the repository.
set -euo pipefail
export LC_ALL=C

report=0
if [ "${1:-}" = "--report" ]; then
  report=1
  shift
fi
if [ $# -ne 1 ] || ! [[ $1 =~ ^[0-9a-f]{40}$ ]]; then
  echo "usage: ci-passed.sh [--report] COMMIT   (the full hash of a commit)" >&2
  exit 2
fi
commit=$1
if [ -z "${GITHUB_REPOSITORY:-}" ]; then
  echo "ci-passed: GITHUB_REPOSITORY is not set: it names the repository to ask about (owner/name)" >&2
  exit 2
fi

# refuse MESSAGE: the commit is not released, or only reported on.
refuse() {
  echo "ci-passed: $*" >&2
  if [ "$report" -eq 1 ]; then
    echo "ci-passed: reported only, because this is a dry run"
    exit 0
  fi
  echo "ci-passed: $commit is not released" >&2
  exit 1
}

if ! answer=$(gh api "repos/$GITHUB_REPOSITORY/actions/workflows/ci.yml/runs?head_sha=$commit&branch=main&per_page=100"); then
  refuse "cannot ask GitHub for the runs of ci.yml on $commit"
fi
# The query already asks for the commit and the branch. Both are checked
# again on the answer: a filter that GitHub ignored would let the result of
# another commit pass for this one.
if ! run=$(jq -r --arg commit "$commit" '
  [ .workflow_runs[]
    | select(.head_sha == $commit and .head_branch == "main")
    | select(.event == "push" or .event == "schedule" or .event == "workflow_dispatch") ]
  | max_by(.run_number) // empty
  | "\(.status) \(.conclusion // "none") \(.html_url)"
' <<<"$answer"); then
  refuse "cannot read the answer of GitHub about the runs of ci.yml on $commit"
fi
if [ -z "$run" ]; then
  # A tag is never moved: only the head of main can still be given a run.
  refuse "no run of ci.yml on $commit as a commit of main: if it is still the head of main, start ci.yml by hand on main and run this job again when that run has ended; if it is not, it can get none: release the next version from a commit that has one"
fi
read -r status conclusion url <<<"$run"
if [ "$status" != completed ]; then
  refuse "the newest run of ci.yml on $commit has not ended (status $status): run this job again when it has: $url"
fi
if [ "$conclusion" != success ]; then
  refuse "the newest run of ci.yml on $commit did not succeed (conclusion $conclusion): $url"
fi
echo "ci-passed: the newest run of ci.yml on $commit succeeded: $url"
