#!/usr/bin/env bash
# The end-to-end tests: the installed sandmeter, run as root on both
# backends and judged from outside by its status, its output, its receipts
# and the answers of its MCP server.
#
#   test/e2e/ci.sh     (no argument, from anywhere)
#
# The job e2e of .github/workflows/ci.yml calls it, once the runner is
# prepared (scripts/ci/setup-host.sh) and the snapshot package is installed
# (packaging/ci/install.sh). E2E_OUT is the absolute path of an existing
# directory for what the tests saw: every command with what came of it, the
# receipts and their public key.
#
# What is tested is in checks_test.go: run, the diff, receipt, verify,
# replay, snapshot and restore, refused policies and blocked connections.
# The service, and the users who are not root and need it, are not tested:
# the service is not built yet.
#
# The status is never 127, which scripts/ci/gate.sh reads as "this gate has
# nothing to test yet".
set -euo pipefail

if [ "${CI:-}" != "true" ]; then
  echo "test/e2e/ci.sh: refusing to run outside CI: it starts sandboxes as root (set CI=true on a throwaway machine)" >&2
  exit 1
fi

cd "$(dirname "${BASH_SOURCE[0]}")/../.."
if [ ! -x /usr/bin/sandmeter ]; then
  echo "::error::e2e: there is no /usr/bin/sandmeter: install the snapshot package first (packaging/ci/install.sh dist)"
  exit 1
fi
if [ ! -d "${E2E_OUT:-}" ]; then
  echo "::error::e2e: E2E_OUT names no directory for what the tests see: \"${E2E_OUT:-}\""
  exit 1
fi

# The runner has everything these tests ask for, the package included (which
# "all" leaves out): a test that would skip is a failure.
status=0
SANDMETER_REQUIRE=all,package scripts/ci/roottest.sh ./test/e2e || status=$?
if [ "$status" -eq 127 ]; then
  status=1
fi
exit "$status"
