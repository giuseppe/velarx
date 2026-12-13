#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# check-skip-rows.sh E2E_NODE_TEST [SKIPFILE...]: every row of the skip files of the node
# e2e steps (tests/cri/node-e2e*-skip.txt) must match a spec of the suite, so that a row
# that matches nothing (a renamed spec, a typo, a double space) cannot rot silently.
# The specs are listed by a dry run of the suite.
set -u
TEST=$(realpath "${1:?e2e_node.test}") || exit 2
shift
[ $# -gt 0 ] || set -- "$(dirname "$0")"/node-e2e*-skip.txt
OUT=$(mktemp -d) || exit 2
trap 'rm -rf "$OUT"' EXIT
(cd "$OUT" && "$TEST" --ginkgo.dry-run --ginkgo.no-color --ginkgo.json-report="$OUT/specs.json" > /dev/null 2>&1)
[ -s "$OUT/specs.json" ] || { echo "check-skip-rows: the dry run of $TEST listed nothing" >&2; exit 2; }
python3 -I - "$OUT/specs.json" "$@" <<'PY'
import json, re, sys
# (ginkgo leaves out the empty texts of the containers, as the focus and the skip see it)
specs = [' '.join(t for t in s['ContainerHierarchyTexts'] + [s['LeafNodeText']] if t)
         for s in json.load(open(sys.argv[1]))[0]['SpecReports'] if s['LeafNodeType'] == 'It']
bad = 0
for path in sys.argv[2:]:
    for n, line in enumerate(open(path), 1):
        if not line.strip() or line.startswith('#'):
            continue
        row = line.rstrip('\n').split('\t')[0]
        if not any(re.search(row, s) for s in specs):
            print(f"{path}:{n}: the row matches no spec: {row}", file=sys.stderr)
            bad = 1
sys.exit(bad)
PY
