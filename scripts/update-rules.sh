#!/bin/sh
# Refreshes the attack database, and the test cases that prove we read it the same way,
# from knock-knock. Run `cargo test` afterwards: it fails if a new pattern needs attention.
set -eu
cd "$(dirname "$0")/.."
from=https://raw.githubusercontent.com/djkurlander/knock-knock/master
get() {
    curl -fsSL -o "$2.new" "$from/$1"
    python3 -c 'import json,sys; assert len(json.load(open(sys.argv[1]))) > 100' "$2.new"
    mv "$2.new" "$2"
}
get honeypots/http_exploits.json rules/http_exploits.json
get extras/tests/http/http_classifier_golden.json tests/data/http_classifier_golden.json
curl -fsSL -o rules/LICENSE.knock-knock "$from/LICENSE"
