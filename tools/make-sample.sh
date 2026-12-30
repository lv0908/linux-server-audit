#!/usr/bin/env bash
# Builds docs/sample-output.txt and docs/sample-report.html from the made-up
# servers in tests/fixtures/raw, using the real evaluation and report code.
set -o pipefail
cd "$(dirname "$0")/.." || exit 1

# shellcheck source=lib/evaluate.sh
source lib/evaluate.sh
# shellcheck source=lib/report.sh
source lib/report.sh
LSA_APACHE_MIN=2.4.62
LSA_TOMCAT_MIN=9.0.98,10.1.34

findings=$(mktemp)
trap 'rm -f "$findings"' EXIT
{
    lsa_evaluate web01 tests/fixtures/raw/web01.raw
    lsa_evaluate app01 tests/fixtures/raw/app01.raw
    lsa_finding db01 Connection Error "" "ssh: connect to host db01 port 22: Connection timed out" "" ""
} >"$findings"

lsa_report_console "$findings" 0 >docs/sample-output.txt
lsa_report_html "$findings" "Linux server audit 2026-12-30" "2026-12-30 12:00 UTC" >docs/sample-report.html
echo "Wrote docs/sample-output.txt and docs/sample-report.html"
