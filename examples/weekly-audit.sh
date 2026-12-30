#!/usr/bin/env bash
# Weekly audit of every host in hosts.txt. Writes a dated HTML and CSV report
# and exits 1 when anything failed, so a cron mail or a CI job can flag it.
#
#   ./examples/weekly-audit.sh [hosts-file] [report-folder]
#
# Example crontab line (Mondays 06:30):
#   30 6 * * 1  /opt/linux-server-audit/examples/weekly-audit.sh /etc/audit/hosts.txt /var/reports/audit
set -o pipefail

here=$(cd "$(dirname "$0")" && pwd)
hosts=${1:-$here/hosts.txt}
out=${2:-./reports}
stamp=$(date +%Y-%m-%d)

mkdir -p "$out" || exit 2

"$here/../bin/linux-server-audit" \
    --hosts-file "$hosts" \
    --jobs 16 \
    --apache-min 2.4.62 \
    --tomcat-min 9.0.98,10.1.34 \
    --exclude-service 'fwupd*' \
    --title "Linux server audit $stamp" \
    --output "$out/audit-$stamp.html" \
    --output "$out/audit-$stamp.csv" \
    --only-problems \
    --no-color
