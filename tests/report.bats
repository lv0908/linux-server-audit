#!/usr/bin/env bats
# Tests for lib/report.sh.

load helpers/common

setup() {
    # shellcheck source=../lib/evaluate.sh
    source "$LSA_REPO/lib/evaluate.sh"
    # shellcheck source=../lib/report.sh
    source "$LSA_REPO/lib/report.sh"
    F="$BATS_TEST_TMPDIR/findings.tsv"
    {
        tab web01 Disk Pass / '13.8 GB free of 39.2 GB (35.2%)' 35.2 2026-12-30T12:00:00Z; echo
        tab web01 Services Pass '' 'No failed systemd units' '' 2026-12-30T12:00:00Z; echo
        tab web01 Apache Fail 'Apache 2.4.58' 'Older than the minimum 2.4.62. "quoted" <b>&</b>' 2.4.58 2026-12-30T12:00:00Z; echo
        tab db01 Connection Error '' 'ssh: connect to host db01 port 22: Connection timed out' '' ''; echo
    } >"$F"
}

@test "console: aligned columns, empty items keep their place" {
    run lsa_report_console "$F" 0
    [ "${lines[0]}" = "Host  Check      Status Item          Detail" ]
    [ "${lines[3]}" = "web01 Services   Pass                 No failed systemd units" ]
    [ "${lines[5]}" = "db01  Connection Error                ssh: connect to host db01 port 22: Connection timed out" ]
}

@test "console: colours only when asked" {
    run lsa_report_console "$F" 1
    [[ $output == *$'\e[31mFail\e[0m'* ]]
    run lsa_report_console "$F" 0
    [[ $output != *$'\e['* ]]
}

@test "csv: header, quoting and empty fields" {
    run lsa_report_csv "$F"
    [ "${lines[0]}" = $'Host,Check,Status,Item,Detail,Value,CollectedAt\r' ]
    [ "${lines[2]}" = $'"web01","Services","Pass","","No failed systemd units","","2026-12-30T12:00:00Z"\r' ]
    [[ ${lines[3]} == *'"Older than the minimum 2.4.62. ""quoted"" <b>&</b>"'* ]]
    [ "${#lines[@]}" -eq 5 ]
}

@test "json: valid and complete" {
    command -v jq >/dev/null || skip "jq not installed"
    run lsa_report_json "$F"
    [ "$(jq length <<<"$output")" -eq 4 ]
    [ "$(jq -r '.[2].detail' <<<"$output")" = 'Older than the minimum 2.4.62. "quoted" <b>&</b>' ]
    [ "$(jq -r '.[1].item' <<<"$output")" = "" ]
    [ "$(jq -r '.[0] | keys | join(",")' <<<"$output")" = "check,collectedAt,detail,host,item,status,value" ]
}

@test "json: empty input is an empty array" {
    : >"$F"
    run lsa_report_json "$F"
    [ "$output" = "[]" ]
}

@test "json: backslashes and control characters are escaped" {
    command -v jq >/dev/null || skip "jq not installed"
    tab h Jobs Warning 'C:\path' "a"$'\x01'"b" '' '' >"$F"
    echo >>"$F"
    run lsa_report_json "$F"
    [ "$(jq -r '.[0].item' <<<"$output")" = 'C:\path' ]
    [ "$(jq -r '.[0].detail' <<<"$output")" = 'ab' ]
}

@test "html: escaped, summary counts, worst first" {
    run lsa_report_html "$F" "Weekly <audit>" "2026-12-30 12:00 UTC"
    [[ $output == *"<title>Weekly &lt;audit&gt;</title>"* ]]
    [[ $output == *'&quot;quoted&quot; &lt;b&gt;&amp;&lt;/b&gt;'* ]]
    [[ $output != *"<b>&</b>"* ]]
    [[ $output == *'<tr><td>web01</td><td class="n Fail">1</td><td class="n">0</td><td class="n">0</td><td class="n">0</td><td class="n Pass">2</td></tr>'* ]]
    [[ $output == *"2 server(s), 4 finding(s)."* ]]
    # In the web01 table the Fail row comes before the Pass rows.
    local fail pass
    fail=$(grep -n 'class="Fail">Fail' <<<"$output" | cut -d: -f1)
    pass=$(grep -n 'class="Pass">Pass' <<<"$output" | head -n 1 | cut -d: -f1)
    ((fail < pass))
}
