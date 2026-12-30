#!/usr/bin/env bats
# Tests for bin/linux-server-audit: options, SSH use, output files, exit codes.

load helpers/common

setup() {
    fake_system
    stub df 'case "$*" in *-i*) printf "Filesystem Inodes IUsed IFree IUse%% Mounted on\n/dev/sda1 1000 10 990 1%% /\n" ;;
*) printf "Filesystem Type 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 ext4 1000000 100000 900000 10%% /\n" ;; esac'
    # Fake ssh: logs its arguments and runs the remote command here. Hosts
    # named down* refuse the connection, cut* stop half way.
    stub ssh 'host=${@: -2:1}; cmd=${@: -1}
case $host in
down*) echo "ssh: connect to host $host port 22: Connection refused" >&2; exit 255 ;;
cut*) printf "META\t1798632000\t%s\tOS\tk\nCHECKS\tuptime\n" "$host"; exit 255 ;;
esac
eval "$cmd"'
    export LSA_ROOT="$ROOT" LSA_CALLS="$CALLS"
    export PATH="$BIN:$PATH"
    RAWDIR="$LSA_REPO/tests/fixtures/raw"
}

@test "--help and --version" {
    run "$CLI" --help
    [ "$status" -eq 0 ]
    [[ $output == *"Usage: linux-server-audit"* ]]
    run "$CLI" --version
    [[ $output =~ ^linux-server-audit\ [0-9]+\.[0-9]+\.[0-9]+$ ]]
}

@test "usage errors exit 2" {
    run "$CLI" --bogus
    [ "$status" -eq 2 ]
    run "$CLI" --check disk,nope
    [ "$status" -eq 2 ]
    [[ $output == *"unknown check: nope"* ]]
    run "$CLI" --disk-warn ten
    [ "$status" -eq 2 ]
    run "$CLI" --disk-warn 5 --disk-crit 10
    [ "$status" -eq 2 ]
    run "$CLI" --output report.txt
    [ "$status" -eq 2 ]
    run "$CLI" --hosts-file /nonexistent
    [ "$status" -eq 2 ]
    run "$CLI" --ssh-user
    [ "$status" -eq 2 ]
}

@test "from raw files: findings and exit 1 when something fails" {
    run --separate-stderr "$CLI" --no-color --from-raw "$RAWDIR/web01.raw" --from-raw "$RAWDIR/app01.raw" --apache-min 2.4.62
    [ "$status" -eq 1 ]
    [[ ${lines[0]} == Host* ]]
    printf '%s\n' "$output" | grep -qE '^web01 +Apache +Fail +Apache 2.4.58'
    printf '%s\n' "$output" | grep -qE '^app01 +Jobs +Fail +/tmp/nightly-export.lock'
}

@test "--fail-on never and warning" {
    run "$CLI" --from-raw "$RAWDIR/app01.raw" --fail-on never
    [ "$status" -eq 0 ]
    raw_file "$(tab CHECKS uptime)" "$(tab UPTIME $((100 * DAY)))"
    run "$CLI" --from-raw "$RAW"
    [ "$status" -eq 0 ]
    run "$CLI" --from-raw "$RAW" --fail-on warning
    [ "$status" -eq 1 ]
}

@test "--only-problems hides Pass and Info" {
    run --separate-stderr "$CLI" --no-color --from-raw "$RAWDIR/web01.raw" --only-problems --fail-on never
    ! printf '%s\n' "$output" | grep -qE ' (Pass|Info) ' || false
    printf '%s\n' "$output" | grep -qE ' Warning '
}

@test "report files by extension, and formats on stdout" {
    cd "$BATS_TEST_TMPDIR" || return 1
    run --separate-stderr "$CLI" --from-raw "$RAWDIR/web01.raw" --output a.csv --output a.json --output a.html --title "Weekly audit"
    [ -s a.csv ] && [ -s a.json ] && [ -s a.html ]
    [[ $stderr == *"Report written to a.html"* ]]
    head -n 1 a.csv | grep -q '^Host,Check,Status'
    grep -q '<h1>Weekly audit</h1>' a.html
    if command -v jq >/dev/null; then
        [ "$(jq length a.json)" -gt 5 ]
        run "$CLI" --from-raw "$RAWDIR/web01.raw" --format json
        jq -e 'length > 5' <<<"$output"
    fi
    run "$CLI" --from-raw "$RAWDIR/web01.raw" --format csv
    [[ ${lines[0]} == Host,Check,Status* ]]
}

@test "no host: audits this machine without SSH" {
    run --separate-stderr "$CLI" --no-color --check uptime,disk
    [ "$status" -eq 0 ]
    printf '%s\n' "$output" | grep -qE '^testhost +Uptime +Pass +19.2 days'
    ! grep -q '^ssh' "$CALLS" || false
}

@test "ssh: options and the quoted remote command" {
    run --separate-stderr "$CLI" --no-color -c uptime -u auditor -p 2222 -i ~/.ssh/id_audit \
        -o StrictHostKeyChecking=accept-new --connect-timeout 5 --lock-path "/var/lock:/my locks" web01
    [ "$status" -eq 0 ]
    printf '%s\n' "$output" | grep -qE '^web01 +Uptime +Pass'
    local call
    call=$(grep '^ssh ' "$CALLS")
    [[ $call == "ssh -o BatchMode=yes -o ConnectTimeout=5 -l auditor -p 2222 -i "*"/.ssh/id_audit -o StrictHostKeyChecking=accept-new web01 "* ]]
    [[ $call == *'bash\ -s\ --\ checks=uptime\ lock_paths=/var/lock:/my\\\ locks' ]]
}

@test "ssh: --sudo runs the collector with sudo -n" {
    stub sudo '[[ $1 == -n ]] && shift; exec "$@"'
    run --separate-stderr "$CLI" --no-color -c uptime --sudo web01
    [ "$status" -eq 0 ]
    grep -q 'sudo\\ -n\\ bash\\ -s' "$CALLS"
}

@test "hosts file with comments, unreachable hosts reported, order kept" {
    printf '%s\n' "# web tier" "web01" "  down01   # retired?" "" "web02" >"$BATS_TEST_TMPDIR/hosts.txt"
    for jobs in 1 3; do
        run --separate-stderr "$CLI" --no-color -c uptime -j "$jobs" -f "$BATS_TEST_TMPDIR/hosts.txt"
        [ "$status" -eq 1 ]
        [ "$(printf '%s\n' "${lines[@]:2}" | awk '{ print $1 }' | tr '\n' ' ')" = "web01 down01 web02 " ]
        printf '%s\n' "$output" | grep -qE '^down01 +Connection Error +ssh: connect to host down01 port 22: Connection refused'
    done
}

@test "hosts from stdin" {
    run --separate-stderr bash -c 'printf "web01\nweb02\n" | "$0" --no-color -c uptime -f -' "$CLI"
    [ "$status" -eq 0 ]
    [ "${#lines[@]}" -eq 4 ]
}

@test "output that stops half way is an Error" {
    run --separate-stderr "$CLI" --no-color -c uptime cut01
    [ "$status" -eq 1 ]
    printf '%s\n' "$output" | grep -qE '^cut01 +Connection Error +Output from the server stopped'
}

@test "--save-raw keeps the collector output" {
    run --separate-stderr "$CLI" -c uptime --save-raw "$BATS_TEST_TMPDIR/raw" web01
    [ -s "$BATS_TEST_TMPDIR/raw/web01.raw" ]
    grep -q '^END$' "$BATS_TEST_TMPDIR/raw/web01.raw"
}
