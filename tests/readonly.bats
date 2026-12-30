#!/usr/bin/env bats
# lib/collect.sh is the only code that runs on audited servers. These tests
# fail the build if it could change anything there.

load helpers/common

# Source of the collector without comments and with every quoted string
# (messages and awk programs) emptied, so only shell code is left.
collector_code() {
    grep -v '^[[:space:]]*#' "$COLLECTOR" |
        perl -0777 -pe "s/'[^']*'/''/gs; s/\"(?:[^\"\\\\]|\\\\.)*\"/\"\"/gs"
}

# Matches a command name where a command starts.
CMD_START='(^[[:space:]]*|[;&|(][[:space:]]*|\$\([[:space:]]*|(then|do|else|!)[[:space:]]+)'

@test "static: no command that changes files, services, packages or processes" {
    local banned="${CMD_START}"'(rm|rmdir|mv|cp|ln|mkdir|touch|chmod|chown|chgrp|tee|truncate|dd|install|kill|pkill|killall|reboot|shutdown|poweroff|halt|mount|umount|sudo|su|crontab|useradd|usermod|passwd|curl|wget)([[:space:]]|$)'
    run grep -nE "$banned" <(collector_code)
    [ "$status" -eq 1 ]
}

@test "static: package managers and systemctl are only used to read" {
    run grep -nE "${CMD_START}"'(apt-get|apt|dnf|yum|rpm|dpkg)[[:space:]]+[^|]*(install|remove|erase|purge|upgrade[[:space:]]+-y|update[[:space:]]*$|makecache|clean|autoremove|--refresh)' <(collector_code)
    [ "$status" -eq 1 ]
    run grep -nE "${CMD_START}"'systemctl[[:space:]]+(start|stop|restart|reload|enable|disable|mask|kill|reset-failed|daemon-reload|set-property)' <(collector_code)
    [ "$status" -eq 1 ]
}

@test "static: output goes to stdout only" {
    # Every redirection with > must go to /dev/null or another descriptor.
    run grep -nE '>{1,2}[[:space:]]*[^&[:space:]/]|>{1,2}[[:space:]]*/[^d]' <(collector_code)
    [ "$status" -eq 1 ]
    run grep -nE 'sed[[:space:]]+(-[a-zA-Z]*i|--in-place)' <(collector_code)
    [ "$status" -eq 1 ]
    # awk programs are checked on the full source.
    run grep -nE 'system\(|print[^"]*>[[:space:]]*"|\| *getline|fflush|close\(' "$COLLECTOR"
    [ "$status" -eq 1 ]
}

@test "static: commands are found on PATH, not by absolute path" {
    run grep -nE "${CMD_START}"'/(usr/)?(local/)?s?bin/[a-z]' <(collector_code)
    [ "$status" -eq 1 ]
}

# Build a fake server with every command the collector can use.
full_server() {
    local pm=$1
    fake_system
    real_openssl
    with_systemd
    stub systemctl 'case $1 in
list-units) case "$*" in *failed*) echo "nginx.service loaded failed failed A web server" ;;
            *) echo "tomcat.service loaded active running Apache Tomcat" ;; esac ;;
is-active) echo active ;;
esac'
    stub df 'case "$*" in *-i*) printf "Filesystem Inodes IUsed IFree IUse%% Mounted on\n/dev/sda1 1000 10 990 1%% /\n" ;;
*) printf "Filesystem Type 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 ext4 1000 10 990 1%% /\n" ;; esac'
    stub ps 'printf "%s\n" "612 1 9000 Ss cron /usr/sbin/cron -f" "700 612 9000 S cron /usr/sbin/CRON -f" "701 700 9000 S sh /bin/sh -c job" "702 701 9000 D rsync rsync -a /a /b"'
    stub apache2 'echo "Server version: Apache/2.4.58 (Ubuntu)"'
    stub unzip 'echo server.number=9.0.85.0'
    stub needs-restarting 'exit 1'
    if [[ $pm == apt ]]; then
        stub apt-get 'echo "Inst openssl [1] (2 Ubuntu:24.04/noble-security [amd64])"'
        stub dpkg-query 'exit 0'
        mkdir -p "$ROOT/var/log"
        echo "2026-12-11 06:25:01 upgrade openssl:amd64 1 2" >"$ROOT/var/log/dpkg.log"
        : >"$ROOT/run/reboot-required"
    else
        stub dnf 'case "$*" in *check-update*) echo "openssl.x86_64 1:3.2.2 baseos"; exit 100 ;; *) echo "RLSA-1 Important/Sec. openssl-3.2.2.x86_64" ;; esac'
        stub yum 'exit 0'
        stub rpm 'printf "1766000000\topenssl\n"'
    fi
    mkdir -p "$ROOT/opt/tomcat/lib" "$ROOT/opt/httpd/bin" "$ROOT/etc/pki/tls/certs" "$ROOT/run/lock" "$ROOT/tmp" "$ROOT/proc/701"
    : >"$ROOT/opt/tomcat/lib/catalina.jar"
    printf '#!%s\n_l=httpd; for _a in "$@"; do _l+=" $(printf %%q "$_a")"; done; printf "%%s\\n" "$_l" >>"$LSA_CALLS"\necho "Server version: Apache/2.4.62 (Unix)"\n' "$REAL_BASH" >"$ROOT/opt/httpd/bin/httpd"
    chmod +x "$ROOT/opt/httpd/bin/httpd"
    printf '[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=x\n[ext]\nbasicConstraints=CA:FALSE\n' >"$BATS_TEST_TMPDIR/c.cnf"
    openssl req -x509 -newkey rsa:2048 -nodes -keyout "$BATS_TEST_TMPDIR/k.pem" -out "$ROOT/etc/pki/tls/certs/app.crt" \
        -days 10 -config "$BATS_TEST_TMPDIR/c.cnf" -subj /CN=app.example.test 2>/dev/null
    echo 701 >"$ROOT/run/lock/job.lock"
    echo 9999 >"$ROOT/tmp/old.lock"
    mkdir -p "$BATS_TEST_TMPDIR/home" "$BATS_TEST_TMPDIR/tmp" "$BATS_TEST_TMPDIR/cwd"
}

snapshot() {
    find "$ROOT" "$BATS_TEST_TMPDIR/home" "$BATS_TEST_TMPDIR/tmp" "$BATS_TEST_TMPDIR/cwd" \
        -printf '%p %y %s %T@ %m\n' | sort
}

# Runs the collector in the sandbox from an empty folder. A command that is
# neither stubbed nor wrapped is logged as NOT_FOUND.
run_sandboxed() {
    cd "$BATS_TEST_TMPDIR/cwd" || return 1
    run --separate-stderr env -i PATH="$BIN" LSA_ROOT="$ROOT" LSA_CALLS="$CALLS" \
        HOME="$BATS_TEST_TMPDIR/home" TMPDIR="$BATS_TEST_TMPDIR/tmp" \
        "$REAL_BASH" -c 'command_not_found_handle() { printf "NOT_FOUND %s\n" "$1" >>"$LSA_CALLS"; return 127; }
            . "$0" "$@"' "$COLLECTOR" \
        "apache_paths=/opt/httpd" "tomcat_paths=/opt" "cert_paths=/etc/pki/tls/certs" "lock_paths=/run/lock:/tmp"
}

# Fails with a message for any logged call that is not on the allow list.
check_calls() {
    local line name bad=""
    while IFS= read -r line; do
        eval "set -- $line"
        name=$1
        shift
        case $name in
            awk | cut | grep | head | readlink | sort | stat | tail | tr | uname | ps | df | dpkg-query) ;;
            date) [[ " $* " != *" -s "* && " $* " != *" --set"* ]] || bad+="$line"$'\n' ;;
            sed) [[ " $* " != *" -i"* && " $* " != *" --in-place"* ]] || bad+="$line"$'\n' ;;
            find) [[ " $* " != *" -delete "* && " $* " != *" -exec"* && " $* " != *" -ok"* && " $* " != *" -fprint"* && " $* " != *" -fls "* ]] || bad+="$line"$'\n' ;;
            timeout) [[ $2 == df || ($2 == */apache2 || $2 == */httpd) && $3 == -v && $# -eq 3 ]] || bad+="$line"$'\n' ;;
            apache2 | httpd) [[ $* == -v ]] || bad+="$line"$'\n' ;;
            systemctl) [[ $1 == list-units || $1 == is-active ]] || bad+="$line"$'\n' ;;
            apt-get) [[ $1 == -s ]] || bad+="$line"$'\n' ;;
            dnf | yum) [[ $1 == -q && $2 == -C && ($3 == check-update || $3 == updateinfo) ]] || bad+="$line"$'\n' ;;
            rpm) [[ $1 == -q || $1 == -qa ]] || bad+="$line"$'\n' ;;
            needs-restarting) [[ $* == -r ]] || bad+="$line"$'\n' ;;
            openssl) [[ $1 == x509 && " $* " != *" -out "* ]] || bad+="$line"$'\n' ;;
            unzip) [[ $1 == -p ]] || bad+="$line"$'\n' ;;
            *) bad+="$line"$'\n' ;;
        esac
    done <"$CALLS"
    if [[ -n $bad ]]; then
        printf 'Calls not on the read-only allow list:\n%s' "$bad"
        return 1
    fi
}

assert_read_only_run() {
    local before after
    before=$(snapshot)
    run_sandboxed
    after=$(snapshot)
    [ "$status" -eq 0 ]
    [ "${lines[${#lines[@]}-1]}" = END ]
    [ -n "$(<"$CALLS")" ]
    local msg
    if ! msg=$(check_calls); then
        printf '%s\n' "$msg" >&3
        return 1
    fi
    if [[ $before != "$after" ]]; then
        diff <(printf '%s\n' "$before") <(printf '%s\n' "$after") >&3
        return 1
    fi
}

@test "dynamic: full run on an apt server only makes allow-listed calls and changes no file" {
    full_server apt
    assert_read_only_run
    # Every check produced its records.
    for kind in FAILED DISK INODE REBOOT PKGMGR UPDATES LASTPKG UPTIME APACHE TOMCAT TOMCAT_UNIT CERT JOB DSTATE LOCK; do
        printf '%s\n' "$output" | grep -q "^$kind"$'\t' || { echo "missing $kind" >&3; return 1; }
    done
}

@test "dynamic: full run on a dnf server only makes allow-listed calls and changes no file" {
    full_server dnf
    assert_read_only_run
    grep -q '^needs-restarting -r' "$CALLS"
    grep -q '^dnf -q -C check-update' "$CALLS"
}

@test "the allow list check itself catches a write" {
    full_server apt
    printf '%s\n' "systemctl restart nginx" "find / -delete" "rm -rf /tmp/x" >>"$CALLS"
    run check_calls
    [ "$status" -eq 1 ]
    [[ $output == *"systemctl restart nginx"* ]]
    [[ $output == *"find / -delete"* ]]
    [[ $output == *"rm -rf /tmp/x"* ]]
}
