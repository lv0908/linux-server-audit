# shellcheck shell=bash
# Shared test helpers.
#
# fake_system builds a sandbox for lib/collect.sh:
#   $ROOT  a fake filesystem (the collector reads files under LSA_ROOT)
#   $BIN   the only folder on PATH. It holds logging wrappers around a small set
#          of real tools and stubs for system commands with canned output.
#   $CALLS every command the collector ran, one per line, arguments quoted.
# Commands that are neither wrapped nor stubbed do not exist for the collector.

bats_require_minimum_version 1.5.0

LSA_REPO="$(cd "$BATS_TEST_DIRNAME/.." && pwd)"
COLLECTOR="$LSA_REPO/lib/collect.sh"
CLI="$LSA_REPO/bin/linux-server-audit"
REAL_BASH="$(command -v bash)"

# General tools the collector may run. They read only, which the read-only
# tests check from the logged arguments.
LSA_TOOLS=(awk cut date find grep head readlink sed sort stat tail timeout tr)

# write_command NAME BODY: a script in $BIN that logs its call, then runs BODY.
write_command() {
    local name=$1 body=$2
    {
        printf '#!%s\n' "$REAL_BASH"
        # shellcheck disable=SC2016
        printf '_l=%q; for _a in "$@"; do _l+=" $(printf %%q "$_a")"; done; printf "%%s\\n" "$_l" >>"$LSA_CALLS"\n' "$name"
        printf '%s\n' "$body"
    } >"$BIN/$name"
    chmod +x "$BIN/$name"
}

fake_system() {
    ROOT="$BATS_TEST_TMPDIR/root"
    BIN="$BATS_TEST_TMPDIR/bin"
    CALLS="$BATS_TEST_TMPDIR/calls.log"
    OUT="$BATS_TEST_TMPDIR/out"
    mkdir -p "$ROOT/proc" "$ROOT/etc" "$ROOT/run" "$BIN" "$OUT"
    : >"$CALLS"
    printf '1658880.42 3000000.00\n' >"$ROOT/proc/uptime"
    printf 'NAME="Ubuntu"\nPRETTY_NAME="Ubuntu 24.04.1 LTS"\nID=ubuntu\n' >"$ROOT/etc/os-release"
    local t real
    for t in "${LSA_TOOLS[@]}"; do
        real=$(command -v "$t") || continue
        write_command "$t" "exec $(printf '%q' "$real") \"\$@\""
    done
    stub uname 'case $1 in -r) echo 6.8.0-49-generic ;; -n) echo testhost ;; *) echo Linux ;; esac'
}

# Use the real openssl (certificate tests).
real_openssl() {
    write_command openssl "exec $(printf '%q' "$(command -v openssl)") \"\$@\""
}

# stub NAME BODY: a fake system command.
stub() {
    write_command "$1" "$2"
}

# stub_output NAME TEXT [EXIT]: a fake command that prints TEXT.
stub_output() {
    local name=$1 text=$2 rc=${3:-0}
    printf '%s\n' "$text" >"$OUT/$name.txt"
    stub "$name" "while IFS= read -r l; do printf '%s\n' \"\$l\"; done <$(printf '%q' "$OUT/$name.txt"); exit $rc"
}

with_systemd() {
    mkdir -p "$ROOT/run/systemd/system"
}

# run_collector ARGS...: runs lib/collect.sh in the sandbox.
run_collector() {
    run --separate-stderr env -i PATH="$BIN" LSA_ROOT="$ROOT" LSA_CALLS="$CALLS" \
        HOME="$BATS_TEST_TMPDIR/home" TMPDIR="$BATS_TEST_TMPDIR/tmp" \
        "$REAL_BASH" "$COLLECTOR" "$@"
}

# records KIND: the collector records of one kind, without the kind.
records() {
    printf '%s\n' "$output" | sed -n "s/^$1"$'\t'"//p"
}

# Fixed time used by the evaluation tests: 2026-12-30 12:00:00 UTC.
NOW=1798632000
DAY=86400

# raw_file LINES...: writes a raw collector output with META and END around LINES.
raw_file() {
    RAW="$BATS_TEST_TMPDIR/host.raw"
    {
        printf 'META\t%s\ttesthost\tUbuntu 24.04.1 LTS\t6.8.0-49-generic\n' "$NOW"
        printf '%s\n' "$@"
        printf 'END\n'
    } >"$RAW"
}

# tab A B C: joins its arguments with tabs.
tab() {
    local IFS=$'\t'
    printf '%s' "$*"
}

# evaluate: findings for $RAW, in $output.
evaluate() {
    run lsa_evaluate testhost "$RAW"
}

# finding CHECK STATUS ITEM: the detail of the first matching finding.
finding() {
    printf '%s\n' "$output" | awk -F '\t' -v c="$1" -v s="$2" -v i="${3-}" \
        '$2 == c && $3 == s && (i == "" || $4 == i) { print $5; found = 1; exit } END { exit !found }'
}
