#!/usr/bin/env bats
# Tests for lib/evaluate.sh: raw records in, findings out.

load helpers/common

setup() {
    # shellcheck source=../lib/evaluate.sh
    source "$LSA_REPO/lib/evaluate.sh"
}

# --- helpers ----------------------------------------------------------------

@test "version compare" {
    [ "$(lsa_ver_cmp 2.4.58 2.4.62)" = -1 ]
    [ "$(lsa_ver_cmp 2.4.62 2.4.62)" = 0 ]
    [ "$(lsa_ver_cmp 10.1.34 9.0.98)" = 1 ]
    [ "$(lsa_ver_cmp 9.0.100 9.0.98)" = 1 ]
    [ "$(lsa_ver_cmp 2.4 2.4.0)" = 0 ]
    [ "$(lsa_ver_cmp 2.4.08 2.4.8)" = 0 ]
}

@test "minimum version is picked by line" {
    [ "$(lsa_min_for 9.0.85 '9.0.98, 10.1.34')" = 9.0.98 ]
    [ "$(lsa_min_for 10.1.20 '9.0.98,10.1.34')" = 10.1.34 ]
    [ -z "$(lsa_min_for 11.0.1 '9.0.98,10.1.34')" ]
}

@test "sizes, durations and numbers" {
    [ "$(lsa_size 512000)" = "500 MB" ]
    [ "$(lsa_size 41152736)" = "39.2 GB" ]
    [ "$(lsa_size 2147483648)" = "2.0 TB" ]
    [ "$(lsa_duration 1800)" = "30 minutes" ]
    [ "$(lsa_duration 33600)" = "9.3 hours" ]
    [ "$(lsa_duration 259200)" = "3.0 days" ]
    [ "$(lsa_thousands 6553600)" = "6,553,600" ]
    [ "$(lsa_thousands 999)" = "999" ]
}

# --- connection and errors --------------------------------------------------

@test "empty output is a Connection error" {
    RAW="$BATS_TEST_TMPDIR/empty.raw"
    : >"$RAW"
    evaluate
    [ "$(printf '%s\n' "$output" | cut -f2,3)" = "$(tab Connection Error)" ]
}

@test "output without END adds a Connection error" {
    RAW="$BATS_TEST_TMPDIR/cut.raw"
    printf 'META\t%s\ttesthost\tOS\tk\nCHECKS\tuptime\nUPTIME\t100\n' "$NOW" >"$RAW"
    evaluate
    finding Uptime Pass
    [[ $(finding Connection Error) == *"stopped before the audit finished"* ]]
}

@test "ERROR records become Error findings for that check" {
    raw_file "$(tab CHECKS updates)" "$(tab ERROR updates 'apt-get -s dist-upgrade exited with 100: E: lock')"
    evaluate
    [[ $(finding Updates Error) == *"exited with 100"* ]]
    [ "$(printf '%s\n' "$output" | grep -c .)" -eq 1 ]
}

@test "a skipped check is Info, in the place of its check" {
    raw_file "$(tab CHECKS uptime,certificates,jobs)" "$(tab UPTIME 3600)" \
        "$(tab SKIP certificates 'openssl is not installed, so certificates were not checked')" \
        "$(tab SKIP jobs 'ps is not installed')" "$(tab ERROR jobs 'odd')"
    evaluate
    [ "$(printf '%s\n' "$output" | cut -f2,3 | tr '\t\n' ': ')" = "Uptime:Pass Certificates:Info Jobs:Error Jobs:Info " ]
    ! finding Certificates Info "" | grep -q "No server certificates" || false
}

@test "every finding has seven fields and the collection time" {
    raw_file "$(tab CHECKS uptime)" "$(tab UPTIME 3600)"
    evaluate
    [ "$(printf '%s\n' "$output" | awk -F '\t' '{ print NF }')" = 7 ]
    [ "$(printf '%s\n' "$output" | cut -f7)" = "2026-12-30T12:00:00Z" ]
}

# --- services ---------------------------------------------------------------

@test "services: failed units fail, excluded ones are left out" {
    raw_file "$(tab CHECKS services)" "$(tab SYSTEMD yes)" \
        "$(tab FAILED nginx.service loaded failed failed 'A web server')" \
        "$(tab FAILED fwupd-refresh.service loaded failed failed 'Refresh fwupd metadata')"
    LSA_EXCLUDE_SERVICES='fwupd*'
    evaluate
    [ "$(finding Services Fail nginx.service)" = "A web server: load loaded, active failed, sub failed" ]
    ! finding Services Fail fwupd-refresh.service || false
}

@test "services: none failed passes, no systemd is Info" {
    raw_file "$(tab CHECKS services)" "$(tab SYSTEMD yes)"
    evaluate
    [ "$(finding Services Pass)" = "No failed systemd units" ]
    raw_file "$(tab CHECKS services)" "$(tab SYSTEMD no)"
    evaluate
    finding Services Info
}

# --- disk -------------------------------------------------------------------

@test "disk: thresholds for space" {
    raw_file "$(tab CHECKS disk)" \
        "$(tab DISK / ext4 1000000 350000)" \
        "$(tab DISK /var ext4 1000000 150000)" \
        "$(tab DISK /data xfs 1000000 99999)"
    evaluate
    finding Disk Pass /
    [[ $(finding Disk Warning /var) == *"(15.0%)"* ]]
    [[ $(finding Disk Fail /data) == *"(9.9%)"* ]]
}

@test "disk: custom thresholds" {
    raw_file "$(tab CHECKS disk)" "$(tab DISK / ext4 1000000 350000)"
    LSA_DISK_WARN=40 LSA_DISK_CRIT=36
    evaluate
    finding Disk Fail /
}

@test "disk: low inodes get their own finding" {
    raw_file "$(tab CHECKS disk)" "$(tab DISK /var ext4 102687672 50000000)" "$(tab INODE /var 6553600 347212)"
    evaluate
    [[ $(finding Disk Pass /var) == *"inodes 5.2% free"* ]]
    [[ $(finding Disk Fail '/var inodes') == "347,212 inodes free of 6,553,600 (5.2%)"* ]]
}

# --- reboot and updates -----------------------------------------------------

@test "reboot: required, not required, unknown" {
    raw_file "$(tab CHECKS reboot)" "$(tab REBOOT 1 'reboot-required flag set')"
    evaluate
    [ "$(finding Reboot Warning)" = "Reboot required: reboot-required flag set" ]
    raw_file "$(tab CHECKS reboot)" "$(tab REBOOT 0 'needs-restarting -r')"
    evaluate
    finding Reboot Pass
    raw_file "$(tab CHECKS reboot)" "$(tab REBOOT - 'no kernel package found')"
    evaluate
    finding Reboot Info
}

@test "updates: security updates fail, others warn, none pass" {
    raw_file "$(tab CHECKS updates)" "$(tab PKGMGR apt)" "$(tab UPDATES 3 2 'libssl3t64, openssl, tzdata')"
    evaluate
    [ "$(finding Updates Fail 'Pending updates')" = "3 update(s) waiting, 2 security: libssl3t64, openssl, tzdata" ]
    raw_file "$(tab CHECKS updates)" "$(tab PKGMGR dnf)" "$(tab UPDATES 2 0 'tzdata, vim')"
    evaluate
    finding Updates Warning 'Pending updates'
    raw_file "$(tab CHECKS updates)" "$(tab PKGMGR yum)" "$(tab UPDATES 2 - 'tzdata, vim')"
    evaluate
    [[ $(finding Updates Warning 'Pending updates') == *"security status not available"* ]]
    raw_file "$(tab CHECKS updates)" "$(tab PKGMGR apt)" "$(tab UPDATES 0 0 '')"
    evaluate
    finding Updates Pass 'Pending updates'
}

@test "updates: age of the last package update" {
    raw_file "$(tab CHECKS updates)" "$(tab PKGMGR apt)" "$(tab UPDATES 0 0 '')" "$(tab LASTPKG $((NOW - 19 * DAY)) openssl)"
    evaluate
    [ "$(finding Updates Pass 'Last package update')" = "openssl updated on 2026-12-11 (19 days ago)" ]
    raw_file "$(tab CHECKS updates)" "$(tab PKGMGR dnf)" "$(tab UPDATES 0 0 '')" "$(tab LASTPKG $((NOW - 76 * DAY)) tzdata)"
    evaluate
    finding Updates Warning 'Last package update'
}

@test "updates: no package manager is Info" {
    raw_file "$(tab CHECKS updates)" "$(tab PKGMGR none)"
    evaluate
    finding Updates Info
}

# --- uptime -----------------------------------------------------------------

@test "uptime: warning after the limit" {
    raw_file "$(tab CHECKS uptime)" "$(tab UPTIME $((104 * DAY + DAY / 2)))"
    evaluate
    [[ $(finding Uptime Warning) == "104.5 days since boot at 2026-09-17 00:00. Ubuntu 24.04.1 LTS, kernel 6.8.0-49-generic" ]]
    raw_file "$(tab CHECKS uptime)" "$(tab UPTIME $((3 * DAY)))"
    evaluate
    finding Uptime Pass
}

# --- Apache and Tomcat ------------------------------------------------------

@test "apache: older than the minimum fails, at the minimum passes, no minimum is Info" {
    raw_file "$(tab CHECKS apache)" "$(tab APACHE /usr/sbin/apache2 2.4.58 apache2 active)" "$(tab APACHE /opt/httpd/bin/httpd 2.4.62 httpd inactive)"
    LSA_APACHE_MIN=2.4.62
    evaluate
    [ "$(finding Apache Fail 'Apache 2.4.58')" = "Older than the minimum 2.4.62. /usr/sbin/apache2 (service apache2, active)" ]
    finding Apache Pass 'Apache 2.4.62'
    LSA_APACHE_MIN=""
    evaluate
    finding Apache Info 'Apache 2.4.58'
}

@test "apache: unreadable version warns, none found is Info" {
    raw_file "$(tab CHECKS apache)" "$(tab APACHE /opt/x/bin/httpd '' httpd -)"
    evaluate
    finding Apache Warning Apache
    raw_file "$(tab CHECKS apache)"
    evaluate
    [ "$(finding Apache Info)" = "No Apache HTTP Server found" ]
}

@test "tomcat: minimum per line, units listed" {
    raw_file "$(tab CHECKS tomcat)" "$(tab TOMCAT /opt/tomcat 9.0.85)" "$(tab TOMCAT /srv/tomcat10 10.1.34)" \
        "$(tab TOMCAT /srv/tomcat11 11.0.2)" "$(tab TOMCAT_UNIT tomcat.service failed)"
    LSA_TOMCAT_MIN=9.0.98,10.1.34
    evaluate
    [ "$(finding Tomcat Fail 'Tomcat 9.0.85')" = "Older than the minimum 9.0.98. /opt/tomcat (units: tomcat.service failed)" ]
    finding Tomcat Pass 'Tomcat 10.1.34'
    [[ $(finding Tomcat Info 'Tomcat 11.0.2') == "No minimum set for the 11.0 line"* ]]
}

# --- certificates -----------------------------------------------------------

@test "certificates: expired fails, close to expiry warns, the rest are counted" {
    raw_file "$(tab CHECKS certificates)" \
        "$(tab CERT /etc/a.crt CN=a.example.com $((NOW - 4 * DAY - 3600)))" \
        "$(tab CERT /etc/b.crt CN=b.example.com $((NOW + 12 * DAY + 3600)))" \
        "$(tab CERT /etc/c.crt CN=c.example.com $((NOW + 200 * DAY)))" \
        "$(tab CERT /etc/d.crt CN=d.example.com $((NOW + 31 * DAY)))"
    evaluate
    [ "$(finding Certificates Fail CN=a.example.com)" = "Expired on 2026-12-26 (4 days ago). /etc/a.crt" ]
    [ "$(finding Certificates Warning CN=b.example.com)" = "Expires 2027-01-11 (12 days left). /etc/b.crt" ]
    [ "$(finding Certificates Pass)" = "2 certificate(s) valid for more than 30 days" ]
}

@test "certificates: none found is Info" {
    raw_file "$(tab CHECKS certificates)"
    evaluate
    finding Certificates Info
}

# --- jobs -------------------------------------------------------------------

@test "jobs: long cron jobs and D-state processes warn" {
    raw_file "$(tab CHECKS jobs)" \
        "$(tab JOB 4801 33600 '/bin/sh -c /usr/local/bin/sync-reports.sh')" \
        "$(tab JOB 4900 600 '/bin/sh -c short')" \
        "$(tab DSTATE 4802 33590 'rsync -a /data/ /mnt/archive/')"
    evaluate
    [ "$(finding Jobs Warning 'cron job pid 4801')" = "Running for 9.3 hours: /bin/sh -c /usr/local/bin/sync-reports.sh" ]
    ! finding Jobs Warning 'cron job pid 4900' || false
    [[ $(finding Jobs Warning 'pid 4802 in D state') == "Uninterruptible sleep"* ]]
}

@test "jobs: stale lock fails, held lock warns, lock without pid is Info" {
    raw_file "$(tab CHECKS jobs)" \
        "$(tab LOCK /tmp/export.lock $((NOW - 3 * DAY)) 31877 0)" \
        "$(tab LOCK /run/lock/sync.lock $((NOW - 5 * 3600)) 4801 1)" \
        "$(tab LOCK /tmp/LCK..ttyS0 $((NOW - 10 * DAY)) '' -)" \
        "$(tab LOCK /tmp/new.lock $((NOW - 60)) 99 0)"
    evaluate
    [[ $(finding Jobs Fail /tmp/export.lock) == "Stale lock file: 3.0 days old and its owner pid 31877 is no longer running"* ]]
    finding Jobs Warning /run/lock/sync.lock
    finding Jobs Info /tmp/LCK..ttyS0
    ! printf '%s\n' "$output" | grep -q /tmp/new.lock || false
    ! finding Jobs Pass || false
}

@test "jobs: nothing found passes" {
    raw_file "$(tab CHECKS jobs)" "$(tab JOB 4900 600 '/bin/sh -c short')"
    evaluate
    [ "$(finding Jobs Pass)" = "No cron jobs running longer than 120 minutes and no stale lock files" ]
}

# --- the sample servers -----------------------------------------------------

@test "sample servers give the expected statuses" {
    RAW="$LSA_REPO/tests/fixtures/raw/app01.raw"
    LSA_TOMCAT_MIN=9.0.98
    run lsa_evaluate app01 "$RAW"
    [ "$(printf '%s\n' "$output" | cut -f3 | sort | uniq -c | awk '{ printf "%s=%s ", $2, $1 }')" = "Fail=5 Info=1 Pass=1 Warning=7 " ]
}
