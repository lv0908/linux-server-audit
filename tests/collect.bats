#!/usr/bin/env bats
# Tests for lib/collect.sh, run against a fake system (see helpers/common.bash).

load helpers/common

setup() {
    fake_system
}

@test "always prints META, CHECKS and END" {
    run_collector checks=uptime
    [ "$status" -eq 0 ]
    [[ ${lines[0]} == META$'\t'* ]]
    [[ ${lines[0]} == *$'\ttesthost\tUbuntu 24.04.1 LTS\t6.8.0-49-generic' ]]
    [ "$(records CHECKS)" = "uptime" ]
    [ "${lines[${#lines[@]}-1]}" = "END" ]
}

@test "only the requested checks run" {
    run_collector checks=uptime
    [ "$(records UPTIME)" = "1658880" ]
    ! printf '%s\n' "$output" | grep -qE '^(SYSTEMD|DISK|PKGMGR|REBOOT)' || false
}

@test "unknown collector argument is reported, not fatal" {
    run_collector checks=uptime bogus=1
    [[ $(records ERROR) == collector$'\t'*bogus=1* ]]
    [ "$(records UPTIME)" = "1658880" ]
}

# --- services ---------------------------------------------------------------

@test "services: no systemd means SYSTEMD no" {
    stub_output systemctl ""
    run_collector checks=services
    [ "$(records SYSTEMD)" = "no" ]
}

@test "services: failed units are listed" {
    with_systemd
    stub_output systemctl "● nginx.service      loaded failed failed A high performance web server
backup-db.service loaded failed failed Nightly database backup"
    run_collector checks=services
    [ "$(records SYSTEMD)" = "yes" ]
    run records FAILED
    [ "${lines[0]}" = "$(tab nginx.service loaded failed failed 'A high performance web server')" ]
    [ "${lines[1]}" = "$(tab backup-db.service loaded failed failed 'Nightly database backup')" ]
    grep -q -- '--state=failed' "$CALLS"
}

@test "services: systemctl error becomes an ERROR record" {
    with_systemd
    stub_output systemctl "Failed to connect to bus" 1
    run_collector checks=services
    [[ $(records ERROR) == services$'\t'*"Failed to connect to bus"* ]]
}

# --- disk -------------------------------------------------------------------

@test "disk: space and inodes per mount, spaces in mount names kept" {
    stub df 'case "$*" in
*-i*) printf "%s\n" "Filesystem Inodes IUsed IFree IUse% Mounted on" \
    "/dev/sda1 2621440 222729 2398711 9% /" \
    "/dev/sdb1 6553600 6206388 347212 95% /srv/my data" \
    "vfat0 0 0 0 - /boot/efi" ;;
*) printf "%s\n" "Filesystem Type 1024-blocks Used Available Capacity Mounted on" \
    "/dev/sda1 ext4 41152736 24521352 14520112 63% /" \
    "/dev/sdb1 xfs 102687672 95396848 7290824 93% /srv/my data" ;;
esac'
    run_collector checks=disk
    run records DISK
    [ "${lines[0]}" = "$(tab / ext4 41152736 14520112)" ]
    [ "${lines[1]}" = "$(tab '/srv/my data' xfs 102687672 7290824)" ]
    run_collector checks=disk
    run records INODE
    [ "${#lines[@]}" -eq 2 ]
    [ "${lines[1]}" = "$(tab '/srv/my data' 6553600 347212)" ]
}

@test "disk: a df that hangs is reported" {
    stub df 'exit 124'
    run_collector checks=disk
    [[ $(records ERROR) == disk$'\t'*"timed out"* ]]
}

# --- updates and reboot -----------------------------------------------------

apt_system() {
    stub_output apt-get "NOTE: This is only a simulation!
Reading package lists...
Inst libssl3t64 [3.0.13-0ubuntu3.4] (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-security [amd64])
Inst openssl [3.0.13-0ubuntu3.4] (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-security [amd64])
Inst tzdata [2024a-3ubuntu1.1] (2024b-0ubuntu0.24.04 Ubuntu:24.04/noble-updates [all])
Conf libssl3t64 (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-security [amd64])"
    mkdir -p "$ROOT/var/log"
    printf '%s\n' "2026-12-10 06:25:01 startup archives unpack" \
        "2026-12-11 06:25:01 upgrade openssl:amd64 3.0.13-0ubuntu3.3 3.0.13-0ubuntu3.4" \
        "2026-12-11 06:25:02 status installed openssl:amd64 3.0.13-0ubuntu3.4" >"$ROOT/var/log/dpkg.log"
}

@test "updates: apt counts pending and security updates from a simulation" {
    apt_system
    run_collector checks=updates
    [ "$(records PKGMGR)" = "apt" ]
    [ "$(records UPDATES)" = "$(tab 3 2 'libssl3t64, openssl, tzdata')" ]
    [ "$(records LASTPKG)" = "$(tab "$(date -d '2026-12-11 06:25:01' +%s)" openssl)" ]
    grep -q '^apt-get -s ' "$CALLS"
}

@test "updates: apt falls back to package file lists when the dpkg logs are rotated" {
    apt_system
    : >"$ROOT/var/log/dpkg.log"
    mkdir -p "$ROOT/var/lib/dpkg/info"
    touch -d '2026-11-02 10:00:00 UTC' "$ROOT/var/lib/dpkg/info/bash.list"
    touch -d '2026-12-01 08:30:00 UTC' "$ROOT/var/lib/dpkg/info/libssl3t64:amd64.list"
    touch -d '2026-12-20 08:30:00 UTC' "$ROOT/var/lib/dpkg/info/libssl3t64:amd64.md5sums"
    run_collector checks=updates
    [ "$(records LASTPKG)" = "$(tab "$(date -d '2026-12-01 08:30:00 UTC' +%s)" libssl3t64)" ]
}

@test "updates: apt error is reported" {
    stub_output apt-get "E: Could not open lock file" 100
    run_collector checks=updates
    [[ $(records ERROR) == updates$'\t'*"Could not open lock file"* ]]
}

dnf_system() {
    stub dnf 'case "$*" in
*check-update*) printf "%s\n" "" "openssl.x86_64   1:3.2.2-6.el9_5   baseos" "kernel.x86_64   5.14.0-503.15.1.el9_5   baseos" \
    "Obsoleting Packages" "grub2-tools.x86_64  1:2.06-92.el9  baseos"; exit 100 ;;
*updateinfo*) printf "%s\n" "RLSA-2024:9999 Important/Sec. openssl-1:3.2.2-6.el9_5.x86_64" \
    "RLSA-2024:9998 Important/Sec. openssl-libs-1:3.2.2-6.el9_5.x86_64" \
    "RLSA-2024:9997 Moderate/Sec.  openssl-1:3.2.2-6.el9_5.x86_64" ;;
esac'
    stub rpm 'case "$*" in
*INSTALLTIME*NAME*) printf "1765000000\ttzdata\n1766000000\topenssl\n1764000000\tbash\n1767000000\tgpg-pubkey\n" ;;
*kernel*) printf "1760000000 5.14.0-427.13.1.el9_4.x86_64\n1766000000 5.14.0-503.15.1.el9_5.x86_64\n" ;;
esac'
}

@test "updates: dnf uses the cache only, security counts only pending packages" {
    dnf_system
    run_collector checks=updates
    [ "$(records PKGMGR)" = "dnf" ]
    # openssl-libs has an advisory but is not pending, kernel is pending without one.
    [ "$(records UPDATES)" = "$(tab 2 1 'openssl, kernel')" ]
    [ "$(records LASTPKG)" = "$(tab 1766000000 openssl)" ]
    grep -q '^dnf -q -C check-update' "$CALLS"
}

@test "updates: yum is used when dnf is missing" {
    stub yum 'case "$*" in *check-update*) exit 0 ;; *updateinfo*) exit 0 ;; esac'
    stub rpm 'printf "1765000000\ttzdata\n"'
    run_collector checks=updates
    [ "$(records PKGMGR)" = "yum" ]
    [ "$(records UPDATES)" = "$(tab 0 0 '')" ]
}

@test "updates: no package manager" {
    run_collector checks=updates
    [ "$(records PKGMGR)" = "none" ]
}

@test "reboot: reboot-required flag with packages" {
    apt_system
    printf 'linux-image-6.8.0-51-generic\nlinux-base\n' >"$ROOT/run/reboot-required.pkgs"
    : >"$ROOT/run/reboot-required"
    run_collector checks=reboot
    [ "$(records REBOOT)" = "$(tab 1 'reboot-required flag set by linux-base, linux-image-6.8.0-51-generic')" ]
}

@test "reboot: apt system without the flag" {
    apt_system
    run_collector checks=reboot
    [ "$(records REBOOT)" = "$(tab 0 'no reboot-required flag')" ]
}

@test "reboot: needs-restarting -r exit 1 means a reboot is needed" {
    dnf_system
    stub needs-restarting 'exit 1'
    run_collector checks=reboot
    [[ $(records REBOOT) == 1$'\t'*needs-restarting* ]]
}

@test "reboot: newer installed kernel than the running one" {
    dnf_system
    run_collector checks=reboot
    [ "$(records REBOOT)" = "$(tab 1 'running kernel 6.8.0-49-generic, newest installed kernel 5.14.0-503.15.1.el9_5.x86_64')" ]
}

# --- Apache and Tomcat ------------------------------------------------------

@test "apache: found on PATH and in search folders, one record per binary" {
    with_systemd
    stub apache2 'echo "Server version: Apache/2.4.58 (Ubuntu)"; echo "Server built:   2024-10-02T12:40:51"'
    mkdir -p "$ROOT/opt/httpd/bin" "$ROOT/opt/web/bin"
    printf '#!%s\necho "Server version: Apache/2.4.62 (Unix)"\n' "$REAL_BASH" >"$ROOT/opt/httpd/bin/httpd"
    chmod +x "$ROOT/opt/httpd/bin/httpd"
    ln -s "$ROOT/opt/httpd/bin/httpd" "$ROOT/opt/web/bin/httpd"
    stub systemctl 'case "$*" in "is-active apache2") echo active ;; "is-active httpd") echo inactive; exit 3 ;; esac'
    run_collector checks=apache "apache_paths=/opt/httpd:/opt/web:/missing"
    run records APACHE
    [ "${#lines[@]}" -eq 2 ]
    [ "${lines[0]}" = "$(tab "$BIN/apache2" 2.4.58 apache2 active)" ]
    [ "${lines[1]}" = "$(tab /opt/httpd/bin/httpd 2.4.62 httpd inactive)" ]
}

@test "apache: none found" {
    run_collector checks=apache apache_paths=/opt
    [ -z "$(records APACHE)" ]
}

@test "tomcat: version from RELEASE-NOTES, or from catalina.jar with unzip" {
    with_systemd
    mkdir -p "$ROOT/opt/tomcat/lib" "$ROOT/srv/app/tomcat10/lib"
    : >"$ROOT/opt/tomcat/lib/catalina.jar"
    printf 'Some text\n                     Apache Tomcat Version 9.0.85\n' >"$ROOT/opt/tomcat/RELEASE-NOTES"
    : >"$ROOT/srv/app/tomcat10/lib/catalina.jar"
    stub unzip 'printf "server.info=Apache Tomcat/10.1.34\nserver.number=10.1.34.0\nserver.built=Dec 5 2024\n"'
    stub_output systemctl "tomcat.service loaded active running Apache Tomcat"
    run_collector checks=tomcat tomcat_paths=/opt:/srv
    run records TOMCAT
    [ "${lines[0]}" = "$(tab /opt/tomcat 9.0.85)" ]
    [ "${lines[1]}" = "$(tab /srv/app/tomcat10 10.1.34)" ]
    run_collector checks=tomcat tomcat_paths=/opt:/srv
    [ "$(records TOMCAT_UNIT)" = "$(tab tomcat.service active)" ]
}

# --- certificates -----------------------------------------------------------

make_cert() { # make_cert FILE CN DAYS CA(TRUE|FALSE)
    printf '[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=x\n[ext]\nbasicConstraints=critical,CA:%s\n' "$4" >"$BATS_TEST_TMPDIR/cert.cnf"
    openssl req -x509 -newkey rsa:2048 -nodes -keyout "$1.key" -out "$1" -days "$3" \
        -config "$BATS_TEST_TMPDIR/cert.cnf" -subj "/CN=$2" 2>/dev/null
}

@test "certificates: server certificates are read, CA certs and keys are skipped" {
    real_openssl
    mkdir -p "$ROOT/etc/ssl/site"
    make_cert "$ROOT/etc/ssl/site/web.pem" web01.example.test 20 FALSE
    cat "$ROOT/etc/ssl/site/web.pem" >"$ROOT/etc/ssl/site/fullchain.pem"
    make_cert "$ROOT/etc/ssl/site/chain.pem" "Example Test CA" 400 TRUE
    cp "$ROOT/etc/ssl/site/web.pem.key" "$ROOT/etc/ssl/site/privkey.pem"
    run_collector checks=certificates cert_paths=/etc/ssl
    run records CERT
    [ "${#lines[@]}" -eq 1 ]
    local end
    end=$(date -d "$(openssl x509 -in "$ROOT/etc/ssl/site/web.pem" -noout -enddate | cut -d= -f2)" +%s)
    [[ ${lines[0]} == /etc/ssl/site/*$'\tCN=web01.example.test\t'"$end" ]]
}

@test "certificates: openssl missing skips the check" {
    run_collector checks=certificates
    [[ $(records SKIP) == certificates$'\t'*"openssl is not installed"* ]]
}

# --- jobs -------------------------------------------------------------------

@test "jobs: cron children and D-state processes, kernel threads ignored" {
    stub_output ps "    1     0 900000 Ss   systemd /sbin/init
  612     1 900000 Ss   cron /usr/sbin/cron -f
 4800   612  33600 S    cron /usr/sbin/CRON -f
 4801  4800  33600 Ss   sh /bin/sh -c /usr/local/bin/sync-reports.sh
 4802  4801  33590 D    rsync rsync -a /data/ /mnt/archive/
  905     2 800000 D    kworker/0:1 [kworker/0:1]
 2000     1  50000 S    sshd sshd: /usr/sbin/sshd -D"
    run_collector checks=jobs lock_paths=/none
    [ "$(records JOB)" = "$(tab 4801 33600 '/bin/sh -c /usr/local/bin/sync-reports.sh')" ]
    [ "$(records DSTATE)" = "$(tab 4802 33590 'rsync -a /data/ /mnt/archive/')" ]
}

@test "jobs: lock files with and without a live owner pid" {
    stub_output ps ""
    mkdir -p "$ROOT/run/lock/subsys" "$ROOT/var" "$ROOT/proc/4801" "$ROOT/tmp/app"
    ln -s ../run/lock "$ROOT/var/lock"
    echo 4801 >"$ROOT/run/lock/sync-reports.lock"
    echo 31877 >"$ROOT/tmp/app/export.lock"
    : >"$ROOT/tmp/LCK..ttyS0"
    : >"$ROOT/run/lock/subsys/crond"
    : >"$ROOT/tmp/notes.txt"
    run_collector checks=jobs lock_paths=/run/lock:/var/lock:/tmp
    run records LOCK
    [ "${#lines[@]}" -eq 3 ]
    [[ ${lines[0]} == /run/lock/sync-reports.lock$'\t'*$'\t4801\t1' ]]
    [[ ${lines[1]} == /tmp/LCK..ttyS0$'\t'*$'\t\t-' ]]
    [[ ${lines[2]} == /tmp/app/export.lock$'\t'*$'\t31877\t0' ]]
}

@test "jobs: no ps skips the process part, lock files are still read" {
    mkdir -p "$ROOT/tmp"
    : >"$ROOT/tmp/a.lock"
    run_collector checks=jobs lock_paths=/tmp
    [[ $(records SKIP) == jobs$'\t'*"ps is not installed"* ]]
    [[ $(records LOCK) == /tmp/a.lock$'\t'* ]]
}

@test "jobs: ps failure is reported and lock files are still read" {
    stub_output ps "error: unsupported option" 1
    mkdir -p "$ROOT/tmp"
    : >"$ROOT/tmp/a.lock"
    run_collector checks=jobs lock_paths=/tmp
    [[ $(records ERROR) == jobs$'\t'* ]]
    [[ $(records LOCK) == /tmp/a.lock$'\t'* ]]
}
