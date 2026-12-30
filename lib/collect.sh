#!/usr/bin/env bash
# collect.sh - runs on the server being audited.
#
# Reads system state and prints one tab-separated record per line to stdout.
# It never writes files, never changes services or packages and needs no
# install on the server: linux-server-audit sends it over SSH as `bash -s`.
# Thresholds are not applied here. lib/evaluate.sh turns the records into
# findings on the machine that runs the audit.
#
# Arguments are key=value pairs:
#   checks=services,disk,...   apache_paths=/a:/b   tomcat_paths=/a:/b
#   cert_paths=/a:/b            lock_paths=/a:/b
#
# Works with bash 4.0 and later (RHEL/CentOS 7 ships 4.2).
#
# LSA_ROOT is a path prefix used by the test suite to point every file read
# at a fake filesystem. It is empty on real servers.

export LC_ALL=C
R="${LSA_ROOT:-}"
# Non-login SSH sessions often have no sbin directories in PATH.
PATH="$PATH:$R/usr/local/sbin:$R/usr/sbin:$R/sbin"

CHECKS="services,disk,reboot,updates,uptime,apache,tomcat,certificates,jobs"
APACHE_PATHS="/usr:/usr/local:/usr/local/apache2:/opt/apache2:/opt/httpd"
TOMCAT_PATHS="/opt:/usr/share:/usr/local:/srv"
CERT_PATHS="/etc/letsencrypt/live:/etc/pki/tls/certs:/etc/ssl/localcerts:/etc/apache2/ssl:/etc/httpd/ssl:/etc/nginx/ssl"
LOCK_PATHS="/run/lock:/var/lock:/tmp:/var/tmp"

for arg in "$@"; do
    case $arg in
        checks=*) CHECKS=${arg#*=} ;;
        apache_paths=*) APACHE_PATHS=${arg#*=} ;;
        tomcat_paths=*) TOMCAT_PATHS=${arg#*=} ;;
        cert_paths=*) CERT_PATHS=${arg#*=} ;;
        lock_paths=*) LOCK_PATHS=${arg#*=} ;;
        *) printf 'ERROR\tcollector\tUnknown argument: %s\n' "$arg" ;;
    esac
done

# Print one record. Tabs and newlines inside a field become spaces.
emit() {
    local out="" f i=0
    for f in "$@"; do
        f=${f//$'\t'/ }
        f=${f//$'\r'/}
        f=${f//$'\n'/ }
        if ((i++)); then out+=$'\t'; fi
        out+=$f
    done
    printf '%s\n' "$out"
}

has_check() { [[ ",$CHECKS," == *",$1,"* ]]; }
have() { command -v "$1" >/dev/null 2>&1; }
systemd_running() { [[ -d $R/run/systemd/system ]] && have systemctl; }
# Strip the test prefix from a path before it is reported.
unroot() { printf '%s' "${1#"$R"}"; }

collect_meta() {
    local os="" kernel host
    if [[ -r $R/etc/os-release ]]; then
        os=$(sed -n 's/^PRETTY_NAME=//p' "$R/etc/os-release" | head -n 1 | tr -d '"')
    fi
    kernel=$(uname -r 2>/dev/null)
    host=$(uname -n 2>/dev/null)
    emit META "$(date +%s)" "$host" "$os" "$kernel"
    emit CHECKS "$CHECKS"
}

collect_services() {
    if ! systemd_running; then
        emit SYSTEMD no
        return
    fi
    emit SYSTEMD yes
    local out line unit load active sub desc
    if ! out=$(systemctl list-units --type=service --state=failed --no-legend --plain --no-pager 2>&1); then
        emit ERROR services "systemctl list-units failed: $out"
        return
    fi
    while IFS= read -r line; do
        line=${line#*● }
        read -r unit load active sub desc <<<"$line"
        [[ -n ${unit:-} ]] || continue
        emit FAILED "$unit" "$load" "$active" "$sub" "$desc"
    done <<<"$out"
}

collect_disk() {
    local exclude=(-x tmpfs -x devtmpfs -x squashfs -x overlay -x efivarfs -x ramfs -x iso9660 -x nsfs)
    local out rc
    # A hung network mount can block df for ever, hence the timeout.
    out=$(timeout 30 df -P -k -T "${exclude[@]}" 2>/dev/null)
    rc=$?
    if ((rc == 124)); then
        emit ERROR disk "df timed out after 30 seconds (a network mount may be hung)"
        return
    fi
    if [[ -z $out ]]; then
        emit ERROR disk "df returned no file systems (exit code $rc)"
        return
    fi
    awk 'NR > 1 && NF >= 7 {
        m = $7; for (i = 8; i <= NF; i++) m = m " " $i
        printf "DISK\t%s\t%s\t%s\t%s\n", m, $2, $3, $5
    }' <<<"$out"
    out=$(timeout 30 df -P -i "${exclude[@]}" 2>/dev/null)
    awk 'NR > 1 && NF >= 6 && $2 > 0 {
        m = $6; for (i = 7; i <= NF; i++) m = m " " $i
        printf "INODE\t%s\t%s\t%s\n", m, $2, $4
    }' <<<"$out"
}

collect_uptime() {
    local up _
    if ! read -r up _ <"$R/proc/uptime"; then
        emit ERROR uptime "Cannot read /proc/uptime"
        return
    fi
    emit UPTIME "${up%.*}"
}

collect_updates_apt() {
    local out rc
    emit PKGMGR apt
    # -s is a simulation: apt-get prints what an upgrade would do and changes nothing.
    out=$(apt-get -s -o Debug::NoLocking=true dist-upgrade 2>&1)
    rc=$?
    if ((rc != 0)); then
        emit ERROR updates "apt-get -s dist-upgrade exited with $rc: $(tail -n 1 <<<"$out")"
    else
        awk '/^Inst / {
            n++; if (n <= 15) names = names (n > 1 ? ", " : "") $2
            if ($0 ~ /-security|Debian-Security/) s++
        } END { printf "UPDATES\t%d\t%d\t%s\n", n, s, names }' <<<"$out"
    fi
    local log line
    for log in "$R/var/log/dpkg.log" "$R/var/log/dpkg.log.1"; do
        [[ -r $log ]] || continue
        line=$(grep ' upgrade ' "$log" | tail -n 1)
        [[ -n $line ]] && break
    done
    if [[ -z ${line:-} && -d $R/var/lib/dpkg/info ]]; then
        # Logs rotated away: use the newest package file list instead.
        local newest
        newest=$(find "$R/var/lib/dpkg/info" -maxdepth 1 -name '*.list' -printf '%T@ %f\n' 2>/dev/null | sort -n | tail -n 1)
        if [[ -n $newest ]]; then
            local f=${newest#* }
            f=${f%.list}
            emit LASTPKG "${newest%%.*}" "${f%%:*}"
            return
        fi
    fi
    if [[ -n ${line:-} ]]; then
        # 2026-12-11 06:25:01 upgrade openssl:amd64 3.0.13-0ubuntu3.4 3.0.13-0ubuntu3.5
        local when pkg
        read -r d t _ pkg _ <<<"$line"
        when=$(date -d "$d $t" +%s 2>/dev/null)
        emit LASTPKG "$when" "${pkg%%:*}"
    else
        emit LASTPKG "" ""
    fi
}

collect_updates_rpm() {
    local pm=$1 out rc
    emit PKGMGR "$pm"
    # -C uses the package metadata already cached on the server, so nothing
    # is downloaded or written. check-update exits 100 when updates exist.
    out=$("$pm" -q -C check-update 2>/dev/null)
    rc=$?
    if ((rc != 0 && rc != 100)); then
        out=$("$pm" -q -C check-update 2>&1 >/dev/null)
        emit ERROR updates "$pm check-update exited with $rc: $(tail -n 1 <<<"$out")"
    else
        local sec="-" secout
        if [[ $pm == dnf ]]; then
            secout=$(dnf -q -C updateinfo list --security 2>/dev/null) && sec=""
        else
            secout=$(yum -q -C updateinfo list security 2>/dev/null) && sec=""
        fi
        # A package counts as a security update when its name is in both lists.
        # updateinfo prints name-[epoch:]version-release.arch.
        awk -v sec="$sec" '
            FNR == 1 { part++ }
            part == 1 {
                if (sec == "" && NF >= 3 && $2 ~ /\//) {
                    n = $3; sub(/\.[^.]*$/, "", n); sub(/-[^-]*-[^-]*$/, "", n); S[n] = 1
                }
                next
            }
            /^(Obsoleting|Security:)/ { stop = 1 }
            !stop && NF == 3 && $1 ~ /\./ {
                c++; name = $1; sub(/\.[^.]*$/, "", name)
                if (!(name in seen)) { seen[name] = 1; if (++k <= 15) names = names (k > 1 ? ", " : "") name }
                if (name in S) s++
            }
            END { printf "UPDATES\t%d\t%s\t%s\n", c, (sec == "" ? s + 0 : "-"), names }' <(printf '%s\n' "$secout") <(printf '%s\n' "$out")
    fi
    local last
    # gpg-pubkey entries are imported signing keys, not packages.
    last=$(rpm -qa --qf '%{INSTALLTIME}\t%{NAME}\n' 2>/dev/null | grep -v $'\tgpg-pubkey$' | sort -n | tail -n 1)
    emit LASTPKG "${last%%$'\t'*}" "${last#*$'\t'}"
}

collect_updates() {
    if have apt-get; then
        collect_updates_apt
    elif have dnf; then
        collect_updates_rpm dnf
    elif have yum; then
        collect_updates_rpm yum
    else
        emit PKGMGR none
    fi
}

collect_reboot() {
    local f
    for f in "$R/run/reboot-required" "$R/var/run/reboot-required"; do
        if [[ -e $f ]]; then
            local pkgs=""
            [[ -r $f.pkgs ]] && pkgs=$(sort -u "$f.pkgs" | head -n 5 | tr '\n' ' ')
            pkgs=${pkgs% }
            emit REBOOT 1 "reboot-required flag set${pkgs:+ by ${pkgs// /, }}"
            return
        fi
    done
    if have apt-get || have dpkg-query; then
        emit REBOOT 0 "no reboot-required flag"
        return
    fi
    if have needs-restarting; then
        needs-restarting -r >/dev/null 2>&1
        case $? in
            0) emit REBOOT 0 "needs-restarting -r"; return ;;
            1) emit REBOOT 1 "needs-restarting -r reports updated core packages"; return ;;
        esac
    fi
    if have rpm; then
        local newest running
        newest=$(rpm -q --qf '%{INSTALLTIME} %{VERSION}-%{RELEASE}.%{ARCH}\n' kernel kernel-core 2>/dev/null |
            grep -v 'not installed' | sort -n | tail -n 1 | cut -d ' ' -f 2)
        running=$(uname -r)
        if [[ -n $newest && $newest != "$running" ]]; then
            emit REBOOT 1 "running kernel $running, newest installed kernel $newest"
        elif [[ -n $newest ]]; then
            emit REBOOT 0 "running the newest installed kernel"
        else
            emit REBOOT - "no kernel package found"
        fi
        return
    fi
    emit REBOOT - "no reboot indicator found for this distribution"
}

collect_apache() {
    local -A seen=()
    local cand=() n p d f real out ver svc state
    for n in apache2 httpd; do
        p=$(command -v "$n" 2>/dev/null) && cand+=("$p")
    done
    IFS=: read -ra dirs <<<"$APACHE_PATHS"
    for d in "${dirs[@]}"; do
        for f in "$R$d/sbin/apache2" "$R$d/sbin/httpd" "$R$d/bin/apache2" "$R$d/bin/httpd"; do
            [[ -f $f && -x $f ]] && cand+=("$f")
        done
    done
    for p in "${cand[@]}"; do
        real=$(readlink -f "$p")
        [[ -n ${seen[$real]:-} ]] && continue
        seen[$real]=1
        # `-v` only prints the version and exits.
        out=$(timeout 10 "$real" -v 2>/dev/null)
        ver=$(sed -n 's#^Server version: Apache/\([0-9][0-9.]*\).*#\1#p' <<<"$out" | head -n 1)
        svc=${real##*/}
        state=-
        systemd_running && state=$(systemctl is-active "$svc" 2>/dev/null)
        emit APACHE "$(unroot "$real")" "$ver" "$svc" "${state:-unknown}"
    done
}

collect_tomcat() {
    local -A seen=()
    local d jar home real ver unit _ active
    IFS=: read -ra dirs <<<"$TOMCAT_PATHS"
    for d in "${dirs[@]}"; do
        [[ -d $R$d ]] || continue
        while IFS= read -r jar; do
            home=${jar%/lib/catalina.jar}
            real=$(readlink -f "$home")
            [[ -n ${seen[$real]:-} ]] && continue
            seen[$real]=1
            ver=""
            if [[ -r $home/RELEASE-NOTES ]]; then
                ver=$(sed -n 's/.*Apache Tomcat Version \([0-9][0-9.]*\).*/\1/p' "$home/RELEASE-NOTES" | head -n 1)
            fi
            if [[ -z $ver ]] && have unzip; then
                # unzip -p prints one file from the jar to stdout.
                ver=$(unzip -p "$jar" org/apache/catalina/util/ServerInfo.properties 2>/dev/null |
                    sed -n 's/^server\.number=\([0-9]*\.[0-9]*\.[0-9]*\).*/\1/p')
            fi
            emit TOMCAT "$(unroot "$real")" "$ver"
        done < <(find -H "$R$d" -maxdepth 4 -path '*/lib/catalina.jar' \( -type f -o -type l \) 2>/dev/null | sort)
    done
    if systemd_running; then
        while read -r unit _ active _; do
            [[ $unit == tomcat* ]] && emit TOMCAT_UNIT "$unit" "$active"
        done < <(systemctl list-units --type=service --all --no-legend --plain --no-pager 'tomcat*' 2>/dev/null)
    fi
}

collect_certificates() {
    if ! have openssl; then
        emit SKIP certificates "openssl is not installed, so certificates were not checked"
        return
    fi
    local -A seen=()
    local d f real out subject end endepoch key
    IFS=: read -ra dirs <<<"$CERT_PATHS"
    for d in "${dirs[@]}"; do
        [[ -e $R$d ]] || continue
        while IFS= read -r f; do
            real=$(readlink -f "$f")
            [[ -n ${seen[$real]:-} ]] && continue
            seen[$real]=1
            # Key files and other non-certificates fail to parse and are skipped.
            out=$(openssl x509 -in "$real" -noout -subject -enddate -text 2>/dev/null) || continue
            # CA certificates (chain files, bundles) are not what a service presents.
            grep -q 'CA:TRUE' <<<"$out" && continue
            subject=$(sed -n 's/^subject= *//p' <<<"$out" | head -n 1)
            subject=${subject// = /=}
            end=$(sed -n 's/^notAfter=//p' <<<"$out" | head -n 1)
            endepoch=$(date -d "$end" +%s 2>/dev/null)
            # cert.pem and fullchain.pem hold the same certificate.
            key="$subject|$endepoch"
            [[ -n ${seen[$key]:-} ]] && continue
            seen[$key]=1
            emit CERT "$(unroot "$real")" "$subject" "$endepoch"
        done < <(find -H "$R$d" -maxdepth 3 \( -name '*.pem' -o -name '*.crt' -o -name '*.cer' \) \( -type f -o -type l \) 2>/dev/null | sort)
    done
}

collect_jobs() {
    local out
    if ! have ps; then
        emit SKIP jobs "ps is not installed, so cron jobs and D-state processes were not checked"
    elif ! out=$(ps -eo pid=,ppid=,etimes=,stat=,comm=,args= 2>&1); then
        emit ERROR jobs "ps failed: $out"
    else
        # JOB: processes started by cron (the job's own shell or command).
        # DSTATE: processes in uninterruptible sleep, which cannot be killed.
        awk '
            { pid = $1; P[pid] = $2; E[pid] = $3; S[pid] = $4; C[pid] = $5
              a = ""; for (i = 6; i <= NF; i++) a = a (i > 6 ? " " : "") $i
              A[pid] = a; order[++n] = pid }
            END {
              cron = "^(cron|crond|CROND|anacron)$"
              for (i = 1; i <= n; i++) {
                p = order[i]
                if (C[P[p]] ~ cron && C[p] !~ cron) printf "JOB\t%s\t%s\t%s\n", p, E[p], A[p]
                if (S[p] ~ /^D/ && p != 2 && P[p] != 2) printf "DSTATE\t%s\t%s\t%s\n", p, E[p], A[p]
              }
            }' <<<"$out"
    fi

    local -A seen=()
    local d f real mtime first pid running
    IFS=: read -ra dirs <<<"$LOCK_PATHS"
    for d in "${dirs[@]}"; do
        [[ -d $R$d ]] || continue
        while IFS= read -r f; do
            real=$(readlink -f "$f")
            [[ -n ${seen[$real]:-} ]] && continue
            seen[$real]=1
            mtime=$(stat -c %Y "$real" 2>/dev/null) || continue
            pid="" running=-
            first=""
            read -r first <"$real" 2>/dev/null
            if [[ $first =~ ^[[:space:]]*([0-9]+)[[:space:]]*$ ]]; then
                pid=${BASH_REMATCH[1]}
                if [[ -d $R/proc/$pid ]]; then running=1; else running=0; fi
            fi
            emit LOCK "$(unroot "$real")" "$mtime" "$pid" "$running"
        done < <(find -H "$R$d" -maxdepth 2 -name subsys -prune -o -type f \( -name '*.lock' -o -name '*.lck' -o -name 'LCK..*' \) -print 2>/dev/null | sort)
    done
}

collect_meta
for check in services disk reboot updates uptime apache tomcat certificates jobs; do
    # Each check runs in a subshell so one failure cannot stop the others.
    has_check "$check" && ("collect_$check")
done
emit END
