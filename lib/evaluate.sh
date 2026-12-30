# shellcheck shell=bash
# evaluate.sh - turns the records printed by collect.sh into findings.
#
# Runs on the machine that runs the audit. Sourced by bin/linux-server-audit.
# A finding is one tab-separated line:
#   host  check  status  item  detail  value  collected_at
# status is one of Pass, Warning, Fail, Info, Error.

# Thresholds. The CLI overrides these from its options.
: "${LSA_DISK_WARN:=20}"
: "${LSA_DISK_CRIT:=10}"
: "${LSA_INODE_WARN:=20}"
: "${LSA_INODE_CRIT:=10}"
: "${LSA_UPDATE_WARN_DAYS:=35}"
: "${LSA_UPTIME_WARN_DAYS:=90}"
: "${LSA_CERT_WARN_DAYS:=30}"
: "${LSA_JOB_WARN_MINUTES:=120}"
: "${LSA_LOCK_WARN_MINUTES:=120}"
: "${LSA_APACHE_MIN:=}"
: "${LSA_TOMCAT_MIN:=}"
# Glob patterns of failed units to leave out, space separated.
: "${LSA_EXCLUDE_SERVICES:=}"

LSA_ALL_CHECKS="services,disk,reboot,updates,uptime,apache,tomcat,certificates,jobs"

# --- small helpers ---------------------------------------------------------

# Compare two dotted versions. Prints -1, 0 or 1.
lsa_ver_cmp() {
    local i a b
    local -a x y
    IFS=. read -ra x <<<"$1"
    IFS=. read -ra y <<<"$2"
    for ((i = 0; i < ${#x[@]} || i < ${#y[@]}; i++)); do
        a=${x[i]:-0} b=${y[i]:-0}
        a=${a%%[!0-9]*} b=${b%%[!0-9]*}
        a=$((10#${a:-0})) b=$((10#${b:-0}))
        if ((a < b)); then echo -1; return; fi
        if ((a > b)); then echo 1; return; fi
    done
    echo 0
}

# Tenths as text: 248 -> 24.8, 7 -> 0.7
lsa_tenths() {
    local t=$1
    printf '%d.%d' $((t / 10)) $((t % 10))
}

# Kilobytes as MB, GB or TB.
lsa_size() {
    local kb=$1
    if ((kb < 1048576)); then
        printf '%d MB' $(((kb + 512) / 1024))
    elif ((kb < 1073741824)); then
        printf '%s GB' "$(lsa_tenths $(((kb * 10 + 524288) / 1048576)))"
    else
        printf '%s TB' "$(lsa_tenths $(((kb * 10 + 536870912) / 1073741824)))"
    fi
}

# 1234567 -> 1,234,567
lsa_thousands() {
    local n=$1 out=""
    while ((${#n} > 3)); do
        out=",${n: -3}$out"
        n=${n:0:${#n}-3}
    done
    printf '%s%s' "$n" "$out"
}

# Epoch seconds as a UTC date. GNU date first, then BSD date (macOS).
lsa_date() {
    local fmt=${2:-%Y-%m-%d}
    date -u -d "@$1" "+$fmt" 2>/dev/null || date -u -r "$1" "+$fmt" 2>/dev/null || printf '%s' "$1"
}

# Seconds as minutes, hours or days.
lsa_duration() {
    local s=$1
    if ((s < 3600)); then
        printf '%d minutes' $((s / 60))
    elif ((s < 172800)); then
        printf '%s hours' "$(lsa_tenths $(((s * 10 + 1800) / 3600)))"
    else
        printf '%s days' "$(lsa_tenths $(((s * 10 + 43200) / 86400)))"
    fi
}

# Pick the minimum version from a comma list that matches the version's line.
# Lines are major.minor (2.4, 9.0, 10.1). A single minimum with no matching
# line is not used for another line.
lsa_min_for() {
    local version=$1 list=$2 m
    local line=${version%.*}
    IFS=, read -ra mins <<<"$list"
    for m in "${mins[@]}"; do
        m=${m// /}
        [[ -n $m && ${m%.*} == "$line" ]] && { printf '%s' "$m"; return; }
    done
}

lsa_service_excluded() {
    local unit=$1 pat
    for pat in $LSA_EXCLUDE_SERVICES; do
        # shellcheck disable=SC2053
        [[ $unit == $pat ]] && return 0
    done
    return 1
}

# --- evaluation ------------------------------------------------------------

# lsa_evaluate HOST RAWFILE
lsa_evaluate() {
    local host=$1 raw=$2
    local now="" checks="" collected="" os="" kernel="" ended=0
    local -a failed=() disk=() inode=() apache=() tomcat=() units=() certs=() jobs=() dstate=() locks=() errors=() skips=()
    local systemd="" pkgmgr="" updates="" lastpkg="" reboot="" uptime=""
    local kind rest

    local line
    while IFS= read -r line; do
        kind=${line%%$'\t'*}
        rest=""
        [[ $line == *$'\t'* ]] && rest=${line#*$'\t'}
        case $kind in
            META) IFS=$'\x1f' read -r now _ os kernel <<<"${rest//$'\t'/$'\x1f'}" ;;
            CHECKS) checks=$rest ;;
            SYSTEMD) systemd=$rest ;;
            FAILED) failed+=("$rest") ;;
            DISK) disk+=("$rest") ;;
            INODE) inode+=("$rest") ;;
            UPTIME) uptime=$rest ;;
            PKGMGR) pkgmgr=$rest ;;
            UPDATES) updates=$rest ;;
            LASTPKG) lastpkg=$rest ;;
            REBOOT) reboot=$rest ;;
            APACHE) apache+=("$rest") ;;
            TOMCAT) tomcat+=("$rest") ;;
            TOMCAT_UNIT) units+=("$rest") ;;
            CERT) certs+=("$rest") ;;
            JOB) jobs+=("$rest") ;;
            DSTATE) dstate+=("$rest") ;;
            LOCK) locks+=("$rest") ;;
            ERROR) errors+=("$rest") ;;
            SKIP) skips+=("$rest") ;;
            END) ended=1 ;;
        esac
    done <"$raw"

    if [[ -z $now ]]; then
        lsa_finding "$host" Connection Error "" "No data received from the server" "" ""
        return
    fi
    collected=$(lsa_date "$now" '%Y-%m-%dT%H:%M:%SZ')
    [[ -n $checks ]] || checks=$LSA_ALL_CHECKS

    # Findings for this host are written through this function.
    _f() { lsa_finding "$host" "$1" "$2" "$3" "$4" "${5:-}" "$collected"; }

    # Errors and skipped checks are reported in the place of their check.
    local -A errored=() problems=()
    local e echeck emsg
    for e in "${errors[@]}"; do
        IFS=$'\x1f' read -r echeck emsg <<<"${e//$'\t'/$'\x1f'}"
        errored[$echeck]=1
        problems[$echeck]+="Error"$'\x1f'"$emsg"$'\n'
    done
    for e in "${skips[@]}"; do
        IFS=$'\x1f' read -r echeck emsg <<<"${e//$'\t'/$'\x1f'}"
        errored[$echeck]=1
        problems[$echeck]+="Info"$'\x1f'"$emsg"$'\n'
    done
    if [[ -n ${problems[collector]:-} ]]; then
        while IFS=$'\x1f' read -r estatus emsg; do
            [[ -n $estatus ]] && _f Collector "$estatus" "" "$emsg"
        done <<<"${problems[collector]}"
    fi

    local c estatus
    IFS=, read -ra run <<<"$checks"
    for c in "${run[@]}"; do
        if [[ -n ${problems[$c]:-} ]]; then
            while IFS=$'\x1f' read -r estatus emsg; do
                [[ -n $estatus ]] && _f "$(lsa_check_name "$c")" "$estatus" "" "$emsg"
            done <<<"${problems[$c]}"
        fi
        # Disk and jobs report what they did collect, the others stop here.
        [[ -n ${errored[$c]:-} ]] && [[ $c != disk && $c != jobs ]] && continue
        case $c in
            services) _lsa_eval_services ;;
            disk) _lsa_eval_disk ;;
            reboot) _lsa_eval_reboot ;;
            updates) _lsa_eval_updates ;;
            uptime) _lsa_eval_uptime ;;
            apache) _lsa_eval_apache ;;
            tomcat) _lsa_eval_tomcat ;;
            certificates) _lsa_eval_certificates ;;
            jobs) _lsa_eval_jobs ;;
        esac
    done

    if ((!ended)); then
        _f Connection Error "" "Output from the server stopped before the audit finished"
    fi
}

lsa_check_name() {
    case $1 in
        services) echo Services ;; disk) echo Disk ;; reboot) echo Reboot ;;
        updates) echo Updates ;; uptime) echo Uptime ;; apache) echo Apache ;;
        tomcat) echo Tomcat ;; certificates) echo Certificates ;; jobs) echo Jobs ;;
        *) echo "$1" ;;
    esac
}

lsa_finding() {
    local out="" f i=0
    for f in "$@"; do
        f=${f//$'\t'/ }
        f=${f//$'\n'/ }
        if ((i++)); then out+=$'\t'; fi
        out+=$f
    done
    printf '%s\n' "$out"
}

# The _lsa_eval_* functions read the arrays and variables of lsa_evaluate.

_lsa_eval_services() {
    if [[ $systemd == no ]]; then
        _f Services Info "" "systemd is not running on this server, so failed units were not checked"
        return
    fi
    local u unit load active sub desc count=0
    for u in "${failed[@]}"; do
        IFS=$'\x1f' read -r unit load active sub desc <<<"${u//$'\t'/$'\x1f'}"
        lsa_service_excluded "$unit" && continue
        count=$((count + 1))
        _f Services Fail "$unit" "${desc:-$unit}: load $load, active $active, sub $sub"
    done
    ((count == 0)) && _f Services Pass "" "No failed systemd units"
}

_lsa_eval_disk() {
    local d mount fstype size avail t status
    local -A ifree=()
    local i itotal ifr
    for i in "${inode[@]}"; do
        IFS=$'\x1f' read -r mount itotal ifr <<<"${i//$'\t'/$'\x1f'}"
        ifree[$mount]="$itotal $ifr"
    done
    for d in "${disk[@]}"; do
        IFS=$'\x1f' read -r mount fstype size avail <<<"${d//$'\t'/$'\x1f'}"
        ((size > 0)) || continue
        t=$((avail * 1000 / size))
        status=Pass
        if ((t < LSA_DISK_CRIT * 10)); then status=Fail; elif ((t < LSA_DISK_WARN * 10)); then status=Warning; fi
        local detail
        detail="$(lsa_size "$avail") free of $(lsa_size "$size") ($(lsa_tenths "$t")%)"
        local it=""
        if [[ -n ${ifree[$mount]:-} ]]; then
            read -r itotal ifr <<<"${ifree[$mount]}"
            it=$((ifr * 1000 / itotal))
            detail+=", inodes $(lsa_tenths "$it")% free"
        fi
        _f Disk "$status" "$mount" "$detail, $fstype" "$(lsa_tenths "$t")"
        if [[ -n $it ]]; then
            status=""
            if ((it < LSA_INODE_CRIT * 10)); then status=Fail; elif ((it < LSA_INODE_WARN * 10)); then status=Warning; fi
            [[ -n $status ]] && _f Disk "$status" "$mount inodes" \
                "$(lsa_thousands "$ifr") inodes free of $(lsa_thousands "$itotal") ($(lsa_tenths "$it")%). Many small files can fill a disk that still shows free space" \
                "$(lsa_tenths "$it")"
        fi
    done
    ((${#disk[@]})) || [[ -n ${errored[disk]:-} ]] || _f Disk Info "" "No local file systems reported by df"
}

_lsa_eval_reboot() {
    local needed reason
    IFS=$'\x1f' read -r needed reason <<<"${reboot//$'\t'/$'\x1f'}"
    case $needed in
        1) _f Reboot Warning "" "Reboot required: $reason" ;;
        0) _f Reboot Pass "" "No reboot required ($reason)" ;;
        *) _f Reboot Info "" "Could not tell whether a reboot is required: ${reason:-no data}" ;;
    esac
}

_lsa_eval_updates() {
    if [[ $pkgmgr == none || -z $pkgmgr ]]; then
        _f Updates Info "" "No supported package manager found (apt, dnf or yum)"
        return
    fi
    if [[ -n $updates ]]; then
        local n sec names
        IFS=$'\x1f' read -r n sec names <<<"${updates//$'\t'/$'\x1f'}"
        if ((n == 0)); then
            _f Updates Pass "Pending updates" "No updates waiting ($pkgmgr, from the package lists already on the server)" 0
        elif [[ $sec =~ ^[0-9]+$ ]] && ((sec > 0)); then
            _f Updates Fail "Pending updates" "$n update(s) waiting, $sec security: $names" "$n"
        else
            local note=""
            [[ $sec == - ]] && note=" (security status not available)"
            _f Updates Warning "Pending updates" "$n update(s) waiting$note: $names" "$n"
        fi
    fi
    local when pkg
    IFS=$'\x1f' read -r when pkg <<<"${lastpkg//$'\t'/$'\x1f'}"
    if [[ $when =~ ^[0-9]+$ ]]; then
        local age=$(((now - when) / 86400)) status=Pass
        ((age > LSA_UPDATE_WARN_DAYS)) && status=Warning
        _f Updates "$status" "Last package update" "$pkg updated on $(lsa_date "$when") ($age days ago)" "$age"
    elif [[ $pkgmgr == apt ]]; then
        _f Updates Info "Last package update" "No package upgrade found in the current dpkg logs"
    fi
}

_lsa_eval_uptime() {
    if [[ -z $uptime ]]; then
        return
    fi
    local tenths=$(((uptime * 10 + 43200) / 86400)) status=Pass
    ((uptime > LSA_UPTIME_WARN_DAYS * 86400)) && status=Warning
    _f Uptime "$status" "" "$(lsa_duration "$uptime") since boot at $(lsa_date $((now - uptime)) '%Y-%m-%d %H:%M'). ${os:-Unknown OS}, kernel $kernel" "$(lsa_tenths "$tenths")"
}

# Shared by Apache and Tomcat. Prints the finding for one install.
_lsa_version_finding() {
    local check=$1 label=$2 version=$3 minlist=$4 where=$5 min
    if [[ -z $version ]]; then
        _f "$check" Warning "$label" "Version could not be read. $where"
        return
    fi
    min=$(lsa_min_for "$version" "$minlist")
    if [[ -z $min ]]; then
        _f "$check" Info "$label $version" "No minimum set for the ${version%.*} line. $where" "$version"
    elif [[ $(lsa_ver_cmp "$version" "$min") == -1 ]]; then
        _f "$check" Fail "$label $version" "Older than the minimum $min. $where" "$version"
    else
        _f "$check" Pass "$label $version" "At or above the minimum $min. $where" "$version"
    fi
}

_lsa_eval_apache() {
    local a path ver svc state
    for a in "${apache[@]}"; do
        IFS=$'\x1f' read -r path ver svc state <<<"${a//$'\t'/$'\x1f'}"
        local where="$path"
        [[ $state != - ]] && where+=" (service $svc, $state)"
        _lsa_version_finding Apache Apache "$ver" "$LSA_APACHE_MIN" "$where"
    done
    ((${#apache[@]})) || _f Apache Info "" "No Apache HTTP Server found"
}

_lsa_eval_tomcat() {
    local t path ver u name active svc=""
    for u in "${units[@]}"; do
        IFS=$'\x1f' read -r name active <<<"${u//$'\t'/$'\x1f'}"
        svc+="${svc:+, }$name $active"
    done
    for t in "${tomcat[@]}"; do
        IFS=$'\x1f' read -r path ver <<<"${t//$'\t'/$'\x1f'}"
        local where="$path"
        [[ -n $svc ]] && where+=" (units: $svc)"
        _lsa_version_finding Tomcat Tomcat "$ver" "$LSA_TOMCAT_MIN" "$where"
    done
    ((${#tomcat[@]})) || _f Tomcat Info "" "No Tomcat installation found"
}

_lsa_eval_certificates() {
    local c path subject end ok=0 days
    for c in "${certs[@]}"; do
        IFS=$'\x1f' read -r path subject end <<<"${c//$'\t'/$'\x1f'}"
        if ! [[ $end =~ ^[0-9]+$ ]]; then
            _f Certificates Warning "$subject" "Expiry date could not be read. $path"
            continue
        fi
        if ((end <= now)); then
            days=$(((now - end) / 86400))
            _f Certificates Fail "$subject" "Expired on $(lsa_date "$end") ($days days ago). $path" "-$days"
        else
            days=$(((end - now) / 86400))
            if ((days <= LSA_CERT_WARN_DAYS)); then
                _f Certificates Warning "$subject" "Expires $(lsa_date "$end") ($days days left). $path" "$days"
            else
                ok=$((ok + 1))
            fi
        fi
    done
    if ((ok > 0)); then
        _f Certificates Pass "" "$ok certificate(s) valid for more than $LSA_CERT_WARN_DAYS days" "$ok"
    elif ((${#certs[@]} == 0)); then
        _f Certificates Info "" "No server certificates found in the searched folders"
    fi
}

_lsa_eval_jobs() {
    local j pid age cmd count=0
    local limit=$((LSA_JOB_WARN_MINUTES * 60)) locklimit=$((LSA_LOCK_WARN_MINUTES * 60))
    for j in "${jobs[@]}"; do
        IFS=$'\x1f' read -r pid age cmd <<<"${j//$'\t'/$'\x1f'}"
        ((age > limit)) || continue
        count=$((count + 1))
        _f Jobs Warning "cron job pid $pid" "Running for $(lsa_duration "$age"): $cmd" "$((age / 60))"
    done
    for j in "${dstate[@]}"; do
        IFS=$'\x1f' read -r pid age cmd <<<"${j//$'\t'/$'\x1f'}"
        ((age > limit)) || continue
        count=$((count + 1))
        _f Jobs Warning "pid $pid in D state" "Uninterruptible sleep, so it cannot be killed until its I/O returns (often a hung NFS or disk). Running for $(lsa_duration "$age"): $cmd" "$((age / 60))"
    done
    local l path mtime lpid running lage
    for l in "${locks[@]}"; do
        IFS=$'\x1f' read -r path mtime lpid running <<<"${l//$'\t'/$'\x1f'}"
        lage=$((now - mtime))
        ((lage > locklimit)) || continue
        [[ $running == - ]] || count=$((count + 1))
        if [[ $running == 0 ]]; then
            _f Jobs Fail "$path" "Stale lock file: $(lsa_duration "$lage") old and its owner pid $lpid is no longer running. Jobs that wait for this lock will not start" "$((lage / 60))"
        elif [[ $running == 1 ]]; then
            _f Jobs Warning "$path" "Lock file $(lsa_duration "$lage") old, held by pid $lpid which is still running" "$((lage / 60))"
        else
            _f Jobs Info "$path" "Lock file $(lsa_duration "$lage") old with no pid inside, so it is not clear whether a job still holds it" "$((lage / 60))"
        fi
    done
    if ((count == 0)) && [[ -z ${errored[jobs]:-} ]]; then
        _f Jobs Pass "" "No cron jobs running longer than $LSA_JOB_WARN_MINUTES minutes and no stale lock files"
    fi
}
