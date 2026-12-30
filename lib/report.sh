# shellcheck shell=bash
# report.sh - writes findings as a console table, CSV, JSON or HTML.
#
# Each function reads findings (tab-separated, see evaluate.sh) from the file
# given as $1 and writes to stdout.

LSA_HEADERS=(Host Check Status Item Detail Value CollectedAt)

lsa_status_rank() {
    case $1 in
        Fail) echo 0 ;; Error) echo 1 ;; Warning) echo 2 ;; Info) echo 3 ;; *) echo 4 ;;
    esac
}

lsa_report_console() {
    local file=$1 color=${2:-0}
    local -a rows=()
    local w0=4 w1=5 w2=6 w3=4 host check status item detail line
    while IFS= read -r line; do
        rows+=("$line")
        IFS=$'\x1f' read -r host check status item detail _ <<<"${line//$'\t'/$'\x1f'}"
        ((${#host} > w0)) && w0=${#host}
        ((${#check} > w1)) && w1=${#check}
        ((${#status} > w2)) && w2=${#status}
        ((${#item} > w3)) && w3=${#item}
    done <"$file"
    printf "%-${w0}s %-${w1}s %-${w2}s %-${w3}s %s\n" Host Check Status Item Detail
    printf "%-${w0}s %-${w1}s %-${w2}s %-${w3}s %s\n" ---- ----- ------ ---- ------
    local on off pad
    for line in "${rows[@]}"; do
        IFS=$'\x1f' read -r host check status item detail _ <<<"${line//$'\t'/$'\x1f'}"
        on="" off=""
        if ((color)); then
            case $status in
                Fail) on=$'\e[31m' ;; Error) on=$'\e[35m' ;; Warning) on=$'\e[33m' ;; Pass) on=$'\e[32m' ;;
            esac
            [[ -n $on ]] && off=$'\e[0m'
        fi
        pad=$((w2 - ${#status}))
        printf "%-${w0}s %-${w1}s %s%s%s%*s %-${w3}s %s\n" "$host" "$check" "$on" "$status" "$off" "$pad" "" "$item" "$detail"
    done
}

_lsa_csv_field() {
    local v=${1//\"/\"\"}
    printf '"%s"' "$v"
}

lsa_report_csv() {
    local file=$1 line h i
    local -a f
    for i in "${!LSA_HEADERS[@]}"; do
        ((i)) && printf ','
        printf '%s' "${LSA_HEADERS[i]}"
    done
    printf '\r\n'
    while IFS= read -r line; do
        IFS=$'\x1f' read -r -a f <<<"${line//$'\t'/$'\x1f'}"
        for i in 0 1 2 3 4 5 6; do
            ((i)) && printf ','
            h=${f[i]:-}
            _lsa_csv_field "$h"
        done
        printf '\r\n'
    done <"$file"
}

lsa_json_escape() {
    local s=$1
    s=${s//\\/\\\\}
    s=${s//\"/\\\"}
    s=${s//$'\t'/\\t}
    s=${s//$'\n'/\\n}
    s=${s//$'\r'/\\r}
    # Any other control character is dropped.
    s=$(printf '%s' "$s" | tr -d '\000-\010\013\014\016-\037')
    printf '%s' "$s"
}

lsa_report_json() {
    local file=$1 line first=1 i
    local -a f
    local keys=(host check status item detail value collectedAt)
    printf '['
    while IFS= read -r line; do
        IFS=$'\x1f' read -r -a f <<<"${line//$'\t'/$'\x1f'}"
        ((first)) || printf ','
        first=0
        printf '\n  {'
        for i in 0 1 2 3 4 5 6; do
            ((i)) && printf ', '
            printf '"%s": "%s"' "${keys[i]}" "$(lsa_json_escape "${f[i]:-}")"
        done
        printf '}'
    done <"$file"
    ((first)) && printf ']\n' || printf '\n]\n'
}

lsa_html_escape() {
    local s=$1
    # Replacements are quoted: bash 5.2 treats an unquoted & as the match.
    s=${s//&/"&amp;"}
    s=${s//</"&lt;"}
    s=${s//>/"&gt;"}
    s=${s//\"/"&quot;"}
    printf '%s' "$s"
}

# lsa_report_html FILE [TITLE] [GENERATED]
lsa_report_html() {
    local file=$1 title=${2:-Linux server audit} generated=${3:-}
    [[ -n $generated ]] || generated=$(date -u '+%Y-%m-%d %H:%M UTC')
    local -a hosts=() rows=()
    local -A seen=() count=()
    local line host check status item detail total=0 s
    while IFS= read -r line; do
        IFS=$'\x1f' read -r host check status item detail _ <<<"${line//$'\t'/$'\x1f'}"
        if [[ -z ${seen[$host]:-} ]]; then
            seen[$host]=1
            hosts+=("$host")
        fi
        count["$host|$status"]=$((${count["$host|$status"]:-0} + 1))
        rows+=("$(lsa_status_rank "$status")"$'\t'"$line")
        total=$((total + 1))
    done <"$file"

    cat <<EOF
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>$(lsa_html_escape "$title")</title>
<style>
body { font-family: -apple-system, Segoe UI, Arial, sans-serif; margin: 24px; color: #1f2328; }
h1 { font-size: 22px; margin-bottom: 4px; }
h2 { font-size: 17px; margin-top: 28px; }
p.meta { color: #59636e; margin-top: 0; }
table { border-collapse: collapse; width: 100%; margin-top: 8px; font-size: 13px; }
th, td { border: 1px solid #d1d9e0; padding: 5px 8px; text-align: left; vertical-align: top; }
th { background: #f6f8fa; }
td.n { text-align: right; }
.Fail { background: #ffebe9; color: #82071e; font-weight: 600; }
.Error { background: #fff1e5; color: #953800; font-weight: 600; }
.Warning { background: #fff8c5; color: #7d4e00; }
.Info { color: #59636e; }
.Pass { color: #116329; }
</style>
</head><body>
<h1>$(lsa_html_escape "$title")</h1>
<p class="meta">Generated $(lsa_html_escape "$generated"). ${#hosts[@]} server(s), $total finding(s).</p>
<h2>Summary</h2>
<table><tr><th>Server</th><th>Fail</th><th>Error</th><th>Warning</th><th>Info</th><th>Pass</th></tr>
EOF
    local n cls
    for host in "${hosts[@]}"; do
        printf '<tr><td>%s</td>' "$(lsa_html_escape "$host")"
        for s in Fail Error Warning Info Pass; do
            n=${count["$host|$s"]:-0}
            cls="n"
            ((n > 0)) && cls="n $s"
            printf '<td class="%s">%d</td>' "$cls" "$n"
        done
        printf '</tr>\n'
    done
    printf '</table>\n'

    local r rank h
    for host in "${hosts[@]}"; do
        printf '<h2>%s</h2>\n' "$(lsa_html_escape "$host")"
        printf '<table><tr><th>Status</th><th>Check</th><th>Item</th><th>Detail</th></tr>\n'
        # Worst first, then by check and item. Rows of the same rank keep their order.
        for r in "${rows[@]}"; do
            IFS=$'\x1f' read -r rank h check status item detail _ <<<"${r//$'\t'/$'\x1f'}"
            [[ $h == "$host" ]] || continue
            printf '%s\t%s\t%s\t%s\t%s\n' "$rank" "$check" "$item" "$status" "$detail"
        done | LC_ALL=C sort -t $'\t' -k1,1n -k2,2 -k3,3 -s |
            while IFS= read -r line; do
                IFS=$'\x1f' read -r rank check item status detail <<<"${line//$'\t'/$'\x1f'}"
                printf '<tr><td class="%s">%s</td><td>%s</td><td>%s</td><td>%s</td></tr>\n' \
                    "$status" "$status" "$(lsa_html_escape "$check")" "$(lsa_html_escape "$item")" "$(lsa_html_escape "$detail")"
            done
        printf '</table>\n'
    done
    printf '</body></html>\n'
}
