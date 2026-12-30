# linux-server-audit

[![CI](https://github.com/lv0908/linux-server-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/lv0908/linux-server-audit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

`linux-server-audit` is a Bash tool that checks the health and patch state of
Linux servers over SSH and writes the results to the console, CSV, JSON or an
HTML report. It only reads: nothing on the servers is installed or changed.

It is the Linux companion to
[windows-server-audit](https://github.com/lv0908/windows-server-audit), with
the same statuses and report layout.

It checks:

| Check | What it looks at | Status rules (defaults) |
|---|---|---|
| `services` | Failed systemd units (`systemctl list-units --state=failed`) | Fail for each one. Patterns can be excluded |
| `disk` | Free space and free inodes on every local file system (`df`) | Warning below 20% free, Fail below 10%. Same for inodes |
| `reboot` | `/run/reboot-required` (Debian, Ubuntu), `needs-restarting -r` or the running kernel against the newest installed one (RHEL family) | Warning when a reboot is needed |
| `updates` | Pending updates from `apt-get -s` (a simulation) or `dnf`/`yum check-update -C` (cache only), security updates, date of the last package update | Fail when security updates wait, Warning for other updates. Warning when the last update is older than 35 days |
| `uptime` | Time since boot, OS name and kernel | Warning after 90 days |
| `apache` | Apache HTTP Server binaries on PATH and in common folders, version from `httpd -v`, service state | Fail when older than the minimum you set for that line (2.4), Info when no minimum is set |
| `tomcat` | Tomcat installs found by `lib/catalina.jar`, version from `RELEASE-NOTES` or the jar, `tomcat*` units | Fail when older than the minimum you set for that line (9.0, 10.1, 11.0) |
| `certificates` | `.pem`, `.crt` and `.cer` files in common certificate folders. CA certificates and key files are skipped | Fail when expired, Warning within 30 days |
| `jobs` | Cron jobs still running, processes stuck in D state (uninterruptible, cannot be killed), lock files and whether the pid inside still runs | Warning for jobs and D-state processes older than 120 minutes. Fail for a lock file older than 120 minutes whose owner pid is gone |

Every threshold is an option.

## Requirements

- On the machine that runs the audit: bash 4.3 or later, `ssh`, and the usual
  tools (`awk`, `sort`, `grep`, `mktemp`). Linux and macOS (with a newer bash
  from Homebrew) both work.
- On each server: bash 4.0 or later and GNU coreutils, which covers RHEL/Rocky/
  Alma 7 to 9, Debian, Ubuntu and Amazon Linux. Nothing has to be installed.
- SSH key login (`BatchMode` is used, so password prompts fail fast instead of
  hanging). A normal user is enough for most checks. Use `--sudo` (with
  passwordless sudo) if some certificate or lock folders are only readable by
  root.

## Quick start

```bash
git clone https://github.com/lv0908/linux-server-audit.git
cd linux-server-audit

# Audit this machine
bin/linux-server-audit

# Audit several servers and save an HTML report
bin/linux-server-audit web01 app01 auditor@db01 --output audit.html
```

Read the server list from a file (one host per line, `#` starts a comment):

```bash
bin/linux-server-audit --hosts-file examples/hosts.txt --output audit.csv
```

Show only what needs attention:

```bash
bin/linux-server-audit --hosts-file examples/hosts.txt --only-problems
```

Check Apache and Tomcat against the versions you consider patched:

```bash
bin/linux-server-audit web01 app01 --check apache,tomcat \
    --apache-min 2.4.62 \
    --tomcat-min 9.0.98,10.1.34,11.0.2
```

`examples/weekly-audit.sh` puts these together for cron: it reads a hosts
file, audits every server and writes a dated HTML and CSV report.

## Sample output

From `tools/make-sample.sh`, which runs the real evaluation code on made-up
server data in `tests/fixtures/raw`:

```text
Host  Check        Status  Item                        Detail
----  -----        ------  ----                        ------
web01 Services     Pass                                No failed systemd units
web01 Disk         Pass    /                           13.8 GB free of 39.2 GB (35.2%), inodes 91.5% free, ext4
web01 Disk         Fail    /var                        7.0 GB free of 97.9 GB (7.0%), inodes 5.2% free, ext4
web01 Disk         Fail    /var inodes                 347,212 inodes free of 6,553,600 (5.2%). Many small files can fill a disk that still shows free space
web01 Reboot       Warning                             Reboot required: reboot-required flag set by linux-image-6.8.0-51-generic
web01 Updates      Fail    Pending updates             3 update(s) waiting, 2 security: libssl3t64, openssl, linux-image-generic
web01 Updates      Pass    Last package update         tzdata updated on 2026-12-11 (19 days ago)
web01 Apache       Fail    Apache 2.4.58               Older than the minimum 2.4.62. /usr/sbin/apache2 (service apache2, active)
web01 Certificates Warning CN=web01.example.com        Expires 2027-01-11 (12 days left). /etc/letsencrypt/live/web01.example.com/cert.pem
app01 Services     Fail    tomcat.service              Apache Tomcat Web Application Container: load loaded, active failed, sub failed
app01 Reboot       Warning                             Reboot required: needs-restarting -r reports updated core packages
app01 Uptime       Warning                             104.5 days since boot at 2026-09-17 00:00. Rocky Linux 9.5 (Blue Onyx), kernel 5.14.0-503.14.1.el9_5.x86_64
app01 Tomcat       Fail    Tomcat 9.0.85               Older than the minimum 9.0.98. /opt/tomcat (units: tomcat.service failed)
app01 Certificates Fail    CN=app01.example.com        Expired on 2026-12-26 (4 days ago). /etc/pki/tls/certs/app01.example.com.crt
app01 Jobs         Warning cron job pid 48213          Running for 9.3 hours: /bin/sh -c /usr/local/bin/sync-reports.sh
app01 Jobs         Warning pid 48230 in D state        Uninterruptible sleep, so it cannot be killed until its I/O returns (often a hung NFS or disk). Running for 9.3 hours: rsync -a /data/reports/ /mnt/archive/reports/
app01 Jobs         Fail    /tmp/nightly-export.lock    Stale lock file: 3.0 days old and its owner pid 31877 is no longer running. Jobs that wait for this lock will not start
db01  Connection   Error                               ssh: connect to host db01 port 22: Connection timed out
```

The full output is in [docs/sample-output.txt](docs/sample-output.txt) and the
HTML version is [docs/sample-report.html](docs/sample-report.html). The HTML
report has a summary table with the count of each status per server, then each
server's findings with the worst first.

Each CI run also audits the GitHub Actions runner for real, directly and over
SSH to localhost, and keeps the HTML and JSON reports as the `runner-audit`
build artifact.

## Output

Each finding has these fields (the CSV columns and JSON keys):

| Field | Example |
|---|---|
| `Host` | `app01`, as given on the command line |
| `Check` | `Disk`, `Services`, ... or `Connection` when the server could not be reached |
| `Status` | `Pass`, `Warning`, `Fail`, `Info`, `Error` |
| `Item` | a mount point, a unit name, a certificate subject, a lock file |
| `Detail` | Plain text explanation |
| `Value` | The number or version behind the status (free %, days, version) |
| `CollectedAt` | Time the data was read on the server, UTC |

A server that cannot be reached gives one `Connection` / `Error` finding and
the rest of the audit carries on. A check that fails on a server (for example
`df` timing out on a hung network mount) gives an `Error` finding for that
check only. A check whose tool is missing on the server (no `openssl` or `ps`
in a minimal container, for example) gives an `Info` finding instead.

`--output FILE` picks the format from the extension (`.csv`, `.json`,
`.html`) and can be repeated. `--format` sets what goes to stdout.

The exit code is 0 when nothing failed, 1 when any finding is `Fail` or
`Error`, and 2 for a usage error. `--fail-on warning` also counts warnings,
`--fail-on never` always exits 0.

## Options

| Option | Default | Notes |
|---|---|---|
| `host ...` | this machine | `user@host` works. No host means a local audit without SSH |
| `-f`, `--hosts-file` | | One host per line, `#` comments. `-` reads stdin |
| `--local` | off | Audit this machine as well as the hosts given |
| `-j`, `--jobs` | 8 | Servers audited at the same time |
| `-u`, `-i`, `-p`, `-o` | | SSH user, key, port and extra `-o` options (repeatable) |
| `--sudo` | off | Runs the collector with `sudo -n` |
| `--connect-timeout` / `--timeout` | 10 / 300 | Seconds, per server |
| `-c`, `--check` | all | Comma list of `services`, `disk`, `reboot`, `updates`, `uptime`, `apache`, `tomcat`, `certificates`, `jobs` |
| `--disk-warn` / `--disk-crit` | 20 / 10 | Percent free |
| `--inode-warn` / `--inode-crit` | 20 / 10 | Percent free |
| `--update-warn-days` | 35 | Age of the last package update |
| `--uptime-warn-days` | 90 | |
| `--cert-warn-days` | 30 | |
| `--job-warn-minutes` | 120 | Cron jobs and D-state processes |
| `--lock-warn-minutes` | 120 | Lock files |
| `--apache-min` | none | One per line, for example `2.4.62` |
| `--tomcat-min` | none | One per line, for example `9.0.98,10.1.34` |
| `--exclude-service` | none | Glob of failed units to ignore, repeatable |
| `--apache-path` | `/usr:/usr/local:/usr/local/apache2:/opt/apache2:/opt/httpd` | Searched for `bin/httpd`, `sbin/httpd`, `sbin/apache2` |
| `--tomcat-path` | `/opt:/usr/share:/usr/local:/srv` | Searched four levels deep for `lib/catalina.jar` |
| `--cert-path` | `/etc/letsencrypt/live`, `/etc/pki/tls/certs`, `/etc/ssl/localcerts`, `/etc/apache2/ssl`, `/etc/httpd/ssl`, `/etc/nginx/ssl` | Colon list |
| `--lock-path` | `/run/lock:/var/lock:/tmp:/var/tmp` | `*.lock`, `*.lck`, `LCK..*`, two levels deep. `/run/lock/subsys` is skipped |
| `--only-problems` | off | Show only Fail, Error and Warning |
| `--save-raw DIR` / `--from-raw FILE` | | Keep the raw collector output, or evaluate saved output later |

Full help: `bin/linux-server-audit --help`.

## How it works

The tool has three parts:

- **Collector** (`lib/collect.sh`) runs on the server. The CLI sends it over
  SSH as `bash -s` each time, so the servers need nothing installed. It prints
  raw data only, one tab-separated record per line, and ends with `END` so a
  cut-off connection is noticed.
- **Evaluation** (`lib/evaluate.sh`) runs on your machine and turns the raw
  data into findings using the thresholds you passed. Changing a threshold
  never changes what runs on the servers.
- **Reports** (`lib/report.sh`) write the console table, CSV, JSON and HTML.

Each check runs in its own subshell, so one failing check cannot stop the
others. Slow commands (`df`, `httpd -v`) run under `timeout`.

### Read-only by design

`tests/readonly.bats` keeps the collector read-only in two ways:

- It reads the collector source and fails on any command that writes files or
  changes services, packages or processes (`rm`, `kill`, `systemctl restart`,
  `dnf install`, output redirection to files, `sed -i` and so on).
- It runs the collector against a fake server where the only commands on PATH
  are logging wrappers. Every call is checked against an allow list
  (`systemctl list-units` and `is-active`, `apt-get -s`, `dnf -q -C
  check-update`, `openssl x509`, `find` without `-delete` or `-exec`, ...),
  any other command is reported as not found, and the test fails if a single
  file in the fake system, the home folder or the temp folder changed.

Package checks use what is already on the server: `apt-get -s` is a
simulation and `dnf`/`yum -C` read the cached metadata, so nothing is
downloaded. The age of that cache depends on the server's own refresh timer.

## Development

```bash
sudo apt-get install bats shellcheck   # or brew install bats-core shellcheck

bats tests
shellcheck -x bin/linux-server-audit lib/*.sh tools/*.sh examples/*.sh tests/*.bats tests/helpers/common.bash
tools/make-sample.sh                   # rebuilds docs/sample-*
```

The tests use fake commands and a fake file system (`LSA_ROOT`), so they run
the same on any Linux machine without root.

CI runs on every push and pull request:

- shellcheck on all scripts and tests
- the bats suite on Ubuntu
- a real audit of the runner, directly and over SSH to localhost, kept as a
  build artifact
- the collector inside Rocky Linux 9, Debian 12 and CentOS 7 (bash 4.2)
  containers, with the output evaluated by the CLI

## Licence

MIT. See [LICENSE](LICENSE).
