# Changelog

## 0.1.0 - 2026-12-30

First release.

- `linux-server-audit`: read-only audit of one or many Linux servers over SSH,
  or the local machine directly. Checks failed systemd units, disk space and
  inodes, reboot required, pending and security updates (apt, dnf, yum), age
  of the last package update, uptime, Apache and Tomcat versions against a
  minimum, certificate expiry, long-running cron jobs, processes stuck in D
  state and stale lock files.
- Console table, CSV, JSON and a single-file HTML report with a per-server
  summary. Exit code for cron and CI use.
- bats tests for the collector, the evaluation, the reports and the CLI, and
  a test that keeps the code sent to servers read-only.
- GitHub Actions CI: shellcheck, bats, a live audit of the runner (local and
  over SSH) and collector runs on Rocky Linux 9, Debian 12 and CentOS 7.
