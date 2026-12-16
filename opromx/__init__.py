# OPromX — Prometheus Monitoring-Stack Configuration Auditor
# Offline, read-only auditor for the Prometheus stack: prometheus.yml,
# web-config.yml, alertmanager.yml, blackbox.yml and component flags (systemd
# ExecStart, /etc/default, pasted command lines). Ships a stdlib YAML-subset
# parser with per-key line numbers, checks admin/lifecycle APIs, 0.0.0.0
# listeners, TLS, bcrypt, inline secrets (masked), http remote_write/webhooks,
# unencrypted gossip, textfile dirs, blackbox SSRF and file permissions, scores
# A+…F with CWE + MITRE ATT&CK on every rule, and exports TXT/MD/JSON/CSV/SARIF.
# Interactive menu plus a non-interactive CLI, --demo self-test and --fail-on.

__version__ = "1.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
