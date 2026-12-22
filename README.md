<h1 align="center">🦉 OPromX</h1>

<p align="center"><b>Prometheus Monitoring-Stack Configuration Auditor</b><br/>
Prometheus · Alertmanager · Pushgateway · node_exporter · blackbox_exporter · web-config · flags</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-Audit-0a0a0a?style=flat-square&labelColor=b30000" alt="Category Audit"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OPromX/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Offline by design — OPromX only reads files, never modifies them and makes no network connections. Audit only systems you own or are authorised to assess. Unauthorised use is illegal.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · standard library only — no dependencies, no PyYAML.

OPromX is an **offline, read-only** security auditor for the whole Prometheus
monitoring stack. It parses **prometheus.yml**, exporter-toolkit **web-config.yml**,
**alertmanager.yml**, **blackbox.yml** and component **flags** (systemd
`ExecStart`, `/etc/default` files, or pasted command lines) with its own
stdlib **YAML-subset parser** that tracks per-key line numbers. It flags admin
and lifecycle APIs, `0.0.0.0` listeners without auth, missing/weak **TLS**,
non-bcrypt basic-auth, **inline secrets** (always masked), plain-`http://`
remote_write and webhooks, unencrypted cluster gossip, world-writable textfile
directories, **blackbox SSRF** and loose file permissions. Every finding carries
a **CWE** and **MITRE ATT&CK** mapping; each target is scored and graded **A+…F**,
and reports export to **TXT / MD / JSON / CSV / SARIF**.

## 💭 Why I built this

The Prometheus stack is security-relevant plumbing that almost nobody audits:
an open admin API can wipe your metrics, an unauthenticated blackbox exporter is
an SSRF proxy into your cloud metadata, and inline webhook tokens leak straight
out of a config backup. I wanted one dependency-free tool that understands every
file in the stack — including systemd units and command-line flags — reasons
about listeners, TLS and secrets the way the components actually do, and produces
CI-friendly SARIF with real CWE/ATT&CK context.

## ✨ Features

- Audits **prometheus.yml**, **web-config.yml**, **alertmanager.yml**, **blackbox.yml** and **component flags**
- Own **stdlib YAML-subset parser** (anchors, aliases, merge keys, flow, block scalars, per-key line numbers)
- Checks admin/lifecycle APIs, exposure, TLS, bcrypt, inline secrets, remote_write/webhooks, gossip, SSRF, permissions
- **CWE + MITRE ATT&CK** on every rule; **A+…F** scoring and grading
- Follows `--config.file` / `--web.config.file` references across files
- Offline **discovery** of a host or a mounted image/backup (`--root`)
- Export **TXT / MD / JSON / CSV / SARIF**; `--fail-on` for CI gating
- **Hardened templates**, a `--demo` self-test and secret masking
- Interactive menu TUI and a non-interactive CLI

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: nothing else needed
- From source: Python 3.8+, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/OPromX.git
cd OPromX
pip install .        # stdlib only, no dependencies
# or: python3 -m opromx
```

## 🚀 Usage

```bash
OPromX                                              # interactive menu
OPromX /etc/prometheus                              # auto-detect every config under a dir
OPromX --prometheus /etc/prometheus/prometheus.yml  # audit one file
OPromX --flags /etc/systemd/system/node_exporter.service
OPromX --root /mnt/image --sarif -o opromx.sarif --fail-on high
OPromX --scan                                       # discover configs on this host
OPromX --list-rules --format md
OPromX --explain OPX-001
OPromX --template web > web.yml
OPromX --demo                                       # self-test
```

## 🗂️ Project layout

A Python package (`opromx/`): `identity_constants`, `colour_design_system`,
`ui_primitives`, `config`, `finding_model`, `rule_catalogue`, `shared_knowledge`,
`path_helpers`, `yaml_parser`, `flag_parser`, `value_helpers`, `document_model`,
`shared_checks`, the per-component checks (`prometheus_checks`, `web_checks`,
`alertmanager_checks`, `blackbox_checks`, `flag_checks`), `discovery`, `safe_run`,
`orchestration`, `rendering`, `exports`, `save_clipboard`, `hardened_templates`,
`demo_selftest`, `interactive_modules`, `menu`, `cli_non_interactive` and
`entry_point`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OPromX/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
