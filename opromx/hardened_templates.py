from __future__ import annotations

from typing import Dict, Optional, Tuple
import re
import textwrap

from .finding_model import CATEGORIES
from .rule_catalogue import RULES

# ═══════════════════════════════════════════════════════════════
# Hardened templates & rule explain
# ═══════════════════════════════════════════════════════════════


HARDENED_TEMPLATES: Dict[str, Tuple[str, str]] = {
    "prometheus": ("prometheus-hardened.yml", """# ── OPromX hardened baseline — prometheus.yml (validate: promtool check config) ──
global:
  scrape_interval: 30s
  evaluation_interval: 30s
  external_labels: {cluster: prod-eu1}
rule_files:
  - /etc/prometheus/rules/*.yml                     # dir 0755 root, files 0644
alerting:
  alertmanagers:
    - scheme: https
      basic_auth: {username: prometheus, password_file: /etc/prometheus/secrets/alertmanager.pass}
      tls_config: {ca_file: /etc/prometheus/tls/ca.crt, min_version: TLS12}
      static_configs:
        - targets: ['alertmanager-1.mon.internal:9093']
scrape_configs:
  - job_name: node
    scheme: https
    sample_limit: 20000
    label_limit: 64
    basic_auth:
      username: scraper
      password_file: /etc/prometheus/secrets/node.pass  # 0600 prometheus
    tls_config:
      ca_file: /etc/prometheus/tls/ca.crt
      min_version: TLS12
    file_sd_configs:
      - files: ['/etc/prometheus/targets/node-*.yml']   # dir 0755 root
  - job_name: blackbox-https
    metrics_path: /probe
    params: {module: [https_2xx]}
    sample_limit: 1000
    static_configs:
      - targets: ['https://www.example.com']
    relabel_configs:
      - {source_labels: [__address__], target_label: __param_target}
      - {target_label: __address__, replacement: '127.0.0.1:9115'}   # blackbox on loopback
remote_write:
  - url: https://metrics-store.mon.internal/api/v1/write
    authorization: {type: Bearer, credentials_file: /etc/prometheus/secrets/remote-write.token}
    tls_config: {ca_file: /etc/prometheus/tls/ca.crt, min_version: TLS12}
"""),
    "web": ("web-config-hardened.yml", """# ── OPromX hardened baseline — web-config.yml for every component (0640 root:prometheus) ──
tls_server_config:
  cert_file: /etc/prometheus/tls/server.crt
  key_file: /etc/prometheus/tls/server.key          # 0600 / 0640
  min_version: TLS12
  # mTLS for scrapers: client_auth_type: RequireAndVerifyClientCert + client_ca_file
http_server_config:
  headers:
    Strict-Transport-Security: max-age=31536000; includeSubDomains
    X-Content-Type-Options: nosniff
    X-Frame-Options: DENY
basic_auth_users:                                   # bcrypt only: htpasswd -nBC 12 "" | tr -d ':\\n'
  grafana: "@HASH1@"
  federation: "@HASH2@"
"""),
    "alertmanager": ("alertmanager-hardened.yml", """# ── OPromX hardened baseline — alertmanager.yml (validate: amtool check-config) ──
global:
  smtp_smarthost: smtp.example.com:587
  smtp_from: alertmanager@example.com
  smtp_auth_username: alertmanager@example.com
  smtp_auth_password_file: /etc/alertmanager/secrets/smtp.pass
  smtp_require_tls: true
  slack_api_url_file: /etc/alertmanager/secrets/slack.url
templates: ['/etc/alertmanager/templates/*.tmpl']
route:
  receiver: oncall
  group_by: [alertname, cluster]
  routes:
    - {matchers: ['severity="critical"'], receiver: pager}
receivers:
  - name: oncall
    slack_configs: [{channel: '#alerts', send_resolved: true}]
    email_configs: [{to: oncall@example.com, require_tls: true}]
  - name: pager
    pagerduty_configs: [{routing_key_file: /etc/alertmanager/secrets/pagerduty.key}]
    webhook_configs:
      - url_file: /etc/alertmanager/secrets/webhook.url
        http_config:
          authorization: {credentials_file: /etc/alertmanager/secrets/webhook.token}
          tls_config: {ca_file: /etc/alertmanager/tls/ca.crt, min_version: TLS12}
"""),
    "blackbox": ("blackbox-hardened.yml", """# ── OPromX hardened baseline — blackbox.yml (run with --web.listen-address=127.0.0.1:9115) ──
modules:
  https_2xx:
    prober: http
    timeout: 5s
    http:
      method: GET
      follow_redirects: false
      fail_if_not_ssl: true
      tls_config: {min_version: TLS12}
  icmp: {prober: icmp, timeout: 5s}
"""),
    "units": ("prometheus-stack-hardened.service", """# ── OPromX hardened baseline — /etc/systemd/system/prometheus.service ──
[Service]
User=prometheus
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/var/lib/prometheus
ExecStart=/usr/local/bin/prometheus --config.file=/etc/prometheus/prometheus.yml \\
  --web.config.file=/etc/prometheus/web.yml --web.listen-address=10.0.0.10:9090 \\
  --web.external-url=https://prometheus.mon.internal/ --storage.tsdb.path=/var/lib/prometheus \\
  --storage.tsdb.retention.time=30d --storage.tsdb.retention.size=200GB
ExecReload=/bin/kill -HUP $MAINPID
"""),
}

_UNIT_HEAD = "[Service]\nUser=@U@\nNoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\n"
_UNIT_TEMPLATES: Dict[str, str] = {
    "alertmanager": "ExecStart=/usr/local/bin/alertmanager --config.file=/etc/alertmanager/alertmanager.yml"
                    " --web.config.file=/etc/prometheus/web.yml --web.listen-address=10.0.0.11:9093"
                    " --web.external-url=https://alertmanager.mon.internal/ --cluster.listen-address=\"\"\n",
    "pushgateway": "ExecStart=/usr/local/bin/pushgateway --web.config.file=/etc/prometheus/web.yml"
                   " --web.listen-address=10.0.0.12:9091 --persistence.file=/var/lib/pushgateway/metrics.db\n",
    "node_exporter": "ExecStart=/usr/local/bin/node_exporter --web.config.file=/etc/prometheus/web.yml"
                     " --web.listen-address=10.0.0.13:9100"
                     " --collector.textfile.directory=/var/lib/node_exporter/textfile\n",
    "blackbox_exporter": "AmbientCapabilities=CAP_NET_RAW\nCapabilityBoundingSet=CAP_NET_RAW\n"
                         "ExecStart=/usr/local/bin/blackbox_exporter --config.file=/etc/blackbox/blackbox.yml"
                         " --web.config.file=/etc/prometheus/web.yml --web.listen-address=127.0.0.1:9115\n",
}

def unit_template(name: str) -> str:
    return _UNIT_HEAD.replace("@U@", name.split("_")[0]) + _UNIT_TEMPLATES[name]

def template_text(which: str) -> str:
    def one(k: str) -> str:
        t = HARDENED_TEMPLATES[k][1]
        if k == "web":
            t = t.replace("@HASH1@", "<bcrypt hash>").replace("@HASH2@", "<bcrypt hash>")
        if k == "units":
            for name in _UNIT_TEMPLATES:
                t += "\n# ── /etc/systemd/system/" + name + ".service ──\n" + unit_template(name)
        return t
    if which in HARDENED_TEMPLATES:
        return one(which)
    return "\n".join(one(k) for k in HARDENED_TEMPLATES)

def explain_rule(rid: str) -> Optional[str]:
    rid = rid.strip().upper()
    if re.fullmatch(r"\d+", rid):
        rid = "OPX-" + rid.zfill(3)
    r = RULES.get(rid)
    if not r:
        return None
    L = [r["id"] + " — " + r["title"],
         "  severity    : " + r["severity"],
         "  category    : " + CATEGORIES.get(r["category"], r["category"]),
         "  component   : " + {"all": "Prometheus stack (any component)", "web": "web-config.yml (all components)",
                               "blackbox": "blackbox_exporter"}.get(r["product"], r["product"]),
         "  CWE         : " + (r["cwe"] or "-"),
         "  ATT&CK      : " + (r["mitre"] or "-"), ""]
    L += ["  " + x for x in textwrap.wrap("Why: " + r["description"], 90)]
    L.append("")
    L += ["  " + x for x in textwrap.wrap("Fix: " + r["remediation"], 90)]
    return "\n".join(L)
