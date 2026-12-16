from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import json
import os
import shutil
import tempfile

from .config import CONFIG
from .discovery import classify_path
from .exports import EXPORTERS
from .finding_model import KINDS
from .hardened_templates import HARDENED_TEMPLATES, _UNIT_TEMPLATES, unit_template
from .orchestration import audit_targets
from .path_helpers import Ctx
from .rendering import render_result
from .rule_catalogue import RULES
from .ui_primitives import err, info, ok, print_header, section
from .value_helpers import mask_secret

# ═══════════════════════════════════════════════════════════════
# Demo / self-test
# ═══════════════════════════════════════════════════════════════


_DEMO_SECRETS: List[str] = [
    "Sup3rS3cretScrape!", "eyJhbGciOiJIUzI1NiJ9.demo-bearer-token-0123456789", "oauth-client-secret-9f8e7d6c5b",
    "s3cretUrlPassw0rd", "admin123plain", "Smtp-Passw0rd-Demo", "XXXXdemoSlackHookTokenXXXX",
    "pd-routing-key-0123456789abcdef", "og-api-key-0123456789abcdef", "123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11",
    "whtoken0123456789abcdef", "bb-module-password-42", "EnvPassw0rdLeak99", "rw-sigv4-secret-key-ABCDEFG",
]

_DEMO_FILES: Dict[str, Tuple[int, str]] = {
    "prometheus.yml": (0o666, """# OPromX demo — deliberately insecure prometheus.yml
global: {scrape_interval: 1s, evaluation_interval: 15s}
rule_files: ['@D@/rules-ww/*.yml']
alerting:
  alertmanagers:
    - static_configs: [{targets: ['10.0.0.7:9093']}]
scrape_configs:
  - job_name: node
    honor_labels: true
    basic_auth:
      username: scraper
      password: "Sup3rS3cretScrape!"
    static_configs:
      - targets: ['10.0.0.5:9100',
                  '10.0.0.6:9100']
  - job_name: api
    scheme: https
    bearer_token: eyJhbGciOiJIUzI1NiJ9.demo-bearer-token-0123456789
    tls_config: {insecure_skip_verify: true, min_version: TLS10}
    static_configs: [{targets: ['api.internal:443']}]
  - job_name: cloud
    scheme: https
    oauth2: {client_id: prometheus, client_secret: oauth-client-secret-9f8e7d6c5b, token_url: 'http://idp.example.com/token'}
    static_configs: [{targets: ['169.254.169.254:80']}]
  - job_name: legacy
    static_configs: [{targets: ['http://monitor:s3cretUrlPassw0rd@10.0.0.20:8080']}]
  - job_name: files
    file_sd_configs: [{files: ['@D@/targets-ww/*.json']}]
  - job_name: k8s
    kubernetes_sd_configs: [{role: pod, api_server: 'http://10.0.0.1:8080'}]
  - job_name: typo
    scheme: https
    tls_config:
      insecure_skip_verfy: false
    static_configs: [{targets: ['10.0.0.40:9100']}]
remote_write:
  - url: http://10.0.0.9:9201/api/v1/write
  - url: https://aps-workspaces.example.com/api/v1/remote_write
    sigv4: {region: eu-west-1, access_key: AKIADEMO, secret_key: rw-sigv4-secret-key-ABCDEFG}
remote_read:
  - url: http://10.0.0.9:9201/api/v1/read
"""),
    "web.yml": (0o644, """# OPromX demo — plaintext / weak passwords and no TLS
basic_auth_users:
  admin: admin123plain
  grafana: "@WEAKHASH@"
"""),
    "web-tls.yml": (0o640, """# OPromX demo — weak TLS, no authentication
tls_server_config:
  cert_file: @D@/tls/missing.crt
  key_file: @D@/tls/loose.key
  min_version: TLS10
  cipher_suites: [TLS_RSA_WITH_RC4_128_SHA, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256]
  client_auth_type: RequestClientCert
"""),
    "alertmanager.yml": (0o644, """# OPromX demo — deliberately insecure alertmanager.yml
global:
  smtp_smarthost: mail.example.com:25
  smtp_auth_username: alerts@example.com
  smtp_auth_password: Smtp-Passw0rd-Demo
  smtp_require_tls: false
  slack_api_url: https://hooks.slack.com/services/T0DEMO/B0DEMO/XXXXdemoSlackHookTokenXXXX
templates: ['@D@/am-tmpl-ww/*.tmpl']
route: {receiver: blackhole, routes: [{matchers: ['severity="critical"'], receiver: pager}]}
receivers:
  - name: blackhole
  - name: pager
    pagerduty_configs: [{routing_key: pd-routing-key-0123456789abcdef}]
    opsgenie_configs: [{api_key: og-api-key-0123456789abcdef}]
    telegram_configs: [{bot_token: "123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11", chat_id: 42}]
    webhook_configs:
      - url: http://10.0.0.8:5001/alert?token=whtoken0123456789abcdef
        http_config: {tls_config: {insecure_skip_verify: true}}
      - url: http://169.254.169.254/latest/meta-data/
    email_configs: [{to: ops@example.com, require_tls: false}]
"""),
    "blackbox.yml": (0o644, """# OPromX demo — blackbox modules enabling SSRF with credentials
modules:
  http_2xx:
    prober: http
    http:
      basic_auth: {username: probe, password: bb-module-password-42}
      tls_config: {insecure_skip_verify: true}
  redis_banner:
    prober: tcp
    tcp:
      query_response:
        - send: "INFO"
        - expect: "redis_version"
"""),
    "units/prometheus.service": (0o644, """[Unit]
Description=Prometheus (demo — insecure)
[Service]
User=root
Environment=BASIC_AUTH_PASSWORD=EnvPassw0rdLeak99
ExecStart=/usr/local/bin/prometheus --config.file=@D@/prometheus.yml \\
  --web.listen-address=0.0.0.0:9090 --web.enable-admin-api --web.enable-lifecycle \\
  --web.enable-remote-write-receiver --web.cors.origin=".*" --web.external-url=http://prometheus.example.com/ \\
  --storage.tsdb.path=@D@/tsdb-ww --storage.tsdb.retention.time=5y --log.level=debug
"""),
    "units/alertmanager.service": (0o644, """[Service]
ExecStart=/usr/local/bin/alertmanager --config.file=@D@/alertmanager.yml \\
  --cluster.peer=10.0.0.2:9094 --cluster.peer=10.0.0.3:9094 --web.external-url=http://alerts.example.com
"""),
    "units/alertmanager-solo.service": (0o644, """[Service]
User=alertmanager
ExecStart=/usr/local/bin/alertmanager --web.listen-address=127.0.0.1:9093
"""),
    "units/pushgateway.service": (0o644, """[Service]
User=pushgateway
ExecStart=/usr/local/bin/pushgateway --web.enable-admin-api --web.enable-lifecycle \\
  --persistence.file=@D@/pgw-ww/metrics.db
"""),
    "units/node_exporter.service": (0o644, """[Service]
User=root
ExecStart=/usr/bin/node_exporter --collector.textfile.directory=@D@/textfile-ww \\
  --collector.systemd --collector.processes --collector.wifi --collector.perf
"""),
    "units/blackbox_exporter.service": (0o644, """[Service]
User=blackbox
ExecStart=/usr/local/bin/blackbox_exporter --config.file=@D@/blackbox.yml
"""),
}

_DEMO_CMD_TEXT = "node_exporter --web.listen-address=:9100 --web.config.file=/nonexistent/opromx/web.yml"

_DEMO_EXPECT: Dict[str, str] = {
    "prometheus.yml": "040 041 042 043 044 045 047 048 049 050 051 052 054 055 059 024 120 122",
    "web.yml": "020 022 023",
    "web-tls.yml": "021 024 025 026 027 028",
    "alertmanager.yml": "070 071 072 073 075 042",
    "blackbox.yml": "111 112 114 040",
    "prometheus.service": "001 002 003 005 007 008 009 011 130 131 132",
    "alertmanager.service": "080 082 007 130",
    "alertmanager-solo.service": "081 135",
    "pushgateway.service": "090 091 002",
    "node_exporter.service": "100 101 102 103",
    "blackbox_exporter.service": "110",
    "cmd": "134",
}

_DEMO_GRADE_EF: Tuple[str, ...] = ("prometheus.yml", "prometheus.service", "alertmanager.yml", "web.yml")

def _fake_bcrypt(cost: int) -> str:
    alpha = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    return "$2y$" + str(cost).zfill(2) + "$" + "".join(alpha[b % 64] for b in os.urandom(53))

def _demo_write(p: Path, text: str, mode: int) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    os.chmod(p, mode)
    return p

def _demo_check(rep: Optional[Dict[str, Any]], expect: str, missed: List[str]) -> None:
    if rep is None:
        err("report missing"); missed.append("report")
        return
    got = {f["rule"] for f in rep["findings"]}
    for rid in ["OPX-" + x for x in expect.split()]:
        if rid in got:
            ok(rid + "  detected — " + RULES[rid]["title"])
        else:
            err(rid + "  MISSED   — " + RULES[rid]["title"])
            missed.append(rid)

def _hard_text(t: str, base: Path) -> str:
    for a, b in (("/etc/prometheus", "etc"), ("/etc/alertmanager", "etc-am"), ("/etc/blackbox", "etc-bb"),
                 ("/var/lib/prometheus", "data"), ("/var/lib/pushgateway", "pgw"), ("/var/lib/node_exporter", "node")):
        t = t.replace(a, str(base / b))
    return t

def _demo_build(tmp: Path) -> Dict[str, Dict[str, Path]]:
    w, h = tmp / "weak", tmp / "hard"
    for dname in ("rules-ww", "targets-ww", "am-tmpl-ww", "tsdb-ww", "pgw-ww", "textfile-ww"):
        (w / dname).mkdir(parents=True)
        os.chmod(w / dname, 0o777)
    _demo_write(w / "tls" / "loose.key", "-----BEGIN PRIVATE KEY\x2d----\nDEMO\n-----END PRIVATE KEY\x2d----\n", 0o644)
    weak_hash = _fake_bcrypt(4)
    _DEMO_SECRETS.append(weak_hash)
    weak = {Path(n).name: _demo_write(w / n, t.replace("@D@", str(w)).replace("@WEAKHASH@", weak_hash), m)
            for n, (m, t) in _DEMO_FILES.items()}
    # hardened — the shipped templates, re-rooted into the temp dir
    for dname in ("etc/rules", "etc/targets", "etc-am/templates", "etc-bb", "node/textfile"):
        (h / dname).mkdir(parents=True, mode=0o755)
    for dname in ("etc/secrets", "etc/tls", "etc-am/secrets", "etc-am/tls", "data", "pgw"):
        (h / dname).mkdir(parents=True, mode=0o750)
    for fn in ("etc/tls/ca.crt", "etc/tls/server.crt", "etc-am/tls/ca.crt"):
        _demo_write(h / fn, "-----BEGIN CERTIFICATE-----\nDEMO\n-----END CERTIFICATE-----\n", 0o644)
    for fn in ("etc/tls/server.key", "etc/secrets/alertmanager.pass", "etc/secrets/node.pass",
               "etc/secrets/remote-write.token", "etc-am/secrets/smtp.pass", "etc-am/secrets/slack.url",
               "etc-am/secrets/pagerduty.key", "etc-am/secrets/webhook.url", "etc-am/secrets/webhook.token"):
        _demo_write(h / fn, "demo-secret\n", 0o600)
    web_t = HARDENED_TEMPLATES["web"][1].replace("@HASH1@", _fake_bcrypt(12)).replace("@HASH2@", _fake_bcrypt(12))
    hard = {}
    for name, rel, text in (("prometheus.yml", "etc/prometheus.yml", HARDENED_TEMPLATES["prometheus"][1]),
                            ("web.yml", "etc/web.yml", web_t),
                            ("alertmanager.yml", "etc-am/alertmanager.yml", HARDENED_TEMPLATES["alertmanager"][1]),
                            ("blackbox.yml", "etc-bb/blackbox.yml", HARDENED_TEMPLATES["blackbox"][1]),
                            ("prometheus.service", "units/prometheus.service", HARDENED_TEMPLATES["units"][1])):
        hard[name] = _demo_write(h / rel, _hard_text(text, h), 0o640)
    for name in _UNIT_TEMPLATES:
        hard[name + ".service"] = _demo_write(h / "units" / (name + ".service"),
                                              _hard_text(unit_template(name), h), 0o644)
    return {"weak": weak, "hard": hard}

def _kind_of(name: str, p: Path) -> str:
    return "flags" if name.endswith(".service") else (classify_path(p) or "prometheus")

def run_demo(verbose: bool = True) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="opromx-demo-"))
    rc = 0
    n_secrets = len(_DEMO_SECRETS)
    saved = (CONFIG.get("check_perms"), CONFIG.get("follow_references"), CONFIG.get("show_secrets"))
    CONFIG["check_perms"], CONFIG["follow_references"], CONFIG["show_secrets"] = True, True, False
    try:
        os.chmod(tmp, 0o700)
        built = _demo_build(tmp)
        ctx = Ctx(None)
        res: Dict[str, Dict[str, Any]] = {}
        for label in ("weak", "hard"):
            tg: Dict[str, List[Path]] = {k: [] for k in KINDS}
            for name, p in built[label].items():
                tg[_kind_of(name, p)].append(p)
            res[label] = audit_targets(tg, ctx, texts=[("cmd", _DEMO_CMD_TEXT)] if label == "weak" else None,
                                       follow=label == "hard")
            if verbose:
                render_result(res[label], verbose=False)
        print_header("Self-test verdict")
        missed: List[str] = []
        by = {(Path(r["path"]).name if r["path"] != "cmd" else "cmd"): r for r in res["weak"]["reports"]}
        section("classification")
        want = {"web.yml": "web", "web-tls.yml": "web", "alertmanager.yml": "alertmanager", "blackbox.yml": "blackbox",
                "prometheus.yml": "prometheus"}
        for name, k in want.items():
            got_k = classify_path(built["weak"][name])
            if got_k == k:
                ok(name.ljust(18) + " → " + k)
            else:
                err(name + " classified as " + str(got_k) + " (expected " + k + ")"); missed.append("class-" + name)
        for key, exp in _DEMO_EXPECT.items():
            section("weak " + key)
            _demo_check(by.get(key), exp, missed)
            r = by.get(key)
            if r and key in _DEMO_GRADE_EF and r["score"]["grade"] not in ("E", "F"):
                err(key + " graded " + r["score"]["grade"] + " (expected E/F)")
                missed.append("grade-" + key)
        section("hardened set (templates)")
        for r in res["hard"]["reports"]:
            bad = [f for f in r["findings"] if f["severity"] in ("critical", "high", "medium")]
            name = Path(r["path"]).name
            for f in bad:
                err("hardened false positive [" + name + "]: " + f["rule"] + " " + f["title"] + " [" + f["evidence"] + "]")
            if bad:
                missed.append("hardened-fp-" + name)
            else:
                ok("hardened " + name.ljust(26) + " no medium/high/critical (grade " + r["score"]["grade"] + ")")
        missed.extend("hardened-kind-" + k for k in KINDS if k not in {r["kind"] for r in res["hard"]["reports"]})
        got_h = {f["rule"] for r in res["hard"]["reports"] for f in r["findings"]}
        for rid in ("OPX-030", "OPX-060", "OPX-078", "OPX-083", "OPX-135"):
            if rid in got_h:
                ok(rid + "  recognised — " + RULES[rid]["title"])
            else:
                err(rid + "  not recognised — " + RULES[rid]["title"]); missed.append(rid + "-pass")
        section("exports & secret masking")
        for fmt, (fn, _ext) in EXPORTERS.items():
            try:
                for label in ("weak", "hard"):
                    txt = fn(res[label])
                    if fmt in ("json", "sarif"):
                        json.loads(txt)
                    leaked = [s for s in _DEMO_SECRETS if s in txt]
                    if leaked:
                        raise ValueError("secret leaked into " + label + " export: " + mask_secret(leaked[0]))
                ok("export " + fmt.upper().ljust(5) + " valid, no secret leakage")
            except Exception as e:
                err("export " + fmt + " failed: " + str(e))
                missed.append("export-" + fmt)
        print()
        if missed:
            err("Self-test FAILED: " + ", ".join(missed))
            rc = 3
        else:
            total = sum(len(v.split()) for v in _DEMO_EXPECT.values())
            ok("Self-test passed — " + str(total) + " expected detections present, hardened set clean.")
    finally:
        CONFIG["check_perms"], CONFIG["follow_references"], CONFIG["show_secrets"] = saved
        del _DEMO_SECRETS[n_secrets:]
        shutil.rmtree(tmp, ignore_errors=True)
        info("Temporary demo files removed: " + str(tmp))
    return rc
