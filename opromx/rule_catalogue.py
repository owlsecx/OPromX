from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from .finding_model import _SEV_PENALTY

# ═══════════════════════════════════════════════════════════════
# Rule catalogue (CWE + MITRE ATT&CK)
# ═══════════════════════════════════════════════════════════════


def _rule(rid: str, cat: str, sev: str, title: str, cwe: str, mitre: str,
          desc: str, fix: str, prod: str = "all") -> Tuple[str, Dict[str, str]]:
    return rid, {"id": rid, "category": cat, "severity": sev, "title": title,
                 "cwe": cwe, "mitre": mitre, "description": desc, "remediation": fix,
                 "product": prod}

RULES: Dict[str, Dict[str, str]] = dict([
    # ── Prometheus server flags ────────────────────────────────
    _rule('OPX-001', 'api', 'critical', 'Prometheus TSDB admin API enabled (--web.enable-admin-api)', 'CWE-306', 'T1485',
          'The admin API exposes /api/v1/admin/tsdb/delete_series, clean_tombstones and snapshot. Without'
          ' authentication any client reaching the web port can wipe all monitoring history (destroying evidence) or'
          ' snapshot the full TSDB to disk.',
          'Remove --web.enable-admin-api. If snapshots are required enable it only temporarily, behind basic auth +'
          ' TLS (--web.config.file) and bound to loopback.', 'prometheus'),
    _rule('OPX-002', 'api', 'high', 'Lifecycle API enabled (--web.enable-lifecycle)', 'CWE-306', 'T1489',
          '/-/quit and /-/reload accept unauthenticated POST requests: anyone reaching the port can stop the server'
          ' (blinding monitoring and alerting) or force a reload of a tampered configuration.',
          'Drop --web.enable-lifecycle and reload with SIGHUP (systemctl reload), or protect the endpoint with'
          ' web-config basic auth.', 'all'),
    _rule('OPX-003', 'exposure', 'high', 'Web UI / API on all interfaces without authentication', 'CWE-306', 'T1190',
          '--web.listen-address binds 0.0.0.0 / [::] (the default ":<port>") and no --web.config.file is set, so the'
          ' HTTP API is reachable from every network without TLS or basic auth: targets, labels, internal hostnames,'
          ' credentials-bearing URLs and the full metric set are exposed (and /federate exports everything).',
          'Set --web.listen-address=127.0.0.1:<port> behind a reverse proxy, or add --web.config.file with'
          ' tls_server_config + basic_auth_users and firewall the port.', 'all'),
    _rule('OPX-005', 'api', 'high', 'Remote-write receiver enabled without authentication', 'CWE-345', 'T1565.001',
          '--web.enable-remote-write-receiver (or feature remote-write-receiver) accepts arbitrary samples on'
          ' /api/v1/write. Without auth anyone can inject or overwrite series, poisoning dashboards and suppressing'
          ' or forging alerts.', 'Disable the receiver or require basic auth / mTLS via --web.config.file.', 'prometheus'),
    _rule('OPX-007', 'tls', 'medium', '--web.external-url uses plain http://', 'CWE-319', 'T1040',
          'The externally advertised URL (used in alert links and redirects) is http:// on a non-loopback host —'
          ' operators and Alertmanager links send sessions / basic-auth credentials in clear text.',
          'Use an https:// external URL served by the component or a TLS-terminating proxy.', 'all'),
    _rule('OPX-008', 'exposure', 'medium', 'Permissive CORS origin (--web.cors.origin)', 'CWE-942', 'T1189',
          '--web.cors.origin=".*" (or a wildcard) lets any web page an operator visits read the Prometheus API'
          ' cross-origin.', 'Restrict --web.cors.origin to the exact Grafana / UI origin.', 'prometheus'),
    _rule('OPX-009', 'storage', 'low', 'Very long TSDB retention', 'CWE-779', 'T1530',
          'storage.tsdb.retention.time exceeds the configured maximum; long-lived metrics enlarge the data set that'
          ' leaks on compromise and the disk footprint.', 'Keep retention aligned with policy; offload long-term'
          ' data to an authenticated remote store.', 'prometheus'),
    _rule('OPX-011', 'storage', 'high', 'Data / storage directory writable by other users', 'CWE-732', 'T1565.001',
          'The TSDB / persistence directory is world-writable: local users can tamper with or delete stored metrics'
          ' and plant blocks.', 'chown prometheus:prometheus and chmod 0750 the directory.', 'all'),
    # ── web-config.yml ─────────────────────────────────────────
    _rule('OPX-020', 'tls', 'high', 'Web config without TLS (tls_server_config missing)', 'CWE-319', 'T1040',
          'The web config defines no tls_server_config, so the endpoint is served over plain HTTP; basic-auth'
          ' credentials and metric data travel unencrypted.',
          'Add tls_server_config { cert_file, key_file, min_version: TLS12 }.', 'web'),
    _rule('OPX-021', 'auth', 'high', 'Web config without authentication', 'CWE-306', 'T1190',
          'No basic_auth_users and no verified client certificates are configured; TLS alone does not restrict'
          ' who may use the API.',
          'Add basic_auth_users with bcrypt hashes or require client certs (client_auth_type:'
          ' RequireAndVerifyClientCert).', 'web'),
    _rule('OPX-022', 'auth', 'critical', 'basic_auth_users password is not a bcrypt hash', 'CWE-256', 'T1552.001',
          'The exporter toolkit only accepts bcrypt hashes. A plaintext / MD5 / SHA value is both stored in clear'
          ' (readable by anyone with file access) and will never authenticate, so operators often "fix" it by'
          ' removing auth entirely.',
          'Generate a hash with `htpasswd -nBC 12 "" | tr -d \':\\n\'` or `python3 -c "import bcrypt…"` and store only'
          ' the $2y$ hash.', 'web'),
    _rule('OPX-023', 'auth', 'medium', 'Weak bcrypt cost factor', 'CWE-916', 'T1110.002',
          'The bcrypt cost is below the configured minimum (default 10), making offline cracking of a leaked web'
          ' config cheaper.', 'Re-hash passwords with cost 10–12.', 'web'),
    _rule('OPX-024', 'tls', 'medium', 'Legacy TLS protocol version allowed', 'CWE-327', 'T1600',
          'min_version TLS10 / TLS11 is permitted.', 'Use min_version: TLS12 (or TLS13).', 'all'),
    _rule('OPX-025', 'tls', 'medium', 'Weak TLS cipher suites enabled', 'CWE-327', 'T1600',
          'RC4, 3DES, CBC-SHA1, NULL or static-RSA key-exchange suites are configured.',
          'Use only ECDHE + AEAD suites or rely on the Go defaults.', 'all'),
    _rule('OPX-026', 'tls', 'low', 'Client certificates requested but not verified', 'CWE-295', 'T1557',
          'client_auth_type is RequestClientCert / RequireAnyClientCert / VerifyClientCertIfGiven, so presented'
          ' certificates are not required or not verified against client_ca_file.',
          'Use RequireAndVerifyClientCert with a client_ca_file when mTLS is intended.', 'web'),
    _rule('OPX-027', 'tls', 'medium', 'Referenced certificate / key / CA file missing', 'CWE-295', '',
          'A cert_file / key_file / ca_file / client_ca_file path does not exist (inside --root if given); the'
          ' component will fail to start or operators will remove TLS to "fix" it.',
          'Deploy the file or correct the path.', 'all'),
    _rule('OPX-028', 'tls', 'high', 'TLS private key readable by other users', 'CWE-732', 'T1552.004',
          'The private key referenced by the configuration is world-readable (or group read+write).',
          'chown root:prometheus, chmod 0640 (or 0600) the key.', 'all'),
    _rule('OPX-030', 'auth', 'pass', 'TLS and bcrypt basic auth enforced', '', '',
          'The web config enables TLS (≥1.2) and authenticates users with bcrypt hashes or verified client certs.',
          '—', 'web'),
    _rule('OPX-034', 'tls', 'high', 'Inline TLS private key in configuration', 'CWE-321', 'T1552.004',
          'A PEM private key is embedded directly (key: | -----BEGIN …) in the YAML, so every reader of the config'
          ' (backups, git, CM tools) obtains the key.', 'Reference a key_file with 0600 permissions instead.', 'all'),
    # ── prometheus.yml ─────────────────────────────────────────
    _rule('OPX-040', 'secrets', 'high', 'Inline basic-auth password', 'CWE-256', 'T1552.001',
          'basic_auth.password is stored in clear text in the configuration (scrape job, remote_write, alerting or'
          ' service discovery). It is also exposed to anyone who can read /api/v1/status/config on older versions.',
          'Use basic_auth.password_file pointing at a 0600 file owned by the service user.'),
    _rule('OPX-041', 'secrets', 'high', 'Inline bearer token / authorization credentials', 'CWE-798', 'T1552.001',
          'bearer_token, authorization.credentials or an Authorization header is embedded in the YAML.',
          'Use authorization.credentials_file (or bearer_token_file) with restrictive permissions.'),
    _rule('OPX-042', 'tls', 'high', 'TLS verification disabled (insecure_skip_verify)', 'CWE-295', 'T1557',
          'insecure_skip_verify: true lets any on-path attacker impersonate the target and harvest the credentials'
          ' sent with the scrape / write, or feed forged data.',
          'Set insecure_skip_verify: false and configure ca_file / server_name.'),
    _rule('OPX-043', 'secrets', 'high', 'Credentials sent to http:// scrape targets', 'CWE-523', 'T1040',
          'A scrape job uses scheme http (the default) while attaching basic_auth / bearer / OAuth2 credentials to'
          ' non-loopback targets — the credentials cross the network in clear text on every scrape.',
          'Set scheme: https with tls_config, or remove credentials.', 'prometheus'),
    _rule('OPX-044', 'remote', 'high', 'remote_write over plain http://', 'CWE-319', 'T1048.003',
          'Every sample (including labels with hostnames, users and URLs) is shipped unencrypted to a non-loopback'
          ' endpoint, and any credentials attached are exposed.',
          'Use an https:// remote_write URL with tls_config.', 'prometheus'),
    _rule('OPX-045', 'remote', 'medium', 'remote_read over plain http://', 'CWE-319', 'T1557',
          'remote_read fetches series from a non-loopback http:// endpoint: query results can be read or tampered'
          ' with in transit.', 'Use https:// with certificate verification.', 'prometheus'),
    _rule('OPX-047', 'alerting', 'medium', 'Alertmanager reached over plain http://', 'CWE-319', 'T1562.006',
          'alerting.alertmanagers uses scheme http to non-loopback targets: alerts can be dropped or altered in'
          ' transit, blinding the on-call team.', 'Use scheme: https with tls_config (and basic auth).', 'prometheus'),
    _rule('OPX-048', 'secrets', 'high', 'Inline OAuth2 client_secret', 'CWE-798', 'T1552.001',
          'oauth2.client_secret is embedded in clear text.', 'Use oauth2.client_secret_file.'),
    _rule('OPX-049', 'secrets', 'high', 'Credentials embedded in a URL', 'CWE-598', 'T1552.001',
          'A URL contains user:password@ or a token / api_key query parameter, which is logged, displayed in the'
          ' UI and sent to proxies.', 'Move the secret into a *_file credential option.'),
    _rule('OPX-050', 'scrape', 'low', 'honor_labels: true on a non-pushgateway job', 'CWE-345', 'T1565.001',
          'Targets may overwrite server-side labels such as job / instance, allowing a compromised target to'
          ' impersonate other hosts in alerts and dashboards.',
          'Only enable honor_labels for Pushgateway / federation jobs.', 'prometheus'),
    _rule('OPX-051', 'scrape', 'high', 'file_sd target file / directory writable by other users', 'CWE-732', 'T1565.001',
          'A file_sd_configs file (or its directory) is world-writable: any local user can add targets — e.g. a'
          ' host they control to receive credentials, or internal URLs for SSRF via scrapes.',
          'chown root:prometheus, chmod 0640 files / 0750 directory.', 'prometheus'),
    _rule('OPX-052', 'scrape', 'high', 'rule_files location writable by other users', 'CWE-732', 'T1562.006',
          'A rule file or its directory is world-writable: a local user can silently delete alerting rules or add'
          ' recording rules that mask attacks.', 'chown root:prometheus and chmod 0640 / 0750.', 'prometheus'),
    _rule('OPX-054', 'scrape', 'low', 'No sample_limit on scrape jobs', 'CWE-770', 'T1499',
          'Without sample_limit / label_limit a single misbehaving or malicious target can explode cardinality and'
          ' OOM the server.', 'Set global or per-job sample_limit (and label_limit / body_size_limit).', 'prometheus'),
    _rule('OPX-055', 'scrape', 'medium', 'Scrape target points at a cloud metadata / link-local address', 'CWE-918', 'T1552.005',
          'A target or proxy resolves to 169.254.169.254 / fd00:ec2::254 / metadata.google.internal: scrape output'
          ' (visible in the UI) may expose instance credentials.', 'Remove the target; block link-local egress.', 'prometheus'),
    _rule('OPX-057', 'secrets', 'high', 'Credential file readable by other users', 'CWE-732', 'T1552.001',
          'A password_file / credentials_file / bearer_token_file / client_secret_file is world-readable.',
          'chmod 0600 (or 0640 root:prometheus).'),
    _rule('OPX-059', 'scrape', 'medium', 'Service-discovery API over plain http://', 'CWE-319', 'T1557',
          'kubernetes_sd / consul_sd / docker_sd / http_sd / eureka … talks to its API server over http:// (non-'
          'loopback), exposing tokens and allowing target-list injection.',
          'Use https endpoints with tls_config.', 'prometheus'),
    _rule('OPX-060', 'secrets', 'pass', 'No inline credentials in prometheus.yml', '', '',
          'Credentials are referenced through *_file options only.', '—', 'prometheus'),
    # ── alertmanager.yml ───────────────────────────────────────
    _rule('OPX-070', 'alerting', 'high', 'Receiver URL over plain http://', 'CWE-319', 'T1040',
          'A webhook / receiver api_url is http:// on a non-loopback host: alert payloads (hostnames, labels,'
          ' annotations, runbook links) and any credentials are sent unencrypted and can be suppressed in transit.',
          'Use https:// URLs with certificate verification.', 'alertmanager'),
    _rule('OPX-071', 'secrets', 'high', 'Receiver secret stored inline', 'CWE-798', 'T1552.001',
          'A Slack / Discord / MS Teams webhook URL, PagerDuty routing/service key, OpsGenie / VictorOps api_key,'
          ' Telegram bot_token, Pushover token, WeChat api_secret or SNS secret is embedded in clear text. Leaked'
          ' webhook URLs allow attackers to post fake pages or spam the on-call channel.',
          'Use the *_file variants (slack_api_url_file, routing_key_file, api_key_file, bot_token_file,'
          ' url_file, …) with 0600 permissions.', 'alertmanager'),
    _rule('OPX-072', 'alerting', 'medium', 'SMTP without TLS (smtp_require_tls: false)', 'CWE-319', 'T1040',
          'Email notifications and SMTP auth are sent without STARTTLS.',
          'Set smtp_require_tls: true (default) and use port 587 / 465.', 'alertmanager'),
    _rule('OPX-073', 'secrets', 'high', 'SMTP password stored inline', 'CWE-256', 'T1552.001',
          'smtp_auth_password / auth_password is in clear text; the mail account can be used for phishing from a'
          ' trusted sender.', 'Use smtp_auth_password_file / auth_password_file.', 'alertmanager'),
    _rule('OPX-075', 'alerting', 'high', 'Receiver targets a cloud metadata / link-local address (SSRF)', 'CWE-918', 'T1552.005',
          'A webhook / api_url points at 169.254.169.254 or another link-local address: anyone able to trigger'
          ' alerts (or the config owner) can make Alertmanager issue requests to the metadata service.',
          'Remove the URL and block link-local egress for the service.', 'alertmanager'),
    _rule('OPX-078', 'secrets', 'pass', 'No inline receiver secrets in alertmanager.yml', '', '',
          'Receiver secrets are referenced through *_file options only.', '—', 'alertmanager'),
    # ── Alertmanager flags (cluster) ───────────────────────────
    _rule('OPX-080', 'cluster', 'high', 'Alertmanager cluster gossip unencrypted', 'CWE-319', 'T1557',
          'Clustering is active on a non-loopback --cluster.listen-address (default 0.0.0.0:9094) without'
          ' --cluster.tls-config: gossip is unauthenticated, so anyone can join the mesh, read silences / nflog'
          ' and inject silences that mute every alert.',
          'Set --cluster.tls-config with mutual TLS, or disable clustering (--cluster.listen-address="") on single'
          ' nodes.', 'alertmanager'),
    _rule('OPX-081', 'cluster', 'medium', 'Clustering enabled implicitly with no peers', 'CWE-1188', 'T1557',
          'No --cluster.peer is configured but --cluster.listen-address is left at its default, so a gossip port'
          ' is opened needlessly on every interface.', 'Pass --cluster.listen-address="" on stand-alone'
          ' Alertmanagers.', 'alertmanager'),
    _rule('OPX-082', 'api', 'high', 'Alertmanager API unauthenticated — silences can be created', 'CWE-306', 'T1562.006',
          'The Alertmanager API is reachable without auth; an attacker can create silences (POST /api/v2/silences)'
          ' to suppress alerts during an intrusion, or read alert annotations.',
          'Add --web.config.file with basic auth + TLS and bind to a management interface.', 'alertmanager'),
    _rule('OPX-083', 'cluster', 'pass', 'Alertmanager cluster gossip protected', '', '',
          'Clustering is disabled or uses --cluster.tls-config.', '—', 'alertmanager'),
    # ── Pushgateway ────────────────────────────────────────────
    _rule('OPX-090', 'push', 'high', 'Pushgateway admin API enabled (--web.enable-admin-api)', 'CWE-306', 'T1485',
          'PUT /api/v1/admin/wipe deletes every metric group; unauthenticated callers can erase batch-job status'
          ' and hide failed backups / jobs.', 'Remove --web.enable-admin-api or protect it with web-config auth.',
          'pushgateway'),
    _rule('OPX-091', 'push', 'high', 'Pushgateway accepts unauthenticated pushes', 'CWE-345', 'T1565.001',
          'The Pushgateway listens on a network interface without --web.config.file; anyone can push or delete'
          ' metric groups, forging job success metrics or triggering / suppressing alerts.',
          'Require basic auth / mTLS via --web.config.file and bind to the job network only.', 'pushgateway'),
    # ── node_exporter ──────────────────────────────────────────
    _rule('OPX-100', 'node', 'medium', 'node_exporter metrics unauthenticated on the network', 'CWE-200', 'T1082',
          'node_exporter exposes kernel, filesystem, mount, network interface and (with some collectors) process /'
          ' unit details to anyone reaching :9100 — prime reconnaissance data.',
          'Bind to the Prometheus network, add --web.config.file (TLS + basic auth) and firewall the port.',
          'node_exporter'),
    _rule('OPX-101', 'node', 'high', 'textfile collector directory writable by other users', 'CWE-732', 'T1565.001',
          'The --collector.textfile.directory is world-writable: any local user can inject arbitrary metrics (fake'
          ' backup success, suppressed disk alerts) or create huge files to DoS the exporter.',
          'chown root:node_exporter, chmod 0755 (writers via a dedicated group 0775 at most).', 'node_exporter'),
    _rule('OPX-102', 'node', 'medium', 'systemd collector enabled (unit enumeration)', 'CWE-200', 'T1007',
          '--collector.systemd exports every unit name and state (security agents, backup jobs, VPNs), and needs'
          ' D-Bus access.', 'Disable it or restrict with --collector.systemd.unit-include.', 'node_exporter'),
    _rule('OPX-103', 'node', 'medium', 'processes collector enabled', 'CWE-200', 'T1057',
          '--collector.processes exposes process / thread counts and states that help profile workloads.',
          'Disable unless required.', 'node_exporter'),
    # ── blackbox_exporter ──────────────────────────────────────
    _rule('OPX-110', 'blackbox', 'high', 'blackbox_exporter open to the network — SSRF proxy', 'CWE-918', 'T1090',
          '/probe?target=<any>&module=<m> makes the exporter connect to arbitrary hosts. Reachable without auth it'
          ' is an SSRF / internal port-scanning service (cloud metadata, admin panels on localhost).',
          'Bind blackbox to loopback / the Prometheus host only, add --web.config.file auth and egress-filter.',
          'blackbox'),
    _rule('OPX-111', 'blackbox', 'medium', 'Prober module skips TLS verification', 'CWE-295', 'T1557',
          'A module sets tls_config.insecure_skip_verify: true — certificate problems are never detected and'
          ' credentials sent by the module may be intercepted.', 'Remove insecure_skip_verify; set ca_file.',
          'blackbox'),
    _rule('OPX-112', 'blackbox', 'high', 'Prober module carries credentials', 'CWE-522', 'T1552.001',
          'An http module embeds basic_auth / bearer / Authorization header. With an open exporter, those'
          ' credentials are sent to whatever target= an attacker chooses.',
          'Use *_file credentials and lock the exporter down; never pair credentials with open probing.', 'blackbox'),
    _rule('OPX-114', 'blackbox', 'medium', 'Raw TCP query_response module (port interaction)', 'CWE-918', 'T1046',
          'A tcp prober sends custom payloads (query_response send:) to any target, enabling protocol smuggling'
          ' against internal services (Redis, SMTP, memcached) if the exporter is reachable.',
          'Limit such modules to fixed targets via a dedicated, firewalled exporter.', 'blackbox'),
    # ── Generic service / systemd / permissions ───────────────
    _rule('OPX-120', 'perms', 'high', 'Configuration file world-writable', 'CWE-732', 'T1574',
          'Any local user can rewrite the configuration (add targets, remove auth, enable admin APIs).',
          'chmod o-w; owner root.'),
    _rule('OPX-121', 'perms', 'medium', 'Configuration file group-writable', 'CWE-732', 'T1574',
          'Group members can modify the configuration.', 'chmod g-w unless strictly required.'),
    _rule('OPX-122', 'perms', 'high', 'Configuration containing secrets is world-readable', 'CWE-538', 'T1552.001',
          'The file holds passwords / tokens / hashes and is readable by every local user.',
          'chmod 0640, owner root, group = service user.'),
    _rule('OPX-123', 'parser', 'low', 'YAML syntax problem', 'CWE-1286', '',
          'The file could not be fully parsed; checks may be incomplete and the component may refuse to start.',
          'Validate with promtool check config / amtool check-config / yamllint.'),
    _rule('OPX-124', 'parser', 'low', 'Duplicate key', 'CWE-1286', '',
          'A key is defined twice; the YAML loaders used by Prometheus reject this or keep only the last value.',
          'Remove the duplicate.'),
    _rule('OPX-126', 'parser', 'info', 'Configuration summary', '', '',
          'Parsed configuration overview.', '—'),
    _rule('OPX-127', 'parser', 'info', 'Internal check error', '', '',
          'A check raised an unexpected exception.', 'Report this to owlsec.org.'),
    _rule('OPX-128', 'parser', 'info', 'File could not be read', '', '',
          'I/O error reading a configuration file.', 'Check path and permissions.'),
    _rule('OPX-130', 'service', 'high', 'Component runs as root', 'CWE-250', 'T1068',
          'The systemd unit has User=root or no User= at all. A remote-code bug in the HTTP stack or a malicious'
          ' textfile / config then yields root.', 'Create a dedicated system user and set User= / Group=.'),
    _rule('OPX-131', 'service', 'low', 'systemd sandboxing directives missing', 'CWE-693', 'T1068',
          'NoNewPrivileges / ProtectSystem / ProtectHome / PrivateTmp are not set for the unit.',
          'Add NoNewPrivileges=yes, ProtectSystem=strict, ProtectHome=yes, PrivateTmp=yes,'
          ' ReadWritePaths=<data dir>.'),
    _rule('OPX-132', 'service', 'medium', 'Secret passed on the command line / environment', 'CWE-214', 'T1552.001',
          'A password, token or key is visible in the unit ExecStart / Environment, readable via ps / systemctl'
          ' show by any local user.', 'Move it into a 0600 file referenced by a *_file option.'),
    _rule('OPX-133', 'service', 'info', 'Component flags summary', '', '',
          'Parsed command-line flags.', '—'),
    _rule('OPX-134', 'perms', 'medium', 'Referenced web config file missing', 'CWE-1188', 'T1190',
          '--web.config.file points at a path that does not exist; the component will refuse to start or operators'
          ' will drop the flag, leaving the endpoint unauthenticated.', 'Deploy the web config or fix the path.'),
    _rule('OPX-135', 'exposure', 'pass', 'Listener restricted / authenticated', '', '',
          'The web listener is loopback-only or protected by a web config.', '—'),
])

def finding(rule_id: str, detail: str = "", evidence: str = "", file: str = "",
            line: int = 0, severity: Optional[str] = None, title: Optional[str] = None
            ) -> Dict[str, Any]:
    r = RULES.get(rule_id, {"category": "parser", "severity": "info", "title": rule_id,
                            "cwe": "", "mitre": "", "remediation": "", "description": ""})
    sev = severity or r["severity"]
    if sev not in _SEV_PENALTY:
        sev = "info"
    return {
        "rule": rule_id, "category": r["category"], "severity": sev,
        "title": title or r["title"], "detail": detail or r["description"],
        "fix": r["remediation"], "cwe": r["cwe"], "mitre": r["mitre"],
        "evidence": evidence, "file": file, "line": int(line or 0),
    }
