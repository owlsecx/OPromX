from __future__ import annotations

from typing import Dict, Set, Tuple
import re

# ═══════════════════════════════════════════════════════════════
# Knowledge base
# ═══════════════════════════════════════════════════════════════


_DEFAULT_PORTS: Dict[str, int] = {
    "prometheus": 9090, "alertmanager": 9093, "pushgateway": 9091,
    "node_exporter": 9100, "blackbox_exporter": 9115,
}

_BIN_RE = re.compile(r"(?:^|[\s/=\"'])(prometheus|alertmanager|pushgateway|node_exporter|node-exporter|"
                     r"blackbox_exporter|blackbox-exporter)(?=$|[\s\"'])")

_AM_SECRET_KEYS: Set[str] = {
    "slack_api_url", "api_url_secret", "routing_key", "service_key", "api_key", "api_secret",
    "bot_token", "token", "user_key", "smtp_auth_secret", "auth_secret", "opsgenie_api_key",
    "victorops_api_key", "wechat_api_secret", "telegram_bot_token", "webhook_url", "secret_key",
    "access_key", "client_secret", "credentials", "bearer_token", "password", "app_secret",
    "integration_key", "auth_token",
}

# Receivers whose URL itself is the secret (webhook id + token in path).
_SECRET_URL_HOSTS: Tuple[str, ...] = (
    "hooks.slack.com", "discord.com/api/webhooks", "discordapp.com/api/webhooks", "webhook.office.com",
    "outlook.office.com/webhook", "chat.googleapis.com", "api.telegram.org/bot", "oapi.dingtalk.com",
    "open.feishu.cn", "qyapi.weixin.qq.com",
)

_AM_URL_KEYS: Set[str] = {"url", "api_url", "slack_api_url", "webhook_url", "pagerduty_url", "opsgenie_api_url",
                          "victorops_api_url", "wechat_api_url", "telegram_api_url", "pushover_api_url",
                          "webex_api_url", "discord_api_url", "msteams_api_url", "sns_api_url", "client_url",
                          "smtp_smarthost", "proxy_url", "token_url"}

_METADATA_HOSTS: Set[str] = {"169.254.169.254", "fd00:ec2::254", "metadata.google.internal", "100.100.100.200",
                             "metadata", "169.254.170.2"}

_SD_KEYS: Tuple[str, ...] = ("kubernetes_sd_configs", "consul_sd_configs", "docker_sd_configs",
                             "dockerswarm_sd_configs", "http_sd_configs", "eureka_sd_configs", "marathon_sd_configs",
                             "nomad_sd_configs", "puppetdb_sd_configs", "triton_sd_configs", "uyuni_sd_configs",
                             "openstack_sd_configs", "kuma_sd_configs", "linode_sd_configs", "vultr_sd_configs",
                             "scaleway_sd_configs", "hetzner_sd_configs", "ionos_sd_configs", "lightsail_sd_configs")

_SD_URL_FIELDS: Tuple[str, ...] = ("api_server", "server", "host", "url", "endpoint", "identity_endpoint")

_AUTH_BLOCKS: Tuple[str, ...] = ("basic_auth", "authorization", "oauth2", "bearer_token", "bearer_token_file",
                                 "sigv4", "azuread", "google_iam")

_WEAK_CIPHER_RE = re.compile(
    r"(NULL|EXPORT|_anon_|ANON|RC4|_DES_|DES40|3DES|DES_EDE|_MD5|IDEA|SEED|"
    r"^TLS_RSA_WITH_|^SSL_RSA_|_CBC_SHA$|PSK)", re.I)

_LEGACY_TLS_RE = re.compile(r"^(tls_?v?1(_|\.)?[01]?|tlsv?1(\.[01])?|tls10|tls11|ssl.*|1\.[01])$", re.I)

_BCRYPT_RE = re.compile(r"^\$2[abxy]?\$(\d{2})\$[./A-Za-z0-9]{53}$")

_SECRET_FLAG_RE = re.compile(r"(password|passwd|secret|token|api[-_]?key|bearer)", re.I)
