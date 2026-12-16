from __future__ import annotations

from typing import Dict, List, Tuple

from .colour_design_system import C, color

# ═══════════════════════════════════════════════════════════════
# Finding model
# ═══════════════════════════════════════════════════════════════


SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]

_SEV_PENALTY: Dict[str, int] = {"critical": 40, "high": 20, "medium": 8, "low": 3, "info": 0, "pass": 0}

_SEV_COLOR: Dict[str, str] = {"critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE, "low": C.YELLOW,
                              "info": C.BLUE, "pass": C.GREEN}

_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]", "low": "[~]", "info": "[i]", "pass": "[✔]"}

_SEV_RANK: Dict[str, int] = {s: i for i, s in enumerate(reversed(SEVERITIES))}  # pass=0 … critical=5

_SARIF_LEVEL: Dict[str, str] = {
    "critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note", "pass": "none"}

CATEGORIES: Dict[str, str] = {
    "api":       "Admin / Lifecycle / Write APIs",
    "auth":      "Web Authentication (basic auth)",
    "tls":       "TLS / Transport Security",
    "exposure":  "Network Exposure & Listeners",
    "secrets":   "Secrets in Configuration",
    "scrape":    "Scrape Configuration",
    "remote":    "Remote Write / Remote Read",
    "alerting":  "Alertmanager Receivers & Routing",
    "cluster":   "Alertmanager Cluster Gossip",
    "push":      "Pushgateway",
    "node":      "node_exporter Collectors",
    "blackbox":  "blackbox_exporter / SSRF",
    "storage":   "TSDB Storage & Retention",
    "service":   "Service Hardening (systemd)",
    "perms":     "File Permissions",
    "parser":    "Configuration Hygiene",
}

KINDS: Dict[str, str] = {
    "prometheus":   "Prometheus server config (prometheus.yml)",
    "web":          "Exporter-toolkit web config (web-config.yml)",
    "alertmanager": "Alertmanager config (alertmanager.yml)",
    "blackbox":     "blackbox_exporter modules (blackbox.yml)",
    "flags":        "Component flags (systemd unit / defaults / command line)",
}

COMPONENTS: Tuple[str, ...] = ("prometheus", "alertmanager", "pushgateway", "node_exporter", "blackbox_exporter")

def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))

def sev_at_least(sev: str, floor: str) -> bool:
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(floor, 0)
