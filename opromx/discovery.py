from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
import os
import re

from .config import CONFIG
from .finding_model import KINDS
from .shared_knowledge import _BIN_RE

# ═══════════════════════════════════════════════════════════════
# Discovery & classification
# ═══════════════════════════════════════════════════════════════


_SCAN_DIRS: Tuple[str, ...] = ("etc/prometheus", "etc/alertmanager", "etc/pushgateway", "etc/node_exporter",
                               "etc/blackbox_exporter", "etc/blackbox", "etc/default", "etc/sysconfig",
                               "etc/systemd/system", "lib/systemd/system", "usr/lib/systemd/system",
                               "usr/local/etc", "opt", "srv", "etc/monitoring", "etc/prometheus-node-exporter")

_SKIP_DIRS: Set[str] = {"proc", "sys", "dev", "run", "tmp", "var/lib/docker", "node_modules", ".git",
                        "usr/share", "usr/lib/python3", "snap", "var/cache", "var/log"}

def sniff_yaml_kind(text: str) -> Optional[str]:
    head = text[:200000]
    if re.search(r"^\s*(basic_auth_users|tls_server_config|http_server_config)\s*:", head, re.M):
        return "web"
    if re.search(r"^receivers\s*:", head, re.M) and re.search(r"^route\s*:", head, re.M):
        return "alertmanager"
    if re.search(r"^modules\s*:", head, re.M) and re.search(r"^\s+prober\s*:", head, re.M):
        return "blackbox"
    if re.search(r"^(scrape_configs|remote_write|remote_read|rule_files|scrape_config_files)\s*:", head, re.M) or \
            (re.search(r"^global\s*:", head, re.M) and re.search(r"evaluation_interval|scrape_interval", head)):
        return "prometheus"
    return None

def classify_path(p: Path) -> Optional[str]:
    name = p.name.lower()
    try:
        if not p.is_file() or p.stat().st_size > 4 * 1024 * 1024:
            return None
    except OSError:
        return None
    if name.endswith((".service", ".conf")) or p.parent.name in ("default", "sysconfig"):
        try:
            text = p.read_text(encoding="utf-8", errors="replace")[:100000]
        except OSError:
            return None
        if name.endswith(".service") or p.parent.name.endswith(".d"):
            if re.search(r"^\s*ExecStart\s*=.*?" + _BIN_RE.pattern, text, re.M):
                return "flags"
            return None
        ok_name = re.search(r"prometheus|alertmanager|exporter|pushgateway", name)
        return "flags" if p.parent.name in ("default", "sysconfig") and ok_name and "--" in text else None
    if name.endswith((".yml", ".yaml", ".json")):
        if name.endswith(".json") and not re.search(r"prometheus|alertmanager|web|blackbox", name):
            return None
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None
        return sniff_yaml_kind(text)
    return None

def discover(root: Path, limit: Optional[int] = None, whole: bool = False) -> Dict[str, List[Path]]:
    found: Dict[str, List[Path]] = {k: [] for k in KINDS}
    limit = limit or int(CONFIG.get("max_files", 400))
    maxd = int(CONFIG.get("max_depth", 8))
    bases = [root] if whole else [root / s for s in _SCAN_DIRS]
    seen: Set[str] = set()
    n = 0
    for b in bases:
        if not b.is_dir():
            continue
        base_depth = len(b.parts)
        for dp, dns, fns in os.walk(b, followlinks=False):
            rel = str(Path(dp).relative_to(root)) if str(dp).startswith(str(root)) else dp
            dns[:] = [x for x in dns if (rel + "/" + x).lstrip("./") not in _SKIP_DIRS and x not in _SKIP_DIRS
                      and len(Path(dp).parts) - base_depth < maxd]
            for fn in sorted(fns):
                fp = Path(dp) / fn
                if str(fp) in seen:
                    continue
                seen.add(str(fp))
                k = classify_path(fp)
                if k:
                    found[k].append(fp)
                    n += 1
                    if n >= limit:
                        return found
    return found
