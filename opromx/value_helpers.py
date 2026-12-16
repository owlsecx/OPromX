from __future__ import annotations

from typing import Any, List, Optional, Tuple
from urllib.parse import parse_qsl, urlsplit
import ipaddress
import re

from .config import CONFIG
from .shared_knowledge import _BCRYPT_RE, _LEGACY_TLS_RE, _METADATA_HOSTS, _SECRET_URL_HOSTS, _WEAK_CIPHER_RE

# ═══════════════════════════════════════════════════════════════
# Value helpers
# ═══════════════════════════════════════════════════════════════


def tb(v: Any) -> Optional[bool]:
    """Tri-state boolean: None when unset / unparsable."""
    if v is None:
        return None
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return v != 0
    s = str(v).strip().lower()
    if s in ("true", "1", "yes", "on", "enabled"):
        return True
    if s in ("false", "0", "no", "off", "disabled", ""):
        return False
    return None

def host_scope(h: str) -> str:
    h = (h or "").strip().strip("[]")
    if not h or h in ("0.0.0.0", "::", "*", "0:0:0:0:0:0:0:0"):
        return "wildcard"
    if "{{" in h or "$" in h:
        return "template"
    if h.startswith("unix:") or h.startswith("/"):
        return "unix"
    if h.lower() in ("localhost", "ip6-localhost"):
        return "loopback"
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return "hostname"
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "linklocal"
    if ip.is_private:
        return "private"
    return "public"

def is_network(h: str) -> bool:
    return host_scope(h) not in ("loopback", "unix")

def is_metadata_host(h: str) -> bool:
    h = (h or "").strip("[]").lower()
    return h in _METADATA_HOSTS or host_scope(h) == "linklocal"

def split_listen(addr: Any) -> Tuple[str, Optional[int]]:
    s = str(addr or "").strip().strip("'\"")
    if s.startswith("[") and "]" in s:
        host, _, port = s[1:].partition("]")
        port = port.lstrip(":")
    elif s.count(":") > 1:
        host, port = s, ""
    else:
        host, _, port = s.rpartition(":")
        if not _:
            host, port = s, ""
    try:
        return host, int(port) if port else None
    except ValueError:
        return host, None

def parse_url(u: Any) -> Tuple[str, str, Optional[int], str]:
    """(scheme, host, port, path) — scheme defaults to http for bare host:port."""
    s = str(u or "").strip()
    if not s:
        return ("", "", None, "")
    if "://" not in s:
        s = "http://" + s
    try:
        sp = urlsplit(s)
        return (sp.scheme.lower(), sp.hostname or "", sp.port, sp.path or "")
    except ValueError:
        return ("?", "", None, "")

def url_userinfo_secret(u: str) -> bool:
    try:
        sp = urlsplit(u if "://" in u else "http://" + u)
        return bool(sp.password)
    except ValueError:
        return False

_SECRET_Q_RE = re.compile(r"^(token|access_token|api_?key|apikey|key|secret|password|pass|auth|sig|signature|"
                          r"code|private_token|x-api-key)$", re.I)

def url_secret_query(u: str) -> List[str]:
    try:
        q = urlsplit(u if "://" in u else "http://" + u).query
    except ValueError:
        return []
    return [k for k, v in parse_qsl(q, keep_blank_values=True) if _SECRET_Q_RE.match(k) and v]

def is_secret_url(u: str) -> bool:
    low = str(u or "").lower()
    return any(h in low for h in _SECRET_URL_HOSTS)

def mask_secret(s: Any) -> str:
    s = "" if s is None else str(s)
    if CONFIG.get("show_secrets"):
        return s
    if not s:
        return "''"
    if "\n" in s or "BEGIN" in s:
        return "<" + str(len(s)) + " bytes, masked>"
    if len(s) <= 6:
        return "*" * len(s)
    return s[:2] + "*" * min(10, max(4, len(s) - 4)) + s[-2:]

def mask_url(u: Any) -> str:
    """Hide userinfo passwords, secret query values and token-bearing webhook paths."""
    s = "" if u is None else str(u)
    if CONFIG.get("show_secrets") or not s:
        return s
    try:
        sp = urlsplit(s if "://" in s else "http://" + s)
    except ValueError:
        return mask_secret(s)
    netloc = sp.netloc
    if sp.password is not None:
        netloc = (sp.username or "") + ":" + "****" + "@" + netloc.split("@", 1)[1]
    elif "@" in netloc:
        netloc = "****@" + netloc.split("@", 1)[1]
    path = sp.path
    if is_secret_url(s) and len(path) > 1:
        segs = path.split("/")
        keep = 2 if len(segs) > 3 else 1
        path = "/".join(segs[:keep + 1]) + "/****"
    query = sp.query
    if query:
        parts = []
        for k, v in parse_qsl(query, keep_blank_values=True):
            parts.append(k + "=" + ("****" if _SECRET_Q_RE.match(k) else v))
        query = "&".join(parts)
    out = (sp.scheme + "://" if "://" in s else "") + netloc + path + ("?" + query if query else "")
    return out

def is_reference(v: Any) -> bool:
    """Values pulled from env / files / templates are not inline secrets."""
    s = str(v or "").strip()
    return bool(re.match(r"^(\$\{|\$[A-Z_]|\{\{|env\(|file\(|<|%\()", s)) or s == ""

def tls_version_weak(v: Any) -> bool:
    s = str(v or "").strip()
    return bool(s) and bool(_LEGACY_TLS_RE.match(s))

def addr_list(v: Any) -> List[str]:
    if v is None:
        return []
    if isinstance(v, list):
        out: List[str] = []
        for x in v:
            out.extend(addr_list(x))
        return out
    return [p for p in re.split(r"[\s,]+", str(v).strip()) if p]

def weak_ciphers(v: Any) -> List[str]:
    return [c for c in addr_list(v) if _WEAK_CIPHER_RE.search(c)]

def duration_seconds(v: Any) -> Optional[float]:
    s = str(v or "").strip().lower()
    if not s:
        return None
    total, found = 0.0, False
    for num, unit in re.findall(r"(\d+(?:\.\d+)?)(ms|y|w|d|h|m|s)", s):
        found = True
        total += float(num) * {"ms": 0.001, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800,
                               "y": 31536000}[unit]
    return total if found else None

def bcrypt_cost(h: str) -> Optional[int]:
    m = _BCRYPT_RE.match(str(h or "").strip())
    return int(m.group(1)) if m else None


def as_list(v: Any) -> List[Any]:
    return [] if v is None else v if isinstance(v, list) else [v]

def dget(d: Any, *keys: str, default: Any = None) -> Any:
    for k in keys:
        if not isinstance(d, dict) or k not in d:
            return default
        d = d[k]
    return d
