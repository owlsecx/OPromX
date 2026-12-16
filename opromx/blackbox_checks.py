from __future__ import annotations

from typing import Any, Dict, List

from .document_model import Doc
from .safe_run import _safe_run
from .shared_checks import _has_auth, check_http_client_secrets, check_hygiene, check_tls_client
from .shared_knowledge import _AUTH_BLOCKS
from .value_helpers import as_list

# ═══════════════════════════════════════════════════════════════
# blackbox_exporter (blackbox.yml) checks
# ═══════════════════════════════════════════════════════════════


def check_blackbox_modules(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    mods = d.data.get("modules")
    if not isinstance(mods, dict):
        return out
    for name, m in mods.items():
        if not isinstance(m, dict):
            continue
        mp = "modules." + str(name)
        prober = str(m.get("prober", "")).lower()
        if prober == "http":
            h = m.get("http") if isinstance(m.get("http"), dict) else {}
            if _has_auth(h) or h.get("bearer_token"):
                out.append(d.f("OPX-112", mp + ".http", "module " + str(name) + " sends " +
                               ",".join(k for k in _AUTH_BLOCKS + ("headers",) if h.get(k))))
        elif prober == "tcp":
            t = m.get("tcp") if isinstance(m.get("tcp"), dict) else {}
            qr = t.get("query_response")
            if any(isinstance(x, dict) and x.get("send") for x in as_list(qr)):
                out.append(d.f("OPX-114", mp + ".tcp.query_response", "module " + str(name) + " sends raw payloads"))
        for sub in ("http", "tcp", "grpc"):
            sc = m.get(sub)
            if isinstance(sc, dict):
                out.extend(check_tls_client(d, mp + "." + sub + ".tls_config", sc.get("tls_config"), "OPX-111"))
    return out

def blackbox_summary(d: Doc) -> Dict[str, Any]:
    mods = d.data.get("modules") if isinstance(d.data.get("modules"), dict) else {}
    pr = [str(m.get("prober", "?")) for m in mods.values() if isinstance(m, dict)]
    probers = {k: pr.count(k) for k in set(pr)}
    return {"role": "blackbox_exporter modules", "modules": len(mods),
            "probers": ", ".join(k + "=" + str(v) for k, v in sorted(probers.items())) or "none"}

def audit_blackbox(d: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    _safe_run(ff, lambda: [f for f in check_http_client_secrets(d, d.data, insecure_rid="OPX-111")
                           if f["rule"] != "OPX-111"], d.display)
    for fn in (check_blackbox_modules, check_hygiene):
        _safe_run(ff, lambda fn=fn: fn(d), d.display)
    return ff
