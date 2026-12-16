from __future__ import annotations

from typing import Any, Dict, List, Set, Tuple

from .config import CONFIG
from .document_model import Doc
from .safe_run import _safe_run
from .shared_checks import check_hygiene, check_ref_file
from .value_helpers import bcrypt_cost, mask_secret, tls_version_weak, weak_ciphers

# ═══════════════════════════════════════════════════════════════
# Web config (exporter-toolkit) checks
# ═══════════════════════════════════════════════════════════════


_WEAK_CLIENT_AUTH: Set[str] = {"requestclientcert", "requireanyclientcert", "verifyclientcertifgiven"}

def check_web_tls(d: Doc) -> Tuple[List[Dict[str, Any]], bool, bool]:
    """Returns (findings, tls_ok, mtls_ok)."""
    out: List[Dict[str, Any]] = []
    tls = d.data.get("tls_server_config")
    if not isinstance(tls, dict) or not tls:
        out.append(d.f("OPX-020", "tls_server_config", "tls_server_config not set — plain HTTP"))
        return out, False, False
    p = "tls_server_config"
    tls_ok = bool((tls.get("cert_file") or tls.get("cert")) and (tls.get("key_file") or tls.get("key")))
    if not tls_ok:
        out.append(d.f("OPX-027", p, "tls_server_config without cert_file + key_file", title="TLS server config incomplete"))
    if isinstance(tls.get("key"), str) and "PRIVATE KEY" in str(tls.get("key")):
        out.append(d.f("OPX-034", p + ".key", "key: " + mask_secret(tls.get("key"))))
    for k, kind in (("cert_file", "cert"), ("key_file", "key"), ("client_ca_file", "ca")):
        if k in tls:
            rf = check_ref_file(d, p + "." + k, tls.get(k), kind)
            if any(f["rule"] == "OPX-027" for f in rf) and k != "client_ca_file":
                tls_ok = False
            out.extend(rf)
    mv = tls.get("min_version")
    if mv is not None and tls_version_weak(mv):
        out.append(d.f("OPX-024", p + ".min_version", "min_version: " + str(mv)))
        tls_ok = False
    bad = weak_ciphers(tls.get("cipher_suites"))
    if bad:
        out.append(d.f("OPX-025", p + ".cipher_suites", ", ".join(bad[:4]) + (" …" if len(bad) > 4 else "")))
    cat = str(tls.get("client_auth_type", "")).strip()
    mtls = cat.lower() == "requireandverifyclientcert" and bool(tls.get("client_ca_file") or tls.get("client_ca"))
    if cat.lower() in _WEAK_CLIENT_AUTH:
        out.append(d.f("OPX-026", p + ".client_auth_type", "client_auth_type: " + cat))
    if cat.lower() == "requireandverifyclientcert" and not mtls:
        out.append(d.f("OPX-026", p + ".client_auth_type", "RequireAndVerifyClientCert without client_ca_file",
                       severity="medium"))
    return out, tls_ok, mtls

def check_web_auth(d: Doc, mtls: bool) -> Tuple[List[Dict[str, Any]], bool]:
    out: List[Dict[str, Any]] = []
    users = d.data.get("basic_auth_users")
    if not isinstance(users, dict) or not users:
        if not mtls:
            out.append(d.f("OPX-021", "basic_auth_users", "no basic_auth_users and no verified client certificates"))
        return out, mtls
    ok_auth = True
    min_cost = int(CONFIG.get("min_bcrypt_cost", 10))
    for user, h in users.items():
        up = "basic_auth_users." + str(user)
        hs = "" if h is None else str(h)
        cost = bcrypt_cost(hs)
        if cost is None:
            kind = ("empty" if not hs else "MD5-crypt" if hs.startswith("$apr1$") or hs.startswith("$1$") else
                    "SHA-crypt" if hs.startswith(("$5$", "$6$")) else "plaintext")
            out.append(d.f("OPX-022", up, "user " + str(user) + ": " + kind + " " + mask_secret(hs)))
            ok_auth = False
        elif cost < min_cost:
            out.append(d.f("OPX-023", up, "user " + str(user) + ": bcrypt cost " + str(cost) + " < " + str(min_cost)))
    return out, ok_auth

def web_summary(d: Doc) -> Dict[str, Any]:
    tls = d.data.get("tls_server_config") if isinstance(d.data.get("tls_server_config"), dict) else {}
    users = d.data.get("basic_auth_users") if isinstance(d.data.get("basic_auth_users"), dict) else {}
    return {"role": "Web config (exporter-toolkit)", "tls": "enabled" if tls else "disabled — plaintext",
            "min_version": tls.get("min_version", "TLS12 (default)") if tls else "-",
            "client_auth": tls.get("client_auth_type", "NoClientCert") if tls else "-", "basic_auth_users": len(users),
            "bcrypt_users": sum(1 for v in users.values() if bcrypt_cost(str(v or "")) is not None)}

def audit_web(d: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    tls_f, tls_ok, mtls = check_web_tls(d)
    ff.extend(tls_f)
    auth_f, auth_ok = check_web_auth(d, mtls)
    ff.extend(auth_f)
    _safe_run(ff, lambda: check_hygiene(d), d.display)
    if tls_ok and auth_ok and not any(f["severity"] in ("critical", "high") for f in ff):
        ff.append(d.f("OPX-030", "", "TLS + " + ("mTLS" if mtls else "bcrypt basic auth")))
    return ff
