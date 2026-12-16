from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

from .config import CONFIG
from .document_model import Doc, walk_nodes, walk_strings
from .path_helpers import is_group_readable, is_group_writable, is_world_readable, is_world_writable, mode_str
from .rule_catalogue import finding
from .shared_knowledge import _AUTH_BLOCKS
from .value_helpers import as_list, is_reference, mask_secret, mask_url, parse_url, tb, tls_version_weak, url_secret_query, url_userinfo_secret

# ═══════════════════════════════════════════════════════════════
# Shared checks — files, TLS, secrets
# ═══════════════════════════════════════════════════════════════


def _resolve(d: Doc, val: str) -> Path:
    return d.ctx.real(val, d.base)

def check_ref_file(d: Doc, path: str, val: Any, kind: str) -> List[Dict[str, Any]]:
    """kind: key | cert | cred | ca. Reports missing files and loose permissions."""
    out: List[Dict[str, Any]] = []
    if not isinstance(val, str) or not val.strip() or is_reference(val):
        return out
    rp = _resolve(d, val)
    if not rp.exists():
        title = "Referenced credential file missing" if kind == "cred" else None
        out.append(d.f("OPX-027", path, path.rsplit(".", 1)[-1] + " = " + val + " (not found)", title=title))
        return out
    if not CONFIG.get("check_perms", True):
        return out
    if kind == "key" and (is_world_readable(rp) or (is_group_readable(rp) and is_group_writable(rp))):
        out.append(d.f("OPX-028", path, val + " mode " + mode_str(rp)))
    if kind == "cred" and is_world_readable(rp):
        out.append(d.f("OPX-057", path, val + " mode " + mode_str(rp)))
    return out

def check_dir_writable(d: Doc, path: str, val: Any, rid: str) -> List[Dict[str, Any]]:
    """World-writable file or parent directory for path / glob references."""
    out: List[Dict[str, Any]] = []
    if not isinstance(val, str) or not val.strip() or is_reference(val) or not CONFIG.get("check_perms", True):
        return out
    rp = _resolve(d, val)
    cands: List[Path] = []
    if any(c in val for c in "*?["):
        cands.append(rp.parent)
        try:
            cands.extend(list(rp.parent.glob(rp.name))[:50])
        except (OSError, ValueError):
            pass
    else:
        cands.append(rp)
        if not rp.is_dir():
            cands.append(rp.parent)
    bad = [c for c in cands if c.exists() and is_world_writable(c)]
    if bad:
        out.append(d.f(rid, path, d.ctx.display(bad[0]) + " mode " + mode_str(bad[0])))
    return out

def check_tls_client(d: Doc, path: str, tc: Any, insecure_rid: str = "OPX-042") -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not isinstance(tc, dict):
        return out
    if tb(tc.get("insecure_skip_verify")):
        out.append(d.f(insecure_rid, path + ".insecure_skip_verify", path + ".insecure_skip_verify: true"))
    mv = tc.get("min_version")
    if mv is not None and tls_version_weak(mv):
        out.append(d.f("OPX-024", path + ".min_version", "min_version: " + str(mv)))
    for k, kind in (("ca_file", "ca"), ("cert_file", "cert"), ("key_file", "key")):
        if k in tc:
            out.extend(check_ref_file(d, path + "." + k, tc.get(k), kind))
    for k in ("key", "client_key"):
        v = tc.get(k)
        if isinstance(v, str) and "PRIVATE KEY" in v:
            out.append(d.f("OPX-034", path + "." + k, k + ": " + mask_secret(v)))
    return out

def _has_auth(node: Dict[str, Any]) -> bool:
    if any(k in node and node.get(k) for k in _AUTH_BLOCKS):
        return True
    hdrs = node.get("headers") or (node.get("http_headers") if isinstance(node.get("http_headers"), dict) else None)
    return isinstance(hdrs, dict) and any(str(h).lower() in ("authorization", "x-api-key", "x-scope-orgid-token")
                                          for h in hdrs)

def check_http_client_secrets(d: Doc, root: Any, prefix: str = "",
                              insecure_rid: str = "OPX-042", secret_rid: Optional[str] = None
                              ) -> List[Dict[str, Any]]:
    """Generic Prometheus common-config HTTP client checks over every dict node.

    basic_auth.password, authorization.credentials, bearer_token, oauth2.client_secret,
    sigv4 keys, Authorization headers, tls_config, *_file permissions, proxy_url, URLs with secrets.
    """
    out: List[Dict[str, Any]] = []
    for path, node in walk_nodes(root, prefix):
        ba = node.get("basic_auth")
        if isinstance(ba, dict):
            pw = ba.get("password")
            if isinstance(pw, (str, int)) and str(pw) and not is_reference(pw):
                out.append(d.f(secret_rid or "OPX-040", path + ".basic_auth.password",
                               "basic_auth " + str(ba.get("username", "?")) + ":" + mask_secret(pw)))
            for fk in ("password_file", "username_file"):
                if fk in ba:
                    out.extend(check_ref_file(d, path + ".basic_auth." + fk, ba.get(fk), "cred"))
        bt = node.get("bearer_token")
        if isinstance(bt, str) and bt and not is_reference(bt):
            out.append(d.f(secret_rid or "OPX-041", path + ".bearer_token", "bearer_token: " + mask_secret(bt)))
        if "bearer_token_file" in node:
            out.extend(check_ref_file(d, path + ".bearer_token_file", node.get("bearer_token_file"), "cred"))
        az = node.get("authorization")
        if isinstance(az, dict):
            cr = az.get("credentials")
            if isinstance(cr, str) and cr and not is_reference(cr):
                out.append(d.f(secret_rid or "OPX-041", path + ".authorization.credentials",
                               str(az.get("type", "Bearer")) + " " + mask_secret(cr)))
            if "credentials_file" in az:
                out.extend(check_ref_file(d, path + ".authorization.credentials_file", az.get("credentials_file"),
                                          "cred"))
        oa = node.get("oauth2")
        if isinstance(oa, dict):
            cs = oa.get("client_secret")
            if isinstance(cs, str) and cs and not is_reference(cs):
                out.append(d.f(secret_rid or "OPX-048", path + ".oauth2.client_secret",
                               "client_id " + str(oa.get("client_id", "?")) + " secret " + mask_secret(cs)))
            if "client_secret_file" in oa:
                out.extend(check_ref_file(d, path + ".oauth2.client_secret_file", oa.get("client_secret_file"),
                                          "cred"))
        sv = node.get("sigv4")
        if isinstance(sv, dict):
            sk = sv.get("secret_key")
            if isinstance(sk, str) and sk and not is_reference(sk):
                out.append(d.f(secret_rid or "OPX-041", path + ".sigv4.secret_key",
                               "sigv4 access_key " + mask_secret(sv.get("access_key", "")) +
                               " secret_key " + mask_secret(sk)))
        hdrs = node.get("headers")
        if isinstance(hdrs, dict) and path.split(".")[-1] not in ("http_server_config",):
            for hk, hv in hdrs.items():
                if str(hk).lower() in ("authorization", "x-api-key", "x-auth-token", "private-token",
                                       "x-scope-orgid-token", "api-key", "apikey"):
                    vals = hv if isinstance(hv, list) else (hv.get("values") if isinstance(hv, dict) else [hv])
                    if isinstance(hv, dict) and hv.get("files"):
                        continue
                    for x in as_list(vals):
                        if isinstance(x, str) and x and not is_reference(x):
                            out.append(d.f(secret_rid or "OPX-041", path + ".headers." + str(hk),
                                           str(hk) + ": " + mask_secret(x)))
                            break
        tc = node.get("tls_config")
        if isinstance(tc, dict):
            out.extend(check_tls_client(d, path + ".tls_config", tc, insecure_rid))
        px = node.get("proxy_url")
        if isinstance(px, str) and px:
            sch, host, _p, _pa = parse_url(px)
            if url_userinfo_secret(px):
                out.append(d.f("OPX-049", path + ".proxy_url", "proxy_url " + mask_url(px)))
    # any URL string carrying credentials
    for path, key, val in walk_strings(root, prefix):
        if "://" not in val or key.endswith("_file"):
            continue
        if url_userinfo_secret(val) or url_secret_query(val):
            if key == "proxy_url":
                continue
            out.append(d.f("OPX-049", path, key + ": " + mask_url(val)))
    return out

def check_hygiene(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for msg, ln in d.errors:
        out.append(finding("OPX-123", file=d.display, line=ln, evidence=msg))
    for msg, ln in d.warnings:
        out.append(finding("OPX-123", file=d.display, line=ln, evidence=msg, severity="info",
                           title="Parser warning"))
    for key, ln in d.dups:
        out.append(finding("OPX-124", file=d.display, line=ln, evidence=key))
    return out

def check_perms(d: Doc, ff: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not CONFIG.get("check_perms", True) or not d.path or not d.path.exists():
        return out
    p = d.path
    if is_world_writable(p):
        out.append(finding("OPX-120", file=d.display, evidence="mode " + mode_str(p)))
    elif is_group_writable(p):
        out.append(finding("OPX-121", file=d.display, evidence="mode " + mode_str(p)))
    holds = any(f["category"] == "secrets" or f["rule"] in ("OPX-022", "OPX-034", "OPX-132") for f in ff)
    if not holds and d.kind == "web" and isinstance(d.data, dict) and d.data.get("basic_auth_users"):
        holds = True
    if holds and is_world_readable(p):
        out.append(finding("OPX-122", file=d.display, evidence="mode " + mode_str(p) + ", holds credentials"))
    return out
