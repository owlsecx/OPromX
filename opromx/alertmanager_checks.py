from __future__ import annotations

from typing import Any, Dict, List, Tuple

from .document_model import Doc
from .safe_run import _safe_run
from .shared_checks import check_http_client_secrets, check_hygiene
from .shared_knowledge import _AM_SECRET_KEYS, _AM_URL_KEYS
from .value_helpers import as_list, dget, is_metadata_host, is_network, is_reference, is_secret_url, mask_secret, mask_url, parse_url, tb

# ═══════════════════════════════════════════════════════════════
# Alertmanager (alertmanager.yml) checks
# ═══════════════════════════════════════════════════════════════


_AM_GLOBAL_SECRETS: Tuple[str, ...] = ("slack_api_url", "opsgenie_api_key", "victorops_api_key", "wechat_api_secret",
                                       "telegram_bot_token", "webex_api_key", "pagerduty_routing_key",
                                       "jira_api_token", "rocketchat_token")

def check_am_global(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    gl = d.data.get("global")
    if not isinstance(gl, dict):
        return out
    if gl.get("smtp_require_tls") is not None and tb(gl.get("smtp_require_tls")) is False:
        out.append(d.f("OPX-072", "global.smtp_require_tls", "global smtp_require_tls: false"))
    for k in ("smtp_auth_password", "smtp_auth_secret"):
        pw = gl.get(k)
        if isinstance(pw, (str, int)) and str(pw) and not is_reference(pw):
            out.append(d.f("OPX-073", "global." + k, "smtp_auth_username " + str(gl.get("smtp_auth_username", "?")) +
                           " " + k + " " + mask_secret(pw)))
    for k in _AM_GLOBAL_SECRETS:
        v = gl.get(k)
        if isinstance(v, str) and v and not is_reference(v):
            out.append(d.f("OPX-071", "global." + k, k + ": " + (mask_url(v) if "://" in v else mask_secret(v))))
    for k, v in gl.items():
        if k.endswith("_url") and isinstance(v, str) and k not in ("slack_api_url",):
            out.extend(_am_url_checks(d, "global." + k, k, v))
    return out

def _am_url_checks(d: Doc, path: str, key: str, url: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not url or is_reference(url):
        return out
    sch, host, _p, _pa = parse_url(url)
    if is_metadata_host(host):
        out.append(d.f("OPX-075", path, key + ": " + mask_url(url)))
    elif sch == "http" and is_network(host) and "://" in url:
        out.append(d.f("OPX-070", path, key + ": " + mask_url(url)))
    return out

def check_am_receivers(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for i, rc in enumerate(as_list(d.data.get("receivers"))):
        if not isinstance(rc, dict):
            continue
        rname = str(rc.get("name", "#" + str(i)))
        for ck, cfgs in rc.items():
            if not ck.endswith("_configs"):
                continue
            for j, cfg in enumerate(as_list(cfgs)):
                if not isinstance(cfg, dict):
                    continue
                cp = "receivers[" + str(i) + "]." + ck + "[" + str(j) + "]"
                tag = rname + "/" + ck[:-8]
                for k, v in cfg.items():
                    if not isinstance(v, (str, int)) or isinstance(v, bool):
                        continue
                    vs = str(v)
                    if k in _AM_URL_KEYS or k.endswith("_url"):
                        if is_secret_url(vs) and not is_reference(vs):
                            out.append(d.f("OPX-071", cp + "." + k, tag + " " + k + ": " + mask_url(vs)))
                        out.extend(_am_url_checks(d, cp + "." + k, tag + " " + k, vs))
                    elif k in _AM_SECRET_KEYS and vs and not is_reference(vs) and k not in ("password", "auth_password"):
                        out.append(d.f("OPX-071", cp + "." + k, tag + " " + k + ": " + mask_secret(vs)))
                if ck == "email_configs":
                    if cfg.get("require_tls") is not None and tb(cfg.get("require_tls")) is False:
                        out.append(d.f("OPX-072", cp + ".require_tls", tag + " require_tls: false"))
                    ap = cfg.get("auth_password")
                    if isinstance(ap, (str, int)) and str(ap) and not is_reference(ap):
                        out.append(d.f("OPX-073", cp + ".auth_password", tag + " auth_password " + mask_secret(ap)))
                if ck == "sns_configs":
                    sv = cfg.get("sigv4")
                    if isinstance(sv, dict) and sv.get("secret_key") and not is_reference(sv.get("secret_key")):
                        out.append(d.f("OPX-071", cp + ".sigv4.secret_key", tag + " sigv4 secret_key " +
                                       mask_secret(sv.get("secret_key"))))
    return out

def am_summary(d: Doc) -> Dict[str, Any]:
    recvs = [r for r in as_list(d.data.get("receivers")) if isinstance(r, dict)]
    kinds = {k[:-8] for r in recvs for k in r if k.endswith("_configs") and r.get(k)}
    gl = d.data.get("global") if isinstance(d.data.get("global"), dict) else {}
    return {"role": "Alertmanager config", "receivers": len(recvs), "integrations": ", ".join(sorted(kinds)) or "none",
            "default_route": dget(d.data, "route", "receiver", default="-"),
            "smtp_require_tls": gl.get("smtp_require_tls", "true (default)"),
            "inhibit_rules": len(as_list(d.data.get("inhibit_rules")))}

def audit_alertmanager(d: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for fn in (lambda x: check_http_client_secrets(x, x.data), check_am_global, check_am_receivers, check_hygiene):
        _safe_run(ff, lambda fn=fn: fn(d), d.display)
    if not any(f["rule"] in ("OPX-071", "OPX-073", "OPX-040", "OPX-041", "OPX-048") for f in ff):
        ff.append(d.f("OPX-078", "", "receiver secrets referenced via *_file only"))
    return ff
