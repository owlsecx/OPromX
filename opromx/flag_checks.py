from __future__ import annotations

from typing import Any, Dict, List, Optional
import re

from .config import CONFIG
from .document_model import Doc
from .finding_model import COMPONENTS
from .flag_parser import Proc
from .path_helpers import is_group_writable, is_world_writable, mode_str
from .rule_catalogue import finding
from .safe_run import _safe_run
from .shared_checks import _resolve
from .shared_knowledge import _DEFAULT_PORTS, _SECRET_FLAG_RE
from .value_helpers import duration_seconds, host_scope, is_network, is_reference, mask_secret, mask_url, parse_url, split_listen, tb, url_secret_query, url_userinfo_secret

# ═══════════════════════════════════════════════════════════════
# Component flag checks
# ═══════════════════════════════════════════════════════════════


def proc_listens(p: Proc) -> List[str]:
    vals = [str(v) for v in p.all("web.listen-address") if v not in (None, True, False)]
    return vals or [":" + str(_DEFAULT_PORTS.get(p.binary, 0))]

def proc_webcfg(p: Proc) -> Optional[str]:
    v = p.get("web.config.file") or p.get("web.config")
    return str(v) if isinstance(v, str) and v.strip() else None

def _pf(d: Doc, p: Proc, rid: str, flag: str, evidence: str, **kw: Any) -> Dict[str, Any]:
    return finding(rid, evidence=p.binary + ": " + evidence, file=d.display, line=p.line, **kw)

def check_proc_web(d: Doc, p: Proc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    wc = proc_webcfg(p)
    if wc and not is_reference(wc):
        rp = _resolve(d, wc)
        if not rp.exists():
            out.append(_pf(d, p, "OPX-134", "web.config.file", "--web.config.file=" + wc + " (not found)"))
        else:
            d.refs.append(("web", rp))
    exposed = [a for a in proc_listens(p) if host_scope(split_listen(a)[0]) not in ("loopback", "unix")]
    rid_open = {"prometheus": "OPX-003", "alertmanager": "OPX-003", "pushgateway": "OPX-091",
                "node_exporter": "OPX-100", "blackbox_exporter": "OPX-110"}.get(p.binary, "OPX-003")
    if exposed and not wc:
        out.append(_pf(d, p, rid_open, "web.listen-address", "listen " + ", ".join(exposed) + " without --web.config.file"))
        if p.binary == "alertmanager":
            out.append(_pf(d, p, "OPX-082", "web.listen-address", "listen " + ", ".join(exposed) + " (silences writable)"))
    else:
        out.append(_pf(d, p, "OPX-135", "web.listen-address", ", ".join(proc_listens(p)) +
                       (" + web config" if wc else " (loopback)")))
    if tb(p.get("web.enable-lifecycle")):
        out.append(_pf(d, p, "OPX-002", "web.enable-lifecycle", "--web.enable-lifecycle" +
                       (" (behind web config)" if wc else ""), severity="low" if wc else None))
    eu = p.get("web.external-url")
    if isinstance(eu, str) and eu:
        sch, host, _po, _pa = parse_url(eu)
        if sch == "http" and is_network(host) and "://" in eu:
            out.append(_pf(d, p, "OPX-007", "web.external-url", "--web.external-url=" + mask_url(eu)))
    return out

def check_proc_secrets(d: Doc, p: Proc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for k, v in p.flags.items():
        if _SECRET_FLAG_RE.search(k) and not re.search(r"(file|path|dir)$", k) and isinstance(v, str) and v \
                and not is_reference(v):
            out.append(_pf(d, p, "OPX-132", k, "--" + k + "=" + mask_secret(v)))
        elif isinstance(v, str) and "://" in v and (url_userinfo_secret(v) or url_secret_query(v)):
            out.append(_pf(d, p, "OPX-132", k, "--" + k + "=" + mask_url(v)))
    for k, v in p.env.items():
        if _SECRET_FLAG_RE.search(k) and v and not is_reference(v) and not k.endswith("_FILE"):
            out.append(_pf(d, p, "OPX-132", k, "Environment " + k + "=" + mask_secret(v)))
    return out

def check_proc_unit(d: Doc, p: Proc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not p.is_unit:
        return out
    user = p.unit.get("User", "").strip()
    if (not user and not tb(p.unit.get("DynamicUser"))) or user in ("root", "0"):
        out.append(_pf(d, p, "OPX-130", "User", "User=" + (user or "<unset> (root)")))
    missing = [k for k in ("NoNewPrivileges", "ProtectSystem", "ProtectHome", "PrivateTmp")
               if not p.unit.get(k) or tb(p.unit.get(k)) is False]
    if missing:
        out.append(_pf(d, p, "OPX-131", "unit", "missing " + ", ".join(missing)))
    return out

def check_prometheus_flags(d: Doc, p: Proc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    wc = proc_webcfg(p)
    if tb(p.get("web.enable-admin-api")):
        out.append(_pf(d, p, "OPX-001", "web.enable-admin-api", "--web.enable-admin-api" +
                       (" (behind web config)" if wc else ""), severity="high" if wc else None))
    feats: List[str] = []
    for v in p.all("enable-feature"):
        feats.extend(x.strip() for x in str(v).split(",") if x.strip())
    if tb(p.get("web.enable-remote-write-receiver")) or "remote-write-receiver" in feats:
        out.append(_pf(d, p, "OPX-005", "web.enable-remote-write-receiver", "remote-write receiver enabled" +
                       (" (behind web config)" if wc else ""), severity="low" if wc else None))
    cors = p.get("web.cors.origin")
    if isinstance(cors, str) and cors.strip() in (".*", "*", ".+", "^.*$", "(.*)"):
        out.append(_pf(d, p, "OPX-008", "web.cors.origin", "--web.cors.origin=" + cors))
    rt = p.get("storage.tsdb.retention.time") or p.get("storage.tsdb.retention")
    secs = duration_seconds(rt) if rt else None
    if secs is not None and secs > float(CONFIG.get("max_retention_days", 400)) * 86400:
        out.append(_pf(d, p, "OPX-009", "storage.tsdb.retention.time", "retention " + str(rt)))
    out.extend(_proc_dir(d, p, "storage.tsdb.path"))
    _follow_cfg(d, p, "prometheus")
    return out

def _follow_cfg(d: Doc, p: Proc, kind: str) -> None:
    cf_ = p.get("config.file")
    if isinstance(cf_, str) and cf_ and CONFIG.get("follow_references", True) and _resolve(d, cf_).is_file():
        d.refs.append((kind, _resolve(d, cf_)))

def _proc_dir(d: Doc, p: Proc, flag: str) -> List[Dict[str, Any]]:
    val = p.get(flag)
    if not isinstance(val, str) or is_reference(val) or not CONFIG.get("check_perms", True):
        return []
    rp = _resolve(d, val)
    if rp.is_dir() and is_world_writable(rp):
        return [_pf(d, p, "OPX-011", flag, "--" + flag + "=" + val + " mode " + mode_str(rp))]
    return []

def check_alertmanager_flags(d: Doc, p: Proc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    cl = None if p.get("cluster.listen-address") is True else p.get("cluster.listen-address")
    disabled = cl is not None and str(cl).strip().strip("'\"") == ""
    peers = [str(x) for x in p.all("cluster.peer") if isinstance(x, str) and x]
    tlsc = p.get("cluster.tls-config")
    if disabled:
        out.append(_pf(d, p, "OPX-083", "cluster.listen-address", "clustering disabled"))
    else:
        addr = str(cl) if cl else "0.0.0.0:9094"
        host, _port = split_listen(addr)
        net = host_scope(host) not in ("loopback", "unix")
        if net and not (isinstance(tlsc, str) and tlsc):
            if peers:
                out.append(_pf(d, p, "OPX-080", "cluster.listen-address", "cluster " + addr + " peers " +
                               ", ".join(peers[:3]) + " — no --cluster.tls-config"))
            else:
                out.append(_pf(d, p, "OPX-081", "cluster.listen-address", "cluster " + addr +
                               (" (default)" if not cl else "") + ", no peers, no TLS"))
        else:
            out.append(_pf(d, p, "OPX-083", "cluster.tls-config", "cluster " + addr +
                           (" with TLS " + str(tlsc) if tlsc else " loopback")))
            if isinstance(tlsc, str) and tlsc and not is_reference(tlsc) and not _resolve(d, tlsc).exists():
                out.append(_pf(d, p, "OPX-027", "cluster.tls-config", "--cluster.tls-config=" + tlsc + " (not found)"))
    out.extend(_proc_dir(d, p, "storage.path"))
    _follow_cfg(d, p, "alertmanager")
    return out

def check_pushgateway_flags(d: Doc, p: Proc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    wc = proc_webcfg(p)
    if tb(p.get("web.enable-admin-api")):
        out.append(_pf(d, p, "OPX-090", "web.enable-admin-api", "--web.enable-admin-api" +
                       (" (behind web config)" if wc else ""), severity="medium" if wc else None))
    return out

def check_node_flags(d: Doc, p: Proc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for td in p.all("collector.textfile.directory"):
        if not isinstance(td, str) or not td or is_reference(td):
            continue
        for one in td.split(","):
            rp = _resolve(d, one)
            if rp.exists() and CONFIG.get("check_perms", True) and (is_world_writable(rp) or is_group_writable(rp)):
                out.append(_pf(d, p, "OPX-101", "collector.textfile.directory", one + " mode " + mode_str(rp),
                               severity=None if is_world_writable(rp) else "medium"))
    if tb(p.get("collector.systemd")):
        inc = p.get("collector.systemd.unit-include") or p.get("collector.systemd.unit-whitelist")
        out.append(_pf(d, p, "OPX-102", "collector.systemd", "--collector.systemd" +
                       (" (unit-include " + str(inc) + ")" if inc else " (all units)"),
                       severity="low" if inc else None))
    if tb(p.get("collector.processes")):
        out.append(_pf(d, p, "OPX-103", "collector.processes", "--collector.processes"))
    return out

def check_blackbox_flags(d: Doc, p: Proc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    cf_ = p.get("config.file")
    if isinstance(cf_, str) and cf_ and CONFIG.get("follow_references", True):
        rp = _resolve(d, cf_)
        if rp.is_file():
            d.refs.append(("blackbox", rp))
    return out

_PROC_CHECKS: Dict[str, Any] = {
    "prometheus": check_prometheus_flags, "alertmanager": check_alertmanager_flags,
    "pushgateway": check_pushgateway_flags, "node_exporter": check_node_flags,
    "blackbox_exporter": check_blackbox_flags,
}

def flags_summary(d: Doc) -> Dict[str, Any]:
    s: Dict[str, Any] = {"role": ", ".join(sorted({p.binary for p in d.procs})) or "no component found"}
    for p in d.procs[:4]:
        s[p.binary] = (str(len(p.flags)) + " flags, listen " + ",".join(proc_listens(p)) +
                       (", web config" if proc_webcfg(p) else ", no web config") +
                       (", User=" + (p.unit.get("User") or "root") if p.is_unit else ""))
    return s

def audit_flags(d: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if not d.procs:
        ff.append(finding("OPX-133", file=d.display, evidence="no Prometheus-stack component invocation found",
                          title="No component flags found"))
        return ff
    for p in d.procs:
        if p.binary not in COMPONENTS:
            ff.append(finding("OPX-133", file=d.display, line=p.line,
                              evidence="unknown binary — pass a filename hint (e.g. node_exporter.service)"))
            continue
        _safe_run(ff, lambda p=p: check_proc_web(d, p), d.display)
        _safe_run(ff, lambda p=p: check_proc_secrets(d, p), d.display)
        _safe_run(ff, lambda p=p: check_proc_unit(d, p), d.display)
        _safe_run(ff, lambda p=p: _PROC_CHECKS[p.binary](d, p), d.display)
        ff.append(finding("OPX-133", file=d.display, line=p.line,
                          evidence=p.binary + ": " + " ".join("--" + k for k in p.order[:12]) +
                          (" …" if len(p.order) > 12 else "")))
    return ff
