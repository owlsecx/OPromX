from __future__ import annotations

from typing import Any, Dict, List

from .document_model import Doc
from .safe_run import _safe_run
from .shared_checks import _has_auth, check_dir_writable, check_http_client_secrets, check_hygiene
from .shared_knowledge import _AUTH_BLOCKS, _SD_KEYS, _SD_URL_FIELDS
from .value_helpers import as_list, dget, is_metadata_host, is_network, mask_url, parse_url, tb

# ═══════════════════════════════════════════════════════════════
# Prometheus (prometheus.yml) checks
# ═══════════════════════════════════════════════════════════════


def job_targets(job: Dict[str, Any]) -> List[str]:
    out: List[str] = []
    for sc in as_list(job.get("static_configs")):
        if isinstance(sc, dict):
            out.extend(str(t) for t in as_list(sc.get("targets")) if t is not None)
    return out

def job_uses_sd(job: Dict[str, Any]) -> bool:
    return any(job.get(k) for k in _SD_KEYS + ("file_sd_configs", "dns_sd_configs", "ec2_sd_configs",
                                               "gce_sd_configs", "azure_sd_configs", "digitalocean_sd_configs"))

def _target_host(t: str) -> str:
    _s, host, _p, _pa = parse_url(t)
    return host

def _is_push_or_federation(job: Dict[str, Any]) -> bool:
    name = str(job.get("job_name", "")).lower()
    return ("push" in name or "federat" in name or str(job.get("metrics_path", "")).startswith("/federate"))

def check_prom_jobs(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    data = d.data
    gl = data.get("global") if isinstance(data.get("global"), dict) else {}
    jobs = [j for j in as_list(data.get("scrape_configs")) if isinstance(j, dict)]
    no_limit: List[str] = []
    for i, job in enumerate(jobs):
        jp = "scrape_configs[" + str(i) + "]"
        name = str(job.get("job_name", "#" + str(i)))
        scheme = str(job.get("scheme", "http")).lower()
        targets = job_targets(job)
        if tb(job.get("honor_labels")) and not _is_push_or_federation(job):
            out.append(d.f("OPX-050", jp + ".honor_labels", "job " + name + " honor_labels: true"))
        net_targets = [t for t in targets if is_network(_target_host(t))]
        dynamic = job_uses_sd(job)
        if scheme == "http" and _has_auth(job) and (net_targets or (dynamic and not targets)):
            ev = "job " + name + " scheme http + " + ",".join(k for k in _AUTH_BLOCKS if job.get(k))
            ev += " → " + (", ".join(mask_url(x) for x in net_targets[:3]) if net_targets else "service-discovered targets")
            out.append(d.f("OPX-043", jp + ".scheme" if "scheme" in job else jp, ev))
        if not job.get("sample_limit") and not gl.get("sample_limit"):
            no_limit.append(name)
        for t in targets + [str(job.get("proxy_url", ""))]:
            h = _target_host(t) if t else ""
            if h and is_metadata_host(h):
                out.append(d.f("OPX-055", jp, "job " + name + " target " + mask_url(t)))
        for k, sd in job.items():
            if k == "file_sd_configs":
                for j, fs in enumerate(as_list(sd)):
                    if isinstance(fs, dict):
                        for fn in as_list(fs.get("files")):
                            out.extend(check_dir_writable(d, jp + ".file_sd_configs[" + str(j) + "].files",
                                                          fn, "OPX-051"))
            elif k in _SD_KEYS:
                for j, sdc in enumerate(as_list(sd)):
                    if not isinstance(sdc, dict):
                        continue
                    for fld in _SD_URL_FIELDS:
                        for u in as_list(sdc.get(fld)):
                            if not isinstance(u, str) or not u:
                                continue
                            sch, host, _p, _pa = parse_url(u)
                            explicit_https = str(sdc.get("scheme", "")).lower() == "https"
                            if sch == "http" and is_network(host) and ("://" in u or not explicit_https) \
                                    and ("://" in u or k != "kubernetes_sd_configs"):
                                out.append(d.f("OPX-059", jp + "." + k + "[" + str(j) + "]." + fld,
                                               k + " " + fld + " " + mask_url(u)))
                    if str(sdc.get("scheme", "")).lower() == "http" and _has_auth(sdc):
                        out.append(d.f("OPX-059", jp + "." + k + "[" + str(j) + "].scheme",
                                       k + " scheme http with credentials"))
    if no_limit and jobs:
        out.append(d.f("OPX-054", "scrape_configs", str(len(no_limit)) + "/" + str(len(jobs)) +
                       " job(s) without sample_limit: " + ", ".join(no_limit[:5]) + (" …" if len(no_limit) > 5 else "")))
    return out

def check_prom_remote(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for sect, rid in (("remote_write", "OPX-044"), ("remote_read", "OPX-045")):
        for i, rw in enumerate(as_list(d.data.get(sect))):
            u = str(rw.get("url", "")) if isinstance(rw, dict) else ""
            sch, host, _po, _pa = parse_url(u)
            if sch == "http" and is_network(host):
                out.append(d.f(rid, sect + "[" + str(i) + "].url", "url " + mask_url(u)))
    return out

def check_prom_alerting(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    al = d.data.get("alerting")
    if not isinstance(al, dict):
        return out
    for i, am in enumerate(as_list(al.get("alertmanagers"))):
        if not isinstance(am, dict):
            continue
        p = "alerting.alertmanagers[" + str(i) + "]"
        scheme = str(am.get("scheme", "http")).lower()
        targets = job_targets(am)
        net = [t for t in targets if is_network(_target_host(t))]
        if scheme == "http" and (net or (job_uses_sd(am) and not targets)):
            out.append(d.f("OPX-047", p + (".scheme" if "scheme" in am else ""),
                           "scheme http → " + (", ".join(mask_url(x) for x in net[:3]) if net else "service-discovered Alertmanagers")))
    return out

def check_prom_rules(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for i, rf in enumerate(as_list(d.data.get("rule_files"))):
        out.extend(check_dir_writable(d, "rule_files[" + str(i) + "]", rf, "OPX-052"))
    for i, sf in enumerate(as_list(d.data.get("scrape_config_files"))):
        out.extend(check_dir_writable(d, "scrape_config_files[" + str(i) + "]", sf, "OPX-051"))
    return out

def prom_summary(d: Doc) -> Dict[str, Any]:
    data = d.data
    jobs = [j for j in as_list(data.get("scrape_configs")) if isinstance(j, dict)]
    gl = data.get("global") if isinstance(data.get("global"), dict) else {}
    return {"role": "Prometheus server config", "jobs": len(jobs),
            "scrape_interval": gl.get("scrape_interval", "1m (default)"),
            "https_jobs": sum(1 for j in jobs if str(j.get("scheme", "http")).lower() == "https"),
            "auth_jobs": sum(1 for j in jobs if _has_auth(j)), "remote_write": len(as_list(data.get("remote_write"))),
            "remote_read": len(as_list(data.get("remote_read"))),
            "alertmanagers": len(as_list(dget(data, "alerting", "alertmanagers"))),
            "rule_files": len(as_list(data.get("rule_files")))}

def audit_prometheus(d: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for fn in (lambda x: check_http_client_secrets(x, x.data), check_prom_jobs, check_prom_remote,
               check_prom_alerting, check_prom_rules, check_hygiene):
        _safe_run(ff, lambda fn=fn: fn(d), d.display)
    if not any(f["category"] == "secrets" and f["severity"] in ("critical", "high") for f in ff):
        ff.append(d.f("OPX-060", "", "credentials referenced via *_file only"))
    return ff
