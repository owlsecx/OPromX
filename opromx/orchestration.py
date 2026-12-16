from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
import time

from .identity_constants import __version__
from .alertmanager_checks import am_summary, audit_alertmanager
from .blackbox_checks import audit_blackbox, blackbox_summary
from .colour_design_system import C
from .config import CONFIG
from .document_model import Doc
from .finding_model import KINDS, SEVERITIES, _SEV_PENALTY, _SEV_RANK, sev_at_least
from .flag_checks import audit_flags, flags_summary
from .path_helpers import Ctx
from .prometheus_checks import audit_prometheus, prom_summary
from .rule_catalogue import finding
from .safe_run import _safe_run
from .shared_checks import check_hygiene, check_perms
from .ui_primitives import stamp
from .web_checks import audit_web, web_summary

# ═══════════════════════════════════════════════════════════════
# Audit orchestration & scoring
# ═══════════════════════════════════════════════════════════════


def _letter(score: int) -> str:
    for th, g in ((95, "A+"), (85, "A"), (75, "B"), (60, "C"), (45, "D"), (30, "E")):
        if score >= th:
            return g
    return "F"

_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}

def grade_color(g: str) -> str:
    return _GRADE_COLOR.get(g, C.WHITE)

def compute_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    pen = 0
    per_rule: Dict[str, int] = {}
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        p = _SEV_PENALTY.get(f["severity"], 0)
        n = per_rule[f["rule"]] = per_rule.get(f["rule"], 0) + 1    # diminishing returns per rule
        pen += int(p / n)
    score = max(0, 100 - pen)
    g = _letter(score)
    if counts["critical"] and g not in ("E", "F"):
        g = "E"
    elif counts["high"] >= 3 and g in ("A+", "A", "B", "C"):
        g = "D"
    return {"score": score, "grade": g, "counts": counts}

def dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Dict[Tuple[str, str, str, int], Dict[str, Any]] = {}
    for f in findings:
        seen.setdefault((f["rule"], f["evidence"], f["file"], f["line"]), f)
    return list(seen.values())

def sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(findings, key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["rule"],
                                           f["file"], f["line"]))


_AUDITORS: Dict[str, Tuple[Any, Any]] = {
    "prometheus":   (audit_prometheus, prom_summary),
    "web":          (audit_web, web_summary),
    "alertmanager": (audit_alertmanager, am_summary),
    "blackbox":     (audit_blackbox, blackbox_summary),
    "flags":        (audit_flags, flags_summary),
}

def audit_doc(d: Doc) -> Dict[str, Any]:
    t0 = time.time()
    if d.text is None and not d.read_error:
        d.load()
    ff: List[Dict[str, Any]] = []
    if d.read_error:
        ff.append(finding("OPX-128", file=d.display, evidence=d.read_error))
    summary: Dict[str, Any] = {}
    role = KINDS.get(d.kind, d.kind)
    if d.text is not None and d.kind != "flags" and d.errors and not d.data:
        ff.extend(check_hygiene(d))
        ff.append(finding("OPX-126", file=d.display, evidence="unparsable — security checks skipped"))
    elif d.text is not None:
        fn, sfn = _AUDITORS[d.kind]
        ff.extend(fn(d))
        try:
            summary = sfn(d)
            role = summary.get("role", role)
        except Exception as e:
            ff.append(finding("OPX-127", file=d.display, evidence=type(e).__name__ + ": " + str(e)))
        _safe_run(ff, lambda: check_perms(d, ff), d.display)
        if d.kind != "flags":
            ff.append(finding("OPX-126", file=d.display,
                              evidence=role + ", " + str(len(d.data) if isinstance(d.data, dict) else 0) +
                              " top-level keys"))
    ff = sort_findings(dedupe(ff))
    return {
        "target": d.display, "path": str(d.path) if d.path else d.display,
        "kind": d.kind, "role": role, "summary": summary, "findings": ff,
        "score": compute_score(ff), "elapsed": round(time.time() - t0, 3),
        "timestamp": stamp(utc=True) + "Z", "refs": [[k, str(p)] for k, p in d.refs],
    }

def audit_targets(targets: Dict[str, List[Path]], ctx: Ctx, texts: Optional[List[Tuple[str, str]]] = None,
                  follow: Optional[bool] = None) -> Dict[str, Any]:
    """targets: kind → list of files. texts: (label, command text) pairs audited as flags."""
    reports: List[Dict[str, Any]] = []
    follow = CONFIG.get("follow_references", True) if follow is None else follow
    done: Set[str] = set()
    queue: List[Tuple[str, Optional[Path], Optional[str], Optional[str]]] = [
        (kind, p, None, None) for kind in ("flags", "prometheus", "web", "alertmanager", "blackbox")
        for p in targets.get(kind, [])]
    queue += [("flags", None, txt, label) for label, txt in texts or []]
    while queue:
        kind, p, txt, label = queue.pop(0)
        key = kind + ":" + (str(p.resolve()) if p else "text:" + str(label))
        if key in done:
            continue
        done.add(key)
        d = Doc(kind, p, ctx, display=label, text=txt) if p is None else Doc(kind, p, ctx)
        rep = audit_doc(d.load())
        reports.append(rep)
        if follow:
            for rk, rp in d.refs:
                if rk + ":" + str(rp.resolve()) not in done:
                    queue.append((rk, rp, None, None))
    allf = [f for r in reports for f in r["findings"]]
    return {"tool": "OPromX", "version": __version__, "generated": stamp(utc=True) + "Z",
            "root": str(ctx.root) if ctx.root else None, "reports": reports,
            "overall": compute_score(allf)}

def filter_min(result: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if min_sev in ("info", "pass", ""):
        return result
    return dict(result, reports=[dict(r, findings=[f for f in r["findings"] if sev_at_least(f["severity"], min_sev)])
                                 for r in result["reports"]])

def worst_severity(result: Dict[str, Any]) -> str:
    sevs = [f["severity"] for r in result["reports"] for f in r["findings"]]
    return max(sevs + ["pass"], key=lambda s: _SEV_RANK.get(s, 0))
