from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .identity_constants import __author__, __license__, __version__, __website__
from .colour_design_system import C, color
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .demo_selftest import run_demo
from .discovery import discover
from .finding_model import KINDS, SEVERITIES, sev_label
from .hardened_templates import HARDENED_TEMPLATES, explain_rule, template_text
from .orchestration import audit_targets, filter_min
from .path_helpers import Ctx
from .rendering import render_result, top_actions
from .rule_catalogue import RULES
from .save_clipboard import _safe_name, offer_export, offer_save
from .ui_primitives import ask, confirm, err, hint, info, menu_choice, ok, print_header, progress_bar, section, spinner_run, table, warn

# ═══════════════════════════════════════════════════════════════
# Interactive modules
# ═══════════════════════════════════════════════════════════════


def _ask_path(prompt: str, must_dir: bool = False) -> Optional[Path]:
    raw = ask(prompt).strip().strip("'\"")
    if not raw:
        err("No path entered.")
        return None
    p = Path(raw).expanduser()
    if not (p.is_dir() if must_dir else p.is_file()):
        err(("Not a directory: " if must_dir else "Not found: ") + str(p))
        return None
    return p

def _run_and_show(targets: Dict[str, List[Path]], ctx: Ctx, label: str = "",
                  texts: Optional[List[Tuple[str, str]]] = None) -> None:
    allp = [p for v in targets.values() for p in v]
    if not allp and not texts:
        warn("Nothing to audit.")
        return
    for i, p in enumerate(allp, 1):
        print(progress_bar(i, len(allp), label=ctx.display(p)[-40:]), end="\r")
    if allp:
        print()
    res = spinner_run(lambda: audit_targets(targets, ctx, texts=texts), "auditing")
    _show_result(res, label)

def _show_result(res: Dict[str, Any], label: str) -> None:
    res = filter_min(res, CONFIG.get("min_severity", "info"))
    render_result(res, verbose=True)
    acts = top_actions(res)
    if acts:
        section("Top priority fixes")
        for i, f in enumerate(acts, 1):
            print("  │ " + str(i) + ". " + sev_label(f["severity"]) + " " + f["title"])
    offer_export(res, label)

_KIND_HINTS: Dict[str, str] = {
    "prometheus":   "prometheus.yml — scrape jobs, remote_write / remote_read, alerting, rule_files.",
    "web":          "web-config.yml used by --web.config.file (TLS + bcrypt basic auth).",
    "alertmanager": "alertmanager.yml — global SMTP / Slack settings, receivers, routes, templates.",
    "blackbox":     "blackbox.yml — prober modules (http / tcp / icmp / dns / grpc).",
    "flags":        "systemd unit (*.service), /etc/default/<component> file or any text with the command line.",
}

def _module_audit_kind(kind: str) -> None:
    print_header("Audit — " + KINDS[kind])
    hint(_KIND_HINTS[kind])
    p = _ask_path("Path to file")
    if p:
        _run_and_show({kind: [p]}, Ctx(None), _safe_name(str(p)))

def _discover_and_run(base: Path, ctx: Ctx, label: str, whole: bool = False) -> None:
    info("Discovering Prometheus-stack configuration under " + str(base) + " ...")
    found = spinner_run(lambda: discover(base, whole=whole), "discovering")
    n = sum(len(v) for v in found.values())
    if not n:
        warn("No Prometheus / Alertmanager / exporter configuration found under " + str(base))
        return
    for k, v in found.items():
        for f in v:
            ok(k.ljust(12) + " " + ctx.display(f))
    _run_and_show(found, ctx, label)

def module_audit_root() -> None:
    print_header("Audit an offline filesystem tree (--root)")
    hint("e.g. a mounted image, container export or backup — absolute paths resolve inside the root.")
    p = _ask_path("Root directory", must_dir=True)
    if not p:
        return
    ctx = Ctx(str(p))
    _discover_and_run(ctx.root or p, ctx, _safe_name(str(p)))

def module_scan_local() -> None:
    print_header("Scan this host")
    hint("Searches /etc/prometheus, /etc/alertmanager, systemd units, /etc/default, /opt ... Read-only.")
    _discover_and_run(Path("/"), Ctx(None), "localhost")

def module_rules() -> None:
    print_header("Rule catalogue")
    rows = [[rid, sev_label(r["severity"]), r["product"], r["title"], r["cwe"], r["mitre"]] for rid, r in sorted(RULES.items())]
    table(["ID", "Severity", "Component", "Title", "CWE", "ATT&CK"], rows, max_col=56)
    print()
    info(str(len(RULES)) + " rules.")

def module_explain() -> None:
    print_header("Explain a rule")
    rid = ask("Rule ID (e.g. OPX-001 or 1)")
    txt = explain_rule(rid) if rid else None
    if not txt:
        err("Unknown rule: " + rid)
        return
    print(color(txt, C.WHITE))

def module_demo() -> None:
    print_header("Self-test demo")
    rc = run_demo(verbose=confirm("Show the full demo reports?", False))
    (ok if rc == 0 else err)("Demo exit code " + str(rc))

def module_hardening_template() -> None:
    print_header("Hardened configuration templates")
    keys = list(HARDENED_TEMPLATES)
    opts = {str(i): HARDENED_TEMPLATES[k][0] for i, k in enumerate(keys, 1)}
    ch = menu_choice(opts, "Template")
    if not ch:
        return
    text = template_text(keys[int(ch) - 1])
    print(color(text, C.GREEN))
    offer_save(text, HARDENED_TEMPLATES[keys[int(ch) - 1]][0])

def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<18} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
            if k == "show_secrets" and CONFIG[k]:
                warn("Secrets will be printed in clear text in reports.")
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, int):
                    nv: Any = int(v)
                    if not 1 <= nv <= 100000:
                        raise ValueError("value must be 1–100000")
                else:
                    allowed = SEVERITIES if k == "min_severity" else ["none"] + SEVERITIES[:5] if k == "fail_on" else None
                    if allowed and v not in allowed:
                        raise ValueError("one of " + ", ".join(allowed))
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")


def module_about() -> None:
    print_header("About OPromX")
    print()
    info(f"Version : {__version__} — Professional Edition")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"License : {__license__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {len(RULES)}")
    hint("Offline by design: files are only read — never modified, no network connections.")
    hint("Grafana is out of scope — use OGrafanaX for grafana.ini / provisioning.")
    hint("Secrets (passwords, tokens, webhook URLs, hashes) are always masked unless show_secrets is enabled.")
    hint("Audit only systems you own or are authorised to assess.")
