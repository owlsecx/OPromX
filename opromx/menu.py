from __future__ import annotations

import sys
import time

from .identity_constants import __website__
from .colour_design_system import C, clear, color, no_color, pause, terminal_width
from .interactive_modules import _module_audit_kind, module_about, module_audit_root, module_demo, module_explain, module_hardening_template, module_rules, module_scan_local, module_settings
from .ui_primitives import banner, err, warn

# ═══════════════════════════════════════════════════════════════
# Main menu
# ═══════════════════════════════════════════════════════════════


_MENU_ITEMS = [
    ("1",  C.GREEN,   "Audit prometheus.yml",  "scrape / remote_write / alerting"),
    ("2",  C.GREEN,   "Audit web-config.yml",  "TLS & bcrypt basic auth"),
    ("3",  C.GREEN,   "Audit alertmanager.yml", "receivers, SMTP, webhooks"),
    ("4",  C.GREEN,   "Audit blackbox.yml",    "prober modules / SSRF"),
    ("5",  C.GREEN,   "Audit Flags / Unit",    "systemd ExecStart / defaults file"),
    ("6",  C.GREEN,   "Audit Offline Root",    "discover & audit a mounted tree"),
    ("7",  C.GREEN,   "Scan This Host",        "find configs locally (read-only)"),
    ("T",  C.MAGENTA, "Hardened Templates",    "secure baselines for every component"),
    ("R",  C.MAGENTA, "Rule Catalogue",        "IDs, severity, CWE, ATT&CK"),
    ("E",  C.MAGENTA, "Explain Rule",          "details & remediation for one rule"),
    ("D",  C.BLUE,    "Self-Test Demo",        "weak vs hardened sets"),
    ("S",  C.YELLOW,  "Settings",              "thresholds, filters, masking ..."),
    ("A",  C.YELLOW,  "About",                 "version & scoring model"),
    ("X",  C.RED,     "Exit",                  ""),
]

_DISPATCH = {
    "1": lambda: _module_audit_kind("prometheus"),
    "2": lambda: _module_audit_kind("web"),
    "3": lambda: _module_audit_kind("alertmanager"),
    "4": lambda: _module_audit_kind("blackbox"),
    "5": lambda: _module_audit_kind("flags"),
    "6": module_audit_root,
    "7": module_scan_local,
    "T": module_hardening_template,
    "R": module_rules,
    "E": module_explain,
    "D": module_demo,
    "S": module_settings,
    "A": module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<22}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            try:
                pause()
            except EOFError:
                print()
                sys.exit(0)
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
