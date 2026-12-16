from __future__ import annotations

from typing import Any, Dict, List, Optional, Set, Tuple
import re
import shlex

from .shared_knowledge import _BIN_RE
from .value_helpers import as_list

# ═══════════════════════════════════════════════════════════════
# Flag parser (systemd / defaults / command text)
# ═══════════════════════════════════════════════════════════════


_BOOL_FLAG_RE = re.compile(r"(^|\.)(enable|disable|no-)|^collector\.[a-z0-9_]+$|lockfile|consistency-check", re.I)
_UNIT_KEYS: Set[str] = set("User Group DynamicUser NoNewPrivileges ProtectSystem ProtectHome PrivateTmp "
                           "AmbientCapabilities CapabilityBoundingSet EnvironmentFile ReadWritePaths".split())
_MULTI_FLAGS: Set[str] = {"web.listen-address", "cluster.peer", "enable-feature", "collector.textfile.directory"}

def norm_bin(name: str) -> str:
    return name.lower().replace("-", "_")

def _tokenize_cmd(cmd: str) -> List[str]:
    try:
        return shlex.split(cmd, posix=True)
    except ValueError:
        return cmd.split()

def parse_flag_tokens(tokens: List[str], flags: Optional[Dict[str, Any]] = None) -> Tuple[Dict[str, Any], List[str]]:
    """Kingpin-style flags: --a.b=c, --a.b c, --no-a.b, -a.b=c (legacy single dash); repeatable flags → list."""
    flags = {} if flags is None else flags
    order: List[str] = []
    i = 0
    while i < len(tokens):
        t = tokens[i]
        i += 1
        if not t.startswith("-") or t in ("-", "--"):
            continue
        name, val = t.lstrip("-"), None
        if "=" in name:
            name, val = name.split("=", 1)
        elif not _BOOL_FLAG_RE.search(name) and i < len(tokens) and not tokens[i].startswith("-"):
            val, i = tokens[i], i + 1
        if not re.match(r"^[A-Za-z][\w.\-]*$", name):
            continue
        if val is None:
            name, val = (name[3:], False) if name.startswith("no-") else (name, True)
        elif val.lower() in ("true", "false") and _BOOL_FLAG_RE.search(name):
            val = val.lower() == "true"
        if name in flags and name in _MULTI_FLAGS:
            flags[name] = as_list(flags[name]) + [val]
        else:
            flags[name] = val
        order.append(name)
    return flags, order

class Proc:
    """One component invocation (binary + flags + systemd context)."""

    def __init__(self, binary: str, line: int) -> None:
        self.binary, self.line, self.cmd, self.is_unit = binary, line, "", False
        self.flags: Dict[str, Any] = {}
        self.order: List[str] = []
        self.unit: Dict[str, str] = {}
        self.env: Dict[str, str] = {}

    def get(self, name: str, default: Any = None) -> Any:
        return self.flags.get(name, default)

    def all(self, name: str) -> List[Any]:
        return as_list(self.flags.get(name))

def _logical_lines(text: str) -> List[Tuple[int, str]]:
    """Join backslash-continued lines, keeping the first line number."""
    out: List[Tuple[int, str]] = []
    buf, start = "", 0
    for ln, raw in enumerate(text.splitlines(), 1):
        start = start if buf else ln
        s = raw.rstrip()
        if s.endswith("\\"):
            buf += s[:-1] + " "
            continue
        out.append((start, buf + s))
        buf = ""
    if buf:
        out.append((start, buf))
    return out

def parse_flags_text(text: str, hint: str = "") -> List[Proc]:
    """Extract component invocations from a unit file, an env/defaults file or free command text."""
    procs: List[Proc] = []
    unit: Dict[str, str] = {}
    env: Dict[str, str] = {}
    extra: List[Tuple[int, str]] = []
    hm = _BIN_RE.search(" " + hint.lower() + " ")
    hint_bin = norm_bin(hm.group(1)) if hm else ""
    for ln, line in _logical_lines(text):
        s = line.strip()
        if not s or s.startswith(("#", ";", "[")):
            continue
        um = re.match(r"^([A-Za-z]+)\s*=\s*(.*)$", s)
        if um and um.group(1) in _UNIT_KEYS:
            unit[um.group(1)] = um.group(2).strip()
            continue
        if um and um.group(1) == "Environment":
            env.update(p.split("=", 1) for p in _tokenize_cmd(um.group(2)) if "=" in p)
            continue
        em = re.match(r"^(?:export\s+)?([A-Z][A-Z0-9_]*)\s*=\s*(.*)$", s)
        if em:                                            # /etc/default style: ARGS="--flag ..."
            val = em.group(2).strip().strip("'\"")
            if re.search(r"(^|\s)--?[a-z]+[.-][a-z]", val):
                extra.append((ln, val))
            else:
                env[em.group(1)] = val
            continue
        xm = re.match(r"^ExecStart\s*=\s*[-@+!:]*(.*)$", s)
        if um and not xm:
            continue
        cmd = xm.group(1) if xm else s
        bm = _BIN_RE.search(" " + cmd.split("--", 1)[0] + " ")
        if not bm and not xm:
            if re.match(r"^-?\s*['\"]?--[a-z]", s) and (procs or hint_bin):   # compose / k8s "- --flag=…"
                extra.append((ln, s.lstrip("- ").strip("'\"")))
            continue
        p = Proc(norm_bin(bm.group(1)) if bm else (hint_bin or "unknown"), ln)
        p.cmd = cmd
        p.flags, p.order = parse_flag_tokens(_tokenize_cmd(cmd))
        procs.append(p)
    if extra:
        if not procs:
            procs.append(Proc(hint_bin or "unknown", extra[0][0]))
        for _ln, a in extra:
            procs[-1].order.extend(parse_flag_tokens(_tokenize_cmd(a), procs[-1].flags)[1])
            procs[-1].cmd = (procs[-1].cmd + " " + a).strip()
    is_unit = bool(re.search(r"^\s*\[(Service|Unit)\]", text, re.M))
    for p in procs:
        p.unit, p.env, p.is_unit = dict(unit), dict(env), is_unit
    return procs
