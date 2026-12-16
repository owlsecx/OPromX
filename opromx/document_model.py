from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import json

from .flag_parser import Proc, parse_flags_text
from .path_helpers import Ctx
from .rule_catalogue import finding
from .yaml_parser import ParseError, parse_yaml

# ═══════════════════════════════════════════════════════════════
# Document model
# ═══════════════════════════════════════════════════════════════


class Doc:
    """One parsed configuration file (YAML kinds) or one flags source (units / text)."""

    def __init__(self, kind: str, path: Optional[Path], ctx: Ctx, display: Optional[str] = None,
                 text: Optional[str] = None) -> None:
        self.kind = kind
        self.path = path
        self.ctx = ctx
        self.display = display or (ctx.display(path) if path else "<text>")
        self.text: Optional[str] = text
        self.data: Any = {}
        self.lines: Dict[str, int] = {}
        self.dups: List[Tuple[str, int]] = []
        self.warnings: List[Tuple[str, int]] = []
        self.errors: List[Tuple[str, int]] = []
        self.read_error = ""
        self.procs: List[Proc] = []
        self.refs: List[Tuple[str, Path]] = []        # (kind, path) discovered references

    def load(self) -> "Doc":
        if self.text is None and self.path is not None:
            try:
                self.text = self.path.read_text(encoding="utf-8", errors="replace")
            except OSError as e:
                self.read_error = str(e)
                return self
        text = self.text or ""
        if self.kind == "flags":
            self.procs = parse_flags_text(text, self.path.name if self.path else "")
            return self
        try:
            if text.lstrip().startswith("{"):
                self.data = json.loads(text)
                self.lines = {}
            else:
                self.data, self.lines, self.dups, self.warnings = parse_yaml(text)
        except ParseError as e:
            self.errors.append((e.msg, e.line))
        except ValueError as e:
            self.errors.append((str(e).split(":")[0], getattr(e, "lineno", 0)))
        if not isinstance(self.data, dict):
            self.errors.append(("top level is not a mapping", 1))
            self.data = {}
        return self

    @property
    def base(self) -> Optional[Path]:
        return self.path.parent if self.path else None

    def line(self, path: str) -> int:
        while path:
            if path in self.lines:
                return self.lines[path]
            if "." in path or "[" in path:
                cut = max(path.rfind("."), path.rfind("["))
                path = path[:cut]
            else:
                break
        return 0

    def f(self, rid: str, path: str = "", evidence: str = "", line: int = 0, **kw: Any) -> Dict[str, Any]:
        return finding(rid, evidence=evidence, file=self.display, line=line or self.line(path), **kw)

def walk_nodes(node: Any, path: str = "") -> List[Tuple[str, Dict[str, Any]]]:
    """All dict nodes with their dotted / indexed path."""
    out: List[Tuple[str, Dict[str, Any]]] = []
    if isinstance(node, dict):
        out.append((path, node))
        for k, v in node.items():
            out.extend(walk_nodes(v, (path + "." + str(k)) if path else str(k)))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            out.extend(walk_nodes(v, path + "[" + str(i) + "]"))
    return out

def walk_strings(node: Any, path: str = "") -> List[Tuple[str, str, str]]:
    """(path, key, value) for every string leaf."""
    out: List[Tuple[str, str, str]] = []
    items = ([((path + "." + str(k)) if path else str(k), str(k), v) for k, v in node.items()] if isinstance(node, dict)
             else [(path + "[" + str(i) + "]", path.rsplit(".", 1)[-1], v) for i, v in enumerate(node)]
             if isinstance(node, list) else [])
    for p, k, v in items:
        if isinstance(v, str):
            out.append((p, k, v))
        else:
            out.extend(walk_strings(v, p))
    return out
