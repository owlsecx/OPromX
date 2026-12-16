from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple
import json
import re

# ═══════════════════════════════════════════════════════════════
# YAML subset parser (stdlib only)
# ═══════════════════════════════════════════════════════════════


class ParseError(Exception):
    def __init__(self, msg: str, line: int = 0) -> None:
        super().__init__(msg)
        self.msg, self.line = msg, line

def _yaml_strip_comment(s: str) -> str:
    out: List[str] = []
    q = ""
    for i, ch in enumerate(s):
        if q:
            if ch == q and not (q == '"' and i and s[i - 1] == "\\"):
                q = ""
        elif ch in "'\"" and (i == 0 or s[i - 1] in " \t:[{,-"):
            q = ch
        elif ch == "#" and (i == 0 or s[i - 1] in " \t"):
            break
        out.append(ch)
    return "".join(out).rstrip()

def _bracket_balance(s: str) -> int:
    bal, q = 0, ""
    for i, ch in enumerate(s):
        if q:
            q = "" if ch == q else q
        elif ch in "'\"" and (i == 0 or s[i - 1] in " \t:[{,"):
            q = ch
        elif ch in "[{":
            bal += 1
        elif ch in "]}":
            bal -= 1
    return bal

_Y_CONST: Dict[str, Any] = {"true": True, "yes": True, "on": True, "false": False, "no": False, "off": False,
                            "null": None, "~": None}
_Y_DQ_ESC = {"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\", "/": "/", "0": "\0"}

def _unquote(v: str) -> str:
    if len(v) >= 2 and v[0] == v[-1] == "'":
        return v[1:-1].replace("''", "'")
    if len(v) >= 2 and v[0] == v[-1] == '"':
        return re.sub(r"\\(u[0-9a-fA-F]{4}|.)", lambda m: chr(int(m.group(1)[1:], 16)) if len(m.group(1)) == 5
                      else _Y_DQ_ESC.get(m.group(1), m.group(1)), v[1:-1])
    return v

def yaml_scalar(v: str) -> Any:
    v = v.strip()
    if not v:
        return None
    if v[0] in "'\"":
        return _unquote(v)
    if v[0] in "[{":
        return _flow_parse(v, 0)[0]
    if v.startswith(("&", "!!")):               # anchor / explicit tag on a scalar
        parts = v.split(None, 1)
        return yaml_scalar(parts[1]) if len(parts) > 1 else None
    low = v.lower()
    if low in _Y_CONST:
        return _Y_CONST[low]
    if re.fullmatch(r"[-+]?\d+", v):
        return int(v)
    if re.fullmatch(r"[-+]?\d+\.\d*([eE][-+]?\d+)?", v):
        return float(v)
    return v

def _flow_parse(s: str, pos: int) -> Tuple[Any, int]:
    """Parse a flow collection or scalar starting at s[pos]; returns (value, new_pos)."""
    n = len(s)
    while pos < n and s[pos] in " \t":
        pos += 1
    if pos >= n:
        return None, pos
    if s[pos] not in "[{":
        return _flow_token(s, pos, key=False)
    close, pos = ("]" if s[pos] == "[" else "}"), pos + 1
    items: List[Any] = []
    obj: Dict[str, Any] = {}
    while True:
        while pos < n and s[pos] in " \t,":
            pos += 1
        if pos >= n:
            raise ParseError("unterminated flow collection")
        if s[pos] == close:
            return (items if close == "]" else obj), pos + 1
        if close == "]":
            val, pos = _flow_parse(s, pos)
            items.append(val)
            continue
        key, pos = _flow_token(s, pos, key=True)
        while pos < n and s[pos] in " \t":
            pos += 1
        val = None
        if pos < n and s[pos] == ":":
            val, pos = _flow_parse(s, pos + 1)
        obj[str(key)] = val

def _flow_token(s: str, pos: int, key: bool) -> Tuple[Any, int]:
    n = len(s)
    if s[pos] in "'\"":
        q, j = s[pos], pos + 1
        while j < n:
            if s[j] == "\\" and q == '"':
                j += 2
                continue
            if s[j] == q:
                if q == "'" and j + 1 < n and s[j + 1] == "'":
                    j += 2
                    continue
                break
            j += 1
        return _unquote(s[pos:j + 1]), j + 1
    j = pos
    stops = ",]}:" if key else ",]}"
    while j < n and s[j] not in stops:
        j += 1
    raw = s[pos:j].strip()
    return (raw if key else yaml_scalar(raw)), j

_KEY_RE = re.compile(r"^(\"(?:[^\"\\]|\\.)*\"|'(?:[^']|'')*'|[^\s'\"#\-\[\]{},][^:]*?|-[^\s][^:]*?|\?)\s*:(?:\s+(.*)|$)")

def _split_key(text: str) -> Optional[Tuple[str, Optional[str]]]:
    m = _KEY_RE.match(text)
    if not m:
        return None
    k = m.group(1).strip()
    return (_unquote(k) if k[:1] in "'\"" else k), m.group(2)

def _is_item(text: str) -> bool:
    return text == "-" or text.startswith("- ")

class YamlLite:
    """Recursive indentation parser producing plain dict / list / scalar trees."""

    def __init__(self, text: str) -> None:
        self.lines: List[List[Any]] = []          # [indent, text, line_no]
        self.paths: Dict[str, int] = {}
        self.dups: List[Tuple[str, int]] = []
        self.warnings: List[Tuple[str, int]] = []
        self.anchors: Dict[str, Any] = {}
        self._prep(text.splitlines())

    def _prep(self, raw: List[str]) -> None:
        i, docs = 0, 0
        while i < len(raw):
            line, ln = raw[i].replace("\t", "  "), i + 1
            i += 1
            st = _yaml_strip_comment(line).strip()
            if not st or st.startswith("%"):
                continue
            if st.startswith(("---", "...")):
                docs += st.startswith("---")
                if docs > 1 and self.lines:
                    self.warnings.append(("multiple YAML documents — only the first is audited", ln))
                    break
                continue
            indent = len(line) - len(line.lstrip(" "))
            while _bracket_balance(st) > 0 and i < len(raw):     # multi-line flow collection
                st += " " + _yaml_strip_comment(raw[i]).strip()
                i += 1
            m = re.search(r"(?:^|:\s+|^-\s+)([|>][-+0-9]*)$", st)
            if m:                                                  # block scalar → one synthetic value
                body: List[str] = []
                while i < len(raw) and (not raw[i].strip() or len(raw[i]) - len(raw[i].lstrip(" ")) > indent):
                    body.append(raw[i].strip())
                    i += 1
                while body and not body[-1]:
                    body.pop()
                block = ("\n" if m.group(1).startswith("|") else " ").join(body)
                st = st[:m.start(1)] + "\x00" + json.dumps(block)
            self.lines.append([indent, st, ln])

    def parse(self) -> Any:
        if not self.lines:
            return {}
        val, idx = self._block(0, self.lines[0][0], "")
        if idx < len(self.lines):
            self.warnings.append(("unexpected content at indentation " + str(self.lines[idx][0]),
                                  self.lines[idx][2]))
        return val if val is not None else {}

    def _value(self, raw: str, ln: int) -> Any:
        raw = raw.strip()
        if raw.startswith("\x00"):
            return json.loads(raw[1:])
        if raw.startswith("&"):
            parts = raw.split(None, 1)
            v = self._value(parts[1], ln) if len(parts) > 1 else None
            self.anchors[parts[0][1:]] = v
            return v
        if raw.startswith("*"):
            if raw[1:].strip() in self.anchors:
                return _deep_copy(self.anchors[raw[1:].strip()])
            self.warnings.append(("unknown alias " + raw, ln))
            return None
        try:
            return yaml_scalar(raw)
        except ParseError as e:
            self.warnings.append((e.msg, ln))
            return raw

    def _block(self, idx: int, indent: int, path: str) -> Tuple[Any, int]:
        if idx >= len(self.lines):
            return None, idx
        if _is_item(self.lines[idx][1]):
            return self._seq(idx, indent, path)
        return self._map(idx, indent, path)

    def _child(self, idx: int, indent: int, path: str, same_seq: bool) -> Tuple[Any, int]:
        if idx < len(self.lines):
            nind, ntext, _ln = self.lines[idx]
            if nind > indent:
                return self._block(idx, nind, path)
            if same_seq and nind == indent and _is_item(ntext):    # "key:\n- item" at same column
                return self._seq(idx, indent, path)
        return None, idx

    def _map(self, idx: int, indent: int, path: str) -> Tuple[Dict[str, Any], int]:
        out: Dict[str, Any] = {}
        while idx < len(self.lines):
            ind, text, ln = self.lines[idx]
            if ind < indent or (ind == indent and _is_item(text)):
                break
            idx += 1
            if ind > indent:
                self.warnings.append(("unexpected indentation", ln))
                continue
            kv = _split_key(text)
            if kv is None:
                raise ParseError("cannot parse YAML line: " + text[:50], ln)
            key, raw = kv
            kpath = (path + "." + key) if path else key
            if key == "<<":
                merged = self._value(raw or "", ln)
                for mk, mv in (merged.items() if isinstance(merged, dict) else []):
                    out.setdefault(mk, mv)
                continue
            if key in out:
                self.dups.append((kpath, ln))
            self.paths[kpath] = ln
            anchor = None
            if raw and raw.strip().startswith("&") and len(raw.split()) == 1:
                anchor, raw = raw.strip()[1:], None
            if raw is None or not raw.strip():
                val, idx = self._child(idx, indent, kpath, same_seq=True)
            else:
                val = self._value(raw, ln)
            if anchor:
                self.anchors[anchor] = val
            out[key] = val
        return out, idx

    def _seq(self, idx: int, indent: int, path: str) -> Tuple[List[Any], int]:
        out: List[Any] = []
        while idx < len(self.lines):
            ind, text, ln = self.lines[idx]
            if ind > indent:
                self.warnings.append(("unexpected indentation in sequence", ln))
                idx += 1
                continue
            if ind != indent or not _is_item(text):
                break
            ipath = path + "[" + str(len(out)) + "]"
            self.paths[ipath] = ln
            rest = text[1:]
            item = rest.lstrip(" ")
            if not item:
                val, idx = self._child(idx + 1, indent, ipath, same_seq=False)
                out.append(val)
            elif _is_item(item) or (_split_key(item) is not None and item[:1] not in "[{\x00"):
                # nested node on the dash line: re-parse it in place at its true column
                self.lines[idx] = [indent + 1 + len(rest) - len(item), item, ln]
                val, idx = self._block(idx, self.lines[idx][0], ipath)
                out.append(val)
            else:
                out.append(self._value(item, ln))
                idx += 1
        return out, idx

def _deep_copy(v: Any) -> Any:
    if isinstance(v, dict):
        return {k: _deep_copy(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_deep_copy(x) for x in v]
    return v

def parse_yaml(text: str) -> Tuple[Any, Dict[str, int], List[Tuple[str, int]], List[Tuple[str, int]]]:
    """Returns (data, path→line, duplicates, warnings). Raises ParseError on fatal problems."""
    y = YamlLite(text)
    return y.parse(), y.paths, y.dups, y.warnings
