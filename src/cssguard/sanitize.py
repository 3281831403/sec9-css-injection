"""CSS declaration sanitiser with comment, escape and URL policy stages.

A declaration is parsed, comments are stripped, escapes are decoded, runs of
whitespace are collapsed, the property is checked against an allow list, the
value is scanned for executable constructs and URL schemes, and only then is a
canonical rendering produced.  A sheet is sanitised as a whole so one bad
declaration rejects the batch.
"""

from __future__ import annotations

import re

_NAME = re.compile(r"^[a-z][a-z0-9-]*\Z")
_COMMENT = re.compile(r"/\*.*?\*/", re.S)
_ESCAPE_HEX = re.compile(r"\\([0-9a-fA-F]{1,6})[ \t\r\n]?")
_ESCAPE_CHAR = re.compile(r"\\([^0-9a-fA-F])")
_SPACE = re.compile(r"[ \t\r\n\f]+")
_URL = re.compile(r"url\(\s*([^)]*?)\s*\)", re.IGNORECASE)
_DEFAULT_PROPERTIES = (
    "background",
    "background-color",
    "border",
    "color",
    "content",
    "display",
    "font",
    "font-size",
    "margin",
    "padding",
    "text-align",
    "text-decoration",
)
# Five forbidden classes: expressions, script protocols, imports, bindings
# and CSS behaviours.
_KEYWORDS = (
    "expression",
    "javascript:",
    "vbscript:",
    "@import",
    "-moz-binding",
    "behavior",
)
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_MAX_CODEPOINT = 0x10FFFF


def create_policy(properties=None, max_length=512):
    """Build an allow list policy for property names and value length."""
    names = _DEFAULT_PROPERTIES if properties is None else properties
    if not isinstance(names, (list, tuple)) or not names:
        raise ValueError("invalid policy")
    checked = []
    for name in names:
        if not isinstance(name, str):
            raise ValueError("invalid policy")
        lowered = name.strip().lower()
        if _NAME.match(lowered) is None:
            raise ValueError("invalid policy")
        if lowered not in checked:
            checked.append(lowered)
    if type(max_length) is not int or not (1 <= max_length <= 4096):
        raise ValueError("invalid policy")
    return {"properties": tuple(checked), "max_length": max_length}


def _strip_comments(text):
    """Remove CSS comments before any keyword matching happens."""
    return _COMMENT.sub("", text)


def _decode_escapes(text):
    """Resolve hexadecimal and character escapes into plain characters."""

    def hex_repl(match):
        codepoint = int(match.group(1), 16)
        if codepoint > _MAX_CODEPOINT or 0xD800 <= codepoint <= 0xDFFF:
            raise ValueError("invalid declaration")
        return chr(codepoint)

    text = _ESCAPE_HEX.sub(hex_repl, text)
    text = _ESCAPE_CHAR.sub(lambda match: match.group(1), text)
    return text


def normalize_value(value):
    """Strip comments, decode escapes and collapse whitespace in a value."""
    value = _strip_comments(value)
    value = _decode_escapes(value)
    value = _SPACE.sub(" ", value)
    return value.strip()


def _is_balanced(value):
    """Check quote pairing and parenthesis depth outside of quoted strings."""
    quote = None
    depth = 0
    for char in value:
        if quote is not None:
            if char == quote:
                quote = None
            continue
        if char in ("'", '"'):
            quote = char
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth < 0:
                return False
    return quote is None and depth == 0


def tokenize_declarations(text):
    """Split a sheet on top level semicolons, respecting quotes and parens."""
    if not isinstance(text, str):
        raise ValueError("invalid sheet")
    parts = []
    current = []
    quote = None
    depth = 0
    for char in text:
        if quote is not None:
            current.append(char)
            if char == quote:
                quote = None
            continue
        if char in ("'", '"'):
            quote = char
            current.append(char)
            continue
        if char == "(":
            depth += 1
            current.append(char)
            continue
        if char == ")":
            depth -= 1
            if depth < 0:
                raise ValueError("invalid sheet")
            current.append(char)
            continue
        if char == ";" and depth == 0 and quote is None:
            parts.append("".join(current))
            current = []
            continue
        current.append(char)
    if quote is not None or depth != 0:
        raise ValueError("invalid sheet")
    parts.append("".join(current))
    return [part.strip() for part in parts if part.strip()]


def sanitize_declaration(policy, text):
    """Validate one declaration and render it in canonical form."""
    if not isinstance(policy, dict) or "properties" not in policy:
        raise ValueError("invalid policy")
    if not isinstance(text, str):
        raise ValueError("invalid declaration")
    if not (1 <= len(text) <= policy["max_length"]):
        raise ValueError("invalid declaration")
    name, separator, raw_value = text.partition(":")
    if not separator:
        raise ValueError("invalid declaration")
    name = name.strip().lower()
    if _NAME.match(name) is None or name not in policy["properties"]:
        raise ValueError("property not allowed")
    value = normalize_value(raw_value)
    if not value or len(value) > policy["max_length"]:
        raise ValueError("invalid declaration")
    # Canonical values never carry comment markers or backslashes, which keeps
    # repeated sanitisation idempotent and blocks escape re-introduction.
    if "/*" in value or "*/" in value or "\\" in value:
        raise ValueError("invalid declaration")
    if _CONTROL.search(value):
        raise ValueError("invalid declaration")
    if "{" in value or "}" in value:
        raise ValueError("invalid declaration")
    if not _is_balanced(value):
        raise ValueError("invalid declaration")
    lowered = value.lower()
    for keyword in _KEYWORDS:
        if keyword in lowered:
            raise ValueError("forbidden value")
    for match in _URL.finditer(value):
        target = match.group(1).strip()
        if len(target) >= 2 and target[0] == target[-1] and target[0] in ("'", '"'):
            target = target[1:-1].strip()
        if not target.lower().startswith("https://"):
            raise ValueError("forbidden url")
    return "%s: %s" % (name, value)


def sanitize_stylesheet(policy, text):
    """Sanitise every declaration of a sheet, rejecting the batch on error."""
    rules = []
    for declaration in tokenize_declarations(text):
        rules.append(sanitize_declaration(policy, declaration))
    if not rules:
        raise ValueError("empty sheet")
    return "; ".join(rules)


def begin_sanitize(policy):
    """Stage one: open an empty sanitising session bound to one policy."""
    if not isinstance(policy, dict) or "properties" not in policy:
        raise ValueError("invalid policy")
    return {"phase": "opened", "policy": policy, "rules": []}


def add_declaration(state, text):
    """Stage two and three: validate and append one canonical declaration."""
    if not isinstance(state, dict) or state.get("phase") not in ("opened", "collecting"):
        raise ValueError("bad phase")
    rule = sanitize_declaration(state["policy"], text)
    collecting = dict(state)
    collecting["phase"] = "collecting"
    collecting["rules"] = state["rules"] + [rule]
    return collecting


def render_sheet(state):
    """Stage four: join the collected declarations into one canonical sheet."""
    if not isinstance(state, dict) or state.get("phase") != "collecting":
        raise ValueError("bad phase")
    rendered = dict(state)
    rendered["phase"] = "rendered"
    rendered["text"] = "; ".join(state["rules"])
    return rendered
