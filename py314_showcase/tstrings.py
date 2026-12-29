"""PEP 750-inspired safe template strings with context-aware escaping.

On Python 3.14+, this module binds directly to ``string.templatelib`` and reports
``[NATIVE]``. On Python 3.9-3.13, it provides a faithful immutable ``Template``
and ``Interpolation`` dataclass backport and explicitly reports
``[COMPAT BACKPORT]``.

Both ``render_html`` and ``render_sql`` strictly reject plain ``str`` (including
already-evaluated f-strings) with ``TypeError`` because static/dynamic
boundaries are already lost once an f-string is formatted.
"""

from __future__ import annotations

import html
import re
import sqlite3
import time
from dataclasses import dataclass
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple, Union

from .probe import BACKPORT_LABEL, NATIVE_LABEL, mode_label, mode_name, safe_find_spec

_URL_ATTRS = frozenset(
    {
        "href",
        "src",
        "action",
        "formaction",
        "xlink:href",
        "poster",
        "background",
        "cite",
        "data",
        "longdesc",
        "usemap",
    }
)
_BLOCKED_ATTRS = frozenset({"style", "srcdoc"})
_RAW_TEXT_TAGS = frozenset({"script", "style", "textarea", "title", "xmp", "iframe", "noembed", "noframes"})
_BLOCKED_URL_SCHEMES = ("javascript:", "vbscript:", "file:")
_ALLOWED_SQL_PLACEHOLDERS = frozenset({"?", "%s"})
_CONTROL_AND_WS_RE = re.compile(r"[\x00-\x20\x7f]+")
_HTML_ENTITY_MAX_PASSES = 5
_ATTR_PREFIX_CAP = 64

_NATIVE_SPEC = safe_find_spec("string.templatelib")
USING_NATIVE_TEMPLATELIB = False
_NATIVE_TEMPLATE_CLS: Optional[type] = None
_NATIVE_INTERPOLATION_CLS: Optional[type] = None

if _NATIVE_SPEC is not None:  # pragma: no cover - active on Python 3.14+
    try:
        from string import templatelib as _native_templatelib  # type: ignore[attr-defined]

        _NATIVE_TEMPLATE_CLS = _native_templatelib.Template
        _NATIVE_INTERPOLATION_CLS = _native_templatelib.Interpolation
        USING_NATIVE_TEMPLATELIB = True
    except (ImportError, AttributeError):
        USING_NATIVE_TEMPLATELIB = False


@dataclass(frozen=True)
class CompatInterpolation:
    """Immutable PEP 750 ``Interpolation`` backport for Python 3.9-3.13."""

    value: Any
    expression: str = ""
    conversion: Optional[str] = None
    format_spec: str = ""

    def __post_init__(self) -> None:
        if self.conversion not in (None, "s", "r", "a"):
            raise ValueError(f"Unsupported conversion specifier: {self.conversion!r}")


@dataclass(frozen=True)
class CompatTemplate:
    """Immutable PEP 750 ``Template`` backport preserving static/dynamic split."""

    strings: Tuple[str, ...]
    interpolations: Tuple[CompatInterpolation, ...] = ()

    def __post_init__(self) -> None:
        if len(self.strings) != len(self.interpolations) + 1:
            raise ValueError(
                "PEP 750 invariant violated: len(strings) must equal len(interpolations) + 1."
            )
        if not all(isinstance(part, str) for part in self.strings):
            raise TypeError("All template static segments must be str.")
        if not all(isinstance(item, CompatInterpolation) for item in self.interpolations):
            raise TypeError("All template interpolations must be Interpolation instances.")

    @property
    def values(self) -> Tuple[Any, ...]:
        return tuple(item.value for item in self.interpolations)

    def __iter__(self) -> Iterator[Union[str, CompatInterpolation]]:
        for idx, interp in enumerate(self.interpolations):
            if self.strings[idx]:
                yield self.strings[idx]
            yield interp
        if self.strings[-1]:
            yield self.strings[-1]

    def __add__(self, other: object) -> CompatTemplate:
        if isinstance(other, CompatTemplate):
            merged_strings = (
                self.strings[:-1]
                + (self.strings[-1] + other.strings[0],)
                + other.strings[1:]
            )
            return CompatTemplate(merged_strings, self.interpolations + other.interpolations)
        return NotImplemented


Interpolation = _NATIVE_INTERPOLATION_CLS if USING_NATIVE_TEMPLATELIB and _NATIVE_INTERPOLATION_CLS else CompatInterpolation
Template = _NATIVE_TEMPLATE_CLS if USING_NATIVE_TEMPLATELIB and _NATIVE_TEMPLATE_CLS else CompatTemplate

_TEMPLATE_TYPES: Tuple[type, ...] = (
    (_NATIVE_TEMPLATE_CLS, CompatTemplate)
    if _NATIVE_TEMPLATE_CLS is not None
    else (CompatTemplate,)
)


class SafeHTML(str):
    """Explicit wrapper marking already-sanitized HTML emitted by ``render_html_safe``.

    Do NOT wrap untrusted user input directly with ``SafeHTML(...)``. Always
    construct trusted fragments via ``render_html_safe(template)``.
    """


def template_from_parts(
    strings: Sequence[str],
    interpolations: Sequence[Any] = (),
) -> Any:
    """Build a native PEP 750 ``Template`` (3.14+) or compat ``Template`` (3.9-3.13).

    Items in ``interpolations`` may be ``Interpolation`` objects or raw values
    (which are wrapped with ``expression=""``).
    """
    str_tuple = tuple(strings)
    if len(str_tuple) != len(interpolations) + 1:
        raise ValueError("len(strings) must equal len(interpolations) + 1.")

    norm_interps: List[Any] = []
    for item in interpolations:
        if USING_NATIVE_TEMPLATELIB and _NATIVE_INTERPOLATION_CLS is not None:
            if isinstance(item, _NATIVE_INTERPOLATION_CLS):
                norm_interps.append(item)
            elif isinstance(item, CompatInterpolation):
                norm_interps.append(
                    _NATIVE_INTERPOLATION_CLS(
                        item.value,
                        item.expression,
                        item.conversion,
                        item.format_spec,
                    )
                )
            else:
                norm_interps.append(_NATIVE_INTERPOLATION_CLS(item))
        else:
            if isinstance(item, CompatInterpolation):
                norm_interps.append(item)
            else:
                norm_interps.append(CompatInterpolation(item))

    if USING_NATIVE_TEMPLATELIB and _NATIVE_TEMPLATE_CLS is not None:  # pragma: no cover
        interleaved: List[Any] = []
        for idx, interp in enumerate(norm_interps):
            interleaved.append(str_tuple[idx])
            interleaved.append(interp)
        interleaved.append(str_tuple[-1])
        return _NATIVE_TEMPLATE_CLS(*interleaved)

    return CompatTemplate(str_tuple, tuple(norm_interps))


def _ensure_template(template: object) -> Tuple[Tuple[str, ...], Tuple[Any, ...]]:
    """Validate template input (rejecting plain ``str``/f-strings) and unpack parts."""
    if not isinstance(template, _TEMPLATE_TYPES):
        raise TypeError(
            f"Expected a PEP 750 Template, got {type(template).__name__}. "
            "Plain str / f-strings evaluate eagerly and lose static/dynamic boundaries."
        )
    strings = tuple(template.strings)
    interpolations = tuple(template.interpolations)
    if len(strings) != len(interpolations) + 1:
        raise ValueError("Malformed Template: len(strings) != len(interpolations) + 1.")
    return strings, interpolations


def _apply_conversion_and_format(interp: Any) -> str:
    """Apply PEP 750 conversion (``!s``/``!r``/``!a``) then ``format_spec``."""
    value = interp.value
    conversion = getattr(interp, "conversion", None)
    format_spec = getattr(interp, "format_spec", "") or ""

    if conversion == "s":
        value = str(value)
    elif conversion == "r":
        value = repr(value)
    elif conversion == "a":
        value = ascii(value)
    elif conversion is not None:
        raise ValueError(f"Unsupported conversion specifier: {conversion!r}")

    if format_spec:
        return format(value, format_spec)
    return str(value)


def _normalize_url_for_scheme_check(raw: str) -> str:
    """Decode entities (bounded) and strip ASCII controls/whitespace before scheme check."""
    candidate = raw
    for _ in range(_HTML_ENTITY_MAX_PASSES):
        decoded = html.unescape(candidate)
        if decoded == candidate:
            break
        candidate = decoded
    return _CONTROL_AND_WS_RE.sub("", candidate).lower()


def _sanitize_url_value(raw: str) -> str:
    """Neutralize executable/dangerous URL schemes in HTML URL attributes."""
    compact = _normalize_url_for_scheme_check(raw)
    if compact.startswith(_BLOCKED_URL_SCHEMES):
        return "#unsafe-url-blocked"
    if compact.startswith("data:"):
        # Only allow non-executable raster data URIs; block SVG/HTML/JS/unknown payloads.
        allowed_data = (
            "data:image/png;",
            "data:image/jpeg;",
            "data:image/gif;",
            "data:image/webp;",
        )
        if not compact.startswith(allowed_data):
            return "#unsafe-url-blocked"
    return raw


class _HtmlContextScanner:
    """Lightweight HTML5-aware lexical scanner tracking template static context."""

    __slots__ = (
        "state",
        "tag_name",
        "is_end_tag",
        "attr_name",
        "attr_has_content",
        "attr_value_buffer",
        "raw_tag",
    )

    def __init__(self) -> None:
        self.state = "DATA"
        self.tag_name = ""
        self.is_end_tag = False
        self.attr_name = ""
        self.attr_has_content = False
        self.attr_value_buffer = ""
        self.raw_tag = ""

    def _append_attr_buf(self, text: str) -> None:
        if len(self.attr_value_buffer) < _ATTR_PREFIX_CAP:
            remaining = _ATTR_PREFIX_CAP - len(self.attr_value_buffer)
            self.attr_value_buffer += text[:remaining]

    def feed(self, chunk: str) -> None:
        """Advance state machine over trusted static template markup."""
        i = 0
        n = len(chunk)
        while i < n:
            ch = chunk[i]
            state = self.state

            if state == "DATA":
                if ch == "<":
                    if chunk.startswith("<!--", i):
                        self.state = "COMMENT"
                        i += 4
                        continue
                    if chunk.startswith("<![CDATA[", i):
                        self.state = "CDATA"
                        i += 9
                        continue
                    if i + 1 == n:
                        # Static chunk ends right on `<` before an interpolation:
                        # fail closed as TAG_NAME so `<{tag}>` cannot inject tags.
                        self.state = "TAG_NAME"
                        self.is_end_tag = False
                        self.tag_name = ""
                        i += 1
                        continue
                    if chunk[i + 1] in ("!", "?"):
                        self.state = "DECLARATION"
                        i += 2
                        continue
                    if chunk[i + 1] == "/":
                        self.state = "END_TAG_NAME"
                        self.is_end_tag = True
                        self.tag_name = ""
                        i += 2
                        continue
                    if chunk[i + 1].isalpha():
                        self.state = "TAG_NAME"
                        self.is_end_tag = False
                        self.tag_name = ""
                        i += 1
                        continue
                i += 1

            elif state == "COMMENT":
                end_idx = chunk.find("-->", i)
                if end_idx == -1:
                    return
                self.state = "DATA"
                i = end_idx + 3

            elif state == "CDATA":
                end_idx = chunk.find("]]>", i)
                if end_idx == -1:
                    return
                self.state = "DATA"
                i = end_idx + 3

            elif state == "DECLARATION":
                end_idx = chunk.find(">", i)
                if end_idx == -1:
                    return
                self.state = "DATA"
                i = end_idx + 1

            elif state == "RAW_TEXT":
                needle = f"</{self.raw_tag}"
                pos = chunk.lower().find(needle, i)
                if pos == -1:
                    return
                after = pos + len(needle)
                if after == n:
                    # Wait for next static segment; stay in RAW_TEXT safely.
                    return
                if chunk[after] in " \t\r\n/>":
                    self.state = "END_TAG_NAME"
                    self.is_end_tag = True
                    self.tag_name = self.raw_tag
                    self.raw_tag = ""
                    i = after
                else:
                    i = after

            elif state in ("TAG_NAME", "END_TAG_NAME"):
                if ch.isspace():
                    self.state = "TAG_SPACE"
                    self.attr_name = ""
                    self.attr_has_content = False
                    i += 1
                elif ch == ">":
                    self._close_tag(self_closing=False)
                    i += 1
                elif ch == "/" and not self.is_end_tag:
                    if i + 1 < n and chunk[i + 1] == ">":
                        self._close_tag(self_closing=True)
                        i += 2
                    else:
                        self.state = "TAG_SPACE"
                        i += 1
                else:
                    self.tag_name += ch.lower()
                    i += 1

            elif state == "TAG_SPACE":
                if ch.isspace():
                    i += 1
                elif ch == ">":
                    self._close_tag(self_closing=False)
                    i += 1
                elif ch == "/" and not self.is_end_tag:
                    if i + 1 < n and chunk[i + 1] == ">":
                        self._close_tag(self_closing=True)
                        i += 2
                    else:
                        i += 1
                else:
                    self.state = "ATTR_NAME"
                    self.attr_name = ch.lower()
                    self.attr_has_content = False
                    i += 1

            elif state == "ATTR_NAME":
                if ch == "=":
                    self.state = "ATTR_BEFORE_VALUE"
                    self.attr_has_content = False
                    i += 1
                elif ch.isspace():
                    self.state = "TAG_SPACE"
                    i += 1
                elif ch == ">":
                    self._close_tag(self_closing=False)
                    i += 1
                elif ch == "/":
                    if i + 1 < n and chunk[i + 1] == ">":
                        self._close_tag(self_closing=True)
                        i += 2
                    else:
                        self.state = "TAG_SPACE"
                        i += 1
                else:
                    self.attr_name += ch.lower()
                    i += 1

            elif state == "ATTR_BEFORE_VALUE":
                if ch.isspace():
                    i += 1
                elif ch == '"':
                    self.state = "ATTR_DOUBLE"
                    self.attr_has_content = False
                    self.attr_value_buffer = ""
                    i += 1
                elif ch == "'":
                    self.state = "ATTR_SINGLE"
                    self.attr_has_content = False
                    self.attr_value_buffer = ""
                    i += 1
                elif ch == ">":
                    self._close_tag(self_closing=False)
                    i += 1
                else:
                    self.state = "ATTR_UNQUOTED"
                    self.attr_has_content = True
                    self.attr_value_buffer = ch
                    i += 1

            elif state == "ATTR_DOUBLE":
                if ch == '"':
                    self.state = "TAG_SPACE"
                    self.attr_name = ""
                    self.attr_has_content = False
                    self.attr_value_buffer = ""
                else:
                    self._append_attr_buf(ch)
                    if not ch.isspace():
                        self.attr_has_content = True
                i += 1

            elif state == "ATTR_SINGLE":
                if ch == "'":
                    self.state = "TAG_SPACE"
                    self.attr_name = ""
                    self.attr_has_content = False
                    self.attr_value_buffer = ""
                else:
                    self._append_attr_buf(ch)
                    if not ch.isspace():
                        self.attr_has_content = True
                i += 1

            elif state == "ATTR_UNQUOTED":
                if ch.isspace():
                    self.state = "TAG_SPACE"
                    self.attr_name = ""
                    self.attr_has_content = False
                    self.attr_value_buffer = ""
                    i += 1
                elif ch == ">":
                    self._close_tag(self_closing=False)
                    i += 1
                else:
                    self._append_attr_buf(ch)
                    self.attr_has_content = True
                    i += 1

    def _close_tag(self, *, self_closing: bool) -> None:
        if (not self.is_end_tag) and (not self_closing) and (self.tag_name in _RAW_TEXT_TAGS):
            self.state = "RAW_TEXT"
            self.raw_tag = self.tag_name
        else:
            self.state = "DATA"
            self.raw_tag = ""
        self.tag_name = ""
        self.is_end_tag = False
        self.attr_name = ""
        self.attr_has_content = False
        self.attr_value_buffer = ""


def _is_blocked_attr_name(attr_name: str) -> bool:
    return attr_name.startswith("on") or attr_name in _BLOCKED_ATTRS


def render_html(template: Any) -> str:
    """Render a PEP 750 ``Template`` into XSS-safe HTML.

    Enforces context-aware escaping:
    - ``DATA``: escapes ``& < > " '`` (allows explicit ``SafeHTML`` values).
    - ``ATTR_DOUBLE`` / ``ATTR_SINGLE``: escapes quotes/markup, blocks ``on*``
      event handlers, ``style``, and ``srcdoc`` attributes, and neutralizes
      dangerous URL schemes (including split-interpolation smuggling) in
      ``href`` / ``src`` / ``action`` / etc.
    - ``ATTR_BEFORE_VALUE`` (unquoted attribute): wraps escaped value in double
      quotes when self-contained; fails closed on split unquoted attributes.
    - ``TAG_NAME``, ``ATTR_NAME``, ``COMMENT``, ``RAW_TEXT`` (``<script>`` /
      ``<style>`` / ``<iframe>``), ``CDATA``, ``DECLARATION``: fail-closed
      ``ValueError``.
    """
    strings, interpolations = _ensure_template(template)
    scanner = _HtmlContextScanner()
    out: List[str] = []

    for idx, interp in enumerate(interpolations):
        static_part = strings[idx]
        out.append(static_part)
        scanner.feed(static_part)

        state = scanner.state
        conversion = getattr(interp, "conversion", None)
        format_spec = getattr(interp, "format_spec", "") or ""
        raw_val = interp.value

        if state == "DATA":
            if isinstance(raw_val, SafeHTML) and conversion is None and not format_spec:
                out.append(str(raw_val))
            else:
                text = _apply_conversion_and_format(interp)
                out.append(html.escape(text, quote=True))

        elif state in ("ATTR_DOUBLE", "ATTR_SINGLE"):
            attr_name = scanner.attr_name
            if _is_blocked_attr_name(attr_name):
                raise ValueError(
                    f"Unsafe HTML context: refusing dynamic interpolation inside {attr_name!r} attribute."
                )
            text = _apply_conversion_and_format(interp)
            if attr_name in _URL_ATTRS:
                # Combine accumulated prefix + current chunk to block split-scheme smuggling
                # like `<a href="{a}{b}">` where `a="java"`, `b="script:alert(1)"`.
                combined = scanner.attr_value_buffer + text
                if _sanitize_url_value(combined) == "#unsafe-url-blocked":
                    if scanner.attr_has_content:
                        raise ValueError(
                            f"Unsafe URL scheme blocked inside {attr_name!r} attribute."
                        )
                    text = "#unsafe-url-blocked"
            scanner._append_attr_buf(text)
            if text.strip():
                scanner.attr_has_content = True
            out.append(html.escape(text, quote=True))

        elif state == "ATTR_BEFORE_VALUE":
            attr_name = scanner.attr_name
            if _is_blocked_attr_name(attr_name):
                raise ValueError(
                    f"Unsafe HTML context: refusing dynamic interpolation inside {attr_name!r} attribute."
                )
            next_static = strings[idx + 1]
            if next_static == "" or next_static[0] not in " \t\r\n/>":
                raise ValueError(
                    f"Unsafe HTML context: unquoted attribute {attr_name!r} must be quoted when split across segments."
                )
            text = _apply_conversion_and_format(interp)
            if attr_name in _URL_ATTRS:
                text = _sanitize_url_value(text)
            out.append(f'"{html.escape(text, quote=True)}"')
            scanner.state = "TAG_SPACE"
            scanner.attr_name = ""
            scanner.attr_has_content = False
            scanner.attr_value_buffer = ""

        else:
            raise ValueError(
                f"Unsafe HTML context ({state}): dynamic interpolation is disallowed; "
                "use static markup or serialize data safely outside raw/structural contexts."
            )

    out.append(strings[-1])
    return "".join(out)


def render_html_safe(template: Any) -> SafeHTML:
    """Render a template with ``render_html`` and return an explicit ``SafeHTML``."""
    return SafeHTML(render_html(template))


def _scan_sql_context(sql_so_far: str, state: str) -> str:
    """Advance a minimal SQL lexical scanner over trusted static SQL fragments."""
    i = 0
    n = len(sql_so_far)
    while i < n:
        ch = sql_so_far[i]
        if state == "CODE":
            if ch == "'":
                state = "SINGLE_QUOTE"
                i += 1
            elif ch == '"':
                state = "DOUBLE_QUOTE"
                i += 1
            elif ch == "-" and i + 1 < n and sql_so_far[i + 1] == "-":
                state = "LINE_COMMENT"
                i += 2
            elif ch == "/" and i + 1 < n and sql_so_far[i + 1] == "*":
                state = "BLOCK_COMMENT"
                i += 2
            else:
                i += 1
        elif state == "SINGLE_QUOTE":
            if ch == "'":
                if i + 1 < n and sql_so_far[i + 1] == "'":
                    i += 2
                else:
                    state = "CODE"
                    i += 1
            else:
                i += 1
        elif state == "DOUBLE_QUOTE":
            if ch == '"':
                if i + 1 < n and sql_so_far[i + 1] == '"':
                    i += 2
                else:
                    state = "CODE"
                    i += 1
            else:
                i += 1
        elif state == "LINE_COMMENT":
            if ch in ("\n", "\r"):
                state = "CODE"
            i += 1
        elif state == "BLOCK_COMMENT":
            if ch == "*" and i + 1 < n and sql_so_far[i + 1] == "/":
                state = "CODE"
                i += 2
            else:
                i += 1
    return state


def render_sql(
    template: Any,
    *,
    placeholder: str = "?",
) -> Tuple[str, Tuple[Any, ...]]:
    """Compile a PEP 750 ``Template`` into ``(parameterized_sql, params)``.

    Guarantees dynamic interpolations are NEVER concatenated into the SQL text.
    Also fails closed if an interpolation sits inside a quoted SQL literal or
    comment (where a bind placeholder would silently misbind or be ignored).
    """
    if placeholder not in _ALLOWED_SQL_PLACEHOLDERS:
        raise ValueError(f"Unsupported SQL placeholder {placeholder!r}; choose from {sorted(_ALLOWED_SQL_PLACEHOLDERS)}.")

    strings, interpolations = _ensure_template(template)
    sql_parts: List[str] = []
    params: List[Any] = []
    state = "CODE"

    for idx, interp in enumerate(interpolations):
        static_part = strings[idx]
        sql_parts.append(static_part)
        state = _scan_sql_context(static_part, state)

        if state != "CODE":
            raise ValueError(
                f"Unsafe SQL context ({state}): dynamic interpolation cannot sit inside a SQL string literal or comment."
            )

        conversion = getattr(interp, "conversion", None)
        format_spec = getattr(interp, "format_spec", "") or ""
        if conversion is None and not format_spec:
            params.append(interp.value)
        else:
            params.append(_apply_conversion_and_format(interp))
        sql_parts.append(placeholder)

    sql_parts.append(strings[-1])
    return "".join(sql_parts), tuple(params)


def _expect_raises(exc_type: type, fn: Any) -> Tuple[bool, str]:
    try:
        fn()
    except exc_type as exc:
        return True, str(exc)
    except Exception as exc:  # pragma: no cover - defensive check
        return False, f"Unexpected {type(exc).__name__}: {exc}"
    return False, "Did not raise"


def run_tstrings_demo(*, throughput_iters: int = 3000) -> Dict[str, Any]:
    """Run adversarial XSS/SQLi verification and escaping micro-benchmarks."""
    is_native = USING_NATIVE_TEMPLATELIB
    html_cases: List[Dict[str, Any]] = []

    xss_data_payload = "<script>alert(1)</script>"
    rendered_data = render_html(template_from_parts(("<p>Hello ", "</p>"), (xss_data_payload,)))
    html_cases.append(
        {
            "case": "data_context_script_tag",
            "payload": xss_data_payload,
            "output": rendered_data,
            "safe": ("<script>" not in rendered_data and "&lt;script&gt;alert(1)&lt;/script&gt;" in rendered_data),
        }
    )

    xss_dquote = '" onmouseover="alert(1)'
    rendered_dquote = render_html(template_from_parts(('<input value="', '">'), (xss_dquote,)))
    html_cases.append(
        {
            "case": "double_quoted_attribute",
            "payload": xss_dquote,
            "output": rendered_dquote,
            "safe": ('" onmouseover="' not in rendered_dquote and "&quot;" in rendered_dquote),
        }
    )

    xss_squote = "' onfocus='alert(1)"
    rendered_squote = render_html(template_from_parts(("<input value='", "'>"), (xss_squote,)))
    html_cases.append(
        {
            "case": "single_quoted_attribute",
            "payload": xss_squote,
            "output": rendered_squote,
            "safe": ("' onfocus='" not in rendered_squote and "&#x27;" in rendered_squote),
        }
    )

    xss_unquoted = "x onclick=alert(1)"
    rendered_unquoted = render_html(template_from_parts(("<div data-name=", "></div>"), (xss_unquoted,)))
    html_cases.append(
        {
            "case": "unquoted_attribute_autoquote",
            "payload": xss_unquoted,
            "output": rendered_unquoted,
            "safe": ('data-name="x onclick=alert(1)"' in rendered_unquoted),
        }
    )

    xss_url = "  JaVa\tScRiPt:alert(1)"
    rendered_url = render_html(template_from_parts(('<a href="', '">link</a>'), (xss_url,)))
    html_cases.append(
        {
            "case": "url_scheme_javascript_blocked",
            "payload": xss_url,
            "output": rendered_url,
            "safe": ('href="#unsafe-url-blocked"' in rendered_url),
        }
    )

    raw_script_blocked, raw_script_msg = _expect_raises(
        ValueError,
        lambda: render_html(template_from_parts(("<script>var x = ", ";</script>"), ("1; alert(1)",))),
    )
    html_cases.append(
        {
            "case": "raw_script_context_fail_closed",
            "payload": "1; alert(1)",
            "output": f"Blocked ValueError: {raw_script_msg}" if raw_script_blocked else raw_script_msg,
            "safe": raw_script_blocked,
        }
    )

    fstring_html_blocked, fstring_html_msg = _expect_raises(
        TypeError,
        lambda: render_html(f"<p>{xss_data_payload}</p>"),
    )
    html_cases.append(
        {
            "case": "reject_plain_str_fstring",
            "payload": "f'<p>{payload}</p>'",
            "output": f"Blocked TypeError: {fstring_html_msg}" if fstring_html_blocked else fstring_html_msg,
            "safe": fstring_html_blocked,
        }
    )

    # SQL parameterization + live in-memory SQLite adversarial check.
    sql_cases: List[Dict[str, Any]] = []
    sqli_payload = "' OR 1=1 --"
    drop_payload = "1; DROP TABLE users; --"

    sql_query, sql_params = render_sql(
        template_from_parts(("SELECT username FROM users WHERE username = ", ""), (sqli_payload,))
    )
    drop_query, drop_params = render_sql(
        template_from_parts(("SELECT username FROM users WHERE id = ", ""), (drop_payload,))
    )

    conn = sqlite3.connect(":memory:")
    try:
        conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL)")
        conn.executemany(
            "INSERT INTO users (id, username) VALUES (?, ?)",
            [(1, "alice"), (2, "bob"), (3, "charlie")],
        )
        sqli_rows = conn.execute(sql_query, sql_params).fetchall()
        drop_rows = conn.execute(drop_query, drop_params).fetchall()
        legit_query, legit_params = render_sql(
            template_from_parts(("SELECT username FROM users WHERE username = ", ""), ("alice",))
        )
        legit_rows = conn.execute(legit_query, legit_params).fetchall()
        total_rows = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    finally:
        conn.close()

    sql_cases.append(
        {
            "case": "sqli_tautology_neutralized",
            "payload": sqli_payload,
            "sql": sql_query,
            "params": list(sql_params),
            "rows_returned": len(sqli_rows),
            "safe": (sql_query.count("?") == 1 and sqli_payload not in sql_query and len(sqli_rows) == 0),
        }
    )
    sql_cases.append(
        {
            "case": "sqli_stacked_drop_neutralized",
            "payload": drop_payload,
            "sql": drop_query,
            "params": list(drop_params),
            "rows_returned": len(drop_rows),
            "table_row_count_after": total_rows,
            "safe": (drop_payload not in drop_query and len(drop_rows) == 0 and total_rows == 3),
        }
    )
    sql_cases.append(
        {
            "case": "legitimate_lookup_works",
            "payload": "alice",
            "sql": legit_query,
            "params": list(legit_params),
            "rows_returned": len(legit_rows),
            "safe": (legit_rows == [("alice",)]),
        }
    )

    quoted_sql_blocked, quoted_sql_msg = _expect_raises(
        ValueError,
        lambda: render_sql(template_from_parts(("SELECT * FROM users WHERE username = '", "'"), ("alice",))),
    )
    sql_cases.append(
        {
            "case": "quoted_placeholder_fail_closed",
            "payload": "SELECT ... WHERE username = '{x}'",
            "sql": "",
            "params": [],
            "output": f"Blocked ValueError: {quoted_sql_msg}" if quoted_sql_blocked else quoted_sql_msg,
            "safe": quoted_sql_blocked,
        }
    )

    fstring_sql_blocked, fstring_sql_msg = _expect_raises(
        TypeError,
        lambda: render_sql(f"SELECT * FROM users WHERE username = '{sqli_payload}'"),
    )
    sql_cases.append(
        {
            "case": "reject_plain_str_fstring",
            "payload": "f'SELECT ... {payload}'",
            "sql": "",
            "params": [],
            "output": f"Blocked TypeError: {fstring_sql_msg}" if fstring_sql_blocked else fstring_sql_msg,
            "safe": fstring_sql_blocked,
        }
    )

    # Throughput micro-benchmark using pre-built templates (measuring processor cost).
    bench_html_tmpl = template_from_parts(
        ('<article class="card"><h3>', '</h3><a href="', '">', "</a></article>"),
        ("Title <1>", "https://example.test/item?id=42", 'Read "more" & details'),
    )
    bench_sql_tmpl = template_from_parts(
        ("SELECT id, username FROM users WHERE id = ", " AND active = ", " LIMIT ", ""),
        (42, 1, 10),
    )

    iters = max(100, int(throughput_iters))
    t0 = time.perf_counter()
    for _ in range(iters):
        render_html(bench_html_tmpl)
    html_ms = (time.perf_counter() - t0) * 1000.0

    t1 = time.perf_counter()
    for _ in range(iters):
        render_sql(bench_sql_tmpl)
    sql_ms = (time.perf_counter() - t1) * 1000.0

    all_safe = all(item["safe"] for item in html_cases) and all(item["safe"] for item in sql_cases)

    return {
        "id": "pep750_tstrings",
        "title": "PEP 750 Safe Template Strings & Injection-Proof Escaping",
        "pep": "PEP 750",
        "available_native": is_native,
        "mode": mode_name(is_native),
        "label": mode_label(is_native),
        "all_checks_passed": all_safe,
        "html_cases": html_cases,
        "sql_cases": sql_cases,
        "throughput": {
            "iterations": iters,
            "render_html_ms": round(html_ms, 3),
            "render_html_ops_per_sec": round(iters / max(html_ms / 1000.0, 1e-9), 1),
            "render_sql_ms": round(sql_ms, 3),
            "render_sql_ops_per_sec": round(iters / max(sql_ms / 1000.0, 1e-9), 1),
        },
        "note": (
            f"Using native string.templatelib {NATIVE_LABEL}."
            if is_native
            else (
                f"Using immutable Template/Interpolation backport {BACKPORT_LABEL} "
                "because string.templatelib requires Python 3.14+. Security semantics match PEP 750."
            )
        ),
    }


def format_tstrings_terminal(result: Dict[str, Any]) -> str:
    """Format t-string demo results for ASCII-safe terminal display."""
    lines = [
        f"{result['label']} {result['title']}",
        "=" * 64,
        result["note"],
        "",
        "HTML Context-Aware XSS Checks:",
    ]
    for item in result["html_cases"]:
        status = "PASS" if item["safe"] else "FAIL"
        lines.append(f"  [{status}] {item['case']}: {item['output']}")
    lines.append("")
    lines.append("SQL Parameterization & Live SQLite Checks:")
    for item in result["sql_cases"]:
        status = "PASS" if item["safe"] else "FAIL"
        detail = item.get("sql") or item.get("output", "")
        if item.get("params"):
            detail = f"{detail} | params={item['params']} | rows={item.get('rows_returned')}"
        lines.append(f"  [{status}] {item['case']}: {detail}")
    tp = result["throughput"]
    lines.extend(
        [
            "",
            f"Micro-benchmark ({tp['iterations']} iters):",
            f"  render_html: {tp['render_html_ms']:.2f} ms ({tp['render_html_ops_per_sec']:,.0f} ops/s)",
            f"  render_sql:  {tp['render_sql_ms']:.2f} ms ({tp['render_sql_ops_per_sec']:,.0f} ops/s)",
        ]
    )
    return "\n".join(lines)
