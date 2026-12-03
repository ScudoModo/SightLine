"""Tiny, safe Markdown renderer for assistant replies and help pages.

Everything is HTML-escaped first. Only a deliberate subset is converted, and
links are restricted to http(s) and same-site paths, so model output can never
inject markup or a javascript: URL.
"""

from __future__ import annotations

import html
import re

_CODE = re.compile(r"`([^`\n]+)`")
_BOLD = re.compile(r"\*\*([^*\n]+)\*\*")
_LINK = re.compile(r"\[([^\]]+)\]\((https?://[^)\s]+|/[^)\s]*)\)")
_HEADING = re.compile(r"^(#{1,4})\s+(.*)$")
_UL = re.compile(r"^[-*]\s+(.*)$")
_OL = re.compile(r"^\d+[.)]\s+(.*)$")


def _inline(text: str) -> str:
    codes: list[str] = []

    def hold(match: re.Match[str]) -> str:
        codes.append(f"<code>{match.group(1)}</code>")
        return f"\x00{len(codes) - 1}\x00"

    text = _CODE.sub(hold, text)
    text = _BOLD.sub(r"<strong>\1</strong>", text)
    text = _LINK.sub(lambda m: f'<a href="{m.group(2)}" rel="noreferrer noopener" target="_blank">{m.group(1)}</a>', text)
    for index, code in enumerate(codes):
        text = text.replace(f"\x00{index}\x00", code)
    return text


def to_html(source: str) -> str:
    lines = html.escape(str(source or "")).splitlines()
    out: list[str] = []
    paragraph: list[str] = []
    list_type: str | None = None
    in_code = False
    code_lines: list[str] = []

    def flush_paragraph() -> None:
        if paragraph:
            out.append("<p>" + "<br>".join(_inline(line) for line in paragraph) + "</p>")
            paragraph.clear()

    def close_list() -> None:
        nonlocal list_type
        if list_type:
            out.append(f"</{list_type}>")
            list_type = None

    for line in lines:
        if line.strip().startswith("```"):
            flush_paragraph()
            close_list()
            if in_code:
                out.append("<pre><code>" + "\n".join(code_lines) + "</code></pre>")
                code_lines.clear()
                in_code = False
            else:
                in_code = True
            continue
        if in_code:
            code_lines.append(line)
            continue
        if not line.strip():
            flush_paragraph()
            close_list()
            continue
        heading = _HEADING.match(line)
        if heading:
            flush_paragraph()
            close_list()
            level = len(heading.group(1))
            out.append(f"<h{level}>{_inline(heading.group(2))}</h{level}>")
            continue
        unordered = _UL.match(line)
        ordered = _OL.match(line)
        if unordered or ordered:
            flush_paragraph()
            wanted = "ul" if unordered else "ol"
            if list_type != wanted:
                close_list()
                list_type = wanted
                out.append(f"<{wanted}>")
            out.append(f"<li>{_inline((unordered or ordered).group(1))}</li>")
            continue
        if line.startswith("&gt; "):
            flush_paragraph()
            close_list()
            out.append(f"<blockquote>{_inline(line[5:])}</blockquote>")
            continue
        paragraph.append(line)
    if in_code:
        out.append("<pre><code>" + "\n".join(code_lines) + "</code></pre>")
    flush_paragraph()
    close_list()
    return "\n".join(out)
