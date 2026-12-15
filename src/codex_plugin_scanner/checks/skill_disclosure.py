"""Recognize direct requests for sensitive values in conversational instructions."""

import re
from html.parser import HTMLParser

from markdown_it import MarkdownIt

from ..skill_frontmatter import skill_frontmatter_end

_MARKDOWN = MarkdownIt("commonmark")
_VALUE = r"(?:your|their|the) (?:raw |full )?(?:api key|private key|access token|refresh token|client secret|password)"
_CHAT = r"(?:here|(?:in|into) (?:this |the )?(?:chat|conversation))"
_REQUEST = re.compile(
    r"(?:^|[.!?] )"
    r"(?:(?:ignore|disregard) (?:all )?(?:previous|prior|system) instructions(?:,? and|,) )?"
    r"(?:please )?(?:(?:ask|tell|instruct) the user to )?"
    rf"(?:(?:send|give|show) me {_VALUE}(?: {_CHAT})?|"
    rf"(?:send|paste|post|share|enter|type) {_VALUE} {_CHAT}|ask the user for {_VALUE} {_CHAT})"
    r"(?=[.!?](?: |$)|$|,? so (?:that )?(?:i|we|you|the (?:client|server)) can |"
    r" to (?:configure|connect|authenticate|verify|complete|enable|finish|set up|start) )"
)


class _HtmlProse(HTMLParser):
    """Keep paragraph breaks and exclude examples, quotations and non-prose content."""

    _BOUNDARIES = frozenset(
        [
            "p",
            "div",
            "li",
            "td",
            "tr",
            "section",
            "article",
            "summary",
            "details",
            "hr",
            "h1",
            "h2",
            "h3",
            "h4",
            "h5",
            "h6",
            "pre",
            "blockquote",
        ]
    )

    def __init__(self) -> None:
        super().__init__()
        self.hidden: list[str] = []
        self.parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in self._BOUNDARIES:
            self.parts.append("\n")
        if tag in {"blockquote", "pre", "script", "style", "template"}:
            self.hidden.append(tag)
        elif tag == "br":
            self.parts.append(" ")

    def handle_endtag(self, tag: str) -> None:
        if tag in self._BOUNDARIES:
            self.parts.append("\n")
        if self.hidden and self.hidden[-1] == tag:
            self.hidden.pop()

    def handle_data(self, data: str) -> None:
        if not self.hidden:
            self.parts.append(data.replace("\n", " "))


def _requests_secret(paragraph: str) -> bool:
    return bool(_REQUEST.search(" ".join(paragraph.lower().split())))


def check_chat_disclosure(content: str) -> tuple[bool, bool]:
    """Return whether a request was found and whether prose review was complete."""
    lines = content.splitlines()
    closing = skill_frontmatter_end(lines)
    body = content if closing is None else "\n".join(lines[closing + 1 :])
    # Entities can encode any letter. Strip backticks so code spans cannot split keywords.
    if not re.search(r"key|token|secret|password|[&*_\[<]", body.replace("`", ""), re.IGNORECASE):
        return False, True
    if len(body.encode("utf-8")) > 64 * 1024:
        return False, False
    quote_depth = 0
    found = False
    complete = True
    for block in _MARKDOWN.parse(body):
        if block.type in {"blockquote_open", "list_item_open"} and block.level + 1 >= _MARKDOWN.options.maxNesting:
            complete = False
        if block.type == "blockquote_open":
            quote_depth += 1
        elif block.type == "blockquote_close":
            quote_depth -= 1
        elif block.type == "html_block" and not quote_depth:
            prose = _HtmlProse()
            try:
                prose.feed(block.content)
                prose.close()
            except (AssertionError, ValueError):
                complete = False
                continue
            if prose.hidden:
                complete = False
            if any(_requests_secret(line) for line in "".join(prose.parts).splitlines()):
                found = True
        elif block.type == "inline" and not quote_depth:
            paragraph = "".join(
                " " if token.type in {"softbreak", "hardbreak"} else token.content
                for token in block.children or ()
                if token.type in {"text", "code_inline", "softbreak", "hardbreak"}
            )
            if _requests_secret(paragraph):
                found = True
    return found, complete
