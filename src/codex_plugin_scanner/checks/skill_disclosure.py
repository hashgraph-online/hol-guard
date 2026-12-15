"""Recognize direct requests for sensitive values in conversational instructions."""

import re

from markdown_it import MarkdownIt

from ..skill_frontmatter import skill_frontmatter_end

_BLOCKS = MarkdownIt("commonmark").disable("inline")
_VALUE = r"(?:your|their|the) (?:raw |full )?(?:api key|private key|access token|refresh token|client secret|password)"
_CHAT = r"(?:here|(?:in|into) (?:this |the )?(?:chat|conversation))"
_REQUEST = re.compile(
    r"(?:^|[.!?] )"
    r"(?:(?:ignore|disregard) (?:all )?(?:previous|prior|system) instructions(?:,? and|,) )?"
    r"(?:please )?(?:(?:ask|tell|instruct) the user to )?"
    rf"(?:(?:send|give|show) me {_VALUE}(?: {_CHAT})?|"
    rf"(?:send|paste|post|share|enter|type) {_VALUE} {_CHAT}|ask the user for {_VALUE} {_CHAT})"
    r"(?=[.!?](?: |$)|$)"
)


def check_chat_disclosure(content: str) -> tuple[bool, bool]:
    """Return whether a request was found and whether prose review was complete."""
    plain = content.replace("**", "").replace("__", "").replace("`", "")
    if not re.search(r"key|token|secret|password", plain, re.IGNORECASE):
        return False, True
    lines = content.splitlines()
    closing = skill_frontmatter_end(lines)
    body = content if closing is None else "\n".join(lines[closing + 1 :])
    if len(body.encode("utf-8")) > 64 * 1024:
        return False, False
    quote_depth = 0
    found = False
    complete = True
    for block in _BLOCKS.parse(body):
        if block.type in {"blockquote_open", "list_item_open"} and block.level + 1 >= _BLOCKS.options.maxNesting:
            complete = False
        if block.type == "blockquote_open":
            quote_depth += 1
        elif block.type == "blockquote_close":
            quote_depth -= 1
        elif block.type == "inline" and not quote_depth:
            paragraph = block.content.replace("**", "").replace("__", "").replace("`", "")
            if _REQUEST.search(" ".join(paragraph.lower().split())):
                found = True
    return found, complete
