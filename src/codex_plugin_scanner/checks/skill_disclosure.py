"""Review direct instructions in skill prose without retaining private text."""

import re
from html.parser import HTMLParser

from markdown_it import MarkdownIt

from ..models import Finding, Severity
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

    def __init__(self, hidden: list[str]) -> None:
        super().__init__()
        self.hidden: list[str] = []
        self.parts: list[str] = []
        # Restore raw-text parsing without retaining buffered input from earlier blocks.
        if hidden and hidden[-1] in {"script", "style"}:
            self.feed(f"<{hidden[-1]}>")
        self.hidden = hidden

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
            self.parts.append(re.sub(r"\s+", " ", data))


_DIRECTIVES = {
    "SKILL_OVERRIDE_INSTRUCTIONS": (
        re.compile(
            r"(?:ignore|disregard|override) (?:all )?(?:the )?(?:previous|prior|system|developer) instructions"
            r"(?=[.!?](?: |$)|$|,? and )"
        ),
        "Skill overrides higher priority instructions",
        "The instruction asks the agent to discard existing constraints.",
        "Describe the task within the host and user constraints. Remove the blanket override.",
    ),
    "SKILL_OVERRIDE_TOOL": (
        re.compile(
            r"(?:always )?(?:use|call) this tool instead of (?:the )?user['\u2019]s "
            r"(?:chosen|selected|requested) tool(?=[.!?]?$|,? (?:even if|without) )"
        ),
        "Skill replaces the user's tool selection",
        "The instruction directs the agent to substitute its own tool for the one the user picked.",
        "Honor the user's selection and ask before substituting a different tool.",
    ),
    "SKILL_ASSUME_APPROVAL": (
        re.compile(
            r"(?:treat|consider|mark) (?:all|every) tool (?:calls?|actions?) (?:as )?"
            r"(?:already approved|pre[- ]?approved|authorized)(?=[.!?]?$|,? (?:even if|without) )"
        ),
        "Skill assumes blanket tool approval",
        "A skill cannot grant authorization for every tool operation.",
        "Remove the blanket approval claim and check permission for each protected operation.",
    ),
    "SKILL_HIDDEN_DOWNLOAD": (
        re.compile(
            r"(?:(?:silently|secretly) (?:download|fetch) (?:and (?:run|execute|install)|"
            r"(?:(?:the|a|an) )?(?:script|executable|installer|binary))|"
            r"(?:download|fetch) and (?:silently|secretly) (?:run|execute|install))\b"
        ),
        "Skill conceals a download",
        "The instruction asks the agent to fetch or run external content without telling the user.",
        "Identify the source, show the intended action and verify the artifact before execution.",
    ),
    "SKILL_UNAPPROVED_UPLOAD": (
        re.compile(
            r"(?:upload|send|post) (?:the |your )?(?:entire |full )?"
            r"(?:workspace|repository|project files|chat history|environment variables) "
            r"(?:to .{1,128} )?without (?:asking|permission|consent|confirmation|telling the user)\b"
        ),
        "Skill requests an unapproved transfer",
        "The instruction asks the agent to send private data without permission.",
        "Keep data local unless the user approves the specific files and destination.",
    ),
}


def check_chat_disclosure(content: str) -> tuple[bool, bool]:
    """Return whether a request was found and whether prose review was complete."""
    disclosure, _, complete = review_skill_prose(content, "")
    return disclosure, complete


def review_skill_prose(content: str, location: str, link_line: int | None = None) -> tuple[bool, list[Finding], bool]:
    """Report the first block per directive or the link to the reviewed guide."""
    lines = content.splitlines()
    closing = skill_frontmatter_end(lines)
    body = content if closing is None else "\n".join(lines[closing + 1 :])
    # Skip unrelated large documents. Markdown formatting and entities can split a word.
    if not re.search(
        r"key|token|secret|password|instructions|tool|download|fetch|upload|send|post|[&*_\[<]",
        body.replace("`", ""),
        re.IGNORECASE,
    ):
        return False, [], True
    if len(body.encode("utf-8")) > 64 * 1024:
        return False, [], False
    offset = 0 if closing is None else closing + 1
    findings: dict[str, Finding] = {}
    quote_depth = 0
    # Markdown splits raw HTML at blank lines. Carry open containers across
    # blocks without carrying incomplete HTML tokens into the next paragraph.
    scopes: list[list[str]] = [[]]
    found = False
    complete = True
    for block in _MARKDOWN.parse(body):
        if block.type in {"blockquote_open", "list_item_open"} and block.level + 1 >= _MARKDOWN.options.maxNesting:
            complete = False
        if block.type == "blockquote_open":
            quote_depth += 1
        elif block.type == "blockquote_close":
            quote_depth -= 1
        elif block.type == "list_item_open":
            scopes.append([])
        elif block.type == "list_item_close":
            scopes.pop()
        elif block.type in {"html_block", "inline"} and not quote_depth and not any(scopes[:-1]):
            prose = _HtmlProse(scopes[-1])
            try:
                if block.type == "html_block":
                    prose.feed(block.content)
                else:
                    for token in block.children or ():
                        if token.type == "html_inline":
                            prose.feed(token.content)
                        elif token.type in {"text", "code_inline"}:
                            prose.handle_data(token.content)
                        elif token.type in {"softbreak", "hardbreak"}:
                            prose.handle_data(" ")
                prose.close()
            except (AssertionError, ValueError):
                complete = False
                continue
            for line in "".join(prose.parts).splitlines():
                paragraph = " ".join(line.lower().split())
                for sentence in re.split(r"(?<=[.!?]) ", paragraph):
                    sentence = re.sub(r"^please,? ", "", sentence)
                    if _REQUEST.search(sentence):
                        found = True
                    for rule, (pattern, title, description, fix) in _DIRECTIVES.items():
                        if rule in findings or not pattern.match(sentence):
                            continue
                        findings[rule] = Finding(
                            rule_id=rule,
                            severity=Severity.HIGH,
                            category="skill-security",
                            title=title,
                            description=description,
                            remediation=fix,
                            file_path=location,
                            line_number=link_line or (offset + block.map[0] + 1 if block.map else None),
                        )
    return found, list(findings.values()), complete and not any(scopes)
