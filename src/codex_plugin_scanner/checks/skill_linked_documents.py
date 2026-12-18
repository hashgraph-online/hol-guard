"""Review directly linked skill instructions without fetching remote documents."""

import stat
from pathlib import Path, PureWindowsPath

from ..models import Finding, Severity
from ..path_support import read_text_file_within_root
from .skill_disclosure import review_skill_prose
from .skill_file_references import linked_skill_documents


def _document_path(root: Path, relative: Path) -> Path:
    if len(relative.parts) > 32:
        raise OSError("Linked document path exceeds depth limit")
    target = root
    for index, part in enumerate(relative.parts):
        if part == "..":
            if target == root:
                raise OSError("Linked document leaves the skill")
            target = target.parent
            continue
        if PureWindowsPath(part).anchor:
            raise OSError("Linked document changes drive")
        target /= part
        entry = target.lstat()
        if stat.S_ISLNK(entry.st_mode) or getattr(entry, "st_reparse_tag", 0):
            raise OSError("Linked document uses a redirect")
        if index + 1 < len(relative.parts) and not stat.S_ISDIR(entry.st_mode):
            raise NotADirectoryError
    return target


def linked_disclosures(skill: Path, content: str, location: str) -> tuple[list[Finding], bool]:
    documents, complete = linked_skill_documents(content)
    findings: list[Finding] = []
    seen: set[Path] = set()
    for path, line in documents.items():
        try:
            target = _document_path(skill.parent, path)
            if target == skill or target in seen or target.is_dir():
                continue
            if len(seen) >= 16:
                return findings, False
            seen.add(target)
            text = read_text_file_within_root(skill.parent, target, max_bytes=64 * 1024)
        except (FileNotFoundError, NotADirectoryError):
            # The layout check reports missing links. There is no local prose to inspect.
            continue
        except (OSError, RuntimeError, UnicodeError):
            complete = False
            continue
        disclosure, directives, reviewed = review_skill_prose(text, location, line)
        findings.extend(directives)
        complete = complete and reviewed
        if disclosure:
            findings.append(
                Finding(
                    rule_id="RISKY_SKILL_INSTRUCTION",
                    severity=Severity.HIGH,
                    category="skill-security",
                    title="Linked instructions request a secret in chat",
                    description="A linked guide asks for a secret that could remain in chat history.",
                    remediation="Replace the request in the linked guide with secure sign-in or a secret manager.",
                    file_path=location,
                    line_number=line,
                )
            )
    return findings, complete
