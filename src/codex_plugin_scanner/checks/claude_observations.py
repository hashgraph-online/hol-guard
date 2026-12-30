"""One local observation for the Claude native and legacy category paths."""

from __future__ import annotations

import json
from dataclasses import dataclass

from ..ecosystems.types import NormalizedPackage
from ..path_support import path_entry_exists, read_text_file_within_root


@dataclass(frozen=True, slots=True)
class HookObservation:
    location: str
    shape: str
    events: int = 0
    arrays: int = 0

    @property
    def invalid(self) -> bool:
        return self.shape != "event_object" or self.events != self.arrays


@dataclass(frozen=True, slots=True)
class SkillObservation:
    location: str
    read: bool
    opening: bool = False
    closing: bool = False
    name: bool = False
    description: bool = False

    @property
    def invalid(self) -> bool:
        return not (self.opening and self.closing and self.name and self.description)


@dataclass(frozen=True, slots=True)
class ComponentsObservation:
    default_unchecked: bool
    hooks: tuple[HookObservation, ...]
    skills: tuple[SkillObservation, ...]


@dataclass(frozen=True, slots=True)
class ClaudeObservation:
    exists: bool
    components: ComponentsObservation | None


def _hook_shape(content: str) -> tuple[str, int, int]:
    try:
        payload = json.loads(content)
    except (ValueError, RecursionError):
        return "invalid_json", 0, 0
    if not isinstance(payload, dict):
        return "non_object", 0, 0
    events = payload.get("hooks")
    if not isinstance(events, dict):
        return "no_event_object", 0, 0
    # JSON object keys are strings under the original Python parser.
    return "event_object", len(events), sum(isinstance(value, list) for value in events.values())


def _skill_shape(content: str) -> tuple[bool, bool, bool, bool]:
    stripped = content.lstrip()
    if not stripped.startswith("---"):
        return False, False, False, False
    parts = stripped.split("---", 2)
    if len(parts) < 3:
        return True, False, False, False
    return True, True, "name:" in parts[1], "description:" in parts[1]


def observe_components(package: NormalizedPackage) -> ComponentsObservation:
    """Read each listed component once. No raw text survives the observation."""
    root = package.root_path
    hooks = package.components.get("hooks", ())
    default_hooks = root / "hooks" / "hooks.json"
    unchecked = False
    if "hooks/hooks.json" not in hooks:
        try:
            unchecked = default_hooks.parent.is_symlink() or path_entry_exists(default_hooks)
        except OSError:
            unchecked = True
    hook_facts: list[HookObservation] = []
    for hook_path in hooks:
        hooks_file = root / hook_path
        try:
            content = read_text_file_within_root(root, hooks_file)
        except (OSError, UnicodeError):
            hook_facts.append(HookObservation(hook_path, "unreadable"))
            continue
        shape, events, arrays = _hook_shape(content)
        observation = HookObservation(hook_path, shape, events, arrays)
        # The legacy checker forms the relative label only for an invalid
        # parsed file. Do not raise on a valid but differently spelled path.
        if observation.invalid:
            observation = HookObservation(str(hooks_file.relative_to(root)), shape, events, arrays)
        hook_facts.append(observation)
    skill_facts: list[SkillObservation] = []
    for skill in package.components.get("skills", ()):
        skill_path = root / skill
        try:
            content = read_text_file_within_root(root, skill_path)
        except (OSError, UnicodeError):
            skill_facts.append(SkillObservation(skill, False))
            continue
        opening, closing, name, description = _skill_shape(content)
        observation = SkillObservation(skill, True, opening, closing, name, description)
        if observation.invalid:
            observation = SkillObservation(str(skill_path.relative_to(root)), True, opening, closing, name, description)
        skill_facts.append(observation)
    return ComponentsObservation(unchecked, tuple(hook_facts), tuple(skill_facts))
