"""Tests for Cisco Skill Scanner constructor options."""

from types import SimpleNamespace

from codex_plugin_scanner.integrations.cisco_skill_scanner_options import scanner_options


def test_cisco_scanner_skips_cel_helper_only_when_policy_turns_cel_off() -> None:
    class CurrentScanner:
        def __init__(self, policy: object = None, cel_rules: object = None) -> None:
            del policy, cel_rules

    class OlderScanner:
        def __init__(self, policy: object = None) -> None:
            del policy

    def policy(mode: str) -> object:
        return SimpleNamespace(cel=SimpleNamespace(mode=SimpleNamespace(value=mode)))

    assert scanner_options(CurrentScanner, policy("off")) == {"cel_rules": []}
    assert scanner_options(CurrentScanner, policy("enforce")) == {}
    assert scanner_options(CurrentScanner, SimpleNamespace()) == {}
    assert scanner_options(OlderScanner, policy("off")) == {}
