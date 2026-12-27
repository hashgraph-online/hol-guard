"""The page script that looks at a sign-in button before Guard lets the press through.

The script is read out of the relay's source and run by Node on a small stand-in for a page, so
what it reports is checked without a browser.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

SOURCE = Path(__file__).resolve().parents[1] / "rust/crates/guard-browser-relay/src/sign_in.rs"
SITE = "https://app.example.com"
NODE = shutil.which("node")

PAGE = """
const spec = JSON.parse(require('fs').readFileSync(0, 'utf8'));
class Element { getAttribute(name) { return this.attrs[name] ?? null; } }
const make = (localName, attrs, more = {}) => Object.assign(new Element(), {
  localName, attrs, type: attrs.type ?? localName, value: attrs.value ?? '', ...more,
  matches: () => attrs.disabled !== undefined, closest() { return this; },
});
const form = make('form', { action: spec.action });
const button = make('button', { type: 'submit', ...spec.button }, { form, innerText: 'Sign in' });
const fields = spec.fields.map(([name, attrs, more]) => make(name, attrs, { form, ...more }));
const root = { querySelectorAll: () => fields };
button.getRootNode = () => root;
globalThis.Element = Element;
globalThis.location = { origin: spec.site, href: spec.site + '/sign-in' };
globalThis.document = { baseURI: location.href, elementFromPoint: () => button };
const look = (0, eval)(spec.script);
process.stdout.write(look(spec.site, 'synthetic', 1, 1));
"""

USER = ["input", {"type": "text", "name": "user", "value": "demo-user"}, {}]
PASSWORD = ["input", {"type": "password", "name": "word", "value": "synthetic"}, {}]


def _script() -> str:
    found = re.search(r'const PRESSED: &str = "(.*?)";\n', SOURCE.read_text(encoding="utf-8"), re.S)
    assert found is not None
    return found[1].replace("\\\n", "")


def _look(
    action: str = "/session", button: dict[str, str] | None = None, extra: list[object] | None = None
) -> dict[str, object] | None:
    assert NODE is not None
    fields = [USER, PASSWORD, *([extra] if extra else [])]
    spec = {"script": _script(), "site": SITE, "action": action, "button": button or {}, "fields": fields}
    done = subprocess.run(
        [NODE, "-e", PAGE], input=json.dumps(spec), capture_output=True, text=True, check=True, timeout=60
    )
    return None if done.stdout == "no" else json.loads(done.stdout)


pytestmark = pytest.mark.skipif(NODE is None, reason="needs Node")


def test_a_plain_sign_in_form_sends_nothing_else() -> None:
    seen = _look()
    assert seen is not None
    assert seen["name"] == "Sign in"
    assert seen["texts"] == ["demo-user"]
    assert seen["to"] == "/session"
    assert [value for value in seen["hidden"] if value] == ["user", "word"], "only the fields' own names"


@pytest.mark.parametrize(
    "form",
    [
        {"action": "/account?step=delete"},
        {"button": {"formaction": "/account?step=delete"}},
        {"button": {"name": "step", "value": "delete"}},
        {"extra": ["input", {"type": "hidden", "name": "step", "value": "delete"}, {}]},
        {"extra": ["input", {"type": "checkbox", "name": "step", "value": "delete"}, {"checked": True}]},
        {"extra": ["input", {"type": "radio", "name": "step", "value": "delete"}, {"checked": True}]},
        {"extra": ["select", {"name": "step"}, {"selectedOptions": [{"value": "delete"}]}]},
    ],
)
def test_every_other_value_the_form_sends_is_reported(form: dict[str, object]) -> None:
    seen = _look(**form)
    assert seen is not None
    assert "delete" in seen["hidden"]
    assert "step" in seen["hidden"]


def test_a_value_the_form_does_not_send_is_not_reported() -> None:
    for extra in (
        ["input", {"type": "checkbox", "name": "step", "value": "delete"}, {"checked": False}],
        ["input", {"type": "hidden", "name": "step", "value": "delete", "disabled": ""}, {}],
    ):
        seen = _look(extra=extra)
        assert seen is not None
        assert "delete" not in seen["hidden"]


def test_a_path_is_reported_as_the_server_reads_it() -> None:
    seen = _look(action="/account/dele%74e")
    assert seen is not None
    assert seen["to"] == "/account/delete"
    assert _look(action="/account/%E0%A4%A") is None


def test_a_form_that_leaves_the_site_is_refused() -> None:
    assert _look(action="https://other.example.net/session") is None


def test_a_long_value_is_reported_whole_and_a_very_long_one_is_refused() -> None:
    long = "x" * 80 + "-delete-account"
    seen = _look(extra=["input", {"type": "hidden", "name": "step", "value": long}, {}])
    assert seen is not None
    assert long in seen["hidden"]
    assert _look(extra=["input", {"type": "hidden", "name": "step", "value": "x" * 65537}, {}]) is None


def test_a_picture_button_is_refused_because_it_sends_where_it_was_pressed() -> None:
    assert _look(button={"type": "image", "alt": "Continue"}) is None


def test_the_name_of_an_empty_text_field_and_an_unusual_field_are_reported() -> None:
    empty = _look(extra=["input", {"type": "text", "name": "delete_account", "value": ""}, {}])
    assert empty is not None and "delete_account" in empty["hidden"]
    colour = _look(extra=["input", {"type": "color", "name": "step", "value": "#aabbcc"}, {}])
    assert colour is not None and {"step", "#aabbcc"} <= set(colour["hidden"])


def test_a_field_that_adds_a_second_value_of_its_own_is_refused() -> None:
    assert _look(extra=["input", {"type": "text", "name": "note", "value": "", "dirname": "way"}, {}]) is None
