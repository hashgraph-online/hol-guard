"""Pure wire tests for the bounded workspace driver frames."""

import pytest

from codex_plugin_scanner.guard.hook_review.hook_fail_closed import WORKSPACE_STEPS
from codex_plugin_scanner.guard.native_stdio import decode_frame, encode_frame

_MAX_FRAME = WORKSPACE_STEPS["driver"]["max_frame"]


@pytest.mark.parametrize("component", ["a" * 255, "文" * 84])
def test_full_registration_receipt_roundtrips_as_utf8(component: str) -> None:
    path = "/" + "/".join([component] * 16)
    message = {"workspace_registration": {"receipt": {"publisher": "a" * 32, "workspace": path}}}
    frame = encode_frame(message, _MAX_FRAME)
    assert path.encode("utf-8") in frame
    assert decode_frame(frame, _MAX_FRAME) == message


def test_rejects_oversized_malformed_or_unterminated_frame() -> None:
    with pytest.raises(ValueError):
        encode_frame({"extra": "x" * _MAX_FRAME}, _MAX_FRAME)
    for frame in (b'{"x":"\xff"}\n', b"{}", b"[]\n", b"x" * (_MAX_FRAME + 1)):
        with pytest.raises(ValueError):
            decode_frame(frame, _MAX_FRAME)
