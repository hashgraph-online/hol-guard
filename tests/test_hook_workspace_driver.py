"""Pure wire tests for the bounded workspace driver frames."""

import pytest

from codex_plugin_scanner.guard.hook_review.hook_workspace_driver import (
    _MAX_FRAME,
    _decode_frame,
    _encode_frame,
)


@pytest.mark.parametrize("component", ["a" * 255, "文" * 84])
def test_full_registration_receipt_roundtrips_as_utf8(component: str) -> None:
    path = "/" + "/".join([component] * 16)
    message = {"workspace_registration": {"receipt": {"publisher": "a" * 32, "workspace": path}}}
    frame = _encode_frame(message)
    assert path.encode("utf-8") in frame
    assert _decode_frame(frame) == message


def test_rejects_oversized_malformed_or_unterminated_frame() -> None:
    with pytest.raises(ValueError):
        _encode_frame({"extra": "x" * _MAX_FRAME})
    for frame in (b'{"x":"\xff"}\n', b"{}", b"[]\n", b"x" * (_MAX_FRAME + 1)):
        with pytest.raises(ValueError):
            _decode_frame(frame)
