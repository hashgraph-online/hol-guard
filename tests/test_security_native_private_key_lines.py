"""Private-key body detection uses the same line boundaries as its finding."""

from pathlib import Path

import pytest

from tests.native_security_scan_support import first_hardcoded_secret_line as _first_private_key_line

pytestmark = pytest.mark.usefixtures("native_hook_force")


@pytest.mark.parametrize(
    "separator",
    ["\n", "\r", "\r\n", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029"],
)
def test_private_key_body_line_boundaries(separator: str) -> None:
    header = "".join(("-----BEGIN ", "PRIVATE KEY-----"))
    footer = "".join(("-----END ", "PRIVATE KEY-----"))
    body = "synthetic-not-a-real-private-key-material"
    assert _first_private_key_line(Path("fixture.pem"), separator.join(("unrelated", header, body, footer))) == 2
    assert _first_private_key_line(Path("fixture.pem"), separator.join(("unrelated", header, footer))) is None
    assert (
        _first_private_key_line(Path("README.md"), separator.join(("unrelated", header, "[redacted]", footer))) is None
    )
