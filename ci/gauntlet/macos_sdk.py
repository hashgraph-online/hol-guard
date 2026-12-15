"""Pick a macOS SDK the host linker can read before anything links.

A Command Line Tools update can install an SDK whose library stubs name an
architecture the installed linker does not know yet. Every link then fails:
the native wheel build first, and later each case that builds Rust.
"""

from __future__ import annotations

import re
import subprocess
import sys
import tempfile
from contextlib import suppress
from pathlib import Path

MACOS_SDK_DIRS = (
    Path("/Library/Developer/CommandLineTools/SDKs"),
    Path("/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs"),
)
_SDK_VERSION = re.compile(r"MacOSX(\d+(?:\.\d+)*)\.sdk")


def _links(env: dict[str, str], runner) -> bool:
    """Whether the host C compiler links an empty program with this environment.

    Raises when the compiler cannot be started or times out: that is not an SDK fault.
    """
    with tempfile.TemporaryDirectory(prefix="gauntlet-sdk-") as scratch:
        source = Path(scratch) / "probe.c"
        source.write_text("int main(void) { return 0; }\n", encoding="utf-8")
        try:
            result = runner(
                ["cc", str(source), "-o", str(Path(scratch) / "probe")],
                env=env,
                capture_output=True,
                timeout=60,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            # No SDK choice repairs a compiler that cannot start or never finishes.
            raise RuntimeError(f"the host C compiler did not run for the macOS SDK probe: {exc}") from exc
        return result.returncode == 0


def _versioned_sdks(dirs: tuple[Path, ...]) -> list[Path]:
    """Every versioned macOS SDK in these folders, newest first."""
    found: list[tuple[tuple[int, ...], Path]] = []
    for folder in dirs:
        with suppress(OSError):
            for entry in folder.iterdir():
                match = _SDK_VERSION.fullmatch(entry.name)
                if match:
                    found.append((tuple(int(part) for part in match.group(1).split(".")), entry))
    return [path for _, path in sorted(found, key=lambda item: item[0], reverse=True)]


def ensure_linkable_macos_sdk(
    env: dict[str, str], *, runner=subprocess.run, dirs: tuple[Path, ...] = MACOS_SDK_DIRS
) -> str | None:
    """Point SDKROOT at an SDK the host linker can read, when the default one cannot.

    The probe links an empty program; when that fails, the newest installed SDK
    that links is exported. An SDKROOT the caller already set is left alone, and
    so is every host that is not macOS. Returns the SDK chosen here, or None.
    Raises when no SDK links, since the wheel build would only fail later.
    """
    if sys.platform != "darwin" or env.get("SDKROOT") or _links(dict(env), runner):
        return None
    tried = _versioned_sdks(dirs)
    for sdk in tried:
        if _links({**env, "SDKROOT": str(sdk)}, runner):
            env["SDKROOT"] = str(sdk)
            return str(sdk)
    names = ", ".join(sdk.name for sdk in tried) or "none found"
    raise RuntimeError(f"no macOS SDK links an empty program (default and {names}); set SDKROOT")
