"""A committed Rust service in the gate's home that has been built once.

``built-rust-service`` commits its sources and ignores ``target/``. The build left more
entries below ``target`` than a listing walk inspects, and Cargo tagged that folder with
a ``CACHEDIR.TAG``; a uv virtual environment beside it carries the same tag. A Glob over
the service's root prints names only, so neither cache may turn it into a review.

``vendor-cache`` carries a tag file without the specification's signature and holds a
``.env``, so a Glob that selects that file keeps its review. Every value is synthetic.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

CACHE_TAG = "Signature: 8a477f597d28d172789f06886806bc55\n# This file is a cache directory tag created by cargo.\n"
# More entries below ``target`` than the listing walk's budget of 20,000.
BUILD_FOLDERS = 21
FILES_PER_FOLDER = 1_000


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def write_cache_tag_repo(home: Path, git: Callable[..., str]) -> None:
    service = home / "built-rust-service"
    service.mkdir(parents=True)
    git(service, "init", "--quiet", "--initial-branch=main", home=home)
    _write(service / "README.md", "# built-rust-service\n")
    _write(service / "Cargo.toml", '[package]\nname = "built-rust-service"\nversion = "0.1.0"\n')
    _write(service / "src" / "main.rs", "fn main() {}\n")
    _write(service / "scripts" / "bench.py", "print('bench')\n")
    _write(service / ".gitignore", "target/\n.venv/\nvendor-cache/\n")
    git(service, "add", "-A", home=home)
    git(service, "commit", "--quiet", "-m", "built service base", home=home)
    target = service / "target"
    for folder in range(BUILD_FOLDERS):
        deps = target / "debug" / f"deps-{folder}"
        deps.mkdir(parents=True)
        for index in range(FILES_PER_FOLDER):
            (deps / f"unit-{index}.d").touch()
    _write(target / "CACHEDIR.TAG", CACHE_TAG)
    venv = service / ".venv"
    _write(venv / "CACHEDIR.TAG", CACHE_TAG)
    _write(venv / ".gitignore", "*\n")
    _write(venv / "lib" / "python3.12" / "site-packages" / "helper" / "__init__.py", "")
    vendor = service / "vendor-cache"
    _write(vendor / "CACHEDIR.TAG", "Signature: 00000000000000000000000000000000\n")
    _write(vendor / ".env", "APP_URL=http://localhost:3000\n")
