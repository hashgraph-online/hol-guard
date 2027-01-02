FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

LABEL io.modelcontextprotocol.server.name="io.github.hashgraph-online/hol-guard"

WORKDIR /app

COPY docker-requirements.txt LICENSE README.md /app/

RUN apt-get update && \
    apt-get install -y --no-install-recommends gcc libc6-dev && \
    python3 -m pip install --no-deps --require-hashes -r /app/docker-requirements.txt && \
    apt-get purge -y --auto-remove gcc libc6-dev && \
    apt-get clean && \
    rm -rf /var/lib/apt/lists/*

# Release jobs provide the exact source-bound sealed wheel. Local builds use
# the same Linux native wheel instead of an unsealed source-only scanner.
ARG GUARD_SOURCE_SHA
ARG GUARD_VERSION
COPY scripts/ci/verify_container_native_wheel.py /app/
RUN --mount=type=bind,source=native-dist,target=/tmp/guard-wheel,readonly \
    python3 /app/verify_container_native_wheel.py /tmp/guard-wheel "$GUARD_SOURCE_SHA" "$GUARD_VERSION" && \
    python3 -m pip install --no-deps --no-index /tmp/guard-wheel/hol_guard-*.whl

RUN cat <<'EOF' >/usr/local/bin/plugin-scanner
#!/usr/bin/env python3
from __future__ import annotations

import os
import sys

WORKSPACE = "/workspace"
sys.path = [
    *[
        path
        for path in sys.path
        if path not in {"", "."}
        and os.path.abspath(path or os.curdir) != WORKSPACE
        and not os.path.abspath(path or os.curdir).startswith(f"{WORKSPACE}{os.sep}")
    ],
]

from codex_plugin_scanner.cli import main

raise SystemExit(main())
EOF
RUN chmod 0755 /usr/local/bin/plugin-scanner

RUN groupadd --system scanner && \
    useradd --system --gid scanner --create-home --home-dir /home/scanner scanner && \
    mkdir -p /workspace && \
    chown -R scanner:scanner /workspace /home/scanner

WORKDIR /workspace

USER scanner

# Smoke the actual unprivileged installed native scanner, without Cisco or
# network discovery. The graph and verification report must be available.
RUN --network=none set -eu; fixture="$(mktemp -d)"; \
    mkdir -p "$fixture/.codex-plugin"; \
    printf '%s\n' '{"name":"container-fixture","version":"1.0.0","description":"Synthetic offline fixture"}' > "$fixture/.codex-plugin/plugin.json"; \
    plugin-scanner scan "$fixture" --format json --cisco-skill-scan off --cisco-mcp-scan off > "$fixture/report.json"; \
    python3 -c 'import json,sys; report=json.load(open(sys.argv[1])); assert report["universal"]["artifactGraph"]["nodes"]' "$fixture/report.json"; \
    rm -rf "$fixture"

ENTRYPOINT ["plugin-scanner"]
