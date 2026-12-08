"""A secret-scan ignore list that names each finding by its location.

Gitleaks names a finding ``<commit>:<file>:<rule-id>:<line>``, and teams keep
reviewed findings in an ignore file. Rule ids end in the credential word they
look for, so the post-tool output scan used to read ``generic-api-key:12`` as
a key assignment and stop agents reading the list. The file is synthetic: the
commits, paths and line numbers are made up and no credential appears.
"""

from __future__ import annotations

REPORT_PATH = "docs/security/secret-scan-ignore.txt"

REPORT_SOURCE = """\
# Reviewed secret-scan findings. Each one is a test vector, not a credential.
1f0e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c:tests/fixtures/sample-config.json:generic-api-key:42
1f0e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c:src/settings/defaults.ts:generic-api-key:118
2a3b4c5d6e7f80918a7b6c5d4e3f2a1b0c9d8e7f:docs/setup.md:aws-access-token:9
5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f7081:deploy/credentials:generic-api-key:17
"""

SOURCES = {REPORT_PATH: REPORT_SOURCE}
