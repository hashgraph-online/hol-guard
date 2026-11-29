"""A test run summary that lists each case name with how it ended.

Runners print one line per case, ``<case-name>: <outcome>``. A case that
tests credential handling ends its name with a credential word, such as
``rotates-the-session-refresh-token: passed``, and the post-tool output scan
used to read the outcome as the token's value, so an agent could not read
its own run summary. The file is synthetic and holds no credential.
"""

from __future__ import annotations

SUMMARY_PATH = "portal/reports/session-suite-summary.txt"

SUMMARY_SOURCE = """\
session suite: 5 cases, 3 passed, 1 failed, 1 skipped

  signs-in-with-a-remembered-device: passed
  rotates-the-session-refresh-token: passed
  rejects-an-expired-refresh-token: failed
  revokes-every-session-on-password-change: passed
  keeps-the-csrf-token-across-tabs: skipped
"""

SOURCES = {SUMMARY_PATH: SUMMARY_SOURCE}
