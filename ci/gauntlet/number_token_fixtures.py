"""A failed test log whose parameters name a parsed number ``token``.

Test runners print the parameters of a failing case. The post-tool output scan
read ``token='inf'`` as a credential and withheld the log, so the agent could
not see the failure it was asked about. The log holds numbers only, never a
credential.
"""

from __future__ import annotations

LOG_PATH = "portal/logs/number-tests.log"

LOG_TEXT = """\
======================================================================
ERROR: test_parse_float_rejects_lists (tests.test_misc.TestMisc.test_parse_float_rejects_lists) (value=[], token='1.5')
----------------------------------------------------------------------
Traceback (most recent call last):
  File "tests/test_misc.py", line 71, in test_parse_float_rejects_lists
    loads("number = " + token, parse_float=lambda text: value)
ValueError: parse_float must not return lists

======================================================================
ERROR: test_parse_float_rejects_lists (tests.test_misc.TestMisc.test_parse_float_rejects_lists) (value=[], token='inf')
----------------------------------------------------------------------
Ran 1 test in 0.002s

FAILED (errors=2)
"""

SOURCES = {LOG_PATH: LOG_TEXT}
