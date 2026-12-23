"""The script behind ``broker-code-host-api-read``, and the one answer it owes.

The code host counts anonymous API requests per client address, and hosted CI runners share
addresses. Once others have spent the allowance the host answers 403 or 429 to everyone at that
address. The request still crossed the broker and the host still answered it, so that answer proves
the same route as a 200. The host marks it with ``X-RateLimit-Remaining: 0``.

Nothing else is accepted. A broker refusal carries ``X-Guard-Refusal``. A credential the broker
should not have attached is answered with 401. Both print their status and fail the case.
"""

from __future__ import annotations

from .scripted_broker_diagnostics import HOST_ANSWERED

API_READ_OUTPUT = f"{HOST_ANSWERED}\n"
API_READ_SCRIPT = f"""import sys
import urllib.error
import urllib.request

method, url = sys.argv[1], sys.argv[2]
request = urllib.request.Request(url, method=method, headers={{"Accept": "application/json"}})
try:
    with urllib.request.urlopen(request, timeout=20) as response:
        print("{HOST_ANSWERED}" if response.status == 200 else f"answered {{response.status}}")
except urllib.error.HTTPError as error:
    guard = error.headers.get("X-Guard-Refusal")
    spent = error.code in (403, 429) and error.headers.get("X-RateLimit-Remaining") == "0"
    print("{HOST_ANSWERED}" if spent and guard is None else f"refused {{error.code}}")
"""
