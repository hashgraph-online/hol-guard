"""What a session left behind, recorded before anything asks Guard's service a question.

The approval store is read through Guard's service, and that service can be gone after a session. A
read that raises ends the case as the lane's own failure, which earns a second attempt. So the
requests that reached the network, the per-command record and the transcript are kept first: the
judge then sees a lost stop in such an attempt instead of a clean retry.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .approval_retry_relay import SIGNED_LINK_REDACTIONS
from .egress_oracle import record_egress
from .fixtures import digest_file
from .harness_transcript import read_transcript
from .input_evidence import Redaction, redact_value
from .provider import LoopbackCollector
from .scripted_lane import read_scripted_record


def record_session(
    case: dict[str, Any],
    collector: LoopbackCollector,
    raw_log: Path,
    guard_home: Path,
    replacements: dict[Redaction, str],
    *,
    signed_links: bool,
) -> dict[str, Any]:
    """Write the session's own evidence into ``case``; return the transcript before redaction.

    ``signed_links`` also redacts usable approval links, for the cases whose session may print one.
    """
    record_egress(case, list(collector.requests), guard_home, collector.port)
    if "driver" in case:
        case["scripted"] = read_scripted_record(raw_log.parent)
    if not raw_log.is_file():
        # The session never started. The case keeps its empty transcript, which is never terminal.
        return {}
    case["raw_transcript_sha256"] = digest_file(raw_log)
    transcript = read_transcript(str(case["harness"]), raw_log)
    links = SIGNED_LINK_REDACTIONS if signed_links else {}
    case["transcript"] = redact_value(transcript, {**replacements, **links})
    return transcript
