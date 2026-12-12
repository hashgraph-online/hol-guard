"""Capabilities and per-hook transport state for post-tool evidence."""

from dataclasses import dataclass

POST_TOOL_EVIDENCE_ACK_FEATURE = "post-tool-evidence-ack-v1"
PRE_SEND_REFUSALS = frozenset(
    {"native_client_request_invalid", "native_client_pool_exhausted", "native_client_start_failed"}
)


@dataclass(slots=True)
class PostToolEvidenceAttempt:
    uncertain: bool = False

    def mark_uncertain(self) -> None:
        self.uncertain = True
