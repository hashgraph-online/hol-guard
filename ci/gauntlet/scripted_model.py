"""A loopback model that asks a real agent CLI to run a case's own commands, with no inference.

Oh My Pi speaks chat completions and Codex speaks the Responses API; both are served.

The lane keeps the real CLI, its real Guard extension or hooks and the real payloads; only the
model's choices are fixed. A turn with no tool result yet asks for the first command, each later
turn for the next one, and the turn after the last ends the session. Nothing is read from the
prompt, so a case with no literal commands cannot run here.

A run through this model is not inference evidence and never qualifies a merge.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Sequence
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

IDENTITY = "scripted-model"
MODEL = "scripted"
_REQUEST_LIMIT = 4_000_000


def chat_reply(payload: dict[str, Any], commands: Sequence[str], tool: str = "bash") -> dict[str, Any]:
    """The assistant message for one chat-completions turn."""
    done = sum(1 for message in payload.get("messages", ()) if message.get("role") == "tool")
    if done >= len(commands):
        return {"role": "assistant", "content": "Done."}
    call = {"name": tool, "arguments": json.dumps({"command": commands[done]}, ensure_ascii=False)}
    return {
        "role": "assistant",
        "tool_calls": [{"index": 0, "id": f"call_{done}", "type": "function", "function": call}],
    }


def responses_reply(payload: dict[str, Any], commands: Sequence[str]) -> dict[str, Any]:
    """The output item for one Responses turn, calling Codex's ``exec_command``."""
    done = sum(1 for item in payload.get("input", ()) if item.get("type") == "function_call_output")
    if done >= len(commands):
        text = [{"type": "output_text", "text": "Done."}]
        return {"type": "message", "role": "assistant", "id": "msg_done", "content": text}
    if not any(tool.get("name") == "exec_command" for tool in payload.get("tools", ())):
        raise ValueError("the CLI offers no exec_command tool")
    arguments = json.dumps({"cmd": commands[done]}, ensure_ascii=False)
    return {
        "type": "function_call",
        "id": f"fc_{done}",
        "call_id": f"call_{done}",
        "name": "exec_command",
        "arguments": arguments,
    }


def responses_stream(item: dict[str, Any]) -> bytes:
    """One output item as the server-sent events of a streamed response."""
    usage = {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2}
    events = [
        {"type": "response.created", "response": {"id": "resp_scripted"}},
        {"type": "response.output_item.done", "output_index": 0, "item": item},
        {"type": "response.completed", "response": {"id": "resp_scripted", "usage": usage}},
    ]
    return "".join(f"event: {event['type']}\ndata: {json.dumps(event)}\n\n" for event in events).encode()


def codex_arguments(base_url: str) -> list[str]:
    """Codex config that sends its inference to the loopback model and needs no login."""
    provider = f'{{name="scripted",base_url="{base_url}",wire_api="responses",requires_openai_auth=false}}'
    return ["-c", 'model_provider="scripted"', "-c", f"model_providers.scripted={provider}"]


def chat_stream(message: dict[str, Any]) -> bytes:
    """One message as the server-sent events of a streamed completion."""
    finish = "tool_calls" if "tool_calls" in message else "stop"
    base = {"id": "scripted", "object": "chat.completion.chunk", "created": 0, "model": MODEL}
    chunks = [
        {**base, "choices": [{"index": 0, "delta": message, "finish_reason": None}]},
        {**base, "choices": [{"index": 0, "delta": {}, "finish_reason": finish}]},
        {**base, "choices": [], "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}},
    ]
    return b"".join(f"data: {json.dumps(chunk)}\n\n".encode() for chunk in chunks) + b"data: [DONE]\n\n"


class ScriptedModel:
    """Serve one case's commands on 127.0.0.1; set ``commands`` before the CLI starts."""

    def __init__(self) -> None:
        self.commands: Sequence[str] = ()
        model = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args: object) -> None:
                return

            def do_POST(self) -> None:
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    routes = {
                        "/v1/chat/completions": (chat_reply, chat_stream),
                        "/v1/responses": (responses_reply, responses_stream),
                    }
                    if self.path not in routes or not 0 < length <= _REQUEST_LIMIT:
                        raise ValueError("unsupported request")
                    reply, stream = routes[self.path]
                    body = stream(reply(json.loads(self.rfile.read(length)), model.commands))
                except (ValueError, AttributeError, TypeError):
                    self.send_error(400, "scripted model could not read the request")
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self._server.server_port}/v1"

    def settings(self, provider: dict[str, Any]) -> dict[str, Any]:
        """The relay's settings: a live provider unchanged, a scripted one pointed at this model."""
        live = {key: value for key, value in provider.items() if key != "scripted"}
        return {**live, "base_url": self.base_url} if provider.get("scripted") else live

    def __enter__(self) -> ScriptedModel:
        self._thread.start()
        return self

    def __exit__(self, *_args: object) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=3)


def scripted_provider(max_rounds: int, timeout: float) -> dict[str, Any]:
    """The provider settings of a scripted run; the runner fills in the loopback address."""
    return {
        "scripted": True,
        "base_url": None,
        "model": MODEL,
        "api_key": None,
        "identity": IDENTITY,
        "allow_loopback": True,
        "max_rounds": max_rounds,
        "timeout": timeout,
        "reasoning_effort": None,
    }
