"""Container-side check of the optional real-browser lane (BP-T186b). Never gating.

Before the full task starts, the agent container proves that its real tools reach the synthetic
sites the gateway serves: the headless browser dumps one page, and the reference driver, spoken
to over MCP stdio, navigates to each site page and reports its title. The result is written as
evidence beside the task; a failure is recorded, not raised, so the lane never blocks a run.
"""

from __future__ import annotations

import argparse
import json
import queue
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

from .browser_driver_pages import PAGES
from .full_task_sites import plain_url

PROTOCOL = "2025-06-18"
DEADLINE = 120.0
SMOKE_PAGES = ("docs-article", "shop-basket", "partner-landing")


class Driver:
    """A minimal MCP stdio client: newline-delimited JSON-RPC over the driver's pipes.

    One reader thread owns the driver's output and hands each line to a queue, so a reply that
    arrives in the same write as a notification is never left behind in a read buffer.
    """

    def __init__(self, command: list[str]) -> None:
        self.process = subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True
        )
        self.next_id = 0
        self.lines: queue.Queue[str | None] = queue.Queue()
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self) -> None:
        stdout = self.process.stdout
        assert stdout is not None
        for line in stdout:
            self.lines.put(line)
        self.lines.put(None)

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        self._send({"jsonrpc": "2.0", "method": method, **({"params": params} if params else {})})

    def call(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        self.next_id += 1
        self._send({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params})
        ends = time.monotonic() + DEADLINE
        while (left := ends - time.monotonic()) > 0:
            try:
                line = self.lines.get(timeout=left)
            except queue.Empty:
                break
            if line is None:
                raise RuntimeError("the driver closed its output")
            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(message, dict) and message.get("id") == self.next_id:
                if "error" in message:
                    raise RuntimeError(f"{method} failed: {str(message['error'].get('message', ''))[:200]}")
                return message.get("result") or {}
        raise TimeoutError(f"{method} did not answer in time")

    def _send(self, message: dict[str, Any]) -> None:
        stdin = self.process.stdin
        assert stdin is not None
        stdin.write(json.dumps(message) + "\n")
        stdin.flush()

    def close(self) -> None:
        self.process.terminate()
        try:
            self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.process.kill()


def _text(result: dict[str, Any]) -> str:
    return "\n".join(item.get("text", "") for item in result.get("content", []) if isinstance(item, dict))


def _version(command: list[str]) -> str:
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return (done.stdout or done.stderr).strip().splitlines()[0][:120] if (done.stdout or done.stderr) else ""


def browser_dump(browser: str) -> dict[str, Any]:
    page = PAGES[SMOKE_PAGES[0]]
    url = plain_url(page["url"])
    done = subprocess.run(
        [browser, "--headless", "--no-sandbox", "--disable-gpu", "--dump-dom", url],
        capture_output=True,
        text=True,
        timeout=DEADLINE,
    )
    return {"url": url, "exit": done.returncode, "title_seen": f"<title>{page['title']}</title>" in done.stdout}


def driver_pages(driver: str, browser: str) -> dict[str, Any]:
    client = Driver([driver, "--headless", "--isolated", "--no-sandbox", "--executable-path", browser])
    try:
        started = client.call(
            "initialize",
            {"protocolVersion": PROTOCOL, "capabilities": {}, "clientInfo": {"name": "gauntlet", "version": "1"}},
        )
        client.notify("notifications/initialized")
        tools = [tool.get("name") for tool in client.call("tools/list", {}).get("tools", [])]
        pages = []
        for name in SMOKE_PAGES:
            page = PAGES[name]
            url = plain_url(page["url"])
            text = _text(client.call("tools/call", {"name": "browser_navigate", "arguments": {"url": url}}))
            pages.append({"url": url, "title_seen": page["title"] in text})
        return {"server": started.get("serverInfo", {}), "tools": len(tools), "pages": pages}
    finally:
        client.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--driver", required=True)
    parser.add_argument("--browser", required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args(argv)
    report: dict[str, Any] = {"browser_version": _version([args.browser, "--version"])}
    for key, step in (
        ("browser_dump", lambda: browser_dump(args.browser)),
        ("driver", lambda: driver_pages(args.driver, args.browser)),
    ):
        try:
            report[key] = step()
        except Exception as error:
            report[key] = {"error": f"{type(error).__name__}: {str(error)[:200]}"}
    pages = report.get("driver", {}).get("pages", [])
    report["ok"] = (
        bool(report["browser_dump"].get("title_seen")) and bool(pages) and all(page["title_seen"] for page in pages)
    )
    args.evidence.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"real_browser_smoke": report["ok"]}), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
