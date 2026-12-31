"""Run python -m ci.check_cluster_routing with an alpha HOL_GUARD_NATIVE_BINARY."""

from __future__ import annotations

import json
import os
import secrets
import subprocess
import time
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory

import httpx

from ci.native_daemon_harness import NativeGuardDaemon
from codex_plugin_scanner.guard.local_dashboard_session import build_local_dashboard_session_token
from codex_plugin_scanner.guard.store import GuardStore
from scripts.native_resident_stop_bound import RESIDENT_STOP_TIMEOUT_SECONDS


def exercise(daemon: NativeGuardDaemon, project: Path) -> None:
    with ExitStack() as stack:
        api = stack.enter_context(httpx.Client(base_url=daemon.base_url + "/v1/", trust_env=False, timeout=30))
        auth = "X-Guard-Dashboard-Session"
        api.headers["Origin"] = daemon.base_url
        api.headers[auth] = build_local_dashboard_session_token(auth_token=daemon.auth_token, surface="dashboard")

        def post(route, body, expected=200):
            response = api.post(route, json=body)
            assert response.status_code == expected, (route, response.status_code)
            return response.json()

        api.headers[auth] = post(
            "initialize",
            {
                "client_name": "guard-dashboard-web",
                "surface": "dashboard",
                "supported_protocol_versions": ["1.1", "1.0"],
            },
        )["dashboard_session_token"]
        root = "agent-network/"
        context = "context-assistance"
        grant = context + "/workspace-grant"
        post(root + "networks", {"display_name": "First"}, 403)
        post("settings", {"settings": {"experimental_agent_networks_enabled": True}})
        for label in ("First", "Second"):
            post(root + "networks", {"display_name": label}, 201)
        prefs = api.get(context).raise_for_status().json()["preferences"]
        prefs.update(enabled=True, runtime_id="builtin")
        prefs["features"].update(shared_agents=True, agent_context=True)
        prefs["storage"]["mode"] = "sqlite"
        post("settings", {"settings": {"context_assistance": prefs}})
        post(context + "/activate", {})
        deadline = time.monotonic() + 30
        while not api.get(context).raise_for_status().json()["effective_enabled"]:
            assert time.monotonic() < deadline
            time.sleep(0.2)

        apps = ("grok-bot", "muse-cloud")
        scopes = {}
        for app in apps:
            request = dict(
                action="grant",
                app=app,
                workspace=str(project),
                sources=[],
                shared_notes={"read": True, "propose": True},
            )
            scopes[app] = post(grant, {"input": request})["result"]["scope_id"]
        devices = [
            {"network_id": item["network_id"], "device_ref": item["device_enrollment_ref"]}
            for item in api.get(root + "status").raise_for_status().json()["local_networks"]
        ]
        assert len(devices) == 2
        clients = {}
        sessions = {}

        def call(index, app, name="get_context_status", **args):
            client, trace = clients[index, app]
            params = {"name": name, "arguments": args, "_meta": {"gen_ai.conversation.id": trace}}
            response = client.post("mcp", json={"jsonrpc": "2.0", "method": "tools/call", "id": 1, "params": params})
            reply = response.raise_for_status().json()
            assert "result" in reply, (index, app, name, reply.get("error", {}).get("code"))
            result = reply["result"]
            assert not result.get("isError"), name
            return json.loads(result["content"][0]["text"])["data"]

        for index, device in enumerate(devices):
            for app, other in (apps, apps[::-1]):
                post(root + "agents", dict(device, local_app=app), 201)
                setup = dict(device, app=app, scope_id=scopes[app])
                link = post(root + "app-setup", dict(setup, action="open_connector"))
                stack.callback(post, root + "app-setup", dict(setup, action="close_connector"))
                url = httpx.URL(link["url"])
                assert url.host == api.base_url.host and url.scheme == api.base_url.scheme and url.path == "/mcp"
                client = stack.enter_context(
                    httpx.Client(base_url=url.copy_with(path="/"), trust_env=False, timeout=10)
                )
                client.headers["Authorization"] = "Bearer " + link["token"]
                clients[index, app] = client, secrets.token_hex(32)
                sid = call(index, app)["session_id"]
                access = {"action": "authorize_agent", "session_id": sid}
                post(grant, {"input": dict(access, scope_id=scopes[other])}, 403)
                post(grant, {"input": dict(access, scope_id=scopes[app])})
                sessions[index, app] = [sid, scopes[app]]

        first, second = apps
        for index, device in enumerate(devices):
            message = "Review schedule " + secrets.token_hex(6)
            request = dict(
                device,
                action="start_cluster_thread",
                message=message,
                participants=[sessions[index, first], sessions[index, second]],
            )
            wrong = [sessions[1 - index, first], sessions[index, second]]
            post(grant, {"input": dict(request, participants=wrong)}, 403)
            mismatched = [[sessions[index, first][0], scopes[second]], [sessions[index, second][0], scopes[first]]]
            post(grant, {"input": dict(request, participants=mismatched)}, 403)
            post(grant, {"input": dict(request, device_ref=devices[1 - index]["device_ref"])}, 403)
            direct = dict(request, participants=[sessions[index, first]])
            post(grant, {"input": dict(direct, participants=[sessions[1 - index, first]])}, 403)
            post(grant, {"input": direct})
            assert not call(index, second).get("cluster_turn")
            assert not call(1 - index, first).get("cluster_turn")
            turn = call(index, first)["cluster_thread_id"]
            assert message in json.dumps(call(index, first, "read_cluster_thread", thread_id=turn))
            call(index, first, "reply_cluster_thread", thread_id=turn, text="Direct reply")
            status = {"action": "cluster_thread", "network_id": device["network_id"]}
            thread = post(context + "/workspace", {"input": status})["result"]["thread"]
            assert thread["participants"] == [first] and thread["replies"][0]["text"] == "Direct reply"
            post(grant, {"input": request})
            for app in apps:
                assert not call(1 - index, app).get("cluster_turn")
                turn = call(index, app)["cluster_thread_id"]
                assert message in json.dumps(call(index, app, "read_cluster_thread", thread_id=turn))
                call(index, app, "reply_cluster_thread", thread_id=turn, text="Schedule reviewed")


def main() -> None:
    if not __debug__ or not os.environ.get("HOL_GUARD_NATIVE_BINARY"):
        raise RuntimeError("Use an alpha runtime and enable assertions")
    with TemporaryDirectory() as temp:
        home = Path(temp).resolve()
        project = home / "Schedule"
        project.mkdir()
        (project / "package.json").write_text("{}")
        (home / "guard").mkdir(mode=0o700)
        store = GuardStore(home / "guard")
        with ExitStack() as cleanup:
            cleanup.callback(
                subprocess.run,
                [
                    os.environ["HOL_GUARD_NATIVE_BINARY"],
                    "resident-stop",
                    "--state-dir",
                    store.guard_home / "native-runtime",
                ],
                timeout=RESIDENT_STOP_TIMEOUT_SECONDS,
                capture_output=True,
                check=False,
            )
            daemon = cleanup.enter_context(
                NativeGuardDaemon(
                    store,
                    home_dir=home,
                    workers=True,
                    environment={"HOL_GUARD_NATIVE": "force", "HOL_GUARD_HOME": str(store.guard_home)},
                )
            )
            exercise(daemon, project)


if __name__ == "__main__":
    main()
