"""Reply to read-only MCP discovery requests from the calibration probe."""

import json
import sys

SERVER = {"name": "calibration", "version": "1"}
CAPABILITIES = {"tools": {}, "resources": {}, "prompts": {}}

for line in sys.stdin:
    request = json.loads(line)
    params = request.get("params", {})
    match request.get("method"):
        case "server/discover":
            result = {
                "supportedVersions": ["2026-07-28"],
                "capabilities": CAPABILITIES,
                "_meta": {"io.modelcontextprotocol/serverInfo": SERVER},
            }
        case "initialize":
            result = {
                "protocolVersion": params["protocolVersion"],
                "capabilities": CAPABILITIES,
                "serverInfo": SERVER,
            }
        case "tools/list":
            result = {"tools": []}
        case "resources/list":
            result = {"resources": []}
        case "prompts/list":
            result = {"prompts": []}
        case _:
            continue
    if "io.modelcontextprotocol/protocolVersion" in params.get("_meta", {}):
        result["resultType"] = "complete"
        if request["method"].endswith("/list"):
            result.update(ttlMs=0, cacheScope="private")
    print(json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": result}), flush=True)
