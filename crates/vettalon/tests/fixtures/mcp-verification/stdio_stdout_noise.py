# SPDX-License-Identifier: Apache-2.0
"""Clean-room MCP discovery fixture with an empty tool catalog."""

import json
import sys

print("fixture diagnostic on the protocol stream", flush=True)

for line in sys.stdin:
    request = json.loads(line)
    if request["method"] == "initialize":
        result = {
            "protocolVersion": "2025-03-26",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "clean-room-stdio", "version": "1"},
        }
    elif request["method"] == "tools/list":
        result = {"tools": []}
    else:
        continue
    print(json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": result}), flush=True)
