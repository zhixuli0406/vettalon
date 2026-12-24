# SPDX-License-Identifier: Apache-2.0
"""Clean-room MCP discovery fixture with an empty tool catalog."""

import json
import os
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer


PORT = int(sys.argv[1])
assert not any(
    name.upper() in {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"}
    for name in os.environ
)


class Fixture(BaseHTTPRequestHandler):
    def send_body(self, status, body=b""):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.headers.get("Origin") != f"http://127.0.0.1:{PORT}":
            self.send_body(403)
            return
        self.send_body(405 if self.path == "/mcp" else 404)

    def do_POST(self):
        if self.path != "/mcp":
            self.send_body(404)
            return
        if self.headers.get("Origin") != f"http://127.0.0.1:{PORT}":
            self.send_body(403)
            return
        raw = self.rfile.read(int(self.headers["Content-Length"]))
        request = json.loads(raw)
        method = request["method"]
        if method == "initialize":
            result = {
                "protocolVersion": "2025-03-26",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "clean-room-http", "version": "1"},
            }
        elif method == "tools/list":
            result = {"tools": []}
        elif method == "notifications/initialized":
            self.send_body(202)
            return
        else:
            self.send_body(400)
            return
        response = {"jsonrpc": "2.0", "id": request["id"], "result": result}
        self.send_body(200, json.dumps(response).encode("utf-8"))


HTTPServer(("127.0.0.1", PORT), Fixture).serve_forever()
