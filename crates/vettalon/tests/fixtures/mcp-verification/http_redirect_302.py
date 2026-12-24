# SPDX-License-Identifier: Apache-2.0
"""Clean-room MCP discovery fixture with an empty tool catalog."""

import sys
from http.server import BaseHTTPRequestHandler, HTTPServer


class Fixture(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path == "/mcp":
            self.send_response(302)
            self.send_header("Location", "/other")
        else:
            self.send_response(418)
        self.send_header("Content-Length", "0")
        self.end_headers()


HTTPServer(("127.0.0.1", int(sys.argv[1])), Fixture).serve_forever()
