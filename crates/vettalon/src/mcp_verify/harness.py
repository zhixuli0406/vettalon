# SPDX-License-Identifier: Apache-2.0
"""Container-local client for a fixed MCP initialization and discovery exchange."""

import ctypes
import http.client
import json
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

LIMIT = 8192
VERSION = "2025-03-26"
INITIALIZE = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": VERSION,
        "capabilities": {},
        "clientInfo": {"name": "vettalon-conformance", "version": "1"},
    },
}
INITIALIZED = {"jsonrpc": "2.0", "method": "notifications/initialized"}
TOOLS = {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}


def accepted_initialize(raw):
    try:
        frame = json.loads(raw.decode("utf-8"))
        result = frame["result"]
        return (
            frame["jsonrpc"] == "2.0"
            and type(frame["id"]) is int
            and frame["id"] == 1
            and "error" not in frame
            and result["protocolVersion"] == VERSION
            and isinstance(result["capabilities"]["tools"], dict)
            and isinstance(result["serverInfo"]["name"], str)
            and isinstance(result["serverInfo"]["version"], str)
        )
    except (UnicodeError, ValueError, TypeError, KeyError):
        return False


def exchanges_over_stdio(child):
    for message in (INITIALIZE, INITIALIZED, TOOLS):
        child.stdin.write(json.dumps(message).encode("ascii") + b"\n")
        child.stdin.flush()
        if "id" in message:
            frame = child.stdout.readline(LIMIT + 1)
            if len(frame) > LIMIT or not frame:
                raise ValueError("stdio frame unavailable")
            yield frame
            if message["id"] == 1 and (
                not frame.endswith(b"\n") or not accepted_initialize(frame)
            ):
                break
    child.stdin.close()
    trailing = child.stdout.read(LIMIT + 1)
    if len(trailing) > LIMIT:
        raise ValueError("stdio capture limit")
    yield trailing


def ready(child, port):
    while child.poll() is None:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.025)
    raise ValueError("server exited before listening")


def post(port, message, origin, session=None, status_only=False):
    headers = {
        "Origin": origin,
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": VERSION,
    }
    if session is not None:
        headers["Mcp-Session-Id"] = session
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=8)
    try:
        connection.request("POST", "/mcp", json.dumps(message).encode("ascii"), headers)
        response = connection.getresponse()
        code = response.status
        if status_only:
            return code
        kind = response.headers.get_content_type()
        session = response.getheader("Mcp-Session-Id")
        if session is not None and (
            len(session) > 256 or not all(33 <= ord(char) <= 126 for char in session)
        ):
            raise ValueError("invalid session identifier")
        if code == 200 and kind == "text/event-stream":
            # This profile expects one bounded event per request. Stop at
            # the event boundary even if the server leaves the stream open.
            body = bytearray()
            while len(body) <= LIMIT:
                line = response.readline(LIMIT + 1 - len(body))
                body.extend(line)
                if not line or line in (b"\n", b"\r\n"):
                    break
        elif code in (200, 202):
            body = response.read(LIMIT + 1)
        else:
            body = b""
        if len(body) > LIMIT:
            raise ValueError("response capture limit")
        return {"status": code, "kind": kind, "body": bytes(body).hex()}, session
    finally:
        connection.close()


def exchanges_over_http(child, port):
    ready(child, port)
    origin = f"http://127.0.0.1:{port}"
    initialize, session = post(port, INITIALIZE, origin)
    replies = [initialize]
    body = bytes.fromhex(initialize["body"])
    if initialize["kind"] == "text/event-stream":
        body = b"\n".join(
            line[5:].removeprefix(b" ") for line in body.splitlines() if line.startswith(b"data:")
        )
    if initialize["status"] == 200 and accepted_initialize(body):
        initialized, _ = post(port, INITIALIZED, origin, session)
        replies.append(initialized)
        if initialized["status"] == 202:
            tools, _ = post(port, TOOLS, origin, session)
            replies.append(tools)
    invalid_status = post(port, INITIALIZE, "https://invalid.example", status_only=True)
    return {"replies": replies, "invalid_origin_status": invalid_status}


def main(artifact, transport, port):
    # Prevent same-UID child access to the client's process handles via /proc.
    if ctypes.CDLL(None).prctl(4, 0, 0, 0, 0) != 0:
        raise RuntimeError("client protection unavailable")
    signal.signal(signal.SIGALRM, lambda *_: os._exit(124))
    signal.alarm(125)
    if os.getpid() != 1:
        raise RuntimeError("client must own the container process namespace")
    for variable in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"):
        os.environ.pop(variable, None)
        os.environ.pop(variable.lower(), None)
    target = Path("/tmp/mcp-assessment-target.py")
    target.write_bytes(artifact)
    args = [sys.executable, "-I", "-B", str(target)]
    if transport == "loopback_http":
        args.append(str(port))
    child = subprocess.Popen(
        args,
        stdin=subprocess.PIPE if transport == "stdio" else subprocess.DEVNULL,
        stdout=subprocess.PIPE if transport == "stdio" else subprocess.DEVNULL,
        stderr=sys.stderr,
    )
    try:
        if transport == "stdio":
            result = {"stdout": b"".join(exchanges_over_stdio(child)).hex()}
            result["server_exit"] = child.wait()
        else:
            result = exchanges_over_http(child, port)
            result["server_exit"] = child.poll()
    except (OSError, ValueError):
        code = child.poll()
        if code is not None and 0 < code < 126:
            raise SystemExit(code)
        raise
    finally:
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=1)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
    print(json.dumps(result, separators=(",", ":")), flush=True)
