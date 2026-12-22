#!/usr/bin/env python3
"""
Version: 1.1.0
Created: 2026-12-21 15:00:00 MSK
Modified: 2026-12-21 22:36:03 MSK
ASCII-only MCP client for ru1-build-agent.
Direct TLS config: {"url": "https://IP:8443/mcp", "token": "...",
"fingerprint_sha256": "AA:BB:..."}
Managed reverse-proxy config: {"url": "https://app.example/mcp",
"token": "..."}; standard CA and hostname verification are used.
Usage:
  python3 client.py --config CONFIG tools
  python3 client.py --config CONFIG call TOOL '{"job_id":"..."}'
  python3 client.py --config CONFIG put JOB_ID LOCAL_FILE [REMOTE_NAME]
  python3 client.py --config CONFIG get JOB_ID REMOTE_NAME LOCAL_FILE
"""
import argparse
import base64
import hashlib
import http.client
import json
import ssl
import sys
from urllib.parse import urlparse


class Client:
    def __init__(self, config_path):
        with open(config_path, encoding="utf-8") as handle:
            cfg = json.load(handle)
        url = urlparse(cfg["url"])
        if url.scheme != "https" or not url.hostname:
            raise ValueError("client URL must use HTTPS")
        self.host = url.hostname
        self.port = url.port or 443
        self.path = url.path or "/mcp"
        self.token = cfg["token"]
        fingerprint = cfg.get("fingerprint_sha256")
        self.pinned = fingerprint.replace(":", "").lower() if fingerprint else None
        self.counter = 0

    def connect(self):
        if self.pinned:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE  # explicit fingerprint pinning below
        else:
            context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        conn = http.client.HTTPSConnection(
            self.host, self.port, context=context, timeout=60
        )
        conn.connect()
        if self.pinned:
            der = conn.sock.getpeercert(binary_form=True)
            digest = hashlib.sha256(der).hexdigest().lower()
            if digest != self.pinned:
                conn.close()
                raise SystemExit("certificate fingerprint mismatch")
        return conn

    def rpc(self, method, params=None):
        self.counter += 1
        body = json.dumps({"jsonrpc": "2.0", "id": self.counter,
                           "method": method, "params": params or {}})
        conn = self.connect()
        try:
            conn.request("POST", self.path, body=body,
                         headers={"Authorization": "Bearer " + self.token,
                                  "Content-Type": "application/json"})
            response = conn.getresponse()
            data = json.loads(response.read().decode("utf-8"))
        finally:
            conn.close()
        if response.status != 200:
            raise SystemExit(f"HTTP {response.status}: {data}")
        if "error" in data:
            raise SystemExit(f"RPC error: {data['error']}")
        return data["result"]

    def call(self, tool, arguments):
        result = self.rpc("tools/call", {"name": tool, "arguments": arguments})
        text = result["content"][0]["text"]
        if result.get("isError"):
            raise SystemExit(f"tool error: {text}")
        return json.loads(text)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", required=True)
    parser.add_argument("action", choices=["tools", "call", "put", "get"])
    parser.add_argument("args", nargs="*")
    opts = parser.parse_args()
    client = Client(opts.config)
    if opts.action == "tools":
        tools = client.rpc("tools/list")["tools"]
        print(json.dumps([t["name"] for t in tools], indent=2))
        return
    if opts.action == "call":
        result = client.call(opts.args[0], json.loads(opts.args[1]) if len(opts.args) > 1 else {})
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return
    if opts.action == "put":
        job_id, local = opts.args[0], opts.args[1]
        name = opts.args[2] if len(opts.args) > 2 else local.split("/")[-1]
        data = open(local, "rb").read()
        result = client.call("file_put", {
            "job_id": job_id, "name": name,
            "sha256": hashlib.sha256(data).hexdigest(),
            "content_b64": base64.b64encode(data).decode("ascii")})
        print(json.dumps(result, indent=2))
        return
    if opts.action == "get":
        job_id, name, local = opts.args[0], opts.args[1], opts.args[2]
        result = client.call("file_get", {"job_id": job_id, "name": name})
        data = base64.b64decode(result["content_b64"])
        assert hashlib.sha256(data).hexdigest() == result["sha256"]
        with open(local, "wb") as fh:
            fh.write(data)
        print(json.dumps({"saved": local, "size": len(data), "sha256": result["sha256"]}, indent=2))


if __name__ == "__main__":
    main()
