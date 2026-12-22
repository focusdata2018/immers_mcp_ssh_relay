#!/usr/bin/env python3
"""
Version: 1.1.0
Created: 2026-12-21 15:00:00 MSK
Modified: 2026-12-21 22:36:03 MSK
Local tests for ru1-build-agent (no external services, plain HTTP loopback).
Run: python3 test_agent.py
"""
import base64
import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
PORT = 18443
TOKEN = "test-token-0123456789abcdef"


def rpc(method, params=None, token=TOKEN, raw=False):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}).encode()
    req = urllib.request.Request(f"http://127.0.0.1:{PORT}/mcp", data=body,
        headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return json.load(r)
    except urllib.error.HTTPError as exc:
        if raw:
            return {"http": exc.code}
        raise


def call(tool, args):
    result = rpc("tools/call", {"name": tool, "arguments": args})["result"]
    return result


class AgentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = Path(cls.tmp.name)
        (root / "token").write_text(TOKEN)
        (root / "allowlist").write_text("java -version\nbash gradlew --no-daemon( [a-zA-Z0-9:_-]+)+\n")
        cls.proc = subprocess.Popen([
            sys.executable, str(HERE / "agent.py"), "--port", str(PORT),
            "--token-file", str(root / "token"), "--jobs", str(root / "jobs"),
            "--allowlist", str(root / "allowlist"), "--insecure-local"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(50):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{PORT}/health", timeout=1):
                    break
            except Exception:
                time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        cls.proc.wait(timeout=5)
        cls.tmp.cleanup()

    def test_01_health(self):
        with urllib.request.urlopen(f"http://127.0.0.1:{PORT}/health", timeout=5) as r:
            self.assertEqual(json.load(r)["status"], "ok")

    def test_02_auth_required(self):
        self.assertEqual(rpc("tools/list", token="wrong", raw=True)["http"], 401)

    def test_03_initialize_and_tools(self):
        init = rpc("initialize")["result"]
        self.assertEqual(init["serverInfo"]["name"], "ru1-build-agent")
        tools = rpc("tools/list")["result"]["tools"]
        self.assertEqual(len(tools), 9)

    def test_04_file_roundtrip(self):
        job = call("job_create", {})
        self.assertFalse(job["isError"])
        job_id = json.loads(job["content"][0]["text"])["job_id"]
        data = b"ru1-agent-test" * 1000
        put = call("file_put", {"job_id": job_id, "name": "src.bin",
            "sha256": hashlib.sha256(data).hexdigest(),
            "content_b64": base64.b64encode(data).decode()})
        self.assertFalse(put["isError"])
        got = call("file_get", {"job_id": job_id, "name": "src.bin"})
        payload = json.loads(got["content"][0]["text"])
        self.assertEqual(base64.b64decode(payload["content_b64"]), data)

    def test_05_sha_mismatch_rejected(self):
        job_id = json.loads(call("job_create", {})["content"][0]["text"])["job_id"]
        result = call("file_put", {"job_id": job_id, "name": "x.bin",
            "sha256": "0" * 64, "content_b64": base64.b64encode(b"abc").decode()})
        self.assertTrue(result["isError"])

    def test_06_traversal_rejected(self):
        job_id = json.loads(call("job_create", {})["content"][0]["text"])["job_id"]
        for bad in ("../../etc/passwd", ".hidden", "a/b"):
            result = call("file_get", {"job_id": job_id, "name": bad})
            self.assertTrue(result["isError"], bad)
        result = call("job_status", {"job_id": "../../../etc"})
        self.assertTrue(result["isError"])

    def test_07_command_allowlist(self):
        job_id = json.loads(call("job_create", {})["content"][0]["text"])["job_id"]
        base = {"job_id": job_id, "host": "127.0.0.1", "user": "debian", "key_name": "k"}
        for bad in ("rm -rf /", "bash gradlew --no-daemon; id", "cat /etc/shadow", ""):
            result = call("ssh_run", dict(base, command=bad))
            self.assertTrue(result["isError"], bad)

    def test_08_host_user_injection_rejected(self):
        job_id = json.loads(call("job_create", {})["content"][0]["text"])["job_id"]
        result = call("ssh_run", {"job_id": job_id, "host": "1.2.3.4;id", "user": "debian",
                                  "key_name": "k", "command": "java -version"})
        self.assertTrue(result["isError"])
        result = call("ssh_run", {"job_id": job_id, "host": "1.2.3.4", "user": "root;x",
                                  "key_name": "k", "command": "java -version"})
        self.assertTrue(result["isError"])

    def test_09_missing_key_rejected(self):
        job_id = json.loads(call("job_create", {})["content"][0]["text"])["job_id"]
        result = call("ssh_run", {"job_id": job_id, "host": "127.0.0.1", "user": "debian",
                                  "key_name": "missing", "command": "java -version"})
        self.assertTrue(result["isError"])

    def test_10_job_cleanup(self):
        job_id = json.loads(call("job_create", {})["content"][0]["text"])["job_id"]
        self.assertFalse(call("job_cleanup", {"job_id": job_id})["isError"])
        self.assertTrue(call("job_status", {"job_id": job_id})["isError"])

    def test_11_http_behind_proxy(self):
        with tempfile.TemporaryDirectory() as tmp, socket.socket() as sock:
            root = Path(tmp)
            (root / "token").write_text(TOKEN)
            (root / "allowlist").write_text("java -version\n")
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
            sock.close()
            proc = subprocess.Popen([
                sys.executable, str(HERE / "agent.py"), "--bind", "127.0.0.1",
                "--port", str(port), "--token-file", str(root / "token"),
                "--jobs", str(root / "jobs"), "--allowlist", str(root / "allowlist"),
                "--http-behind-proxy"], stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL)
            try:
                for _ in range(50):
                    try:
                        with urllib.request.urlopen(
                                f"http://127.0.0.1:{port}/health", timeout=1) as response:
                            self.assertEqual(json.load(response)["status"], "ok")
                            break
                    except Exception:
                        if proc.poll() is not None:
                            self.fail("proxy-mode agent exited")
                        time.sleep(0.1)
                else:
                    self.fail("proxy-mode agent did not start")
                body = json.dumps({"jsonrpc": "2.0", "id": 1,
                                   "method": "tools/list", "params": {}}).encode()
                request = urllib.request.Request(
                    f"http://127.0.0.1:{port}/mcp", data=body,
                    headers={"Authorization": "Bearer " + TOKEN,
                             "Content-Type": "application/json"})
                with urllib.request.urlopen(request, timeout=5) as response:
                    self.assertEqual(len(json.load(response)["result"]["tools"]), 9)
            finally:
                proc.terminate()
                proc.wait(timeout=5)

    def test_12_proxy_mode_rejects_tls_and_local_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "token").write_text(TOKEN)
            (root / "allowlist").write_text("java -version\n")
            base = [sys.executable, str(HERE / "agent.py"),
                    "--token-file", str(root / "token"), "--jobs", str(root / "jobs"),
                    "--allowlist", str(root / "allowlist")]
            proc = subprocess.run(base + ["--http-behind-proxy", "--insecure-local"],
                                  capture_output=True, text=True, timeout=10)
            self.assertEqual(proc.returncode, 2)
            self.assertIn("cannot be combined", proc.stderr)
            self.assertNotIn("Traceback", proc.stderr)

    def test_13_insecure_local_requires_loopback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "token").write_text(TOKEN)
            (root / "allowlist").write_text("java -version\n")
            proc = subprocess.run([
                sys.executable, str(HERE / "agent.py"), "--bind", "0.0.0.0",
                "--token-file", str(root / "token"), "--jobs", str(root / "jobs"),
                "--allowlist", str(root / "allowlist"), "--insecure-local"],
                capture_output=True, text=True, timeout=10)
            self.assertEqual(proc.returncode, 2)
            self.assertIn("requires a loopback bind", proc.stderr)
            self.assertNotIn("Traceback", proc.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
