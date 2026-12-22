#!/usr/bin/env python3
"""
Version: 1.2.0
Created: 2026-12-21 15:00:00 MSK
Modified: 2026-12-21 22:36:03 MSK
ASCII-only. RU1 build agent: minimal MCP (JSON-RPC 2.0 over HTTPS) server
for SSH-like job execution on remote build VMs and two-way file transfer.
Stdlib server. No arbitrary local shell: only ssh/scp argv with allowlisted
remote commands. Bearer auth; TLS terminated by this process (pinned
self-signed certificate on the client side), by a trusted reverse proxy,
or loopback for local tests.
TLS accepts PKCS#8/RSA/EC PEM, DER and combined PEM. PPK converts only for SSH.
"""
import argparse
import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

VERSION = "1.2.0"
JOB_ID_RE = re.compile(r"^[a-f0-9]{12,32}$")
NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
REMOTE_PATH_RE = re.compile(r"^/[A-Za-z0-9._/-]{1,512}$")
MAX_LOG = 200 * 1024


class AgentError(Exception):
    pass


class TLSConfigError(Exception):
    pass


def _quiet_tls_convert(argv):
    try:
        proc = subprocess.run(argv, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=30)
    except FileNotFoundError:
        raise TLSConfigError("TLS DER support requires openssl") from None
    except subprocess.TimeoutExpired:
        raise TLSConfigError("TLS key conversion timed out") from None
    if proc.returncode != 0:
        raise TLSConfigError("unsupported or invalid DER TLS input")


def _normalize_tls_input(path, kind, tmp_dir):
    path = Path(path)
    data = path.read_bytes()
    if kind == "private key":
        if data.startswith(b"PuTTY-User-Key-File-"):
            raise TLSConfigError("PPK is an SSH key, not a TLS private key")
        if b"-----BEGIN OPENSSH PRIVATE KEY-----" in data:
            raise TLSConfigError("OPENSSH private key is for SSH, not TLS")
        if b"-----BEGIN ENCRYPTED PRIVATE KEY-----" in data:
            raise TLSConfigError("encrypted TLS private keys are not supported")
        if re.search(br"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----", data):
            return path
    elif b"-----BEGIN CERTIFICATE-----" in data:
        return path

    output = tmp_dir / ("tls-cert.pem" if kind == "certificate" else "tls-key.pem")
    if kind == "certificate":
        argv = ["openssl", "x509", "-inform", "DER", "-in", str(path),
                "-outform", "PEM", "-out", str(output)]
    else:
        argv = ["openssl", "pkey", "-inform", "DER", "-in", str(path),
                "-out", str(output)]
    _quiet_tls_convert(argv)
    os.chmod(output, 0o600)
    return output


def load_tls_certificate(context, cert_path, key_path=None):
    cert = Path(cert_path)
    key = Path(key_path) if key_path else None
    if not cert.is_file():
        raise TLSConfigError("TLS certificate file not found")
    if key is not None and not key.is_file():
        raise TLSConfigError("TLS private key file not found")
    try:
        with tempfile.TemporaryDirectory(prefix="ru1-tls-") as tmp:
            cert = _normalize_tls_input(cert, "certificate", Path(tmp))
            if key is not None:
                key = _normalize_tls_input(key, "private key", Path(tmp))
            context.load_cert_chain(str(cert), str(key) if key is not None else None)
    except ssl.SSLError as exc:
        detail = str(exc)
        if "KEY_VALUES_MISMATCH" in detail or "key values mismatch" in detail.lower():
            raise TLSConfigError("TLS certificate and private key do not match") from None
        if key_path is None:
            raise TLSConfigError("TLS load failed; combined PEM must contain certificate and private key") from None
        raise TLSConfigError("TLS load failed; use X.509 PEM/DER and PKCS#8/RSA/EC key") from None
    except OSError:
        raise TLSConfigError("TLS certificate or private key cannot be read") from None


class Agent:
    def __init__(self, jobs_root, token, allowlist, max_file_bytes, exec_timeout):
        self.jobs_root = Path(jobs_root).resolve()
        self.jobs_root.mkdir(parents=True, exist_ok=True)
        self.token = token
        self.allowlist = [re.compile(p) for p in allowlist if p.strip() and not p.startswith("#")]
        self.max_file_bytes = max_file_bytes
        self.exec_timeout = exec_timeout
        self.lock = threading.Lock()

    def job_dir(self, job_id, create=False):
        if not JOB_ID_RE.match(job_id or ""):
            raise AgentError("invalid job_id")
        path = self.jobs_root / job_id
        if create:
            path.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not path.is_dir():
            raise AgentError("job not found")
        return path

    def job_file(self, job_id, name):
        if not NAME_RE.match(name or "") or name.startswith("."):
            raise AgentError("invalid file name")
        return self.job_dir(job_id) / name

    def check_auth(self, header):
        if not header or not header.startswith("Bearer "):
            return False
        return hmac.compare_digest(header[7:].strip(), self.token)

    def check_command(self, command):
        if len(command) > 4000:
            raise AgentError("command too long")
        if not any(p.fullmatch(command) for p in self.allowlist):
            raise AgentError("command not in allowlist")

    def prepare_ssh_key(self, key):
        with open(key, "rb") as handle:
            prefix = handle.read(64)
        if not prefix.startswith(b"PuTTY-User-Key-File-"):
            return key

        conversion_dir = key.parent / (".ppk-" + key.name)
        try:
            conversion_dir.mkdir(mode=0o700, exist_ok=True)
        except OSError:
            raise AgentError("PPK conversion directory cannot be created") from None
        converted = conversion_dir / "id_rsa"
        if converted.is_file() and b"PRIVATE KEY-----" in converted.read_bytes():
            os.chmod(converted, 0o600)
            return converted
        if converted.exists():
            converted.unlink()

        try:
            proc = subprocess.run([
                "puttygen", str(key), "-O", "private-openssh", "-o", str(converted)
            ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
        except FileNotFoundError:
            raise AgentError("PPK conversion requires putty-tools in the agent image") from None
        except subprocess.TimeoutExpired:
            raise AgentError("PPK conversion timed out") from None
        if proc.returncode != 0 or not converted.is_file():
            if converted.exists():
                converted.unlink()
            raise AgentError("PPK conversion failed; use valid unencrypted PPK or export OpenSSH key")
        if b"PRIVATE KEY-----" not in converted.read_bytes():
            converted.unlink()
            raise AgentError("PPK conversion produced an invalid OpenSSH key")
        os.chmod(converted, 0o600)
        return converted

    def run_argv(self, argv, timeout, log_path):
        try:
            proc = subprocess.run(argv, capture_output=True, timeout=timeout)
            out = proc.stdout[-MAX_LOG:]
            err = proc.stderr[-MAX_LOG:]
            rc = proc.returncode
        except subprocess.TimeoutExpired as exc:
            out = (exc.stdout or b"")[-MAX_LOG:]
            err = (exc.stderr or b"")[-MAX_LOG:] + b"\nTIMEOUT"
            rc = 124
        with open(log_path, "ab") as fh:
            fh.write(b"$ " + " ".join(argv[:2]).encode() + b" ...\n" + out + err + b"\n")
        return {
            "exit_code": rc,
            "stdout_tail": out.decode("utf-8", "replace")[-8000:],
            "stderr_tail": err.decode("utf-8", "replace")[-4000:],
            "log_file": log_path.name,
        }

    def ssh_args(self, job_id, host, user, key_name):
        if not HOST_RE.match(host or ""):
            raise AgentError("invalid host")
        if not USER_RE.match(user or ""):
            raise AgentError("invalid user")
        key = self.job_file(job_id, key_name)
        if not key.is_file():
            raise AgentError("key not found in job")
        key = self.prepare_ssh_key(key)
        os.chmod(key, 0o600)
        base = ["-i", str(key), "-o", "BatchMode=yes",
                "-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=20"]
        return base, f"{user}@{host}"

    def tool(self, name, args):
        if name == "job_create":
            job_id = uuid.uuid4().hex[:16]
            self.job_dir(job_id, create=True)
            return {"job_id": job_id}
        if name == "job_status":
            job_id = args.get("job_id")
            directory = self.job_dir(job_id)
            files = [{"name": p.name, "size": p.stat().st_size}
                     for p in sorted(directory.iterdir()) if p.is_file()]
            return {"job_id": job_id, "files": files}
        if name == "file_put":
            raw = args.get("content_b64", "")
            try:
                data = base64.b64decode(raw, validate=True)
            except (binascii.Error, ValueError):
                raise AgentError("invalid base64")
            if len(data) > self.max_file_bytes:
                raise AgentError("file too large")
            digest = hashlib.sha256(data).hexdigest()
            if args.get("sha256") != digest:
                raise AgentError("sha256 mismatch")
            path = self.job_file(args.get("job_id"), args.get("name"))
            tmp = path.with_name(path.name + ".part")
            with open(tmp, "wb") as fh:
                fh.write(data)
            os.replace(tmp, path)
            os.chmod(path, 0o600)
            return {"name": path.name, "size": len(data), "sha256": digest}
        if name == "file_get":
            path = self.job_file(args.get("job_id"), args.get("name"))
            if not path.is_file():
                raise AgentError("file not found")
            data = path.read_bytes()
            return {"name": path.name, "size": len(data),
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "content_b64": base64.b64encode(data).decode("ascii")}
        if name == "file_delete":
            path = self.job_file(args.get("job_id"), args.get("name"))
            if path.is_file():
                path.unlink()
            return {"deleted": True}
        if name == "ssh_run":
            job_id = args.get("job_id")
            command = args.get("command", "")
            self.check_command(command)
            base, target = self.ssh_args(job_id, args.get("host"), args.get("user"), args.get("key_name"))
            timeout = min(int(args.get("timeout", self.exec_timeout)), 3600)
            argv = ["ssh"] + base + [target, command]
            return self.run_argv(argv, timeout, self.job_dir(job_id) / "ssh-exec.log")
        if name == "scp_put":
            job_id = args.get("job_id")
            local = self.job_file(job_id, args.get("name"))
            if not local.is_file():
                raise AgentError("local file not found")
            remote = args.get("remote_path", "")
            if not REMOTE_PATH_RE.match(remote) or ".." in remote:
                raise AgentError("invalid remote path")
            base, target = self.ssh_args(job_id, args.get("host"), args.get("user"), args.get("key_name"))
            argv = ["scp"] + base + [str(local), f"{target}:{remote}"]
            return self.run_argv(argv, 600, self.job_dir(job_id) / "scp.log")
        if name == "scp_get":
            job_id = args.get("job_id")
            remote = args.get("remote_path", "")
            if not REMOTE_PATH_RE.match(remote) or ".." in remote:
                raise AgentError("invalid remote path")
            local = self.job_file(job_id, args.get("name"))
            base, target = self.ssh_args(job_id, args.get("host"), args.get("user"), args.get("key_name"))
            argv = ["scp"] + base + [f"{target}:{remote}", str(local)]
            result = self.run_argv(argv, 600, self.job_dir(job_id) / "scp.log")
            if local.is_file():
                data = local.read_bytes()
                result["sha256"] = hashlib.sha256(data).hexdigest()
                result["size"] = len(data)
            return result
        if name == "job_cleanup":
            job_id = args.get("job_id")
            directory = self.job_dir(job_id)
            with self.lock:
                shutil.rmtree(directory)
            return {"deleted": True}
        raise AgentError("unknown tool")

    def tools_spec(self):
        def schema(props, required):
            return {"type": "object", "properties": props, "required": required,
                    "additionalProperties": False}
        jid = {"type": "string", "pattern": "^[a-f0-9]{12,32}$"}
        name = {"type": "string"}
        return [
            {"name": "job_create", "description": "Create isolated job directory",
             "inputSchema": schema({}, [])},
            {"name": "job_status", "description": "List job files and sizes",
             "inputSchema": schema({"job_id": jid}, ["job_id"])},
            {"name": "file_put", "description": "Upload file into job (base64, sha256 verified)",
             "inputSchema": schema({"job_id": jid, "name": name,
                                    "sha256": {"type": "string"},
                                    "content_b64": {"type": "string"}},
                                   ["job_id", "name", "sha256", "content_b64"])},
            {"name": "file_get", "description": "Download job file (base64 + sha256)",
             "inputSchema": schema({"job_id": jid, "name": name}, ["job_id", "name"])},
            {"name": "file_delete", "description": "Delete one job file",
             "inputSchema": schema({"job_id": jid, "name": name}, ["job_id", "name"])},
            {"name": "ssh_run", "description": "Run allowlisted remote command over SSH",
             "inputSchema": schema({"job_id": jid, "host": {"type": "string"},
                                    "user": {"type": "string"}, "key_name": name,
                                    "command": {"type": "string"},
                                    "timeout": {"type": "integer"}},
                                   ["job_id", "host", "user", "key_name", "command"])},
            {"name": "scp_put", "description": "Copy job file to remote host",
             "inputSchema": schema({"job_id": jid, "name": name, "host": {"type": "string"},
                                    "user": {"type": "string"}, "key_name": name,
                                    "remote_path": {"type": "string"}},
                                   ["job_id", "name", "host", "user", "key_name", "remote_path"])},
            {"name": "scp_get", "description": "Copy remote file into job",
             "inputSchema": schema({"job_id": jid, "name": name, "host": {"type": "string"},
                                    "user": {"type": "string"}, "key_name": name,
                                    "remote_path": {"type": "string"}},
                                   ["job_id", "name", "host", "user", "key_name", "remote_path"])},
            {"name": "job_cleanup", "description": "Delete whole job directory",
             "inputSchema": schema({"job_id": jid}, ["job_id"])},
        ]


class Handler(BaseHTTPRequestHandler):
    server_version = "ru1-build-agent/" + VERSION

    def log_message(self, fmt, *args):
        # Never log headers, tokens or bodies; method+path only.
        sys.stderr.write("agent: " + (fmt % args) + "\n")

    def json_reply(self, code, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/health":
            self.json_reply(200, {"status": "ok", "server": "ru1-build-agent", "version": VERSION})
        else:
            self.json_reply(404, {"error": "not found"})

    def do_POST(self):
        agent = self.server.agent
        if self.path != "/mcp":
            self.json_reply(404, {"error": "not found"})
            return
        if not agent.check_auth(self.headers.get("Authorization")):
            self.json_reply(401, {"error": "unauthorized"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self.json_reply(400, {"error": "bad length"})
            return
        if length <= 0 or length > agent.max_file_bytes * 2:
            self.json_reply(413, {"error": "bad payload size"})
            return
        try:
            request = json.loads(self.rfile.read(length).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            self.json_reply(400, {"error": "invalid json"})
            return
        method = request.get("method")
        rid = request.get("id")
        if method and method.startswith("notifications/"):
            self.send_response(202)
            self.end_headers()
            return
        try:
            if method == "initialize":
                result = {"protocolVersion": "2025-03-26",
                          "capabilities": {"tools": {"listChanged": False}},
                          "serverInfo": {"name": "ru1-build-agent", "version": VERSION}}
            elif method == "tools/list":
                result = {"tools": agent.tools_spec()}
            elif method == "tools/call":
                params = request.get("params") or {}
                try:
                    value = agent.tool(params.get("name"), params.get("arguments") or {})
                    result = {"content": [{"type": "text", "text": json.dumps(value)}],
                              "isError": False}
                except AgentError as exc:
                    result = {"content": [{"type": "text", "text": str(exc)}], "isError": True}
            else:
                self.json_reply(200, {"jsonrpc": "2.0", "id": rid,
                                      "error": {"code": -32601, "message": "method not found"}})
                return
            self.json_reply(200, {"jsonrpc": "2.0", "id": rid, "result": result})
        except Exception as exc:  # defensive: no stack traces to client
            self.json_reply(200, {"jsonrpc": "2.0", "id": rid,
                                  "error": {"code": -32603, "message": type(exc).__name__}})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--token-file", required=True)
    parser.add_argument("--jobs", required=True)
    parser.add_argument("--allowlist", required=True)
    parser.add_argument("--cert")
    parser.add_argument("--key")
    parser.add_argument("--max-file-bytes", type=int, default=64 * 1024 * 1024)
    parser.add_argument("--exec-timeout", type=int, default=1800)
    parser.add_argument("--insecure-local", action="store_true",
                        help="plain HTTP on 127.0.0.1 for local tests only")
    parser.add_argument("--http-behind-proxy", action="store_true",
                        help="plain HTTP behind a trusted TLS-terminating reverse proxy")
    args = parser.parse_args()
    token = Path(args.token_file).read_text().strip()
    if not token:
        parser.error("agent token is empty")
    allowlist = Path(args.allowlist).read_text().splitlines()
    agent = Agent(args.jobs, token, allowlist, args.max_file_bytes, args.exec_timeout)
    context = None
    if args.http_behind_proxy and args.insecure_local:
        parser.error("--http-behind-proxy cannot be combined with --insecure-local")
    if args.http_behind_proxy and (args.cert or args.key):
        parser.error("TLS certificate/key cannot be combined with --http-behind-proxy")
    if args.insecure_local and args.bind not in ("127.0.0.1", "::1"):
        parser.error("--insecure-local requires a loopback bind address")
    if args.http_behind_proxy:
        pass  # TLS is terminated by the trusted reverse proxy.
    elif args.cert:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        try:
            load_tls_certificate(context, args.cert, args.key)
        except TLSConfigError as exc:
            parser.error(str(exc))
    elif args.key:
        parser.error("TLS certificate required when TLS key is provided")
    elif not args.insecure_local:
        parser.error("TLS certificate required unless --insecure-local or --http-behind-proxy")
    server = ThreadingHTTPServer((args.bind, args.port), Handler)
    server.agent = agent
    if context is not None:
        server.socket = context.wrap_socket(server.socket, server_side=True)
    mode = "HTTPS" if context is not None else "HTTP"
    sys.stderr.write(f"ru1-build-agent {VERSION} listening on {args.bind}:{args.port} ({mode})\n")
    server.serve_forever()


if __name__ == "__main__":
    main()
