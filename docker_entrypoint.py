#!/usr/bin/env python3
"""
Version: 1.2.0
Created: 2026-12-21 10:13:48 MSK
Modified: 2026-12-21 22:36:03 MSK
ASCII-only Docker entrypoint for ru1-build-agent.
Accepts secrets from environment, materializes files with 0600 permissions,
removes consumed variables, then execs the agent without a local shell.
Supports direct TLS and trusted TLS-terminating reverse-proxy deployments.
"""
import os
from pathlib import Path
import sys
import tempfile

AGENT_PATH = "/opt/ru1-agent/bin/agent.py"
TOKEN_ENV = "RU1_AGENT_TOKEN"
CERT_ENV = "RU1_AGENT_CERT_PEM"
KEY_ENV = "RU1_AGENT_KEY_PEM"
PROXY_ENV = "RU1_AGENT_BEHIND_PROXY"
SECRET_VARS = (TOKEN_ENV, CERT_ENV, KEY_ENV)


def normalize_pem(value, kind):
    value = value.strip().replace("\r\n", "\n").replace("\r", "\n")
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1]
    value = value.replace("\\n", "\n").strip()
    if kind == "private key" and value.startswith("PuTTY-User-Key-File-"):
        raise ValueError("PPK is an SSH key, not a TLS private key")
    if kind == "private key" and "-----BEGIN OPENSSH PRIVATE KEY-----" in value:
        raise ValueError("OPENSSH private key is for SSH, not TLS")
    if kind == "certificate":
        if "-----BEGIN CERTIFICATE-----" not in value or "-----END CERTIFICATE-----" not in value:
            raise ValueError("invalid certificate PEM")
    else:
        if "PRIVATE KEY-----" not in value or "-----END" not in value:
            raise ValueError("invalid private key PEM")
    return value + "\n"


def write_secret(root, name, value):
    path = root / name
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii", newline="\n") as handle:
        handle.write(value)
    return path


def parse_bool(value):
    normalized = value.strip().lower()
    if normalized in ("1", "true", "yes", "on"):
        return True
    if normalized in ("", "0", "false", "no", "off"):
        return False
    raise ValueError("invalid RU1_AGENT_BEHIND_PROXY; use true or false")


def without_tls_args(args):
    result = []
    skip_value = False
    for arg in args:
        if skip_value:
            skip_value = False
            continue
        if arg in ("--cert", "--key"):
            skip_value = True
            continue
        result.append(arg)
    return result


def secret_root(tmp_dir=None):
    root = Path(tempfile.mkdtemp(prefix="ru1-agent-", dir=tmp_dir or "/tmp"))
    os.chmod(root, 0o700)
    return root


def prepare_args(args, environ, tmp_dir=None):
    args = list(args)
    port = environ.pop("RU1_AGENT_PORT", None)
    platform_port = environ.pop("PORT", None)
    if not port:
        port = platform_port
    if port:
        try:
            port_number = int(port)
        except ValueError as exc:
            raise ValueError("invalid agent port") from exc
        if not 1 <= port_number <= 65535:
            raise ValueError("invalid agent port")
        args += ["--port", str(port_number)]

    behind_proxy = parse_bool(environ.pop(PROXY_ENV, "false"))
    if behind_proxy:
        if CERT_ENV in environ or KEY_ENV in environ:
            raise ValueError("TLS variables are incompatible with RU1_AGENT_BEHIND_PROXY=true")
        args = without_tls_args(args) + ["--http-behind-proxy"]
        if TOKEN_ENV not in environ:
            return args
        token = environ.pop(TOKEN_ENV).strip()
        if not token:
            raise ValueError("agent token is empty")
        root = secret_root(tmp_dir)
        token_path = write_secret(root, "token", token + "\n")
        return args + ["--token-file", str(token_path)]

    supplied = [name for name in SECRET_VARS if name in environ]
    if not supplied:
        return args
    if len(supplied) != len(SECRET_VARS):
        raise ValueError("RU1_AGENT_TOKEN, RU1_AGENT_CERT_PEM and RU1_AGENT_KEY_PEM are required together")

    token = environ.pop(TOKEN_ENV).strip()
    cert = normalize_pem(environ.pop(CERT_ENV), "certificate")
    key = normalize_pem(environ.pop(KEY_ENV), "private key")
    if not token:
        raise ValueError("agent token is empty")

    root = secret_root(tmp_dir)
    try:
        token_path = write_secret(root, "token", token + "\n")
        cert_path = write_secret(root, "agent-cert.pem", cert)
        key_path = write_secret(root, "agent-key.pem", key)
    except Exception:
        for path in root.iterdir():
            path.unlink()
        root.rmdir()
        raise

    args += [
        "--token-file", str(token_path),
        "--cert", str(cert_path),
        "--key", str(key_path),
    ]
    return args


def main():
    try:
        args = prepare_args(sys.argv[1:], os.environ)
    except (ValueError, UnicodeError) as exc:
        raise SystemExit("ru1-agent entrypoint: " + str(exc)) from None
    os.execv(sys.executable, [sys.executable, AGENT_PATH] + args)


if __name__ == "__main__":
    main()
