#!/usr/bin/env python3
"""
Version: 1.0.0
Created: 2026-12-21 22:27:21 MSK
Modified: 2026-12-21 22:36:03 MSK
ASCII-only tests for direct-pinning and managed-CA client modes.
"""
import json
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer

import agent
from client import Client

TOKEN = "client-test-token"


class ClientTests(unittest.TestCase):
    def test_01_default_https_port_and_verification_modes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.json"
            path.write_text(json.dumps({
                "url": "https://example.com/mcp", "token": TOKEN
            }))
            managed = Client(path)
            self.assertEqual(managed.port, 443)
            self.assertIsNone(managed.pinned)
            path.write_text(json.dumps({
                "url": "https://example.com:8443/mcp", "token": TOKEN,
                "fingerprint_sha256": "AA:BB:CC"
            }))
            direct = Client(path)
            self.assertEqual(direct.port, 8443)
            self.assertEqual(direct.pinned, "aabbcc")

    def test_02_ca_trust_and_untrusted_certificate_rejection(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cert = root / "localhost.pem"
            key = root / "localhost-key.pem"
            other_ca = root / "other-ca.pem"
            other_key = root / "other-ca-key.pem"
            subprocess.run([
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-days", "1", "-subj", "/CN=localhost", "-keyout", str(key),
                "-out", str(cert), "-addext", "subjectAltName=DNS:localhost",
                "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign",
                "-addext", "extendedKeyUsage=serverAuth"
            ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run([
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-days", "1", "-subj", "/CN=other-ca", "-keyout", str(other_key),
                "-out", str(other_ca)
            ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            server = ThreadingHTTPServer(("127.0.0.1", 0), agent.Handler)
            server.agent = agent.Agent(root / "jobs", TOKEN, [], 1024 * 1024, 30)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            agent.load_tls_certificate(context, cert, key)
            server.socket = context.wrap_socket(server.socket, server_side=True)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            config = root / "config.json"
            config.write_text(json.dumps({
                "url": f"https://localhost:{server.server_port}/mcp",
                "token": TOKEN
            }))
            previous = os.environ.get("SSL_CERT_FILE")
            try:
                os.environ["SSL_CERT_FILE"] = str(cert)
                tools = Client(config).rpc("tools/list")["tools"]
                self.assertEqual(len(tools), 9)
                os.environ["SSL_CERT_FILE"] = str(other_ca)
                with self.assertRaises(ssl.SSLCertVerificationError):
                    Client(config).rpc("tools/list")
            finally:
                if previous is None:
                    os.environ.pop("SSL_CERT_FILE", None)
                else:
                    os.environ["SSL_CERT_FILE"] = previous
                server.shutdown()
                server.server_close()
                thread.join(timeout=5)


if __name__ == "__main__":
    unittest.main(verbosity=2)
