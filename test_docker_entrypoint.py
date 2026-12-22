#!/usr/bin/env python3
"""
Version: 1.1.0
Created: 2026-12-21 10:13:48 MSK
Modified: 2026-12-21 22:36:03 MSK
ASCII-only tests for Docker environment secret handling.
Run: python3 -m unittest -v test_docker_entrypoint.py
"""
from pathlib import Path
import stat
import tempfile
import unittest

import docker_entrypoint as entrypoint

CERT = "-----BEGIN CERTIFICATE-----\nZm9v\n-----END CERTIFICATE-----"
KEY = "-----BEGIN PRIVATE KEY-----\nYmFy\n-----END PRIVATE KEY-----"


class EntrypointTests(unittest.TestCase):
    def secret_env(self):
        return {
            entrypoint.TOKEN_ENV: "test-token-0123456789abcdef",
            entrypoint.CERT_ENV: CERT,
            entrypoint.KEY_ENV: KEY,
        }

    def test_01_multiline_pem(self):
        self.assertEqual(entrypoint.normalize_pem(CERT, "certificate"), CERT + "\n")
        self.assertEqual(entrypoint.normalize_pem(KEY, "private key"), KEY + "\n")

    def test_02_escaped_and_quoted_pem(self):
        escaped = '"' + CERT.replace("\n", "\\n") + '"'
        self.assertEqual(entrypoint.normalize_pem(escaped, "certificate"), CERT + "\n")

    def test_03_env_materialization_and_cleanup(self):
        environ = self.secret_env()
        environ["PORT"] = "9443"
        with tempfile.TemporaryDirectory() as tmp:
            args = entrypoint.prepare_args(["--port", "8443"], environ, tmp)
            port_index = len(args) - 1 - args[::-1].index("--port")
            self.assertEqual(args[port_index + 1], "9443")
            token_index = len(args) - 1 - args[::-1].index("--token-file")
            token_path = Path(args[token_index + 1])
            cert_path = Path(args[args.index("--cert") + 1])
            key_path = Path(args[args.index("--key") + 1])
            self.assertEqual(token_path.read_text().strip(), "test-token-0123456789abcdef")
            self.assertEqual(cert_path.read_text(), CERT + "\n")
            self.assertEqual(key_path.read_text(), KEY + "\n")
            for path in (token_path, cert_path, key_path):
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(token_path.parent.stat().st_mode), 0o700)
        for name in entrypoint.SECRET_VARS:
            self.assertNotIn(name, environ)
        self.assertNotIn("PORT", environ)

    def test_04_incomplete_secret_set_rejected(self):
        environ = self.secret_env()
        del environ[entrypoint.KEY_ENV]
        with self.assertRaisesRegex(ValueError, "required together"):
            entrypoint.prepare_args([], environ)

    def test_05_invalid_port_rejected(self):
        for port in ("abc", "0", "65536"):
            with self.subTest(port=port):
                with self.assertRaisesRegex(ValueError, "invalid agent port"):
                    entrypoint.prepare_args([], {"RU1_AGENT_PORT": port})

    def test_06_file_mode_fallback(self):
        original = ["--token-file", "/run/ru1-agent/token", "--port", "8443"]
        args = entrypoint.prepare_args(original, {})
        self.assertEqual(args, original)

    def test_07_invalid_pem_rejected(self):
        with self.assertRaisesRegex(ValueError, "invalid certificate PEM"):
            entrypoint.normalize_pem("not-a-certificate", "certificate")
        with self.assertRaisesRegex(ValueError, "invalid private key PEM"):
            entrypoint.normalize_pem("not-a-key", "private key")

    def test_08_proxy_mode_token_only(self):
        environ = {
            entrypoint.TOKEN_ENV: "proxy-test-token",
            entrypoint.PROXY_ENV: "true",
            "PORT": "8080",
        }
        original = ["--token-file", "/run/ru1-agent/token", "--port", "8443",
                    "--cert", "/run/ru1-agent/agent-cert.pem",
                    "--key", "/run/ru1-agent/agent-key.pem"]
        with tempfile.TemporaryDirectory() as tmp:
            args = entrypoint.prepare_args(original, environ, tmp)
            self.assertIn("--http-behind-proxy", args)
            self.assertNotIn("--cert", args)
            self.assertNotIn("--key", args)
            token_index = len(args) - 1 - args[::-1].index("--token-file")
            token_path = Path(args[token_index + 1])
            self.assertEqual(token_path.read_text().strip(), "proxy-test-token")
            self.assertEqual(stat.S_IMODE(token_path.stat().st_mode), 0o600)
            port_index = len(args) - 1 - args[::-1].index("--port")
            self.assertEqual(args[port_index + 1], "8080")
        self.assertNotIn(entrypoint.TOKEN_ENV, environ)
        self.assertNotIn(entrypoint.PROXY_ENV, environ)
        self.assertNotIn("PORT", environ)

    def test_09_proxy_mode_file_token_fallback(self):
        original = ["--token-file", "/run/ru1-agent/token",
                    "--cert", "/run/ru1-agent/agent-cert.pem",
                    "--key", "/run/ru1-agent/agent-key.pem"]
        environ = {entrypoint.PROXY_ENV: "yes"}
        args = entrypoint.prepare_args(original, environ)
        self.assertIn("--http-behind-proxy", args)
        self.assertIn("/run/ru1-agent/token", args)
        self.assertNotIn("--cert", args)
        self.assertNotIn("--key", args)
        self.assertNotIn(entrypoint.PROXY_ENV, environ)

    def test_10_proxy_mode_rejects_tls_variables(self):
        environ = self.secret_env()
        environ[entrypoint.PROXY_ENV] = "true"
        with self.assertRaisesRegex(ValueError, "incompatible"):
            entrypoint.prepare_args([], environ)

    def test_11_invalid_proxy_boolean_rejected(self):
        with self.assertRaisesRegex(ValueError, "invalid RU1_AGENT_BEHIND_PROXY"):
            entrypoint.prepare_args([], {entrypoint.PROXY_ENV: "maybe"})

    def test_12_false_proxy_boolean_preserves_direct_tls(self):
        environ = self.secret_env()
        environ[entrypoint.PROXY_ENV] = "false"
        with tempfile.TemporaryDirectory() as tmp:
            args = entrypoint.prepare_args([], environ, tmp)
            self.assertIn("--cert", args)
            self.assertIn("--key", args)
            self.assertNotIn("--http-behind-proxy", args)
        self.assertNotIn(entrypoint.PROXY_ENV, environ)


if __name__ == "__main__":
    unittest.main(verbosity=2)
