#!/usr/bin/env python3
"""
Version: 1.0.0
Created: 2026-12-21 18:04:43 MSK
Modified: 2026-12-21 18:04:43 MSK
ASCII-only tests for TLS and SSH private key format handling.
OpenSSL and ssh-keygen are required for generated test fixtures.
Run: python3 -m unittest -v test_key_formats.py
"""
import os
from pathlib import Path
import shutil
import ssl
import stat
import subprocess
import tempfile
import unittest
from unittest import mock

import agent
import docker_entrypoint


class KeyFormatTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not shutil.which("openssl") or not shutil.which("ssh-keygen"):
            raise unittest.SkipTest("openssl and ssh-keygen are required")
        cls.tmp = tempfile.TemporaryDirectory()
        root = Path(cls.tmp.name)
        cls.root = root
        cls.cert = root / "cert-pkcs8.pem"
        cls.key = root / "key-pkcs8.pem"
        cls.rsa_key = root / "key-rsa.pem"
        cls.ec_cert = root / "cert-ec.pem"
        cls.ec_key = root / "key-ec.pem"
        cls.combined = root / "combined.pem"
        cls.der_cert = root / "cert.der"
        cls.der_key = root / "key.der"
        cls.other_key = root / "other-key.pem"
        cls.openssh_key = root / "openssh-key.pem"
        cls.fake_ppk = root / "fake.ppk"

        def run(argv):
            subprocess.run(argv, check=True, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=30)

        run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-days", "1", "-subj", "/CN=ru1-test", "-keyout", str(cls.key),
             "-out", str(cls.cert)])
        run(["openssl", "rsa", "-in", str(cls.key), "-traditional", "-out", str(cls.rsa_key)])
        run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout",
             "-out", str(cls.ec_key)])
        run(["openssl", "req", "-new", "-x509", "-days", "1", "-key", str(cls.ec_key),
             "-subj", "/CN=ru1-ec-test", "-out", str(cls.ec_cert)])
        run(["openssl", "x509", "-in", str(cls.cert), "-outform", "DER", "-out", str(cls.der_cert)])
        run(["openssl", "pkey", "-in", str(cls.key), "-outform", "DER", "-out", str(cls.der_key)])
        run(["openssl", "genrsa", "-out", str(cls.other_key), "2048"])
        run(["ssh-keygen", "-q", "-t", "rsa", "-b", "2048", "-N", "",
             "-f", str(cls.openssh_key)])
        cls.combined.write_bytes(cls.cert.read_bytes() + cls.key.read_bytes())
        cls.fake_ppk.write_text("PuTTY-User-Key-File-3: ssh-rsa\nEncryption: none\n", encoding="ascii")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def load_tls(self, cert, key=None):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        agent.load_tls_certificate(context, cert, key)

    def test_01_pkcs8_pem(self):
        self.load_tls(self.cert, self.key)

    def test_02_traditional_rsa_pem(self):
        self.load_tls(self.cert, self.rsa_key)

    def test_03_ec_pem(self):
        self.load_tls(self.ec_cert, self.ec_key)

    def test_04_combined_pem_without_key_argument(self):
        self.load_tls(self.combined)

    def test_05_der_certificate_and_key(self):
        self.load_tls(self.der_cert, self.der_key)

    def test_06_certificate_key_mismatch_is_clear(self):
        with self.assertRaisesRegex(agent.TLSConfigError, "do not match"):
            self.load_tls(self.cert, self.other_key)

    def test_07_openssh_key_rejected_for_tls(self):
        with self.assertRaisesRegex(agent.TLSConfigError, "not TLS"):
            self.load_tls(self.cert, self.openssh_key)

    def test_08_ppk_rejected_for_tls(self):
        with self.assertRaisesRegex(agent.TLSConfigError, "not a TLS private key"):
            self.load_tls(self.cert, self.fake_ppk)

    def test_09_entrypoint_openssh_tls_error_is_clear(self):
        value = "-----BEGIN OPENSSH PRIVATE KEY-----\nAA\n-----END OPENSSH PRIVATE KEY-----"
        with self.assertRaisesRegex(ValueError, "not TLS"):
            docker_entrypoint.normalize_pem(value, "private key")

    def test_10_non_ppk_ssh_key_is_unchanged(self):
        jobs = self.root / "jobs-plain"
        instance = agent.Agent(jobs, "test", [], 1024, 30)
        directory = instance.job_dir("abcdef123456", create=True)
        key = directory / "vm-key"
        key.write_bytes(b"test-openssh-key")
        self.assertEqual(instance.prepare_ssh_key(key), key)

    def test_11_ppk_conversion_and_job_cleanup(self):
        jobs = self.root / "jobs-ppk"
        instance = agent.Agent(jobs, "test", [], 1024, 30)
        directory = instance.job_dir("abcdef123457", create=True)
        key = directory / "provider.ppk"
        key.write_text("PuTTY-User-Key-File-3: ssh-rsa\nEncryption: none\n", encoding="ascii")

        def fake_run(argv, **kwargs):
            self.assertEqual(argv[0], "puttygen")
            self.assertNotIn("shell", kwargs)
            Path(argv[-1]).write_text(
                "-----BEGIN OPENSSH PRIVATE KEY-----\nAA\n-----END OPENSSH PRIVATE KEY-----\n",
                encoding="ascii")
            return subprocess.CompletedProcess(argv, 0)

        with mock.patch("agent.subprocess.run", side_effect=fake_run) as runner:
            converted = instance.prepare_ssh_key(key)
            self.assertEqual(stat.S_IMODE(converted.stat().st_mode), 0o600)
            self.assertEqual(instance.prepare_ssh_key(key), converted)
            self.assertEqual(runner.call_count, 1)
        instance.tool("job_cleanup", {"job_id": "abcdef123457"})
        self.assertFalse(directory.exists())

    def test_12_failed_ppk_conversion_is_clear(self):
        jobs = self.root / "jobs-ppk-failed"
        instance = agent.Agent(jobs, "test", [], 1024, 30)
        directory = instance.job_dir("abcdef123458", create=True)
        key = directory / "provider.ppk"
        key.write_text("PuTTY-User-Key-File-3: ssh-rsa\nEncryption: none\n", encoding="ascii")
        with mock.patch("agent.subprocess.run", return_value=subprocess.CompletedProcess([], 1)):
            with self.assertRaisesRegex(agent.AgentError, "PPK conversion failed"):
                instance.prepare_ssh_key(key)

    def test_13_real_ppk_roundtrip_when_puttygen_available(self):
        if not shutil.which("puttygen"):
            self.skipTest("puttygen is not installed")
        original = self.root / "real-openssh-key"
        ppk = self.root / "real-provider.ppk"
        subprocess.run(["ssh-keygen", "-q", "-t", "rsa", "-b", "2048", "-N", "",
                        "-f", str(original)], check=True, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=30)
        subprocess.run(["puttygen", str(original), "-O", "private", "-o", str(ppk)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
        instance = agent.Agent(self.root / "jobs-real-ppk", "test", [], 1024, 30)
        directory = instance.job_dir("abcdef123459", create=True)
        job_ppk = directory / "provider.ppk"
        job_ppk.write_bytes(ppk.read_bytes())
        converted = instance.prepare_ssh_key(job_ppk)
        original_public = subprocess.run(["ssh-keygen", "-y", "-f", str(original)], check=True,
                                         capture_output=True, timeout=30).stdout.strip().split()[:2]
        converted_public = subprocess.run(["ssh-keygen", "-y", "-f", str(converted)], check=True,
                                          capture_output=True, timeout=30).stdout.strip().split()[:2]
        self.assertEqual(original_public, converted_public)
        self.assertEqual(stat.S_IMODE(converted.stat().st_mode), 0o600)
        instance.tool("job_cleanup", {"job_id": "abcdef123459"})
        self.assertFalse(directory.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
