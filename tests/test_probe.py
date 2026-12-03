"""Tests for the status logic of pq_probe.py (no network). Run: python3 -m unittest discover -s tests"""
import os
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "scripts"))
import pq_probe  # noqa: E402


def fake_tls(first, second=None):
    calls = []

    def once(openssl, host, port, timeout, groups=None):
        calls.append(groups)
        return second if groups else first
    return once, calls


class TlsStatus(unittest.TestCase):
    def status(self, first, second=None):
        once, _ = fake_tls(first, second)
        with mock.patch.object(pq_probe, "tls_once", once):
            return pq_probe.tls_probe("openssl", "example.com", 5)

    def test_pq(self):
        r = self.status({"tls": "TLSv1.3", "group": "X25519MLKEM768"})
        self.assertEqual(r["status"], "PQ")

    def test_not_preferred(self):
        r = self.status({"tls": "TLSv1.3", "group": "X25519"}, {"tls": "TLSv1.3", "group": "X25519MLKEM768"})
        self.assertEqual(r["status"], "PQ-NOT-PREFERRED")

    def test_classic(self):
        r = self.status({"tls": "TLSv1.3", "group": "X25519"}, {"tls": "TLSv1.3", "group": "X25519"})
        self.assertEqual(r["status"], "CLASSIC")

    def test_tls12(self):
        r = self.status({"tls": "TLSv1.2", "tempkey": "ECDH, prime256v1, 256 bits"})
        self.assertEqual(r["status"], "CLASSIC")
        self.assertIn("TLS 1.2", r["note"])

    def test_unreachable_and_no_tls(self):
        for err in ("timeout", "DNS name does not resolve", "connection refused", "network unreachable"):
            self.assertEqual(self.status({"error": err})["status"], "UNREACHABLE", err)
        for err in ("no TLS on this port", "TLS alert: handshake failure", "no TLS answer"):
            self.assertEqual(self.status({"error": err})["status"], "NO-TLS", err)

    def test_error_text(self):
        self.assertEqual(pq_probe.tls_error("BIO_lookup_ex:system lib"), "DNS name does not resolve")
        self.assertEqual(pq_probe.tls_error("connect:errno=61 Connection refused"), "connection refused")


class SshStatus(unittest.TestCase):
    def status(self, today, possible, client_pq=("mlkem768x25519-sha256",)):
        answers = {None: (today, "OpenSSH_9.6", "")}

        def once(host, timeout, kex=None):
            return answers[None] if kex is None else (possible, "OpenSSH_9.6", "")
        with mock.patch.object(pq_probe, "ssh_kex_once", once):
            return pq_probe.ssh_probe("host1", 5, list(client_pq))

    def test_states(self):
        self.assertEqual(self.status("mlkem768x25519-sha256", "")["status"], "PQ")
        self.assertEqual(self.status("ecdh-sha2-nistp256", "sntrup761x25519-sha512@openssh.com")["status"], "CLIENT-FIX")
        self.assertEqual(self.status("curve25519-sha256", "curve25519-sha256")["status"], "SERVER-FIX")
        self.assertEqual(self.status("curve25519-sha256", "", client_pq=())["status"], "CLIENT-TOO-OLD")
        self.assertEqual(self.status("", "")["status"], "UNREACHABLE")

    def test_fix_line(self):
        line = pq_probe.ssh_fix_line(["sntrup761x25519-sha512@openssh.com", "mlkem768x25519-sha256"])
        self.assertEqual(line, "KexAlgorithms ^mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com")
        self.assertEqual(pq_probe.ssh_fix_line([]), "")


if __name__ == "__main__":
    unittest.main()
