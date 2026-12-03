"""Tests for pq_scan.py. Run: python3 -m unittest discover -s tests"""
import os
import sys
import tempfile
import unittest
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "scripts"))
import pq_scan  # noqa: E402

SAMPLE = os.path.join(HERE, "fixtures", "sample-repo")


class ScanSample(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.res = pq_scan.scan(SAMPLE, want_endpoints=True)
        cls.rules = Counter(f["rule"] for f in cls.res["findings"])
        cls.by_file = {}
        for f in cls.res["findings"]:
            cls.by_file.setdefault(f["file"], []).append(f)

    def test_expected_rules(self):
        expected = {
            "TLS-NGINX-GROUPS": 1, "TLS-CADDY-GROUPS": 1, "TLS-GO-GROUPS": 1, "TLS-NODE-GROUPS": 1,
            "TLS-K8S-NGINX-GROUPS": 1, "SSH-KEX": 2, "APP-RSA-ENCRYPT": 2, "APP-ECDH": 2,
            "IAC-AWS-LB-POLICY": 1, "RT-GO-VERSION": 1, "RT-DOCKER-BASE": 2, "RT-NODE-VERSION": 1,
            "SIG-JWT-CLASSIC": 1, "SIG-KEYGEN-CLASSIC": 1, "SIG-CERT-CLASSIC": 1,
        }
        for rule, n in expected.items():
            self.assertEqual(self.rules.get(rule, 0), n, "%s: %s" % (rule, self.rules.get(rule, 0)))

    def test_ok_files_not_reported(self):
        self.assertNotIn("deploy/nginx-ok.conf", self.by_file)
        self.assertNotIn("ssh/ssh_config_ok", self.by_file)

    def test_comment_not_reported(self):
        lines = [f["line"] for f in self.by_file["deploy/nginx.conf"]]
        self.assertEqual(lines, [6])

    def test_docker_alias_and_new_alpine_skipped(self):
        texts = [f["text"] for f in self.by_file["Dockerfile"]]
        self.assertEqual(len(texts), 2)
        self.assertTrue(any("golang:1.22" in t for t in texts))
        self.assertTrue(any("bookworm" in t for t in texts))

    def test_ssh_titles(self):
        titles = {f["file"]: f["title"] for f in self.res["findings"] if f["rule"] == "SSH-KEX"}
        self.assertIn("classic key exchange first", titles["ssh/ssh_config_bad"])
        self.assertIn("without post-quantum", titles["ssh/sshd_config"])

    def test_endpoints(self):
        e = self.res["endpoints"]
        for name in ("app.example.com", "api.example.com", "shop.example.com", "www.shop.example.com",
                     "k8s.example.com"):
            self.assertIn(name, e["declared"])
        self.assertIn("build.example.com", e["ssh_targets"])
        # a subdomain of a declared name is the user's, even under a name that looks third-party
        self.assertIn("api.shop.example.com", e["referenced_own"])
        self.assertNotIn("api.shop.example.com", e["referenced_third_party"])

    def test_referenced_classes(self):
        ref = pq_scan.classify_referenced(
            {"api.shop.io": {"a"}, "cdn.shop.io": {"a"}, "x1.execute-api.eu-west-1.amazonaws.com": {"a"},
             "api.github.com": {"a"}, "partner.net": {"a"}, "shop.co.uk": {"a"}, "other.co.uk": {"a"}},
            {"shop.io": {"b"}, "www.shop.co.uk": {"b"}})
        self.assertEqual(sorted(ref["own"]), ["api.shop.io", "cdn.shop.io", "shop.co.uk"])
        self.assertEqual(list(ref["cloud"]), ["x1.execute-api.eu-west-1.amazonaws.com"])
        self.assertEqual(ref["third_party"], ["api.github.com"])
        self.assertEqual(sorted(ref["other"]), ["other.co.uk", "partner.net"])

    def test_shared_domains(self):
        ref = pq_scan.classify_referenced({"x.1.2.3.4.sslip.io": {"a"}, "api.web.1.2.3.4.sslip.io": {"a"}},
                                          {"web.1.2.3.4.sslip.io": {"b"}})
        self.assertEqual(list(ref["own"]), ["api.web.1.2.3.4.sslip.io"])
        self.assertEqual(list(ref["other"]), ["x.1.2.3.4.sslip.io"])

    def test_priorities(self):
        s = self.res["summary"]
        self.assertGreaterEqual(s["P1"], 10)
        self.assertGreaterEqual(s["P2"], 4)
        self.assertGreaterEqual(s["P3"], 3)


class ScanPrivateKey(unittest.TestCase):
    def test_private_key_header(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "deploy_key"), "w") as f:
                f.write("-----BEGIN " + "RSA PRIVATE KEY-----\nnot-a-real-key\n")
            res = pq_scan.scan(d)
        self.assertEqual([f["rule"] for f in res["findings"]], ["KEY-PRIVATE-IN-REPO"])


class ScanEmpty(unittest.TestCase):
    def test_clean_repo(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "main.go"), "w") as f:
                f.write("package main\n\nfunc main() {}\n")
            with open(os.path.join(d, "go.mod"), "w") as f:
                f.write("module x\n\ngo 1.25\n")
            res = pq_scan.scan(d)
        self.assertEqual(res["findings"], [])


if __name__ == "__main__":
    unittest.main()
