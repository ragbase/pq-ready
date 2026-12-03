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
        found = {f["text"]: f for f in self.by_file["Dockerfile"]}
        self.assertEqual(len(found), 2)
        go = [f for t, f in found.items() if "golang:1.22" in t][0]
        old = [f for t, f in found.items() if "bookworm" in t][0]
        self.assertEqual(go["sev"], "P2")  # a Go build stage ships its crypto/tls in the binary
        self.assertEqual(old["sev"], "INFO")  # an interpreted runtime in a stage that is not the final one
        self.assertIn("not the final stage", old["title"])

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

    def test_fix_texts(self):
        fixes = {f["file"]: f["fix"] for f in self.res["findings"]
                 if f["rule"] in ("SSH-KEX", "IAC-AWS-LB-POLICY", "TLS-CADDY-GROUPS", "RT-GO-VERSION")}
        self.assertIn("KexAlgorithms -diffie-hellman-*,ecdh-sha2-nistp384,ecdh-sha2-nistp521", fixes["ssh/sshd_config"])
        self.assertIn("OpenSSH 7.5+", fixes["ssh/sshd_config"])
        self.assertIn("Delete the line", fixes["ssh/ssh_config_bad"])
        self.assertIn("`KexAlgorithms -diffie-hellman-group1-sha1`", fixes["ssh/ssh_config_bad"])
        self.assertIn("ELBSecurityPolicy-TLS13-1-2-PQ-2025-09", fixes["infra/main.tf"])
        self.assertIn("empty", fixes["Caddyfile"])
        self.assertIn("GOTOOLCHAIN=local", fixes["go.mod"])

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
        self.assertGreaterEqual(s["P2"], 3)
        self.assertGreaterEqual(s["P3"], 3)


class Helpers(unittest.TestCase):
    def test_node_versions(self):
        no = pq_scan.node_without_mlkem
        for major, minor in ((18, None), (20, 11), (21, None), (22, 19), (23, None), (24, 4)):
            self.assertTrue(no(major, minor), (major, minor))
        for major, minor in ((22, None), (22, 20), (24, None), (24, 5), (25, 0), (26, None)):
            self.assertFalse(no(major, minor), (major, minor))

    def test_aws_policies(self):
        pq = lambda n: pq_scan.aws_pq_policy(n)[0]
        self.assertEqual(pq("ELBSecurityPolicy-TLS13-1-2-2021-06"), "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09")
        self.assertEqual(pq("ELBSecurityPolicy-TLS13-1-2-Res-2021-06"), "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09")
        self.assertEqual(pq("ELBSecurityPolicy-TLS13-1-2-Ext1-2021-06"), "ELBSecurityPolicy-TLS13-1-2-Ext1-PQ-2025-09")
        self.assertEqual(pq("ELBSecurityPolicy-TLS13-1-3-FIPS-2023-04"), "ELBSecurityPolicy-TLS13-1-3-FIPS-PQ-2025-09")
        self.assertEqual(pq("ELBSecurityPolicy-2016-08"), "ELBSecurityPolicy-TLS13-1-0-PQ-2025-09")
        self.assertEqual(pq("ELBSecurityPolicy-TLS-1-2-Ext-2018-06"), "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09")
        self.assertEqual(pq("ELBSecurityPolicy-FS-1-2-Res-2020-10"), "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09")
        name, note = pq_scan.aws_pq_policy("ELBSecurityPolicy-TLS-1-1-2017-01")
        self.assertEqual(name, "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09")
        self.assertIn("TLS 1.1", note)
        self.assertEqual(pq("ELBSecurityPolicy-Custom"), "")

    def test_ssh_removal_list(self):
        rm = pq_scan.ssh_removal_list
        self.assertEqual(rm(["curve25519-sha256", "ecdh-sha2-nistp256"]),
                         "KexAlgorithms -diffie-hellman-*,ecdh-sha2-nistp384,ecdh-sha2-nistp521")
        self.assertEqual(rm(["curve25519-sha256", "diffie-hellman-group-exchange-sha256"]),
                         "KexAlgorithms -diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,"
                         "diffie-hellman-group14-sha256,diffie-hellman-group14-sha1,"
                         "diffie-hellman-group-exchange-sha1,diffie-hellman-group1-sha1,"
                         "ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521")
        self.assertEqual(rm(["ecdh-sha2-nistp256"]),
                         "KexAlgorithms -diffie-hellman-*,ecdh-sha2-nistp384,ecdh-sha2-nistp521,curve25519-sha256*")


class ScanSshCases(unittest.TestCase):
    def fixes(self, name, text):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, name), "w") as f:
                f.write(text)
            res = pq_scan.scan(d)
        return [f["fix"] for f in res["findings"] if f["rule"] == "SSH-KEX"]

    def test_client_explicit_list(self):
        fix, = self.fixes("ssh_config", "KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n")
        self.assertIn("`KexAlgorithms -diffie-hellman-*,ecdh-sha2-nistp384,ecdh-sha2-nistp521` (OpenSSH 7.5+)", fix)
        self.assertIn("`KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,"
                      "curve25519-sha256,ecdh-sha2-nistp256`", fix)

    def test_server_legacy_method(self):
        fix, = self.fixes("sshd_config", "KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha1\n")
        self.assertIn("defaults do not have diffie-hellman-group14-sha1", fix)

    def test_removal_list_with_pq_name(self):
        fix, = self.fixes("sshd_config", "KexAlgorithms -sntrup761x25519-sha512@openssh.com\n")
        self.assertIn("Take the post-quantum names out", fix)

    def test_lists_that_keep_post_quantum(self):
        for text in ("KexAlgorithms +diffie-hellman-group14-sha1\n", "KexAlgorithms -diffie-hellman-*\n",
                     "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n"):
            self.assertEqual(self.fixes("ssh_config", text), [], text)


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
