#!/usr/bin/env python3
"""pq-ready static scan: find cryptography that is not post-quantum ready.

It looks at TLS and SSH key exchange settings, app code that encrypts with RSA
or ECDH, runtimes and base images that cannot do ML-KEM, and (as a plan) classic
signatures.

Usage:
  python3 pq_scan.py [PATH] [--json] [--endpoints] [--max N]

Read-only. Python 3.9+, standard library only. MIT licence.
https://github.com/ragbase/pq-ready
"""
import argparse
import json
import os
import re
import sys

VERSION = "0.1.2"
MAX_BYTES = 1_500_000

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "bower_components", "vendor", "third_party",
    "dist", "build", "out", "target", "coverage", ".next", ".nuxt", ".svelte-kit",
    ".venv", "venv", "site-packages", "__pycache__", ".tox", ".mypy_cache",
    ".pytest_cache", ".ruff_cache", ".terraform", ".gradle", ".idea", ".cache",
    "Pods", "DerivedData", ".worktrees", ".claude",
}
LOCK_RE = re.compile(
    r"(^|/)(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|"
    r"Pipfile\.lock|uv\.lock|go\.sum|Cargo\.lock|composer\.lock|Gemfile\.lock|PQ_REPORT\.md)$"
    r"|\.min\.(js|css)$|\.map$")
DOCS_RE = re.compile(r"(?i)\.(md|markdown|rst|txt|adoc|html?|ipynb)$")
TEST_RE = re.compile(
    r"(?i)(^|/)(tests?|spec|specs|__tests__|fixtures?|examples?|samples?|testdata|docs?)(/|$)"
    r"|_test\.(go|py)$|test_[^/]*\.py$|\.(test|spec)\.(js|jsx|ts|tsx|mjs|cjs)$")
COMMENT_RE = re.compile(r"^\s*(#|//|/\*|\*|;|--|<!--)")
CODE = r"(?i)\.(py|pyw|js|mjs|cjs|jsx|ts|tsx|go|java|kt|kts|scala|groovy|cs|php|rb|rs|swift|c|cc|cpp|cxx|h|hpp|m|mm|ex|exs|erl|dart|lua|sh|bash|zsh|ps1)$"

PQ_TLS = r"(?i)mlkem"
PQ_SSH_RE = re.compile(r"(?i)mlkem768x25519|sntrup761x25519")


# ---------------------------------------------------------------- rule helpers

def ssh_kex_check(m, line, lines, i, rel, ctx):
    """KexAlgorithms: flag lists where post-quantum is missing, removed or not first."""
    val = m.group(1)
    is_server = bool(re.search(r"(?i)sshd", rel))
    if val.startswith("+"):
        return None  # appends to the defaults, which keep post-quantum (OpenSSH 9.0+)
    if val.startswith("-"):
        if PQ_SSH_RE.search(val):
            return {"title": "SSH config removes the post-quantum key exchange",
                    "fix": "Take the post-quantum names out of the removal list."}
        return None
    algs = [a for a in val.lstrip("^").split(",") if a]
    if algs and PQ_SSH_RE.search(algs[0]):
        return None
    if any(PQ_SSH_RE.search(a) for a in algs):
        if is_server:
            return None  # the client's order decides; the server offers post-quantum
        return {"title": "SSH client lists post-quantum key exchange, but not first (it uses its first common choice)",
                "fix": "Move mlkem768x25519-sha256 or sntrup761x25519-sha512@openssh.com to the front of the list."}
    if val.startswith("^"):
        if is_server:
            return None  # defaults (with post-quantum) still follow on the server side
        return {"title": "SSH client puts a classic key exchange first, so post-quantum is not used",
                "fix": "Delete the line. If the file must win over a system default (macOS /etc/ssh/crypto.conf), use `"
                       + SSH_DEFAULTS_LINE + "`: the client then uses its built-in defaults, post-quantum first on "
                       "OpenSSH 9.0+, and OpenSSH 7.5+ accepts it. Only on a machine whose `ssh -Q kex` lists both "
                       "names (OpenSSH 9.9+): `" + SSH_CLIENT_LINE + "`."}
    rm = ssh_removal_list(algs)
    if is_server:
        fix = ("Replace the line with `%s` (OpenSSH 7.5+, check with sshd -t): the defaults keep their order, so "
               "OpenSSH 9.0+ offers post-quantum first, and your classic methods stay. Do not just delete the line: "
               "that can turn finite-field DH back on." % rm) if rm else \
            "Delete the line: the defaults keep your methods and add post-quantum (OpenSSH 9.0+)."
    else:
        shared = ("`%s` (OpenSSH 7.5+)" % rm) if rm else "delete the line"
        fix = ("In a file that several OpenSSH versions read: %s. On a machine you know, with OpenSSH 9.9+: `%s`."
               % (shared, "KexAlgorithms " + ",".join(SSH_PQ_NAMES + algs)))
    legacy = [a for a in algs if a.lower() in SSH_LEGACY]
    if legacy:
        fix += (" Note: the defaults do not have %s, so a removal list drops it. If old peers still need it, put the "
                "post-quantum names that `ssh -Q kex` lists at the head of your list instead." % ", ".join(legacy))
    return {"fix": fix}


SSH_PQ_NAMES = ["mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com"]
SSH_CLIENT_LINE = "KexAlgorithms ^" + ",".join(SSH_PQ_NAMES)
# A removal list of a method that is not in the defaults: the client keeps its built-in defaults (OpenSSH 7.5+).
SSH_DEFAULTS_LINE = "KexAlgorithms -diffie-hellman-group1-sha1"
SSH_DH = ["diffie-hellman-group-exchange-sha256", "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512",
          "diffie-hellman-group14-sha256", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1",
          "diffie-hellman-group1-sha1"]
# Not in the defaults of OpenSSH 8.2+ (group14-sha1 left in 8.2, the other two earlier): a removal list cannot keep them.
SSH_LEGACY = ("diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1", "diffie-hellman-group1-sha1")


def ssh_removal_list(algs):
    """A KexAlgorithms removal list that keeps the classic methods of an explicit list.

    The defaults keep their order (post-quantum first on OpenSSH 9.0+). OpenSSH 7.5+ accepts a removal list, also
    with names it does not know. It cannot keep a method that is not in the defaults (SSH_LEGACY), and
    curve25519-sha256@libssh.org stays with curve25519-sha256 (the same method under its old name)."""
    keep = {a.lower() for a in algs}
    rm = []
    if not any(a.startswith("diffie-hellman") for a in keep):
        rm.append("diffie-hellman-*")
    else:
        rm += [a for a in SSH_DH if a not in keep]
    rm += [a for a in ("ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521") if a not in keep]
    if not any(a.startswith("curve25519") for a in keep):
        rm.append("curve25519-sha256*")
    return ("KexAlgorithms -" + ",".join(rm)) if rm else ""


def go_mod_check(m, line, lines, i, rel, ctx):
    minor = int(m.group(1))
    if minor >= 24:
        return None
    if any(re.search(r"tlsmlkem\s*=\s*1", x) for x in lines):
        return None
    return {"title": "go.mod says go 1.%d: below go 1.24, Go keeps ML-KEM off by default, even with a newer toolchain" % minor}


OLD_OS = [
    (re.compile(r"(?:^|[-:/_])(buster|bullseye|bookworm)(?:$|[-_.])"),
     "Debian 12 or older ships OpenSSL 3.0 or older"),
    (re.compile(r"^debian:(9|10|11|12)(?:$|[-_.])"),
     "Debian 12 or older ships OpenSSL 3.0 or older"),
    (re.compile(r"^ubuntu:(1\d\.\d\d|2[0-4]\.\d\d|25\.04)(?:$|[-_.])"
                r"|^ubuntu:(bionic|focal|jammy|noble|oracular|plucky)(?:$|[-_.])"
                r"|(?:^|[-:_])(focal|jammy|noble)(?:$|[-_.])"),
     "Ubuntu 25.04 or older ships OpenSSL 3.4 or older"),
    (re.compile(r"^alpine:3\.(1\d|2[01])(?:$|[-_.])|-alpine3\.(1\d|2[01])(?:$|[-_.])"),
     "Alpine 3.21 or older ships OpenSSL 3.3 or older"),
    (re.compile(r"ubi[789](?:$|[/:_-])|(rockylinux|almalinux|oraclelinux|centos)[:/-]?(7|8|9)(?:$|[-_.])"),
     "RHEL 9 family or older ships OpenSSL 3.2 or older"),
    (re.compile(r"^amazonlinux:(1|2|2023)(?:$|[-_.])"),
     "Amazon Linux 2023 or older ships OpenSSL 3.2 or older"),
]
NEW_BASE = "Move to a base with OpenSSL 3.5+: Debian 13 (trixie), Ubuntu 25.10 or 26.04, Alpine 3.22+, RHEL 10."


# Official Node builds bundle their own OpenSSL. OpenSSL 3.5+ from 22.20, 24.5, 25.0 and 26.0;
# never in 18 to 21 or 23 (nodejs.org/dist/index.json, checked 3 Dec 2026).
NODE_PQ_FROM = {22: 20, 24: 5}
NODE_FIX = "Use Node 22.20+, 24.5+ or 26 (official builds with OpenSSL 3.5). Check: node -p process.versions.openssl"
GO_FIX = "Use a supported golang image (ML-KEM needs Go 1.24+; supported in Dec 2026: 1.26 and 1.27), and go 1.24+ in go.mod."


def node_without_mlkem(major, minor):
    if major >= 25:
        return False
    if major in NODE_PQ_FROM:
        return minor is not None and minor < NODE_PQ_FROM[major]
    return True


def docker_check(m, line, lines, i, rel, ctx):
    ref = m.group(1).strip()
    if "aliases" not in ctx:
        ctx["aliases"] = {a.lower() for a in re.findall(
            r"(?im)^\s*FROM\s+.+?\s+AS\s+([\w.-]+)\s*$", "\n".join(lines))}
        ctx["last_from"] = max((k for k, x in enumerate(lines) if re.match(r"(?i)^\s*FROM\s", x)), default=-1)
    low = ref.lower().split("@")[0]
    if low == "scratch" or low in ctx["aliases"] or "$" in low:
        return None
    last = low.rsplit("/", 1)[-1]
    name, _, tag = last.partition(":")
    num = re.match(r"v?(\d+)(?:\.(\d+))?", tag or "")
    res = None
    if name == "golang":
        if num and num.group(1) == "1" and num.group(2) and int(num.group(2)) < 24:
            res = {"title": "Base image %s: Go before 1.24 has no ML-KEM in crypto/tls" % ref, "fix": GO_FIX}
    elif name == "node":
        if num and node_without_mlkem(int(num.group(1)), int(num.group(2)) if num.group(2) else None):
            res = {"title": "Base image %s: official Node builds of this version bundle OpenSSL 3.0 (no ML-KEM)" % ref,
                   "fix": NODE_FIX}
    elif name == "caddy":
        if num and num.group(1) == "2" and num.group(2) and int(num.group(2)) < 10:
            res = {"title": "Base image %s: Caddy before 2.10 has no ML-KEM by default" % ref,
                   "fix": "Use caddy:2.10 or later."}
    else:
        probe = name + (":" + tag if tag else "")
        for rx, why in OLD_OS:
            if rx.search(probe) or rx.search(low):
                res = {"title": "Base image %s: %s (no ML-KEM)" % (ref, why), "fix": NEW_BASE}
                break
    # A Go or Caddy build stage puts its crypto/tls into the binary; other build stages do not ship.
    if res and i != ctx["last_from"] and name not in ("golang", "caddy"):
        res["sev"] = "INFO"
        res["title"] += " (not the final stage: it matters only if you ship this stage, for example with --target)"
    return res


def node_check(m, line, lines, i, rel, ctx):
    if rel.endswith(".tool-versions") and not re.match(r"\s*node(js)?\s", line):
        return None
    major = int(m.group(1))
    minor = int(m.group(2)) if m.group(2) else None
    if not node_without_mlkem(major, minor):
        return None
    return {"title": "Node %s: official builds of this version bundle OpenSSL 3.0 (no ML-KEM)"
                     % (str(major) + ("." + str(minor) if minor is not None else ""))}


# Post-quantum ELB policies (AWS describe-ssl-policies page, checked 3 Dec 2026).
AWS_PQ_POLICIES = {"ELBSecurityPolicy-TLS13-" + s + "-2025-09" for s in (
    "1-0-PQ", "1-0-FIPS-PQ", "1-2-PQ", "1-2-FIPS-PQ", "1-2-Res-PQ", "1-2-Res-FIPS-PQ", "1-2-Ext0-FIPS-PQ",
    "1-2-Ext1-PQ", "1-2-Ext1-FIPS-PQ", "1-2-Ext2-PQ", "1-2-Ext2-FIPS-PQ", "1-3-PQ", "1-3-FIPS-PQ")}
AWS_LIST = "aws elbv2 describe-ssl-policies --query \"SslPolicies[?contains(Name,'PQ')].Name\""


def aws_pq_policy(name):
    """Closest post-quantum ELB policy: same lowest TLS version and same variant. Returns (name, note)."""
    m = re.match(r"(?i)^ELBSecurityPolicy-TLS13-1-([0-3])-(?:(Res|Ext0|Ext1|Ext2)-)?(FIPS-)?\d{4}-\d{2}$", name)
    if m:
        low, var, fips = m.group(1), m.group(2), (m.group(3) or "").upper()
    else:
        m = re.match(r"(?i)^ELBSecurityPolicy-(?:TLS-|FS-)?(?:1-([0-2])-)?(?:(Res|Ext)-)?\d{4}-\d{2}$", name)
        if not m:
            return "", ""
        low, var, fips = m.group(1) or "0", m.group(2), ""
        var = None if var and var.lower() == "ext" else var
    note = ""
    if low == "1":
        low, note = "2", " It drops TLS 1.1 clients; keep them with ELBSecurityPolicy-TLS13-1-0-PQ-2025-09."
    cand = "ELBSecurityPolicy-TLS13-1-%s-%s%sPQ-2025-09" % (low, var.capitalize() + "-" if var else "", fips)
    return (cand, note) if cand in AWS_PQ_POLICIES else ("", "")


def aws_policy_check(m, line, lines, i, rel, ctx):
    pq, note = aws_pq_policy(m.group(1))
    if not pq:
        return {}
    return {"fix": "Use %s (same lowest TLS version and variant, with ML-KEM).%s All PQ policies: %s"
                   % (pq, note, AWS_LIST)}


# ---------------------------------------------------------------------- rules
# sev: P1 fix now (key exchange, harvest-now-decrypt-later), P2 fix soon (runtime
# cannot do ML-KEM), P3 plan (signatures), INFO.
RULES = [
    dict(id="TLS-NGINX-GROUPS", sev="P1", area="TLS config", need=["ssl_ecdh_curve"],
         pat=r"^\s*ssl_ecdh_curve\s+[^;#]+", ok=PQ_TLS,
         title="nginx limits TLS key exchange to classic groups",
         fix="If nginx runs on OpenSSL 3.5+: ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1; "
             "If you do not know the OpenSSL version: delete the line (OpenSSL 3.0 rejects the name and nginx stops)."),
    dict(id="TLS-K8S-NGINX-GROUPS", sev="P1", area="TLS config", need=["ssl-ecdh-curve"],
         pat=r"ssl-ecdh-curve[\"']?\s*:\s*\S+", ok=PQ_TLS,
         title="ingress-nginx limits TLS key exchange to classic groups",
         fix="If the controller runs on OpenSSL 3.5+ (kubectl exec <pod> -- nginx -V): "
             "ssl-ecdh-curve: \"X25519MLKEM768:X25519:prime256v1\". If you do not know: remove the key "
             "(if it was the only key, leave data: {})."),
    dict(id="TLS-APACHE-GROUPS", sev="P1", area="TLS config", need=["sslopensslconfcmd"],
         pat=r"(?i)SSLOpenSSLConfCmd\s+(Curves|Groups)\s+\S+", ok=PQ_TLS,
         title="Apache limits TLS key exchange to classic groups",
         fix="On OpenSSL 3.5+: SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1. "
             "If you do not know the OpenSSL version: delete the line."),
    dict(id="TLS-HAPROXY-GROUPS", sev="P1", area="TLS config", need=["curves"], files=r"(?i)haproxy",
         pat=r"(?i)(ssl-default-(bind|server)-curves\s+\S+|\bcurves\s+\S+)", ok=PQ_TLS,
         title="HAProxy limits TLS key exchange to classic groups",
         fix="If haproxy -vv shows OpenSSL 3.5+: ssl-default-bind-curves X25519MLKEM768:X25519:P-256. "
             "If you do not know: delete the line."),
    dict(id="TLS-CADDY-GROUPS", sev="P1", area="TLS config", need=["curves"], files=r"(?i)caddy",
         pat=r"^\s*curves\s+\S+", ok=PQ_TLS,
         title="Caddy limits TLS key exchange to classic groups",
         fix="Remove the curves line. If the tls block is then empty, remove the block too (Caddy rejects an empty "
             "tls block). Caddy 2.10+ then uses x25519mlkem768 by default. On a known Caddy 2.10+ you can instead "
             "put x25519mlkem768 first."),
    dict(id="TLS-TRAEFIK-GROUPS", sev="P1", area="TLS config", need=["curvepreferences"],
         files=r"(?i)\.(ya?ml|toml|json)$", pat=r"(?i)curvePreferences", ok=PQ_TLS, win=6,
         title="Traefik limits TLS key exchange to classic groups",
         fix="Put X25519MLKEM768 first in curvePreferences (Traefik built with Go 1.24+), or remove the list."),
    dict(id="TLS-ENVOY-GROUPS", sev="P1", area="TLS config", need=["ecdh_curves"],
         pat=r"ecdh_curves", ok=PQ_TLS, win=6,
         title="Envoy limits TLS key exchange to classic groups",
         fix="Put X25519MLKEM768 first in ecdh_curves (Envoy build with ML-KEM support)."),
    dict(id="TLS-OPENSSL-CNF-GROUPS", sev="P1", area="TLS config", need=["groups", "curves"],
         files=r"(?i)\.cnf$", pat=r"^\s*(Groups|Curves)\s*=\s*\S+", ok=PQ_TLS,
         title="OpenSSL config limits TLS key exchange to classic groups",
         fix="Groups = X25519MLKEM768:X25519:prime256v1  (OpenSSL 3.5+)"),
    dict(id="TLS-GO-GROUPS", sev="P1", area="TLS in code", need=["curvepreferences"], files=r"\.go$",
         pat=r"CurvePreferences\s*:", ok=r"X25519MLKEM768", win=4,
         title="Go TLS config sets CurvePreferences without X25519MLKEM768",
         fix="Remove CurvePreferences (with a Go 1.24+ toolchain and go 1.24+ in go.mod, the default includes "
             "X25519MLKEM768) or add tls.X25519MLKEM768 first."),
    dict(id="TLS-GODEBUG-OFF", sev="P1", area="TLS config", need=["tlsmlkem=0", "tlskyber=0"],
         pat=r"tls(mlkem|kyber)=0", comments=True,
         title="GODEBUG turns the post-quantum TLS key exchange off",
         fix="Remove tlsmlkem=0 / tlskyber=0."),
    dict(id="TLS-NODE-GROUPS", sev="P1", area="TLS in code", need=["ecdhcurve"],
         files=r"(?i)\.(js|mjs|cjs|jsx|ts|tsx)$", pat=r"ecdhCurve\s*[:=]", ok=PQ_TLS, win=1,
         title="Node TLS sets ecdhCurve without ML-KEM",
         fix="On Node 22.20+, 24.5+ or 26: ecdhCurve: 'X25519MLKEM768:X25519:P-256'. "
             "If you do not know the Node version: remove the option."),
    dict(id="TLS-PY-GROUPS", sev="P1", area="TLS in code", need=["set_ecdh_curve", "set_groups"],
         files=r"\.py$", pat=r"\.(set_ecdh_curve|set_groups)\(", ok=PQ_TLS,
         title="Python TLS context pins classic curves",
         fix="Remove set_ecdh_curve(); with OpenSSL 3.5+ the default groups include X25519MLKEM768."),
    dict(id="TLS-JAVA-GROUPS", sev="P1", area="TLS in code", need=["namedgroups"],
         pat=r"(jdk\.tls\.namedGroups|setNamedGroups\s*\()", ok=PQ_TLS, win=2,
         title="Java TLS limits named groups to classic curves",
         fix="Put X25519MLKEM768 first in jdk.tls.namedGroups on a JDK that supports it, or remove the setting."),
    dict(id="TLS-RUSTLS-GROUPS", sev="P1", area="TLS in code", need=["kx_groups"], files=r"\.rs$",
         pat=r"kx_groups", ok=PQ_TLS, win=3,
         title="rustls key exchange groups set without ML-KEM",
         fix="Use the provider default (recent rustls with aws-lc-rs includes X25519MLKEM768) or add it first."),
    dict(id="TLS-KYBER-DRAFT", sev="P1", area="TLS config", need=["kyber768"],
         pat=r"(?i)x25519_?kyber768(draft00)?",
         title="Old Kyber draft group: browsers and servers now use X25519MLKEM768",
         fix="Replace X25519Kyber768Draft00 with X25519MLKEM768."),
    dict(id="SSH-KEX", sev="P1", area="SSH config", need=["kexalgorithms"],
         pat=r"(?i)^\s*KexAlgorithms[\s=]+[\"']?([^\s\"']+)", fn=ssh_kex_check,
         title="SSH key exchange list without post-quantum",
         fix=SSH_CLIENT_LINE + "  (use only names that `ssh -Q kex` lists on that machine)"),
    dict(id="APP-RSA-ENCRYPT", sev="P1", area="App encryption", files=CODE,
         need=["oaep", "publicencrypt", "privatedecrypt", "encryptpkcs1v15", "cipher.getinstance",
               "openssl_public_encrypt", "openssl_seal", "public_encrypt", "rsaencryptionpadding"],
         pat=r"(padding\.OAEP|PKCS1_OAEP|RSA_PKCS1_OAEP_PADDING|publicEncrypt\s*\(|privateDecrypt\s*\(|"
             r"rsa\.EncryptOAEP|rsa\.EncryptPKCS1v15|rsa\.DecryptOAEP|Cipher\.getInstance\(\s*\"RSA|"
             r"openssl_public_encrypt|openssl_seal|\.public_encrypt\(|RSAEncryptionPadding)",
         title="RSA encryption of data or keys: it can be stored now and decrypted later",
         fix="Use a hybrid KEM (X25519 + ML-KEM-768) from a vetted library. See reference/recipes.md, APP-RSA-ENCRYPT."),
    dict(id="APP-ECDH", sev="P1", area="App encryption", files=CODE,
         need=["ecdh", "x25519", "x448", "crypto_box", "crypto_kx", "box.seal", "box.open", "sealed",
               "keyagreement", "curve25519", "nacl.box", "diffiehellman"],
         pat=r"(ec\.ECDH\(|X25519PrivateKey|X448PrivateKey|createECDH\s*\(|\bdiffieHellman\s*\(|"
             r"ecdh\.(P256|P384|P521|X25519)\(\)|curve25519\.X25519|"
             r"KeyAgreement\.getInstance\(\s*\"(ECDH|XDH|X25519|X448|DH)\"|crypto_box_|crypto_kx_|"
             r"box\.Seal|box\.Open|SealedBox|sealed_box|nacl\.box)",
         skip=r"^\s*(from\s+\S+\s+import\b|import\s)",
         title="Classic key agreement (ECDH, X25519) used for app encryption: not post-quantum",
         fix="Move to hybrid X25519 + ML-KEM-768. See reference/recipes.md, APP-ECDH. Signing-only uses are P3."),
    dict(id="APP-JWE-CLASSIC", sev="P2", area="App encryption", need=["rsa-oaep", "ecdh-es", "rsa1_5"],
         files=r"(?i)\.(py|js|mjs|cjs|jsx|ts|tsx|go|java|kt|cs|php|rb|rs|json|ya?ml)$",
         pat=r"[\"'](RSA-OAEP(-256)?|RSA1_5|ECDH-ES(\+A(128|192|256)KW)?)[\"']",
         title="JWE key management with RSA or ECDH",
         fix="Keep token lifetimes short; move to an ML-KEM JWE algorithm when your JOSE library supports it."),
    dict(id="KEY-PRIVATE-IN-REPO", sev="P1", area="Secrets", need=["private key-----"], docs=True, comments=True,
         pat=r"-----BEGIN (RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----",
         title="Private key file inside the repository folder",
         fix="If git tracks it (git ls-files), remove it from the repo and its history and rotate the key; "
             "if not, add it to .gitignore or move it out. Not a post-quantum issue, but urgent."),
    dict(id="RT-GO-VERSION", sev="P2", area="Runtime", files=r"(^|/)go\.mod$", need=["go "],
         pat=r"^\s*go\s+1\.(\d+)(?:\.\d+)?\s*$", fn=go_mod_check,
         title="go.mod go line older than 1.24: ML-KEM off by default",
         fix="Set `go 1.24` (or later) in go.mod, and move CI and the Dockerfiles to Go 1.24+ in the same change "
             "(golang images set GOTOOLCHAIN=local, so an older image fails the build). If you cannot raise the go "
             "line: `godebug tlsmlkem=1` in go.mod, which also needs a Go 1.24+ toolchain."),
    dict(id="RT-DOCKER-BASE", sev="P2", area="Runtime",
         files=r"(?i)(^|/)(dockerfile|containerfile)[^/]*$|\.dockerfile$", need=["from"],
         pat=r"(?i)^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)", fn=docker_check,
         title="Base image cannot do ML-KEM", fix=NEW_BASE),
    dict(id="RT-NODE-VERSION", sev="P2", area="Runtime",
         files=r"(^|/)(\.nvmrc|\.node-version|\.tool-versions)$", need=[],
         pat=r"^\s*(?:nodejs\s+|node\s+)?v?(\d+)(?:\.(\d+))?", fn=node_check,
         title="Node version without ML-KEM",
         fix=NODE_FIX),
    dict(id="IAC-AWS-LB-POLICY", sev="P1", area="Cloud config", need=["elbsecuritypolicy"],
         pat=r"(ELBSecurityPolicy[\w-]*)", ok=r"(?i)PQ", fn=aws_policy_check,
         title="AWS load balancer TLS policy without post-quantum",
         fix="Use an ELB policy with PQ in its name: " + AWS_LIST),
    dict(id="SIG-JWT-CLASSIC", sev="P3", area="Signatures",
         need=["rs256", "rs384", "rs512", "es256", "es384", "es512", "ps256", "ps384", "ps512", "eddsa"],
         files=r"(?i)\.(py|js|mjs|cjs|jsx|ts|tsx|go|java|kt|cs|php|rb|rs|json|ya?ml|toml|env|properties)$",
         pat=r"[\"'`](RS256|RS384|RS512|ES256|ES384|ES512|PS256|PS384|PS512|EdDSA)[\"'`]",
         title="JWT or JWS signed with a classic algorithm",
         fix="Plan ML-DSA when your JOSE library and its peers support it. No change now."),
    dict(id="SIG-KEYGEN-CLASSIC", sev="P3", area="Signatures",
         need=["generate_private_key", "generatekeypair", "generatekey", "keypairgenerator", "genrsa",
               "genpkey", "-newkey", "ssh-keygen", "ed25519privatekey", "rsa.generate"],
         pat=r"(rsa\.generate_private_key|ec\.generate_private_key|Ed25519PrivateKey\.generate|RSA\.generate\(|"
             r"generateKeyPair(Sync)?\(\s*[\"'](rsa|rsa-pss|ec|ed25519|ed448|dsa)[\"']|"
             r"\b(rsa|ecdsa|ed25519)\.GenerateKey\(|KeyPairGenerator\.getInstance\(\s*\"(RSA|EC|DSA|Ed25519|EdDSA)\"|"
             r"openssl\s+(genrsa|genpkey\s+-algorithm\s+(RSA|EC|ED25519))|-newkey\s+(rsa|ec)|"
             r"ssh-keygen\b.*-t\s+(rsa|ecdsa|ed25519|dsa))",
         title="Classic key pair (RSA, ECDSA, Ed25519)",
         fix="If the key encrypts data, see APP-RSA-ENCRYPT (P1). If it only signs, plan ML-DSA later."),
    dict(id="SIG-CERT-CLASSIC", sev="P3", area="Signatures", need=["algorithm"],
         files=r"(?i)\.(ya?ml|tf|tf\.json|json|hcl)$",
         pat=r"(?i)\b(key_?algorithm|algorithm)\s*[:=]\s*[\"']?(RSA|ECDSA|EC_prime256v1|RSA_2048|RSA_3072|RSA_4096|EC_secp384r1)\b",
         title="Certificate or key with a classic algorithm",
         fix="Plan: post-quantum certificates come when CAs and browsers support ML-DSA. No change now."),
    dict(id="SYM-AES128", sev="INFO", area="Symmetric", files=CODE, need=["aes128", "aes-128", "aes_128"],
         pat=r"(?i)\b(aes[-_]?128[-_]?(gcm|cbc|ctr|ccm|cfb|ofb)|AES128(GCM)?|algorithms\.AES128|AES_128_(GCM|CBC|CTR))\b",
         skip=r"(?i)TLS_AES_128|ssl_ciphers|cipher_?suites|\bCiphers\s",
         title="AES-128 for stored data: prefer AES-256 for data that must stay secret for years",
         fix="Use AES-256-GCM for long-lived data at rest."),
    dict(id="WEAK-CLASSIC", sev="INFO", area="Classic weakness", need=["3des", "des-ede", "rc4", "arcfour", "1024"],
         pat=r"(?i)(\b3des\b|\bdes-ede3?\b|\btriple[-_]?des\b|\brc4\b|\barcfour\b|\brsa[:_ -]?1024\b|"
             r"key_?size\s*=\s*1024\b|genrsa\s+1024\b)",
         title="Weak even without quantum computers (3DES, RC4, RSA-1024)",
         fix="Use AES-256-GCM or ChaCha20-Poly1305, and 3072-bit or larger keys (then plan ML-DSA)."),
]

for _r in RULES:
    _r["pat_re"] = re.compile(_r["pat"])
    _r["ok_re"] = re.compile(_r["ok"]) if _r.get("ok") else None
    _r["skip_re"] = re.compile(_r["skip"]) if _r.get("skip") else None
    _r["files_re"] = re.compile(_r["files"]) if _r.get("files") else None
    _r.setdefault("win", 0)

SEV_ORDER = {"P1": 0, "P2": 1, "P3": 2, "INFO": 3}
SEV_NAME = {"P1": "fix now", "P2": "fix soon", "P3": "plan", "INFO": "info"}

# --------------------------------------------------------------- endpoints
EP_NGINX = re.compile(r"^\s*server_name\s+([^;]+);")
EP_CADDY = re.compile(r"^([^\s{#(][^{#]*?)\s*\{\s*$")
EP_TRAEFIK = re.compile(r"Host(?:SNI)?\(\s*`([^`]+)`")
EP_K8S = re.compile(r"^\s*-?\s*host:\s*[\"']?([a-zA-Z0-9*][a-zA-Z0-9.*-]*\.[a-zA-Z]{2,})")
EP_TF = re.compile(r"\b(domain_name|server_name|hostname|fqdn)\s*=\s*\"([a-zA-Z0-9*][a-zA-Z0-9.*-]*\.[a-zA-Z]{2,})\"")
EP_URL = re.compile(r"https://([a-zA-Z0-9][a-zA-Z0-9.-]*\.[a-zA-Z]{2,})(?::(\d{2,5}))?")
EP_SSH = re.compile(r"\b(?:ssh|scp|rsync)\b[^\n|;&]*?\s[\w.-]+@([a-zA-Z0-9][a-zA-Z0-9.-]*\.[a-zA-Z]{2,}|\d{1,3}(?:\.\d{1,3}){3})")
EP_HOSTNAME = re.compile(r"^\s*(?:HostName|ansible_host)\s*[=: ]\s*([a-zA-Z0-9][a-zA-Z0-9.-]+)")
DOMAIN_RE = re.compile(r"^[a-z0-9*][a-z0-9.*-]*\.[a-z]{2,}(:\d+)?$")
THIRD_PARTY = re.compile(
    r"(?i)(^|\.)(github\.com|githubusercontent\.com|gitlab\.com|bitbucket\.org|googleapis\.com|google\.com|"
    r"gstatic\.com|googleusercontent\.com|microsoft\.com|microsoftonline\.com|login\.windows\.net|"
    r"management\.azure\.com|"
    r"cloudflare\.com|anthropic\.com|openai\.com|stripe\.com|npmjs\.(org|com)|pypi\.org|pythonhosted\.org|"
    r"docker\.(io|com)|gcr\.io|ghcr\.io|quay\.io|w3\.org|schema\.org|example\.(com|org|net)|apple\.com|"
    r"mozilla\.org|jsdelivr\.net|unpkg\.com|sentry\.io|twitter\.com|x\.com|facebook\.com|linkedin\.com|"
    r"youtube\.com|wikipedia\.org|readthedocs\.io|python\.org|golang\.org|go\.dev|nodejs\.org|"
    r"rust-lang\.org|crates\.io|apache\.org|letsencrypt\.org|ietf\.org|nist\.gov|shields\.io|slack\.com|"
    r"discord\.com|twilio\.com|sendgrid\.(net|com)|hubspot\.com|mailchimp\.com|gravatar\.com|"
    r"claude\.(ai|com)|chatgpt\.com|oaistatic\.com|x\.ai|mistral\.ai|huggingface\.co|perplexity\.ai|"
    r"cursor\.(com|sh)|amazon\.com|aws\.dev|hetzner\.(com|cloud|de)|ovh\.(com|net)|digitalocean\.com|"
    r"vercel\.com|netlify\.com|heroku\.com|nodesource\.com|europa\.eu|gov\.uk|paypal\.com|google|"
    r"google\.dev|android\.com|instagram\.com|tiktok\.com|reddit\.com|medium\.com|substack\.com|"
    r"wordpress\.(com|org)|cloudinary\.com|segment\.(com|io)|mixpanel\.com|intercom\.io|zendesk\.com|"
    r"atlassian\.(com|net)|notion\.so|figma\.com|zoom\.us|okta\.com|auth0\.com|mapbox\.com|"
    r"openstreetmap\.org|unsplash\.com|fontawesome\.com|bootstrapcdn\.com|cdnjs\.cloudflare\.com)$")
# Names on a cloud platform: often the user's own load balancer, API or app, where the TLS policy is theirs.
CLOUD = re.compile(
    r"(?i)(^|\.)(amazonaws\.com|cloudfront\.net|awsapprunner\.com|amplifyapp\.com|azurewebsites\.net|"
    r"azure-api\.net|azureedge\.net|azurefd\.net|core\.windows\.net|cloudapp\.azure\.com|run\.app|"
    r"appspot\.com|cloudfunctions\.net|herokuapp\.com|vercel\.app|netlify\.app|fly\.dev|onrender\.com|"
    r"pages\.dev|workers\.dev|ondigitalocean\.app|railway\.app)$")
SECOND_LEVEL = {"co", "com", "net", "org", "gov", "ac", "edu", "ne", "or", "go", "gouv"}
# Shared names where many owners live under one domain: only exact subdomains count as yours.
SHARED = re.compile(
    r"(?i)(^|\.)(sslip\.io|nip\.io|xip\.io|ngrok\.io|ngrok\.app|ngrok-free\.app|trycloudflare\.com|"
    r"duckdns\.org|github\.io|gitlab\.io|blogspot\.com|firebaseapp\.com|web\.app)$")


def base_domain(host):
    """Registrable part of a host name, by a simple rule (no public suffix list)."""
    parts = host.split(":")[0].split(".")
    n = 3 if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in SECOND_LEVEL else 2
    return ".".join(parts[-n:])


def classify_referenced(referenced, declared):
    """Split https hosts found in code into own, cloud, other and third-party."""
    decl = {d.split(":")[0] for d in declared}
    bases = {base_domain(d) for d in decl}
    bases = {b for b in bases if not THIRD_PARTY.search(b) and not CLOUD.search(b) and not SHARED.search(b)}
    out = {"own": {}, "cloud": {}, "other": {}, "third_party": []}
    for k, files in sorted(referenced.items()):
        host = k.split(":")[0]
        if k in declared or host in decl:
            continue
        if any(host.endswith("." + d) for d in decl) or base_domain(host) in bases:
            out["own"][k] = len(files)
        elif THIRD_PARTY.search(host):
            out["third_party"].append(k)
        elif CLOUD.search(host):
            out["cloud"][k] = len(files)
        else:
            out["other"][k] = len(files)
    return out


def add_ep(bucket, name, rel):
    name = name.strip().strip("\"'`").lower().rstrip(".")
    name = re.sub(r"^https?://", "", name)
    if name.startswith("*."):
        name = name[2:]
    if not DOMAIN_RE.match(name) or name.startswith("localhost"):
        return
    if re.search(r"\.(example|invalid|test|localhost|local|internal|host|env)(:\d+)?$", name):
        return
    bucket.setdefault(name, set()).add(rel)


def collect_endpoints(rel, lines, eps):
    is_caddy = bool(re.search(r"(?i)caddyfile", rel))
    is_yaml = bool(re.search(r"(?i)\.ya?ml$", rel))
    is_tf = bool(re.search(r"(?i)\.(tf|tfvars|hcl)$", rel))
    is_doc = bool(DOCS_RE.search(rel))
    for line in lines:
        if COMMENT_RE.match(line):
            continue
        m = EP_NGINX.match(line)
        if m:
            for n in m.group(1).split():
                if n not in ("_", "default_server") and not n.startswith("~"):
                    add_ep(eps["declared"], n, rel)
        if is_caddy:
            m = EP_CADDY.match(line)
            if m:
                for n in re.split(r"[\s,]+", m.group(1)):
                    add_ep(eps["declared"], n, rel)
        for m in EP_TRAEFIK.finditer(line):
            for n in re.split(r"[`,\s]+", m.group(1)):
                add_ep(eps["declared"], n, rel)
        m = EP_K8S.match(line) if is_yaml else None
        if m:
            add_ep(eps["declared"], m.group(1), rel)
        m = EP_TF.search(line) if is_tf else None
        if m:
            add_ep(eps["declared"], m.group(2), rel)
        if not is_doc:
            for m in EP_URL.finditer(line):
                host = m.group(1) + (":" + m.group(2) if m.group(2) else "")
                add_ep(eps["referenced"], host, rel)
        for m in EP_SSH.finditer(line):
            eps["ssh"].setdefault(m.group(1).lower(), set()).add(rel)
        m = EP_HOSTNAME.match(line)
        if m:
            eps["ssh"].setdefault(m.group(1).lower(), set()).add(rel)


# --------------------------------------------------------------------- scan

def scan(root, want_endpoints=False):
    findings = []
    eps = {"declared": {}, "referenced": {}, "ssh": {}}
    nread = nskip = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fn in sorted(filenames):
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            if LOCK_RE.search(rel) or os.path.islink(full):
                continue
            try:
                if os.path.getsize(full) > MAX_BYTES:
                    nskip += 1
                    continue
                with open(full, "rb") as f:
                    data = f.read()
            except OSError:
                nskip += 1
                continue
            if b"\0" in data[:8192]:
                nskip += 1
                continue
            nread += 1
            text = data.decode("utf-8", errors="replace")
            low = text.lower()
            lines = text.splitlines()
            is_doc = bool(DOCS_RE.search(rel))
            is_test = bool(TEST_RE.search(rel))
            ctx = {}
            if want_endpoints:
                collect_endpoints(rel, lines, eps)
            for r in RULES:
                if r["files_re"] is not None and not r["files_re"].search(rel):
                    continue
                if is_doc and not r.get("docs"):
                    continue
                if r["need"] and not any(n in low for n in r["need"]):
                    continue
                for i, line in enumerate(lines):
                    m = r["pat_re"].search(line)
                    if not m:
                        continue
                    if not r.get("comments") and COMMENT_RE.match(line):
                        continue
                    if r["skip_re"] is not None and r["skip_re"].search(line):
                        continue
                    if r["ok_re"] is not None and r["ok_re"].search("\n".join(lines[i:i + 1 + r["win"]])):
                        continue
                    extra = {}
                    if r.get("fn"):
                        extra = r["fn"](m, line, lines, i, rel, ctx)
                        if extra is None:
                            continue
                    findings.append({
                        "rule": r["id"], "sev": extra.get("sev", r["sev"]), "area": r["area"],
                        "title": extra.get("title", r["title"]), "fix": extra.get("fix", r["fix"]),
                        "file": rel, "line": i + 1, "text": line.strip()[:160], "test_or_doc": is_test or is_doc,
                    })
    findings.sort(key=lambda f: (SEV_ORDER[f["sev"]], f["rule"], f["test_or_doc"], f["file"], f["line"]))
    out = {"tool": "pq-ready", "version": VERSION, "root": os.path.abspath(root),
           "files_read": nread, "files_skipped": nskip, "findings": findings,
           "summary": {s: sum(1 for f in findings if f["sev"] == s) for s in SEV_ORDER}}
    if want_endpoints:
        ref = classify_referenced(eps["referenced"], eps["declared"])
        out["endpoints"] = {
            "declared": {k: sorted(v) for k, v in sorted(eps["declared"].items())},
            "referenced_own": ref["own"],
            "referenced_cloud": ref["cloud"],
            "referenced_other": ref["other"],
            "referenced_third_party": ref["third_party"],
            "ssh_targets": {k: sorted(v) for k, v in sorted(eps["ssh"].items())},
        }
    return out


def print_text(res, max_loc):
    s = res["summary"]
    print("pq-ready scan %s" % res["version"])
    print("Repo: %s   Files read: %d   Skipped (binary or large): %d" % (res["root"], res["files_read"], res["files_skipped"]))
    tests = sum(1 for f in res["findings"] if f["test_or_doc"])
    print("Findings: P1 fix now %d | P2 fix soon %d | P3 plan %d | INFO %d   (in tests, examples or docs: %d)"
          % (s["P1"], s["P2"], s["P3"], s["INFO"], tests))
    groups = {}
    for f in res["findings"]:
        groups.setdefault((f["sev"], f["rule"], f["title"], f["fix"]), []).append(f)
    for (sev, rule, title, fix), items in groups.items():
        print()
        print("%s  %s  %s  [%d]" % (sev, rule, title, len(items)))
        print("    fix: %s" % fix)
        for f in items[:max_loc]:
            print("    %s:%d%s  %s" % (f["file"], f["line"], "  (test/doc)" if f["test_or_doc"] else "", f["text"]))
        if len(items) > max_loc:
            print("    ... and %d more (use --json for all)" % (len(items) - max_loc))
    if "endpoints" in res:
        e = res["endpoints"]
        print()
        def top(d, n=40):
            names = sorted(d, key=lambda k: (-d[k], k))
            more = " ... and %d more (use --json)" % (len(names) - n) if len(names) > n else ""
            return (", ".join(names[:n]) or "none") + more
        print("Endpoints declared in the repo (probe these): %s" % (", ".join(e["declared"]) or "none"))
        print("Same domain as a declared name (yours, probe these): %s" % top(e["referenced_own"]))
        print("Cloud names (yours if they are your load balancer, API or app): %s" % top(e["referenced_cloud"]))
        print("Other https hosts (check which are yours): %s" % top(e["referenced_other"]))
        print("SSH targets: %s" % (", ".join(e["ssh_targets"]) or "none"))
        tp = e["referenced_third_party"]
        print("Third-party services (outbound only, not yours to fix): %d%s" % (
            len(tp), (": " + ", ".join(tp[:15]) + (" ..." if len(tp) > 15 else "")) if tp else ""))
    if not res["findings"]:
        print()
        print("No static findings. Check the live endpoints too: pq_probe.py tls / ssh.")


def main():
    ap = argparse.ArgumentParser(description="Find cryptography that is not post-quantum ready (read-only).")
    ap.add_argument("path", nargs="?", default=".", help="repository path (default: current directory)")
    ap.add_argument("--json", action="store_true", help="print all results as JSON")
    ap.add_argument("--endpoints", action="store_true", help="also list domains and SSH targets found in the repo")
    ap.add_argument("--max", type=int, default=8, help="locations shown per finding in text output (default 8)")
    ap.add_argument("--version", action="version", version="pq-ready scan " + VERSION)
    a = ap.parse_args()
    if not os.path.isdir(a.path):
        print("Not a directory: %s" % a.path, file=sys.stderr)
        return 2
    res = scan(a.path, want_endpoints=a.endpoints)
    if a.json:
        json.dump(res, sys.stdout, indent=1)
        print()
    else:
        print_text(res, a.max)
    return 0


if __name__ == "__main__":
    sys.exit(main())
