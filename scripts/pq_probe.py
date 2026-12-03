#!/usr/bin/env python3
"""pq-ready live probes. Read-only: they open a connection, read the key exchange, and close it.

  pq_probe.py local                    this computer: SSH client order, OpenSSL, runtimes
  pq_probe.py tls HOST[:PORT] ...      does the endpoint negotiate X25519MLKEM768 (post-quantum)?
  pq_probe.py ssh HOST ...             SSH key exchange today, and when post-quantum goes first (no login)
  pq_probe.py server HOST ...          read-only facts over SSH: OS, OpenSSL, web servers, sshd

Options: --file FILE (targets, one per line)  --json  --jobs N  --timeout SECONDS
`tls` needs OpenSSL 3.5+ on this computer (macOS: brew install openssl@3). Set PQ_OPENSSL to force a path.
Python 3.9+, standard library only. MIT licence. https://github.com/ragbase/pq-ready
"""
import argparse
import concurrent.futures
import glob
import json
import os
import platform
import re
import shutil
import ssl
import subprocess
import sys

VERSION = "0.1.2"
PQ_SSH_KNOWN = ["mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com", "sntrup761x25519-sha512"]
PQ_SSH_FIX = ["mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com"]
PQ_SSH_RE = re.compile(r"mlkem768x25519|sntrup761x25519")
PQ_TLS_RE = re.compile(r"(?i)mlkem")


def run(cmd, timeout=10, input_text=None):
    try:
        p = subprocess.run(cmd, input=input_text,
                           stdin=None if input_text is not None else subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           encoding="utf-8", errors="replace", timeout=timeout)
        return p.returncode, p.stdout or ""
    except subprocess.TimeoutExpired as e:
        out = e.output or ""
        if isinstance(out, bytes):
            out = out.decode("utf-8", "replace")
        return 124, out + "\n[timeout]"
    except (FileNotFoundError, PermissionError):
        return 127, "[not found]"


def vtuple(text):
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", text or "")
    return tuple(int(x or 0) for x in m.groups()) if m else None


# ------------------------------------------------------------------ OpenSSL

def openssl_version(path):
    rc, out = run([path, "version"], 5)
    m = re.match(r"OpenSSL (\d+)\.(\d+)\.(\d+)", out.strip())
    return ((int(m.group(1)), int(m.group(2))), out.strip().splitlines()[0]) if m else (None, out.strip()[:60])


def find_pq_openssl():
    cands = [os.environ.get("PQ_OPENSSL"), shutil.which("openssl"),
             "/opt/homebrew/opt/openssl@3/bin/openssl", "/usr/local/opt/openssl@3/bin/openssl",
             "/opt/homebrew/opt/openssl/bin/openssl", "/usr/local/opt/openssl/bin/openssl",
             "/opt/homebrew/bin/openssl", "/usr/local/bin/openssl", "/usr/bin/openssl",
             "/usr/local/ssl/bin/openssl"]
    seen = set()
    for c in cands:
        if not c or c in seen or not os.path.exists(c):
            continue
        seen.add(c)
        ver, line = openssl_version(c)
        if ver and ver >= (3, 5):
            return c, line
    return None, None


# ---------------------------------------------------------------------- TLS

def split_target(t, default_port):
    t = re.sub(r"^[a-zA-Z]+://", "", t.strip()).split("/")[0]
    if t.startswith("["):
        host, _, rest = t[1:].partition("]")
        return host, int(rest[1:]) if rest.startswith(":") else default_port
    if t.count(":") == 1:
        host, port = t.split(":")
        return host, int(port)
    return t, default_port


def is_ip(host):
    return bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host)) or ":" in host


def tls_error(out):
    o = out.lower()
    if "[timeout]" in o:
        return "timeout"
    if "bio_lookup" in o or "nodename nor servname" in o or "name or service not known" in o:
        return "DNS name does not resolve"
    if "connection refused" in o:
        return "connection refused"
    if "no route to host" in o or "network is unreachable" in o:
        return "network unreachable"
    if "wrong version number" in o or "packet length too long" in o:
        return "no TLS on this port"
    m = re.search(r"alert ([a-z ]+?)(?::|$)", o, re.M)
    if m:
        return "TLS alert: " + m.group(1).strip()
    if "unexpected eof" in o:
        return "connection closed during the handshake"
    return "no TLS answer"


def tls_once(openssl, host, port, timeout, groups=None):
    addr = "[%s]:%d" % (host, port) if ":" in host else "%s:%d" % (host, port)
    cmd = [openssl, "s_client", "-connect", addr, "-brief"]
    cmd += ["-noservername"] if is_ip(host) else ["-servername", host]
    if groups:
        cmd += ["-groups", groups]
    rc, out = run(cmd, timeout)
    info = {}
    keys = (("Protocol version:", "tls"), ("Negotiated TLS1.3 group:", "group"), ("Server Temp Key:", "tempkey"),
            ("Signature type:", "sig"), ("Peer signature type:", "sig"), ("Verification:", "verify"),
            ("Verification error:", "verify"))
    for line in out.splitlines():
        line = line.strip()
        for key, label in keys:
            if line.startswith(key):
                info.setdefault(label, line[len(key):].strip())
    if "tls" not in info:
        info["error"] = tls_error(out)
    return info


def tls_probe(openssl, target, timeout):
    host, port = split_target(target, 443)
    r = {"target": "%s:%d" % (host, port), "status": "", "group": "", "tls": "", "cert_sig": "", "note": ""}
    a = tls_once(openssl, host, port, timeout)
    if "tls" not in a:
        err = a.get("error", "")
        down = err in ("timeout", "DNS name does not resolve", "connection refused", "network unreachable")
        r.update(status="UNREACHABLE" if down else "NO-TLS", note=err)
        return r
    group = a.get("group") or a.get("tempkey", "").split(",")[0]
    r.update(tls=a["tls"], group=group, cert_sig=a.get("sig", ""))
    if PQ_TLS_RE.search(group):
        r["status"] = "PQ"
    elif a["tls"] != "TLSv1.3":
        r.update(status="CLASSIC", note="TLS 1.2 only: post-quantum needs TLS 1.3")
    else:
        b = tls_once(openssl, host, port, timeout, groups="X25519MLKEM768")
        if PQ_TLS_RE.search(b.get("group", "")):
            r.update(status="PQ-NOT-PREFERRED", note="supports X25519MLKEM768 but prefers a classic group")
        else:
            r.update(status="CLASSIC", note="no ML-KEM (OpenSSL before 3.5, Go before 1.24, old proxy or LB policy)")
    return r


# ---------------------------------------------------------------------- SSH

def ssh_client_pq():
    rc, out = run(["ssh", "-Q", "kex"], 5)
    have = set(out.split())
    return [a for a in PQ_SSH_KNOWN if a in have]


def ssh_fix_line(client_pq):
    algs = [a for a in PQ_SSH_FIX if a in client_pq] or client_pq
    return "KexAlgorithms ^" + ",".join(algs) if algs else ""


def ssh_error(out):
    o = out.lower()
    if "could not resolve hostname" in o:
        return "DNS name does not resolve"
    if "connection refused" in o:
        return "connection refused"
    if "timed out" in o or "[timeout]" in o:
        return "timeout"
    if "no route to host" in o or "network is unreachable" in o:
        return "network unreachable"
    if "[not found]" in o:
        return "ssh client not found"
    return "no SSH answer"


def ssh_kex_once(host, timeout, kex=None):
    cmd = ["ssh", "-v", "-o", "BatchMode=yes", "-o", "ConnectTimeout=%d" % timeout,
           "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + os.devnull,
           "-o", "GlobalKnownHostsFile=" + os.devnull]
    if kex:
        cmd += ["-o", "KexAlgorithms=" + kex]
    cmd += [host, "true"]
    rc, out = run(cmd, timeout + 10)
    k = re.search(r"kex: algorithm: (\S+)", out)
    sw = re.search(r"remote software version (\S+)", out)
    return (k.group(1) if k else ""), (sw.group(1) if sw else ""), out


def ssh_probe(host, timeout, client_pq):
    r = {"target": host, "status": "", "kex_today": "", "kex_possible": "", "server": "", "note": ""}
    k1, sw, out = ssh_kex_once(host, timeout)
    if not k1:
        r.update(status="UNREACHABLE", note=ssh_error(out))
        return r
    r.update(kex_today=k1, server=sw)
    if PQ_SSH_RE.search(k1):
        r["status"] = "PQ"
        return r
    if not client_pq:
        r.update(status="CLIENT-TOO-OLD", note="this SSH client has no post-quantum key exchange (needs OpenSSH 9.0+)")
        return r
    k2, _, _ = ssh_kex_once(host, timeout, "^" + ",".join(client_pq))
    r["kex_possible"] = k2
    if PQ_SSH_RE.search(k2):
        r.update(status="CLIENT-FIX", note="server is ready; this client puts a classic method first")
    else:
        r.update(status="SERVER-FIX", note="server offers no post-quantum key exchange (OpenSSH 9.0+, or its KexAlgorithms)")
    return r


# ------------------------------------------------------------------- server

REMOTE = r'''
os=$( . /etc/os-release 2>/dev/null; echo "$PRETTY_NAME" )
echo "os=$os"
echo "openssl=$(openssl version 2>/dev/null | head -1)"
echo "openssh=$(ssh -V 2>&1 | head -1)"
if command -v nginx >/dev/null 2>&1; then
  echo "nginx=$(nginx -V 2>&1 | grep -oE 'nginx/[0-9.]+|(built|running) with OpenSSL [0-9][0-9a-z.]*' | tr '\n' ' ')"
fi
if command -v caddy >/dev/null 2>&1; then echo "caddy=$(caddy version 2>/dev/null | head -1 | cut -d' ' -f1)"; fi
if command -v haproxy >/dev/null 2>&1; then
  echo "haproxy=$(haproxy -vv 2>/dev/null | grep -oE 'HAProxy version [0-9.]+|(Built|Running) with OpenSSL version : OpenSSL [0-9][0-9a-z.]*' | tr '\n' ' ')"
fi
for a in apache2 httpd; do
  if command -v $a >/dev/null 2>&1; then echo "apache=$($a -v 2>/dev/null | head -1)"; break; fi
done
SSHD=$(command -v sshd 2>/dev/null || echo /usr/sbin/sshd)
k=$( ($SSHD -T 2>/dev/null || sudo -n $SSHD -T 2>/dev/null) | grep -i '^kexalgorithms' | head -1 )
echo "sshd_kex=$k"
l=$( (ss -ltnp 2>/dev/null || netstat -ltnp 2>/dev/null) | grep -E '[:.]443[[:space:]]' | grep -oE '"[^"]+"|[0-9]+/[A-Za-z0-9_.-]+' | tr -d '"' | sed 's#^[0-9]*/##' | sort -u | tr '\n' ',' )
echo "tls443=$l"
if command -v docker >/dev/null 2>&1; then
  echo "docker443=$(docker ps --format '{{.Image}} {{.Ports}}' 2>/dev/null | grep ':443->' | cut -d' ' -f1 | sort -u | tr '\n' ',')"
fi
'''


def server_probe(host, timeout):
    rc, out = run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=%d" % timeout, host, "sh", "-s"],
                  timeout + 40, input_text=REMOTE)
    f = {}
    for line in out.splitlines():
        m = re.match(r"^([a-z0-9_]+)=(.*)$", line)
        if m:
            f[m.group(1)] = m.group(2).strip()
    r = {"target": host, "status": "", "facts": f, "good": [], "bad": [], "info": [], "note": ""}
    if not f:
        r.update(status="NO-LOGIN", note=(out.strip().splitlines() or ["no answer"])[-1][:120])
        return r
    o = vtuple(f.get("openssl", "")) if f.get("openssl", "").startswith("OpenSSL") else None
    if o and o >= (3, 5):
        r["good"].append("system OpenSSL %d.%d.%d can do ML-KEM" % o)
    elif o:
        r["info"].append("system OpenSSL %d.%d.%d has no ML-KEM: outbound TLS from tools on this server "
                         "(curl, Python, package updates) stays classic until an OS upgrade" % o)
    if f.get("nginx"):
        mm = re.search(r"running with OpenSSL ([0-9.a-z]+)", f["nginx"]) or re.search(r"built with OpenSSL ([0-9.a-z]+)", f["nginx"])
        nv = vtuple(mm.group(1)) if mm else None
        if nv:
            (r["good"] if nv >= (3, 5) else r["bad"]).append(
                "nginx uses OpenSSL %s: %s" % (mm.group(1), "ML-KEM possible" if nv >= (3, 5) else "no ML-KEM"))
    if f.get("caddy"):
        cv = vtuple(f["caddy"])
        if cv:
            (r["good"] if cv >= (2, 10) else r["bad"]).append(
                "Caddy %s: %s" % (f["caddy"], "ML-KEM on by default" if cv >= (2, 10) else "no ML-KEM before 2.10"))
    if f.get("haproxy"):
        mm = re.search(r"Running with OpenSSL version : OpenSSL ([0-9.a-z]+)", f["haproxy"])
        hv = vtuple(mm.group(1)) if mm else None
        if hv:
            (r["good"] if hv >= (3, 5) else r["bad"]).append(
                "HAProxy runs on OpenSSL %s: %s" % (mm.group(1), "ML-KEM possible" if hv >= (3, 5) else "no ML-KEM"))
    sv = vtuple(f.get("openssh", ""))
    if f.get("sshd_kex"):
        (r["good"] if PQ_SSH_RE.search(f["sshd_kex"]) else r["bad"]).append(
            "sshd offers %s" % ("post-quantum key exchange" if PQ_SSH_RE.search(f["sshd_kex"]) else "no post-quantum key exchange"))
    elif sv:
        (r["good"] if sv >= (9, 0) else r["bad"]).append(
            "OpenSSH %d.%d: %s" % (sv[0], sv[1], "post-quantum by default" if sv >= (9, 0) else "no post-quantum (needs 9.0+)"))
    r["status"] = "NEEDS-WORK" if r["bad"] else "OK"
    return r


# -------------------------------------------------------------------- local

def local_probe():
    f, findings = {}, []
    f["platform"] = platform.platform()
    path, line = find_pq_openssl()
    f["openssl_for_probes"] = "%s (%s)" % (line, path) if path else "none"
    if not path:
        findings.append(("INFO", "No OpenSSL 3.5+ found: the TLS probe cannot run.",
                         "macOS: brew install openssl@3. Linux: a distro with OpenSSL 3.5+ (Debian 13, Ubuntu 25.10+)."))
    w = shutil.which("openssl")
    f["openssl_in_path"] = run([w, "version"], 5)[1].strip().splitlines()[0] if w else "none"
    rc, out = run(["ssh", "-V"], 5)
    f["ssh_client"] = (out.strip().splitlines() or ["none"])[0]
    cpq = ssh_client_pq()
    f["ssh_client_pq_methods"] = ",".join(cpq) or "none"
    rc, out = run(["ssh", "-G", "pq-ready-check.invalid"], 5)
    m = re.search(r"(?m)^kexalgorithms (\S+)", out)
    first = m.group(1).split(",")[0] if m else ""
    f["ssh_kex_first"] = first or "unknown"
    srcs = []
    for p in [os.path.expanduser("~/.ssh/config"), "/etc/ssh/ssh_config", "/etc/ssh/crypto.conf"] + \
            sorted(glob.glob("/etc/ssh/ssh_config.d/*")):
        try:
            with open(p, errors="replace") as fh:
                for n, ln in enumerate(fh, 1):
                    if re.match(r"(?i)\s*KexAlgorithms\b", ln):
                        real = os.path.realpath(p)
                        srcs.append("%s%s:%d: %s" % (p, " -> " + real if real != p else "", n, ln.strip()))
        except OSError:
            pass
    f["ssh_kex_set_in"] = srcs
    if not cpq:
        findings.append(("P1", "This SSH client has no post-quantum key exchange.", "Update OpenSSH to 9.0 or later."))
    elif first and not PQ_SSH_RE.search(first):
        cause = ("; set in " + "; ".join(srcs)) if srcs else ""
        findings.append(("P1", "This SSH client tries %s first, so it does not use post-quantum key exchange, "
                               "even with servers that support it%s." % (first, cause),
                         "Add this line at the top of ~/.ssh/config: " + ssh_fix_line(cpq)))
    runtimes = {}
    rc, out = run(["node", "-p", "process.versions.openssl"], 5)
    if rc == 0:
        runtimes["node_openssl"] = out.strip()
    runtimes["python_ssl"] = ssl.OPENSSL_VERSION
    rc, out = run(["go", "version"], 5)
    if rc == 0:
        runtimes["go"] = out.strip()
    rc, out = run(["curl", "-V"], 5)
    if rc == 0 and out:
        runtimes["curl"] = out.splitlines()[0][:100]
    f["runtimes"] = runtimes
    nv = vtuple(runtimes.get("node_openssl", ""))
    if nv and nv < (3, 5):
        findings.append(("INFO", "Local Node uses OpenSSL %s: its outbound TLS is classic." % runtimes["node_openssl"],
                         "Use a Node build on OpenSSL 3.5+ (check deployed images too)."))
    pv = vtuple(runtimes["python_ssl"]) if runtimes["python_ssl"].startswith("OpenSSL") else None
    if pv and pv < (3, 5):
        findings.append(("INFO", "Local Python uses %s: its outbound TLS is classic." % runtimes["python_ssl"],
                         "Use a Python linked to OpenSSL 3.5+ (check deployed images too)."))
    gm = re.search(r"go1\.(\d+)", runtimes.get("go", ""))
    if gm and int(gm.group(1)) < 24:
        findings.append(("INFO", "Local Go is %s: no ML-KEM before Go 1.24." % runtimes["go"].split()[2],
                         "Install Go 1.24 or later."))
    return {"facts": f, "findings": findings}


# --------------------------------------------------------------------- main

def read_targets(args):
    t = list(args.targets)
    if args.file:
        with open(args.file) as fh:
            for line in fh:
                line = line.split("#")[0].strip()
                if line:
                    t.append(line.split()[0])
    seen, out = set(), []
    for x in t:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


def table(rows, cols):
    widths = [max(len(c), *(len(str(r.get(k, ""))) for r in rows)) for c, k in cols]
    print("  ".join(c.ljust(w) for (c, _), w in zip(cols, widths)).rstrip())
    for r in rows:
        print("  ".join(str(r.get(k, "")).ljust(w) for (_, k), w in zip(cols, widths)).rstrip())


def main():
    ap = argparse.ArgumentParser(description="pq-ready live probes (read-only).")
    ap.add_argument("mode", choices=["local", "tls", "ssh", "server"])
    ap.add_argument("targets", nargs="*")
    ap.add_argument("--file", help="file with targets, one per line")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--jobs", type=int, default=12)
    ap.add_argument("--timeout", type=int, default=10)
    ap.add_argument("--version", action="version", version="pq-ready probe " + VERSION)
    a = ap.parse_args()

    if a.mode == "local":
        res = local_probe()
        if a.json:
            print(json.dumps(res, indent=1))
            return 0
        print("pq-ready local check %s" % VERSION)
        for k, v in res["facts"].items():
            if isinstance(v, dict):
                for k2, v2 in v.items():
                    print("  %-22s %s" % (k2, v2))
            elif isinstance(v, list):
                print("  %-22s %s" % (k, "; ".join(v) if v else "-"))
            else:
                print("  %-22s %s" % (k, v))
        print()
        for sev, what, fix in res["findings"] or [("OK", "No local blocker found.", "-")]:
            print("%s  %s\n    fix: %s" % (sev, what, fix))
        return 0

    targets = read_targets(a)
    if not targets:
        print("No targets. Example: pq_probe.py %s example.com" % a.mode, file=sys.stderr)
        return 2

    if a.mode == "tls":
        openssl, line = find_pq_openssl()
        if not openssl:
            print("Need OpenSSL 3.5+ for this check. macOS: brew install openssl@3. "
                  "Or set PQ_OPENSSL=/path/to/openssl.", file=sys.stderr)
            return 2
        with concurrent.futures.ThreadPoolExecutor(max_workers=a.jobs) as ex:
            rows = list(ex.map(lambda t: tls_probe(openssl, t, a.timeout), targets))
        if a.json:
            print(json.dumps({"client": line, "results": rows}, indent=1))
            return 0
        print("TLS post-quantum check (client: %s)" % line)
        table(rows, [("STATUS", "status"), ("TARGET", "target"), ("GROUP", "group"), ("TLS", "tls"),
                     ("CERT SIGNATURE", "cert_sig"), ("NOTE", "note")])
        c = {s: sum(1 for r in rows if r["status"] == s)
             for s in ("PQ", "PQ-NOT-PREFERRED", "CLASSIC", "NO-TLS", "UNREACHABLE")}
        print("\nSummary: %d post-quantum, %d support it but prefer classic, %d classic, %d no TLS answer, "
              "%d unreachable (of %d)." % (c["PQ"], c["PQ-NOT-PREFERRED"], c["CLASSIC"], c["NO-TLS"],
                                          c["UNREACHABLE"], len(rows)))
        return 0

    if a.mode == "ssh":
        cpq = ssh_client_pq()
        with concurrent.futures.ThreadPoolExecutor(max_workers=a.jobs) as ex:
            rows = list(ex.map(lambda t: ssh_probe(t, a.timeout, cpq), targets))
        fix = ssh_fix_line(cpq)
        if a.json:
            print(json.dumps({"client_pq_methods": cpq, "client_fix": fix, "results": rows}, indent=1))
            return 0
        rc, out = run(["ssh", "-V"], 5)
        print("SSH post-quantum check (client: %s; post-quantum methods it knows: %s)"
              % ((out.strip().splitlines() or ["?"])[0], ",".join(cpq) or "none"))
        table(rows, [("STATUS", "status"), ("HOST", "target"), ("TODAY", "kex_today"),
                     ("POSSIBLE", "kex_possible"), ("SERVER", "server"), ("NOTE", "note")])
        c = {s: sum(1 for r in rows if r["status"] == s) for s in ("PQ", "CLIENT-FIX", "SERVER-FIX", "CLIENT-TOO-OLD", "UNREACHABLE")}
        print("\nSummary: %d post-quantum today, %d need only the client fix, %d need a server fix, %d unreachable (of %d)."
              % (c["PQ"], c["CLIENT-FIX"], c["SERVER-FIX"] + c["CLIENT-TOO-OLD"], c["UNREACHABLE"], len(rows)))
        if c["CLIENT-FIX"] and fix:
            print("Client fix (one line at the top of ~/.ssh/config): %s" % fix)
        return 0

    if a.mode == "server":
        with concurrent.futures.ThreadPoolExecutor(max_workers=a.jobs) as ex:
            rows = list(ex.map(lambda t: server_probe(t, a.timeout), targets))
        if a.json:
            print(json.dumps(rows, indent=1))
            return 0
        for r in rows:
            f = r["facts"]
            print("%s  %s" % (r["status"], r["target"]))
            if r["note"]:
                print("    %s" % r["note"])
            for k in ("os", "openssl", "openssh", "nginx", "caddy", "haproxy", "apache", "tls443", "docker443", "sshd_kex"):
                if f.get(k):
                    print("    %-10s %s" % (k, f[k][:150]))
            for g in r["good"]:
                print("    good: %s" % g)
            for b in r["bad"]:
                print("    fix:  %s" % b)
            for i in r["info"]:
                print("    info: %s" % i)
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
