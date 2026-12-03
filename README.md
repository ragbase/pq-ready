# PQ Ready: post-quantum check and upgrade for Claude Code

**Find every place where your code, servers and cloud still use encryption that is not post-quantum, then fix it with Claude.**

On 2 December 2026 the US government (ONCD, NSA and CISA) asked organizations to move to the NIST post-quantum standards as fast as possible, and Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI and Oracle backed the call in a joint statement. PQ Ready turns that call into a concrete list for your own repository and infrastructure, and then makes the changes.

It checks three layers in one pass:

- **Code and config:** TLS and SSH settings, app code that encrypts with RSA or ECDH, runtimes and base images that cannot do ML-KEM.
- **Live endpoints:** a real TLS handshake with each domain, and a real SSH handshake with each server (no login).
- **Servers and cloud:** what terminates TLS on each VM and which OpenSSL it runs on, plus load balancer policies on AWS, Google Cloud and Azure (read-only CLI).

## Install

In Claude Code:

```
/plugin marketplace add ragbase/pq-ready
/plugin install pq-ready@pq-ready
```

## Use

```
/pq-ready:check
/pq-ready:check example.com api.example.com:8443 prod-web-1
/pq-ready:upgrade
/pq-ready:upgrade repo P1
```

- `check` changes nothing. It writes `PQ_REPORT.md` with the findings in priority order.
- `upgrade` edits files in the repository (`repo`). It changes a server, a cloud resource or a file outside the repository such as `~/.ssh/config` (`infra`) only after your yes for that one, with a backup, a config test and a probe after the change.
- When it cannot see the version of the software that reads a file, `upgrade` takes the safe path: it never writes an algorithm name that an old version would reject.
- App encryption (RSA or ECDH in your code) is a migration: `upgrade` writes a plan and asks before it starts.

You can also just ask: "Is this repo post-quantum ready?"

## What it finds

| Priority | What | Examples |
|---|---|---|
| **P1, fix now** | Key exchange that is not post-quantum. Traffic recorded today can be decrypted later ("harvest now, decrypt later"). | nginx, Apache, HAProxy, Caddy, Traefik, Envoy group lists; Go, Node, Python, Java, Rust TLS settings; SSH `KexAlgorithms`; RSA-OAEP and ECDH in app code; AWS load balancer policies without PQ; live endpoints that negotiate X25519 only |
| **P2, fix soon** | Runtimes that cannot do ML-KEM | OpenSSL before 3.5, Go before 1.24 (and go.mod `go` lines before 1.24), official Node builds before 22.20 (and 24.0 to 24.4), Debian 12, Ubuntu 25.04 or older, Alpine before 3.22, Caddy before 2.10 |
| **P3, plan** | Classic signatures and certificates | RSA, ECDSA and Ed25519 keys, JWT RS256 and ES256, certificate key algorithms |
| **Info** | Not quantum, but worth a look | AES-128 for long-lived data, 3DES, RC4, RSA-1024, private key files in the repo |

## Questions

### Is my website post-quantum?

PQ Ready opens a real TLS 1.3 handshake and reads the negotiated group. `X25519MLKEM768` means yes. It also tells you when a server supports ML-KEM but prefers a classic group, and what to change.

```
$ python3 scripts/pq_probe.py tls example.com
STATUS   TARGET           GROUP           TLS      CERT SIGNATURE          NOTE
PQ       example.com:443  X25519MLKEM768  TLSv1.3  ecdsa_secp256r1_sha256
```

### Is my SSH post-quantum?

Often not, even with modern software. On macOS 26 (tested on 26.5), `/etc/ssh/crypto.conf` puts `ecdh-sha2-nistp256` first. So a Mac with OpenSSH 10.2 connects with a classic key exchange to every server, even to servers that support post-quantum. PQ Ready compares the key exchange you get today with the one the server accepts when post-quantum goes first, and tells you if the fix is one line on your side or a change on the server:

```
$ python3 scripts/pq_probe.py ssh prod-web-1
STATUS      HOST        TODAY               POSSIBLE                            SERVER
CLIENT-FIX  prod-web-1  ecdh-sha2-nistp256  sntrup761x25519-sha512@openssh.com  OpenSSH_9.2p1
Client fix (one line at the top of ~/.ssh/config): KexAlgorithms ^mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com
```

### What do I fix first?

Key exchange (P1): it protects data in transit against attackers who record it now. It is usually a software update or one setting, and your certificates stay the same. Signatures (P3) can wait until certificate authorities and libraries support ML-DSA.

### Does it change my servers or send my code anywhere?

No. Every check runs on your computer. Nothing goes to a third-party scanner. `check` only reads. `upgrade` asks before each server or cloud change and keeps a backup.

### What do I need?

Claude Code and Python 3.9+. The TLS probe needs OpenSSL 3.5 or later on your computer (macOS: `brew install openssl@3`; the script finds it). Cloud checks use the `aws`, `gcloud`, `az` or `kubectl` CLI only when it is already installed and logged in.

## Use the scripts without Claude

Both scripts use only the Python standard library:

```
python3 scripts/pq_scan.py /path/to/repo --endpoints   # static scan (add --json)
python3 scripts/pq_probe.py local                      # this computer (SSH client, OpenSSL, runtimes)
python3 scripts/pq_probe.py tls example.com            # live TLS
python3 scripts/pq_probe.py ssh my-server              # live SSH, no login
python3 scripts/pq_probe.py server my-server           # read-only facts over SSH
```

Tests: `python3 -m unittest discover -s tests`

## About

Made by [RAGbase](https://ragbase.ai). Free and open source under the MIT licence. Issues and pull requests are welcome.
