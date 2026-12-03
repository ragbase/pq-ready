# pq-ready fix recipes

Rule ids come from `pq_scan.py`. Infrastructure cases come from `pq_probe.py`. "PQ" means post-quantum. The goal everywhere is a **hybrid** key exchange: a classic method and ML-KEM together (for example X25519MLKEM768), so the link stays safe if either one breaks.

## Key exchange in TLS (P1)

The live probe is the truth. A config line can only allow ML-KEM; the library under it must support it:

| Component | ML-KEM by default from | Check |
|---|---|---|
| OpenSSL | 3.5 | `openssl version` |
| Go `crypto/tls` | Go 1.24, with `go 1.24`+ in go.mod | `go version`, go.mod |
| Caddy | 2.10 | `caddy version` |
| nginx, Apache, HAProxy, Python, Ruby, PHP | the OpenSSL they run on (3.5+) | `nginx -V`, `haproxy -vv` |
| Node.js | the OpenSSL it runs on (3.5+) | `node -p process.versions.openssl` |
| Browsers (Chrome, Edge, Firefox, Safari) | already on | nothing to do |

- **TLS-NGINX-GROUPS:** `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;` Without the line, nginx on OpenSSL 3.5+ already offers ML-KEM. Test with `nginx -t`, then `systemctl reload nginx`.
- **nginx on OpenSSL before 3.5** (probe says CLASSIC, `pq_probe.py server` says "nginx uses OpenSSL 3.0"): choose one.
  1. Put a PQ-capable proxy on port 443 in front (Caddy 2.10+ is the quickest), and move nginx to a local port.
  2. Upgrade the OS to one with OpenSSL 3.5+ (Debian 13, Ubuntu 25.10 or 26.04, RHEL 10, Alpine 3.22+). Plan a maintenance window.
- **TLS-K8S-NGINX-GROUPS:** set `ssl-ecdh-curve: "X25519MLKEM768:X25519:prime256v1"` in the ingress-nginx ConfigMap, on a controller image built with OpenSSL 3.5+ (`kubectl exec <pod> -- nginx -V`).
- **TLS-APACHE-GROUPS:** `SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1`, then `apachectl configtest`.
- **TLS-HAPROXY-GROUPS:** `ssl-default-bind-curves X25519MLKEM768:X25519:P-256` in `global`, on HAProxy built with OpenSSL 3.5+ (`haproxy -vv`), then `haproxy -c -f <file>`.
- **TLS-CADDY-GROUPS:** remove the `curves` line, or put `x25519mlkem768` first. Caddy 2.10+ does the rest. `caddy validate`, then reload.
- **TLS-TRAEFIK-GROUPS / TLS-ENVOY-GROUPS:** put `X25519MLKEM768` first in the list, or remove the list, on a build that supports it.
- **TLS-OPENSSL-CNF-GROUPS:** `Groups = X25519MLKEM768:X25519:prime256v1` (OpenSSL 3.5+).
- **TLS-GO-GROUPS:** remove `CurvePreferences`, or put `tls.X25519MLKEM768` first.
- **TLS-GODEBUG-OFF:** remove `tlsmlkem=0` or `tlskyber=0` from the environment, Dockerfile or `//go:debug` lines.
- **TLS-NODE-GROUPS:** `ecdhCurve: 'X25519MLKEM768:X25519:P-256'` on a Node that runs OpenSSL 3.5+, or remove the option.
- **TLS-PY-GROUPS:** remove `set_ecdh_curve()`. Python on OpenSSL 3.5+ offers ML-KEM by default.
- **TLS-JAVA-GROUPS:** put `X25519MLKEM768` first in `jdk.tls.namedGroups` only if your JDK lists it as supported; else remove the setting and plan a JDK upgrade.
- **TLS-RUSTLS-GROUPS:** use the provider's default groups (recent rustls with aws-lc-rs includes X25519MLKEM768), or add it first.
- **TLS-KYBER-DRAFT:** replace `X25519Kyber768Draft00` with `X25519MLKEM768`. The draft is obsolete.
- **PQ-NOT-PREFERRED** (probe): the server knows ML-KEM but picks a classic group. Put `X25519MLKEM768` first in its group list.
- **TLS 1.2 only** (probe): enable TLS 1.3. Post-quantum key exchange needs TLS 1.3.

## Cloud (P1)

- **IAC-AWS-LB-POLICY / AWS load balancers:** list the post-quantum policies with `aws elbv2 describe-ssl-policies --query "SslPolicies[?contains(Name,'PQ')].Name" --output text`, pick the one closest to the current policy (same TLS versions), and set it in the infrastructure code (`ssl_policy` in Terraform, `SslPolicy` in CloudFormation). Direct change only with the user's yes: `aws elbv2 modify-listener --listener-arn <arn> --ssl-policy <policy>`. Probe again.
- **CloudFront, Google Cloud, Azure, Cloudflare:** probe the endpoint. If it is CLASSIC, look up the provider's current post-quantum setting for that service (TLS policy, SSL policy or zone setting), change it in the infrastructure code, and probe again.
- **Cloudflare to origin:** the edge already does post-quantum; the origin link uses the origin's own TLS stack. Fix the origin like any server.

## SSH (P1)

- **Client (SSH-KEX in a client config, or `pq_probe.py local` / `ssh` says CLIENT-FIX):** add one line at the top of `~/.ssh/config` (before any `Host` block). Build it only from names that `ssh -Q kex` prints:
  `KexAlgorithms ^mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com`
  The `^` puts them first and keeps the defaults after them, so servers without post-quantum still connect. Your file wins over system files, including the macOS `/etc/ssh/crypto.conf`, which puts `ecdh-sha2-nistp256` first. Check: `ssh -v <host> true 2>&1 | grep "kex: algorithm"`.
- **Server (SERVER-FIX):** OpenSSH 9.0+ offers `sntrup761x25519-sha512@openssh.com` by default, 9.9+ adds `mlkem768x25519-sha256`, 10.0+ prefers it. If `sshd -T | grep kexalgorithms` shows no post-quantum name, remove the `KexAlgorithms` line from `sshd_config` (and from files in `sshd_config.d/`) or prepend the names that `ssh -Q kex` lists on that server. Then `sshd -t`, reload, and test from a second session before you close the first. If OpenSSH is older than 9.0, upgrade the package or the OS.

## App encryption (P1)

- **APP-RSA-ENCRYPT / APP-ECDH:** data or keys encrypted with RSA, ECDH or X25519 can be recorded now and decrypted later. Move to a hybrid KEM: derive the symmetric key from both an X25519 and an ML-KEM-768 shared secret (the X-Wing construction does this), then keep AES-256-GCM or ChaCha20-Poly1305 for the data. Use a vetted library, never your own code:
  - Go: `crypto/mlkem` (Go 1.24+) with `crypto/ecdh`, or `github.com/cloudflare/circl` (X-Wing).
  - Java: `KEM.getInstance("ML-KEM")` (JDK 24+), or Bouncy Castle.
  - Rust: `aws-lc-rs` or the RustCrypto `ml-kem` crate.
  - Python: `liboqs-python` (Open Quantum Safe), or `cryptography` if your installed version documents ML-KEM.
  - Node.js: the built-in ML-KEM functions of Node builds on OpenSSL 3.5+ (check your version's `crypto` docs), or `@noble/post-quantum`.
  - C and C++: OpenSSL 3.5+ (`EVP_PKEY` "ML-KEM-768"), or liboqs.
  - Files and backups: age versions with post-quantum recipients, or GnuPG 2.5+ with ML-KEM keys.
  Plan the change: old data stays readable with the old key; new data uses the hybrid key; re-encrypt long-lived data.
- **APP-JWE-CLASSIC (P2):** keep encrypted tokens short-lived; move to an ML-KEM JWE algorithm when your JOSE library supports it.
- **KEY-PRIVATE-IN-REPO:** remove the key from the repository and from its history, then rotate it.

## Runtimes and images (P2)

- **RT-DOCKER-BASE:** move to a base with OpenSSL 3.5+ (Debian 13 trixie, Ubuntu 25.10 or 26.04, Alpine 3.22+, RHEL 10), `golang:1.24`+, `caddy:2.10`+, or a Node image whose `node -p process.versions.openssl` prints 3.5+. Rebuild and run the tests.
- **RT-GO-VERSION:** set `go 1.24` (or later) in go.mod. Below 1.24 the go line keeps ML-KEM off by default even with a new toolchain. If you cannot raise it, add `godebug tlsmlkem=1` to go.mod.
- **RT-NODE-VERSION:** move `.nvmrc` / `.node-version` to a release that runs OpenSSL 3.5+.

## Signatures (P3: plan, no change now)

- **SIG-JWT-CLASSIC, SIG-KEYGEN-CLASSIC, SIG-CERT-CLASSIC:** a forged signature needs a quantum computer at attack time, so signatures are less urgent than key exchange. Make a list of where each key type is used, keep keys short-lived, and move to ML-DSA (or SLH-DSA) when your certificate authority, JOSE library and peers support it. Code signing (Apple, Microsoft, Android) follows the platform owners.

## Info

- **SYM-AES128:** AES-128 is still fine for TLS sessions. For data that must stay secret for years, use AES-256-GCM.
- **WEAK-CLASSIC:** replace 3DES, RC4 and RSA-1024 now. They are weak even without quantum computers.
