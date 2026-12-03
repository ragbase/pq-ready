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
| Node.js official builds | 22.20, 24.5, 25 and 26 (they bundle OpenSSL 3.5+); distro packages use the system OpenSSL | `node -p process.versions.openssl` |
| Browsers (Chrome, Edge, Firefox, Safari) | already on | nothing to do |

**Version unknown?** If you cannot check the version on the machine that reads the file, delete a line that only limits TLS groups. On OpenSSL 3.5+ the defaults include X25519MLKEM768. On older OpenSSL the server still starts and stays classic until the runtime upgrade (P2). Do not write `X25519MLKEM768` for an unknown version: OpenSSL 3.0 rejects it, also with a `?` prefix, and nginx, Apache or HAProxy then fail to start. Deleting the line also allows OpenSSL's other default groups (X448, P-384, P-521, FFDHE); all are sound classic groups. Say so in the report.

**Version known but too old?** Do not add the name. Use the "version unknown" path, or upgrade the runtime first (P2) and add the name after the upgrade.

**Only a major version?** `24` in `.nvmrc`, `node:24` or `golang:1` does not prove the minor version. Treat it as unknown.

- **TLS-NGINX-GROUPS:** OpenSSL 3.5+ confirmed: `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;`. Version unknown: delete the line. Test with `nginx -t`, then `systemctl reload nginx`.
- **nginx on OpenSSL before 3.5** (probe says CLASSIC, `pq_probe.py server` says "nginx uses OpenSSL 3.0"): choose one.
  1. Put a PQ-capable proxy on port 443 in front (Caddy 2.10+ is the quickest), and move nginx to a local port.
  2. Upgrade the OS to one with OpenSSL 3.5+ (Debian 13, Ubuntu 25.10 or 26.04, RHEL 10, Alpine 3.22+). Plan a maintenance window.
- **TLS-K8S-NGINX-GROUPS:** controller on OpenSSL 3.5+ (`kubectl exec <controller pod> -- nginx -V`): `ssl-ecdh-curve: "X25519MLKEM768:X25519:prime256v1"` in the ingress-nginx ConfigMap. Version unknown: remove the `ssl-ecdh-curve` key. If it was the only key, leave `data: {}`.
- **TLS-APACHE-GROUPS:** OpenSSL 3.5+: `SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1`. Version unknown: delete the line. Then `apachectl configtest`.
- **TLS-HAPROXY-GROUPS:** `haproxy -vv` shows OpenSSL 3.5+: `ssl-default-bind-curves X25519MLKEM768:X25519:P-256` in `global`. Version unknown: delete the line. Then `haproxy -c -f <file>`.
- **TLS-CADDY-GROUPS:** remove the `curves` line. If the `tls { }` block is then empty, remove the whole block: Caddy rejects an empty `tls` block. Caddy 2.10+ then uses X25519MLKEM768 by default. On a known Caddy 2.10+ you can instead put `x25519mlkem768` first. `caddy validate`, then reload.
- **TLS-TRAEFIK-GROUPS / TLS-ENVOY-GROUPS:** remove the list, or put `X25519MLKEM768` first on a build that supports it.
- **TLS-OPENSSL-CNF-GROUPS:** `Groups = X25519MLKEM768:X25519:prime256v1` (OpenSSL 3.5+ only; else delete the line).
- **TLS-GO-GROUPS:** remove `CurvePreferences` (ML-KEM then needs a Go 1.24+ toolchain and `go 1.24`+ in go.mod, see RT-GO-VERSION), or put `tls.X25519MLKEM768` first (the constant exists from Go 1.24, so an older Go fails to build instead of failing silently).
- **TLS-GODEBUG-OFF:** remove `tlsmlkem=0` or `tlskyber=0` from the environment, Dockerfile or `//go:debug` lines.
- **TLS-NODE-GROUPS:** Node 22.20+, 24.5+ or 26 (official builds): `ecdhCurve: 'X25519MLKEM768:X25519:P-256'`. Version unknown, or only a major version known: remove the option.
- **TLS-PY-GROUPS:** remove `set_ecdh_curve()`. Python on OpenSSL 3.5+ offers ML-KEM by default.
- **TLS-JAVA-GROUPS:** put `X25519MLKEM768` first in `jdk.tls.namedGroups` only if your JDK lists it as supported; else remove the setting and plan a JDK upgrade.
- **TLS-RUSTLS-GROUPS:** use the provider's default groups (recent rustls with aws-lc-rs includes X25519MLKEM768), or add it first.
- **TLS-KYBER-DRAFT:** replace `X25519Kyber768Draft00` with `X25519MLKEM768`. The draft is obsolete.
- **PQ-NOT-PREFERRED** (probe): the server knows ML-KEM but picks a classic group. Put `X25519MLKEM768` first in its group list.
- **TLS 1.2 only** (probe): enable TLS 1.3. Post-quantum key exchange needs TLS 1.3.

## Cloud (P1)

- **IAC-AWS-LB-POLICY / AWS load balancers:** keep the same lowest TLS version and the same variant, and take the PQ policy of that family. The scanner prints the exact name. AWS list on 3 Dec 2026 (Application and Network Load Balancers):

  | Current policy | Post-quantum policy |
  |---|---|
  | `ELBSecurityPolicy-TLS13-1-2-2021-06`, `ELBSecurityPolicy-TLS-1-2-2017-01`, `ELBSecurityPolicy-TLS-1-2-Ext-2018-06`, `ELBSecurityPolicy-FS-1-2-2019-08` | `ELBSecurityPolicy-TLS13-1-2-PQ-2025-09` |
  | `ELBSecurityPolicy-TLS13-1-2-Res-2021-06`, `ELBSecurityPolicy-FS-1-2-Res-2020-10` | `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09` |
  | `ELBSecurityPolicy-TLS13-1-2-Ext1-2021-06` / `-Ext2-2021-06` | `ELBSecurityPolicy-TLS13-1-2-Ext1-PQ-2025-09` / `-Ext2-PQ-2025-09` |
  | `ELBSecurityPolicy-TLS13-1-3-2021-06` | `ELBSecurityPolicy-TLS13-1-3-PQ-2025-09` |
  | `ELBSecurityPolicy-2016-08` (the old default), `ELBSecurityPolicy-TLS13-1-0-2021-06`, other TLS 1.0 policies | `ELBSecurityPolicy-TLS13-1-0-PQ-2025-09` |
  | TLS 1.1 policies | `ELBSecurityPolicy-TLS13-1-2-PQ-2025-09` (drops TLS 1.1 clients), or `-TLS13-1-0-PQ-2025-09` to keep them |
  | `...-FIPS-2023-04` policies | the same name with `-FIPS-PQ-2025-09` |

  CNSA 2.0 policies (`...-CNSA2-...-FIPS-PQ-2026-07`) exist for Application Load Balancers that need them. Confirm with `aws elbv2 describe-ssl-policies --query "SslPolicies[?contains(Name,'PQ')].Name" --output text` when the AWS CLI is available. Set it in the infrastructure code (`ssl_policy` in Terraform, `SslPolicy` in CloudFormation). Direct change only with the user's yes: `aws elbv2 modify-listener --listener-arn <arn> --ssl-policy <policy>`. Probe again.
- **CloudFront, Google Cloud, Azure, Cloudflare:** probe the endpoint. If it is CLASSIC, look up the provider's current post-quantum setting for that service (TLS policy, SSL policy or zone setting), change it in the infrastructure code, and probe again.
- **Cloudflare to origin:** the edge already does post-quantum; the origin link uses the origin's own TLS stack. Fix the origin like any server.

## SSH (P1)

OpenSSH list prefixes, by first version: `+` (add at the end) 7.0, `-` (remove) 7.5, `^` (put first) 8.1. `ssh` and `sshd` refuse the whole file when a plain, `+` or `^` list has a name they do not know. They do not check the names in a `-` list, so a removal list is the safe form when the version is unknown.

- **Client on a machine you know** (`pq_probe.py local` or `ssh` says CLIENT-FIX): add one line at the top of `~/.ssh/config` (before any `Host` block). Build it only from names that `ssh -Q kex` prints on that machine. OpenSSH 9.9+ knows both names:
  `KexAlgorithms ^mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com`
  On OpenSSH 9.0 to 9.8, use `KexAlgorithms ^sntrup761x25519-sha512@openssh.com`. `pq_probe.py` prints the right line for the machine. The `^` puts them first and keeps the defaults after them, so servers without post-quantum still connect. Your file wins over system files, including the macOS `/etc/ssh/crypto.conf`, which puts `ecdh-sha2-nistp256` first. Check: `ssh -v <host> true 2>&1 | grep "kex: algorithm"`. `~/.ssh/config` is outside the repo: the upgrade skill asks before it changes it and keeps a backup.
- **Client config in a repository** (SSH-KEX in a client file that machines with different OpenSSH versions read): do not write post-quantum names in it.
  - A line that puts a classic method first (`^...`): delete it. If the file must win over a system default such as the macOS one, use `KexAlgorithms -diffie-hellman-group1-sha1` instead. That method is not in the defaults, so the line only makes the client use its built-in defaults (post-quantum first on OpenSSH 9.0+). OpenSSH 7.5+ accepts it.
  - An explicit list: replace it with the removal list that the scanner prints, as for a server (next item). It keeps the classic methods of the old list and lets the defaults put post-quantum first.
- **Server (SERVER-FIX, or SSH-KEX in sshd_config):** OpenSSH 9.0+ offers `sntrup761x25519-sha512@openssh.com` by default, 9.9+ adds `mlkem768x25519-sha256`, 10.0+ prefers it. If `sshd -T | grep kexalgorithms` shows no post-quantum name, an explicit `KexAlgorithms` list in `sshd_config` (or in `sshd_config.d/`) is in the way.
  - Do not just delete the line: the defaults come back, and on OpenSSH 9.x they include finite-field DH (`diffie-hellman-*`), which the old list may have excluded on purpose.
  - Version unknown (for example a file in a repo): replace the list with a removal list that removes the classic methods the old list did not allow. Example: `KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256` becomes `KexAlgorithms -diffie-hellman-*,ecdh-sha2-nistp384,ecdh-sha2-nistp521`. The scanner prints the exact line. It needs OpenSSH 7.5 (March 2017) or later: 7.4 and older (for example RHEL 7 and Debian 9) reject it, so run `sshd -t` before the reload. The defaults keep their order, so OpenSSH 9.0+ puts post-quantum first. The classic methods of the old list stay. `curve25519-sha256@libssh.org` also stays when the old list had `curve25519-sha256`: it is the same method under its old name.
  - A removal list cannot add back a method that is not in the defaults: `diffie-hellman-group14-sha1` (out of the defaults since OpenSSH 8.2), `diffie-hellman-group-exchange-sha1` and `diffie-hellman-group1-sha1`. If the old list has one of them and old clients still need it, use the version-known path. The scanner warns about this case.
  - Version known: put the post-quantum names that `ssh -Q kex` lists on that server at the head of the old list.
  Then `sshd -t`, reload, and test from a second session before you close the first. If OpenSSH is older than 9.0, upgrade the package or the OS.

## App encryption (P1, migration)

These change key types and data formats that other systems read, so they are migrations, not small edits. The upgrade skill writes a plan in `PQ_REPORT.md` and asks before it starts one.

- **APP-RSA-ENCRYPT / APP-ECDH:** data or keys encrypted with RSA, ECDH or X25519 can be recorded now and decrypted later. Move to a hybrid KEM that combines X25519 and ML-KEM-768 (the X-Wing construction does this), then keep AES-256-GCM or ChaCha20-Poly1305 for the data. Use a vetted library that does the whole hybrid construction; do not combine the two secrets with your own code:
  - Go: `github.com/cloudflare/circl/kem/xwing` (X-Wing).
  - Java: `KEM.getInstance("ML-KEM")` (JDK 24+) inside a vetted hybrid scheme, or Bouncy Castle.
  - Rust: `aws-lc-rs`, or the RustCrypto `x-wing` and `ml-kem` crates.
  - Python: `liboqs-python` (Open Quantum Safe), or `cryptography` if your installed version documents ML-KEM.
  - Node.js: `@noble/post-quantum` (it includes X-Wing), or the built-in ML-KEM of Node builds on OpenSSL 3.5+ (check your version's `crypto` docs).
  - C and C++: OpenSSL 3.5+ (`EVP_PKEY` "ML-KEM-768", hybrid groups in TLS), or liboqs.
  - Files and backups: age versions with post-quantum recipients, or GnuPG 2.5+ with ML-KEM keys.
  Plan: old data stays readable with the old key; new data uses the hybrid key; re-encrypt long-lived data; every peer that decrypts must move at the same time.
- **APP-JWE-CLASSIC (P2):** keep encrypted tokens short-lived; move to an ML-KEM JWE algorithm when your JOSE library supports it.
- **KEY-PRIVATE-IN-REPO:** if git tracks the file, remove it from the repository and from its history, then rotate the key. If git does not track it, add it to `.gitignore` or move it out.

## Runtimes and images (P2)

- **RT-DOCKER-BASE:** move to a base with OpenSSL 3.5+ (Debian 13 trixie, Ubuntu 25.10 or 26.04, Alpine 3.22+, RHEL 10), a supported `golang` image (1.26 or 1.27 in Dec 2026; ML-KEM needs 1.24+), `caddy:2.10`+, or `node:22` (22.20+), `node:24` (24.5+) or `node:26`. Multi-stage builds: a Go or Caddy build stage matters, because the binary carries its own TLS code; for other languages only the final stage ships. Rebuild and run the tests.
- **RT-GO-VERSION:** set `go 1.24` (or later) in go.mod. Below 1.24 the go line keeps ML-KEM off by default, even with a new toolchain. A `go 1.24` line needs a Go 1.24+ toolchain. Go downloads one by itself, except with `GOTOOLCHAIN=local`, which the official `golang` images set. So move the Go version of CI and of the Dockerfiles to 1.24+ in the same change. If you cannot raise the go line, add `godebug tlsmlkem=1` to go.mod. It also needs a Go 1.24+ toolchain wherever the module builds: Go 1.22 and older cannot read a `godebug` line, and Go 1.23 does not know `tlsmlkem`.
- **RT-NODE-VERSION:** move `.nvmrc`, `.node-version` or `.tool-versions` to 22.20+, 24.5+ or 26 (official builds bundle OpenSSL 3.5). Node 18 to 21 and 23 never had it. Write the full version when you add an ML-KEM name in the code: a bare `24` does not prove 24.5+.

## Signatures (P3: plan, no change now)

- **SIG-JWT-CLASSIC, SIG-KEYGEN-CLASSIC, SIG-CERT-CLASSIC:** a forged signature needs a quantum computer at attack time, so signatures are less urgent than key exchange. Make a list of where each key type is used, keep keys short-lived, and move to ML-DSA (or SLH-DSA) when your certificate authority, JOSE library and peers support it. Code signing (Apple, Microsoft, Android) follows the platform owners.

## Info

- **SYM-AES128:** AES-128 is still fine for TLS sessions. For data that must stay secret for years, use AES-256-GCM.
- **WEAK-CLASSIC:** replace 3DES, RC4 and RSA-1024 now. They are weak even without quantum computers.
