---
name: check
description: "Post-quantum readiness check of a repository and the infrastructure it runs on: code, configs, base images, live domains and APIs, SSH servers, VMs and cloud load balancers. Read-only. Writes PQ_REPORT.md with fixes in priority order. Use when the user asks whether their code, servers or cloud are quantum safe or post-quantum ready, mentions ML-KEM, PQC, the NIST post-quantum standards, harvest now decrypt later, or the 2026 US post-quantum guidance."
argument-hint: "[repo path] [domains, host:port or SSH hosts ...]"
allowed-tools: ["Read", "Glob", "Grep", "Bash(python3 ${CLAUDE_PLUGIN_ROOT}/scripts/pq_scan.py:*)", "Bash(python3 ${CLAUDE_PLUGIN_ROOT}/scripts/pq_probe.py:*)", "Bash(dig:*)", "Bash(ssh -G:*)"]
---

# Post-quantum check

You check one repository and the infrastructure it runs on. This skill changes no code, config, server or cloud resource. Its only write is `PQ_REPORT.md` at the repo root. Fixes belong to `/pq-ready:upgrade`. Everything runs from this computer: never send code, hostnames or results to an outside scanner or website.

Arguments: $ARGUMENTS

Tools (Python 3.9+, standard library only):

- Static scan: `python3 ${CLAUDE_PLUGIN_ROOT}/scripts/pq_scan.py <repo> --endpoints` (add `--json` for every location and the full endpoint lists)
- Live probes: `python3 ${CLAUDE_PLUGIN_ROOT}/scripts/pq_probe.py local|tls|ssh|server <targets>` (`--file` reads targets from a file; `tls` needs OpenSSL 3.5+, which the script finds in Homebrew and system paths)
- Fix recipes per rule id: `${CLAUDE_PLUGIN_ROOT}/reference/recipes.md` (read it to write the Fix column)

## Steps

1. **Scope.** The repo is the path in the arguments, else the current directory. Live targets are the domains, `host:port` and SSH hosts in the arguments, plus the endpoints from `--endpoints` that belong to the user:
   - "declared" and "same domain" names: the user's, probe them;
   - "cloud names" (load balancers, API gateways, app platforms): probe them when they are the user's resources;
   - "other https hosts": judge from the code which are the user's, ask if unsure;
   - "third-party services" such as api.github.com: do not probe, list them under "Outbound" only.
   Many targets are fine: the probes are light.
2. **Static scan.** Run `pq_scan.py <repo> --endpoints`. Use `--json` when the text output cuts a list. Open each flagged line in context. Drop false positives (comments, docs, dead code, vendored or generated code) and keep a one-line reason. Findings in tests, fixtures and docs carry "(test/doc)": report them only when they show how production is set up. Keep the rule id of each real finding. You may move a finding to another priority with a one-line reason, for example SIG-KEYGEN-CLASSIC goes to P1 when the key encrypts data. Multi-stage Dockerfiles: for Go, the build stage matters (the binary carries its own crypto/tls); for interpreted languages, only the final runtime stage matters.
3. **This computer.** Run `pq_probe.py local`. It finds client-side blockers, for example an SSH client that puts a classic key exchange first (macOS 26 does this through `/etc/ssh/crypto.conf`).
4. **Live TLS.** Run `pq_probe.py tls <domains and host:port>`. `X25519MLKEM768` means post-quantum. The live result is the truth for an endpoint, whatever the provider or the config file says. `UNREACHABLE` (DNS, refused, timeout) and `NO-TLS` (no TLS on that port, or a TLS alert) go to "Not checked" with the note.
5. **SSH.** Run `pq_probe.py ssh <hosts>` on the SSH hosts in scope (aliases from `~/.ssh/config` work). The probe stops before login on the target. When the alias uses a ProxyJump host, ssh logs in to the jump host as it is configured. `CLIENT-FIX` means the server is ready and only the client config must change. `SERVER-FIX` means the server must change.
6. **Servers you can log in to.** For each server behind a `CLASSIC` endpoint or a `SERVER-FIX`, run `pq_probe.py server <host>` (fixed read-only commands). It shows what ends TLS on port 443 and which OpenSSL it uses. To find the server behind a domain, compare `dig +short <domain>` with the `hostname` line of `ssh -G <alias>` for the user's SSH aliases. If no alias matches, ask the user which host serves it.
7. **Cloud (read-only).** Only when the provider CLI is installed and already logged in. Never log in for the user and never change anything. First compare the logged-in account or project (`aws sts get-caller-identity`, `gcloud config list`, `az account show`) with the one the repo deploys to (Terraform provider or backend, deploy scripts, CI files). Read cloud resources only when they match. If the repo does not show the account or project, read no cloud resources: put the cloud under "Not checked", and say in the report that the user can confirm the account and run the check again. Use the recipes below, then add each cloud endpoint to the TLS probe.
8. **Report.** Write `PQ_REPORT.md` at the repo root in the format below. Then tell the user in at most 5 lines: the counts, the first fix to make, the report path. Offer `/pq-ready:upgrade`, unless the upgrade skill called this check.

## Priorities

- **P1, fix now** (harvest now, decrypt later: traffic recorded today can be decrypted later): TLS and SSH key exchange without ML-KEM, app code that encrypts with RSA or ECDH, settings that turn post-quantum off, cloud load balancer policies without post-quantum.
- **P2, fix soon:** runtimes and images that cannot do ML-KEM (OpenSSL before 3.5, Go before 1.24 or a go.mod go line before 1.24, official Node builds before 22.20, 24.0 to 24.4, and Node 23, Debian 12, Ubuntu 25.04 or older, Alpine before 3.22, RHEL 9 family, Caddy before 2.10).
- **P3, plan:** signatures and certificates (RSA, ECDSA, Ed25519, JWT RS256 or ES256). The standards exist (ML-DSA, SLH-DSA), but most certificate authorities, browsers and libraries do not use them yet. Plan, do not rush.
- **Info:** AES-128 for data kept secret for years (prefer AES-256); old weak crypto (3DES, RC4, RSA-1024); private key files in the repository folder.

## Cloud recipes (read-only)

- **AWS:** `aws sts get-caller-identity`. Load balancers: `aws elbv2 describe-load-balancers --query "LoadBalancers[].[LoadBalancerName,DNSName,LoadBalancerArn]" --output text`, then for each ARN `aws elbv2 describe-listeners --load-balancer-arn <arn> --query "Listeners[?Protocol=='HTTPS'||Protocol=='TLS'].[Port,SslPolicy]" --output text`. Post-quantum policies: `aws elbv2 describe-ssl-policies --query "SslPolicies[?contains(Name,'PQ')].Name" --output text`. CloudFront: `aws cloudfront list-distributions --query "DistributionList.Items[].[DomainName,Aliases.Items]"`. API Gateway: `aws apigatewayv2 get-domain-names`. Repeat per region in use.
- **Google Cloud:** `gcloud config list`, `gcloud compute ssl-policies list`, `gcloud compute target-https-proxies list`, `gcloud compute forwarding-rules list`, `gcloud run services list --format="value(status.url)"`.
- **Azure:** `az account show`, `az network application-gateway list --query "[].{name:name,policy:sslPolicy}"`, `az webapp list --query "[].defaultHostName" -o tsv`.
- **Cloudflare:** proxied names get post-quantum at the Cloudflare edge. The link from Cloudflare to the origin is separate: probe the origin directly (its IP or origin host name with `host:port`).
- **Kubernetes:** `kubectl get ingress -A -o jsonpath='{range .items[*]}{range .spec.rules[*]}{.host}{"\n"}{end}{end}'` for hosts; `kubectl get configmap -A | grep -i ingress-nginx` and read `ssl-ecdh-curve` if set.
- **Any VM** (Hetzner, OVHcloud, DigitalOcean, on-premises): steps 5 and 6.

## Report format (PQ_REPORT.md)

Status words in the summary:

- Post-quantum now: `PQ`.
- Not yet: `CLASSIC`, `PQ-NOT-PREFERRED`, `CLIENT-FIX`, `SERVER-FIX`, `CLIENT-TOO-OLD`, and each real static finding.
- Not checked: `UNREACHABLE`, `NO-TLS`, `NO-LOGIN`, and targets left out of scope.

Effort: S = minutes (one setting or one line), M = hours (an upgrade, a rebuild, a proxy in front), L = a maintenance window or a migration.

```
# Post-quantum readiness report
Repository: <name> | Date: <YYYY-MM-DD> | Tool: pq-ready <version>

## Summary
| Area | Post-quantum now | Not yet | Not checked |
|---|---|---|---|
| Public endpoints (TLS) | n | n | n |
| SSH servers | n | n | n |
| Code and config (P1) | - | n | - |
| Runtimes and images (P2) | - | n | - |
| Signatures to plan (P3) | - | n | - |

## Fix now (P1)
| # | Rule | Where | Problem | Fix | Effort |
(one row per real finding or endpoint; Where = file:line, host or cloud resource)

## Fix soon (P2)
(same columns)
## Plan (P3)
(same columns)
## Migrations to plan
(added by /pq-ready:upgrade: app encryption and key changes that need a plan and a yes)
## Fixed on <YYYY-MM-DD>
(added by /pq-ready:upgrade: Rule | Where | Change | Checked with)
## This computer
(SSH client line, OpenSSL for the probes, runtimes; from pq_probe.py local)
## Info
(AES-128, weak classic crypto, key files; one line each)
## Already good
## Outbound (third-party services; their side is not yours to fix)
## How this was checked
(date, commands run, what was out of scope or unreachable, false positives dropped and why)
```

Keep the report short and concrete. Do not paste secrets, keys or tokens into it.
