---
name: upgrade
description: "Fix post-quantum findings: move TLS and SSH key exchange to hybrid ML-KEM, update runtimes and base images, and plan the move of RSA or ECDH app encryption to a hybrid KEM. Repo files are edited directly; servers, cloud resources and files outside the repo change only after the user's explicit yes for each one. Use after /pq-ready:check, or when the user asks to upgrade or migrate their encryption to post-quantum."
argument-hint: "[all | repo | infra] [P1 | P2 | rule ids]"
---

# Post-quantum upgrade

Arguments: $ARGUMENTS

## What the arguments mean

- `repo`: change only files inside the repository: code, config, Dockerfiles, version files, and infrastructure code (Terraform, CloudFormation, Helm, Kubernetes YAML). Do not apply or deploy them.
- `infra`: change only live things: servers, cloud resources, and files on this computer outside the repository (for example `~/.ssh/config`). Each one needs the user's yes.
- `all`, the default: `repo` first, then `infra`.
- `P1`, `P2` or rule ids (for example `SSH-KEX TLS-NGINX-GROUPS`): only those findings. They combine with a scope: `repo P1`.
- Applying infrastructure code (`terraform apply`, `kubectl apply`, `helm upgrade`, a deploy) is an `infra` change: it needs a yes.

## Steps

1. **Report.** Read `PQ_REPORT.md` at the repo root. If it is missing or older than today, follow the `check` skill of this plugin on the repository path first (the scope words above are not a path), and skip its final offer of `/pq-ready:upgrade`.
2. **Recipes.** Read `${CLAUDE_PLUGIN_ROOT}/reference/recipes.md`. Use the recipe for each finding's rule id or probe status.
3. **Versions.** Before you write an algorithm name into a file, find the version of the software that reads that file:
   - on a machine you can reach, run it: `openssl version`, `nginx -V`, `ssh -Q kex`, `node -p process.versions.openssl`, `go version`;
   - for a repo file, read it from the repo: Dockerfile base image, go.mod, `.nvmrc`, package.json `engines`, Helm values, image tags. A major version alone (`24` in `.nvmrc`, `node:24`) does not prove the minor version: treat it as unknown;
   - version unknown: use the recipe's "version unknown" path. TLS: delete the line that limits the groups. SSH: use a removal list (`KexAlgorithms -...`, OpenSSH 7.5+); for a client file in the repo, follow the recipe "Client config in a repository";
   - version known but too old (for example OpenSSL 3.0, Node 22.12, Go 1.23): do not add the name. Use the same path, or upgrade the runtime first (P2) and add the name after the upgrade.
   Never add a name that the software does not know: OpenSSL 3.0 rejects `X25519MLKEM768`, also with a `?` prefix, and nginx then fails to start; `ssh` and `sshd` reject an unknown name in a plain, `+` or `^` list.
4. **Repo changes (small edits).** One finding per change, explained in one line. Then run what the repo has: build, lint and tests, plus config checks for the edited files when the tool is installed (`sshd -t -f <file>`, `caddy validate --config <file>`, `terraform validate`, `gofmt -l`, `node --check`). Write down each check you could not run.
5. **Migrations (no edits in this run).** APP-RSA-ENCRYPT, APP-ECDH, APP-JWE-CLASSIC and KEY-PRIVATE-IN-REPO change key types, data formats or secrets that other systems use. Do not edit them. For each one, write a short plan in `PQ_REPORT.md` under "Migrations to plan": the library, the key change, how old data stays readable, and who else must change. Ask the user before you start one. P3 signature items: no change unless the user asks.
6. **Infra changes (each one needs a yes).** For each server, cloud resource or file outside the repo, show the exact change and ask the user for a yes for that one item. Then:
   - back up: `cp <file> <file>.bak-pq-<YYYYMMDD>` (for a cloud resource, note the current value);
   - apply the change;
   - test the config: `nginx -t`, `sshd -t`, `caddy validate`, `haproxy -c -f <file>`, `apachectl configtest`; for an SSH client file, `ssh -G <host>` and `ssh -v <host> true`;
   - reload the service (do not restart it);
   - probe again with `pq_probe.py tls`, `ssh` or `server`;
   - if the test or the probe fails, restore the backup and reload.
   For cloud resources, prefer the change in the infrastructure code (the `repo` scope), then ask before you apply it. A direct CLI change, for example `aws elbv2 modify-listener`, also needs a yes.
7. **After the fixes.** Repo: run `pq_scan.py` again. Infra: run the probes again. In `PQ_REPORT.md`, add a section "Fixed on <YYYY-MM-DD>" (Rule | Where | Change | Checked with) and keep the other sections current. Tell the user in at most 5 lines: what changed, how it was checked, what is left, and what needs their yes.

## Hard rules

- Never write an algorithm name that the software on that machine does not know (step 3).
- Never weaken another setting. Deleting a line that limits SSH methods brings back the defaults, and on OpenSSH 9.x that turns finite-field DH back on in sshd. Use the removal list from the recipes: it keeps the classic methods of the old list that are still in the OpenSSH defaults (the recipe names the exceptions).
- Post-quantum goes first, and the classic methods stay after it, so older clients still connect.
- SSH server changes: keep the current session open, run `sshd -t`, reload (do not restart), and open a second session to test before you close the first.
- Do not touch signatures, certificates or code signing unless the user asks. They are P3.
- Never print, copy or commit secrets.
