---
name: upgrade
description: "Fix post-quantum findings: move TLS and SSH key exchange to hybrid ML-KEM, update runtimes and base images, and replace RSA or ECDH app encryption with a hybrid KEM. Repo files are edited directly; servers and cloud resources change only after the user's explicit yes for each one. Use after /pq-ready:check, or when the user asks to upgrade or migrate their encryption to post-quantum."
argument-hint: "[all | P1 | P2 | rule ids | repo | infra]"
---

# Post-quantum upgrade

Arguments: $ARGUMENTS (default: every P1 finding, then P2)

## Steps

1. Read `PQ_REPORT.md` at the repo root. If it is missing or older than today, run the `check` skill of this plugin first.
2. Read `${CLAUDE_PLUGIN_ROOT}/reference/recipes.md` and follow the recipe for each finding's rule id or infrastructure case.
3. **Repo changes.** Edit the files directly, one finding per change. Keep each change small and explain it in one line. Then run the project's own build, lint or tests if they exist.
4. **Server changes.** For each server: show the exact change and ask the user for a yes for that server. Then back up the file (`cp <file> <file>.bak-pq-<date>`), apply the change, test the config (`nginx -t`, `sshd -t`, `caddy validate`, `haproxy -c -f <file>`, `apachectl configtest`), reload the service, and probe again with `pq_probe.py`. If the test or the probe fails, restore the backup and reload.
5. **Cloud changes.** Prefer a change to the infrastructure code in the repo (Terraform, CloudFormation, Pulumi, Helm) over a direct CLI change, so the fix does not drift away. A direct CLI change needs the user's yes for that resource.
6. **After the fixes.** Probe again, update `PQ_REPORT.md` (move fixed items to "Fixed on <date>"), and tell the user what changed, what is left, and what needs them.

## Hard rules

- Never list an algorithm that the installed software does not know. Check `ssh -Q kex` on the machine that reads the file. For TLS, check that the OpenSSL, Go, Node or proxy version supports X25519MLKEM768. An unknown name can stop sshd or nginx from starting.
- SSH server changes: keep the current session open, run `sshd -t`, reload (do not restart), and open a second session to test before you close the first.
- Put post-quantum first and keep the classic methods after it (hybrid first, classic fallback), so older clients still connect.
- Do not touch signatures, certificates or code signing unless the user asks. They are P3.
- Never print, copy or commit secrets. Never weaken another security setting to make a change work.
