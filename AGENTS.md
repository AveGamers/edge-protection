# AGENTS.md

edge-protection is an open-source (AGPL, Go + React) Layer-7 DDoS protection edge for game and web applications. It filters traffic with XDP, nftables and an L7 sentry, and forwards the clean remainder to your servers. The first target is Minecraft (Java and Bedrock).

## Where to start

- **Deploying it:** [`docs/deploy-guide.md`](docs/deploy-guide.md). Follow it top to bottom.
- **Reference:** [`docs/operations.md`](docs/operations.md) (firewall commit/confirm, recovery, services, tunnels, residual risks) and [`docs/security-model.md`](docs/security-model.md).
- **Changing code:** [`CONTRIBUTING.md`](CONTRIBUTING.md).

## Safety rules

- Firewall changes must be confirmed within the window (5 minutes), or they roll back. Confirm only after you checked you can still reach the node.
- Keep a way back: low DNS TTL, and be ready to point DNS at the backend again.
- Never post secrets in issues, logs or PRs: passwords, the one-time admin password, WireGuard private or preshared keys (the backend tunnel config contains them), session cookies, tokens. Redact player IPs.
- Security issues are reported privately, see [`SECURITY.md`](SECURITY.md). Never in a public issue.

## Filing issues

Use the templates under `.github/ISSUE_TEMPLATE/`:

- `bug_report`: something does not work.
- `deployment_feedback`: a doc or install step was unclear, missing or wrong.
- `feature_request`: something is missing.

Rules:

- One problem per issue.
- Give reproducible steps, expected and actual result, version (`edgectl version`), OS, and the relevant `journalctl -u <unit>` lines.
- Suggested labels: `bug`, `documentation`, `deployment`, `enhancement`.

## Code contributions

Run before you push:

```bash
make check                              # formatting, vet, tests (what CI runs)
shellcheck -S warning deploy/*.sh install.sh
cd web && npm run build                 # then commit web/dist
```

`make help` lists all targets.
