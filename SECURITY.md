# Security policy

## Supported versions

Maintainers provide security fixes on a best-effort basis for the `0.1.0` release line and `main`.

| Version | Security support |
| :--- | :--- |
| `0.1.0` / `main` | Best-effort fixes on `main` |

## Report a vulnerability

Report suspected vulnerabilities through [GitHub Private Vulnerability Reporting](https://github.com/dipakrathod-tech/Certguard/security/advisories/new) only. Do not open a public issue, pull request, or discussion for a security report.

Include these details in your report:

- Affected commit SHA or version.
- Component name and file path.
- Steps to reproduce the issue or a minimal proof of concept.
- Expected impact, such as key disclosure, authentication bypass, or command execution.
- A suggested fix if you have one.

Do not include live private keys, ACME account keys, Cloudflare API tokens, or agent join tokens in a report.

## Response expectations

Maintainers support this project on a best-effort basis. There is no guaranteed response time, service-level agreement, or bug bounty. Fixes land on `main` after review. Coordination takes place inside the private GitHub security advisory.

## Security boundaries in `v0.1.0`

Deploy Certguard within these boundaries:

- **Single-token dashboard authentication.** Dashboard and provider API routes require an operator session when `CERTGUARD_ADMIN_TOKEN` is set. Startup refuses to bind an unauthenticated controller to a non-loopback host unless you set `CERTGUARD_ALLOW_UNAUTHENTICATED_DASHBOARD=1` behind an authenticated reverse proxy. Sessions use an opaque `__Host-certguard_session` cookie (`HttpOnly`, `Secure`, `SameSite=Strict`, `Path=/`, no `Domain`) backed by in-memory SHA-256 hashes (max 64 sessions, lost on restart). Multi-user RBAC, OIDC, and login rate limiting are not included in `v0.1.0`.
- **Separate master key storage.** `SecretBox` encrypts Cloudflare API tokens, failure webhook URLs, the agent CA private key envelope, and the ACME account key envelope (`acme-account.key.enc`) with `CERTGUARD_MASTER_KEY`. Store `CERTGUARD_MASTER_KEY` separately from `/data`. Back up both independently. If you lose `CERTGUARD_MASTER_KEY`, you cannot recover encrypted secrets, the agent CA private key, or the ACME account key.
- **Join token handling.** Pass single-use join tokens to `certguard agent enroll` with `--token-stdin` or `--token-file`. Do not pass tokens as command-line arguments because process listings expose them.
- **Agent mTLS and controller pinning.** Agents open outbound mTLS WebSocket connections with no inbound ports. Verify the controller certificate with `--ca-cert` or `--pin-spki-sha256` when system roots do not trust the controller certificate.
- **Shell-free service adapters.** The nginx adapter runs fixed argument arrays without a shell (`shell=False`). Do not wrap adapter commands in a shell interpreter.
- **Non-root runtime container.** The `runtime` stage in [Dockerfile](Dockerfile) runs as the unprivileged `certguard` user and sets `/data` to mode `0700`. Restrict persistent volumes to the `certguard` user.

Read [Deploy the Certguard controller](docs/how-to/deploy-controller.md) and [Enroll agents and operate certificates](docs/how-to/enroll-and-operate.md) for deployment and enrollment steps.
