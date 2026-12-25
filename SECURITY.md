# Security policy

## Supported versions

Certguard is pre-release software with no tagged releases yet.

| Version | Security support |
| :--- | :--- |
| `main` (upcoming `0.1.0`) | Best-effort fixes on `main` |

## Report a vulnerability

Report suspected vulnerabilities through [GitHub Private Vulnerability Reporting](https://github.com/dipakrathod-tech/Certguard/security/advisories/new) only. Do not open a public issue, pull request, or discussion for a security report.

Include the details below in your report:

- Affected commit SHA or version.
- Component name and file path.
- Steps to reproduce the issue or a minimal proof of concept.
- Expected impact, such as key disclosure, authentication bypass, or command execution.
- A suggested fix if you have one.

Do not include live private keys, ACME account keys, Cloudflare API tokens, or agent join tokens in a report.

## Response expectations

This project is maintained on a best-effort basis. There is no guaranteed response time, service-level agreement, or bug bounty. Fixes land on `main` after review, and coordination happens inside the private GitHub security advisory.

## Security boundaries in `v0.1.0`

Deploy Certguard within these boundaries:

- **No built-in dashboard authentication.** The controller dashboard API has no operator login or role-based access control in `v0.1.0`. Bind `CERTGUARD_HOST` or the published Docker port to `127.0.0.1`, or place the controller behind an authenticated reverse proxy. Do not expose dashboard routes to the public internet.
- **Separate master key storage.** `SecretBox` encrypts Cloudflare API tokens, failure webhook URLs, and the `AgentCA` private key envelope using `CERTGUARD_MASTER_KEY`. Store `CERTGUARD_MASTER_KEY` separately from `/data/app.db` and back up both independently. If you lose `CERTGUARD_MASTER_KEY`, encrypted secrets and the `AgentCA` private key cannot be recovered.
- **Join token handling.** Pass single-use enrollment tokens to `certguard agent enroll` with `--token-stdin` or `--token-file`. Do not pass tokens as command-line arguments where process listings can expose them.
- **Agent mTLS and controller pinning.** Agents open outbound mTLS WebSocket connections with no inbound ports. Verify the controller certificate with `--ca-cert` or `--pin-spki-sha256` whenever system roots do not trust the controller certificate.
- **Shell-free service adapters.** `NginxAdapter` runs fixed argument arrays through `asyncio.create_subprocess_exec` without a shell. Do not wrap adapter commands in a shell interpreter.
- **Non-root runtime container.** The `runtime` stage in [Dockerfile](Dockerfile) runs as the unprivileged `certguard` user and sets `/data` to mode `0700`. Keep persistent volumes restricted to that user.

See [Deploy the Certguard controller](docs/how-to/deploy-controller.md) and [Enroll agents and operate certificates](docs/how-to/enroll-and-operate.md) for deployment steps.
