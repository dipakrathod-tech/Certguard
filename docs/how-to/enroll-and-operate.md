# Enroll agents and operate certificates

This guide configures DNS-01 providers, enrolls a Linux server agent, creates a certificate policy, and recovers from failed deployments or rate-limit blocks.

## Configure DNS-01 and alerts

1. Create a scoped Cloudflare API token with `Zone:DNS:Edit` access for your isolated delegated validation zone only (for example `acme-verify.net`). Do not grant access to your production DNS zone.
2. Open **DNS and providers** in the dashboard.
3. Enter the Cloudflare API token and optional Cloudflare zone ID.
4. Add a delegated CNAME alias rule mapping your domain suffix to the validation zone.
5. Enter an `http` or `https` failure webhook URL if you want test or alert delivery.
6. Select **Save settings**. Both the Cloudflare token and webhook URL are encrypted with `SecretBox` and never returned in plain text.
7. Select **Send test alert** to verify webhook delivery.
8. Enter a domain identifier in **CAA preflight checker** and select **Run CAA check**. If DNSSEC is active, add the suggested RFC 8657 `accounturi` and `validationmethods=dns-01` CAA records before issuing certificates.

## Enroll a target server agent

1. Open **Servers and agents** and select **Add server**.
2. Choose a token lifetime and select **Create join token**.
3. Copy the one-time token and the generated `certguard agent enroll` command. Never pass the token as a command-line argument.
4. On the target Linux server, pipe the token through standard input. Use `--pin-spki-sha256` from the modal (or `--ca-cert`) if the controller certificate is not trusted by system roots.

```sh
read -rs CG_TOKEN
printf '%s\n' "$CG_TOKEN" | certguard agent enroll \
  --controller-url https://certs.example.internal:8443 \
  --pin-spki-sha256 <spki-sha256-from-modal> \
  --hostname "$(hostname -f)" \
  --token-stdin
unset CG_TOKEN
```

5. Start the agent loop on the target server.

```sh
certguard agent run \
  --controller-url https://certs.example.internal:8443 \
  --pin-spki-sha256 <spki-sha256-from-modal> \
  --state-dir /var/lib/certguard/agent \
  --certs-dir /etc/certguard/certificates
```

The **Add server** modal switches from `waiting` to `connected` when the agent opens its mTLS WebSocket session.

## Issue a certificate

1. Create a CNAME record pointing `_acme-challenge.<your-domain>` to your delegated record in the validation zone.
2. Open **Certificates** and select **New certificate**.
3. Enter comma-separated identifiers, the delegated CNAME target, CA environment, key algorithm (`ecdsa-p256` or `rsa-2048`), target agent, listen address, port, and adapter.
4. Select **Create certificate**.

The live `Issuance` pill advances through `awaiting_csr`, `pending_dns`, `renewing`, and `issued`. The `Deployment` pill tracks the latest applied `DeploymentReported.outcome` separately from `skipped_stale` fencing events.

Note that in `v0.1.0`, the `certguard controller` CLI command constructs `create_app(config)` without instantiating `Rfc8555Client` or `AriClient`. Wire live ACME clients into `create_app()` before running unattended production renewals.

## Recover from deployment failures and rate limits

- **Failed config check (`rejected_validation`) or rollback (`rolled_back`).** Open the instance row drawer, inspect the raw output in **Agent logs and probe output**, fix the proxy config on the target server, and select **Retry deploy**. That action increments `deployment_epoch` without creating a new ACME order.
- **Local rate limit (`rate_limited`).** Wait until the slot time printed in the **RateLimitBucket** card, or select **Override cap** after confirming you want to bypass the 5-per-7-day local guard for the current `CertificateRequest`.
- **Compromised target server.** Open **Servers and agents**, select **Revoke** on the row, and confirm. The controller records `revoked_at` and disconnects the agent WebSocket immediately.
- **Audit investigation.** Open **Logs and audit** to scan Quiet routine rows, filter by **Exceptions**, **Fencing skips**, **Overrides**, or `DeploymentReported.outcome`, expand any row for immutable `detail_json`, and select **Export JSON** to download the filtered slice.

## Tagging `v0.1.0`

1. Confirm `.venv/bin/ruff check src tests scripts`, `.venv/bin/mypy src tests scripts`, and `.venv/bin/pytest -m "not pebble"` all pass on `main`.
2. Confirm `pnpm --dir web run typecheck && pnpm --dir web run build` passes and `.venv/bin/python scripts/export_openapi.py --check`, `.venv/bin/python scripts/gen_ts_types.py --check`, and `.venv/bin/python scripts/check_docs.py` exit `0`.
3. Confirm `docker build -t certguard:0.1.0 .` builds cleanly and runs as UID `certguard`.
4. Confirm `tests/e2e/test_pebble_e2e.py` passes against Docker Pebble.
5. Tag `v0.1.0` on the merged `main` commit and push the tag when ready.
