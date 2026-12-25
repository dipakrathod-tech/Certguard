# Enroll agents and operate certificates

Use this guide to configure DNS-01 providers, enroll a target server agent, issue a certificate, and recover from failures or rate-limit blocks.

## Configure DNS-01 and alerts

Complete these steps to configure delegated DNS-01 validation and failure alerts:

1. Create a Cloudflare API token scoped only to `Zone:DNS:Edit` on your delegated validation zone, such as `acme-verify.net`. Do not grant access to your production DNS zone.
2. Open **DNS and providers** in the dashboard.
3. Enter the Cloudflare API token and an optional Cloudflare zone ID.
4. Add a delegated CNAME alias rule that maps your domain suffix to the validation zone.
5. If you want alert delivery, enter an `http` or `https` failure webhook URL.
6. Select **Save settings**. The controller encrypts the Cloudflare token and failure webhook URL with `SecretBox` and never returns them in plain text.
7. Select **Send test alert** to verify webhook delivery.
8. Enter a domain identifier in **CAA preflight checker**. Select **Run CAA check**. If DNSSEC is active, add the suggested RFC 8657 `accounturi` and `validationmethods=dns-01` CAA records before you issue certificates.

## Enroll a target server agent

Complete these steps to enroll a Linux target server:

1. Open **Servers and agents**. Select **Add server**.
2. Choose a token lifetime. Select **Create join token**.
3. Copy the one-time token and the generated `certguard agent enroll` command. Do not pass the token as a command-line argument.
4. On the target server, pipe the token through standard input. If system roots do not trust the controller certificate, pass `--pin-spki-sha256` from the modal or `--ca-cert`.

```sh
read -rs CG_TOKEN
printf '%s\n' "$CG_TOKEN" | certguard agent enroll \
  --controller-url https://certs.example.internal:8443 \
  --pin-spki-sha256 <spki-sha256-from-modal> \
  --hostname "$(hostname -f)" \
  --token-stdin
unset CG_TOKEN
```

5. Start the agent loop on the target server:

```sh
certguard agent run \
  --controller-url https://certs.example.internal:8443 \
  --pin-spki-sha256 <spki-sha256-from-modal> \
  --state-dir /var/lib/certguard/agent \
  --certs-dir /etc/certguard/certificates
```

The **Add server** modal switches from `waiting` to `connected` when the agent opens its mTLS WebSocket session.

## Issue a certificate

Complete these steps to request and issue a certificate:

1. Create a CNAME record that points `_acme-challenge.<your-domain>` to your delegated record in the validation zone.
2. Open **Certificates**. Select **New certificate**.
3. Enter comma-separated identifiers, the delegated CNAME target, the CA environment, and the key algorithm (`ecdsa-p256` or `rsa-2048`). Then select the target agent, listen address, port, and adapter.
4. Select **Create certificate**.

The `Issuance` pill moves through `awaiting_csr`, `pending_dns`, `renewing`, and `issued`. The `Deployment` pill tracks the latest applied `DeploymentReported.outcome` separately from `skipped_stale` fencing events.

To run unattended ACME renewals from `certguard controller`, start the controller with `CERTGUARD_ACME_DIRECTORY_URL` set and `CERTGUARD_ACME_TOS_AGREED=1` for new or uncached accounts. The controller persists the `SecretBox`-encrypted ECDSA P-256 account key in `acme-account.key.enc` and caches the account URL in `acme-account.json` under `CERTGUARD_DATA_DIR`. See [Deploy the Certguard controller](deploy-controller.md) for all environment variables.

## Recover from deployment failures and rate limits

Use these actions to recover from common failure states:

- **Failed config check (`rejected_validation`) or rollback (`rolled_back`).** Open the instance row drawer. Inspect the raw output in **Agent logs and probe output**. Fix the proxy configuration on the target server. Select **Retry deploy**. That action increments `deployment_epoch` without creating a new ACME order.
- **Local rate limit (`rate_limited`).** Wait until the slot time shown in the **RateLimitBucket** card. To bypass the 5-per-7-day local guard for the current `CertificateRequest`, select **Override cap** and confirm.
- **Compromised target server.** Open **Servers and agents**. Select **Revoke** on the row and confirm. The controller records `revoked_at` and disconnects the agent WebSocket immediately.
- **Audit investigation.** Open **Logs and audit** to review routine rows. Filter by **Exceptions**, **Fencing skips**, **Overrides**, or `DeploymentReported.outcome`. Expand any row to inspect its immutable `detail_json`. Select **Export JSON** to download the filtered records.

## Tagging `v0.1.0`

Run these release checks before you tag `v0.1.0`:

1. Run `.venv/bin/ruff check src tests scripts`, `.venv/bin/mypy src tests scripts`, and `.venv/bin/pytest -m "not pebble"` on `main`. Confirm all three pass.
2. Run `pnpm --dir web run typecheck && pnpm --dir web run build`. Run `.venv/bin/python scripts/export_openapi.py --check`, `.venv/bin/python scripts/gen_ts_types.py --check`, and `.venv/bin/python scripts/check_docs.py`. Confirm each command exits `0`.
3. Build the image with `docker build -t certguard:0.1.0 .`. Confirm the container runs as the `certguard` user.
4. Run `tests/e2e/test_pebble_e2e.py` against Docker Pebble and confirm it passes.
5. Tag `v0.1.0` on the merged `main` commit and push the tag.
