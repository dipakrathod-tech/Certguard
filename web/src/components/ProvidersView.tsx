import { type FormEvent, useState } from "react"
import { Bell, Plus, ShieldCheck, Trash2 } from "lucide-react"

import { SimpleStatusBadge } from "@/components/StatusPill"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { ApiError, api } from "@/lib/api"
import type {
  CaaCheckResponse,
  DelegatedCnameRuleDto,
  ProviderSettingsDto,
  WebhookTestResponse,
} from "@/lib/schema"

interface ProvidersViewProps {
  data: ProviderSettingsDto
  onUpdated: (next: ProviderSettingsDto, message: string) => void
}

export function ProvidersView({ data, onUpdated }: ProvidersViewProps) {
  const [cfToken, setCfToken] = useState("")
  const [zoneId, setZoneId] = useState(data.cloudflare_zone_id ?? "")
  const [caaDefault, setCaaDefault] = useState(data.caa_preflight_default_enabled)
  const [rules, setRules] = useState<DelegatedCnameRuleDto[]>(
    data.delegated_cname_rules,
  )
  const [newSuffix, setNewSuffix] = useState("")
  const [newTarget, setNewTarget] = useState("")
  const [webhookUrl, setWebhookUrl] = useState("")
  const [saving, setSaving] = useState(false)
  const [saveError, setSaveError] = useState<string | null>(null)

  const [testingHook, setTestingHook] = useState(false)
  const [hookResult, setHookResult] = useState<WebhookTestResponse | null>(null)

  const [caaIdent, setCaaIdent] = useState("")
  const [caaAcctUri, setCaaAcctUri] = useState("")
  const [checkingCaa, setCheckingCaa] = useState(false)
  const [caaResult, setCaaResult] = useState<CaaCheckResponse | null>(null)
  const [caaError, setCaaError] = useState<string | null>(null)

  const addRule = () => {
    const suffix = newSuffix.trim()
    const target = newTarget.trim()
    if (!suffix || !target) return
    setRules((prev) => [...prev, { source_suffix: suffix, target_zone: target }])
    setNewSuffix("")
    setNewTarget("")
  }

  const removeRule = (index: number) => {
    setRules((prev) => prev.filter((_, i) => i !== index))
  }

  const handleSave = async (event: FormEvent) => {
    event.preventDefault()
    setSaving(true)
    setSaveError(null)
    try {
      const payload: Parameters<typeof api.updateProviders>[0] = {
        cloudflare_zone_id: zoneId.trim() || null,
        delegated_cname_rules: rules,
        caa_preflight_default_enabled: caaDefault,
      }
      if (cfToken.trim() !== "") {
        payload.cloudflare_api_token = cfToken.trim()
      }
      if (webhookUrl.trim() !== "") {
        payload.webhook_url = webhookUrl.trim()
      }
      const next = await api.updateProviders(payload)
      setCfToken("")
      setWebhookUrl("")
      setRules(next.delegated_cname_rules)
      onUpdated(next, "Saved provider settings.")
    } catch (err) {
      setSaveError(err instanceof ApiError ? err.detail : "Save failed")
    } finally {
      setSaving(false)
    }
  }

  const handleClearSecret = async (field: "cloudflare_api_token" | "webhook_url") => {
    setSaving(true)
    setSaveError(null)
    try {
      const next = await api.updateProviders({ [field]: null })
      onUpdated(
        next,
        field === "cloudflare_api_token"
          ? "Cleared Cloudflare API token."
          : "Cleared webhook URL.",
      )
    } catch (err) {
      setSaveError(err instanceof ApiError ? err.detail : "Clear failed")
    } finally {
      setSaving(false)
    }
  }

  const handleTestWebhook = async () => {
    setTestingHook(true)
    setHookResult(null)
    try {
      setHookResult(await api.testWebhook())
    } catch (err) {
      setHookResult({
        ok: false,
        status_code: null,
        error: err instanceof ApiError ? err.detail : "Webhook test failed",
      })
    } finally {
      setTestingHook(false)
    }
  }

  const handleCaaCheck = async (event: FormEvent) => {
    event.preventDefault()
    if (!caaIdent.trim()) return
    setCheckingCaa(true)
    setCaaError(null)
    setCaaResult(null)
    try {
      setCaaResult(
        await api.runCaaCheck({
          identifier: caaIdent.trim(),
          expected_account_uri: caaAcctUri.trim() || null,
        }),
      )
    } catch (err) {
      setCaaError(err instanceof ApiError ? err.detail : "CAA check failed")
    } finally {
      setCheckingCaa(false)
    }
  }

  return (
    <div className="flex flex-col gap-3.5">
      <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
        <SimpleStatusBadge
          label={`Cloudflare: ${data.cloudflare_api_token_configured ? "configured" : "unset"}`}
          tone={data.cloudflare_api_token_configured ? "ok" : "warn"}
        />
        <SimpleStatusBadge
          label={`Webhook: ${data.webhook_configured ? "configured" : "unset"}`}
          tone={data.webhook_configured ? "ok" : "neutral"}
        />
        <SimpleStatusBadge
          label={`CA: ${data.ca_domain}`}
          tone="info"
        />
        {data.acme_directory_url && (
          <span className="truncate text-[10.5px] text-[var(--subtle-foreground)]">
            {data.acme_directory_url}
          </span>
        )}
      </div>

      <div className="grid grid-cols-12 items-start gap-3.5">
        <form onSubmit={handleSave} className="col-span-7 flex flex-col gap-3.5">
          <Card>
            <CardHeader className="border-b border-[var(--border-inner)] px-4 py-2.5">
              <CardTitle>Cloudflare DNS-01 and delegated CNAME rules</CardTitle>
            </CardHeader>
            <CardContent className="flex flex-col gap-3 p-4 text-xs">
              {saveError && (
                <div className="rounded-[var(--radius-control)] border border-[var(--status-error-border)] bg-[var(--status-error-bg)] px-2.5 py-1.5 font-mono text-[10.5px] text-[var(--status-error-fg)]">
                  {saveError}
                </div>
              )}

              <div className="flex flex-col gap-1">
                <div className="flex items-center justify-between">
                  <span className="font-medium">
                    Scoped Cloudflare API token (write-only, SecretBox encrypted)
                  </span>
                  {data.cloudflare_api_token_configured && (
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      disabled={saving}
                      onClick={() => handleClearSecret("cloudflare_api_token")}
                    >
                      Clear token
                    </Button>
                  )}
                </div>
                <Input
                  type="password"
                  autoComplete="off"
                  value={cfToken}
                  onChange={(e) => setCfToken(e.target.value)}
                  placeholder={
                    data.cloudflare_api_token_configured
                      ? "Stored encrypted. Enter a new token to replace."
                      : "Enter scoped DNS:Edit token for delegated zone"
                  }
                  className="font-mono"
                />
              </div>

              <label className="flex flex-col gap-1">
                <span className="font-medium">Cloudflare zone ID (optional)</span>
                <Input
                  value={zoneId}
                  onChange={(e) => setZoneId(e.target.value)}
                  placeholder="Auto-resolved from delegated record name when empty"
                  className="font-mono"
                />
              </label>

              <div className="flex flex-col gap-2">
                <span className="font-medium">Delegated CNAME alias rules</span>
                <div className="divide-y divide-[var(--border-inner)] rounded-[var(--radius-control)] border border-[var(--border)] bg-[var(--surface-subtle)]">
                  {rules.map((rule, idx) => (
                    <div
                      key={`${rule.source_suffix}-${idx}`}
                      className="flex items-center justify-between gap-2 px-2.5 py-1.5 font-mono text-[11px]"
                    >
                      <span className="truncate">
                        _acme-challenge.{rule.source_suffix} to {rule.target_zone}
                      </span>
                      <button
                        type="button"
                        onClick={() => removeRule(idx)}
                        aria-label={`Remove rule ${rule.source_suffix}`}
                        className="cursor-pointer p-1 text-[var(--muted-foreground)] hover:text-[var(--foreground)]"
                      >
                        <Trash2 className="size-3" />
                      </button>
                    </div>
                  ))}
                  {rules.length === 0 && (
                    <div className="px-2.5 py-2 font-mono text-[10.5px] text-[var(--subtle-foreground)]">
                      No alias rules configured.
                    </div>
                  )}
                </div>
                <div className="grid grid-cols-12 gap-2">
                  <Input
                    className="col-span-5 h-7 font-mono text-[11px]"
                    value={newSuffix}
                    onChange={(e) => setNewSuffix(e.target.value)}
                    placeholder="example.com"
                    aria-label="Source suffix"
                  />
                  <Input
                    className="col-span-5 h-7 font-mono text-[11px]"
                    value={newTarget}
                    onChange={(e) => setNewTarget(e.target.value)}
                    placeholder="acme-verify.net"
                    aria-label="Target zone"
                  />
                  <Button
                    type="button"
                    size="sm"
                    variant="secondary"
                    className="col-span-2"
                    onClick={addRule}
                  >
                    <Plus className="size-3" />
                    Add
                  </Button>
                </div>
              </div>

              <label className="flex cursor-pointer items-center gap-2 pt-1">
                <input
                  type="checkbox"
                  checked={caaDefault}
                  onChange={(e) => setCaaDefault(e.target.checked)}
                />
                <span>Enable CAA preflight check by default for new policies</span>
              </label>

              <div className="border-t border-[var(--border-inner)] pt-3">
                <div className="mb-1 flex items-center justify-between">
                  <span className="font-medium">
                    Failure alert webhook URL (write-only, SecretBox encrypted)
                  </span>
                  {data.webhook_configured && (
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      disabled={saving}
                      onClick={() => handleClearSecret("webhook_url")}
                    >
                      Clear webhook
                    </Button>
                  )}
                </div>
                <Input
                  type="password"
                  autoComplete="off"
                  value={webhookUrl}
                  onChange={(e) => setWebhookUrl(e.target.value)}
                  placeholder={
                    data.webhook_url_masked
                      ? `Stored: ${data.webhook_url_masked}. Enter URL to replace.`
                      : "https://hooks.example.com/certguard"
                  }
                  className="font-mono"
                />
                {data.webhook_url_masked && (
                  <div className="mt-1 font-mono text-[10px] text-[var(--subtle-foreground)]">
                    Current target: {data.webhook_url_masked}
                  </div>
                )}
              </div>

              <div className="flex items-center justify-between gap-2 pt-1">
                <Button
                  type="button"
                  size="sm"
                  variant="secondary"
                  disabled={testingHook || !data.webhook_configured}
                  onClick={handleTestWebhook}
                >
                  <Bell className="size-3" />
                  {testingHook ? "Sending..." : "Send test alert"}
                </Button>
                <Button type="submit" size="sm" disabled={saving}>
                  {saving ? "Saving..." : "Save settings"}
                </Button>
              </div>

              {hookResult && (
                <div
                  className={
                    hookResult.ok
                      ? "rounded-[var(--radius-control)] border border-[var(--status-ok-border)] bg-[var(--status-ok-bg)] px-2.5 py-1.5 font-mono text-[10.5px]"
                      : "rounded-[var(--radius-control)] border border-[var(--status-error-border)] bg-[var(--status-error-bg)] px-2.5 py-1.5 font-mono text-[10.5px] text-[var(--status-error-fg)]"
                  }
                >
                  {hookResult.ok
                    ? `Webhook test succeeded (HTTP ${hookResult.status_code}).`
                    : `Webhook test failed: ${hookResult.error ?? `HTTP ${hookResult.status_code}`}`}
                </div>
              )}
            </CardContent>
          </Card>
        </form>

        <Card className="col-span-5">
          <CardHeader className="border-b border-[var(--border-inner)] px-4 py-2.5">
            <CardTitle>CAA preflight checker (RFC 8659 / 8657)</CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-3 p-4 text-xs">
            <form onSubmit={handleCaaCheck} className="flex flex-col gap-2.5">
              <label className="flex flex-col gap-1">
                <span className="font-medium">Domain identifier</span>
                <Input
                  required
                  value={caaIdent}
                  onChange={(e) => setCaaIdent(e.target.value)}
                  placeholder="example.com"
                  className="font-mono"
                />
              </label>
              <label className="flex flex-col gap-1">
                <span className="font-medium">Expected ACME account URI (optional)</span>
                <Input
                  value={caaAcctUri}
                  onChange={(e) => setCaaAcctUri(e.target.value)}
                  placeholder="https://acme-v02.api.letsencrypt.org/acme/acct/..."
                  className="font-mono"
                />
              </label>
              <Button type="submit" size="sm" disabled={checkingCaa}>
                <ShieldCheck className="size-3" />
                {checkingCaa ? "Checking..." : "Run CAA check"}
              </Button>
            </form>

            {caaError && (
              <div className="rounded-[var(--radius-control)] border border-[var(--status-error-border)] bg-[var(--status-error-bg)] px-2.5 py-1.5 font-mono text-[10.5px] text-[var(--status-error-fg)]">
                {caaError}
              </div>
            )}

            {caaResult && (
              <div className="flex flex-col gap-2 rounded-[var(--radius-control)] border border-[var(--border)] bg-[var(--surface-subtle)] p-3 font-mono text-[10.5px]">
                <div className="flex flex-wrap items-center gap-1.5">
                  <SimpleStatusBadge
                    label={caaResult.allowed ? "allowed" : "blocked"}
                    tone={caaResult.allowed ? "ok" : "error"}
                  />
                  <SimpleStatusBadge
                    label={caaResult.dnssec_active ? "DNSSEC active" : "DNSSEC unsigned"}
                    tone={caaResult.dnssec_active ? "info" : "neutral"}
                  />
                </div>
                <div>
                  identifier: {caaResult.identifier}
                  {caaResult.matched_domain ? ` · matched: ${caaResult.matched_domain}` : ""}
                  {caaResult.effective_tag ? ` · tag: ${caaResult.effective_tag}` : ""}
                </div>
                {caaResult.reason && (
                  <div className="text-[var(--foreground)]">{caaResult.reason}</div>
                )}
                {caaResult.guidance.length > 0 && (
                  <div className="flex flex-col gap-1 border-t border-[var(--border-inner)] pt-2">
                    <span className="font-sans text-[10px] font-semibold uppercase tracking-[0.06em] text-[var(--muted-foreground)]">
                      RFC 8657 guidance
                    </span>
                    {caaResult.guidance.map((line, idx) => (
                      <div key={idx} className="break-words text-[var(--foreground)]">
                        {line}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  )
}
