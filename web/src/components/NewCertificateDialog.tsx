import { type FormEvent, useEffect, useState } from "react"

import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogCloseButton,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { ApiError, api } from "@/lib/api"
import type {
  AgentDto,
  CertificateDetailDto,
  DelegatedCnameRuleDto,
} from "@/lib/schema"

function deriveCnameTarget(
  identifier: string,
  rules: DelegatedCnameRuleDto[],
): string | null {
  const host = identifier.trim().replace(/\.+$/, "").toLowerCase().replace(/^\*\./, "")
  if (!host) return null
  let bestSuffix = ""
  let bestZone = ""
  for (const rule of rules) {
    const suffix = rule.source_suffix.trim().replace(/\.+$/, "").toLowerCase()
    const targetZone = rule.target_zone.trim().replace(/\.+$/, "").toLowerCase()
    if (!suffix || !targetZone) continue
    if (
      (host === suffix || host.endsWith(`.${suffix}`)) &&
      suffix.length > bestSuffix.length
    ) {
      bestSuffix = suffix
      bestZone = targetZone
    }
  }
  if (!bestZone) return null
  const label = host.replaceAll(".", "-")
  return label.length <= 63 ? `${label}.${bestZone}` : `${host}.${bestZone}`
}

interface NewCertificateDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  onCreated: (detail: CertificateDetailDto) => void
}

export function NewCertificateDialog({
  open,
  onOpenChange,
  onCreated,
}: NewCertificateDialogProps) {
  const [agents, setAgents] = useState<AgentDto[]>([])
  const [cnameRules, setCnameRules] = useState<DelegatedCnameRuleDto[]>([])
  const [identifiersText, setIdentifiersText] = useState("")
  const [caEnvironment, setCaEnvironment] = useState("production")
  const [cnameTarget, setCnameTarget] = useState("")
  const [keyAlgorithm, setKeyAlgorithm] = useState<"ecdsa-p256" | "rsa-2048">("ecdsa-p256")
  const [agentId, setAgentId] = useState("")
  const [listenAddress, setListenAddress] = useState("127.0.0.1")
  const [listenPort, setListenPort] = useState("443")
  const [sniHostname, setSniHostname] = useState("")
  const [adapter, setAdapter] = useState("nginx")
  const [rekey, setRekey] = useState(true)
  const [caaCheck, setCaaCheck] = useState(true)
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    if (!open) return
    let cancelled = false
    setError(null)
    Promise.all([api.listAgents(), api.getProviders()])
      .then(([agentRes, providerRes]) => {
        if (cancelled) return
        const usable = agentRes.agents.filter((a) => a.status !== "revoked")
        setAgents(usable)
        setCnameRules(providerRes.delegated_cname_rules)
        setCaaCheck(providerRes.caa_preflight_default_enabled)
      })
      .catch((err) => {
        if (cancelled) return
        setError(err instanceof Error ? err.message : "Failed to load agents")
      })
    return () => {
      cancelled = true
    }
  }, [open])

  useEffect(() => {
    if (!open) return
    if (agents.length === 0) {
      if (agentId !== "") setAgentId("")
      return
    }
    if (!agents.some((a) => a.id === agentId)) {
      const next = agents[0]
      setAgentId(next.id)
      if (next.supported_adapters.length > 0) {
        setAdapter(next.supported_adapters[0])
      }
    }
  }, [open, agents, agentId])

  const normalizedIdentifiers = Array.from(
    new Set(
      identifiersText
        .split(",")
        .map((s) => s.trim().replace(/\.+$/, "").toLowerCase())
        .filter(Boolean),
    ),
  ).sort()
  const firstIdentifier = normalizedIdentifiers[0] ?? ""
  const derivedCname = deriveCnameTarget(firstIdentifier, cnameRules)

  const handleSubmit = async (event: FormEvent) => {
    event.preventDefault()
    if (normalizedIdentifiers.length === 0) {
      setError("Enter at least one domain identifier.")
      return
    }
    if (!agentId) {
      setError("Enroll an agent before binding a certificate instance.")
      return
    }
    const parsedPort = Number.parseInt(listenPort, 10)
    if (!Number.isFinite(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
      setError("Listen port must be between 1 and 65535.")
      return
    }
    const explicitCname = cnameTarget.trim()
    if (!explicitCname && !derivedCname) {
      setError("Enter a delegated CNAME target or configure a matching rule in DNS and providers.")
      return
    }
    setSubmitting(true)
    setError(null)
    try {
      const detail = await api.createCertificateWithPolicy({
        policy: {
          identifiers: normalizedIdentifiers,
          ca_environment: caEnvironment,
          delegated_cname_target: explicitCname || undefined,
          key_algorithm: keyAlgorithm,
          rekey,
          caa_check_enabled: caaCheck,
        },
        agent_id: agentId,
        listen_address: listenAddress,
        listen_port: parsedPort,
        sni_hostname: sniHostname.trim() || normalizedIdentifiers[0].replace(/^\*\./, ""),
        adapter,
      })
      setIdentifiersText("")
      setCnameTarget("")
      setSniHostname("")
      onCreated(detail)
      onOpenChange(false)
    } catch (err) {
      setError(
        err instanceof ApiError ? err.detail : "Failed to create certificate instance",
      )
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <div>
            <DialogTitle>New certificate</DialogTitle>
            <DialogDescription>
              Creates a CertificatePolicy (DNS-01) and binds a ServerCertificateInstance.
            </DialogDescription>
          </div>
          <DialogCloseButton />
        </DialogHeader>

        <form onSubmit={handleSubmit} className="flex flex-col gap-3 overflow-y-auto p-4 text-xs">
          {error && (
            <div className="rounded-[var(--radius-control)] border border-[var(--status-error-border)] bg-[var(--status-error-bg)] px-2.5 py-1.5 font-mono text-[10.5px] text-[var(--status-error-fg)]">
              {error}
            </div>
          )}

          <label className="flex flex-col gap-1">
            <span className="font-medium">Identifiers (comma-separated)</span>
            <Input
              required
              value={identifiersText}
              onChange={(e) => setIdentifiersText(e.target.value)}
              placeholder="api.example.com, *.api.example.com"
              className="font-mono"
            />
          </label>

          <label className="flex flex-col gap-1">
            <span className="font-medium">
              Delegated CNAME target{derivedCname ? " (auto from rule if blank)" : ""}
            </span>
            <Input
              required={!derivedCname}
              value={cnameTarget}
              onChange={(e) => setCnameTarget(e.target.value)}
              placeholder={derivedCname ?? "example-com.acme-verify.net"}
              className="font-mono"
            />
          </label>

          <div className="grid grid-cols-2 gap-2.5">
            <label className="flex flex-col gap-1">
              <span className="font-medium">CA environment</span>
              <Input
                required
                value={caEnvironment}
                onChange={(e) => setCaEnvironment(e.target.value)}
                className="font-mono"
              />
            </label>
            <label className="flex flex-col gap-1">
              <span className="font-medium">Key algorithm</span>
              <select
                value={keyAlgorithm}
                onChange={(e) =>
                  setKeyAlgorithm(e.target.value as "ecdsa-p256" | "rsa-2048")
                }
                className="h-8 rounded-[var(--radius-control)] border border-[var(--control-border)] bg-[var(--surface-elevated)] px-2 font-mono text-xs"
              >
                <option value="ecdsa-p256">ecdsa-p256</option>
                <option value="rsa-2048">rsa-2048</option>
              </select>
            </label>
          </div>

          <div className="grid grid-cols-2 gap-2.5">
            <label className="flex flex-col gap-1">
              <span className="font-medium">Target agent</span>
              <select
                required
                value={agentId}
                onChange={(e) => {
                  const nextId = e.target.value
                  setAgentId(nextId)
                  const chosen = agents.find((a) => a.id === nextId)
                  if (chosen && chosen.supported_adapters.length > 0) {
                    setAdapter((prevAdapter) =>
                      chosen.supported_adapters.includes(prevAdapter)
                        ? prevAdapter
                        : chosen.supported_adapters[0],
                    )
                  }
                }}
                className="h-8 rounded-[var(--radius-control)] border border-[var(--control-border)] bg-[var(--surface-elevated)] px-2 font-mono text-xs"
              >
                {agents.length === 0 && <option value="">No active agents</option>}
                {agents.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.hostname} ({a.status})
                  </option>
                ))}
              </select>
            </label>
            <label className="flex flex-col gap-1">
              <span className="font-medium">Adapter</span>
              <Input
                required
                value={adapter}
                onChange={(e) => setAdapter(e.target.value)}
                className="font-mono"
              />
            </label>
          </div>

          <div className="grid grid-cols-3 gap-2.5">
            <label className="col-span-1 flex flex-col gap-1">
              <span className="font-medium">Listen address</span>
              <Input
                required
                value={listenAddress}
                onChange={(e) => setListenAddress(e.target.value)}
                className="font-mono"
              />
            </label>
            <label className="col-span-1 flex flex-col gap-1">
              <span className="font-medium">Port</span>
              <Input
                required
                value={listenPort}
                onChange={(e) => setListenPort(e.target.value)}
                className="font-mono"
              />
            </label>
            <label className="col-span-1 flex flex-col gap-1">
              <span className="font-medium">SNI hostname</span>
              <Input
                value={sniHostname}
                onChange={(e) => setSniHostname(e.target.value)}
                placeholder="auto"
                className="font-mono"
              />
            </label>
          </div>

          <div className="flex items-center gap-4 pt-1">
            <label className="flex cursor-pointer items-center gap-2">
              <input
                type="checkbox"
                checked={rekey}
                onChange={(e) => setRekey(e.target.checked)}
              />
              <span>Rekey on renewal</span>
            </label>
            <label className="flex cursor-pointer items-center gap-2">
              <input
                type="checkbox"
                checked={caaCheck}
                onChange={(e) => setCaaCheck(e.target.checked)}
              />
              <span>CAA preflight enabled</span>
            </label>
          </div>

          <div className="flex justify-end gap-2 border-t border-[var(--border-inner)] pt-3">
            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={() => onOpenChange(false)}
            >
              Cancel
            </Button>
            <Button type="submit" size="sm" disabled={submitting || agents.length === 0}>
              {submitting ? "Creating..." : "Create certificate"}
            </Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  )
}
