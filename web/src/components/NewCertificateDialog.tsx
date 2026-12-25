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
import type { AgentDto, CertificateDetailDto } from "@/lib/schema"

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
    setError(null)
    api
      .listAgents()
      .then((res) => {
        const usable = res.agents.filter((a) => a.status !== "revoked")
        setAgents(usable)
        if (usable.length > 0 && !agentId) {
          setAgentId(usable[0].id)
          if (usable[0].supported_adapters.length > 0) {
            setAdapter(usable[0].supported_adapters[0])
          }
        }
      })
      .catch((err) => {
        setError(err instanceof Error ? err.message : "Failed to load agents")
      })
  }, [open, agentId])

  const handleSubmit = async (event: FormEvent) => {
    event.preventDefault()
    const identifiers = identifiersText
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean)
    if (identifiers.length === 0) {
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
    setSubmitting(true)
    setError(null)
    try {
      const policy = await api.createPolicy({
        identifiers,
        ca_environment: caEnvironment,
        delegated_cname_target: cnameTarget,
        key_algorithm: keyAlgorithm,
        rekey,
        caa_check_enabled: caaCheck,
      })
      const detail = await api.createCertificateInstance({
        policy_id: policy.id,
        agent_id: agentId,
        listen_address: listenAddress,
        listen_port: parsedPort,
        sni_hostname: sniHostname.trim() || identifiers[0].replace(/^\*\./, ""),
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
            <span className="font-medium">Delegated CNAME target</span>
            <Input
              required
              value={cnameTarget}
              onChange={(e) => setCnameTarget(e.target.value)}
              placeholder="example-com.acme-verify.net"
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
                onChange={(e) => setAgentId(e.target.value)}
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
