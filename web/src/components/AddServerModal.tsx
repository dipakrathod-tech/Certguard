import { useEffect, useState } from "react"
import { Check, CheckCircle2, Clock, Copy } from "lucide-react"

import { SimpleStatusBadge } from "@/components/StatusPill"
import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogCloseButton,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { ApiError, api } from "@/lib/api"
import { formatUtcShort } from "@/lib/format"
import type { JoinTokenCreatedResponse, JoinTokenStatusDto } from "@/lib/schema"

interface AddServerModalProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  onEnrolled: () => void
}

export function AddServerModal({
  open,
  onOpenChange,
  onEnrolled,
}: AddServerModalProps) {
  const [ttlSeconds, setTtlSeconds] = useState(900)
  const [created, setCreated] = useState<JoinTokenCreatedResponse | null>(null)
  const [status, setStatus] = useState<JoinTokenStatusDto | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [copiedField, setCopiedField] = useState<"token" | "cmd" | null>(null)

  useEffect(() => {
    if (!open) {
      setCreated(null)
      setStatus(null)
      setError(null)
      setCopiedField(null)
    }
  }, [open])

  useEffect(() => {
    if (!open || !created || status?.agent_connected) return
    let cancelled = false
    const poll = async () => {
      try {
        const next = await api.getJoinTokenStatus(created.token_id)
        if (cancelled) return
        setStatus(next)
        if (next.agent_connected) {
          onEnrolled()
        }
      } catch {
        // Transient poll errors retry on the next 2s interval.
      }
    }
    const timer = window.setInterval(() => {
      void poll()
    }, 2000)
    return () => {
      cancelled = true
      window.clearInterval(timer)
    }
  }, [open, created, status?.agent_connected, onEnrolled])

  const handleGenerate = async () => {
    setBusy(true)
    setError(null)
    try {
      const res = await api.createJoinToken(ttlSeconds)
      setCreated(res)
      setStatus({
        token_id: res.token_id,
        expires_at: res.expires_at,
        consumed_at: null,
        bound_agent_id: null,
        agent_connected: false,
      })
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Failed to create join token")
    } finally {
      setBusy(false)
    }
  }

  const copyText = async (field: "token" | "cmd", text: string) => {
    try {
      await navigator.clipboard.writeText(text)
      setCopiedField(field)
      window.setTimeout(() => setCopiedField(null), 1500)
    } catch {
      setCopiedField(null)
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="w-[580px]">
        <DialogHeader>
          <div>
            <DialogTitle>Add server</DialogTitle>
            <DialogDescription>
              Create a single-use AgentJoinToken. Pass the token over stdin, never in CLI arguments.
            </DialogDescription>
          </div>
          <DialogCloseButton />
        </DialogHeader>

        <div className="flex flex-col gap-3 overflow-y-auto p-4 text-xs">
          {error && (
            <div className="rounded-[var(--radius-control)] border border-[var(--status-error-border)] bg-[var(--status-error-bg)] px-2.5 py-1.5 font-mono text-[10.5px] text-[var(--status-error-fg)]">
              {error}
            </div>
          )}

          {!created ? (
            <div className="flex flex-col gap-3">
              <label className="flex flex-col gap-1">
                <span className="font-medium">Join token lifetime</span>
                <select
                  value={ttlSeconds}
                  onChange={(e) => setTtlSeconds(Number(e.target.value))}
                  className="h-8 rounded-[var(--radius-control)] border border-[var(--control-border)] bg-[var(--surface-elevated)] px-2 font-mono text-xs"
                >
                  <option value={900}>15 minutes (900s)</option>
                  <option value={3600}>1 hour (3600s)</option>
                  <option value={86400}>24 hours (86400s)</option>
                </select>
              </label>
              <div className="flex justify-end gap-2">
                <Button variant="secondary" size="sm" onClick={() => onOpenChange(false)}>
                  Cancel
                </Button>
                <Button size="sm" disabled={busy} onClick={handleGenerate}>
                  {busy ? "Creating..." : "Create join token"}
                </Button>
              </div>
            </div>
          ) : (
            <div className="flex flex-col gap-3">
              <div className="flex items-center justify-between rounded-[var(--radius-control)] border border-[var(--border)] bg-[var(--surface-subtle)] px-3 py-2">
                <div className="flex items-center gap-2">
                  {status?.agent_connected ? (
                    <CheckCircle2 className="size-4 text-[var(--status-ok-fg)]" />
                  ) : (
                    <Clock className="size-4 text-[var(--muted-foreground)]" />
                  )}
                  <div className="font-mono text-[11px]">
                    {status?.agent_connected
                      ? `connected (${status.bound_agent_id})`
                      : status?.consumed_at
                        ? `enrolled (${status.bound_agent_id}), waiting for WebSocket`
                        : `waiting for enrollment · expires ${formatUtcShort(created.expires_at)}Z`}
                  </div>
                </div>
                <SimpleStatusBadge
                  label={
                    status?.agent_connected
                      ? "connected"
                      : status?.consumed_at
                        ? "enrolled"
                        : "waiting"
                  }
                  tone={
                    status?.agent_connected
                      ? "ok"
                      : status?.consumed_at
                        ? "info"
                        : "warn"
                  }
                />
              </div>

              <div>
                <div className="mb-1 flex items-center justify-between">
                  <span className="font-mono text-[10px] font-semibold uppercase tracking-[0.06em] text-[var(--subtle-foreground)]">
                    One-time join token (shown once)
                  </span>
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => copyText("token", created.join_token)}
                  >
                    {copiedField === "token" ? <Check className="size-3" /> : <Copy className="size-3" />}
                    {copiedField === "token" ? "Copied" : "Copy token"}
                  </Button>
                </div>
                <pre className="m-0 overflow-x-auto rounded-[var(--radius-control)] border border-[var(--terminal-border)] bg-[var(--terminal-bg)] p-2.5 font-mono text-[11px] text-[var(--terminal-ok)]">
                  {created.join_token}
                </pre>
              </div>

              <div>
                <div className="mb-1 flex items-center justify-between">
                  <span className="font-mono text-[10px] font-semibold uppercase tracking-[0.06em] text-[var(--subtle-foreground)]">
                    Enroll command (pipe token via stdin)
                  </span>
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => copyText("cmd", created.install_command)}
                  >
                    {copiedField === "cmd" ? <Check className="size-3" /> : <Copy className="size-3" />}
                    {copiedField === "cmd" ? "Copied" : "Copy command"}
                  </Button>
                </div>
                <pre className="m-0 whitespace-pre-wrap break-all rounded-[var(--radius-control)] border border-[var(--terminal-border)] bg-[var(--terminal-bg)] p-2.5 font-mono text-[10.5px] leading-relaxed text-[var(--terminal-fg)]">
                  {created.install_command}
                </pre>
              </div>

              {created.spki_pin_sha256 && (
                <div className="font-mono text-[10px] text-[var(--muted-foreground)] break-all">
                  controller SPKI SHA-256: {created.spki_pin_sha256}
                </div>
              )}

              <div className="flex justify-end border-t border-[var(--border-inner)] pt-2">
                <Button size="sm" onClick={() => onOpenChange(false)}>
                  Done
                </Button>
              </div>
            </div>
          )}
        </div>
      </DialogContent>
    </Dialog>
  )
}
