import { useState } from "react"
import {
  Check,
  CheckCircle2,
  Copy,
  RefreshCw,
  ShieldAlert,
  Slash,
  XCircle,
} from "lucide-react"

import { DeploymentPill, IssuancePill } from "@/components/StatusPill"
import { Button } from "@/components/ui/button"
import {
  Sheet,
  SheetClose,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet"
import { daysUntil, formatRelative, formatUtcShort } from "@/lib/format"
import type { CertificateDetailDto } from "@/lib/schema"
import { cn } from "@/lib/utils"

interface CertificateDetailDrawerProps {
  instance: CertificateDetailDto | null
  open: boolean
  serverTime: string
  busyAction: string | null
  actionError: string | null
  onClose: () => void
  onRetryDeploy: (instanceId: string) => void
  onToggleOverride: (instanceId: string, enabled: boolean) => void
}

function StepIcon({ state }: { state: string }) {
  if (state === "done") {
    return (
      <span className="inline-flex size-5 items-center justify-center rounded-[var(--radius-control)] border border-[var(--status-ok-border)] bg-[var(--status-ok-bg)] text-[var(--status-ok-fg)]">
        <CheckCircle2 className="size-3" />
      </span>
    )
  }
  if (state === "active") {
    return (
      <span className="inline-flex size-5 items-center justify-center rounded-[var(--radius-control)] border border-[var(--status-info-border)] bg-[var(--status-info-bg)] text-[var(--status-info-fg)]">
        <RefreshCw className="size-3" />
      </span>
    )
  }
  if (state === "failed") {
    return (
      <span className="inline-flex size-5 items-center justify-center rounded-[var(--radius-control)] border border-[var(--status-error-border)] bg-[var(--status-error-bg)] text-[var(--status-error-fg)]">
        <XCircle className="size-3" />
      </span>
    )
  }
  if (state === "skipped") {
    return (
      <span className="inline-flex size-5 items-center justify-center rounded-[var(--radius-control)] border border-[var(--status-stale-border)] bg-[var(--status-stale-bg)] text-[var(--status-stale-fg)]">
        <Slash className="size-3" />
      </span>
    )
  }
  return (
    <span className="inline-flex size-5 items-center justify-center rounded-[var(--radius-control)] border border-[var(--border)] bg-[var(--surface-subtle)] text-[var(--subtle-foreground)]">
      <span className="size-1.5 rounded-full bg-current" />
    </span>
  )
}

function colorLogLine(line: string) {
  if (line.includes("FAILED") || line.includes("[emerg]") || line.includes("test failed")) {
    return "text-[var(--terminal-error)]"
  }
  if (
    line.includes("rollback") ||
    line.includes("rolled_back") ||
    line.includes("expected sha256")
  ) {
    return "text-[var(--terminal-warn)]"
  }
  if (
    line.includes("OK") ||
    line.includes('outcome="verified"') ||
    line.includes("exit 0")
  ) {
    return "text-[var(--terminal-ok)]"
  }
  if (line.includes("NO-OP") || line.includes("skipped_stale")) {
    return "text-[var(--terminal-muted)]"
  }
  return "text-[var(--terminal-fg)]"
}

export function CertificateDetailDrawer({
  instance,
  open,
  serverTime,
  busyAction,
  actionError,
  onClose,
  onRetryDeploy,
  onToggleOverride,
}: CertificateDetailDrawerProps) {
  const [copiedFp, setCopiedFp] = useState(false)

  const handleCopyFingerprint = async (fp: string) => {
    try {
      await navigator.clipboard.writeText(fp)
      setCopiedFp(true)
      window.setTimeout(() => setCopiedFp(false), 1600)
    } catch {
      setCopiedFp(false)
    }
  }

  const expiryDays = instance ? daysUntil(instance.not_after, serverTime) : null
  const fingerprint =
    instance?.observed_fingerprint_sha256 ??
    instance?.latest_issued_fingerprint_sha256 ??
    null
  const logsText =
    instance?.last_deployment_logs ||
    instance?.last_error ||
    "No deployment logs or errors recorded yet."

  return (
    <Sheet
      open={open}
      onOpenChange={(nextOpen) => {
        if (!nextOpen) onClose()
      }}
      modal={false}
    >
      <SheetContent
        className="theme-drawer w-[540px] max-w-[92vw]"
        onInteractOutside={(event) => event.preventDefault()}
      >
        {!instance ? (
          <div className="p-5 text-xs text-[var(--muted-foreground)]">
            Loading certificate details.
          </div>
        ) : (
          <>
            <SheetHeader className="gap-2 bg-[var(--surface)] px-4 py-3">
              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                  <SheetTitle className="truncate font-mono text-[14px]">
                    {instance.primary_domain}
                  </SheetTitle>
                  <SheetDescription className="mt-0.5 flex flex-wrap items-center gap-1.5 font-mono text-[10.5px]">
                    <span>{instance.id.slice(0, 12)}</span>
                    <span>·</span>
                    <span>{instance.policy_id.slice(0, 12)}</span>
                    <span>·</span>
                    <span>{instance.ca_environment}</span>
                  </SheetDescription>
                </div>
                <div className="flex shrink-0 items-center gap-2">
                  <Button
                    size="sm"
                    disabled={
                      busyAction === "retry" ||
                      instance.latest_issued_fingerprint_sha256 === null
                    }
                    onClick={() => onRetryDeploy(instance.id)}
                    title="Increments deployment_epoch without creating a new ACME order"
                  >
                    <RefreshCw className="size-3" />
                    Retry deploy
                  </Button>
                  <SheetClose />
                </div>
              </div>

              <div className="flex items-center justify-between gap-2 whitespace-nowrap">
                <div className="flex items-center gap-1.5">
                  <span className="text-[9.5px] font-semibold uppercase tracking-[0.05em] text-[var(--subtle-foreground)]">
                    Issuance
                  </span>
                  <IssuancePill status={instance.issuance_status} />
                  <span className="ml-1 text-[9.5px] font-semibold uppercase tracking-[0.05em] text-[var(--subtle-foreground)]">
                    Deploy
                  </span>
                  <DeploymentPill outcome={instance.deployment_outcome} />
                </div>
                <span className="font-mono text-[9.5px] text-[var(--subtle-foreground)] tabular-nums">
                  {instance.key_algorithm} · rekey={String(instance.rekey)}
                  {expiryDays !== null ? ` · ${expiryDays}d` : ""}
                </span>
              </div>

              {actionError && (
                <div className="rounded-[var(--radius-control)] border border-[var(--status-error-border)] bg-[var(--status-error-bg)] px-2.5 py-1.5 font-mono text-[10.5px] text-[var(--status-error-fg)]">
                  {actionError}
                </div>
              )}
            </SheetHeader>

            <div className="flex flex-1 flex-col gap-3 overflow-y-auto px-4 py-3">
              <div className="rounded-[var(--radius-panel)] border border-[var(--border)] bg-[var(--surface-subtle)] p-2.5">
                <div className="grid grid-cols-4 gap-2 border-b border-[var(--border-inner)] pb-2 font-mono text-[11px] tabular-nums">
                  <div>
                    <div className="font-sans text-[9.5px] uppercase tracking-[0.06em] text-[var(--subtle-foreground)]">
                      Generation
                    </div>
                    <div className="mt-0.5 font-semibold">
                      gen-{instance.desired_generation} / obs {instance.observed_generation}
                    </div>
                  </div>
                  <div>
                    <div className="font-sans text-[9.5px] uppercase tracking-[0.06em] text-[var(--subtle-foreground)]">
                      Observed rev
                    </div>
                    <div className="mt-0.5 truncate font-semibold">
                      {instance.observed_revision ?? "none"}
                    </div>
                  </div>
                  <div>
                    <div className="font-sans text-[9.5px] uppercase tracking-[0.06em] text-[var(--subtle-foreground)]">
                      Deploy epoch
                    </div>
                    <div className="mt-0.5 font-semibold">
                      e{instance.deployment_epoch} (last {instance.last_attempted_epoch})
                    </div>
                  </div>
                  <div>
                    <div className="font-sans text-[9.5px] uppercase tracking-[0.06em] text-[var(--subtle-foreground)]">
                      Target
                    </div>
                    <div className="mt-0.5 truncate font-semibold">
                      {instance.adapter} :{instance.listen_port}
                    </div>
                  </div>
                </div>
                <div className="mt-2 flex items-center justify-between gap-2">
                  <div className="min-w-0">
                    <div className="font-sans text-[9.5px] uppercase tracking-[0.06em] text-[var(--subtle-foreground)]">
                      {instance.observed_fingerprint_sha256
                        ? "Observed leaf SHA-256 fingerprint"
                        : "Issued leaf SHA-256 fingerprint"}
                    </div>
                    <div className="mt-0.5 break-all font-mono text-[10.5px] leading-tight text-[var(--foreground)]">
                      {fingerprint ?? "No certificate issued yet"}
                    </div>
                  </div>
                  {fingerprint && (
                    <Button
                      variant="secondary"
                      size="icon"
                      className="size-6 shrink-0"
                      onClick={() => handleCopyFingerprint(fingerprint)}
                      aria-label="Copy SHA-256 fingerprint"
                    >
                      {copiedFp ? (
                        <Check className="size-3 text-[var(--status-ok-fg)]" />
                      ) : (
                        <Copy className="size-3" />
                      )}
                    </Button>
                  )}
                </div>
              </div>

              <section>
                <div className="mb-1.5 flex items-center justify-between">
                  <h3 className="text-[10.5px] font-semibold uppercase tracking-[0.06em] text-[var(--muted-foreground)]">
                    Lifecycle steps (6)
                  </h3>
                  <span className="font-mono text-[10px] text-[var(--subtle-foreground)]">
                    {instance.delegated_cname_target}
                  </span>
                </div>
                <div className="grid grid-cols-6 gap-1.5">
                  {instance.lifecycle.map((step, index) => (
                    <div
                      key={step.id}
                      title={`${step.label}: ${step.detail}`}
                      className={cn(
                        "flex flex-col gap-1 rounded-[var(--radius-control)] border p-2",
                        step.state === "failed"
                          ? "border-[var(--status-error-border)] bg-[var(--status-error-bg)]"
                          : step.state === "active"
                            ? "border-[var(--status-info-border)] bg-[var(--status-info-bg)]"
                            : "border-[var(--border)] bg-[var(--surface-subtle)]",
                      )}
                    >
                      <div className="flex items-center justify-between">
                        <StepIcon state={step.state} />
                        <span className="font-mono text-[9.5px] text-[var(--subtle-foreground)] tabular-nums">
                          {index + 1}/6
                        </span>
                      </div>
                      <div
                        className={cn(
                          "text-[10.5px] font-semibold leading-tight",
                          step.state === "failed"
                            ? "text-[var(--status-error-fg)]"
                            : "text-[var(--foreground)]",
                        )}
                      >
                        {step.short_label}
                      </div>
                      <div
                        className={cn(
                          "truncate font-mono text-[9.5px] tabular-nums",
                          step.state === "failed"
                            ? "text-[var(--status-error-fg)]/85"
                            : "text-[var(--muted-foreground)]",
                        )}
                      >
                        {step.timestamp ? formatUtcShort(step.timestamp).slice(11, 19) : step.state}
                      </div>
                    </div>
                  ))}
                </div>
              </section>

              <section>
                <div className="mb-1.5 flex items-center justify-between">
                  <h3 className="text-[10.5px] font-semibold uppercase tracking-[0.06em] text-[var(--muted-foreground)]">
                    Agent logs and probe output
                  </h3>
                  <span className="font-mono text-[10px] text-[var(--subtle-foreground)]">
                    {instance.agent_hostname}
                  </span>
                </div>
                <pre className="max-h-[184px] overflow-y-auto whitespace-pre-wrap break-words rounded-[var(--radius-control)] border border-[var(--terminal-border)] bg-[var(--terminal-bg)] p-2.5 font-mono text-[9.75px] leading-[1.45]">
                  {logsText.split("\n").map((line, idx) => (
                    <div key={idx} className={colorLogLine(line)}>
                      {line}
                    </div>
                  ))}
                </pre>
              </section>

              <section
                className={cn(
                  "rounded-[var(--radius-panel)] border p-2.5",
                  instance.rate_limit.blocked && !instance.rate_limit.override_enabled
                    ? "border-[var(--status-warn-border)] bg-[var(--status-warn-bg)]"
                    : "border-[var(--border)] bg-[var(--surface-subtle)]",
                )}
              >
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <ShieldAlert className="size-3.5 shrink-0 text-[var(--foreground)]" />
                      <span className="text-[11.5px] font-semibold">RateLimitBucket</span>
                      <span className="font-mono text-[11px] font-semibold tabular-nums">
                        {instance.rate_limit.used_count}/{instance.rate_limit.limit} in{" "}
                        {instance.rate_limit.window_days}d
                      </span>
                      {instance.rate_limit.override_enabled && (
                        <span className="rounded-[var(--radius-pill)] border border-[var(--status-ok-border)] bg-[var(--status-ok-bg)] px-1.5 py-0.5 font-mono text-[9.5px] font-semibold text-[var(--status-ok-fg)]">
                          operator_override=true
                        </span>
                      )}
                    </div>
                    <p className="mt-1 font-mono text-[10px] text-[var(--muted-foreground)]">
                      hash={instance.rate_limit.identifiers_hash.slice(0, 12)}..
                      {instance.rate_limit.retry_after_at
                        ? ` · next slot ${formatUtcShort(instance.rate_limit.retry_after_at)}Z`
                        : ""}
                    </p>
                  </div>

                  <Button
                    size="sm"
                    disabled={
                      busyAction === "override" ||
                      instance.has_pending_csr ||
                      instance.order !== null
                    }
                    variant={
                      instance.rate_limit.override_enabled
                        ? "secondary"
                        : instance.rate_limit.blocked
                          ? "destructive"
                          : "outline"
                    }
                    onClick={() =>
                      onToggleOverride(instance.id, !instance.rate_limit.override_enabled)
                    }
                  >
                    {instance.rate_limit.override_enabled
                      ? "Revoke override"
                      : "Override cap"}
                  </Button>
                </div>

                <div className="mt-2 grid grid-cols-5 gap-1">
                  {Array.from({ length: instance.rate_limit.limit }).map((_, slot) => {
                    const entry = instance.rate_limit.entries[slot]
                    return (
                      <div
                        key={slot}
                        title={
                          entry
                            ? `${entry.order_id ?? "reserved"} (${entry.issued_at})${entry.ari_exempt ? " ARI exempt" : ""}`
                            : "Unused slot"
                        }
                        className={cn(
                          "h-2 rounded-[var(--radius-pill)] border border-[var(--border)]",
                          entry
                            ? entry.ari_exempt
                              ? "bg-[var(--signal-info)]"
                              : instance.rate_limit.used_count >= instance.rate_limit.limit
                                ? "bg-[var(--signal-error)]"
                                : "bg-[var(--foreground)]"
                            : "bg-[var(--surface)]",
                        )}
                      />
                    )
                  })}
                </div>
              </section>

              <section>
                <div className="mb-1.5 flex items-center justify-between">
                  <h3 className="text-[10.5px] font-semibold uppercase tracking-[0.06em] text-[var(--muted-foreground)]">
                    Audit timeline
                  </h3>
                  <span className="font-mono text-[10px] text-[var(--subtle-foreground)] tabular-nums">
                    {instance.audit_events.length} events
                  </span>
                </div>
                <div className="divide-y divide-[var(--border-inner)] rounded-[var(--radius-panel)] border border-[var(--border)] bg-[var(--surface)]">
                  {instance.audit_events.map((event) => (
                    <div
                      key={event.id}
                      className="flex items-start gap-2.5 px-3 py-2 text-[11px]"
                    >
                      <span
                        className={cn(
                          "mt-1.5 size-2 shrink-0 rounded-full border border-[var(--signal-border)]",
                          event.tone === "ok" && "bg-[var(--signal-ok)]",
                          event.tone === "info" && "bg-[var(--signal-info)]",
                          event.tone === "warn" && "bg-[var(--signal-warn)]",
                          event.tone === "error" && "bg-[var(--signal-error)]",
                          event.tone === "stale" && "bg-[var(--signal-stale)]",
                          event.tone === "neutral" && "bg-[var(--subtle-foreground)]",
                        )}
                      />
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center justify-between gap-2">
                          <span className="truncate font-mono text-[10.5px] font-semibold">
                            {event.event_type}
                          </span>
                          <span className="shrink-0 font-mono text-[10px] text-[var(--subtle-foreground)] tabular-nums">
                            {event.actor} · {formatRelative(event.created_at, serverTime)}
                          </span>
                        </div>
                        <p className="mt-0.5 truncate text-[11px] text-[var(--muted-foreground)]">
                          {event.summary}
                        </p>
                      </div>
                    </div>
                  ))}
                  {instance.audit_events.length === 0 && (
                    <div className="px-3 py-4 text-center text-[11px] text-[var(--muted-foreground)]">
                      No audit events recorded for this instance yet.
                    </div>
                  )}
                </div>
              </section>
            </div>
          </>
        )}
      </SheetContent>
    </Sheet>
  )
}
