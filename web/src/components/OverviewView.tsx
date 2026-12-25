import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  RefreshCw,
  ServerOff,
  ShieldCheck,
} from "lucide-react"

import {
  DeploymentPill,
  IssuancePill,
  SimpleStatusBadge,
} from "@/components/StatusPill"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { daysUntil, formatRelative, shortHost } from "@/lib/format"
import type { OverviewResponse } from "@/lib/schema"
import { cn } from "@/lib/utils"

interface OverviewViewProps {
  data: OverviewResponse
  onOpenInstance: (instanceId: string) => void
  onGoCertificates: () => void
  onGoAgents: () => void
}

const DOT_CLASS: Record<string, string> = {
  ok: "bg-[var(--signal-ok)] border border-[var(--signal-border)]",
  info: "bg-[var(--signal-info)] border border-[var(--signal-border)]",
  warn: "bg-[var(--signal-warn)] border border-[var(--signal-border)]",
  error: "bg-[var(--signal-error)] border border-[var(--signal-border)]",
  stale: "bg-[var(--signal-stale)] border border-[var(--signal-border)]",
  neutral: "bg-[#a8a29e] border border-[var(--signal-border)]",
}

export function OverviewView({
  data,
  onOpenInstance,
  onGoCertificates,
  onGoAgents,
}: OverviewViewProps) {
  const { kpis, outcome_counts, attention_instances, recent_activity, agents } = data
  const totalOutcome = Math.max(
    1,
    outcome_counts.verified +
      outcome_counts.rolled_back +
      outcome_counts.rejected_validation +
      outcome_counts.pending,
  )
  const offlineAgent = agents.find((a) => a.status === "offline")
  const onlineCount = agents.filter((a) => a.status === "online").length

  const kpiCards = [
    {
      label: "Active certificates",
      value: kpis.active_certificates,
      sub: `${kpis.verified_deployments} verified · ${kpis.skipped_stale_instances} skipped_stale`,
      icon: ShieldCheck,
      tone: "ok" as const,
      onClick: onGoCertificates,
    },
    {
      label: "Upcoming renewals",
      value: kpis.upcoming_renewals,
      sub: `${kpis.renewing_count} renew · ${kpis.pending_dns_count} dns · ${kpis.rate_limited_count} capped`,
      icon: RefreshCw,
      tone: "info" as const,
      onClick: onGoCertificates,
    },
    {
      label: "Failed deployments",
      value: kpis.failed_deployments,
      sub: `${kpis.rolled_back_count} rolled_back · ${kpis.rejected_validation_count} rejected`,
      icon: AlertTriangle,
      tone: kpis.failed_deployments > 0 ? ("error" as const) : ("ok" as const),
      onClick: onGoCertificates,
    },
    {
      label: "Offline agents",
      value: kpis.offline_agents,
      sub: offlineAgent
        ? `${shortHost(offlineAgent.hostname)} · ${formatRelative(offlineAgent.last_heartbeat_at, data.server_time)}`
        : "All active mTLS sessions connected",
      icon: ServerOff,
      tone: kpis.offline_agents > 0 ? ("warn" as const) : ("ok" as const),
      onClick: onGoAgents,
    },
  ]

  return (
    <div className="flex flex-col gap-3.5">
      <div className="grid grid-cols-4 gap-3">
        {kpiCards.map((kpi) => {
          const Icon = kpi.icon
          return (
            <button
              key={kpi.label}
              type="button"
              onClick={kpi.onClick}
              className="group cursor-pointer rounded-[var(--radius-panel)] text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--ring)]"
            >
              <Card className="h-full transition-colors group-hover:bg-[var(--surface-hover)]">
                <CardContent className="px-3.5 py-3">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[11px] font-medium uppercase tracking-[0.05em] text-[var(--muted-foreground)]">
                      {kpi.label}
                    </span>
                    <span
                      className={cn(
                        "inline-flex size-6 items-center justify-center rounded-[var(--radius-control)] border",
                        kpi.tone === "ok" &&
                          "border-[var(--status-ok-border)] bg-[var(--status-ok-bg)] text-[var(--status-ok-fg)]",
                        kpi.tone === "info" &&
                          "border-[var(--status-info-border)] bg-[var(--status-info-bg)] text-[var(--status-info-fg)]",
                        kpi.tone === "warn" &&
                          "border-[var(--status-warn-border)] bg-[var(--status-warn-bg)] text-[var(--status-warn-fg)]",
                        kpi.tone === "error" &&
                          "border-[var(--status-error-border)] bg-[var(--status-error-bg)] text-[var(--status-error-fg)]",
                      )}
                    >
                      <Icon className="size-3.5" aria-hidden="true" />
                    </span>
                  </div>
                  <div className="mt-2 flex items-baseline gap-2">
                    <span className="text-[26px] font-semibold leading-none tracking-[-0.03em] tabular-nums">
                      {kpi.value}
                    </span>
                  </div>
                  <p className="mt-1.5 truncate font-mono text-[10.5px] text-[var(--muted-foreground)]">
                    {kpi.sub}
                  </p>
                </CardContent>
              </Card>
            </button>
          )
        })}
      </div>

      <div className="grid grid-cols-12 items-start gap-3.5">
        <Card className="col-span-7 overflow-hidden">
          <CardHeader className="flex-row items-center justify-between border-b border-[var(--border-inner)] px-4 py-2.5">
            <div className="flex min-w-0 flex-col gap-0.5">
              <CardTitle>Activity feed</CardTitle>
              <span className="truncate font-mono text-[10.5px] text-[var(--subtle-foreground)]">
                ACME orders, DeploymentReported, and fencing events
              </span>
            </div>
            <Button variant="secondary" size="sm" onClick={onGoCertificates}>
              Inspect certificates
              <ArrowRight className="size-3" />
            </Button>
          </CardHeader>
          <div className="divide-y divide-[var(--border-inner)]">
            {recent_activity.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => item.instance_id && onOpenInstance(item.instance_id)}
                className={cn(
                  "flex w-full items-start gap-3 px-4 py-[9px] text-left transition-colors",
                  item.instance_id
                    ? "cursor-pointer hover:bg-[var(--surface-hover)]"
                    : "cursor-default",
                )}
              >
                <span
                  className={cn("mt-1.5 size-2.5 shrink-0 rounded-full", DOT_CLASS[item.tone])}
                  aria-hidden="true"
                />
                <div className="min-w-0 flex-1">
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex min-w-0 items-center gap-2">
                      <span className="truncate font-mono text-xs font-medium">
                        {item.domain ?? item.entity_id}
                      </span>
                      <span className="shrink-0 font-mono text-[10px] text-[var(--subtle-foreground)]">
                        {item.event_type}
                      </span>
                    </div>
                    <SimpleStatusBadge label={item.outcome_label} tone={item.tone} />
                  </div>
                  <div className="mt-1 flex items-center justify-between gap-3">
                    <p className="truncate text-[11.5px] text-[var(--muted-foreground)]">
                      {item.summary}
                    </p>
                    <span className="shrink-0 whitespace-nowrap font-mono text-[10.5px] text-[var(--subtle-foreground)] tabular-nums">
                      {formatRelative(item.created_at, data.server_time)}
                    </span>
                  </div>
                </div>
              </button>
            ))}
            {recent_activity.length === 0 && (
              <div className="px-4 py-8 text-center text-xs text-[var(--muted-foreground)]">
                No audit activity recorded yet.
              </div>
            )}
          </div>
        </Card>

        <div className="col-span-5 flex flex-col gap-3">
          <Card className="overflow-hidden">
            <CardHeader className="flex-row items-center justify-between border-b border-[var(--border-inner)] px-4 py-2.5">
              <CardTitle>Attention required</CardTitle>
              <span className="font-mono text-[10.5px] text-[var(--subtle-foreground)] tabular-nums">
                {attention_instances.length} instances
              </span>
            </CardHeader>
            <div className="divide-y divide-[var(--border-inner)]">
              {attention_instances.map((inst) => (
                <button
                  key={inst.id}
                  type="button"
                  onClick={() => onOpenInstance(inst.id)}
                  className="flex w-full cursor-pointer flex-col gap-1.5 px-4 py-2 text-left transition-colors hover:bg-[var(--surface-hover)]"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate font-mono text-xs font-semibold">
                      {inst.primary_domain}
                    </span>
                    <span className="shrink-0 font-mono text-[10.5px] text-[var(--subtle-foreground)] tabular-nums">
                      gen-{inst.desired_generation} · e{inst.deployment_epoch}
                    </span>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <IssuancePill status={inst.issuance_status} />
                    <DeploymentPill outcome={inst.deployment_outcome} />
                  </div>
                  {inst.last_error && (
                    <p className="line-clamp-1 text-[11px] text-[var(--muted-foreground)]">
                      {inst.last_error}
                    </p>
                  )}
                </button>
              ))}
              {attention_instances.length === 0 && (
                <div className="px-4 py-6 text-center text-xs text-[var(--muted-foreground)]">
                  No instances require attention.
                </div>
              )}
            </div>
          </Card>

          <Card className="overflow-hidden">
            <CardHeader className="flex-row items-center justify-between border-b border-[var(--border-inner)] px-4 py-2.5">
              <CardTitle>Deployment outcomes</CardTitle>
              <span className="font-mono text-[10.5px] text-[var(--subtle-foreground)] tabular-nums">
                {kpis.active_certificates} total
              </span>
            </CardHeader>
            <CardContent className="px-4 pb-2.5 pt-2.5">
              <div className="flex h-2.5 w-full overflow-hidden rounded-[var(--radius-control)] border border-[var(--border)] bg-[var(--surface-subtle)]">
                {outcome_counts.verified > 0 && (
                  <div
                    style={{ width: `${(outcome_counts.verified / totalOutcome) * 100}%` }}
                    className="border-r border-[var(--signal-border)] bg-[var(--signal-ok)]"
                    title={`verified: ${outcome_counts.verified}`}
                  />
                )}
                {outcome_counts.rolled_back > 0 && (
                  <div
                    style={{ width: `${(outcome_counts.rolled_back / totalOutcome) * 100}%` }}
                    className="border-r border-[var(--signal-border)] bg-[var(--signal-warn)]"
                    title={`rolled_back: ${outcome_counts.rolled_back}`}
                  />
                )}
                {outcome_counts.rejected_validation > 0 && (
                  <div
                    style={{
                      width: `${(outcome_counts.rejected_validation / totalOutcome) * 100}%`,
                    }}
                    className="border-r border-[var(--signal-border)] bg-[var(--signal-error)]"
                    title={`rejected_validation: ${outcome_counts.rejected_validation}`}
                  />
                )}
              </div>
              <div className="mt-2 grid grid-cols-2 gap-x-4 gap-y-1 font-mono text-[10.5px]">
                <div className="flex items-center justify-between">
                  <span className="flex items-center gap-1.5 text-[var(--muted-foreground)]">
                    <span className="size-2.5 rounded-full border border-[var(--signal-border)] bg-[var(--signal-ok)]" />
                    verified
                  </span>
                  <span className="font-semibold tabular-nums">{outcome_counts.verified}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="flex items-center gap-1.5 text-[var(--muted-foreground)]">
                    <span className="size-2.5 rounded-full border border-[var(--signal-border)] bg-[var(--signal-warn)]" />
                    rolled_back
                  </span>
                  <span className="font-semibold tabular-nums">{outcome_counts.rolled_back}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="flex items-center gap-1.5 text-[var(--muted-foreground)]">
                    <span className="size-2.5 rounded-full border border-[var(--signal-border)] bg-[var(--signal-error)]" />
                    rejected_validation
                  </span>
                  <span className="font-semibold tabular-nums">
                    {outcome_counts.rejected_validation}
                  </span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="flex items-center gap-1.5 text-[var(--muted-foreground)]">
                    <span className="size-2.5 rounded-full border border-[var(--signal-border)] bg-[var(--signal-stale)]" />
                    pending
                  </span>
                  <span className="font-semibold tabular-nums">{outcome_counts.pending}</span>
                </div>
              </div>
            </CardContent>
          </Card>

          <Card className="overflow-hidden">
            <CardHeader className="flex-row items-center justify-between border-b border-[var(--border-inner)] px-4 py-2.5">
              <CardTitle>Connected agents</CardTitle>
              <span className="font-mono text-[10.5px] text-[var(--subtle-foreground)] tabular-nums">
                {onlineCount}/{agents.length} online
              </span>
            </CardHeader>
            <div className="divide-y divide-[var(--border-inner)]">
              {agents.map((agent) => {
                const certDays = daysUntil(agent.cert_not_after, data.server_time)
                return (
                  <div
                    key={agent.id}
                    className="flex items-center justify-between px-4 py-1.5 text-xs"
                  >
                    <div className="flex min-w-0 items-center gap-2">
                      {agent.status === "online" ? (
                        <CheckCircle2 className="size-3.5 shrink-0 text-[var(--status-ok-fg)]" />
                      ) : (
                        <ServerOff className="size-3.5 shrink-0 text-[var(--signal-error)]" />
                      )}
                      <span className="truncate font-mono text-[11px]">
                        {shortHost(agent.hostname)}
                      </span>
                    </div>
                    <div className="flex shrink-0 items-center gap-3 font-mono text-[10.5px] text-[var(--muted-foreground)] tabular-nums">
                      <span>{agent.status === "revoked" ? "revoked" : formatRelative(agent.last_heartbeat_at, data.server_time)}</span>
                      {certDays !== null && (
                        <span
                          className={cn(
                            certDays <= 21 && "font-semibold text-[var(--status-warn-fg)]",
                          )}
                        >
                          mTLS {certDays}d
                        </span>
                      )}
                    </div>
                  </div>
                )
              })}
              {agents.length === 0 && (
                <div className="px-4 py-5 text-center text-xs text-[var(--muted-foreground)]">
                  No agents enrolled yet.
                </div>
              )}
            </div>
          </Card>
        </div>
      </div>
    </div>
  )
}
