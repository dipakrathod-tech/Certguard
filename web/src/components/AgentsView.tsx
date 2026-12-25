import { useState } from "react"
import { Plus, ShieldOff } from "lucide-react"

import { SimpleStatusBadge } from "@/components/StatusPill"
import { Button } from "@/components/ui/button"
import { Card } from "@/components/ui/card"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import { daysUntil, formatRelative, formatUtcShort } from "@/lib/format"
import type { AgentListResponse } from "@/lib/schema"
import { cn } from "@/lib/utils"

interface AgentsViewProps {
  data: AgentListResponse
  busyAgentId: string | null
  onOpenAddServer: () => void
  onRevokeAgent: (agentId: string) => void
}

export function AgentsView({
  data,
  busyAgentId,
  onOpenAddServer,
  onRevokeAgent,
}: AgentsViewProps) {
  const [confirmRevokeId, setConfirmRevokeId] = useState<string | null>(null)
  const onlineCount = data.agents.filter((a) => a.status === "online").length
  const offlineCount = data.agents.filter((a) => a.status === "offline").length
  const revokedCount = data.agents.filter((a) => a.status === "revoked").length

  return (
    <div className="flex flex-col gap-3.5">
      <div className="flex flex-wrap items-center justify-between gap-2.5">
        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] tabular-nums">
          <SimpleStatusBadge label={`${onlineCount} online`} tone="ok" />
          <SimpleStatusBadge
            label={`${offlineCount} offline`}
            tone={offlineCount > 0 ? "warn" : "neutral"}
          />
          <SimpleStatusBadge label={`${revokedCount} revoked`} tone="stale" />
          <span className="ml-1 text-[var(--subtle-foreground)]">
            {data.pending_tokens.length} pending join token
            {data.pending_tokens.length === 1 ? "" : "s"}
          </span>
        </div>
        <Button size="sm" onClick={onOpenAddServer}>
          <Plus className="size-3" />
          Add server
        </Button>
      </div>

      <Card className="overflow-hidden">
        <Table>
          <TableHeader>
            <TableRow className="hover:bg-transparent">
              <TableHead>Agent / Hostname</TableHead>
              <TableHead>Status</TableHead>
              <TableHead>Last heartbeat</TableHead>
              <TableHead>mTLS expiry</TableHead>
              <TableHead>Adapters</TableHead>
              <TableHead className="text-right">Instances</TableHead>
              <TableHead className="text-right">Action</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {data.agents.map((agent) => {
              const certDays = daysUntil(agent.cert_not_after, data.server_time)
              const confirming = confirmRevokeId === agent.id
              return (
                <TableRow key={agent.id}>
                  <TableCell>
                    <div className="font-mono text-[12px] font-semibold">
                      {agent.hostname}
                    </div>
                    <div className="mt-0.5 font-mono text-[10.5px] text-[var(--subtle-foreground)]">
                      {agent.id}
                    </div>
                  </TableCell>
                  <TableCell className="whitespace-nowrap">
                    <SimpleStatusBadge
                      label={agent.status}
                      tone={
                        agent.status === "online"
                          ? "ok"
                          : agent.status === "offline"
                            ? "warn"
                            : "stale"
                      }
                    />
                  </TableCell>
                  <TableCell className="whitespace-nowrap font-mono text-[11px] text-[var(--muted-foreground)] tabular-nums">
                    {formatRelative(agent.last_heartbeat_at, data.server_time)}
                  </TableCell>
                  <TableCell className="whitespace-nowrap font-mono text-[11px] tabular-nums">
                    <span
                      className={cn(
                        certDays !== null &&
                          certDays <= 21 &&
                          agent.status !== "revoked"
                          ? "font-semibold text-[var(--status-warn-fg)]"
                          : "text-[var(--muted-foreground)]",
                      )}
                    >
                      {certDays !== null ? `${certDays}d` : "-"}
                    </span>
                  </TableCell>
                  <TableCell className="whitespace-nowrap font-mono text-[11px] text-[var(--muted-foreground)]">
                    {agent.supported_adapters.join(", ")}
                  </TableCell>
                  <TableCell className="whitespace-nowrap text-right font-mono text-[11px] tabular-nums">
                    {agent.instance_count}
                  </TableCell>
                  <TableCell className="whitespace-nowrap text-right">
                    {agent.status === "revoked" ? (
                      <span className="font-mono text-[10.5px] text-[var(--subtle-foreground)]">
                        {agent.revoked_at ? formatUtcShort(agent.revoked_at) : "revoked"}
                      </span>
                    ) : confirming ? (
                      <div className="inline-flex items-center gap-1.5">
                        <Button
                          size="sm"
                          variant="destructive"
                          disabled={busyAgentId === agent.id}
                          onClick={() => {
                            setConfirmRevokeId(null)
                            onRevokeAgent(agent.id)
                          }}
                        >
                          Confirm revoke
                        </Button>
                        <Button
                          size="sm"
                          variant="secondary"
                          onClick={() => setConfirmRevokeId(null)}
                        >
                          Cancel
                        </Button>
                      </div>
                    ) : (
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={busyAgentId === agent.id}
                        onClick={() => setConfirmRevokeId(agent.id)}
                      >
                        <ShieldOff className="size-3" />
                        Revoke
                      </Button>
                    )}
                  </TableCell>
                </TableRow>
              )
            })}
            {data.agents.length === 0 && (
              <TableRow className="hover:bg-transparent">
                <TableCell
                  colSpan={7}
                  className="py-10 text-center text-xs text-[var(--muted-foreground)]"
                >
                  No agents enrolled yet. Use Add server to create a single-use join token.
                </TableCell>
              </TableRow>
            )}
          </TableBody>
        </Table>
      </Card>

      {data.pending_tokens.length > 0 && (
        <Card className="overflow-hidden">
          <div className="border-b border-[var(--border-inner)] bg-[var(--surface-subtle)] px-4 py-2 text-[10.5px] font-semibold uppercase tracking-[0.06em] text-[var(--muted-foreground)]">
            Active unconsumed join tokens
          </div>
          <Table>
            <TableHeader>
              <TableRow className="hover:bg-transparent">
                <TableHead>Token ID</TableHead>
                <TableHead>Created (UTC)</TableHead>
                <TableHead>Expires (UTC)</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {data.pending_tokens.map((tok) => (
                <TableRow key={tok.id}>
                  <TableCell className="font-mono text-[11px]">{tok.id}</TableCell>
                  <TableCell className="font-mono text-[11px] text-[var(--muted-foreground)] tabular-nums">
                    {formatUtcShort(tok.created_at)}
                  </TableCell>
                  <TableCell className="font-mono text-[11px] text-[var(--muted-foreground)] tabular-nums">
                    {formatUtcShort(tok.expires_at)}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </Card>
      )}
    </div>
  )
}
