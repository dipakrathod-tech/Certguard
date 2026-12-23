import { useState } from "react"
import { Plus, Search, ServerOff } from "lucide-react"

import { DeploymentPill, IssuancePill } from "@/components/StatusPill"
import { Button } from "@/components/ui/button"
import { Card } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import { daysUntil, shortFingerprint, shortHost } from "@/lib/format"
import type { CertificateListResponse } from "@/lib/schema"
import { cn } from "@/lib/utils"

type FilterKey = "all" | "attention" | "renewing"

interface CertificatesViewProps {
  data: CertificateListResponse
  selectedId: string | null
  onSelect: (id: string) => void
  onOpenNew: () => void
}

export function CertificatesView({
  data,
  selectedId,
  onSelect,
  onOpenNew,
}: CertificatesViewProps) {
  const [query, setQuery] = useState("")
  const [filter, setFilter] = useState<FilterKey>("all")
  const drawerOpen = selectedId !== null
  const instances = data.items

  const filtered = instances.filter((item) => {
    const needle = query.trim().toLowerCase()
    const matchesQuery =
      needle === "" ||
      item.primary_domain.toLowerCase().includes(needle) ||
      item.id.toLowerCase().includes(needle) ||
      item.agent_hostname.toLowerCase().includes(needle) ||
      (item.deployment_outcome ?? "pending").toLowerCase().includes(needle) ||
      item.issuance_status.toLowerCase().includes(needle)

    if (!matchesQuery) return false
    if (filter === "attention") {
      return (
        item.deployment_outcome === "rolled_back" ||
        item.deployment_outcome === "rejected_validation" ||
        item.issuance_status === "rate_limited" ||
        item.issuance_status === "failed"
      )
    }
    if (filter === "renewing") {
      return (
        item.issuance_status === "renewing" ||
        item.issuance_status === "pending_dns" ||
        item.issuance_status === "awaiting_csr"
      )
    }
    return true
  })

  const attentionCount = instances.filter(
    (item) =>
      item.deployment_outcome === "rolled_back" ||
      item.deployment_outcome === "rejected_validation" ||
      item.issuance_status === "rate_limited" ||
      item.issuance_status === "failed",
  ).length
  const renewingCount = instances.filter(
    (item) =>
      item.issuance_status === "renewing" ||
      item.issuance_status === "pending_dns" ||
      item.issuance_status === "awaiting_csr",
  ).length

  const filters: { key: FilterKey; label: string; count: number }[] = [
    { key: "all", label: "All instances", count: instances.length },
    { key: "attention", label: "Attention", count: attentionCount },
    { key: "renewing", label: "In progress", count: renewingCount },
  ]

  return (
    <div className="flex flex-col gap-3.5">
      <div className="flex flex-wrap items-center justify-between gap-2.5">
        <div className="flex items-center gap-1.5">
          {filters.map((item) => (
            <button
              key={item.key}
              type="button"
              onClick={() => setFilter(item.key)}
              className={cn(
                "inline-flex h-7 cursor-pointer items-center gap-1.5 rounded-[var(--radius-control)] border-[length:var(--border-width-control)] px-2.5 text-[11px] font-medium transition-colors",
                filter === item.key
                  ? "border-[var(--control-border)] bg-[var(--primary)] text-[var(--primary-foreground)] shadow-[var(--shadow-button)]"
                  : "border-[var(--border)] bg-[var(--surface)] text-[var(--muted-foreground)] hover:bg-[var(--surface-hover)] hover:text-[var(--foreground)]",
              )}
            >
              <span>{item.label}</span>
              <span className="font-mono text-[10px] opacity-80 tabular-nums">
                {item.count}
              </span>
            </button>
          ))}
        </div>

        <div className="flex items-center gap-2">
          <div className="relative w-64">
            <Search
              className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-[var(--subtle-foreground)]"
              aria-hidden="true"
            />
            <Input
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="Filter domain, outcome, instance..."
              className="h-7 bg-[var(--surface)] pl-8 text-[11.5px]"
              aria-label="Filter certificates"
            />
          </div>
          <Button size="sm" onClick={onOpenNew}>
            <Plus className="size-3" />
            New certificate
          </Button>
        </div>
      </div>

      <Card className="overflow-hidden">
        <Table>
          <TableHeader>
            <TableRow className="hover:bg-transparent">
              <TableHead className={cn(drawerOpen && "px-2")}>
                Certificate / Instance
              </TableHead>
              <TableHead className={cn(drawerOpen && "px-1.5")}>Issuance</TableHead>
              <TableHead className={cn(drawerOpen && "px-1.5")}>Deployment</TableHead>
              {!drawerOpen && <TableHead>Revision / Epoch</TableHead>}
              {!drawerOpen && <TableHead>Agent</TableHead>}
              {!drawerOpen && <TableHead>SHA-256</TableHead>}
              {!drawerOpen && <TableHead className="text-right">Expiry</TableHead>}
            </TableRow>
          </TableHeader>
          <TableBody>
            {filtered.map((inst) => {
              const isSelected = inst.id === selectedId
              const expiryDays = daysUntil(inst.not_after, data.server_time)
              return (
                <TableRow
                  key={inst.id}
                  data-selected={isSelected}
                  onClick={() => onSelect(inst.id)}
                  className="cursor-pointer"
                >
                  <TableCell
                    className={cn(drawerOpen ? "max-w-[180px] px-2" : "min-w-[200px]")}
                  >
                    <div className="flex items-center gap-1.5">
                      <span className="truncate font-mono text-[12px] font-semibold text-[var(--foreground)]">
                        {inst.primary_domain}
                      </span>
                      {inst.agent_status !== "online" && (
                        <ServerOff
                          className="size-3 shrink-0 text-[var(--signal-error)]"
                          aria-label={`Agent ${inst.agent_status}`}
                        />
                      )}
                    </div>
                    <div className="mt-0.5 flex items-center gap-1.5 font-mono text-[10.5px] text-[var(--subtle-foreground)]">
                      <span>{inst.id.slice(0, 12)}</span>
                      <span>·</span>
                      <span>{shortHost(inst.agent_hostname)}</span>
                    </div>
                  </TableCell>
                  <TableCell className={cn("whitespace-nowrap", drawerOpen && "px-1.5")}>
                    <IssuancePill status={inst.issuance_status} />
                  </TableCell>
                  <TableCell className={cn("whitespace-nowrap", drawerOpen && "px-1.5")}>
                    <DeploymentPill outcome={inst.deployment_outcome} />
                  </TableCell>
                  {!drawerOpen && (
                    <TableCell className="whitespace-nowrap font-mono text-[11px] tabular-nums">
                      <div className="font-medium text-[var(--foreground)]">
                        {inst.observed_revision ?? inst.latest_issued_revision ?? "unissued"}
                      </div>
                      <div className="mt-0.5 text-[10.5px] text-[var(--subtle-foreground)]">
                        epoch {inst.deployment_epoch} · gen-{inst.desired_generation} desired
                      </div>
                    </TableCell>
                  )}
                  {!drawerOpen && (
                    <TableCell className="whitespace-nowrap font-mono text-[11px] text-[var(--muted-foreground)]">
                      <div>
                        {inst.adapter} :{inst.listen_port}
                      </div>
                      <div className="mt-0.5 text-[10.5px] text-[var(--subtle-foreground)]">
                        {inst.agent_status}
                      </div>
                    </TableCell>
                  )}
                  {!drawerOpen && (
                    <TableCell className="whitespace-nowrap font-mono text-[11px] text-[var(--muted-foreground)]">
                      {shortFingerprint(
                        inst.observed_fingerprint_sha256 ??
                          inst.latest_issued_fingerprint_sha256,
                      )}
                    </TableCell>
                  )}
                  {!drawerOpen && (
                    <TableCell className="whitespace-nowrap text-right font-mono text-[11px] tabular-nums">
                      {expiryDays === null ? (
                        <span className="text-[var(--subtle-foreground)]">-</span>
                      ) : (
                        <span
                          className={cn(
                            expiryDays <= 14
                              ? "font-semibold text-[var(--status-warn-fg)]"
                              : "text-[var(--muted-foreground)]",
                          )}
                        >
                          {expiryDays}d
                        </span>
                      )}
                    </TableCell>
                  )}
                </TableRow>
              )
            })}
            {filtered.length === 0 && (
              <TableRow className="hover:bg-transparent">
                <TableCell
                  colSpan={drawerOpen ? 3 : 7}
                  className="py-10 text-center text-xs text-[var(--muted-foreground)]"
                >
                  No certificate instances match the current filter.
                </TableCell>
              </TableRow>
            )}
          </TableBody>
        </Table>
      </Card>

      <div className="flex flex-wrap items-center justify-between gap-2 px-0.5 text-[11px] text-[var(--subtle-foreground)]">
        <span>
          Issuance is derived from <span className="font-mono">CertificateRequest</span>,{" "}
          <span className="font-mono">Order</span>, and{" "}
          <span className="font-mono">Challenge</span> rows. Deployment reflects the latest
          applied <span className="font-mono">DeploymentReported.outcome</span>.
        </span>
        <span className="font-mono tabular-nums">
          {filtered.length} of {instances.length} shown
        </span>
      </div>
    </div>
  )
}
