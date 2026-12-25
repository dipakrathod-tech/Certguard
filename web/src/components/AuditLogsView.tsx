import { Fragment, useCallback, useEffect, useState } from "react"
import {
  ArrowUpRight,
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  Download,
  RefreshCw,
  RotateCcw,
  Search,
} from "lucide-react"

import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { ApiError, api } from "@/lib/api"
import { formatUtcShort } from "@/lib/format"
import type { AuditCountsDto, AuditLogDto } from "@/lib/schema"
import { cn } from "@/lib/utils"

interface AuditLogsViewProps {
  onOpenInstance: (instanceId: string) => void
}

type CategoryFilter = "all" | "exceptions" | "fencing" | "override" | "acme"
type OutcomeFilter =
  | "verified"
  | "rolled_back"
  | "rejected_validation"
  | "skipped_stale"
  | null

const QUIET_DOT: Record<AuditLogDto["tone"], string> = {
  ok: "bg-[#111111]",
  info: "bg-[#78716c]",
  warn: "bg-[#ffd600] border border-[#111111]",
  error: "bg-[#ff3b30] border border-[#111111]",
  stale: "bg-[#c7c1b4] border border-[#111111]",
  neutral: "bg-[#a8a29e]",
}

const EMPTY_COUNTS: AuditCountsDto = {
  all: 0,
  exceptions: 0,
  fencing: 0,
  override: 0,
  acme: 0,
  deployment: 0,
  agent: 0,
  config: 0,
}

export function AuditLogsView({ onOpenInstance }: AuditLogsViewProps) {
  const [queryInput, setQueryInput] = useState("")
  const [debouncedQuery, setDebouncedQuery] = useState("")
  const [category, setCategory] = useState<CategoryFilter>("all")
  const [outcome, setOutcome] = useState<OutcomeFilter>(null)
  const [rows, setRows] = useState<AuditLogDto[]>([])
  const [counts, setCounts] = useState<AuditCountsDto>(EMPTY_COUNTS)
  const [nextCursor, setNextCursor] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)
  const [loadingMore, setLoadingMore] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [expandedId, setExpandedId] = useState<string | null>(null)
  const [copiedId, setCopiedId] = useState<string | null>(null)

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setDebouncedQuery(queryInput.trim())
    }, 200)
    return () => window.clearTimeout(timer)
  }, [queryInput])

  const fetchFirstPage = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const page = await api.listAuditLogs({
        q: debouncedQuery,
        category,
        outcome,
        limit: 100,
      })
      setRows(page.items)
      setCounts(page.counts)
      setNextCursor(page.next_cursor)
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Failed to load audit logs")
    } finally {
      setLoading(false)
    }
  }, [debouncedQuery, category, outcome])

  useEffect(() => {
    void fetchFirstPage()
  }, [fetchFirstPage])

  const handleLoadMore = async () => {
    if (!nextCursor) return
    setLoadingMore(true)
    setError(null)
    try {
      const page = await api.listAuditLogs({
        q: debouncedQuery,
        category,
        outcome,
        cursor: nextCursor,
        limit: 100,
      })
      setRows((prev) => {
        const seen = new Set(prev.map((r) => r.id))
        return [...prev, ...page.items.filter((item) => !seen.has(item.id))]
      })
      setCounts(page.counts)
      setNextCursor(page.next_cursor)
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Failed to load more rows")
    } finally {
      setLoadingMore(false)
    }
  }

  const handleCopyJson = async (row: AuditLogDto) => {
    try {
      await navigator.clipboard.writeText(JSON.stringify(row.detail_json, null, 2))
      setCopiedId(row.id)
      window.setTimeout(() => setCopiedId(null), 1500)
    } catch {
      setCopiedId(null)
    }
  }

  const resetFilters = () => {
    setQueryInput("")
    setDebouncedQuery("")
    setCategory("all")
    setOutcome(null)
  }

  const hasFilters = queryInput !== "" || category !== "all" || outcome !== null
  const exportHref = api.auditExportUrl({
    q: debouncedQuery,
    category,
    outcome,
  })

  const categoryTabs: { key: CategoryFilter; label: string; count: number }[] = [
    { key: "all", label: "All", count: counts.all },
    { key: "exceptions", label: "Exceptions", count: counts.exceptions },
    { key: "fencing", label: "Fencing skips", count: counts.fencing },
    { key: "override", label: "Overrides", count: counts.override },
    { key: "acme", label: "ACME orders", count: counts.acme },
  ]

  const outcomeOptions: Exclude<OutcomeFilter, null>[] = [
    "verified",
    "rolled_back",
    "rejected_validation",
    "skipped_stale",
  ]

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-col gap-2 rounded-[var(--radius-panel)] border-[length:var(--border-width-panel)] border-[var(--border)] bg-[var(--surface)] p-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="relative min-w-[240px] max-w-[400px] flex-1">
            <Search
              className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-[var(--subtle-foreground)]"
              aria-hidden="true"
            />
            <Input
              value={queryInput}
              onChange={(event) => setQueryInput(event.target.value)}
              placeholder="Search domain, actor, entity_id, event_type..."
              className="h-7 border border-[#111111] bg-[var(--surface-subtle)] pl-8 text-[11.5px]"
              aria-label="Search audit log"
            />
          </div>

          <div className="flex items-center gap-2">
            {hasFilters && (
              <Button variant="secondary" size="sm" onClick={resetFilters}>
                <RotateCcw className="size-3" />
                Reset
              </Button>
            )}
            <Button
              variant="secondary"
              size="sm"
              disabled={loading}
              onClick={() => void fetchFirstPage()}
            >
              <RefreshCw className="size-3" />
              Refresh
            </Button>
            <Button size="sm" asChild>
              <a href={exportHref} download="certguard-audit.json">
                <Download className="size-3" />
                Export JSON
              </a>
            </Button>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[var(--border-inner)] pt-1.5">
          <div className="flex flex-wrap items-center gap-1">
            {categoryTabs.map((tab) => (
              <button
                key={tab.key}
                type="button"
                onClick={() => setCategory(tab.key)}
                className={cn(
                  "inline-flex h-6 cursor-pointer items-center gap-1.5 whitespace-nowrap rounded-[var(--radius-control)] border px-2 text-[11px] font-medium transition-colors",
                  category === tab.key
                    ? "border-[#111111] bg-[#111111] text-[#f7f5f0]"
                    : "border-[#111111]/25 bg-[#f7f5f0] text-[#111111] hover:border-[#111111]",
                )}
              >
                <span>{tab.label}</span>
                <span className="font-mono text-[10px] opacity-75 tabular-nums">
                  {tab.count}
                </span>
              </button>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-1">
            <span className="mr-1 text-[10px] font-semibold uppercase tracking-[0.06em] text-[var(--subtle-foreground)]">
              Outcome
            </span>
            {outcomeOptions.map((opt) => (
              <button
                key={opt}
                type="button"
                onClick={() => setOutcome(outcome === opt ? null : opt)}
                className={cn(
                  "inline-flex h-6 cursor-pointer items-center whitespace-nowrap rounded-[var(--radius-control)] border px-2 font-mono text-[10px] transition-colors",
                  outcome === opt
                    ? "border-[#111111] bg-[#ffe500] font-semibold text-[#111111]"
                    : "border-[#111111]/25 bg-white text-[#44403c] hover:border-[#111111]",
                )}
              >
                {opt}
              </button>
            ))}
          </div>
        </div>
      </div>

      {error && (
        <div className="rounded-[var(--radius-control)] border border-[var(--status-error-border)] bg-[var(--status-error-bg)] px-3 py-1.5 font-mono text-[11px] text-[var(--status-error-fg)]">
          {error}
        </div>
      )}

      <Card className="overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full table-fixed border-collapse text-left">
            <thead className="bg-[#111111] text-[#f7f5f0]">
              <tr>
                <th className="w-7 px-2 py-2" aria-label="Expand" />
                <th className="w-[122px] whitespace-nowrap px-2 py-2 text-[10px] font-semibold uppercase tracking-[0.06em]">
                  Timestamp (UTC)
                </th>
                <th className="w-[205px] whitespace-nowrap px-2 py-2 text-[10px] font-semibold uppercase tracking-[0.06em]">
                  Event type
                </th>
                <th className="w-[150px] whitespace-nowrap px-2 py-2 text-[10px] font-semibold uppercase tracking-[0.06em]">
                  Domain / Entity
                </th>
                <th className="w-[116px] whitespace-nowrap px-2 py-2 text-[10px] font-semibold uppercase tracking-[0.06em]">
                  Actor
                </th>
                <th className="w-[136px] whitespace-nowrap px-2 py-2 text-[10px] font-semibold uppercase tracking-[0.06em]">
                  Outcome
                </th>
                <th className="px-2 py-2 text-[10px] font-semibold uppercase tracking-[0.06em]">
                  Summary
                </th>
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => {
                const isExpanded = expandedId === row.id
                const quietRoutine = !row.is_exception
                return (
                  <Fragment key={row.id}>
                    <tr
                      onClick={() => setExpandedId(isExpanded ? null : row.id)}
                      data-expanded={isExpanded}
                      className={cn(
                        "cursor-pointer border-b border-[var(--border-inner)] transition-colors",
                        isExpanded
                          ? "bg-[#fff6a6]"
                          : row.is_exception
                            ? "bg-[#f7f5f0] hover:bg-[#efece4]"
                            : "bg-white hover:bg-[#f2efe7]",
                      )}
                    >
                      <td className="px-2 py-[6px] text-[#44403c]">
                        {isExpanded ? (
                          <ChevronDown className="size-3.5 text-[#111111]" />
                        ) : (
                          <ChevronRight className="size-3.5 opacity-60" />
                        )}
                      </td>
                      <td
                        className={cn(
                          "whitespace-nowrap px-2 py-[6px] font-mono text-[10.5px] tabular-nums",
                          quietRoutine ? "text-[#57534e]" : "font-medium text-[#111111]",
                        )}
                      >
                        {formatUtcShort(row.created_at).slice(5)}
                      </td>
                      <td
                        className={cn(
                          "truncate whitespace-nowrap px-2 py-[6px] font-mono text-[11px]",
                          quietRoutine ? "text-[#111111]" : "font-semibold text-[#111111]",
                        )}
                        title={row.event_type}
                      >
                        {row.event_type}
                      </td>
                      <td
                        className="truncate whitespace-nowrap px-2 py-[6px] font-mono text-[11px]"
                        title={`${row.domain ?? row.entity_id} (${row.entity_type}:${row.entity_id})`}
                      >
                        <span className={quietRoutine ? "text-[#111111]" : "font-semibold"}>
                          {row.domain ?? row.entity_id}
                        </span>
                      </td>
                      <td
                        className="truncate whitespace-nowrap px-2 py-[6px] font-mono text-[10.5px] text-[#57534e]"
                        title={row.actor}
                      >
                        {row.actor}
                      </td>
                      <td className="whitespace-nowrap px-2 py-[6px]">
                        {row.is_exception ? (
                          <Badge
                            tone={row.tone}
                            className="status-badge px-1.5 py-[3px] text-[10.5px]"
                          >
                            <span>{row.outcome_label}</span>
                          </Badge>
                        ) : row.deployment_outcome === "skipped_stale" ? (
                          <span className="inline-flex items-center gap-1.5 rounded-[2px] border border-[#111111]/35 bg-[#e4dfd3] px-1.5 py-[2px] font-mono text-[10px] font-medium text-[#111111]">
                            {row.outcome_label}
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1.5 font-mono text-[10.5px] text-[#44403c]">
                            <span
                              className={cn("size-2 shrink-0", QUIET_DOT[row.tone])}
                              aria-hidden="true"
                            />
                            <span>{row.outcome_label}</span>
                          </span>
                        )}
                      </td>
                      <td
                        className={cn(
                          "truncate px-2 py-[6px] text-[11px]",
                          quietRoutine ? "text-[#44403c]" : "text-[#111111]",
                        )}
                        title={row.summary}
                      >
                        {row.summary}
                      </td>
                    </tr>

                    {isExpanded && (
                      <tr className="border-b-2 border-[#111111] bg-[#f7f5f0]">
                        <td colSpan={7} className="px-4 py-3">
                          <div className="grid grid-cols-12 items-start gap-3">
                            <div className="col-span-4 flex flex-col gap-2 text-[11px]">
                              <div className="flex items-center justify-between border-b border-[#111111]/15 pb-1">
                                <span className="font-mono text-[10px] uppercase tracking-[0.06em] text-[#57534e]">
                                  Audit ID
                                </span>
                                <span className="font-mono font-semibold text-[#111111]">
                                  {row.id}
                                </span>
                              </div>
                              <div className="flex items-center justify-between border-b border-[#111111]/15 pb-1">
                                <span className="font-mono text-[10px] uppercase tracking-[0.06em] text-[#57534e]">
                                  Entity
                                </span>
                                <span className="font-mono text-[10.5px] text-[#111111]">
                                  {row.entity_type}:{row.entity_id}
                                </span>
                              </div>
                              <div className="flex items-center justify-between border-b border-[#111111]/15 pb-1">
                                <span className="font-mono text-[10px] uppercase tracking-[0.06em] text-[#57534e]">
                                  Timestamp
                                </span>
                                <span className="font-mono text-[10.5px] text-[#111111] tabular-nums">
                                  {row.created_at}
                                </span>
                              </div>
                              <p className="text-[11px] leading-relaxed text-[#44403c]">
                                {row.summary}
                              </p>
                              <div className="mt-1 flex items-center gap-2">
                                {row.instance_id && (
                                  <Button
                                    size="sm"
                                    variant="secondary"
                                    onClick={(event) => {
                                      event.stopPropagation()
                                      onOpenInstance(row.instance_id!)
                                    }}
                                  >
                                    Inspect certificate
                                    <ArrowUpRight className="size-3" />
                                  </Button>
                                )}
                                <Button
                                  size="sm"
                                  variant="outline"
                                  onClick={(event) => {
                                    event.stopPropagation()
                                    void handleCopyJson(row)
                                  }}
                                >
                                  {copiedId === row.id ? (
                                    <>
                                      <Check className="size-3" />
                                      Copied
                                    </>
                                  ) : (
                                    <>
                                      <Copy className="size-3" />
                                      Copy JSON
                                    </>
                                  )}
                                </Button>
                              </div>
                            </div>

                            <div className="col-span-8">
                              <div className="mb-1 flex items-center justify-between font-mono text-[10px] uppercase tracking-[0.06em] text-[#57534e]">
                                <span>detail_json</span>
                                <span>immutable AuditLog row</span>
                              </div>
                              <pre className="m-0 overflow-x-auto whitespace-pre-wrap break-words rounded-[2px] border-2 border-[#111111] bg-[#111111] p-2.5 font-mono text-[10.5px] leading-[1.45] text-[#f7f5f0]">
                                {JSON.stringify(row.detail_json, null, 2)}
                              </pre>
                            </div>
                          </div>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                )
              })}

              {!loading && rows.length === 0 && (
                <tr>
                  <td
                    colSpan={7}
                    className="py-10 text-center text-xs text-[var(--muted-foreground)]"
                  >
                    No audit entries match the current filters.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </Card>

      <div className="flex items-center justify-between px-0.5 font-mono text-[10.5px] text-[var(--subtle-foreground)] tabular-nums">
        <span>
          {loading
            ? "Loading audit rows..."
            : `Showing ${rows.length} of ${counts.all} immutable AuditLog rows · quiet routine`}
        </span>
        {nextCursor && (
          <Button
            size="sm"
            variant="secondary"
            disabled={loadingMore}
            onClick={() => void handleLoadMore()}
          >
            {loadingMore ? "Loading..." : "Load more"}
          </Button>
        )}
      </div>
    </div>
  )
}
