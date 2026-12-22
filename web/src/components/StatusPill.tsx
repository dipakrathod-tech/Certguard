import {
  AlertTriangle,
  Ban,
  CheckCircle2,
  Clock,
  RefreshCw,
  ShieldAlert,
  SkipForward,
  XCircle,
} from "lucide-react"

import { Badge } from "@/components/ui/badge"

export type StatusTone = "neutral" | "ok" | "warn" | "error" | "info" | "stale"

export type IssuanceStatus =
  | "awaiting_csr"
  | "pending_dns"
  | "renewing"
  | "rate_limited"
  | "issued"
  | "failed"

export type DeploymentOutcome =
  | "verified"
  | "rolled_back"
  | "rejected_validation"
  | "skipped_stale"

export const ISSUANCE_META: Record<
  IssuanceStatus,
  { label: IssuanceStatus; tone: StatusTone; description: string }
> = {
  awaiting_csr: {
    label: "awaiting_csr",
    tone: "neutral",
    description: "Waiting for agent CSR submission or initial order creation",
  },
  pending_dns: {
    label: "pending_dns",
    tone: "info",
    description: "Awaiting delegated DNS-01 TXT propagation",
  },
  renewing: {
    label: "renewing",
    tone: "info",
    description: "Active ARI or scheduled renewal in progress",
  },
  rate_limited: {
    label: "rate_limited",
    tone: "warn",
    description: "Blocked by local RateLimitBucket (5 / 7d)",
  },
  issued: {
    label: "issued",
    tone: "ok",
    description: "Active order valid and certificate issued",
  },
  failed: {
    label: "failed",
    tone: "error",
    description: "ACME order or CAA preflight failed",
  },
}

export const DEPLOYMENT_META: Record<
  DeploymentOutcome,
  { label: DeploymentOutcome; tone: StatusTone; description: string }
> = {
  verified: {
    label: "verified",
    tone: "ok",
    description: "Reload succeeded and live TLS probe matched fingerprint",
  },
  rolled_back: {
    label: "rolled_back",
    tone: "warn",
    description: "Reload or TLS probe failed; reverted to previous revision",
  },
  rejected_validation: {
    label: "rejected_validation",
    tone: "error",
    description: "Adapter validate (nginx -t) failed before symlink swap",
  },
  skipped_stale: {
    label: "skipped_stale",
    tone: "stale",
    description: "Epoch <= last_attempted_epoch; ignored without reload",
  },
}

export function IssuancePill({ status }: { status: IssuanceStatus }) {
  const meta = ISSUANCE_META[status]
  const Icon =
    status === "issued"
      ? CheckCircle2
      : status === "renewing"
        ? RefreshCw
        : status === "pending_dns" || status === "awaiting_csr"
          ? Clock
          : status === "rate_limited"
            ? ShieldAlert
            : XCircle

  return (
    <Badge tone={meta.tone} className="status-badge" title={meta.description}>
      <Icon className="size-3 shrink-0" aria-hidden="true" />
      <span>{meta.label}</span>
    </Badge>
  )
}

export function DeploymentPill({
  outcome,
}: {
  outcome: DeploymentOutcome | null
}) {
  if (outcome === null) {
    return (
      <Badge
        tone="neutral"
        className="status-badge"
        title="No DeploymentReported outcome recorded yet"
      >
        <Clock className="size-3 shrink-0" aria-hidden="true" />
        <span>pending</span>
      </Badge>
    )
  }

  const meta = DEPLOYMENT_META[outcome]
  const Icon =
    outcome === "verified"
      ? CheckCircle2
      : outcome === "rolled_back"
        ? AlertTriangle
        : outcome === "rejected_validation"
          ? Ban
          : SkipForward

  return (
    <Badge tone={meta.tone} className="status-badge" title={meta.description}>
      <Icon className="size-3 shrink-0" aria-hidden="true" />
      <span>{meta.label}</span>
    </Badge>
  )
}

export function SimpleStatusBadge({
  label,
  tone,
}: {
  label: string
  tone: StatusTone
}) {
  return (
    <Badge tone={tone} className="status-badge">
      <span>{label}</span>
    </Badge>
  )
}
