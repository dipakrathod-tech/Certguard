export function shortFingerprint(hex: string | null | undefined): string {
  if (!hex) return "-"
  if (hex.length <= 16) return hex
  return `${hex.slice(0, 8)}..${hex.slice(-6)}`
}

export function daysUntil(
  iso: string | null | undefined,
  referenceIso: string,
): number | null {
  if (!iso) return null
  const target = Date.parse(iso)
  const ref = Date.parse(referenceIso)
  if (Number.isNaN(target) || Number.isNaN(ref)) return null
  return Math.ceil((target - ref) / 86_400_000)
}

export function formatRelative(
  iso: string | null | undefined,
  referenceIso?: string,
): string {
  if (!iso) return "never"
  const ts = Date.parse(iso)
  const ref = referenceIso ? Date.parse(referenceIso) : Date.now()
  if (Number.isNaN(ts) || Number.isNaN(ref)) return iso
  const diffSeconds = Math.round((ref - ts) / 1000)
  if (diffSeconds < 5) return "just now"
  if (diffSeconds < 60) return `${diffSeconds}s ago`
  const diffMinutes = Math.round(diffSeconds / 60)
  if (diffMinutes < 60) return `${diffMinutes}m ago`
  const diffHours = Math.round(diffMinutes / 60)
  if (diffHours < 48) return `${diffHours}h ago`
  const diffDays = Math.round(diffHours / 24)
  return `${diffDays}d ago`
}

export function formatUtcShort(iso: string | null | undefined): string {
  if (!iso) return "-"
  return iso.replace("T", " ").slice(0, 19)
}

export function shortHost(hostname: string): string {
  const parts = hostname.split(".")
  return parts[0] || hostname
}
