import { type FormEvent, useState } from "react"
import { ShieldCheck } from "lucide-react"

import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { ApiError, api } from "@/lib/api"
import type { AuthStatusResponse } from "@/lib/schema"

interface LoginScreenProps {
  onAuthenticated: (status: AuthStatusResponse) => void
}

export function LoginScreen({ onAuthenticated }: LoginScreenProps) {
  const [token, setToken] = useState("")
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    if (!token || submitting) return
    setSubmitting(true)
    setError(null)
    try {
      const next = await api.signIn(token)
      onAuthenticated(next)
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Sign in failed")
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="flex min-h-screen w-screen items-center justify-center bg-[var(--background)] p-4 text-[var(--foreground)]">
      <div className="w-full max-w-[360px] rounded-[var(--radius-panel)] border-[length:var(--border-width-panel)] border-[var(--border)] bg-[var(--surface)] p-6">
        <div className="mb-5 flex items-center gap-2.5">
          <span className="inline-flex size-8 items-center justify-center rounded-[var(--radius-control)] border-[length:var(--border-width-control)] border-[var(--control-border)] bg-[var(--primary)] text-[var(--primary-foreground)]">
            <ShieldCheck className="size-4" aria-hidden="true" />
          </span>
          <div className="leading-tight">
            <h1 className="text-[16px] font-semibold tracking-[-0.02em]">
              Certguard
            </h1>
            <p className="font-mono text-[11px] text-[var(--subtle-foreground)]">
              Enter operator admin token
            </p>
          </div>
        </div>

        <form onSubmit={(event) => void handleSubmit(event)} className="space-y-3">
          {error && (
            <div
              role="alert"
              className="rounded-[var(--radius-control)] border border-[var(--border)] bg-[#ff3b30] px-3 py-2 font-mono text-[11px] font-medium text-white"
            >
              {error}
            </div>
          )}

          <div className="space-y-1.5">
            <label
              htmlFor="admin-token"
              className="block font-mono text-[11px] font-medium text-[var(--muted-foreground)]"
            >
              Admin token
            </label>
            <Input
              id="admin-token"
              type="password"
              autoComplete="current-password"
              autoFocus
              value={token}
              onChange={(event) => {
                setToken(event.target.value)
                if (error) setError(null)
              }}
              placeholder="Enter admin token"
              disabled={submitting}
            />
          </div>

          <Button
            type="submit"
            className="w-full"
            disabled={submitting || token.length === 0}
          >
            {submitting ? "Signing in." : "Sign in"}
          </Button>
        </form>
      </div>
    </div>
  )
}
