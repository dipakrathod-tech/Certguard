import { useCallback, useEffect, useState } from "react"
import {
  FileKey2,
  Globe,
  LayoutDashboard,
  LogOut,
  ScrollText,
  Server,
  ShieldCheck,
} from "lucide-react"

import { AddServerModal } from "@/components/AddServerModal"
import { AgentsView } from "@/components/AgentsView"
import { AuditLogsView } from "@/components/AuditLogsView"
import { CertificateDetailDrawer } from "@/components/CertificateDetailDrawer"
import { CertificatesView } from "@/components/CertificatesView"
import { LoginScreen } from "@/components/LoginScreen"
import { NewCertificateDialog } from "@/components/NewCertificateDialog"
import { OverviewView } from "@/components/OverviewView"
import { ProvidersView } from "@/components/ProvidersView"
import { Button } from "@/components/ui/button"
import { ApiError, api } from "@/lib/api"
import { type ViewId, useRoute } from "@/lib/router"
import type {
  AgentListResponse,
  AuthStatusResponse,
  CertificateDetailDto,
  CertificateListResponse,
  OverviewResponse,
  ProviderSettingsDto,
} from "@/lib/schema"
import { cn } from "@/lib/utils"

const VIEW_TITLES: Record<ViewId, string> = {
  overview: "Overview",
  certificates: "Certificates",
  agents: "Servers and agents",
  dns: "DNS and providers",
  audit: "Logs and audit",
}

const NAV_ITEMS: {
  id: ViewId
  label: string
  icon: typeof LayoutDashboard
  shortcut: string
}[] = [
  { id: "overview", label: "Overview", icon: LayoutDashboard, shortcut: "o" },
  { id: "certificates", label: "Certificates", icon: FileKey2, shortcut: "c" },
  { id: "agents", label: "Servers and agents", icon: Server, shortcut: "a" },
  { id: "dns", label: "DNS and providers", icon: Globe, shortcut: "d" },
  { id: "audit", label: "Logs and audit", icon: ScrollText, shortcut: "l" },
]

export function App() {
  const { view, selectedInstanceId, navigate } = useRoute()
  const [authStatus, setAuthStatus] = useState<AuthStatusResponse | null>(null)
  const [signingOut, setSigningOut] = useState(false)
  const [overview, setOverview] = useState<OverviewResponse | null>(null)
  const [certs, setCerts] = useState<CertificateListResponse | null>(null)
  const [agentsData, setAgentsData] = useState<AgentListResponse | null>(null)
  const [providersData, setProvidersData] = useState<ProviderSettingsDto | null>(null)
  const [detail, setDetail] = useState<CertificateDetailDto | null>(null)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [busyAction, setBusyAction] = useState<string | null>(null)
  const [busyAgentId, setBusyAgentId] = useState<string | null>(null)
  const [actionError, setActionError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [newDialogOpen, setNewDialogOpen] = useState(false)
  const [addServerOpen, setAddServerOpen] = useState(false)

  const clearCachedData = useCallback(() => {
    setOverview(null)
    setCerts(null)
    setAgentsData(null)
    setProvidersData(null)
    setDetail(null)
    setLoadError(null)
    setActionError(null)
    setNotice(null)
    setNewDialogOpen(false)
    setAddServerOpen(false)
  }, [])

  const isAuthenticated =
    authStatus !== null && (!authStatus.auth_required || authStatus.authenticated)

  const handleUnauthorized = useCallback(() => {
    clearCachedData()
    setAuthStatus({ auth_required: true, authenticated: false })
  }, [clearCachedData])

  useEffect(() => {
    document.documentElement.dataset.theme = "neobrutalism"
  }, [])

  const checkSession = useCallback(async () => {
    try {
      setLoadError(null)
      setAuthStatus(await api.getAuthStatus())
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : "Failed to check session")
    }
  }, [])

  useEffect(() => {
    void checkSession()
  }, [checkSession])

  useEffect(() => {
    if (!notice) return
    const timer = window.setTimeout(() => setNotice(null), 3200)
    return () => window.clearTimeout(timer)
  }, [notice])

  useEffect(() => {
    if (!isAuthenticated) return
    const onKeyDown = (event: KeyboardEvent) => {
      if (
        event.metaKey ||
        event.ctrlKey ||
        event.altKey ||
        event.target instanceof HTMLInputElement ||
        event.target instanceof HTMLTextAreaElement ||
        event.target instanceof HTMLSelectElement
      ) {
        return
      }
      const match = NAV_ITEMS.find((item) => item.shortcut === event.key)
      if (match) {
        navigate(match.id)
      }
    }
    window.addEventListener("keydown", onKeyDown)
    return () => window.removeEventListener("keydown", onKeyDown)
  }, [isAuthenticated, navigate])

  const loadActiveView = useCallback(async () => {
    try {
      setLoadError(null)
      if (view === "overview") {
        setOverview(await api.getOverview())
      } else if (view === "certificates") {
        setCerts(await api.listCertificates())
      } else if (view === "agents") {
        setAgentsData(await api.listAgents())
      } else if (view === "dns") {
        setProvidersData(await api.getProviders())
      }
    } catch (err) {
      if (err instanceof ApiError && err.status === 401 && authStatus?.auth_required) {
        handleUnauthorized()
        return
      }
      setLoadError(err instanceof Error ? err.message : "Failed to load data")
    }
  }, [authStatus?.auth_required, handleUnauthorized, view])

  useEffect(() => {
    if (!isAuthenticated) return
    void loadActiveView()
    const timer = window.setInterval(() => {
      if (document.visibilityState === "visible") {
        void loadActiveView()
      }
    }, 5000)
    return () => window.clearInterval(timer)
  }, [isAuthenticated, loadActiveView])

  const loadDetail = useCallback(async (id: string) => {
    try {
      setActionError(null)
      setDetail(await api.getCertificateDetail(id))
    } catch (err) {
      if (err instanceof ApiError && err.status === 401 && authStatus?.auth_required) {
        handleUnauthorized()
        return
      }
      setActionError(err instanceof Error ? err.message : "Failed to load detail")
    }
  }, [authStatus?.auth_required, handleUnauthorized])

  useEffect(() => {
    if (!isAuthenticated || view !== "certificates" || !selectedInstanceId) {
      setDetail(null)
      setActionError(null)
      return
    }
    void loadDetail(selectedInstanceId)
  }, [isAuthenticated, view, selectedInstanceId, loadDetail])

  const handleRetryDeploy = async (instanceId: string) => {
    setBusyAction("retry")
    setActionError(null)
    try {
      const res = await api.retryDeploy(instanceId)
      setNotice(
        `Retry queued at deployment_epoch ${res.deployment_epoch} (no ACME order created).`,
      )
      await Promise.all([loadDetail(instanceId), loadActiveView()])
    } catch (err) {
      if (err instanceof ApiError && err.status === 401 && authStatus?.auth_required) {
        handleUnauthorized()
        return
      }
      setActionError(err instanceof ApiError ? err.detail : "Retry failed")
    } finally {
      setBusyAction(null)
    }
  }

  const handleToggleOverride = async (instanceId: string, enabled: boolean) => {
    setBusyAction("override")
    setActionError(null)
    try {
      await api.setRateLimitOverride(instanceId, enabled)
      setNotice(
        enabled
          ? "RateLimitBucket override enabled for the next order."
          : "RateLimitBucket override revoked.",
      )
      await Promise.all([loadDetail(instanceId), loadActiveView()])
    } catch (err) {
      if (err instanceof ApiError && err.status === 401 && authStatus?.auth_required) {
        handleUnauthorized()
        return
      }
      setActionError(err instanceof ApiError ? err.detail : "Override failed")
    } finally {
      setBusyAction(null)
    }
  }

  const handleRevokeAgent = async (agentId: string) => {
    setBusyAgentId(agentId)
    setLoadError(null)
    try {
      await api.revokeAgent(agentId)
      setNotice(`Revoked agent ${agentId.slice(0, 12)} and closed active session.`)
      await loadActiveView()
    } catch (err) {
      if (err instanceof ApiError && err.status === 401 && authStatus?.auth_required) {
        handleUnauthorized()
        return
      }
      setLoadError(err instanceof ApiError ? err.detail : "Revoke failed")
    } finally {
      setBusyAgentId(null)
    }
  }

  const handleSignOut = async () => {
    setSigningOut(true)
    try {
      const next = await api.signOut()
      clearCachedData()
      setAuthStatus(next)
    } catch (err) {
      if (err instanceof ApiError && err.status === 401 && authStatus?.auth_required) {
        handleUnauthorized()
        return
      }
      setLoadError(err instanceof Error ? err.message : "Failed to sign out")
    } finally {
      setSigningOut(false)
    }
  }

  if (authStatus === null) {
    return (
      <div className="flex min-h-screen w-screen flex-col items-center justify-center gap-3 bg-[var(--background)] p-4 text-[var(--foreground)]">
        <div className="font-mono text-xs text-[var(--muted-foreground)]">
          Checking session.
        </div>
        {loadError && (
          <div className="flex flex-col items-center gap-2">
            <div className="rounded-[var(--radius-control)] border border-[var(--status-error-border)] bg-[var(--status-error-bg)] px-3 py-2 font-mono text-[11px] text-[var(--status-error-fg)]">
              {loadError}
            </div>
            <Button variant="secondary" size="sm" onClick={() => void checkSession()}>
              Retry
            </Button>
          </div>
        )}
      </div>
    )
  }

  if (authStatus.auth_required && !authStatus.authenticated) {
    return (
      <LoginScreen
        onAuthenticated={(next) => {
          setLoadError(null)
          setAuthStatus(next)
        }}
      />
    )
  }

  const drawerOpen = view === "certificates" && selectedInstanceId !== null

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-[var(--background)] text-[var(--foreground)]">
      <aside className="flex w-[192px] shrink-0 flex-col border-r-[length:var(--border-width-panel)] border-[var(--border)] bg-[var(--surface-rail)]">
        <div className="flex h-[52px] items-center gap-2 border-b border-[var(--border-inner)] px-3.5">
          <span className="inline-flex size-6 items-center justify-center rounded-[var(--radius-control)] border-[length:var(--border-width-control)] border-[var(--control-border)] bg-[var(--primary)] text-[var(--primary-foreground)]">
            <ShieldCheck className="size-3.5" aria-hidden="true" />
          </span>
          <div className="leading-none">
            <div className="text-[13px] font-semibold tracking-[-0.02em]">
              Certguard
            </div>
            <div className="mt-0.5 font-mono text-[9.5px] text-[var(--subtle-foreground)]">
              controller v0.1
            </div>
          </div>
        </div>

        <nav
          className="flex flex-1 flex-col gap-1 p-2.5"
          aria-label="Primary navigation"
        >
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon
            const active = view === item.id
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => navigate(item.id)}
                className={cn(
                  "flex h-8 w-full cursor-pointer items-center justify-between gap-1.5 rounded-[var(--radius-control)] px-2 text-[11.5px] transition-colors",
                  active
                    ? "sidebar-active-item"
                    : "text-[var(--muted-foreground)] hover:bg-[var(--surface-hover)] hover:text-[var(--foreground)]",
                )}
                aria-current={active ? "page" : undefined}
              >
                <span className="flex items-center gap-2 truncate">
                  <Icon className="size-3.5 shrink-0" aria-hidden="true" />
                  <span className="truncate">{item.label}</span>
                </span>
                <span className="font-mono text-[10px] opacity-65">
                  {item.shortcut}
                </span>
              </button>
            )
          })}
        </nav>

        <div className="border-t border-[var(--border-inner)] p-3 font-mono text-[10px] text-[var(--subtle-foreground)]">
          <div className="flex items-center justify-between">
            <span>protocol</span>
            <span className="font-medium text-[var(--foreground)]">v1</span>
          </div>
          <div className="mt-1 flex items-center justify-between">
            <span>challenge</span>
            <span className="font-medium text-[var(--foreground)]">dns-01</span>
          </div>
          {authStatus.auth_required && authStatus.authenticated && (
            <Button
              type="button"
              variant="secondary"
              size="sm"
              className="mt-2.5 w-full font-sans"
              disabled={signingOut}
              onClick={() => void handleSignOut()}
            >
              <LogOut className="size-3" aria-hidden="true" />
              {signingOut ? "Signing out." : "Sign out"}
            </Button>
          )}
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-[52px] shrink-0 items-center justify-between gap-4 border-b-[length:var(--border-width-panel)] border-[var(--border)] bg-[var(--surface)] px-5">
          <div className="flex min-w-0 items-center gap-3">
            <h1 className="text-[14px] font-semibold tracking-[-0.015em]">
              {VIEW_TITLES[view]}
            </h1>
            {notice && (
              <span className="truncate rounded-[var(--radius-control)] border border-[#111111] bg-[#9be7ff] px-2 py-0.5 font-mono text-[10px] font-semibold text-[#111111]">
                {notice}
              </span>
            )}
          </div>
          <span className="whitespace-nowrap font-mono text-[10.5px] text-[var(--subtle-foreground)]">
            protocol v1 · dns-01
          </span>
        </header>

        <main
          className={cn(
            "flex-1 overflow-auto p-4 transition-[padding] duration-150",
            drawerOpen && "p-4 pr-[556px]",
          )}
        >
          {loadError && (
            <div className="mb-3 rounded-[var(--radius-control)] border border-[var(--status-error-border)] bg-[var(--status-error-bg)] px-3 py-2 font-mono text-[11px] text-[var(--status-error-fg)]">
              {loadError}
            </div>
          )}

          {view === "overview" ? (
            overview ? (
              <OverviewView
                data={overview}
                onOpenInstance={(id) => navigate("certificates", { instanceId: id })}
                onGoCertificates={() => navigate("certificates")}
                onGoAgents={() => navigate("agents")}
              />
            ) : (
              <div className="text-xs text-[var(--muted-foreground)]">
                Loading overview.
              </div>
            )
          ) : view === "certificates" ? (
            certs ? (
              <CertificatesView
                data={certs}
                selectedId={selectedInstanceId}
                onSelect={(id) => navigate("certificates", { instanceId: id })}
                onOpenNew={() => setNewDialogOpen(true)}
              />
            ) : (
              <div className="text-xs text-[var(--muted-foreground)]">
                Loading certificates.
              </div>
            )
          ) : view === "agents" ? (
            agentsData ? (
              <AgentsView
                data={agentsData}
                busyAgentId={busyAgentId}
                onOpenAddServer={() => setAddServerOpen(true)}
                onRevokeAgent={handleRevokeAgent}
              />
            ) : (
              <div className="text-xs text-[var(--muted-foreground)]">
                Loading agents.
              </div>
            )
          ) : view === "dns" ? (
            providersData ? (
              <ProvidersView
                data={providersData}
                onUpdated={(next, msg) => {
                  setProvidersData(next)
                  setNotice(msg)
                }}
              />
            ) : (
              <div className="text-xs text-[var(--muted-foreground)]">
                Loading providers.
              </div>
            )
          ) : (
            <AuditLogsView
              onOpenInstance={(id) => navigate("certificates", { instanceId: id })}
            />
          )}
        </main>
      </div>

      <CertificateDetailDrawer
        instance={detail}
        open={drawerOpen}
        serverTime={certs?.server_time ?? new Date().toISOString()}
        busyAction={busyAction}
        actionError={actionError}
        onClose={() => navigate("certificates")}
        onRetryDeploy={handleRetryDeploy}
        onToggleOverride={handleToggleOverride}
      />

      <NewCertificateDialog
        open={newDialogOpen}
        onOpenChange={setNewDialogOpen}
        onCreated={(created) => {
          setNotice(`Created certificate instance ${created.primary_domain}.`)
          void loadActiveView()
          navigate("certificates", { instanceId: created.id })
        }}
      />

      <AddServerModal
        open={addServerOpen}
        onOpenChange={setAddServerOpen}
        onEnrolled={() => {
          setNotice("Agent enrolled and connected over mTLS.")
          void loadActiveView()
        }}
      />
    </div>
  )
}

export default App
