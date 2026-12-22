import { useEffect } from "react"
import {
  FileKey2,
  Globe,
  LayoutDashboard,
  ScrollText,
  Server,
  ShieldCheck,
} from "lucide-react"

import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { type ViewId, useRoute } from "@/lib/router"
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
  const { view, navigate } = useRoute()

  useEffect(() => {
    document.documentElement.dataset.theme = "neobrutalism"
  }, [])

  useEffect(() => {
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
  }, [navigate])

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-[var(--background)] text-[var(--foreground)]">
      <aside className="flex w-[204px] shrink-0 flex-col border-r-[length:var(--border-width-panel)] border-[var(--border)] bg-[var(--surface-rail)]">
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
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-[52px] shrink-0 items-center justify-between gap-4 border-b-[length:var(--border-width-panel)] border-[var(--border)] bg-[var(--surface)] px-5">
          <h1 className="text-[14px] font-semibold tracking-[-0.015em]">
            {VIEW_TITLES[view]}
          </h1>
          <span className="font-mono text-[10.5px] text-[var(--subtle-foreground)] whitespace-nowrap">
            protocol v1 · dns-01
          </span>
        </header>

        <main className="flex-1 overflow-auto p-4">
          <Card>
            <CardHeader>
              <CardTitle>{VIEW_TITLES[view]}</CardTitle>
            </CardHeader>
            <CardContent className="text-xs text-[var(--muted-foreground)]">
              Loading view.
            </CardContent>
          </Card>
        </main>
      </div>
    </div>
  )
}

export default App
